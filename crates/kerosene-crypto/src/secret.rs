//! Locked, wipe-on-drop memory for keys and plaintext.
//!
//! On Linux every secret lives in anonymous pages that are `mlock`ed (never
//! swapped), marked `MADV_DONTDUMP` (left out of core dumps) and
//! `MADV_WIPEONFORK` (zeroed in a forked child). Drop overwrites the bytes
//! before the pages are released.
//!
//! - [`SecretBuf`]: a variable-length buffer with fixed capacity, one
//!   mapping per buffer. Used for plaintext chunks, passwords and the Argon2id
//!   working memory.
//! - `Locked<T>`: a small value (a key, a cipher instance) in a 128-byte slot
//!   of a shared pool of locked pages, so thousands of keys do not cost a
//!   mapping each.
//!
//! Under `wasm32` there is no swap, core dump or `mlock`; the same types are
//! backed by ordinary page-aligned allocations and still wipe on drop.
//!
//! If `mlock` fails (usually `RLIMIT_MEMLOCK`), the [`LockPolicy`] decides:
//! `Require` (the default) fails the allocation with [`Error::MemoryLock`];
//! `BestEffort` continues and counts the bytes in [`unlocked_bytes`].

use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::{Error, Result};

/// What to do when memory cannot be locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockPolicy {
    /// Fail the allocation. The default.
    Require,
    /// Continue with unlocked memory and count it in [`unlocked_bytes`].
    BestEffort,
}

static POLICY: AtomicU8 = AtomicU8::new(0);
static UNLOCKED: AtomicUsize = AtomicUsize::new(0);

/// Sets the process-wide lock policy. Call once at startup.
pub fn set_lock_policy(policy: LockPolicy) {
    POLICY.store(matches!(policy, LockPolicy::BestEffort) as u8, Ordering::SeqCst);
}

/// The current lock policy.
pub fn lock_policy() -> LockPolicy {
    match POLICY.load(Ordering::SeqCst) {
        0 => LockPolicy::Require,
        _ => LockPolicy::BestEffort,
    }
}

/// Bytes of secret memory currently not locked (always 0 under `Require`).
pub fn unlocked_bytes() -> usize {
    UNLOCKED.load(Ordering::SeqCst)
}

const PAGE: usize = 4096;

/// Overwrites `bytes` with zeros.
///
/// On Linux and Android this calls AWS-LC's `OPENSSL_cleanse`, which runs a
/// full-speed `memset` behind an assembly barrier that the compiler cannot
/// elide (`zeroize` writes byte-by-byte volatile stores, costing a third of
/// 64 KiB chunk throughput). Under `wasm32` there is no AWS-LC, so it falls
/// back to a best-effort `fill(0)` + `black_box` + `compiler_fence`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn wipe(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    // SAFETY: `bytes` is a valid, uniquely borrowed mutable slice of `bytes.len()` bytes.
    unsafe {
        aws_lc_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len());
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(&mut *bytes);
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn round_to_page(len: usize) -> Result<usize> {
    len.max(1)
        .checked_next_multiple_of(PAGE)
        .ok_or(Error::OutOfMemory)
}

/// One page-aligned, zero-initialised, locked mapping.
struct Region {
    ptr: NonNull<u8>,
    len: usize,
    locked: bool,
}

// SAFETY: a Region exclusively owns its mapping.
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Region {
    fn new(len: usize) -> Result<Self> {
        let len = round_to_page(len)?;
        // SAFETY: anonymous private mapping, no file descriptor, no fixed address.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(Error::OutOfMemory);
        }
        // SAFETY: ptr/len describe the mapping created above. madvise only
        // changes kernel bookkeeping for it. A failure leaves the pages
        // dumpable, so treat it like a lock failure.
        let advised = unsafe {
            libc::madvise(ptr, len, libc::MADV_DONTDUMP) == 0
                && libc::madvise(ptr, len, libc::MADV_WIPEONFORK) == 0
        };
        // SAFETY: as above.
        let locked = advised && unsafe { libc::mlock(ptr, len) } == 0;
        if !locked {
            if lock_policy() == LockPolicy::Require {
                // SAFETY: unmapping the mapping we just created.
                unsafe { libc::munmap(ptr, len) };
                return Err(Error::MemoryLock);
            }
            UNLOCKED.fetch_add(len, Ordering::SeqCst);
        }
        let ptr = NonNull::new(ptr.cast::<u8>()).ok_or(Error::OutOfMemory)?;
        Ok(Region { ptr, len, locked })
    }

    fn release(&mut self) {
        // SAFETY: ptr/len are our mapping; munmap also drops the lock.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

#[cfg(target_arch = "wasm32")]
impl Region {
    fn layout(len: usize) -> std::alloc::Layout {
        std::alloc::Layout::from_size_align(len, PAGE).expect("page layout")
    }

    fn new(len: usize) -> Result<Self> {
        let len = round_to_page(len)?;
        // SAFETY: non-zero size, valid alignment.
        let ptr = unsafe { std::alloc::alloc_zeroed(Self::layout(len)) };
        let ptr = NonNull::new(ptr).ok_or(Error::OutOfMemory)?;
        // There is no swap or core dump to lock against in a browser.
        Ok(Region {
            ptr,
            len,
            locked: true,
        })
    }

    fn release(&mut self) {
        // SAFETY: allocated in `new` with the same layout.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), Self::layout(self.len)) };
    }
}

impl Region {
    fn as_slice(&self) -> &[u8] {
        // SAFETY: the mapping is len bytes, initialised (zeroed) at creation.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self gives exclusive access.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        wipe(self.as_mut_slice());
        if !self.locked {
            UNLOCKED.fetch_sub(self.len, Ordering::SeqCst);
        }
        self.release();
    }
}

/// A locked, fixed-capacity byte buffer that wipes itself on drop and on
/// [`clear`](Self::clear). It has no `Debug`, `Display` or `Clone`.
pub struct SecretBuf {
    region: Region,
    cap: usize,
    len: usize,
}

impl SecretBuf {
    /// An empty buffer that can hold `capacity` bytes.
    pub fn new(capacity: usize) -> Result<Self> {
        Ok(SecretBuf {
            region: Region::new(capacity)?,
            cap: capacity,
            len: 0,
        })
    }

    /// Copies `bytes` into a new buffer of exactly that capacity.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut buf = Self::new(bytes.len())?;
        buf.extend_from_slice(bytes)?;
        Ok(buf)
    }

    /// Bytes in use.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no bytes are in use.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of bytes.
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// The bytes in use.
    pub fn as_slice(&self) -> &[u8] {
        &self.region.as_slice()[..self.len]
    }

    /// The bytes in use, mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.region.as_mut_slice()[..len]
    }

    /// Appends bytes, failing if capacity would be exceeded.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .len
            .checked_add(bytes.len())
            .filter(|&e| e <= self.cap)
            .ok_or(Error::Capacity)?;
        self.region.as_mut_slice()[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// Sets the length to `len`, zero-filling any newly exposed bytes and
    /// wiping any dropped ones.
    pub fn resize(&mut self, len: usize) -> Result<()> {
        if len > self.cap {
            return Err(Error::Capacity);
        }
        let old = self.len;
        let bytes = self.region.as_mut_slice();
        if len > old {
            bytes[old..len].fill(0);
        } else {
            wipe(&mut bytes[len..old]);
        }
        self.len = len;
        Ok(())
    }

    /// Sets the length to 0 without wiping, for a buffer about to be refilled.
    /// The old bytes stay in locked memory until overwritten, cleared or
    /// dropped.
    pub(crate) fn reuse(&mut self) {
        self.len = 0;
    }

    /// Wipes the contents and sets the length to 0.
    pub fn clear(&mut self) {
        let len = self.len;
        wipe(&mut self.region.as_mut_slice()[..len]);
        self.len = 0;
    }
}

// ---------------------------------------------------------------------------
// Slot pools for small values.

const SLOT_ALIGN: usize = 64;

/// Two size classes: 128 bytes for keys, 1 KiB for cipher contexts.
struct Pool {
    slot: usize,
    pages: Vec<Region>,
    free: Vec<usize>,
}

static SMALL: Mutex<Pool> = Mutex::new(Pool {
    slot: 128,
    pages: Vec::new(),
    free: Vec::new(),
});
static LARGE: Mutex<Pool> = Mutex::new(Pool {
    slot: 1024,
    pages: Vec::new(),
    free: Vec::new(),
});

const fn pool_for(size: usize) -> &'static Mutex<Pool> {
    if size <= 128 { &SMALL } else { &LARGE }
}

impl Pool {
    fn alloc(pool: &Mutex<Pool>) -> Result<NonNull<u8>> {
        let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.free.is_empty() {
            let page = Region::new(PAGE)?;
            let base = page.ptr.as_ptr() as usize;
            let slot = pool.slot;
            pool.free.extend((0..PAGE / slot).rev().map(|i| base + i * slot));
            pool.pages.push(page);
        }
        let addr = pool.free.pop().expect("pool refilled above");
        // Slots are zeroed: fresh pages are zero and freed slots are wiped.
        Ok(NonNull::new(addr as *mut u8).expect("non-null slot"))
    }

    /// Wipes the slot and returns it to the pool.
    fn free(pool: &Mutex<Pool>, ptr: NonNull<u8>) {
        let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the whole slot belongs to the caller until it is pushed back.
        unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), pool.slot) }.zeroize();
        pool.free.push(ptr.as_ptr() as usize);
    }
}

/// A value of type `T` stored in locked memory, wiped on drop.
///
/// `T` must fit a 1 KiB, 64-aligned slot (checked at compile time).
pub(crate) struct Locked<T> {
    ptr: NonNull<T>,
    _owns: PhantomData<T>,
}

// SAFETY: Locked<T> owns its T exactly like Box<T>.
unsafe impl<T: Send> Send for Locked<T> {}
unsafe impl<T: Sync> Sync for Locked<T> {}

impl<T> Locked<T> {
    const FITS: () = assert!(size_of::<T>() <= 1024 && align_of::<T>() <= SLOT_ALIGN);

    /// Moves `value` into a locked slot.
    ///
    /// The caller's copy of `value` was on the stack; for keys prefer
    /// [`Locked::zeroed`] and fill the slot in place.
    pub(crate) fn new(value: T) -> Result<Self> {
        // SAFETY: the closure fully initialises the slot.
        unsafe {
            Self::init_with(|slot| {
                slot.write(value);
                Ok(())
            })
        }
    }

    /// Initialises a value directly in a zeroed locked slot.
    ///
    /// # Safety
    /// On `Ok`, `init` must have left a valid `T` at the pointer. On `Err`
    /// the slot is wiped and released without dropping a `T`.
    pub(crate) unsafe fn init_with(init: impl FnOnce(*mut T) -> Result<()>) -> Result<Self> {
        #[allow(clippy::let_unit_value)]
        let () = Self::FITS;
        let pool = pool_for(size_of::<T>());
        let raw = Pool::alloc(pool)?;
        match init(raw.as_ptr().cast::<T>()) {
            Ok(()) => Ok(Locked {
                ptr: raw.cast::<T>(),
                _owns: PhantomData,
            }),
            Err(e) => {
                Pool::free(pool, raw);
                Err(e)
            }
        }
    }
}

impl<const N: usize> Locked<[u8; N]> {
    /// A zero-filled byte array in a locked slot.
    pub(crate) fn zeroed() -> Result<Self> {
        // SAFETY: slots come out zeroed, and [u8; N] is valid for any bytes.
        unsafe { Self::init_with(|_| Ok(())) }
    }
}

impl<T> core::ops::Deref for Locked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: initialised in the constructor, owned by self.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> core::ops::DerefMut for Locked<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, with exclusive access through &mut self.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for Locked<T> {
    fn drop(&mut self) {
        // SAFETY: the value is initialised and dropped exactly once here.
        unsafe { core::ptr::drop_in_place(self.ptr.as_ptr()) };
        Pool::free(pool_for(size_of::<T>()), self.ptr.cast::<u8>());
    }
}

/// A 256-bit key in a locked slot.
pub(crate) type Key32 = Locked<[u8; 32]>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_buf_bounds_and_wipe() {
        let mut b = SecretBuf::new(10).unwrap();
        b.extend_from_slice(b"hello").unwrap();
        assert_eq!(b.as_slice(), b"hello");
        assert_eq!(b.extend_from_slice(b"world!"), Err(Error::Capacity));
        b.resize(2).unwrap();
        assert_eq!(b.as_slice(), b"he");
        b.resize(5).unwrap();
        assert_eq!(b.as_slice(), b"he\0\0\0", "re-exposed bytes must be zero");
        b.clear();
        assert!(b.is_empty());
        assert!(b.region.as_slice().iter().all(|&x| x == 0));
    }

    #[test]
    fn slots_are_reused_and_wiped() {
        let mut k = Key32::zeroed().unwrap();
        k.fill(0xAB);
        let addr = k.ptr.as_ptr() as usize;
        drop(k);
        // The slot is back in the pool and must be zero, whoever gets it
        // next. Other tests allocate concurrently, so check it only while
        // holding the pool lock and only if nobody has taken it since.
        let freed_and_zero = |pool: &Mutex<Pool>, addr: usize| {
            let pool = pool.lock().unwrap();
            if !pool.free.contains(&addr) {
                return true; // reused by another thread: nothing to check
            }
            // SAFETY: the page is never unmapped and the slot is free, held
            // by no one while we hold the lock.
            let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, pool.slot) };
            bytes.iter().all(|&x| x == 0)
        };
        assert!(freed_and_zero(&SMALL, addr));

        let mut big = Locked::new([0x5Au8; 600]).unwrap();
        big[599] = 1;
        let addr = big.ptr.as_ptr() as usize;
        drop(big);
        assert!(freed_and_zero(&LARGE, addr));
    }

    #[test]
    fn failed_init_returns_a_wiped_slot() {
        // SAFETY: the closure fails, so no value is claimed.
        let r = unsafe {
            Locked::<[u8; 32]>::init_with(|p| {
                (*p).fill(9);
                Err(Error::Decrypt)
            })
        };
        assert_eq!(r.err(), Some(Error::Decrypt));
        let k = Key32::zeroed().unwrap();
        assert_eq!(*k, [0u8; 32], "the reused slot was wiped");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn region_is_locked_and_not_dumpable() {
        let r = Region::new(PAGE).unwrap();
        assert!(r.locked);
        // VmLck in /proc/self/status counts locked memory; it must be non-zero.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmLck:")).unwrap();
        let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(kib >= 4, "{line}");
    }
}

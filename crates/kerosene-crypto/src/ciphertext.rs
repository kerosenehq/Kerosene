/// Bytes produced by this crate's encryption and nothing else.
///
/// Anyone can create an empty `Ciphertext`, but only `kerosene-crypto` can
/// append to one. Storage code accepts `&Ciphertext` for writes, so passing
/// plaintext to a write is a type error.
#[derive(Default)]
pub struct Ciphertext {
    buf: Vec<u8>,
}

impl Ciphertext {
    /// An empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty buffer with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// The ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Empties the buffer and keeps its allocation for reuse.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends `n` bytes that `fill` writes through the given pointer,
    /// without zero-filling them first.
    ///
    /// # Safety
    /// `fill` must write all `n` bytes at the pointer, or panic.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) unsafe fn append_with(&mut self, n: usize, fill: impl FnOnce(*mut u8)) {
        self.buf.reserve(n);
        fill(self.buf.spare_capacity_mut().as_mut_ptr().cast::<u8>());
        // SAFETY: capacity was reserved and `fill` initialised the n bytes.
        unsafe { self.buf.set_len(self.buf.len() + n) };
    }

    /// Grows by `n` zero bytes and returns the new tail for in-place writes.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn grow(&mut self, n: usize) -> &mut [u8] {
        let start = self.buf.len();
        self.buf.resize(start + n, 0);
        &mut self.buf[start..]
    }
}

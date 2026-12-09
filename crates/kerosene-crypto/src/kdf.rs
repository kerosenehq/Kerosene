use core::time::Duration;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use unicode_normalization::UnicodeNormalization;

use crate::secret::{Key32, SecretBuf};
use crate::{Error, Result};

/// Smallest memory cost `init` and `change-password` accept: 256 MiB.
pub const MIN_M_COST_KIB: u32 = 256 * 1024;
const MAX_M_COST_KIB: u32 = 4 * 1024 * 1024;
const MAX_T_COST: u32 = 64;
const MAX_P_COST: u32 = 16;
const MAX_PASSWORD_LEN: usize = 1024;

/// Argon2id cost parameters of a password slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// Parameters for a new password slot: at least 256 MiB plus the read bounds.
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        if m_cost_kib < MIN_M_COST_KIB {
            return Err(Error::KdfParams("memory cost below 256 MiB"));
        }
        Self::checked(m_cost_kib, t_cost, p_cost)
    }

    /// Parameters as a header or a client's memory holds them: the read
    /// bounds of FORMAT.md 4.1 only, no 256 MiB floor. New slots use
    /// [`new`](Self::new); a client applies the floor with
    /// [`crate::PublicParams::check_floor`].
    pub fn read(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        Self::checked(m_cost_kib, t_cost, p_cost)
    }

    /// The bounds a reader enforces on any header before running Argon2id
    /// (FORMAT.md 4.1). They cap the work a crafted header can demand.
    pub(crate) fn checked(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        if !(1..=MAX_P_COST).contains(&p_cost) {
            return Err(Error::KdfParams("parallelism out of range"));
        }
        if !(1..=MAX_T_COST).contains(&t_cost) {
            return Err(Error::KdfParams("time cost out of range"));
        }
        if m_cost_kib > MAX_M_COST_KIB || m_cost_kib < 8 * p_cost {
            return Err(Error::KdfParams("memory cost out of range"));
        }
        Ok(KdfParams {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    /// Memory cost in KiB.
    pub fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    /// Number of passes.
    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    /// Number of lanes.
    pub fn p_cost(&self) -> u32 {
        self.p_cost
    }

    /// Picks `t_cost` so one derivation at 256 MiB and one lane takes about
    /// `target` on this machine. `now` is a monotonic clock supplied by the
    /// caller (this crate does no I/O).
    ///
    /// Needs 256 MiB of lockable memory unless the lock policy is `BestEffort`.
    pub fn calibrate(target: Duration, mut now: impl FnMut() -> Duration) -> Result<Self> {
        let password = Password::new("kerosene calibration")?;
        let salt = [0u8; 16];
        let mut time = |params: KdfParams| -> Result<Duration> {
            let start = now();
            argon2id(&password, &salt, params)?;
            Ok(now().saturating_sub(start))
        };
        let one = time(Self::new(MIN_M_COST_KIB, 1, 1)?)?;
        if one >= target || one.is_zero() {
            return Self::new(MIN_M_COST_KIB, 1, 1);
        }
        let mut t = ((target.as_secs_f64() / one.as_secs_f64()).round() as u32).clamp(1, MAX_T_COST);
        let measured = time(Self::new(MIN_M_COST_KIB, t, 1)?)?;
        // One correction step: passes are close to linear in time.
        let ratio = target.as_secs_f64() / measured.as_secs_f64();
        if !(0.8..=1.25).contains(&ratio) {
            t = ((t as f64 * ratio).round() as u32).clamp(1, MAX_T_COST);
        }
        Self::new(MIN_M_COST_KIB, t, 1)
    }

    pub(crate) fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.m_cost_kib.to_be_bytes());
        out[4..8].copy_from_slice(&self.t_cost.to_be_bytes());
        out[8..12].copy_from_slice(&self.p_cost.to_be_bytes());
        out
    }
}

/// A vault password: Unicode NFC normalized, 1 to 1024 bytes, held in locked
/// memory. Has no `Debug`, `Display` or `Clone`.
pub struct Password(SecretBuf);

impl Password {
    /// Normalizes to NFC and copies into locked memory. The normalized bytes
    /// never touch unlocked heap memory.
    pub fn new(password: &str) -> Result<Self> {
        // NFC output can be longer than the input; reserve for the limit.
        let mut buf = SecretBuf::new(MAX_PASSWORD_LEN)?;
        let mut utf8 = [0u8; 4];
        for c in password.nfc() {
            let bytes = c.encode_utf8(&mut utf8).as_bytes();
            if buf.extend_from_slice(bytes).is_err() {
                utf8.fill(0);
                return Err(Error::PasswordLength);
            }
        }
        utf8.fill(0);
        if buf.is_empty() {
            return Err(Error::PasswordLength);
        }
        Ok(Password(buf))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Argon2id v0x13 with 32 bytes of output. The working memory is a locked
/// buffer, wiped on return.
pub(crate) fn argon2id(password: &Password, salt: &[u8; 16], params: KdfParams) -> Result<Key32> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| Error::KdfParams("rejected by argon2"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let blocks = argon.params().block_count();
    let mut memory = SecretBuf::new(blocks * Block::SIZE)?;
    memory.resize(blocks * Block::SIZE)?;
    let bytes = memory.as_mut_slice();
    // SAFETY: SecretBuf memory is page aligned (Block needs 64), zero-filled,
    // and exactly blocks * Block::SIZE long. Block is plain u64 words, valid
    // for any bit pattern.
    let blocks: &mut [Block] =
        unsafe { core::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<Block>(), blocks) };
    let mut out = Key32::zeroed()?;
    argon
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut out[..], blocks)
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfc_makes_composed_and_decomposed_equal() {
        let composed = Password::new("\u{011F}").unwrap(); // ğ
        let decomposed = Password::new("g\u{0306}").unwrap(); // g + combining breve
        assert_eq!(composed.as_bytes(), decomposed.as_bytes());
        assert_eq!(composed.as_bytes(), "\u{011F}".as_bytes());
    }

    #[test]
    fn password_length_limits() {
        assert_eq!(Password::new("").err(), Some(Error::PasswordLength));
        assert!(Password::new(&"a".repeat(1024)).is_ok());
        assert_eq!(
            Password::new(&"a".repeat(1025)).err(),
            Some(Error::PasswordLength)
        );
    }

    #[test]
    fn param_bounds() {
        assert!(KdfParams::new(MIN_M_COST_KIB - 1, 1, 1).is_err());
        assert!(KdfParams::new(MIN_M_COST_KIB, 1, 1).is_ok());
        assert!(KdfParams::checked(64, 0, 1).is_err());
        assert!(KdfParams::checked(64, 65, 1).is_err());
        assert!(KdfParams::checked(64, 1, 0).is_err());
        assert!(KdfParams::checked(64, 1, 17).is_err());
        assert!(KdfParams::checked(MAX_M_COST_KIB + 1, 1, 1).is_err());
        assert!(KdfParams::checked(15, 1, 2).is_err());
        assert!(KdfParams::checked(16, 1, 2).is_ok());
    }

    #[test]
    fn argon2id_rfc9106_shape() {
        // Same inputs give the same key; a different salt does not.
        let pw = Password::new("password").unwrap();
        let params = KdfParams::checked(64, 2, 1).unwrap();
        let a = argon2id(&pw, &[1; 16], params).unwrap();
        let b = argon2id(&pw, &[1; 16], params).unwrap();
        let c = argon2id(&pw, &[2; 16], params).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }
}

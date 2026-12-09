//! Reading passwords and recovery phrases into locked memory, from the
//! terminal (echo off) or from a file descriptor for scripts.

use std::io::{self, Write};
use std::os::fd::RawFd;

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{Password, RecoveryKey};
use zeroize::Zeroize;

const MAX_LINE: usize = 4096;

/// Reads one line from `fd` into locked memory, one byte at a time so that
/// nothing past the newline is consumed and no plaintext copy is made.
fn read_line(fd: RawFd) -> io::Result<SecretBuf> {
    let mut buf = SecretBuf::new(MAX_LINE).map_err(io::Error::other)?;
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: reading one byte into a live one-byte buffer.
        let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        match n {
            0 => break,
            1 if byte[0] == b'\n' => break,
            1 => {
                if buf.extend_from_slice(&byte).is_err() {
                    byte.zeroize();
                    return Err(io::Error::other("line too long"));
                }
            }
            _ => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
    byte.zeroize();
    if buf.as_slice().last() == Some(&b'\r') {
        let len = buf.len() - 1;
        buf.resize(len).map_err(io::Error::other)?;
    }
    Ok(buf)
}

/// Prompts on the controlling terminal with echo off.
fn prompt_tty(prompt: &str) -> io::Result<SecretBuf> {
    // SAFETY: open(2) with a valid C string.
    let fd = unsafe { libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::other("no terminal: use --password-fd"));
    }
    let guard = TtyGuard::new(fd)?;
    write_fd(fd, prompt.as_bytes());
    let line = read_line(fd);
    write_fd(fd, b"\n");
    drop(guard);
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    line
}

fn write_fd(fd: RawFd, bytes: &[u8]) {
    // SAFETY: writing from a live buffer. Short writes are fine for a prompt.
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

/// Turns terminal echo off and restores it on drop.
struct TtyGuard {
    fd: RawFd,
    saved: libc::termios,
}

impl TtyGuard {
    fn new(fd: RawFd) -> io::Result<Self> {
        // SAFETY: termios is plain data; tcgetattr fills it.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and pointer.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut quiet = saved;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        quiet.c_lflag |= libc::ICANON;
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TtyGuard { fd, saved })
    }
}

impl Drop for TtyGuard {
    fn drop(&mut self) {
        // SAFETY: restoring the settings read in `new`.
        unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved) };
    }
}

/// Where a secret comes from.
#[derive(Clone, Copy)]
pub enum Source {
    /// The terminal, with a prompt.
    Tty,
    /// A file descriptor, one line per secret.
    Fd(RawFd),
}

fn read(source: Source, prompt: &str) -> io::Result<SecretBuf> {
    match source {
        Source::Tty => prompt_tty(prompt),
        Source::Fd(fd) => read_line(fd),
    }
}

fn to_password(buf: &SecretBuf) -> anyhow_lite::Result<Password> {
    let text = std::str::from_utf8(buf.as_slice()).map_err(|_| "password is not valid UTF-8")?;
    Ok(Password::new(text)?)
}

/// Reads an existing password.
pub fn password(source: Source, prompt: &str) -> anyhow_lite::Result<Password> {
    to_password(&read(source, prompt)?)
}

/// Reads a new password. On a terminal: Enter alone generates a passphrase
/// of seven words (shown once, then typed back); a typed password is asked
/// twice, and a weak one (kerosene_crypto::estimate_bits) a third time.
/// From a file descriptor, the line is taken as it is.
pub fn new_password(source: Source) -> anyhow_lite::Result<Password> {
    let first = read(
        source,
        "New vault password (or press Enter for a generated passphrase): ",
    )?;
    let Source::Tty = source else {
        return to_password(&first);
    };
    if first.is_empty() {
        let phrase = kerosene_crypto::generate_passphrase(
            &mut rand_core::UnwrapErr(getrandom::SysRng),
            kerosene_crypto::PASSPHRASE_WORDS,
        )?;
        let text = std::str::from_utf8(phrase.as_slice()).map_err(|_| "passphrase")?;
        let mut shown = format!(
            "\nYour new password is this passphrase of {} words:\n\n    {text}\n\n\
             Write it down or keep it in a password manager. Kerosene cannot show it again.\n",
            kerosene_crypto::PASSPHRASE_WORDS
        );
        say(&shown);
        // SAFETY: overwriting the String's bytes with zeros keeps it valid UTF-8.
        unsafe { shown.as_bytes_mut() }.fill(0);
        let typed = read(source, "Type the passphrase to confirm: ")?;
        if typed.as_slice() != phrase.as_slice() {
            return Err("the passphrase was not typed back the same; nothing changed".into());
        }
        return to_password(&phrase);
    }
    let second = read(source, "Repeat the password: ")?;
    if first.as_slice() != second.as_slice() {
        return Err("the passwords do not match".into());
    }
    let text = std::str::from_utf8(first.as_slice()).map_err(|_| "password is not valid UTF-8")?;
    let bits = kerosene_crypto::estimate_bits(text);
    if bits < kerosene_crypto::WEAK_BITS {
        eprintln!(
            "\nThis password looks weak (about {bits} bits by a cautious estimate; {} or more is the aim).\n\
             Anyone who copies the vault can guess offline as long as they like. A generated\n\
             passphrase (press Enter at the first prompt) is far stronger.",
            kerosene_crypto::WEAK_BITS
        );
        let third = read(
            source,
            "To keep this weak password anyway, type it a third time: ",
        )?;
        if third.as_slice() != first.as_slice() {
            return Err("not confirmed; nothing changed".into());
        }
    }
    to_password(&first)
}

/// Reads the 24-word recovery phrase.
pub fn recovery(source: Source) -> anyhow_lite::Result<RecoveryKey> {
    let buf = read(source, "Recovery phrase (24 words): ")?;
    let text = std::str::from_utf8(buf.as_slice()).map_err(|_| "recovery phrase is not valid UTF-8")?;
    Ok(RecoveryKey::from_phrase(text)?)
}

/// Reads a single confirmation word from the controlling terminal (echo off)
/// into locked memory. Used after printing a newly rotated recovery phrase.
pub fn prompt_word(prompt: &str) -> io::Result<SecretBuf> {
    prompt_tty(prompt)
}

/// True if `fd` is a terminal.
pub fn is_tty(fd: RawFd) -> bool {
    // SAFETY: isatty only inspects the descriptor.
    unsafe { libc::isatty(fd) == 1 }
}

/// Prints to stdout and flushes.
pub fn say(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// A minimal boxed-error result for the binary.
pub mod anyhow_lite {
    /// Any error, for printing.
    pub type Error = Box<dyn std::error::Error + Send + Sync>;
    /// Result with [`Error`].
    pub type Result<T> = core::result::Result<T, Error>;
}

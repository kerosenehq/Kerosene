//! A streaming ZIP writer (stored entries, ZIP64 when needed), with no
//! I/O: every call returns the bytes to append, so a browser can build an
//! archive of decrypted files as it streams them out, never assembling it
//! in memory.
//!
//! Entries are stored, not compressed: photos and videos do not compress.
//! Each file's local header carries its size and sets bit 3; the CRC-32,
//! computed while streaming, follows in a data descriptor and is repeated in
//! the central directory. Names are UTF-8 (bit 11). Modification times go
//! in the DOS fields and in the extended timestamp field (UTC).

use crate::time::civil;
use crate::{Error, Result};

const LOCAL: u32 = 0x0403_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const END64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const FLAG_DESCRIPTOR: u16 = 1 << 3;
const FLAG_UTF8: u16 = 1 << 11;
const MAX32: u64 = 0xFFFF_FFFF;

struct Entry {
    name: Vec<u8>,
    dir: bool,
    crc: u32,
    size: u64,
    offset: u64,
    mtime: u32,
    zip64: bool,
}

struct Current {
    entry: Entry,
    crc: crc32fast::Hasher,
    seen: u64,
}

/// A ZIP archive being written: feed it, append what it returns.
pub struct ZipWriter {
    pos: u64,
    entries: Vec<Entry>,
    current: Option<Current>,
    force_zip64: bool,
}

fn dos_time(unix: u32) -> (u16, u16) {
    let (year, month, day, h, m, s) = civil(i64::from(unix) * 1000);
    if year < 1980 {
        return (0, (1 << 5) | 1); // 1980-01-01 00:00
    }
    let time = ((h << 11) | (m << 5) | (s / 2)) as u16;
    let date = (((year - 1980).min(127) << 9) as u32 | (month << 5) | day) as u16;
    (time, date)
}

fn le16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn le64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

impl Default for ZipWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipWriter {
    /// Starts an archive.
    pub fn new() -> Self {
        ZipWriter {
            pos: 0,
            entries: Vec::new(),
            current: None,
            force_zip64: false,
        }
    }

    /// Uses ZIP64 records even when not needed (tests).
    #[doc(hidden)]
    pub fn forcing_zip64(mut self) -> Self {
        self.force_zip64 = true;
        self
    }

    fn emit(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        self.pos += bytes.len() as u64;
        bytes
    }

    fn local_header(e: &Entry) -> Vec<u8> {
        let mut h = Vec::with_capacity(64 + e.name.len());
        let (time, date) = dos_time(e.mtime);
        le32(&mut h, LOCAL);
        le16(&mut h, if e.zip64 { 45 } else { 20 });
        le16(&mut h, FLAG_UTF8 | if e.dir { 0 } else { FLAG_DESCRIPTOR });
        le16(&mut h, 0); // stored
        le16(&mut h, time);
        le16(&mut h, date);
        le32(&mut h, 0); // CRC in the data descriptor
        let mut extra = Vec::new();
        if e.zip64 {
            le32(&mut h, MAX32 as u32);
            le32(&mut h, MAX32 as u32);
            le16(&mut extra, 0x0001);
            le16(&mut extra, 16);
            le64(&mut extra, e.size);
            le64(&mut extra, e.size);
        } else {
            le32(&mut h, e.size as u32);
            le32(&mut h, e.size as u32);
        }
        le16(&mut extra, 0x5455); // extended timestamp: mtime
        le16(&mut extra, 5);
        extra.push(1);
        le32(&mut extra, e.mtime);
        le16(&mut h, e.name.len() as u16);
        le16(&mut h, extra.len() as u16);
        h.extend_from_slice(&e.name);
        h.extend_from_slice(&extra);
        h
    }

    fn check_name(name: &str) -> Result<()> {
        if name.is_empty()
            || Self::stored_name(name).len() > 0xFFFF
            || name.starts_with('/')
            || name.split('/').any(|p| p == "..")
        {
            return Err(Error::Corrupt("zip entry name"));
        }
        Ok(())
    }

    /// The name as stored. Some Windows tools read a backslash as a folder
    /// separator, so it becomes the full-width one, which looks the same.
    fn stored_name(name: &str) -> Vec<u8> {
        name.replace('\\', "\u{ff3c}").into_bytes()
    }

    /// A folder entry. `name` ends with `/`. Returns the bytes to append.
    pub fn add_dir(&mut self, name: &str, mtime: u32) -> Result<Vec<u8>> {
        if self.current.is_some() || !name.ends_with('/') {
            return Err(Error::Corrupt("zip: folder entry out of place"));
        }
        Self::check_name(name)?;
        let e = Entry {
            name: Self::stored_name(name),
            dir: true,
            crc: 0,
            size: 0,
            offset: self.pos,
            mtime,
            zip64: self.force_zip64 || self.pos >= MAX32,
        };
        let h = Self::local_header(&e);
        self.entries.push(e);
        Ok(self.emit(h))
    }

    /// Starts a file of exactly `size` bytes. Returns the local header to
    /// append; then pass every data chunk through [`data`](Self::data).
    pub fn begin_file(&mut self, name: &str, size: u64, mtime: u32) -> Result<Vec<u8>> {
        if self.current.is_some() {
            return Err(Error::Corrupt("zip: previous file not ended"));
        }
        Self::check_name(name)?;
        let e = Entry {
            name: Self::stored_name(name),
            dir: false,
            crc: 0,
            size,
            offset: self.pos,
            mtime,
            zip64: self.force_zip64 || size >= MAX32 || self.pos >= MAX32,
        };
        let h = Self::local_header(&e);
        self.current = Some(Current {
            entry: e,
            crc: crc32fast::Hasher::new(),
            seen: 0,
        });
        Ok(self.emit(h))
    }

    /// Accounts for file bytes the caller appends unchanged.
    pub fn data(&mut self, chunk: &[u8]) -> Result<()> {
        let c = self
            .current
            .as_mut()
            .ok_or(Error::Corrupt("zip: no file started"))?;
        c.seen += chunk.len() as u64;
        if c.seen > c.entry.size {
            return Err(Error::Corrupt("zip: more data than declared"));
        }
        c.crc.update(chunk);
        self.pos += chunk.len() as u64;
        Ok(())
    }

    /// Ends the current file: returns the data descriptor to append.
    pub fn end_file(&mut self) -> Result<Vec<u8>> {
        let c = self
            .current
            .take()
            .ok_or(Error::Corrupt("zip: no file started"))?;
        if c.seen != c.entry.size {
            return Err(Error::Corrupt("zip: file changed size while archiving"));
        }
        let mut e = c.entry;
        e.crc = c.crc.finalize();
        let mut d = Vec::with_capacity(24);
        le32(&mut d, DESCRIPTOR);
        le32(&mut d, e.crc);
        if e.zip64 {
            le64(&mut d, e.size);
            le64(&mut d, e.size);
        } else {
            le32(&mut d, e.size as u32);
            le32(&mut d, e.size as u32);
        }
        self.entries.push(e);
        Ok(self.emit(d))
    }

    /// The central directory and end records: the archive's last bytes.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.current.is_some() {
            return Err(Error::Corrupt("zip: file not ended"));
        }
        let cd_start = self.pos;
        let mut out = Vec::new();
        for e in &self.entries {
            let (time, date) = dos_time(e.mtime);
            let big_size = e.zip64 && (e.size >= MAX32 || self.force_zip64);
            let big_offset = e.offset >= MAX32 || self.force_zip64;
            let mut z = Vec::new();
            if big_size {
                le64(&mut z, e.size);
                le64(&mut z, e.size);
            }
            if big_offset {
                le64(&mut z, e.offset);
            }
            let h = &mut out;
            le32(h, CENTRAL);
            le16(h, (3 << 8) | 45); // made by Unix, spec 4.5
            le16(h, if e.zip64 || big_offset { 45 } else { 20 });
            le16(h, FLAG_UTF8 | if e.dir { 0 } else { FLAG_DESCRIPTOR });
            le16(h, 0);
            le16(h, time);
            le16(h, date);
            le32(h, e.crc);
            let s = if big_size { MAX32 as u32 } else { e.size as u32 };
            le32(h, s);
            le32(h, s);
            le16(h, e.name.len() as u16);
            let mut extra = Vec::new();
            if !z.is_empty() {
                le16(&mut extra, 0x0001);
                le16(&mut extra, z.len() as u16);
                extra.extend_from_slice(&z);
            }
            le16(&mut extra, 0x5455);
            le16(&mut extra, 5);
            extra.push(1);
            le32(&mut extra, e.mtime);
            le16(h, extra.len() as u16);
            le16(h, 0); // comment
            le16(h, 0); // disk
            le16(h, 0); // internal attributes
            let mode: u32 = if e.dir { 0o040755 } else { 0o100644 };
            le32(h, (mode << 16) | if e.dir { 0x10 } else { 0 });
            le32(h, if big_offset { MAX32 as u32 } else { e.offset as u32 });
            h.extend_from_slice(&e.name);
            h.extend_from_slice(&extra);
        }
        let cd_size = out.len() as u64;
        let count = self.entries.len() as u64;
        let need64 = self.force_zip64 || count >= 0xFFFF || cd_start >= MAX32 || cd_size >= MAX32;
        let t = &mut out;
        if need64 {
            let end64 = cd_start + cd_size;
            le32(t, END64);
            le64(t, 44);
            le16(t, (3 << 8) | 45);
            le16(t, 45);
            le32(t, 0);
            le32(t, 0);
            le64(t, count);
            le64(t, count);
            le64(t, cd_size);
            le64(t, cd_start);
            le32(t, LOCATOR64);
            le32(t, 0);
            le64(t, end64);
            le32(t, 1);
        }
        le32(t, END);
        le16(t, 0);
        le16(t, 0);
        let c16 = if need64 { 0xFFFF } else { count as u16 };
        le16(t, c16);
        le16(t, c16);
        le32(t, if need64 { MAX32 as u32 } else { cd_size as u32 });
        le32(t, if need64 { MAX32 as u32 } else { cd_start as u32 });
        le16(t, 0);
        Ok(self.emit(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn sample(force64: bool) -> Vec<u8> {
        let mut z = ZipWriter::new();
        if force64 {
            z = z.forcing_zip64();
        }
        let mut out = z.add_dir("Fotoğraflar/", 1_700_000_000).unwrap();
        out.extend(
            z.begin_file("Fotoğraflar/çiçek.jpg", 70_000, 1_700_000_000)
                .unwrap(),
        );
        for piece in [vec![7u8; 30_000], vec![7u8; 40_000]] {
            z.data(&piece).unwrap();
            out.extend(piece);
        }
        out.extend(z.end_file().unwrap());
        out.extend(z.begin_file("empty.txt", 0, 0).unwrap());
        out.extend(z.end_file().unwrap());
        out.extend(z.begin_file("notes.txt", 5, 1_234_567_890).unwrap());
        z.data(b"hello").unwrap();
        out.extend(b"hello");
        out.extend(z.end_file().unwrap());
        out.extend(z.finish().unwrap());
        out
    }

    /// Python's zipfile (independent implementation) must read the archive,
    /// verify every CRC and return the original bytes and names.
    fn check_with_python(bytes: &[u8]) {
        let dir = std::env::temp_dir().join(format!("kerosene-zip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("t{}.zip", bytes.len()));
        std::fs::write(&path, bytes).unwrap();
        let script = r#"
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
assert z.testzip() is None
names = z.namelist()
assert names == ['Fotoğraflar/', 'Fotoğraflar/çiçek.jpg', 'empty.txt', 'notes.txt'], names
assert z.read('Fotoğraflar/çiçek.jpg') == bytes([7]) * 70000
assert z.read('notes.txt') == b'hello'
assert z.getinfo('notes.txt').date_time == (2009, 2, 13, 23, 31, 30)
assert z.getinfo('Fotoğraflar/').is_dir()
print('ok')
"#;
        let out = Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn readable_by_python_plain_and_zip64() {
        check_with_python(&sample(false));
        check_with_python(&sample(true));
    }

    #[test]
    fn misuse_is_refused() {
        let mut z = ZipWriter::new();
        z.begin_file("x", 10, 0).unwrap();
        z.data(b"short").unwrap();
        assert!(z.end_file().is_err(), "short file");
        let mut z = ZipWriter::new();
        z.begin_file("x", 3, 0).unwrap();
        assert!(z.data(b"long").is_err(), "long file");
        let mut z = ZipWriter::new();
        for bad in ["/abs", "../up", "a/../b", ""] {
            assert!(z.begin_file(bad, 0, 0).is_err(), "{bad}");
        }
    }

    #[test]
    fn backslashes_are_not_separators() {
        let mut z = ZipWriter::new();
        let h = z.begin_file("..\\..\\evil.jpg", 0, 0).unwrap();
        z.end_file().unwrap();
        let end = z.finish().unwrap();
        for bytes in [h, end] {
            assert!(!bytes.windows(3).any(|w| w == b"..\\"));
            let name = "..\u{ff3c}..\u{ff3c}evil.jpg".as_bytes();
            assert!(bytes.windows(name.len()).any(|w| w == name));
        }
    }

    #[test]
    fn dos_dates() {
        assert_eq!(dos_time(0), (0, 33));
        let (t, d) = dos_time(1_234_567_890);
        assert_eq!((t >> 11, (t >> 5) & 63, (t & 31) * 2), (23, 31, 30));
        assert_eq!(((d >> 9) + 1980, (d >> 5) & 15, d & 31), (2009, 2, 13));
    }
}

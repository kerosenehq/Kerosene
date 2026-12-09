//! E2EE metadata records: the body encoding and its field rules
//! (FORMAT.md 11.5). Sealing and opening live in `e2ee.rs`.
//!
//! The body is a CBOR map in a strict deterministic subset, padded with
//! zeros to a multiple of 256 bytes. Decoding rejects every other encoding,
//! so a valid body re-encodes to exactly the same bytes.

use crate::drop::{LogEntry, decode_log_entries, encode_log_entries};
use crate::secret::SecretBuf;
use crate::{Error, Result};

/// Bodies are padded to a multiple of this.
pub const BODY_STEP: usize = 256;
/// Largest body, padding included.
pub const MAX_BODY: usize = 4096;
const MAX_ENTRIES: u64 = 64;
/// Keys from here up are unknown to this version and kept verbatim (except
/// [`FAVORITE_KEY`]).
const FIRST_UNKNOWN_KEY: u64 = 32;
/// Key 31 is reserved and rejected (26 and 27 are kind 6 log pages, FORMAT.md
/// 16; 28 is kind 5 versions and 29 and 30 are kind 7 settings, FORMAT.md 15.4).
const FIRST_RESERVED_KEY: u64 = 31;
/// Key 32 holds the favorite timestamp on file records.
const FAVORITE_KEY: u64 = 32;

const MAX_TEXT: usize = 255;
const MAX_THUMBHASH: usize = 64;

fn bad(rule: &'static str) -> Error {
    Error::Malformed(rule)
}

/// A random 128-bit node identifier, chosen by the client that creates the
/// node. Not secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 16]);

impl NodeId {
    /// A new random ID.
    pub fn generate<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        NodeId(id)
    }

    /// Wraps raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        NodeId(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl core::fmt::Debug for NodeId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NodeId(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

/// What a node is (field 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// A folder.
    Folder = 1,
    /// A file.
    File = 2,
    /// A photo album (FORMAT.md 15): a name, no parent.
    Album = 3,
    /// One photo's place in an album (FORMAT.md 15): parent is the album,
    /// `target` the photo.
    AlbumItem = 4,
    /// A sealed device activity log page (FORMAT.md 16): holds up to 100 fixed
    /// 33-byte entries in keys 26 (`log_first`) and 27 (`log_entries`).
    LogPage = 6,
    /// An earlier content of a file (FORMAT.md 15.4): key 28 names the file; size,
    /// blob, created (when it was replaced), modified and mime describe it.
    Version = 5,
    /// The vault's settings, a singleton (FORMAT.md 15.4): keys 29 and 30 hold how many
    /// versions to keep and for how many days.
    Settings = 7,
}

/// Which root a parentless folder is (field 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The root of Files.
    Files = 1,
    /// The root of Photos.
    Photos = 2,
}

/// Photo or video (field 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    /// A still image.
    Photo = 1,
    /// A video.
    Video = 2,
}

/// The decoded fields of one record. Holds names and other user data, so it
/// implements neither `Debug` nor `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    /// 0: folder or file.
    pub kind: NodeKind,
    /// 1: set only on the two roots.
    pub role: Option<Role>,
    /// 2: the containing folder; `None` only on roots.
    pub parent: Option<NodeId>,
    /// 3: the NFC name; `None` only on roots.
    pub name: Option<String>,
    /// 4: exact plaintext size, files only.
    pub size: Option<u64>,
    /// 5: creation time, Unix milliseconds.
    pub created: i64,
    /// 6: modification time, Unix milliseconds.
    pub modified: i64,
    /// 7 and 8: when it was trashed and the node the user trashed.
    pub trashed: Option<(i64, NodeId)>,
    /// 9: the file's blob ID.
    pub blob: Option<[u8; 16]>,
    /// 10 and 11: thumbnail blob ID and plaintext size.
    pub thumb: Option<([u8; 16], u64)>,
    /// 12 and 13: preview blob ID and plaintext size.
    pub preview: Option<([u8; 16], u64)>,
    /// 14: photo or video.
    pub media: Option<MediaKind>,
    /// 15: capture time, Unix milliseconds.
    pub taken: Option<i64>,
    /// 16: width in pixels.
    pub width: Option<u64>,
    /// 17: height in pixels.
    pub height: Option<u64>,
    /// 18: duration in milliseconds.
    pub duration: Option<u64>,
    /// 19: camera make and model.
    pub camera: Option<String>,
    /// 20 and 21: latitude and longitude in units of 10^-7 degree.
    pub position: Option<(i64, i64)>,
    /// 22: ThumbHash placeholder.
    pub thumbhash: Option<Vec<u8>>,
    /// 23: MIME type.
    pub mime: Option<String>,
    /// 24: album items only: the photo or video this item puts in its album.
    pub target: Option<NodeId>,
    /// 25: albums only: the photo shown as the album's cover.
    pub cover: Option<NodeId>,
    /// 26: log pages only: sequence number of the first entry on this page (FORMAT.md 16).
    pub log_first: Option<u64>,
    /// 27: log pages only: 1 to 100 fixed 33-byte activity log entries (FORMAT.md 16).
    pub log_entries: Option<Vec<LogEntry>>,
    /// 32: files only: when it was marked a favorite, Unix milliseconds.
    pub favorite: Option<i64>,
    /// 28: versions only: the file this is an earlier content of.
    pub version_of: Option<NodeId>,
    /// 29: settings only: keep at least this many versions per file.
    pub keep_versions: Option<u64>,
    /// 30: settings only: keep every version younger than this many days.
    pub keep_days: Option<u64>,
    /// Keys 32 and up from a newer version, with their encoded values.
    unknown: Vec<(u64, Vec<u8>)>,
}

impl Record {
    /// A record with only the required fields of `kind` left to fill:
    /// `parent`, `name` (and for files `size` and `blob`) must still be set.
    pub fn new(kind: NodeKind, created: i64, modified: i64) -> Self {
        Record {
            kind,
            role: None,
            parent: None,
            name: None,
            size: None,
            created,
            modified,
            trashed: None,
            blob: None,
            thumb: None,
            preview: None,
            media: None,
            taken: None,
            width: None,
            height: None,
            duration: None,
            camera: None,
            position: None,
            thumbhash: None,
            mime: None,
            target: None,
            cover: None,
            log_first: None,
            log_entries: None,
            favorite: None,
            version_of: None,
            keep_versions: None,
            keep_days: None,
            unknown: Vec::new(),
        }
    }

    /// True when this node uses a live name tag (FORMAT.md 11.6): a folder
    /// or file with a parent and a name, not in the trash. Albums, album
    /// items and log pages always use the unnamed form.
    pub fn is_live_named(&self) -> bool {
        matches!(self.kind, NodeKind::Folder | NodeKind::File)
            && self.parent.is_some()
            && self.name.is_some()
            && self.trashed.is_none()
    }

    /// Checks every field rule of FORMAT.md 11.5, 15 and 16.
    pub fn validate(&self) -> Result<()> {
        let file = self.kind == NodeKind::File;
        let version = self.kind == NodeKind::Version;
        let log_page = self.kind == NodeKind::LogPage;
        if self.version_of.is_some() != version {
            return Err(bad("record: version_of is for versions, and they need one"));
        }
        if (self.keep_versions.is_some() || self.keep_days.is_some()) && self.kind != NodeKind::Settings {
            return Err(bad("record: keep_versions and keep_days are for settings only"));
        }
        for v in [self.keep_versions, self.keep_days].into_iter().flatten() {
            if v > i64::MAX as u64 {
                return Err(bad("record: integer out of range"));
            }
        }
        if self.target.is_some() != (self.kind == NodeKind::AlbumItem) {
            return Err(bad("record: target is for album items, and they need one"));
        }
        if self.cover.is_some() && self.kind != NodeKind::Album {
            return Err(bad("record: cover is for albums only"));
        }
        if self.favorite.is_some() && !file {
            return Err(bad("record: favorite is for files only"));
        }
        if (self.log_first.is_some() || self.log_entries.is_some()) && !log_page {
            return Err(bad("record: log fields are for log pages only"));
        }
        match self.kind {
            NodeKind::Version | NodeKind::Settings => {
                if self.role.is_some()
                    || self.parent.is_some()
                    || self.name.is_some()
                    || self.trashed.is_some()
                {
                    return Err(bad(
                        "record: versions and settings have no role, parent, name or trash fields",
                    ));
                }
            }
            NodeKind::LogPage => {
                if self.role.is_some()
                    || self.parent.is_some()
                    || self.name.is_some()
                    || self.trashed.is_some()
                {
                    return Err(bad(
                        "record: log pages have no role, parent, name or trash fields",
                    ));
                }
                let first = self.log_first.ok_or(bad("record: log_first missing"))?;
                if first > i64::MAX as u64 {
                    return Err(bad("record: integer out of range"));
                }
                let entries = self
                    .log_entries
                    .as_deref()
                    .ok_or(bad("record: log_entries missing"))?;
                if entries.is_empty() || entries.len() > crate::drop::MAX_LOG_PAGE_ENTRIES {
                    return Err(bad("record: log_entries count"));
                }
            }
            NodeKind::Album | NodeKind::AlbumItem => {
                if self.role.is_some() || self.trashed.is_some() {
                    return Err(bad("record: albums have no role or trash fields"));
                }
                if self.kind == NodeKind::Album {
                    if self.parent.is_some() {
                        return Err(bad("record: an album has no parent"));
                    }
                    check_name(self.name.as_deref().ok_or(bad("record: name missing"))?)?;
                } else {
                    if self.parent.is_none() {
                        return Err(bad("record: parent missing"));
                    }
                    if self.name.is_some() {
                        return Err(bad("record: an album item has no name"));
                    }
                }
            }
            _ if self.role.is_some() => {
                if file {
                    return Err(bad("record: a file cannot be a root"));
                }
                if self.parent.is_some() || self.name.is_some() || self.trashed.is_some() {
                    return Err(bad("record: a root has no parent, name or trash fields"));
                }
            }
            _ => {
                if self.parent.is_none() {
                    return Err(bad("record: parent missing"));
                }
                check_name(self.name.as_deref().ok_or(bad("record: name missing"))?)?;
            }
        }
        if file || version {
            if self.size.is_none() || self.blob.is_none() {
                return Err(bad("record: a file needs size and blob"));
            }
            if version
                && (self.thumb.is_some()
                    || self.preview.is_some()
                    || self.media.is_some()
                    || self.taken.is_some()
                    || self.width.is_some()
                    || self.height.is_some()
                    || self.duration.is_some()
                    || self.camera.is_some()
                    || self.position.is_some()
                    || self.thumbhash.is_some()
                    || self.favorite.is_some())
            {
                return Err(bad("record: a version has only size, blob, mime and times"));
            }
        } else if self.size.is_some()
            || self.blob.is_some()
            || self.thumb.is_some()
            || self.preview.is_some()
            || self.media.is_some()
            || self.taken.is_some()
            || self.width.is_some()
            || self.height.is_some()
            || self.duration.is_some()
            || self.camera.is_some()
            || self.position.is_some()
            || self.thumbhash.is_some()
            || self.mime.is_some()
        {
            return Err(bad("record: file fields on a node that is not a file"));
        }
        for text in [&self.camera, &self.mime].into_iter().flatten() {
            if text.is_empty() || text.len() > MAX_TEXT {
                return Err(bad("record: text field length"));
            }
        }
        if let Some(h) = &self.thumbhash
            && (h.is_empty() || h.len() > MAX_THUMBHASH)
        {
            return Err(bad("record: thumbhash length"));
        }
        if let Some((lat, lon)) = self.position
            && (!(-900_000_000..=900_000_000).contains(&lat)
                || !(-1_800_000_000..=1_800_000_000).contains(&lon))
        {
            return Err(bad("record: position out of range"));
        }
        for v in [self.size, self.width, self.height, self.duration]
            .into_iter()
            .chain([self.thumb.map(|t| t.1), self.preview.map(|p| p.1)])
            .flatten()
        {
            if v > i64::MAX as u64 {
                return Err(bad("record: integer out of range"));
            }
        }
        Ok(())
    }

    /// Encodes the body: the map, then zero padding to a multiple of 256.
    pub fn encode(&self) -> Result<SecretBuf> {
        self.validate()?;
        let mut w = Writer::new()?;
        let mut entries: Vec<(u64, Value<'_>)> = Vec::with_capacity(24);
        entries.push((0, Value::Uint(self.kind as u64)));
        if let Some(r) = self.role {
            entries.push((1, Value::Uint(r as u64)));
        }
        if let Some(p) = &self.parent {
            entries.push((2, Value::Bytes(&p.0)));
        }
        if let Some(n) = &self.name {
            entries.push((3, Value::Text(n)));
        }
        if let Some(s) = self.size {
            entries.push((4, Value::Uint(s)));
        }
        entries.push((5, Value::Int(self.created)));
        entries.push((6, Value::Int(self.modified)));
        if let Some((t, g)) = &self.trashed {
            entries.push((7, Value::Int(*t)));
            entries.push((8, Value::Bytes(&g.0)));
        }
        if let Some(b) = &self.blob {
            entries.push((9, Value::Bytes(b)));
        }
        if let Some((b, s)) = &self.thumb {
            entries.push((10, Value::Bytes(b)));
            entries.push((11, Value::Uint(*s)));
        }
        if let Some((b, s)) = &self.preview {
            entries.push((12, Value::Bytes(b)));
            entries.push((13, Value::Uint(*s)));
        }
        if let Some(m) = self.media {
            entries.push((14, Value::Uint(m as u64)));
        }
        if let Some(t) = self.taken {
            entries.push((15, Value::Int(t)));
        }
        for (k, v) in [(16, self.width), (17, self.height), (18, self.duration)] {
            if let Some(v) = v {
                entries.push((k, Value::Uint(v)));
            }
        }
        if let Some(c) = &self.camera {
            entries.push((19, Value::Text(c)));
        }
        if let Some((lat, lon)) = self.position {
            entries.push((20, Value::Int(lat)));
            entries.push((21, Value::Int(lon)));
        }
        if let Some(h) = &self.thumbhash {
            entries.push((22, Value::Bytes(h)));
        }
        if let Some(m) = &self.mime {
            entries.push((23, Value::Text(m)));
        }
        if let Some(t) = &self.target {
            entries.push((24, Value::Bytes(&t.0)));
        }
        if let Some(c) = &self.cover {
            entries.push((25, Value::Bytes(&c.0)));
        }
        let encoded_log = match &self.log_entries {
            Some(list) => Some(encode_log_entries(list)?),
            None => None,
        };
        if let Some(first) = self.log_first {
            entries.push((26, Value::Uint(first)));
        }
        if let Some(raw) = &encoded_log {
            entries.push((27, Value::Bytes(raw)));
        }
        if let Some(v) = &self.version_of {
            entries.push((28, Value::Bytes(&v.0)));
        }
        if let Some(n) = self.keep_versions {
            entries.push((29, Value::Uint(n)));
        }
        if let Some(n) = self.keep_days {
            entries.push((30, Value::Uint(n)));
        }
        if let Some(f) = self.favorite {
            entries.push((FAVORITE_KEY, Value::Int(f)));
        }
        for (k, raw) in &self.unknown {
            entries.push((*k, Value::Raw(raw)));
        }
        if entries.len() as u64 > MAX_ENTRIES {
            return Err(bad("record: too many fields"));
        }
        w.head(5, entries.len() as u64)?;
        for (k, v) in &entries {
            w.head(0, *k)?;
            match v {
                Value::Uint(n) => w.head(0, *n)?,
                Value::Int(n) if *n >= 0 => w.head(0, *n as u64)?,
                Value::Int(n) => w.head(1, !(*n as u64))?,
                Value::Bytes(b) => {
                    w.head(2, b.len() as u64)?;
                    w.put(b)?;
                }
                Value::Text(t) => {
                    w.head(3, t.len() as u64)?;
                    w.put(t.as_bytes())?;
                }
                Value::Raw(raw) => w.put(raw)?,
            }
        }
        w.finish()
    }

    /// Decodes and validates a body (FORMAT.md 11.5).
    pub fn decode(body: &[u8]) -> Result<Self> {
        if body.is_empty() || body.len() > MAX_BODY || !body.len().is_multiple_of(BODY_STEP) {
            return Err(bad("record: body length"));
        }
        let mut r = Reader { b: body, pos: 0 };
        let (major, count) = r.head()?;
        if major != 5 || count == 0 || count > MAX_ENTRIES {
            return Err(bad("record: not a map of 1 to 64 entries"));
        }
        let mut rec = Record::new(NodeKind::Folder, 0, 0);
        let (mut kind, mut created, mut modified) = (None, None, None);
        let (mut trashed, mut group) = (None, None);
        let (mut thumb, mut thumb_size, mut preview, mut preview_size) = (None, None, None, None);
        let (mut lat, mut lon) = (None, None);
        let mut last_key: Option<u64> = None;
        for _ in 0..count {
            let (major, key) = r.head()?;
            if major != 0 {
                return Err(bad("record: key is not an unsigned integer"));
            }
            if last_key.is_some_and(|l| key <= l) {
                return Err(bad("record: keys not strictly ascending"));
            }
            last_key = Some(key);
            if (FIRST_RESERVED_KEY..FIRST_UNKNOWN_KEY).contains(&key) {
                return Err(bad("record: reserved key"));
            }
            let start = r.pos;
            let v = r.value()?;
            match key {
                0 => {
                    kind = Some(match v.uint()? {
                        1 => NodeKind::Folder,
                        2 => NodeKind::File,
                        3 => NodeKind::Album,
                        4 => NodeKind::AlbumItem,
                        5 => NodeKind::Version,
                        6 => NodeKind::LogPage,
                        7 => NodeKind::Settings,
                        _ => return Err(bad("this vault requires a newer version of Kerosene")),
                    })
                }
                1 => {
                    rec.role = Some(match v.uint()? {
                        1 => Role::Files,
                        2 => Role::Photos,
                        _ => return Err(bad("record: role")),
                    })
                }
                2 => rec.parent = Some(NodeId(v.bytes16()?)),
                3 => rec.name = Some(v.text()?.to_owned()),
                4 => rec.size = Some(v.uint()?),
                5 => created = Some(v.int()?),
                6 => modified = Some(v.int()?),
                7 => trashed = Some(v.int()?),
                8 => group = Some(NodeId(v.bytes16()?)),
                9 => rec.blob = Some(v.bytes16()?),
                10 => thumb = Some(v.bytes16()?),
                11 => thumb_size = Some(v.uint()?),
                12 => preview = Some(v.bytes16()?),
                13 => preview_size = Some(v.uint()?),
                14 => {
                    rec.media = Some(match v.uint()? {
                        1 => MediaKind::Photo,
                        2 => MediaKind::Video,
                        _ => return Err(bad("record: media")),
                    })
                }
                15 => rec.taken = Some(v.int()?),
                16 => rec.width = Some(v.uint()?),
                17 => rec.height = Some(v.uint()?),
                18 => rec.duration = Some(v.uint()?),
                19 => rec.camera = Some(v.text()?.to_owned()),
                20 => lat = Some(v.int()?),
                21 => lon = Some(v.int()?),
                22 => rec.thumbhash = Some(v.bytes()?.to_vec()),
                23 => rec.mime = Some(v.text()?.to_owned()),
                24 => rec.target = Some(NodeId(v.bytes16()?)),
                25 => rec.cover = Some(NodeId(v.bytes16()?)),
                26 => rec.log_first = Some(v.uint()?),
                27 => rec.log_entries = Some(decode_log_entries(v.bytes()?)?),
                28 => rec.version_of = Some(NodeId(v.bytes16()?)),
                29 => rec.keep_versions = Some(v.uint()?),
                30 => rec.keep_days = Some(v.uint()?),
                FAVORITE_KEY => rec.favorite = Some(v.int()?),
                _ => rec.unknown.push((key, body[start..r.pos].to_vec())),
            }
        }
        if body[r.pos..].iter().any(|&b| b != 0) {
            return Err(bad("record: padding not zero"));
        }
        if r.pos.div_ceil(BODY_STEP).max(1) * BODY_STEP != body.len() {
            return Err(bad("record: more padding than needed"));
        }
        rec.kind = kind.ok_or(bad("record: kind missing"))?;
        rec.created = created.ok_or(bad("record: created missing"))?;
        rec.modified = modified.ok_or(bad("record: modified missing"))?;
        rec.trashed = pair(trashed, group, "record: trashed and trash_group go together")?;
        rec.thumb = pair(thumb, thumb_size, "record: thumb and thumb_size go together")?;
        rec.preview = pair(
            preview,
            preview_size,
            "record: preview and preview_size go together",
        )?;
        rec.position = pair(lat, lon, "record: lat and lon go together")?;
        rec.validate()?;
        Ok(rec)
    }
}

fn pair<A, B>(a: Option<A>, b: Option<B>, rule: &'static str) -> Result<Option<(A, B)>> {
    match (a, b) {
        (Some(a), Some(b)) => Ok(Some((a, b))),
        (None, None) => Ok(None),
        _ => Err(bad(rule)),
    }
}

/// The name rules of FORMAT.md 11.5 (field 3).
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_TEXT {
        return Err(bad("name: 1 to 255 bytes"));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(bad("name: contains '/' or NUL"));
    }
    if name == "." || name == ".." {
        return Err(bad("name: '.' and '..' are reserved"));
    }
    if !unicode_normalization::is_nfc(name) {
        return Err(bad("name: not NFC"));
    }
    Ok(())
}

pub(crate) enum Value<'a> {
    Uint(u64),
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Raw(&'a [u8]),
}

/// Writes CBOR heads in their shortest form into a locked buffer.
pub(crate) struct Writer {
    out: SecretBuf,
}

impl Writer {
    pub(crate) fn new() -> Result<Self> {
        Self::with_capacity(MAX_BODY)
    }

    pub(crate) fn with_capacity(cap: usize) -> Result<Self> {
        Ok(Writer {
            out: SecretBuf::new(cap)?,
        })
    }

    pub(crate) fn put(&mut self, b: &[u8]) -> Result<()> {
        self.out
            .extend_from_slice(b)
            .map_err(|_| bad("record: body larger than limit"))
    }

    pub(crate) fn head(&mut self, major: u8, n: u64) -> Result<()> {
        let m = major << 5;
        match n {
            0..=23 => self.put(&[m | n as u8]),
            24..=0xff => self.put(&[m | 24, n as u8]),
            0x100..=0xffff => {
                self.put(&[m | 25])?;
                self.put(&(n as u16).to_be_bytes())
            }
            0x1_0000..=0xffff_ffff => {
                self.put(&[m | 26])?;
                self.put(&(n as u32).to_be_bytes())
            }
            _ => {
                self.put(&[m | 27])?;
                self.put(&n.to_be_bytes())
            }
        }
    }

    pub(crate) fn encode_pairs(&mut self, pairs: &[(u64, Value<'_>)]) -> Result<()> {
        self.head(5, pairs.len() as u64)?;
        let mut last: Option<u64> = None;
        for (k, v) in pairs {
            if let Some(p) = last
                && *k <= p
            {
                return Err(bad("record: keys not strictly ascending"));
            }
            last = Some(*k);
            self.head(0, *k)?;
            match *v {
                Value::Uint(n) => self.head(0, n)?,
                Value::Int(n) if n >= 0 => self.head(0, n as u64)?,
                Value::Int(n) => self.head(1, (-1i128 - n as i128) as u64)?,
                Value::Bytes(b) => {
                    self.head(2, b.len() as u64)?;
                    self.put(b)?;
                }
                Value::Text(s) => {
                    self.head(3, s.len() as u64)?;
                    self.put(s.as_bytes())?;
                }
                Value::Raw(b) => self.put(b)?,
            }
        }
        Ok(())
    }

    pub(crate) fn into_raw(self) -> SecretBuf {
        self.out
    }

    fn finish(mut self) -> Result<SecretBuf> {
        let padded = self.out.len().div_ceil(BODY_STEP).max(1) * BODY_STEP;
        self.out
            .resize(padded)
            .map_err(|_| bad("record: body larger than 4096 bytes"))?;
        Ok(self.out)
    }
}

/// A decoded CBOR value of the allowed subset.
pub(crate) enum Decoded<'a> {
    Uint(u64),
    Neg(u64), // the value is -1 - n
    Bytes(&'a [u8]),
    Text(&'a str),
}

impl<'a> Decoded<'a> {
    pub(crate) fn uint(&self) -> Result<u64> {
        match *self {
            Decoded::Uint(n) => Ok(n),
            _ => Err(bad("record: expected an unsigned integer")),
        }
    }

    pub(crate) fn int(&self) -> Result<i64> {
        match *self {
            Decoded::Uint(n) => Ok(n as i64), // range checked when read
            Decoded::Neg(n) => Ok(-1 - n as i64),
            _ => Err(bad("record: expected an integer")),
        }
    }

    pub(crate) fn bytes(&self) -> Result<&'a [u8]> {
        match *self {
            Decoded::Bytes(b) => Ok(b),
            _ => Err(bad("record: expected a byte string")),
        }
    }

    pub(crate) fn bytes16(&self) -> Result<[u8; 16]> {
        self.bytes()?
            .try_into()
            .map_err(|_| bad("record: expected 16 bytes"))
    }

    pub(crate) fn bytes32(&self) -> Result<[u8; 32]> {
        self.bytes()?
            .try_into()
            .map_err(|_| bad("record: expected 32 bytes"))
    }

    pub(crate) fn text(&self) -> Result<&'a str> {
        match *self {
            Decoded::Text(t) => Ok(t),
            _ => Err(bad("record: expected a text string")),
        }
    }
}

pub(crate) struct Reader<'a> {
    pub(crate) b: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or(bad("record: truncated"))?;
        self.pos += 1;
        Ok(v)
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8]> {
        let n = usize::try_from(n).map_err(|_| bad("record: truncated"))?;
        if self.b.len() - self.pos < n {
            return Err(bad("record: truncated"));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// A head: major type and argument, which must be in shortest form.
    pub(crate) fn head(&mut self) -> Result<(u8, u64)> {
        let first = self.byte()?;
        let (major, ai) = (first >> 5, first & 0x1f);
        let n = match ai {
            0..=23 => ai as u64,
            24 => {
                let n = self.byte()? as u64;
                if n < 24 {
                    return Err(bad("record: not shortest form"));
                }
                n
            }
            25 => {
                let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as u64;
                if n <= 0xff {
                    return Err(bad("record: not shortest form"));
                }
                n
            }
            26 => {
                let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as u64;
                if n <= 0xffff {
                    return Err(bad("record: not shortest form"));
                }
                n
            }
            27 => {
                let n = u64::from_be_bytes(self.take(8)?.try_into().expect("8"));
                if n <= 0xffff_ffff {
                    return Err(bad("record: not shortest form"));
                }
                n
            }
            _ => return Err(bad("record: reserved or indefinite length")),
        };
        Ok((major, n))
    }

    pub(crate) fn value(&mut self) -> Result<Decoded<'a>> {
        let (major, n) = self.head()?;
        match major {
            0 | 1 if n > i64::MAX as u64 => Err(bad("record: integer out of range")),
            0 => Ok(Decoded::Uint(n)),
            1 => Ok(Decoded::Neg(n)),
            2 => Ok(Decoded::Bytes(self.take(n)?)),
            3 => core::str::from_utf8(self.take(n)?)
                .map(Decoded::Text)
                .map_err(|_| bad("record: text is not UTF-8")),
            _ => Err(bad("record: value type not allowed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> Record {
        let mut r = Record::new(NodeKind::File, 1_700_000_000_000, 1_700_000_000_500);
        r.parent = Some(NodeId([1; 16]));
        r.name = Some("çiçek.jpg".into());
        r.size = Some(123_456);
        r.blob = Some([2; 16]);
        r
    }

    fn photo() -> Record {
        let mut r = file();
        r.thumb = Some(([3; 16], 9000));
        r.preview = Some(([4; 16], 250_000));
        r.media = Some(MediaKind::Photo);
        r.taken = Some(-86_400_000);
        r.width = Some(4032);
        r.height = Some(3024);
        r.camera = Some("Test Phone".into());
        r.position = Some((410_082_000, 289_784_000));
        r.thumbhash = Some(vec![7; 25]);
        r.mime = Some("image/jpeg".into());
        r
    }

    #[test]
    fn round_trips_and_pads() {
        for r in [file(), photo()] {
            let body = r.encode().unwrap();
            assert_eq!(body.len(), 256, "a photo record fits the smallest size");
            let back = Record::decode(body.as_slice()).unwrap();
            assert!(back == r);
            assert_eq!(back.encode().unwrap().as_slice(), body.as_slice());
        }
        let mut long = file();
        long.name = Some("x".repeat(255));
        assert_eq!(long.encode().unwrap().len(), 512);
    }

    #[test]
    fn unknown_keys_survive() {
        let body = file().encode().unwrap();
        let mut b = body.as_slice().to_vec();
        // Append key 40 => text "hi" to the map: bump the count, insert the entry.
        let count = b[0] & 0x1f;
        b[0] = 0xa0 | (count + 1);
        let end = b.iter().rposition(|&x| x != 0).unwrap() + 1;
        b.splice(end..end, [0x18, 40, 0x62, b'h', b'i']);
        b.truncate(256);
        let r = Record::decode(&b).unwrap();
        assert_eq!(r.unknown, vec![(40, vec![0x62, b'h', b'i'])]);
        assert_eq!(r.encode().unwrap().as_slice(), &b[..]);
    }

    fn reject(b: &[u8], why: &str) {
        let mut body = b.to_vec();
        body.resize(body.len().div_ceil(256).max(1) * 256, 0);
        assert!(Record::decode(&body).is_err(), "{why} accepted");
    }

    #[test]
    fn rejects_non_canonical_and_bad_fields() {
        // {0: 1, 5: 0, 6: 0} is a minimal folder without parent: invalid (no parent).
        reject(
            &[0xa3, 0x00, 0x01, 0x05, 0x00, 0x06, 0x00],
            "folder without parent",
        );
        let root = [0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00];
        let mut ok = root.to_vec();
        ok.resize(256, 0);
        assert!(Record::decode(&ok).is_ok(), "a root");
        reject(
            &[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x18, 0x05, 0x06, 0x00],
            "non-shortest int",
        );
        reject(
            &[0xa4, 0x00, 0x01, 0x01, 0x01, 0x06, 0x00, 0x05, 0x00],
            "keys out of order",
        );
        reject(
            &[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x05, 0x00],
            "duplicate key",
        );
        reject(&[0xbf, 0x00, 0x01, 0xff], "indefinite map");
        reject(
            &[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0xf9, 0x00, 0x00, 0x06, 0x00],
            "float",
        );
        reject(
            &[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0xc1, 0x00, 0x06, 0x00],
            "tag",
        );
        reject(
            &[
                0xa5, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0x18, 0x18, 0x00,
            ],
            "reserved key 24 (target) on a root",
        );
        reject(
            &[0xa4, 0x00, 0x03, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00],
            "an album with a role",
        );
        reject(&[0xa4, 0x00, 0x05, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00], "kind 5");
        reject(
            &[
                0xa5, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0x18, 0x1a, 0x00,
            ],
            "reserved key 26",
        );
        reject(&[0xa3, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00], "modified missing");
        reject(&[0xa0], "empty map");
        reject(&[0x80], "array");
        let mut padded = ok.clone();
        padded[255] = 1;
        assert!(Record::decode(&padded).is_err(), "non-zero padding");
        let mut double = ok.clone();
        double.resize(512, 0);
        assert!(Record::decode(&double).is_err(), "extra padding step");
        assert!(Record::decode(&ok[..255]).is_err(), "not a multiple of 256");
    }

    #[test]
    fn field_rules() {
        let mut r = file();
        r.name = Some("e\u{301}.txt".into());
        assert!(r.encode().is_err(), "NFD name");
        let mut r = file();
        r.name = Some("a/b".into());
        assert!(r.encode().is_err());
        let mut r = file();
        r.blob = None;
        assert!(r.encode().is_err(), "file without blob");
        let mut r = Record::new(NodeKind::Folder, 0, 0);
        r.parent = Some(NodeId([1; 16]));
        r.name = Some("f".into());
        assert!(r.encode().is_ok());
        r.size = Some(1);
        assert!(r.encode().is_err(), "size on a folder");
        let mut r = photo();
        r.position = Some((900_000_001, 0));
        assert!(r.encode().is_err());
        let mut r = file();
        r.role = Some(Role::Files);
        assert!(r.encode().is_err(), "a file as root");
        let mut r = file();
        r.camera = Some(String::new());
        assert!(r.encode().is_err(), "empty camera");
    }

    fn album() -> Record {
        let mut r = Record::new(NodeKind::Album, 5, 6);
        r.name = Some("Yaz 2026".into());
        r.cover = Some(NodeId([9; 16]));
        r
    }

    fn album_item() -> Record {
        let mut r = Record::new(NodeKind::AlbumItem, 5, 5);
        r.parent = Some(NodeId([8; 16]));
        r.target = Some(NodeId([9; 16]));
        r
    }

    #[test]
    fn albums_and_favorites() {
        let mut fav = photo();
        fav.favorite = Some(1_800_000_000_000);
        for r in [album(), album_item(), fav] {
            let body = r.encode().unwrap();
            assert_eq!(body.len(), 256);
            let back = Record::decode(body.as_slice()).unwrap();
            assert!(back == r);
            assert!(!back.is_live_named() || back.kind == NodeKind::File);
        }
        assert!(!album().is_live_named(), "albums use the unnamed tag");

        let mut r = album();
        r.parent = Some(NodeId([1; 16]));
        assert!(r.encode().is_err(), "album with a parent");
        let mut r = album();
        r.name = None;
        assert!(r.encode().is_err(), "album without a name");
        let mut r = album();
        r.trashed = Some((1, NodeId([1; 16])));
        assert!(r.encode().is_err(), "trashed album");
        let mut r = album();
        r.size = Some(1);
        assert!(r.encode().is_err(), "file field on an album");
        let mut r = album_item();
        r.target = None;
        assert!(r.encode().is_err(), "item without target");
        let mut r = album_item();
        r.name = Some("x".into());
        assert!(r.encode().is_err(), "item with a name");
        let mut r = album_item();
        r.cover = Some(NodeId([1; 16]));
        assert!(r.encode().is_err(), "cover on an item");
        let mut r = file();
        r.target = Some(NodeId([1; 16]));
        assert!(r.encode().is_err(), "target on a file");
        let mut r = album();
        r.favorite = Some(1);
        assert!(r.encode().is_err(), "favorite on an album");
    }

    #[test]
    fn favorite_key_roundtrips_cleanly() {
        // Key 32 encodes the favorite timestamp and round-trips cleanly.
        let body = file().encode().unwrap();
        let mut b = body.as_slice().to_vec();
        let count = b[0] & 0x1f;
        b[0] = 0xa0 | (count + 1);
        let end = b.iter().rposition(|&x| x != 0).unwrap() + 1;
        b.splice(end..end, [0x18, 32, 0x05]);
        b.truncate(256);
        let r = Record::decode(&b).unwrap();
        assert_eq!(r.favorite, Some(5));
        assert!(r.unknown.is_empty());
        assert_eq!(r.encode().unwrap().as_slice(), &b[..]);
    }

    #[test]
    fn versions_and_settings() {
        let mut v = Record::new(NodeKind::Version, 1_800_000_000_000, 1_700_000_000_500);
        v.version_of = Some(NodeId([7; 16]));
        v.size = Some(99);
        v.blob = Some([8; 16]);
        v.mime = Some("text/plain".into());
        let body = v.encode().unwrap();
        let back = Record::decode(body.as_slice()).unwrap();
        assert!(back == v);
        assert!(!back.is_live_named());

        let mut bad_v = v.clone();
        bad_v.version_of = None;
        assert!(bad_v.encode().is_err(), "version without version_of");
        let mut bad_v = v.clone();
        bad_v.parent = Some(NodeId([1; 16]));
        assert!(bad_v.encode().is_err(), "version with a parent");
        let mut bad_v = v.clone();
        bad_v.thumb = Some(([3; 16], 10));
        assert!(bad_v.encode().is_err(), "version with a thumbnail");
        let mut bad_v = v.clone();
        bad_v.blob = None;
        assert!(bad_v.encode().is_err(), "version without a blob");
        let mut f = file();
        f.version_of = Some(NodeId([7; 16]));
        assert!(f.encode().is_err(), "version_of on a file");

        let mut st = Record::new(NodeKind::Settings, 0, 1);
        st.keep_versions = Some(10);
        st.keep_days = Some(30);
        let back = Record::decode(st.encode().unwrap().as_slice()).unwrap();
        assert!(back == st);
        let mut f = file();
        f.keep_days = Some(1);
        assert!(f.encode().is_err(), "keep_days on a file");
        let mut bad = st.clone();
        bad.name = Some("x".into());
        assert!(bad.encode().is_err(), "settings with a name");

        // Key 31 stays reserved: {0: 7, 5: 0, 6: 0, 31: 0}.
        reject(
            &[0xa4, 0x00, 0x07, 0x05, 0x00, 0x06, 0x00, 0x18, 0x1f, 0x00],
            "reserved key 31",
        );
    }
}

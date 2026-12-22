//! The client side of an E2EE vault: the folder tree, rebuilt from sealed
//! records, and every rule about it (FORMAT.md 11.5 to 11.7).
//!
//! [`Tree::load`] opens every record, checks each name tag and each blob
//! binding against its record, recomputes the state digest and compares it
//! and the counter with the sealed state, so a server that replays, drops,
//! adds or moves a record, or rolls the vault back, is refused.
//!
//! Changes go through an [`Edit`]: it applies the tree rules (roots fixed,
//! no cycles, Photos holds only photos and videos, names unique among live
//! siblings), then [`Edit::finish`] seals the changed records and the new
//! state into one [`Write`] for the server.
//!
//! Albums (FORMAT.md 15) live beside the tree, not in it: an album node has
//! no parent, and each photo in it is an album item whose parent is the
//! album and whose `target` is the photo. [`Tree::iter`] and
//! [`Tree::children`] show only folders and files.

use std::collections::{HashMap, HashSet};

use kerosene_crypto::{
    BlobId, LogEntry, NodeId, NodeKind, Record, Role, StateDigest, VaultKeys, VaultState, WrappedFileKey,
    blob_file_len, check_name,
};
use rand_core::CryptoRng;

/// Maximum log entries stored in a single kind-6 log page (FORMAT.md section 16.4).
pub const MAX_LOG_PAGE_ENTRIES: usize = 100;
/// Maximum number of log pages retained in the vault (~5,000 events).
pub const MAX_LOG_PAGES: usize = 50;
/// Versions kept per file when the vault has no settings record (FORMAT.md 15.4).
pub const DEFAULT_KEEP_VERSIONS: u64 = 10;
/// Days every version is kept when the vault has no settings record.
pub const DEFAULT_KEEP_DAYS: u64 = 30;
const DAY_MS: i64 = 86_400_000;

/// How long versions are kept (the kind 7 settings record, or the defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionSettings {
    /// Keep at least this many of the newest versions of each file.
    pub keep_versions: u64,
    /// Keep every version younger than this many days.
    pub keep_days: u64,
}

impl Default for VersionSettings {
    fn default() -> Self {
        VersionSettings {
            keep_versions: DEFAULT_KEEP_VERSIONS,
            keep_days: DEFAULT_KEEP_DAYS,
        }
    }
}

use crate::media::media_type;
use crate::model::{BlobRef, DerivativeRef, NodeWrite, Snapshot, Write};
use crate::{Error, Result, os_rng};

/// One node as the client sees it.
pub struct Entry {
    /// The opened record.
    pub record: Record,
    sealed: Vec<u8>,
    state_tag: [u8; 32],
    /// The file's blob.
    pub blob: Option<BlobRef>,
    /// Thumbnail and preview.
    pub derivatives: Vec<DerivativeRef>,
    /// Still waits for thumbnails.
    pub needs_media: bool,
}

impl Entry {
    /// True if not in the trash.
    pub fn is_live(&self) -> bool {
        self.record.trashed.is_none()
    }

    /// The name; empty for a root.
    pub fn name(&self) -> &str {
        self.record.name.as_deref().unwrap_or("")
    }

    /// True for a folder.
    pub fn is_folder(&self) -> bool {
        self.record.kind == NodeKind::Folder
    }

    /// True for a file.
    pub fn is_file(&self) -> bool {
        self.record.kind == NodeKind::File
    }

    /// True for a folder or a file: a node of the tree, not of an album.
    pub fn in_tree(&self) -> bool {
        matches!(self.record.kind, NodeKind::Folder | NodeKind::File)
    }
}

/// The vault's folder tree, checked against the sealed state.
pub struct Tree {
    seq: u64,
    digest: StateDigest,
    nodes: HashMap<NodeId, Entry>,
    /// Live, named nodes by (parent, name).
    names: HashMap<(NodeId, String), NodeId>,
    /// Every node by parent, live or not.
    children: HashMap<NodeId, HashSet<NodeId>>,
    files_root: Option<NodeId>,
    photos_root: Option<NodeId>,
    /// Every album.
    albums: HashSet<NodeId>,
    /// Album items by the photo they point at.
    items_by_target: HashMap<NodeId, HashSet<NodeId>>,
    /// Sealed device activity log pages (kind 6, FORMAT.md section 16.4).
    log_pages: HashSet<NodeId>,
    /// Versions (kind 5) by the file they belong to.
    versions: HashMap<NodeId, HashSet<NodeId>>,
    /// Settings records (kind 7); a valid vault has at most one.
    settings: HashSet<NodeId>,
}

fn tampered(what: &'static str) -> Error {
    Error::Tampered(what)
}

/// The record's blob and derivative IDs and sizes must be what the server
/// serves: otherwise one file's contents could show under another's name.
fn check_bindings(rec: &Record, row_blob: &Option<BlobRef>, derivs: &[DerivativeRef]) -> Result<()> {
    let len_ok =
        |len: u64, exact: u64| len == blob_file_len(exact, true) || len == blob_file_len(exact, false);
    match (&rec.blob, row_blob) {
        (Some(id), Some(b)) => {
            if id != b.id.as_bytes() {
                return Err(tampered("a file's blob does not match its record"));
            }
            if !len_ok(b.len, rec.size.unwrap_or(0)) {
                return Err(tampered("a blob's length does not match its record"));
            }
        }
        (None, None) => {}
        _ => return Err(tampered("a node's blob does not match its record")),
    }
    for (kind, want) in [(1u8, &rec.thumb), (2, &rec.preview)] {
        let have = derivs.iter().find(|d| d.kind == kind);
        match (want, have) {
            (Some((id, size)), Some(d)) => {
                if id != d.blob.id.as_bytes() || !len_ok(d.blob.len, *size) {
                    return Err(tampered("a thumbnail does not match its record"));
                }
            }
            (None, None) => {}
            _ => return Err(tampered("a thumbnail does not match its record")),
        }
    }
    if derivs.iter().any(|d| d.kind != 1 && d.kind != 2) {
        return Err(tampered("unknown derivative kind"));
    }
    Ok(())
}

/// Opens and checks one stored node: the record opens for this node ID,
/// the name tag and the blob bindings match it.
fn open_row(keys: &VaultKeys, row: crate::model::NodeRow) -> Result<(kerosene_crypto::NodeId, Entry)> {
    let record = keys
        .open_record(&row.id, &row.record)
        .map_err(|_| tampered("a record failed to open: it was changed or belongs to another node"))?;
    if keys.name_tag(&row.id, &record)? != row.name_tag {
        return Err(tampered("a name tag does not match its record"));
    }
    check_bindings(&record, &row.blob, &row.derivatives)?;
    let state_tag = keys.record_tag(&row.id, &row.record);
    Ok((
        row.id,
        Entry {
            record,
            sealed: row.record,
            state_tag,
            blob: row.blob,
            derivatives: row.derivatives,
            needs_media: row.needs_media,
        },
    ))
}

impl Tree {
    /// A tree with no nodes, for a vault being created.
    pub fn empty() -> Tree {
        Tree {
            seq: 0,
            digest: StateDigest::new(),
            nodes: HashMap::new(),
            names: HashMap::new(),
            children: HashMap::new(),
            files_root: None,
            photos_root: None,
            albums: HashSet::new(),
            items_by_target: HashMap::new(),
            log_pages: HashSet::new(),
            versions: HashMap::new(),
            settings: HashSet::new(),
        }
    }

    /// Rebuilds the tree from a full snapshot and checks it (FORMAT.md
    /// 11.5 to 11.7). `highest_seen` is the highest state counter this client
    /// has seen for the vault, if any.
    pub fn load(keys: &VaultKeys, snap: Snapshot, highest_seen: Option<u64>) -> Result<Tree> {
        let sealed_state = snap
            .state
            .as_deref()
            .ok_or(tampered("the vault has no state record"))?;
        let state = keys.open_state(sealed_state)?;
        if state.counter != snap.seq {
            return Err(Error::Crypto(kerosene_crypto::Error::StateMismatch));
        }
        let mut tree = Tree::empty();
        tree.seq = snap.seq;
        let mut digest = StateDigest::new();
        for row in snap.nodes {
            let (id, entry) = open_row(keys, row)?;
            digest.add(&entry.state_tag);
            tree.insert(id, entry);
        }
        state.check(&digest, highest_seen)?;
        tree.digest = digest;
        if tree.files_root.is_none() || tree.photos_root.is_none() {
            return Err(tampered("a root folder is missing"));
        }
        Ok(tree)
    }

    /// Takes in what changed since this tree's change number (a snapshot
    /// from `since = self.seq()`), checked as strictly as a full load: every
    /// changed record opens, its name tag and bindings match, and the digest,
    /// updated in place, matches the new sealed state, whose counter is the
    /// new change number and not below this one. On any failure the tree is
    /// unchanged.
    pub fn apply_delta(&mut self, keys: &VaultKeys, delta: Snapshot) -> Result<()> {
        if delta.seq < self.seq {
            return Err(Error::Crypto(kerosene_crypto::Error::Rollback));
        }
        let sealed_state = delta
            .state
            .as_deref()
            .ok_or(tampered("the vault has no state record"))?;
        let state = keys.open_state(sealed_state)?;
        if state.counter != delta.seq {
            return Err(Error::Crypto(kerosene_crypto::Error::StateMismatch));
        }
        let mut digest = self.digest;
        let mut entries = Vec::with_capacity(delta.nodes.len());
        for row in delta.nodes {
            let (id, entry) = open_row(keys, row)?;
            if let Some(old) = self.nodes.get(&id) {
                digest.remove(&old.state_tag)?;
            }
            digest.add(&entry.state_tag);
            entries.push((id, entry));
        }
        for id in &delta.deleted {
            if entries.iter().any(|(e, _)| e == id) {
                return Err(tampered("a node is both changed and deleted"));
            }
            if let Some(old) = self.nodes.get(id) {
                digest.remove(&old.state_tag)?;
            }
        }
        state.check(&digest, Some(self.seq))?;
        let roles_before = (self.files_root, self.photos_root);
        for id in &delta.deleted {
            self.remove(id);
        }
        for (id, entry) in entries {
            self.remove(&id);
            self.insert(id, entry);
        }
        if (self.files_root, self.photos_root) != roles_before
            || !self.files_root.is_some_and(|r| self.nodes.contains_key(&r))
            || !self.photos_root.is_some_and(|r| self.nodes.contains_key(&r))
        {
            return Err(tampered("a root folder changed"));
        }
        self.digest = digest;
        self.seq = delta.seq;
        Ok(())
    }

    fn insert(&mut self, id: NodeId, e: Entry) {
        if let Some(role) = e.record.role {
            match role {
                Role::Files => self.files_root = Some(id),
                Role::Photos => self.photos_root = Some(id),
            }
        }
        if let Some(p) = e.record.parent {
            self.children.entry(p).or_default().insert(id);
            if let (Some(name), true) = (&e.record.name, e.record.is_live_named()) {
                self.names.insert((p, name.clone()), id);
            }
        }
        match e.record.kind {
            NodeKind::Album => {
                self.albums.insert(id);
            }
            NodeKind::AlbumItem => {
                if let Some(t) = e.record.target {
                    self.items_by_target.entry(t).or_default().insert(id);
                }
            }
            NodeKind::LogPage => {
                self.log_pages.insert(id);
            }
            NodeKind::Version => {
                if let Some(f) = e.record.version_of {
                    self.versions.entry(f).or_default().insert(id);
                }
            }
            NodeKind::Settings => {
                self.settings.insert(id);
            }
            _ => {}
        }
        self.nodes.insert(id, e);
    }

    fn remove(&mut self, id: &NodeId) -> Option<Entry> {
        let e = self.nodes.remove(id)?;
        self.albums.remove(id);
        self.log_pages.remove(id);
        self.settings.remove(id);
        if let Some(f) = e.record.version_of
            && let Some(set) = self.versions.get_mut(&f)
        {
            set.remove(id);
            if set.is_empty() {
                self.versions.remove(&f);
            }
        }
        if let Some(t) = e.record.target
            && let Some(set) = self.items_by_target.get_mut(&t)
        {
            set.remove(id);
            if set.is_empty() {
                self.items_by_target.remove(&t);
            }
        }
        if let Some(p) = e.record.parent {
            if let Some(set) = self.children.get_mut(&p) {
                set.remove(id);
            }
            if let Some(name) = &e.record.name
                && self.names.get(&(p, name.clone())) == Some(id)
            {
                self.names.remove(&(p, name.clone()));
            }
        }
        Some(e)
    }

    /// The change number the tree reflects.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The 32-byte XOR state digest at [`seq`](Self::seq) (FORMAT.md 11.7).
    pub fn state_digest(&self) -> &[u8; 32] {
        self.digest.xor()
    }

    /// The root of Files.
    pub fn files_root(&self) -> NodeId {
        self.files_root.expect("a loaded tree has its roots")
    }

    /// The root of Photos.
    pub fn photos_root(&self) -> NodeId {
        self.photos_root.expect("a loaded tree has its roots")
    }

    /// A node.
    pub fn get(&self, id: &NodeId) -> Option<&Entry> {
        self.nodes.get(id)
    }

    /// Every folder and file (not albums or album items).
    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &Entry)> {
        self.nodes.iter().filter(|(_, e)| e.in_tree())
    }

    /// Every album, sorted by name.
    pub fn albums(&self) -> Vec<(NodeId, &Entry)> {
        let mut out: Vec<(NodeId, &Entry)> = self
            .albums
            .iter()
            .filter_map(|id| self.nodes.get(id).map(|e| (*id, e)))
            .collect();
        out.sort_by(|a, b| a.1.name().cmp(b.1.name()).then(a.0.cmp(&b.0)));
        out
    }

    /// The photos and videos in an album that are live in Photos, each once.
    /// Items pointing at anything else (a photo in the trash) are skipped.
    pub fn album_photos(&self, album: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .children
            .get(album)
            .into_iter()
            .flatten()
            .filter_map(|i| self.nodes.get(i).and_then(|e| e.record.target))
            .filter(|t| self.is_live_photo(t))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The albums a photo is in.
    pub fn albums_of(&self, photo: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .items_by_target
            .get(photo)
            .into_iter()
            .flatten()
            .filter_map(|i| self.nodes.get(i).and_then(|e| e.record.parent))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// True for a live file directly in the Photos root.
    pub fn is_live_photo(&self, id: &NodeId) -> bool {
        self.nodes.get(id).is_some_and(|e| {
            e.is_file() && e.is_live() && e.record.parent.is_some() && e.record.parent == self.photos_root
        })
    }

    /// The versions of `file`, newest first (by when they were replaced).
    /// Empty for a file in the trash: its versions are hidden with it.
    pub fn versions(&self, file: &NodeId) -> Vec<(NodeId, &Entry)> {
        if !self.nodes.get(file).is_some_and(|e| e.is_file() && e.is_live()) {
            return Vec::new();
        }
        let mut out: Vec<(NodeId, &Entry)> = self
            .versions
            .get(file)
            .into_iter()
            .flatten()
            .filter_map(|id| self.nodes.get(id).map(|e| (*id, e)))
            .collect();
        out.sort_by(|a, b| b.1.record.created.cmp(&a.1.record.created).then(b.0.cmp(&a.0)));
        out
    }

    /// Number of versions of every file, and their total plaintext size.
    pub fn version_space(&self) -> (u64, u64) {
        self.versions
            .values()
            .flatten()
            .filter_map(|id| self.nodes.get(id))
            .fold((0, 0), |(n, b), e| (n + 1, b + e.record.size.unwrap_or(0)))
    }

    /// How long versions are kept.
    pub fn version_settings(&self) -> VersionSettings {
        let d = VersionSettings::default();
        self.settings_id()
            .and_then(|id| self.nodes.get(&id))
            .map_or(d, |e| VersionSettings {
                keep_versions: e.record.keep_versions.unwrap_or(d.keep_versions),
                keep_days: e.record.keep_days.unwrap_or(d.keep_days),
            })
    }

    fn settings_id(&self) -> Option<NodeId> {
        self.settings.iter().min().copied()
    }

    /// Every log page, sorted oldest first by `log_first` (tie-broken by ID).
    pub fn log_pages(&self) -> Vec<(NodeId, u64, &[LogEntry])> {
        let mut out: Vec<(NodeId, u64, &[LogEntry])> = self
            .log_pages
            .iter()
            .filter_map(|id| {
                let r = &self.nodes.get(id)?.record;
                Some((*id, r.log_first?, r.log_entries.as_deref()?))
            })
            .collect();
        out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    /// All activity log entries in chronological order (oldest first), paired
    /// with their sequence number.
    pub fn log_entries(&self) -> Vec<(u64, LogEntry)> {
        let mut out = Vec::new();
        for (_, first, entries) in self.log_pages() {
            for (i, entry) in entries.iter().enumerate() {
                out.push((first.saturating_add(i as u64), *entry));
            }
        }
        out
    }

    /// Up to `limit` most recent activity log entries, newest first.
    pub fn log_entries_newest_first(&self, limit: usize) -> Vec<(u64, LogEntry)> {
        let mut out = self.log_entries();
        out.reverse();
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        out
    }

    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// True for a tree with no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Live children of a folder, sorted by name.
    pub fn children(&self, parent: &NodeId) -> Vec<(NodeId, &Entry)> {
        let mut out: Vec<(NodeId, &Entry)> = self
            .children
            .get(parent)
            .into_iter()
            .flatten()
            .filter_map(|id| self.nodes.get(id).map(|e| (*id, e)))
            .filter(|(_, e)| e.is_live() && e.in_tree())
            .collect();
        out.sort_by(|a, b| a.1.name().cmp(b.1.name()));
        out
    }

    /// The live child of `parent` called `name`.
    pub fn find_child(&self, parent: &NodeId, name: &str) -> Option<NodeId> {
        self.names.get(&(*parent, name.to_owned())).copied()
    }

    /// Resolves a `/`-separated path from the Files root.
    pub fn resolve(&self, path: &str) -> Result<NodeId> {
        let mut id = self.files_root();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if !self.nodes[&id].is_folder() {
                return Err(Error::WrongKind);
            }
            id = self.find_child(&id, part).ok_or(Error::NotFound)?;
        }
        Ok(id)
    }

    /// The names from its root down to `id`, for showing a path to the
    /// user. Empty for a root.
    pub fn path_of(&self, id: &NodeId) -> Vec<&str> {
        let mut names = Vec::new();
        let mut cur = self.nodes.get(id);
        let mut steps = 0;
        while let Some(e) = cur {
            let Some(p) = e.record.parent else { break };
            names.push(e.name());
            cur = self.nodes.get(&p);
            steps += 1;
            if steps > self.nodes.len() {
                break; // a cycle; verify reports it
            }
        }
        names.reverse();
        names
    }

    /// What the user trashed (each trash group's root), newest first.
    pub fn trash(&self) -> Vec<NodeId> {
        let mut out: Vec<(i64, NodeId)> = self
            .nodes
            .iter()
            .filter_map(|(id, e)| match e.record.trashed {
                Some((at, group)) if group == *id => Some((at, *id)),
                _ => None,
            })
            .collect();
        out.sort_by(|a, b| b.cmp(a));
        out.into_iter().map(|(_, id)| id).collect()
    }

    /// Every rule of the tree that a record set can break, checked
    /// together, as fixed descriptions (no names).
    pub fn rule_problems(&self) -> Vec<&'static str> {
        let mut problems = Vec::new();
        let roots = self.nodes.values().filter(|e| e.record.role.is_some()).count();
        if roots != 2 {
            problems.push("there must be exactly two roots");
        }
        let mut album_names = HashSet::new();
        for (id, e) in &self.nodes {
            match e.record.kind {
                NodeKind::Album => {
                    if !album_names.insert(e.name()) {
                        problems.push("two albums have the same name");
                    }
                    continue;
                }
                NodeKind::AlbumItem => {
                    if !e.record.parent.is_some_and(|p| self.albums.contains(&p)) {
                        problems.push("an album item's album does not exist");
                    }
                    if !e
                        .record
                        .target
                        .and_then(|t| self.nodes.get(&t))
                        .is_some_and(|t| t.is_file())
                    {
                        problems.push("an album item points at something that is not a file");
                    }
                    continue;
                }
                NodeKind::LogPage => {
                    continue;
                }
                NodeKind::Version => {
                    if !e
                        .record
                        .version_of
                        .and_then(|f| self.nodes.get(&f))
                        .is_some_and(|f| f.is_file())
                    {
                        problems.push("a version's file does not exist");
                    }
                    continue;
                }
                NodeKind::Settings => {
                    continue;
                }
                _ => {}
            }
            if let Some(p) = &e.record.parent {
                match self.nodes.get(p) {
                    None => problems.push("a node's parent does not exist"),
                    Some(pe) if !pe.is_folder() => problems.push("a node's parent is not a folder"),
                    Some(pe) if e.is_live() && !pe.is_live() => {
                        problems.push("a live node is inside the trash")
                    }
                    _ => {}
                }
                if Some(*p) == self.photos_root && (e.is_folder() || media_type(e.name()).is_none()) {
                    problems.push("Photos holds something that is not a photo or video");
                }
            }
            if let Some((_, group)) = &e.record.trashed {
                match self.nodes.get(group) {
                    Some(g) if g.record.trashed.is_some_and(|(_, gg)| gg == *group) => {}
                    _ => problems.push("a trashed node's trash group does not exist"),
                }
            }
            // Walk up: a cycle never reaches a root.
            let mut cur = *id;
            let mut steps = 0;
            while let Some(p) = self.nodes.get(&cur).and_then(|e| e.record.parent) {
                cur = p;
                steps += 1;
                if steps > self.nodes.len() {
                    problems.push("the folder tree has a cycle");
                    break;
                }
            }
        }
        if self.settings.len() > 1 {
            problems.push("the vault has more than one settings record");
        }
        problems.sort_unstable();
        problems.dedup();
        problems
    }

    /// Starts a change made at `now_ms` (Unix milliseconds): the time new
    /// nodes and trash entries record.
    pub fn edit(&self, now_ms: i64) -> Edit<'_> {
        Edit {
            now: now_ms,
            tree: self,
            changed: HashMap::new(),
            order: Vec::new(),
            deleted: HashSet::new(),
            names: HashMap::new(),
        }
    }

    /// Takes in a write the server accepted at change number `seq`.
    pub fn commit(&mut self, prepared: Prepared, seq: u64) -> Result<()> {
        if seq != prepared.write.base_seq + 1 || prepared.write.base_seq != self.seq {
            return Err(Error::Corrupt("the server accepted a write out of order"));
        }
        for id in &prepared.write.deletes {
            self.remove(id);
        }
        for (id, entry) in prepared.entries {
            self.remove(&id);
            self.insert(id, entry);
        }
        self.digest = prepared.digest;
        self.seq = seq;
        Ok(())
    }
}

/// A node's new state within an [`Edit`].
struct Change {
    record: Record,
    blob: Option<BlobRef>,
    derivatives: Vec<DerivativeRef>,
    needs_media: bool,
}

/// What a new file brings: its blob, already written and padded.
pub struct NewFile {
    /// Exact plaintext size.
    pub size: u64,
    /// Modification time, Unix milliseconds.
    pub modified_ms: i64,
    /// The blob ID.
    pub blob: BlobId,
    /// Its wrapped file key.
    pub key: WrappedFileKey,
    /// The blob is padded (FORMAT.md 11.8). Always true for new blobs.
    pub padded: bool,
}

/// What to do when a name is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnConflict {
    /// Refuse.
    Fail,
    /// Use `name (1).ext`, `name (2).ext`...
    Rename,
}

/// A set of changes on a [`Tree`], checked as they are made.
pub struct Edit<'t> {
    now: i64,
    tree: &'t Tree,
    changed: HashMap<NodeId, Change>,
    order: Vec<NodeId>,
    deleted: HashSet<NodeId>,
    /// Live names this edit gave out, by (parent, name).
    names: HashMap<(NodeId, String), NodeId>,
}

/// A sealed write and what the tree becomes once the server accepts it.
pub struct Prepared {
    /// The write to send.
    pub write: Write,
    entries: Vec<(NodeId, Entry)>,
    digest: StateDigest,
}

impl<'t> Edit<'t> {
    /// The tree this edit changes.
    pub fn tree(&self) -> &'t Tree {
        self.tree
    }

    /// True if nothing changed.
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.deleted.is_empty()
    }

    /// Number of nodes this edit changes or deletes.
    pub fn size(&self) -> usize {
        self.changed.len() + self.deleted.len()
    }

    /// A node's record as this edit sees it.
    pub fn record(&self, id: &NodeId) -> Option<&Record> {
        if self.deleted.contains(id) {
            return None;
        }
        match self.changed.get(id) {
            Some(c) => Some(&c.record),
            None => self.tree.nodes.get(id).map(|e| &e.record),
        }
    }

    fn live_record(&self, id: &NodeId) -> Result<&Record> {
        match self.record(id) {
            Some(r) if r.trashed.is_none() => Ok(r),
            _ => Err(Error::NotFound),
        }
    }

    fn is_root(&self, id: &NodeId) -> bool {
        Some(*id) == self.tree.files_root || Some(*id) == self.tree.photos_root
    }

    /// Refuses albums and album items in the folder and file operations.
    fn in_tree(&self, id: &NodeId) -> Result<()> {
        match self.record(id) {
            Some(r) if matches!(r.kind, NodeKind::Folder | NodeKind::File) => Ok(()),
            Some(_) => Err(Error::WrongKind),
            None => Err(Error::NotFound),
        }
    }

    /// The live child of `parent` called `name`, as this edit sees it.
    pub fn find_child(&self, parent: &NodeId, name: &str) -> Option<NodeId> {
        let key = (*parent, name.to_owned());
        let holds = |id: &NodeId| {
            self.record(id).is_some_and(|r| {
                r.trashed.is_none() && r.parent.as_ref() == Some(parent) && r.name.as_deref() == Some(name)
            })
        };
        if let Some(id) = self.names.get(&key)
            && holds(id)
        {
            return Some(*id);
        }
        self.tree.names.get(&key).copied().filter(holds)
    }

    /// `name`, or `name (1).ext`, `name (2).ext`... whichever is free.
    pub fn unique_name(&self, parent: &NodeId, name: &str) -> Result<String> {
        if self.find_child(parent, name).is_none() {
            return Ok(name.to_owned());
        }
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        for n in 1..10_000 {
            let candidate = format!("{stem} ({n}){ext}");
            if check_name(&candidate).is_ok() && self.find_child(parent, &candidate).is_none() {
                return Ok(candidate);
            }
        }
        Err(Error::InvalidName("too many items with this name"))
    }

    /// The Photos rules for a node about to live in `parent`, which must
    /// be a live folder: the Photos root holds only files, and only photos
    /// and videos.
    fn check_placement(&self, parent: &NodeId, kind: NodeKind, name: &str) -> Result<()> {
        let p = self.live_record(parent)?;
        if p.kind != NodeKind::Folder {
            return Err(Error::WrongKind);
        }
        if Some(*parent) == self.tree.photos_root {
            if kind == NodeKind::Folder {
                return Err(Error::Refused("Photos holds files only, no folders"));
            }
            if media_type(name).is_none() {
                return Err(Error::NotMedia);
            }
        }
        Ok(())
    }

    fn put(&mut self, id: NodeId, change: Change) {
        if let (Some(p), Some(n), None) = (&change.record.parent, &change.record.name, &change.record.trashed)
        {
            self.names.insert((*p, n.clone()), id);
        }
        if !self.changed.contains_key(&id) {
            self.order.push(id);
        }
        self.changed.insert(id, change);
    }

    fn change_of(&self, id: &NodeId) -> Result<Change> {
        if let Some(c) = self.changed.get(id) {
            return Ok(Change {
                record: c.record.clone(),
                blob: c.blob.clone(),
                derivatives: c.derivatives.clone(),
                needs_media: c.needs_media,
            });
        }
        if self.deleted.contains(id) {
            return Err(Error::NotFound);
        }
        let e = self.tree.nodes.get(id).ok_or(Error::NotFound)?;
        Ok(Change {
            record: e.record.clone(),
            blob: e.blob.clone(),
            derivatives: e.derivatives.clone(),
            needs_media: e.needs_media,
        })
    }

    /// Children of `parent` as this edit sees them, live or not.
    fn children_of(&self, parent: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .tree
            .children
            .get(parent)
            .into_iter()
            .flatten()
            .copied()
            .filter(|id| self.record(id).is_some_and(|r| r.parent.as_ref() == Some(parent)))
            .collect();
        for id in &self.order {
            if !out.contains(id)
                && self
                    .changed
                    .get(id)
                    .is_some_and(|c| c.record.parent.as_ref() == Some(parent))
            {
                out.push(*id);
            }
        }
        out
    }

    /// Creates the two roots of a new vault.
    pub fn create_roots(&mut self) -> Result<(NodeId, NodeId)> {
        if !self.tree.nodes.is_empty() || !self.changed.is_empty() {
            return Err(Error::Refused("the vault already has its roots"));
        }
        let mut rng = os_rng();
        let mut ids = [NodeId::generate(&mut rng), NodeId::generate(&mut rng)];
        for (id, role) in ids.iter_mut().zip([Role::Files, Role::Photos]) {
            let mut r = Record::new(NodeKind::Folder, 0, 0);
            r.role = Some(role);
            self.put(
                *id,
                Change {
                    record: r,
                    blob: None,
                    derivatives: Vec::new(),
                    needs_media: false,
                },
            );
        }
        Ok((ids[0], ids[1]))
    }

    /// Creates a folder.
    pub fn mkdir(&mut self, parent: &NodeId, name: &str) -> Result<NodeId> {
        check_name(name).map_err(|_| Error::InvalidName("not a valid name"))?;
        self.check_placement(parent, NodeKind::Folder, name)?;
        if self.find_child(parent, name).is_some() {
            return Err(Error::Refused("an item with this name already exists"));
        }
        let now = self.now;
        let mut r = Record::new(NodeKind::Folder, now, now);
        r.parent = Some(*parent);
        r.name = Some(name.to_owned());
        let id = NodeId::generate(&mut os_rng());
        self.put(
            id,
            Change {
                record: r,
                blob: None,
                derivatives: Vec::new(),
                needs_media: false,
            },
        );
        Ok(id)
    }

    /// The folder at `path` below the Files root, created as needed.
    pub fn mkdir_p(&mut self, path: &str) -> Result<NodeId> {
        let mut id = self.tree.files_root();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            id = match self.find_child(&id, part) {
                Some(c) if self.record(&c).is_some_and(|r| r.kind == NodeKind::Folder) => c,
                Some(_) => return Err(Error::WrongKind),
                None => self.mkdir(&id, part)?,
            };
        }
        Ok(id)
    }

    /// Adds a file whose blob is already written. Returns its ID and the
    /// name it got.
    pub fn add_file(
        &mut self,
        parent: &NodeId,
        name: &str,
        f: NewFile,
        on_conflict: OnConflict,
    ) -> Result<(NodeId, String)> {
        check_name(name).map_err(|_| Error::InvalidName("not a valid name"))?;
        self.check_placement(parent, NodeKind::File, name)?;
        let name = match on_conflict {
            OnConflict::Rename => self.unique_name(parent, name)?,
            OnConflict::Fail if self.find_child(parent, name).is_some() => {
                return Err(Error::Refused("an item with this name already exists"));
            }
            OnConflict::Fail => name.to_owned(),
        };
        let mut r = Record::new(NodeKind::File, self.now, f.modified_ms);
        r.parent = Some(*parent);
        r.name = Some(name.clone());
        r.size = Some(f.size);
        r.blob = Some(*f.blob.as_bytes());
        let id = NodeId::generate(&mut os_rng());
        self.put(
            id,
            Change {
                record: r,
                blob: Some(BlobRef {
                    id: f.blob,
                    key: f.key,
                    len: blob_file_len(f.size, f.padded),
                }),
                derivatives: Vec::new(),
                needs_media: media_type(&name).is_some(),
            },
        );
        Ok((id, name))
    }

    /// Renames a node. A live sibling with the same name is a conflict.
    pub fn rename(&mut self, id: &NodeId, name: &str) -> Result<()> {
        if self.is_root(id) {
            return Err(Error::Refused("a root folder cannot be renamed"));
        }
        self.in_tree(id)?;
        check_name(name).map_err(|_| Error::InvalidName("not a valid name"))?;
        let mut c = self.change_of(id)?;
        if c.record.trashed.is_some() {
            return Err(Error::NotFound);
        }
        if c.record.name.as_deref() == Some(name) {
            return Ok(());
        }
        let parent = c.record.parent.ok_or(Error::Corrupt("node without parent"))?;
        self.check_placement(&parent, c.record.kind, name)?;
        if self.find_child(&parent, name).is_some() {
            return Err(Error::Refused("an item with this name already exists"));
        }
        c.record.name = Some(name.to_owned());
        self.put(*id, c);
        Ok(())
    }

    /// True if `candidate` is `ancestor` or below it.
    fn is_within(&self, candidate: &NodeId, ancestor: &NodeId) -> bool {
        let mut cur = *candidate;
        for _ in 0..=self.tree.nodes.len() + self.changed.len() {
            if cur == *ancestor {
                return true;
            }
            match self.record(&cur).and_then(|r| r.parent) {
                Some(p) => cur = p,
                None => return false,
            }
        }
        true // a cycle: treat as inside, refuse
    }

    /// Moves nodes into folder `target`. Names that clash get " (1)" etc.
    /// A photo that leaves Photos leaves its albums too.
    pub fn move_to(&mut self, ids: &[NodeId], target: &NodeId) -> Result<()> {
        let photos = self.tree.photos_root;
        for id in ids {
            if self.is_root(id) {
                return Err(Error::Refused("a root folder cannot be moved"));
            }
            self.in_tree(id)?;
            let mut c = self.change_of(id)?;
            if c.record.trashed.is_some() {
                return Err(Error::NotFound);
            }
            if c.record.parent.as_ref() == Some(target) {
                continue;
            }
            let name = c.record.name.clone().unwrap_or_default();
            self.check_placement(target, c.record.kind, &name)?;
            if c.record.kind == NodeKind::Folder && self.is_within(target, id) {
                return Err(Error::Refused("a folder cannot be moved into itself"));
            }
            let leaves_photos = c.record.parent.is_some() && c.record.parent == photos;
            c.record.name = Some(self.unique_name(target, &name)?);
            c.record.parent = Some(*target);
            self.put(*id, c);
            if leaves_photos {
                for item in self.items_of_target(id) {
                    self.drop_node(&item);
                }
            }
        }
        Ok(())
    }

    /// Moves nodes, and everything live below them, to the trash.
    pub fn trash(&mut self, ids: &[NodeId]) -> Result<()> {
        let now = self.now;
        for id in ids {
            if self.is_root(id) {
                return Err(Error::Refused("a root folder cannot be trashed"));
            }
            self.in_tree(id)?;
            self.live_record(id)?;
            let mut stack = vec![*id];
            while let Some(n) = stack.pop() {
                let mut c = self.change_of(&n)?;
                if c.record.trashed.is_some() {
                    continue; // trashed earlier on its own: keeps its group
                }
                stack.extend(self.children_of(&n));
                c.record.trashed = Some((now, *id));
                self.put(n, c);
            }
        }
        Ok(())
    }

    fn group_members(&self, group: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .tree
            .nodes
            .keys()
            .chain(self.order.iter())
            .copied()
            .filter(|id| {
                self.record(id)
                    .is_some_and(|r| r.trashed.is_some_and(|(_, g)| g == *group))
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn trash_root(&self, id: &NodeId) -> Result<Record> {
        match self.record(id) {
            Some(r) if r.trashed.is_some_and(|(_, g)| g == *id) => Ok(r.clone()),
            _ => Err(Error::NotFound),
        }
    }

    /// Restores trashed items to their folder, or to the Files root if that
    /// folder is gone or in the trash. Names that clash get " (1)" etc.
    pub fn restore(&mut self, ids: &[NodeId]) -> Result<()> {
        for id in ids {
            let root = self.trash_root(id)?;
            let members = self.group_members(id);
            for m in &members {
                if m == id {
                    continue;
                }
                let mut c = self.change_of(m)?;
                c.record.trashed = None;
                self.put(*m, c);
            }
            let parent = match root.parent {
                Some(p) if self.record(&p).is_some_and(|r| r.trashed.is_none()) => p,
                _ => self.tree.files_root(),
            };
            let name = root.name.clone().unwrap_or_default();
            self.check_placement(&parent, root.kind, &name)?;
            let mut c = self.change_of(id)?;
            c.record.trashed = None;
            c.record.parent = Some(parent);
            c.record.name = Some(self.unique_name(&parent, &name)?);
            self.put(*id, c);
        }
        Ok(())
    }

    /// Deletes trashed items for good. Returns the plaintext bytes freed.
    pub fn purge(&mut self, ids: &[NodeId]) -> Result<u64> {
        let mut freed = 0;
        for id in ids {
            self.trash_root(id)?;
            let members = self.group_members(id);
            for m in &members {
                // Items trashed on their own earlier may sit below this
                // group: hang them on the Files root so nothing points at a
                // deleted folder.
                for child in self.children_of(m) {
                    if !members.contains(&child) {
                        let mut c = self.change_of(&child)?;
                        c.record.parent = Some(self.tree.files_root());
                        if c.record.trashed.is_none() {
                            let name = c.record.name.clone().unwrap_or_default();
                            c.record.name = Some(self.unique_name(&self.tree.files_root(), &name)?);
                        }
                        self.put(child, c);
                    }
                }
            }
            for m in members {
                freed += self.record(&m).and_then(|r| r.size).unwrap_or(0);
                for item in self.items_of_target(&m) {
                    self.drop_node(&item);
                }
                for (v, _) in self.version_ids(&m) {
                    freed += self.record(&v).and_then(|r| r.size).unwrap_or(0);
                    self.drop_node(&v);
                }
                self.drop_node(&m);
            }
        }
        Ok(freed)
    }

    /// Purges everything in the trash.
    pub fn empty_trash(&mut self) -> Result<u64> {
        let ids = self.tree.trash();
        self.purge(&ids)
    }

    /// Replaces a node's record fields with `f(record)`, keeping its place
    /// and name: for media details and thumbnails.
    pub fn update_record(&mut self, id: &NodeId, f: impl FnOnce(&mut Record)) -> Result<()> {
        self.in_tree(id)?;
        let mut c = self.change_of(id)?;
        let (parent, name, kind, trashed) = (
            c.record.parent,
            c.record.name.clone(),
            c.record.kind,
            c.record.trashed,
        );
        f(&mut c.record);
        if c.record.parent != parent
            || c.record.name != name
            || c.record.kind != kind
            || c.record.trashed != trashed
        {
            return Err(Error::Refused("update_record cannot move, rename or trash"));
        }
        c.record.validate()?;
        self.put(*id, c);
        Ok(())
    }

    /// Replaces a file's blob with a new padded blob carrying the same plaintext.
    /// The old blob is deleted when the write lands.
    pub fn replace_blob(&mut self, id: &NodeId, blob: BlobId, key: WrappedFileKey) -> Result<()> {
        let mut c = self.change_of(id)?;
        if c.record.kind != NodeKind::File {
            return Err(Error::WrongKind);
        }
        let size = c.record.size.unwrap_or(0);
        c.record.blob = Some(*blob.as_bytes());
        c.blob = Some(BlobRef {
            id: blob,
            key,
            len: blob_file_len(size, true),
        });
        self.put(*id, c);
        Ok(())
    }

    /// Replaces a file's content with a newly written blob, updating its size
    /// and modification time and clearing any stale thumbnails.
    ///
    /// The old content becomes a version (FORMAT.md 15.4) in the same write,
    /// and versions past the retention rules are pruned.
    pub fn replace_file_content(&mut self, id: &NodeId, f: NewFile) -> Result<()> {
        let mut c = self.change_of(id)?;
        if c.record.kind != NodeKind::File || c.record.trashed.is_some() {
            return Err(Error::WrongKind);
        }
        self.keep_as_version(id, &c)?;
        c.record.size = Some(f.size);
        c.record.modified = f.modified_ms;
        c.record.blob = Some(*f.blob.as_bytes());
        c.record.thumb = None;
        c.record.preview = None;
        c.record.thumbhash = None;
        c.blob = Some(BlobRef {
            id: f.blob,
            key: f.key,
            len: blob_file_len(f.size, f.padded),
        });
        c.derivatives.clear();
        c.needs_media = c.record.name.as_deref().is_some_and(|n| media_type(n).is_some());
        c.record.validate()?;
        self.put(*id, c);
        self.prune_versions_of(id)?;
        Ok(())
    }

    /// A new version node holding `file`'s current content (`c`), replaced now.
    fn keep_as_version(&mut self, file: &NodeId, c: &Change) -> Result<NodeId> {
        let blob = c.blob.clone().ok_or(Error::Corrupt("a file without a blob"))?;
        let mut v = Record::new(NodeKind::Version, self.now, c.record.modified);
        v.version_of = Some(*file);
        v.size = c.record.size;
        v.blob = c.record.blob;
        v.mime = c.record.mime.clone();
        v.validate()?;
        let vid = NodeId::generate(&mut os_rng());
        self.put(
            vid,
            Change {
                record: v,
                blob: Some(blob),
                derivatives: Vec::new(),
                needs_media: false,
            },
        );
        Ok(vid)
    }

    /// The versions of `file` as this edit sees them, newest first.
    fn version_ids(&self, file: &NodeId) -> Vec<(NodeId, i64)> {
        let mut out: Vec<(NodeId, i64)> = self
            .tree
            .versions
            .get(file)
            .into_iter()
            .flatten()
            .chain(self.order.iter())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|v| {
                let r = self.record(&v)?;
                (r.kind == NodeKind::Version && r.version_of.as_ref() == Some(file)).then_some((v, r.created))
            })
            .collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
        out
    }

    /// The settings as this edit sees them.
    fn settings_now(&self) -> VersionSettings {
        let d = VersionSettings::default();
        let id = self
            .tree
            .settings
            .iter()
            .chain(self.order.iter())
            .copied()
            .filter(|id| self.record(id).is_some_and(|r| r.kind == NodeKind::Settings))
            .min();
        id.and_then(|id| self.record(&id)).map_or(d, |r| VersionSettings {
            keep_versions: r.keep_versions.unwrap_or(d.keep_versions),
            keep_days: r.keep_days.unwrap_or(d.keep_days),
        })
    }

    /// Deletes the versions of `file` the retention rules no longer keep: a
    /// version stays while it is among the newest `keep_versions` or younger
    /// than `keep_days`. Returns how many went.
    pub fn prune_versions_of(&mut self, file: &NodeId) -> Result<usize> {
        let s = self.settings_now();
        let min_age = (s.keep_days as i64).saturating_mul(DAY_MS);
        let mut pruned = 0;
        for (i, (v, created)) in self.version_ids(file).into_iter().enumerate() {
            let young = self.now.saturating_sub(created) < min_age;
            if (i as u64) < s.keep_versions || young {
                continue;
            }
            self.drop_node(&v);
            pruned += 1;
        }
        Ok(pruned)
    }

    /// Runs [`Edit::prune_versions_of`] over every file with versions.
    pub fn prune_versions(&mut self) -> Result<usize> {
        let files: Vec<NodeId> = self.tree.versions.keys().copied().collect();
        let mut n = 0;
        for f in files {
            n += self.prune_versions_of(&f)?;
        }
        Ok(n)
    }

    /// Makes `version` the file's content again. The current content becomes
    /// a version first, so a restore can be undone.
    pub fn restore_version(&mut self, version: &NodeId) -> Result<NodeId> {
        let v = self.change_of(version)?;
        if v.record.kind != NodeKind::Version {
            return Err(Error::WrongKind);
        }
        let file = v
            .record
            .version_of
            .ok_or(Error::Corrupt("a version without its file"))?;
        let mut c = self.change_of(&file)?;
        if c.record.kind != NodeKind::File || c.record.trashed.is_some() {
            return Err(Error::NotFound);
        }
        self.keep_as_version(&file, &c)?;
        c.record.size = v.record.size;
        c.record.modified = v.record.modified;
        c.record.blob = v.record.blob;
        if v.record.mime.is_some() {
            c.record.mime = v.record.mime.clone();
        }
        c.record.thumb = None;
        c.record.preview = None;
        c.record.thumbhash = None;
        c.blob = v.blob.clone();
        c.derivatives.clear();
        c.needs_media = c.record.name.as_deref().is_some_and(|n| media_type(n).is_some());
        c.record.validate()?;
        self.put(file, c);
        self.drop_node(version);
        self.prune_versions_of(&file)?;
        Ok(file)
    }

    /// Deletes one version for good. Returns the plaintext bytes freed.
    pub fn delete_version(&mut self, version: &NodeId) -> Result<u64> {
        let r = self.record(version).ok_or(Error::NotFound)?;
        if r.kind != NodeKind::Version {
            return Err(Error::WrongKind);
        }
        let size = r.size.unwrap_or(0);
        self.drop_node(version);
        Ok(size)
    }

    /// Sets how long versions are kept (the kind 7 singleton) and prunes
    /// what the new rules no longer keep.
    pub fn set_version_settings(&mut self, s: VersionSettings) -> Result<usize> {
        if s.keep_versions > 10_000 || s.keep_days > 36_500 {
            return Err(Error::Refused("version limits out of range"));
        }
        let existing = self
            .tree
            .settings
            .iter()
            .chain(self.order.iter())
            .copied()
            .filter(|id| self.record(id).is_some_and(|r| r.kind == NodeKind::Settings))
            .min();
        match existing {
            Some(id) => {
                let mut c = self.change_of(&id)?;
                c.record.keep_versions = Some(s.keep_versions);
                c.record.keep_days = Some(s.keep_days);
                c.record.modified = self.now;
                c.record.validate()?;
                self.put(id, c);
            }
            None => {
                let mut r = Record::new(NodeKind::Settings, self.now, self.now);
                r.keep_versions = Some(s.keep_versions);
                r.keep_days = Some(s.keep_days);
                r.validate()?;
                self.put(
                    NodeId::generate(&mut os_rng()),
                    Change {
                        record: r,
                        blob: None,
                        derivatives: Vec::new(),
                        needs_media: false,
                    },
                );
            }
        }
        self.prune_versions()
    }

    /// Attaches what a client made for a file's media: record fields,
    /// thumbnail and preview blobs (already uploaded, padded), and whether
    /// it still waits for media. Replaced derivative blobs are deleted by
    /// the server when the write lands.
    pub fn set_media(&mut self, id: &NodeId, m: &crate::media::MediaUpdate) -> Result<()> {
        let mut c = self.change_of(id)?;
        if c.record.kind != NodeKind::File {
            return Err(Error::WrongKind);
        }
        let i = &m.info;
        let r = &mut c.record;
        if i.kind.is_some() {
            r.media = i.kind;
        }
        r.taken = i.taken.or(r.taken).or(i.taken_fallback);
        r.width = i.width.filter(|w| *w > 0).or(r.width);
        r.height = i.height.filter(|h| *h > 0).or(r.height);
        r.duration = i.duration.or(r.duration);
        if let Some(cam) = i.camera.as_ref().filter(|s| !s.is_empty()) {
            r.camera = Some(cam.clone());
        }
        r.position = i.position.or(r.position);
        if let Some(h) = i.thumbhash.as_ref().filter(|h| !h.is_empty()) {
            r.thumbhash = Some(h.clone());
        }
        for d in &m.derivatives {
            let kind = d.kind as u8;
            let field = (*d.blob.as_bytes(), d.size);
            match d.kind {
                crate::media::Derivative::Thumb => r.thumb = Some(field),
                crate::media::Derivative::Preview => r.preview = Some(field),
            }
            c.derivatives.retain(|x| x.kind != kind);
            c.derivatives.push(DerivativeRef {
                kind,
                blob: BlobRef {
                    id: d.blob,
                    key: d.key.clone(),
                    len: blob_file_len(d.size, true),
                },
            });
        }
        c.derivatives.sort_by_key(|d| d.kind);
        c.needs_media = !m.done;
        c.record.validate()?;
        self.put(*id, c);
        Ok(())
    }

    // ---- albums (FORMAT.md 15)

    /// Deletes a node in this edit: a new one is forgotten, a stored one is
    /// deleted when the write lands.
    fn drop_node(&mut self, id: &NodeId) {
        self.changed.remove(id);
        self.order.retain(|o| o != id);
        if self.tree.nodes.contains_key(id) {
            self.deleted.insert(*id);
        }
    }

    /// Album items pointing at `target`, as this edit sees them.
    fn items_of_target(&self, target: &NodeId) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = self
            .tree
            .items_by_target
            .get(target)
            .into_iter()
            .flatten()
            .chain(self.order.iter())
            .copied()
            .filter(|i| {
                self.record(i)
                    .is_some_and(|r| r.kind == NodeKind::AlbumItem && r.target.as_ref() == Some(target))
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Album items of `album` with their targets, as this edit sees them.
    fn items_of_album(&self, album: &NodeId) -> Vec<(NodeId, NodeId)> {
        self.children_of(album)
            .into_iter()
            .filter_map(|i| {
                let r = self.record(&i)?;
                (r.kind == NodeKind::AlbumItem).then_some((i, r.target?))
            })
            .collect()
    }

    fn album_change(&self, album: &NodeId) -> Result<Change> {
        let c = self.change_of(album)?;
        if c.record.kind != NodeKind::Album {
            return Err(Error::WrongKind);
        }
        Ok(c)
    }

    /// The album called `name`, as this edit sees it.
    pub fn find_album(&self, name: &str) -> Option<NodeId> {
        self.tree
            .albums
            .iter()
            .chain(self.order.iter())
            .copied()
            .find(|id| {
                self.record(id)
                    .is_some_and(|r| r.kind == NodeKind::Album && r.name.as_deref() == Some(name))
            })
    }

    /// True for a live photo or video directly in Photos, as this edit sees it.
    fn is_live_photo(&self, id: &NodeId) -> bool {
        self.record(id).is_some_and(|r| {
            r.kind == NodeKind::File
                && r.trashed.is_none()
                && r.parent.is_some()
                && r.parent == self.tree.photos_root
        })
    }

    /// Creates an empty album. Album names are unique.
    pub fn create_album(&mut self, name: &str) -> Result<NodeId> {
        check_name(name).map_err(|_| Error::InvalidName("not a valid name"))?;
        if self.find_album(name).is_some() {
            return Err(Error::Refused("an album with this name already exists"));
        }
        let mut r = Record::new(NodeKind::Album, self.now, self.now);
        r.name = Some(name.to_owned());
        let id = NodeId::generate(&mut os_rng());
        self.put(
            id,
            Change {
                record: r,
                blob: None,
                derivatives: Vec::new(),
                needs_media: false,
            },
        );
        Ok(id)
    }

    /// Renames an album.
    pub fn rename_album(&mut self, album: &NodeId, name: &str) -> Result<()> {
        check_name(name).map_err(|_| Error::InvalidName("not a valid name"))?;
        let mut c = self.album_change(album)?;
        if c.record.name.as_deref() == Some(name) {
            return Ok(());
        }
        if self.find_album(name).is_some() {
            return Err(Error::Refused("an album with this name already exists"));
        }
        c.record.name = Some(name.to_owned());
        c.record.modified = self.now;
        self.put(*album, c);
        Ok(())
    }

    /// Deletes an album and its items. The photos stay in Photos.
    pub fn delete_album(&mut self, album: &NodeId) -> Result<()> {
        self.album_change(album)?;
        for (item, _) in self.items_of_album(album) {
            self.drop_node(&item);
        }
        self.drop_node(album);
        Ok(())
    }

    /// Adds photos to an album. Photos already in it are skipped; anything
    /// that is not a live photo or video in Photos is refused. Returns how
    /// many were added.
    pub fn album_add(&mut self, album: &NodeId, photos: &[NodeId]) -> Result<usize> {
        let mut c = self.album_change(album)?;
        let mut have: HashSet<NodeId> = self.items_of_album(album).into_iter().map(|(_, t)| t).collect();
        let mut rng = os_rng();
        let mut added = 0;
        for p in photos {
            if !self.is_live_photo(p) {
                return Err(Error::Refused(
                    "only photos and videos in Photos can go in an album",
                ));
            }
            if !have.insert(*p) {
                continue;
            }
            let mut r = Record::new(NodeKind::AlbumItem, self.now, self.now);
            r.parent = Some(*album);
            r.target = Some(*p);
            self.put(
                NodeId::generate(&mut rng),
                Change {
                    record: r,
                    blob: None,
                    derivatives: Vec::new(),
                    needs_media: false,
                },
            );
            added += 1;
        }
        if added > 0 {
            c.record.modified = self.now;
            self.put(*album, c);
        }
        Ok(added)
    }

    /// Takes photos out of an album (they stay in Photos). Returns how many
    /// were in it.
    pub fn album_remove(&mut self, album: &NodeId, photos: &[NodeId]) -> Result<usize> {
        let mut c = self.album_change(album)?;
        let gone: HashSet<&NodeId> = photos.iter().collect();
        let mut removed = HashSet::new();
        for (item, target) in self.items_of_album(album) {
            if gone.contains(&target) {
                self.drop_node(&item);
                removed.insert(target);
            }
        }
        if !removed.is_empty() {
            if c.record.cover.is_some_and(|cv| removed.contains(&cv)) {
                c.record.cover = None;
            }
            c.record.modified = self.now;
            self.put(*album, c);
        }
        Ok(removed.len())
    }

    /// Sets the album's cover to one of its photos, or back to the newest
    /// photo with `None`.
    pub fn set_album_cover(&mut self, album: &NodeId, cover: Option<NodeId>) -> Result<()> {
        let mut c = self.album_change(album)?;
        if let Some(p) = cover
            && !self.items_of_album(album).iter().any(|(_, t)| *t == p)
        {
            return Err(Error::Refused("the cover must be a photo in the album"));
        }
        if c.record.cover != cover {
            c.record.cover = cover;
            self.put(*album, c);
        }
        Ok(())
    }

    /// Marks files as favorites, or unmarks them.
    pub fn set_favorite(&mut self, ids: &[NodeId], favorite: bool) -> Result<()> {
        let now = self.now;
        for id in ids {
            let mut c = self.change_of(id)?;
            if c.record.kind != NodeKind::File {
                return Err(Error::WrongKind);
            }
            if c.record.favorite.is_some() == favorite {
                continue;
            }
            c.record.favorite = favorite.then_some(now);
            self.put(*id, c);
        }
        Ok(())
    }

    /// Appends activity log entries to the newest log page, starting fresh
    /// pages at [`MAX_LOG_PAGE_ENTRIES`] (100) entries and pruning the oldest
    /// pages past [`MAX_LOG_PAGES`] (50) in the same atomic write.
    pub fn append_log_entries(&mut self, entries: &[LogEntry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        // Gather current log pages as this edit sees them, sorted ascending by `log_first`.
        let mut pages: Vec<(NodeId, u64, usize)> = self
            .tree
            .log_pages
            .iter()
            .chain(self.order.iter())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|id| {
                let r = self.record(&id)?;
                if r.kind != NodeKind::LogPage {
                    return None;
                }
                Some((id, r.log_first?, r.log_entries.as_ref()?.len()))
            })
            .collect();
        pages.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        let mut remaining = entries;
        let mut next_seq: u64 = pages
            .last()
            .map_or(0, |&(_, first, len)| first.saturating_add(len as u64));

        // Fill the newest page first if it has room.
        if let Some(&(last_id, last_first, last_len)) = pages.last()
            && last_len < MAX_LOG_PAGE_ENTRIES
        {
            let take = (MAX_LOG_PAGE_ENTRIES - last_len).min(remaining.len());
            let mut c = self.change_of(&last_id)?;
            let vec = c.record.log_entries.get_or_insert_with(Vec::new);
            vec.extend_from_slice(&remaining[..take]);
            c.record.modified = self.now;
            c.record.validate()?;
            self.put(last_id, c);
            if let Some(last) = pages.last_mut() {
                last.2 += take;
            }
            next_seq = last_first.saturating_add((last_len + take) as u64);
            remaining = &remaining[take..];
        }

        // Start new pages for any remaining entries.
        let mut rng = os_rng();
        while !remaining.is_empty() {
            let take = remaining.len().min(MAX_LOG_PAGE_ENTRIES);
            let mut r = Record::new(NodeKind::LogPage, self.now, self.now);
            r.log_first = Some(next_seq);
            r.log_entries = Some(remaining[..take].to_vec());
            r.validate()?;
            let id = NodeId::generate(&mut rng);
            self.put(
                id,
                Change {
                    record: r,
                    blob: None,
                    derivatives: Vec::new(),
                    needs_media: false,
                },
            );
            pages.push((id, next_seq, take));
            next_seq = next_seq.saturating_add(take as u64);
            remaining = &remaining[take..];
        }

        // Keep only the newest MAX_LOG_PAGES pages.
        if pages.len() > MAX_LOG_PAGES {
            let drop_n = pages.len() - MAX_LOG_PAGES;
            for &(old_id, _, _) in &pages[..drop_n] {
                self.drop_node(&old_id);
            }
        }
        Ok(())
    }

    /// Seals every changed record and the new state into one write.
    pub fn finish<R: CryptoRng + ?Sized>(self, keys: &VaultKeys, rng: &mut R) -> Result<Prepared> {
        let tree = self.tree;
        let mut digest = tree.digest;
        let mut upserts = Vec::with_capacity(self.order.len());
        let mut entries = Vec::with_capacity(self.order.len());
        let mut changed = self.changed;
        for id in self.order {
            let Some(c) = changed.remove(&id) else { continue };
            let sealed = keys.seal_record(rng, &id, &c.record)?;
            let name_tag = keys.name_tag(&id, &c.record)?;
            if let Some(old) = tree.nodes.get(&id) {
                digest.remove(&old.state_tag)?;
            }
            let state_tag = keys.record_tag(&id, sealed.as_bytes());
            digest.add(&state_tag);
            upserts.push(NodeWrite {
                id,
                name_tag,
                record: sealed.as_bytes().to_vec(),
                blob: c.blob.as_ref().map(|b| (b.id, b.key.clone())),
                derivatives: c
                    .derivatives
                    .iter()
                    .map(|d| (d.kind, d.blob.id, d.blob.key.clone()))
                    .collect(),
                needs_media: c.needs_media,
            });
            entries.push((
                id,
                Entry {
                    record: c.record,
                    sealed: sealed.as_bytes().to_vec(),
                    state_tag,
                    blob: c.blob,
                    derivatives: c.derivatives,
                    needs_media: c.needs_media,
                },
            ));
        }
        let mut deletes: Vec<NodeId> = self.deleted.into_iter().collect();
        deletes.sort_unstable();
        for id in &deletes {
            digest.remove(&tree.nodes[id].state_tag)?;
        }
        let state = keys.seal_state(
            rng,
            &VaultState {
                counter: tree.seq + 1,
                digest,
            },
        );
        Ok(Prepared {
            write: Write {
                base_seq: tree.seq,
                upserts,
                deletes,
                state: state.as_bytes().to_vec(),
            },
            entries,
            digest,
        })
    }
}

impl Entry {
    /// The sealed record as stored.
    pub fn sealed(&self) -> &[u8] {
        &self.sealed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeRow;
    use kerosene_crypto::{FileKey, testing};

    struct Vault {
        keys: VaultKeys,
        tree: Tree,
        state: Vec<u8>,
    }

    impl Vault {
        fn new() -> Vault {
            let keys = testing::vault_keys([7; 16], &[9; 32]).unwrap();
            let mut v = Vault {
                keys,
                tree: Tree::empty(),
                state: Vec::new(),
            };
            v.change(|e| e.create_roots().map(drop)).unwrap();
            v
        }

        fn change<T>(&mut self, f: impl FnOnce(&mut Edit<'_>) -> Result<T>) -> Result<T> {
            self.change_at(1_000, f)
        }

        fn change_at<T>(&mut self, now: i64, f: impl FnOnce(&mut Edit<'_>) -> Result<T>) -> Result<T> {
            let mut e = self.tree.edit(now);
            let out = f(&mut e)?;
            let p = e.finish(&self.keys, &mut os_rng())?;
            self.state = p.write.state.clone();
            let seq = self.tree.seq() + 1;
            self.tree.commit(p, seq)?;
            Ok(out)
        }

        fn photo(&mut self, name: &str) -> NodeId {
            let photos = self.tree.photos_root();
            let mut rng = os_rng();
            let blob = BlobId::generate(&mut rng);
            let file_key = FileKey::generate(&mut rng).unwrap();
            let key = self.keys.wrap_file_key(&mut rng, &file_key, &blob);
            let f = NewFile {
                size: 10,
                modified_ms: 5,
                blob,
                key,
                padded: true,
            };
            self.change(|e| e.add_file(&photos, name, f, OnConflict::Fail))
                .unwrap()
                .0
        }

        /// Loads the vault again from what a server would hold.
        fn reload(&self) -> Tree {
            let nodes = self
                .tree
                .nodes
                .iter()
                .map(|(id, e)| NodeRow {
                    id: *id,
                    seq: 1,
                    name_tag: self.keys.name_tag(id, &e.record).unwrap(),
                    record: e.sealed.clone(),
                    blob: e.blob.clone(),
                    derivatives: e.derivatives.clone(),
                    needs_media: e.needs_media,
                })
                .collect();
            let snap = Snapshot {
                seq: self.tree.seq(),
                state: Some(self.state.clone()),
                nodes,
                deleted: Vec::new(),
            };
            Tree::load(&self.keys, snap, None).unwrap()
        }
    }

    #[test]
    fn albums_round_trip_and_stay_out_of_the_tree() {
        let mut v = Vault::new();
        let a = v.photo("a.jpg");
        let b = v.photo("b.jpg");
        let album = v.change(|e| e.create_album("Yaz")).unwrap();
        assert_eq!(v.change(|e| e.album_add(&album, &[a, b, a])).unwrap(), 2);
        assert_eq!(v.change(|e| e.album_add(&album, &[a])).unwrap(), 0, "already in");
        v.change(|e| e.set_album_cover(&album, Some(b))).unwrap();
        v.change(|e| e.set_favorite(&[a], true)).unwrap();

        let t = v.reload();
        assert!(t.rule_problems().is_empty(), "{:?}", t.rule_problems());
        assert_eq!(t.albums().len(), 1);
        assert_eq!(t.albums()[0].1.name(), "Yaz");
        assert_eq!(t.albums()[0].1.record.cover, Some(b));
        let mut want = vec![a, b];
        want.sort_unstable();
        assert_eq!(t.album_photos(&album), want);
        assert_eq!(t.albums_of(&a), vec![album]);
        assert!(t.get(&a).unwrap().record.favorite.is_some());
        // Folder listings and iteration never see albums or items.
        assert_eq!(t.iter().count(), 4, "two roots, two photos");
        assert_eq!(t.children(&t.photos_root()).len(), 2);

        assert!(v.change(|e| e.create_album("Yaz")).is_err(), "names are unique");
        let folder = v.change(|e| e.mkdir(&e.tree().files_root(), "f")).unwrap();
        assert!(
            v.change(|e| e.album_add(&album, &[folder])).is_err(),
            "not a photo"
        );
        assert!(v.change(|e| e.rename(&album, "x")).is_err(), "not a folder op");
        assert!(v.change(|e| e.trash(&[album])).is_err(), "albums are not trashed");
    }

    #[test]
    fn photos_leaving_photos_leave_their_albums() {
        let mut v = Vault::new();
        let (a, b, c) = (v.photo("a.jpg"), v.photo("b.jpg"), v.photo("c.jpg"));
        let album = v.change(|e| e.create_album("x")).unwrap();
        v.change(|e| e.album_add(&album, &[a, b, c])).unwrap();
        v.change(|e| e.set_album_cover(&album, Some(c))).unwrap();

        // In the trash: hidden, still listed once restored.
        v.change(|e| e.trash(&[a])).unwrap();
        assert_eq!(v.tree.album_photos(&album).len(), 2);
        v.change(|e| e.restore(&[a])).unwrap();
        assert_eq!(v.tree.album_photos(&album).len(), 3);

        // Purged: its item goes in the same write.
        v.change(|e| e.trash(&[a])).unwrap();
        v.change(|e| e.purge(&[a])).unwrap();
        assert!(!v.tree.items_by_target.contains_key(&a));

        // Moved to Files: out of the album.
        let files = v.tree.files_root();
        v.change(|e| e.move_to(&[b], &files)).unwrap();
        assert_eq!(v.tree.album_photos(&album), vec![c]);

        // Removed: the cover goes back to automatic.
        assert_eq!(v.change(|e| e.album_remove(&album, &[c])).unwrap(), 1);
        assert_eq!(v.tree.get(&album).unwrap().record.cover, None);
        assert!(v.tree.album_photos(&album).is_empty());
        let t = v.reload();
        assert!(t.rule_problems().is_empty(), "{:?}", t.rule_problems());

        // Deleting an album keeps the photos.
        v.change(|e| e.album_add(&album, &[c])).unwrap();
        v.change(|e| e.delete_album(&album)).unwrap();
        assert!(v.tree.albums().is_empty());
        assert!(v.tree.is_live_photo(&c));
        assert_eq!(v.tree.nodes.len(), 4, "two roots, b and c: no album nodes left");
    }

    #[test]
    fn timeline_filters() {
        use crate::photos::{Filter, timeline};
        let mut v = Vault::new();
        let shot = v.photo("Screenshot_20260101.png");
        let pano = v.photo("PANO_1.jpg");
        let vid = v.photo("clip.mp4");
        let raw = v.photo("img.dng");
        let fav = v.photo("a.jpg");
        let wide = v.photo("b.jpg");
        v.change(|e| e.set_favorite(&[fav], true)).unwrap();
        v.change(|e| {
            e.update_record(&wide, |r| {
                r.width = Some(8000);
                r.height = Some(2000);
            })
        })
        .unwrap();
        let ids = |f| {
            let mut x: Vec<NodeId> = timeline(&v.tree, None, f).into_iter().map(|(_, id)| id).collect();
            x.sort_unstable();
            x
        };
        let sorted = |mut x: Vec<NodeId>| {
            x.sort_unstable();
            x
        };
        assert_eq!(ids(Filter::All).len(), 6);
        assert_eq!(ids(Filter::Favorites), vec![fav]);
        assert_eq!(ids(Filter::Videos), vec![vid]);
        assert_eq!(ids(Filter::Raw), vec![raw]);
        assert_eq!(ids(Filter::Screenshots), vec![shot]);
        assert_eq!(ids(Filter::Panoramas), sorted(vec![pano, wide]));
        let album = v.change(|e| e.create_album("x")).unwrap();
        v.change(|e| e.album_add(&album, &[fav, vid])).unwrap();
        assert_eq!(timeline(&v.tree, Some(&album), Filter::Videos).len(), 1);
        assert_eq!(timeline(&v.tree, Some(&album), Filter::All).len(), 2);
    }

    fn entry(i: u64) -> LogEntry {
        LogEntry {
            time: 1_764_000_000_000 + i as i64,
            event: kerosene_crypto::LogEvent::FailedUnlocks,
            device_id: [0; 16],
            detail: i,
        }
    }

    #[test]
    fn log_pages_fill_split_reload_and_prune() {
        let mut v = Vault::new();
        let roots = [v.tree.files_root(), v.tree.photos_root()];

        // 250 entries in one write: pages of 100, 100 and 50, numbered from 0.
        let first: Vec<_> = (0..250).map(entry).collect();
        v.change(|e| e.append_log_entries(&first)).unwrap();
        let pages: Vec<_> = v.tree.log_pages().iter().map(|p| (p.1, p.2.len())).collect();
        assert_eq!(pages, vec![(0, 100), (100, 100), (200, 50)]);

        // 60 more fill the last page and start a fourth.
        let more: Vec<_> = (250..310).map(entry).collect();
        v.change(|e| e.append_log_entries(&more)).unwrap();
        let pages: Vec<_> = v.tree.log_pages().iter().map(|p| (p.1, p.2.len())).collect();
        assert_eq!(pages, vec![(0, 100), (100, 100), (200, 100), (300, 10)]);
        let all = v.tree.log_entries();
        assert_eq!(all.len(), 310);
        assert!(
            all.iter()
                .enumerate()
                .all(|(i, (seq, e))| *seq == i as u64 && e.detail == i as u64)
        );
        let newest = v.tree.log_entries_newest_first(3);
        assert_eq!(
            newest.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![309, 308, 307]
        );

        // Log pages are not files or folders, and break no tree rule.
        assert!(
            v.tree
                .iter()
                .all(|(id, _)| !v.tree.log_pages().iter().any(|p| p.0 == *id))
        );
        for r in roots {
            assert!(v.tree.children(&r).is_empty());
        }
        assert!(v.tree.rule_problems().is_empty());

        // A reload from the server's rows sees the same log.
        let t = v.reload();
        assert_eq!(t.log_entries(), v.tree.log_entries());
        assert!(t.rule_problems().is_empty());

        // ~5,000 more events: at most 50 pages stay, the oldest are pruned
        // in the same write, and numbering stays contiguous.
        for chunk in 0..50u64 {
            let batch: Vec<_> = (0..100).map(|i| entry(310 + chunk * 100 + i)).collect();
            v.change(|e| e.append_log_entries(&batch)).unwrap();
            assert!(v.tree.log_pages().len() <= MAX_LOG_PAGES);
        }
        let all = v.tree.log_entries();
        let last = 310 + 50 * 100 - 1;
        assert_eq!(all.last().unwrap().0, last);
        assert!(all.len() <= MAX_LOG_PAGES * MAX_LOG_PAGE_ENTRIES);
        assert!(all.len() > (MAX_LOG_PAGES - 1) * MAX_LOG_PAGE_ENTRIES);
        assert!(all.windows(2).all(|w| w[1].0 == w[0].0 + 1));
        assert!(all.iter().all(|(seq, e)| e.detail == *seq));
        let t = v.reload();
        assert_eq!(t.log_entries(), all);
        assert_eq!(t.log_pages().len(), MAX_LOG_PAGES);
        assert!(t.rule_problems().is_empty());
    }

    fn new_file(v: &Vault, size: u64, modified: i64) -> NewFile {
        let mut rng = os_rng();
        let blob = BlobId::generate(&mut rng);
        let file_key = FileKey::generate(&mut rng).unwrap();
        let key = v.keys.wrap_file_key(&mut rng, &file_key, &blob);
        NewFile {
            size,
            modified_ms: modified,
            blob,
            key,
            padded: true,
        }
    }

    fn blob_of(t: &Tree, id: &NodeId) -> BlobId {
        t.get(id).unwrap().blob.as_ref().unwrap().id
    }

    #[test]
    fn versions_replace_restore_and_reload() {
        let mut v = Vault::new();
        let root = v.tree.files_root();
        let f0 = new_file(&v, 1, 10);
        let file = v
            .change(|e| e.add_file(&root, "notes.txt", f0, OnConflict::Fail))
            .unwrap()
            .0;
        let first = blob_of(&v.tree, &file);
        // Replace three times, a day apart: three versions, newest first.
        let mut blobs = vec![first];
        for i in 1..=3u64 {
            let nf = new_file(&v, 1 + i, 10 + i as i64);
            v.change_at(i as i64 * DAY_MS, |e| e.replace_file_content(&file, nf))
                .unwrap();
            blobs.push(blob_of(&v.tree, &file));
        }
        let vs = v.tree.versions(&file);
        assert_eq!(vs.len(), 3);
        let held: Vec<BlobId> = vs.iter().map(|(_, e)| e.blob.as_ref().unwrap().id).collect();
        assert_eq!(held, vec![blobs[2], blobs[1], blobs[0]], "newest first");
        assert_eq!(vs[2].1.record.size, Some(1));
        assert_eq!(vs[2].1.record.modified, 10, "the old content's modified time");
        assert_eq!(v.tree.version_space(), (3, 2 + 3 + 1));
        // Versions stay out of listings, search and iteration.
        assert_eq!(v.tree.children(&root).len(), 1);
        assert_eq!(v.tree.iter().count(), 3, "two roots and the file");

        // Restore the oldest: the current content becomes a version.
        let oldest = vs[2].0;
        v.change_at(5 * DAY_MS, |e| e.restore_version(&oldest)).unwrap();
        assert_eq!(blob_of(&v.tree, &file), first);
        assert_eq!(v.tree.get(&file).unwrap().record.size, Some(1));
        let held: Vec<BlobId> = v
            .tree
            .versions(&file)
            .iter()
            .map(|(_, e)| e.blob.as_ref().unwrap().id)
            .collect();
        assert_eq!(held, vec![blobs[3], blobs[2], blobs[1]]);

        // Delete one; reload from the server's rows sees the same.
        let newest = v.tree.versions(&file)[0].0;
        assert_eq!(v.change(|e| e.delete_version(&newest)).unwrap(), 4);
        assert!(v.change(|e| e.delete_version(&file)).is_err(), "not a version");
        assert!(v.change(|e| e.rename(&newest, "x")).is_err());
        let t = v.reload();
        assert!(t.rule_problems().is_empty(), "{:?}", t.rule_problems());
        assert_eq!(t.versions(&file).len(), 2);

        // Trash hides versions, restore brings them back, purge takes them.
        v.change(|e| e.trash(&[file])).unwrap();
        assert!(v.tree.versions(&file).is_empty());
        v.change(|e| e.restore(&[file])).unwrap();
        assert_eq!(v.tree.versions(&file).len(), 2);
        v.change(|e| e.trash(&[file])).unwrap();
        let freed = v.change(|e| e.purge(&[file])).unwrap();
        assert_eq!(freed, 1 + 2 + 3, "the file and both versions");
        assert_eq!(v.tree.version_space(), (0, 0));
        assert!(v.tree.rule_problems().is_empty());
    }

    #[test]
    fn version_retention() {
        let mut v = Vault::new();
        let root = v.tree.files_root();
        let f0 = new_file(&v, 1, 0);
        let file = v
            .change(|e| e.add_file(&root, "a.bin", f0, OnConflict::Fail))
            .unwrap()
            .0;
        // Twelve replacements on twelve days, long ago.
        for i in 1..=12i64 {
            let nf = new_file(&v, 1, i);
            v.change_at(i * DAY_MS, |e| e.replace_file_content(&file, nf))
                .unwrap();
        }
        // All twelve are younger than 30 days at the last write: all kept.
        assert_eq!(v.tree.versions(&file).len(), 12);
        // 100 days later only the newest 10 stay.
        let pruned = v.change_at(100 * DAY_MS, |e| e.prune_versions()).unwrap();
        assert_eq!(pruned, 2);
        let vs = v.tree.versions(&file);
        assert_eq!(vs.len(), 10);
        assert_eq!(
            vs.last().unwrap().1.record.created,
            3 * DAY_MS,
            "the two oldest went"
        );

        // Stricter settings prune in the same write; the record reloads.
        let s = VersionSettings {
            keep_versions: 2,
            keep_days: 1,
        };
        assert_eq!(
            v.change_at(100 * DAY_MS, |e| e.set_version_settings(s)).unwrap(),
            8
        );
        assert_eq!(v.tree.version_settings(), s);
        assert_eq!(v.tree.versions(&file).len(), 2);
        let t = v.reload();
        assert_eq!(t.version_settings(), s);
        assert!(t.rule_problems().is_empty());
        // A second settings write updates the singleton.
        let s2 = VersionSettings {
            keep_versions: 3,
            keep_days: 7,
        };
        v.change(|e| e.set_version_settings(s2)).unwrap();
        assert_eq!(v.reload().version_settings(), s2);
        assert!(
            v.change(|e| e.set_version_settings(VersionSettings {
                keep_versions: 1_000_000,
                keep_days: 1
            }))
            .is_err()
        );
    }
}

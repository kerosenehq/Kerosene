//! Detection, metadata matching, album resolution and content deduplication
//! for Google Takeout and iCloud Photos exports.
//!
//! Plain folders (no Takeout sidecars/layout and no iCloud CSVs) return `None`
//! from [`detect_and_plan`] so the regular Photos importer handles them
//! unchanged.
//!
//! Security rule: never log, print, or include in errors any file name,
//! folder name, album name, sidecar text, or CSV content.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use kerosene_client::media::{MediaType, media_type};
use kerosene_crypto::check_name;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::tz::{civil_to_unix_secs, utc_secs_to_local_wall_ms};
use crate::{Error, Result};

/// Google Takeout's supplemental metadata suffix (before `.json`), which
/// Google truncates so the filename before `.json` fits in 46 characters
/// (51 characters including `.json`).
const SUPPLEMENTAL_SUFFIX: &str = ".supplemental-metadata";

/// Minimum truncated prefix length (in Unicode scalar values) accepted when
/// matching a truncated sidecar base against a longer media filename.
const MIN_TRUNCATED_PREFIX_CHARS: usize = 40;

/// Localized Google Takeout year-folder patterns `(prefix, suffix)` surrounding
/// a 4-digit year `YYYY`. All entries are lowercase NFC and matched
/// case-insensitively.
const YEAR_FOLDER_PATTERNS: &[(&str, &str)] = &[
    // English
    ("photos from ", ""),
    // German
    ("fotos aus ", ""),
    ("fotos von ", ""),
    // French
    ("photos de ", ""),
    // Spanish / Portuguese
    ("fotos de ", ""),
    // Italian
    ("foto del ", ""),
    ("foto di ", ""),
    // Dutch
    ("foto's uit ", ""),
    ("foto's van ", ""),
    // Turkish
    ("", " yılına ait fotoğraflar"),
    ("", " yılından fotoğraflar"),
    // Polish
    ("zdjęcia z roku ", ""),
    // Russian / Ukrainian
    ("фото за ", ""),
    ("фотографии за ", ""),
    // Swedish / Norwegian / Danish / Finnish
    ("foton från ", ""),
    ("bilder fra ", ""),
    ("billeder fra ", ""),
    ("kuvat vuodelta ", ""),
    // Czech / Romanian / Hungarian
    ("fotky z roku ", ""),
    ("fotografii din ", ""),
    ("", ". évi fotók"),
    // Japanese / Korean / Chinese
    ("", " 年の写真"),
    ("", "年の写真"),
    ("", "년 사진"),
    ("", " 年的照片"),
    ("", "年的照片"),
];

/// Localized `-edited` filename suffixes Google Takeout appends before the
/// extension. All entries are lowercase NFC and matched case-insensitively.
const EDITED_SUFFIXES: &[&str] = &[
    "-edited",
    "-bearbeitet",
    "-modifié",
    "-editado",
    "-ha sido editado",
    "-modificado",
    "-modificato",
    "-bewerkt",
    "-düzenlendi",
    "-edytowane",
    "-измененный",
    "-изменённый",
    "-redigerad",
    "-redigeret",
    "-redigert",
    "-muokattu",
    "-upraveno",
    "-szerkesztve",
    "-editat",
    "-編集済み",
    "-수정됨",
    "-已修改",
    "-已编辑",
    "-已編輯",
];

/// One deduplicated photo or video planned for import into Photos.
pub(crate) struct PlannedPhoto {
    /// Source file to read and encrypt.
    pub path: PathBuf,
    /// Validated NFC file name.
    pub name: String,
    /// Exact byte size.
    pub size: u64,
    /// File modification time (Unix ms) of `path`.
    pub modified_ms: i64,
    /// All `(name, modified_ms)` pairs across the merged duplicates, for
    /// matching an already-imported file on resume.
    pub aliases: Vec<(String, i64)>,
    /// Number of extra duplicate copies merged into this entry (`k - 1`).
    pub duplicates_merged: u64,
    /// Capture time (local wall-clock time encoded as UTC Unix ms, FORMAT.md 15).
    pub taken_ms: Option<i64>,
    /// Marked favorite in the export metadata.
    pub favorite: bool,
    /// Validated NFC album names this photo belongs to, sorted and unique.
    pub albums: Vec<String>,
    /// True if this photo matched a Takeout sidecar or iCloud CSV row.
    pub metadata_matched: bool,
    /// SHA-256 of the content, when the plan already hashed it to merge
    /// duplicates; the import hashes on demand otherwise.
    pub content_hash: Option<[u8; 32]>,
}

/// Complete import plan for a detected Google Takeout or iCloud export.
pub(crate) struct PhotosPlan {
    /// Deduplicated photos and videos in deterministic order.
    pub photos: Vec<PlannedPhoto>,
    /// Non-media files that were not recognized export metadata files.
    pub not_media: u64,
    /// Unsupported entries (symlinks, devices, non-UTF-8/invalid names).
    pub unsupported: u64,
    /// Unreadable directories or files during scanning/hashing.
    pub read_errors: u64,
    /// iCloud CSV files whose header layout was not recognized.
    pub unrecognized_csv: u64,
}

struct MediaFile {
    path: PathBuf,
    /// Logical folder key within the export (for cross-part sidecar matching).
    logical_folder: String,
    /// Raw album name implied by the folder (Takeout), if any.
    folder_album_key: Option<String>,
    /// Validated NFC filename.
    name: String,
    size: u64,
    modified_ms: i64,
    media_kind: MediaType,
}

struct TakeoutSidecar {
    /// Sidecar's logical folder key.
    logical_folder: String,
    /// Stripped base (after removing `.json`, trailing `(n)`, and trailing
    /// prefix of `.supplemental-metadata`), NFC lowercase.
    base_lower: String,
    /// Base after removing `.json` and trailing `(n)` only, NFC lowercase.
    raw_base_lower: String,
    /// Duplicate index `(n)` moved before `.json`, if any.
    dup_num: Option<u32>,
    /// Sidecar JSON `"title"` field, NFC lowercase.
    title_lower: Option<String>,
    /// `photoTakenTime.timestamp` in UTC seconds, if present and non-zero.
    taken_utc_secs: Option<i64>,
    /// `favorited: true`.
    favorite: bool,
}

#[derive(Default)]
struct ICloudRow {
    taken_utc_secs: Option<i64>,
    favorite: bool,
}

#[derive(Default)]
struct ResolvedMeta {
    taken_utc_secs: Option<i64>,
    favorite: bool,
    matched: bool,
    albums: BTreeSet<String>,
}

/// Scans `sources` and returns a [`PhotosPlan`] when a Google Takeout or
/// iCloud Photos export is detected, or `None` for a plain folder.
///
/// Caller must have already called `crate::tz::init_local_zone()` so
/// `utc_secs_to_local_wall_ms` uses the host's local time zone.
pub(crate) fn detect_and_plan(sources: &[&Path]) -> Result<Option<PhotosPlan>> {
    let mut scan = Scan::default();
    for &src in sources {
        let meta = fs::symlink_metadata(src).map_err(|e| Error::Io {
            context: "stat source",
            source: e,
        })?;
        if meta.is_dir() {
            scan.walk_dir(src, src);
        } else if meta.is_file() {
            scan.visit_file(src, src, &meta);
        } else {
            scan.unsupported += 1;
        }
    }

    if !scan.is_takeout && !scan.is_icloud {
        return Ok(None);
    }

    // Any JSON/CSV files that were NOT consumed as Takeout/iCloud metadata
    // count as not_media, keeping non-metadata files accounted for.
    let not_media = scan.other_non_media + scan.unconsumed_meta_files;

    // Resolve album titles from Takeout metadata.json by logical folder key.
    let mut folder_album_names: HashMap<String, String> = HashMap::new();
    for (folder_key, title) in &scan.album_titles {
        if let Some(norm) = normalize_album_name(title) {
            folder_album_names.insert(folder_key.clone(), norm);
        }
    }

    // Build Takeout sidecar lookup tables: per logical folder, and global.
    let mut sidecars_by_folder: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, sc) in scan.takeout_sidecars.iter().enumerate() {
        sidecars_by_folder
            .entry(sc.logical_folder.clone())
            .or_default()
            .push(idx);
    }

    // First pass: resolve direct metadata for each discovered media file.
    let mut resolved: Vec<ResolvedMeta> = Vec::with_capacity(scan.media.len());
    for mf in &scan.media {
        let mut rm = ResolvedMeta::default();

        // Takeout album membership from folder (when Takeout detected).
        if scan.is_takeout
            && let Some(ref album_key) = mf.folder_album_key
        {
            if let Some(title) = folder_album_names.get(album_key) {
                rm.albums.insert(title.clone());
            } else if let Some(norm) = normalize_album_name(album_key) {
                rm.albums.insert(norm);
            }
        }

        // Takeout sidecar matching (same logical folder first, then unambiguous global).
        if scan.is_takeout {
            let folder_indices = sidecars_by_folder
                .get(&mf.logical_folder)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let sc_idx =
                match_takeout_sidecar(&mf.name, folder_indices, &scan.takeout_sidecars).or_else(|| {
                    let all: Vec<usize> = (0..scan.takeout_sidecars.len()).collect();
                    match_takeout_sidecar_unique(&mf.name, &all, &scan.takeout_sidecars)
                });
            if let Some(idx) = sc_idx {
                let sc = &scan.takeout_sidecars[idx];
                rm.matched = true;
                if rm.taken_utc_secs.is_none() {
                    rm.taken_utc_secs = sc.taken_utc_secs;
                }
                rm.favorite |= sc.favorite;
            }
        }

        // iCloud CSV matching by filename (NFC lowercase).
        if scan.is_icloud {
            let key = mf.name.to_lowercase();
            if let Some(row) = scan.icloud_details.get(&key) {
                rm.matched = true;
                if rm.taken_utc_secs.is_none() {
                    rm.taken_utc_secs = row.taken_utc_secs;
                }
                rm.favorite |= row.favorite;
            }
            if let Some(albums) = scan.icloud_albums.get(&key) {
                for a in albums {
                    rm.albums.insert(a.clone());
                }
            }
        }

        resolved.push(rm);
    }

    // Second pass: pair Live Photos and Motion Photos within the same logical
    // folder so both still and companion video share `taken`, `favorite` and
    // albums.
    propagate_companion_metadata(&scan.media, &mut resolved);

    // Deduplicate by content: group by size first, and only hash files that
    // share a byte size with at least one other file in the export.
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, mf) in scan.media.iter().enumerate() {
        by_size.entry(mf.size).or_default().push(idx);
    }

    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut digests: HashMap<usize, [u8; 32]> = HashMap::new();
    let mut read_errors = scan.read_errors;
    for (_, indices) in by_size {
        if indices.len() == 1 {
            groups.push(indices);
            continue;
        }
        let mut by_hash: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
        for idx in indices {
            match sha256_file(&scan.media[idx].path) {
                Ok(digest) => {
                    digests.insert(idx, digest);
                    by_hash.entry(digest).or_default().push(idx)
                }
                Err(_) => {
                    read_errors += 1;
                }
            }
        }
        groups.extend(by_hash.into_values());
    }

    // Build deterministic PlannedPhoto list.
    let mut photos: Vec<PlannedPhoto> = Vec::with_capacity(groups.len());
    for mut group in groups {
        // Prefer a representative from a non-album (year) folder, then
        // shortest / lexicographically first path for determinism.
        group.sort_by(|&a, &b| {
            let ma = &scan.media[a];
            let mb = &scan.media[b];
            ma.folder_album_key
                .is_some()
                .cmp(&mb.folder_album_key.is_some())
                .then_with(|| ma.path.cmp(&mb.path))
        });

        let canon = &scan.media[group[0]];
        let mut aliases: Vec<(String, i64)> = Vec::with_capacity(group.len());
        let mut taken_utc_secs: Option<i64> = None;
        let mut favorite = false;
        let mut matched = false;
        let mut albums = BTreeSet::new();

        for &idx in &group {
            let mf = &scan.media[idx];
            let pair = (mf.name.clone(), mf.modified_ms);
            if !aliases.contains(&pair) {
                aliases.push(pair);
            }
            let rm = &resolved[idx];
            if taken_utc_secs.is_none() {
                taken_utc_secs = rm.taken_utc_secs;
            }
            favorite |= rm.favorite;
            matched |= rm.matched;
            for a in &rm.albums {
                albums.insert(a.clone());
            }
        }

        let taken_ms = taken_utc_secs.and_then(utc_secs_to_local_wall_ms);

        photos.push(PlannedPhoto {
            path: canon.path.clone(),
            name: canon.name.clone(),
            size: canon.size,
            modified_ms: canon.modified_ms,
            aliases,
            duplicates_merged: (group.len() as u64).saturating_sub(1),
            taken_ms,
            favorite,
            albums: albums.into_iter().collect(),
            metadata_matched: matched,
            content_hash: digests.get(&group[0]).copied(),
        });
    }

    // Sort deterministically by canonical path so resume and crash recovery
    // visit items in the exact same order across runs.
    photos.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(Some(PhotosPlan {
        photos,
        not_media,
        unsupported: scan.unsupported,
        read_errors,
        unrecognized_csv: scan.unrecognized_csv,
    }))
}

#[derive(Default)]
struct Scan {
    is_takeout: bool,
    is_icloud: bool,
    media: Vec<MediaFile>,
    takeout_sidecars: Vec<TakeoutSidecar>,
    /// Takeout album `metadata.json` titles keyed by logical folder.
    album_titles: HashMap<String, String>,
    /// iCloud `Photo Details*.csv` rows keyed by NFC lowercase filename.
    icloud_details: HashMap<String, ICloudRow>,
    /// iCloud `Albums/*.csv` memberships keyed by NFC lowercase filename.
    icloud_albums: HashMap<String, BTreeSet<String>>,
    other_non_media: u64,
    unconsumed_meta_files: u64,
    unsupported: u64,
    read_errors: u64,
    unrecognized_csv: u64,
}

impl Scan {
    fn walk_dir(&mut self, src_root: &Path, dir: &Path) {
        if let Some(dir_name) = dir.file_name().and_then(|n| n.to_str()) {
            let nfc: String = dir_name.nfc().collect();
            if nfc.eq_ignore_ascii_case("google photos") || is_year_folder(&nfc) {
                self.is_takeout = true;
            }
        }

        let mut entries: Vec<PathBuf> = match fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
            Err(_) => {
                self.read_errors += 1;
                return;
            }
        };
        entries.sort();

        for entry in entries {
            let meta = match fs::symlink_metadata(&entry) {
                Ok(m) => m,
                Err(_) => {
                    self.read_errors += 1;
                    continue;
                }
            };
            if meta.is_dir() {
                let Some(file_name) = entry.file_name() else {
                    self.unsupported += 1;
                    continue;
                };
                if vault_name(file_name).is_none() {
                    self.unsupported += 1;
                    continue;
                }
                self.walk_dir(src_root, &entry);
            } else if meta.is_file() {
                self.visit_file(src_root, &entry, &meta);
            } else {
                self.unsupported += 1;
            }
        }
    }

    fn visit_file(&mut self, src_root: &Path, path: &Path, meta: &fs::Metadata) {
        let Some(file_name) = path.file_name() else {
            self.unsupported += 1;
            return;
        };
        let Some(name) = vault_name(file_name) else {
            self.unsupported += 1;
            return;
        };

        let lower = name.to_lowercase();
        let (logical_folder, folder_album_key) = takeout_folder_info(src_root, path);

        if let Some(kind) = media_type(&name) {
            self.media.push(MediaFile {
                path: path.to_path_buf(),
                logical_folder,
                folder_album_key,
                name,
                size: meta.len(),
                modified_ms: modified_ms(meta),
                media_kind: kind,
            });
            return;
        }

        if lower.ends_with(".json") {
            match self.try_parse_takeout_json(path, &name, &lower, &logical_folder) {
                JsonOutcome::Consumed => {}
                JsonOutcome::Unconsumed => self.unconsumed_meta_files += 1,
                JsonOutcome::ReadError => self.read_errors += 1,
            }
            return;
        }

        if lower.ends_with(".csv") {
            let parent_is_albums = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("albums"));
            if lower.starts_with("photo details") {
                self.is_icloud = true;
                self.parse_icloud_details_csv(path);
                return;
            }
            if parent_is_albums {
                self.is_icloud = true;
                self.parse_icloud_album_csv(path, &name);
                return;
            }
        }

        self.other_non_media += 1;
    }

    fn try_parse_takeout_json(
        &mut self,
        path: &Path,
        name: &str,
        lower: &str,
        logical_folder: &str,
    ) -> JsonOutcome {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => return JsonOutcome::ReadError,
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return JsonOutcome::Unconsumed;
        };
        let Some(obj) = val.as_object() else {
            return JsonOutcome::Unconsumed;
        };

        // Album metadata.json (e.g. Takeout/Google Photos/<Album>/metadata.json).
        if lower == "metadata.json" {
            let looks_like_album = obj.contains_key("title")
                && (obj.contains_key("access")
                    || obj.contains_key("date")
                    || obj.contains_key("description")
                    || obj.contains_key("enrichments")
                    || obj.contains_key("albumData")
                    || self.is_takeout);
            if looks_like_album {
                self.is_takeout = true;
                if let Some(title) = obj.get("title").and_then(|v| v.as_str()) {
                    let key = if logical_folder.is_empty() {
                        // Source root itself is a Takeout album folder.
                        path.parent()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .map(|s| s.nfc().collect::<String>())
                            .unwrap_or_default()
                    } else {
                        logical_folder.to_owned()
                    };
                    if !key.is_empty() && !title.trim().is_empty() {
                        self.album_titles.insert(key, title.to_owned());
                    }
                }
                return JsonOutcome::Consumed;
            }
            return JsonOutcome::Unconsumed;
        }

        // Media sidecar JSON.
        let has_takeout_keys = obj.contains_key("photoTakenTime")
            || obj.contains_key("creationTime")
            || obj.contains_key("googlePhotosOrigin")
            || obj.contains_key("photoLastModifiedTime");
        let title_str = obj.get("title").and_then(|v| v.as_str());
        let title_is_media = title_str.is_some_and(|t| media_type(t).is_some());

        if !has_takeout_keys && !title_is_media {
            return JsonOutcome::Unconsumed;
        }

        self.is_takeout = true;

        let taken_utc_secs = obj
            .get("photoTakenTime")
            .and_then(|v| v.get("timestamp"))
            .and_then(parse_json_i64)
            .filter(|&ts| ts != 0);
        let favorite = obj.get("favorited").and_then(|v| v.as_bool()).unwrap_or(false);
        let title_lower = title_str.map(|t| t.nfc().collect::<String>().to_lowercase());

        let (base_lower, raw_base_lower, dup_num) = parse_sidecar_name(name);

        self.takeout_sidecars.push(TakeoutSidecar {
            logical_folder: logical_folder.to_owned(),
            base_lower,
            raw_base_lower,
            dup_num,
            title_lower,
            taken_utc_secs,
            favorite,
        });
        JsonOutcome::Consumed
    }

    fn parse_icloud_details_csv(&mut self, path: &Path) {
        let Ok(text) = fs::read_to_string(path) else {
            self.read_errors += 1;
            return;
        };
        let rows = parse_csv(&text);
        let Some(header) = rows.first() else {
            self.unrecognized_csv += 1;
            return;
        };
        let col_name = find_csv_column(header, &["imgname"]);
        let col_date = find_csv_column(header, &["originalcreationdate"]);
        let col_fav = find_csv_column(header, &["favorite"]);

        let (Some(name_idx), true) = (col_name, col_date.is_some() || col_fav.is_some()) else {
            self.unrecognized_csv += 1;
            return;
        };

        for row in &rows[1..] {
            let Some(raw_name) = row.get(name_idx).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let key: String = raw_name.nfc().collect::<String>().to_lowercase();
            let taken = col_date
                .and_then(|i| row.get(i))
                .and_then(|s| parse_icloud_date_utc_secs(s));
            let fav = col_fav.and_then(|i| row.get(i)).is_some_and(|s| is_truthy_csv(s));
            let entry = self.icloud_details.entry(key).or_default();
            if entry.taken_utc_secs.is_none() {
                entry.taken_utc_secs = taken;
            }
            entry.favorite |= fav;
        }
    }

    fn parse_icloud_album_csv(&mut self, path: &Path, csv_name: &str) {
        let Ok(text) = fs::read_to_string(path) else {
            self.read_errors += 1;
            return;
        };
        let rows = parse_csv(&text);
        let Some(header) = rows.first() else {
            self.unrecognized_csv += 1;
            return;
        };
        let Some(img_idx) = find_csv_column(header, &["images", "imgname"]) else {
            self.unrecognized_csv += 1;
            return;
        };
        let stem = csv_name.rfind('.').map_or(csv_name, |i| &csv_name[..i]);
        let Some(album_name) = normalize_album_name(stem) else {
            return;
        };

        for row in &rows[1..] {
            let Some(raw_name) = row.get(img_idx).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let key: String = raw_name.nfc().collect::<String>().to_lowercase();
            self.icloud_albums
                .entry(key)
                .or_default()
                .insert(album_name.clone());
        }
    }
}

enum JsonOutcome {
    Consumed,
    Unconsumed,
    ReadError,
}

fn modified_ms(meta: &fs::Metadata) -> i64 {
    meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000
}

fn vault_name(name: &std::ffi::OsStr) -> Option<String> {
    let n: String = name.to_str()?.nfc().collect();
    check_name(&n).is_ok().then_some(n)
}

fn parse_json_i64(v: &serde_json::Value) -> Option<i64> {
    match v {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Returns `(logical_folder, folder_album_key)` for a file in a Takeout tree.
///
/// - `logical_folder`: the folder name used to pair photos with sidecars and
///   `metadata.json` across multi-part unpacked archives.
/// - `folder_album_key`: `Some(folder_name)` when the containing folder is an
///   album (not a localized `Photos from YYYY` folder and not a wrapper
///   directory like `Takeout` / `Google Photos`).
fn takeout_folder_info(src_root: &Path, file_path: &Path) -> (String, Option<String>) {
    let Some(parent) = file_path.parent() else {
        return (String::new(), None);
    };

    // If `Google Photos` appears anywhere in the path above `file_path`, the
    // immediate subfolder below it is the Takeout logical folder.
    let components: Vec<String> = parent
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(|s| s.nfc().collect::<String>())
        .collect();
    if let Some(gp_pos) = components
        .iter()
        .rposition(|c| c.eq_ignore_ascii_case("google photos"))
    {
        if gp_pos + 1 < components.len() {
            let folder = components[gp_pos + 1..].join("/");
            let leaf = &components[gp_pos + 1];
            let album = (!is_year_folder(leaf) && !is_wrapper_folder(leaf)).then(|| folder.clone());
            return (folder, album);
        }
        return (String::new(), None);
    }

    // No `Google Photos` ancestor: check relative path inside `src_root`.
    if let Ok(rel_parent) = parent.strip_prefix(src_root)
        && !rel_parent.as_os_str().is_empty()
    {
        let parts: Vec<String> = rel_parent
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .map(|s| s.nfc().collect::<String>())
            .collect();
        if let Some(leaf) = parts.last() {
            let logical = leaf.clone();
            let album = (!is_year_folder(leaf) && !is_wrapper_folder(leaf)).then(|| leaf.clone());
            return (logical, album);
        }
    }

    // File sits directly in `src_root`. It is an album only if `src_root`
    // holds a Takeout `metadata.json` (year folders never have one), and we
    // key by the directory name if so, else `""` so flat multi-part folders
    // still match across parts.
    let has_album_metadata = parent.join("metadata.json").is_file();
    if has_album_metadata && let Some(dir_name) = parent.file_name().and_then(|n| n.to_str()) {
        let nfc: String = dir_name.nfc().collect();
        if !is_year_folder(&nfc) && !is_wrapper_folder(&nfc) {
            return (nfc.clone(), Some(nfc));
        }
    }
    (String::new(), None)
}

fn is_wrapper_folder(name: &str) -> bool {
    name.eq_ignore_ascii_case("takeout")
        || name.eq_ignore_ascii_case("google photos")
        || name.eq_ignore_ascii_case("photos")
        || name.eq_ignore_ascii_case("icloud photos")
}

/// True for `Photos from YYYY` and its localized equivalents.
pub(crate) fn is_year_folder(name: &str) -> bool {
    let lower: String = name.trim().nfc().collect::<String>().to_lowercase();
    for &(prefix, suffix) in YEAR_FOLDER_PATTERNS {
        if let Some(rest) = lower.strip_prefix(prefix)
            && let Some(mid) = rest.strip_suffix(suffix)
            && mid.len() == 4
            && mid.bytes().all(|b| b.is_ascii_digit())
            && let Ok(year) = mid.parse::<u32>()
            && (1900..=2999).contains(&year)
        {
            return true;
        }
    }
    false
}

/// Normalizes a raw album title/folder name to a valid NFC vault name.
pub(crate) fn normalize_album_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .nfc()
        .filter(|&c| c != '\0')
        .map(|c| if c == '/' { '-' } else { c })
        .collect();
    let mut s = cleaned.trim().to_owned();
    // Truncate to 255 UTF-8 bytes on a char boundary if needed.
    if s.len() > 255 {
        let mut end = 255;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s = s.trim_end().to_owned();
    }
    check_name(&s).is_ok().then_some(s)
}

/// Strips a trailing `(<digits>)` suffix from `s`, returning `(prefix, Some(n))`.
fn strip_trailing_dup_num(s: &str) -> (&str, Option<u32>) {
    let Some(before_close) = s.strip_suffix(')') else {
        return (s, None);
    };
    let Some(open) = before_close.rfind('(') else {
        return (s, None);
    };
    let digits = &before_close[open + 1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (s, None);
    }
    match digits.parse::<u32>() {
        Ok(n) => (&before_close[..open], Some(n)),
        Err(_) => (s, None),
    }
}

/// Strips a trailing prefix of `.supplemental-metadata` (including a lone `.`)
/// from a lowercased sidecar base.
fn strip_supplemental_prefix(s: &str) -> &str {
    let Some(dot) = s.rfind('.') else {
        return s;
    };
    if dot == 0 {
        return s;
    }
    let tail = &s[dot..];
    if SUPPLEMENTAL_SUFFIX.starts_with(tail) {
        &s[..dot]
    } else {
        s
    }
}

/// Parses a Takeout sidecar filename into `(base_lower, raw_base_lower, dup_num)`.
fn parse_sidecar_name(name: &str) -> (String, String, Option<u32>) {
    let lower: String = name.nfc().collect::<String>().to_lowercase();
    let without_json = lower.strip_suffix(".json").unwrap_or(&lower);
    let (raw_base, dup_num) = strip_trailing_dup_num(without_json);
    let base = strip_supplemental_prefix(raw_base);
    (base.to_owned(), raw_base.to_owned(), dup_num)
}

/// Splits a lowercased media filename into `(stem, ext_with_dot)`.
fn split_ext(name_lower: &str) -> (&str, &str) {
    match name_lower.rfind('.') {
        Some(i) if i > 0 => (&name_lower[..i], &name_lower[i..]),
        _ => (name_lower, ""),
    }
}

/// Extracts `(unnumbered_name, dup_num)` from a media filename such as
/// `img_1234(1).jpg` → `("img_1234.jpg", Some(1))` or
/// `pxl_1234(1).mp.jpg` → `("pxl_1234.mp.jpg", Some(1))`.
fn split_media_dup_num(name_lower: &str) -> (String, Option<u32>) {
    let (stem, ext) = split_ext(name_lower);
    if let (prefix, Some(n)) = strip_trailing_dup_num(stem)
        && !prefix.is_empty()
    {
        return (format!("{prefix}{ext}"), Some(n));
    }
    // Motion photo `foo(1).mp.jpg`.
    if let Some(before_mp) = stem.strip_suffix(".mp")
        && let (prefix, Some(n)) = strip_trailing_dup_num(before_mp)
        && !prefix.is_empty()
    {
        return (format!("{prefix}.mp{ext}"), Some(n));
    }
    (name_lower.to_owned(), None)
}

/// Strips a localized `-edited` suffix from a lowercased media filename's stem,
/// returning the original filename if a suffix matched.
fn strip_edited_suffix(name_lower: &str) -> Option<String> {
    let (stem, ext) = split_ext(name_lower);
    // Case A: `IMG_1234-edited.jpg` or `IMG_1234(1)-edited.jpg`
    for &suffix in EDITED_SUFFIXES {
        if let Some(orig_stem) = stem.strip_suffix(suffix)
            && !orig_stem.is_empty()
        {
            return Some(format!("{orig_stem}{ext}"));
        }
    }
    // Case B: `IMG_1234-edited(1).jpg`
    let (stem_no_num, dup_num) = strip_trailing_dup_num(stem);
    if let Some(n) = dup_num {
        for &suffix in EDITED_SUFFIXES {
            if let Some(orig_stem) = stem_no_num.strip_suffix(suffix)
                && !orig_stem.is_empty()
            {
                return Some(format!("{orig_stem}({n}){ext}"));
            }
        }
    }
    None
}

/// Checks whether a sidecar matches `target_lower` (with its moved `dup_num`).
fn sidecar_matches_exact_or_truncated(
    target_full_lower: &str,
    target_unnumbered_lower: &str,
    target_dup: Option<u32>,
    sc: &TakeoutSidecar,
) -> bool {
    // 1. Direct match where `(n)` stayed in the filename (e.g. `IMG(1).jpg.json`).
    if sc.dup_num.is_none() && (sc.base_lower == target_full_lower || sc.raw_base_lower == target_full_lower)
    {
        return true;
    }

    // 2. Match with matching moved `(n)` (including `None` for normal files).
    if sc.dup_num == target_dup {
        if sc.base_lower == target_unnumbered_lower || sc.raw_base_lower == target_unnumbered_lower {
            return true;
        }
        // JSON `"title"` equals the unnumbered or full name.
        if let Some(ref title) = sc.title_lower
            && (title == target_unnumbered_lower || title == target_full_lower)
        {
            return true;
        }
        // Truncation at Google's 51-char limit (46 chars before `.json`):
        // when the sidecar has a `"title"`, require it to agree with the
        // target's stem/extension so two long filenames sharing a 40-char
        // prefix never steal each other's sidecar.
        let (target_stem, target_ext) = split_ext(target_unnumbered_lower);
        if let Some(ref title) = sc.title_lower {
            let (title_stem, title_ext) = split_ext(title);
            if title_ext == target_ext {
                if sc.base_lower.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                    && target_unnumbered_lower.starts_with(&sc.base_lower)
                    && title.starts_with(&sc.base_lower)
                {
                    return true;
                }
                if target_stem.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                    && title_stem.starts_with(target_stem)
                {
                    return true;
                }
            }
        } else {
            if sc.base_lower.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                && target_unnumbered_lower.starts_with(&sc.base_lower)
            {
                return true;
            }
            if sc.raw_base_lower.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                && target_unnumbered_lower.starts_with(&sc.raw_base_lower)
            {
                return true;
            }
            if target_stem.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                && sc.base_lower.chars().count() >= MIN_TRUNCATED_PREFIX_CHARS
                && target_stem.starts_with(&sc.base_lower)
            {
                return true;
            }
        }
    }
    false
}

/// Checks whether a sidecar matches by stem (different extension, same `dup_num`),
/// used for `-edited.jpg` copies of `.HEIC`/`.PNG` originals and for Live/Motion
/// photo video companions.
fn sidecar_matches_stem(target_stem: &str, target_dup: Option<u32>, sc: &TakeoutSidecar) -> bool {
    if sc.dup_num != target_dup {
        return false;
    }
    let (sc_stem, _) = split_ext(&sc.base_lower);
    if sc_stem == target_stem {
        return true;
    }
    if let Some(ref title) = sc.title_lower {
        let (title_stem, _) = split_ext(title);
        if title_stem == target_stem {
            return true;
        }
    }
    false
}

fn find_direct_sidecar(name_lower: &str, candidates: &[usize], all: &[TakeoutSidecar]) -> Option<usize> {
    let (unnumbered, dup) = split_media_dup_num(name_lower);
    // 1. Exact filename base match.
    if let Some(&idx) = candidates.iter().find(|&&i| {
        let sc = &all[i];
        (sc.dup_num.is_none() && (sc.base_lower == name_lower || sc.raw_base_lower == name_lower))
            || (sc.dup_num == dup && (sc.base_lower == unnumbered || sc.raw_base_lower == unnumbered))
    }) {
        return Some(idx);
    }
    // 2. Exact JSON `"title"` match with matching duplicate number.
    if let Some(&idx) = candidates.iter().find(|&&i| {
        let sc = &all[i];
        sc.dup_num == dup
            && sc
                .title_lower
                .as_deref()
                .is_some_and(|t| t == unnumbered || t == name_lower)
    }) {
        return Some(idx);
    }
    // 3. Truncated prefix match.
    candidates
        .iter()
        .copied()
        .find(|&i| sidecar_matches_exact_or_truncated(name_lower, &unnumbered, dup, &all[i]))
}

/// Matches a media filename against Takeout sidecars in the same logical folder.
fn match_takeout_sidecar(media_name: &str, candidates: &[usize], all: &[TakeoutSidecar]) -> Option<usize> {
    if candidates.is_empty() {
        return None;
    }
    let name_lower: String = media_name.nfc().collect::<String>().to_lowercase();

    // 1. Direct match (classic, supplemental-metadata, truncated, moved (n)).
    if let Some(idx) = find_direct_sidecar(&name_lower, candidates, all) {
        return Some(idx);
    }

    // 2. `-edited` (and localized suffixes) match original's sidecar.
    if let Some(orig_lower) = strip_edited_suffix(&name_lower) {
        if let Some(idx) = find_direct_sidecar(&orig_lower, candidates, all) {
            return Some(idx);
        }
        // Cross-extension edited copy (e.g. IMG_1234-edited.jpg from IMG_1234.HEIC.json).
        let (unnumbered, dup) = split_media_dup_num(&orig_lower);
        let (orig_stem, _) = split_ext(&unnumbered);
        if let Some(idx) = candidates
            .iter()
            .copied()
            .find(|&i| sidecar_matches_stem(orig_stem, dup, &all[i]))
        {
            return Some(idx);
        }
    }

    // 3. Live Photo / Motion Photo companion video matching still's sidecar.
    if media_type(media_name) == Some(MediaType::Video) {
        let (unnumbered, dup) = split_media_dup_num(&name_lower);
        let (stem, _) = split_ext(&unnumbered);
        let mut alt_stems = vec![stem.to_owned(), format!("{stem}.mp")];
        if let Some(no_mp) = stem.strip_suffix(".mp")
            && !no_mp.is_empty()
        {
            alt_stems.push(no_mp.to_owned());
        }
        for s in &alt_stems {
            if let Some(idx) = candidates
                .iter()
                .copied()
                .find(|&i| sidecar_matches_stem(s, dup, &all[i]))
            {
                return Some(idx);
            }
        }
    }

    None
}

/// Cross-folder fallback used only when a photo had no sidecar in its own
/// logical folder: accepts a match only if it is unambiguous (exactly one
/// matching sidecar across all sources).
fn match_takeout_sidecar_unique(
    media_name: &str,
    all_indices: &[usize],
    all: &[TakeoutSidecar],
) -> Option<usize> {
    let name_lower: String = media_name.nfc().collect::<String>().to_lowercase();
    let (unnumbered, dup) = split_media_dup_num(&name_lower);
    let mut matches = all_indices
        .iter()
        .copied()
        .filter(|&i| sidecar_matches_exact_or_truncated(&name_lower, &unnumbered, dup, &all[i]));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

/// Canonical stem used to pair a Live Photo or Motion Photo still with its
/// companion video in the same logical folder.
fn companion_key(mf: &MediaFile) -> (String, String, Option<u32>) {
    let lower: String = mf.name.nfc().collect::<String>().to_lowercase();
    let (unnumbered, dup) = split_media_dup_num(&lower);
    let (stem, _) = split_ext(&unnumbered);
    let stem = stem.strip_suffix(".mp").unwrap_or(stem);
    (mf.logical_folder.clone(), stem.to_owned(), dup)
}

/// Shares `taken`, `favorite`, and album membership between Live Photo /
/// Motion Photo pairs (still + companion video) in the same logical folder.
fn propagate_companion_metadata(media: &[MediaFile], resolved: &mut [ResolvedMeta]) {
    let mut groups: HashMap<(String, String, Option<u32>), Vec<usize>> = HashMap::new();
    for (idx, mf) in media.iter().enumerate() {
        groups.entry(companion_key(mf)).or_default().push(idx);
    }

    for indices in groups.values() {
        let has_photo = indices.iter().any(|&i| media[i].media_kind == MediaType::Photo);
        let has_video = indices.iter().any(|&i| media[i].media_kind == MediaType::Video);
        if !has_photo || !has_video {
            continue;
        }
        // Prefer the still photo's `taken`, falling back to the video's.
        let taken = indices
            .iter()
            .filter(|&&i| media[i].media_kind == MediaType::Photo)
            .find_map(|&i| resolved[i].taken_utc_secs)
            .or_else(|| indices.iter().find_map(|&i| resolved[i].taken_utc_secs));
        let favorite = indices.iter().any(|&i| resolved[i].favorite);
        let any_matched = indices.iter().any(|&i| resolved[i].matched);
        let mut albums = BTreeSet::new();
        for &i in indices {
            for a in &resolved[i].albums {
                albums.insert(a.clone());
            }
        }
        for &i in indices {
            if resolved[i].taken_utc_secs.is_none() {
                resolved[i].taken_utc_secs = taken;
            }
            resolved[i].favorite |= favorite;
            resolved[i].matched |= any_matched;
            for a in &albums {
                resolved[i].albums.insert(a.clone());
            }
        }
    }
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().into())
}

// ---------------------------------------------------------------------------
// Hand-written RFC 4180 CSV parser and iCloud date parser

/// Parses an RFC 4180 CSV document, stripping any leading UTF-8 BOM and
/// handling quoted fields, embedded commas, escaped quotes (`""`), and
/// CRLF/LF/CR line endings.
pub(crate) fn parse_csv(input: &str) -> Vec<Vec<String>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => field.push(other),
            }
        }
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].is_empty()) {
            rows.push(row);
        }
    }

    rows
}

fn find_csv_column(header: &[String], wanted: &[&str]) -> Option<usize> {
    header.iter().position(|col| {
        let c = col.trim().to_ascii_lowercase();
        wanted.iter().any(|&w| c == w)
    })
}

fn is_truthy_csv(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1")
}

/// Parses an iCloud `Photo Details.csv` timestamp (GMT/UTC) into UTC Unix
/// seconds.
///
/// Supports Apple's standard export format:
/// `"Monday January 1, 2024 12:34 PM GMT"` (with optional weekday, optional
/// seconds, and `GMT` or `UTC`), as well as ISO-8601 UTC strings like
/// `"2024-01-01T12:34:56Z"` or `"2024-01-01 12:34:56 GMT"`.
pub(crate) fn parse_icloud_date_utc_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(ts) = parse_iso8601_utc(s) {
        return Some(ts);
    }
    parse_apple_human_utc(s)
}

fn parse_iso8601_utc(s: &str) -> Option<i64> {
    // Expect `YYYY-MM-DD[T ]HH:MM[:SS][.frac][Z| GMT| UTC]`
    let s = s
        .trim_end_matches(|c: char| c.is_ascii_whitespace())
        .strip_suffix("GMT")
        .or_else(|| s.strip_suffix("UTC"))
        .or_else(|| s.strip_suffix('Z'))
        .or_else(|| s.strip_suffix('z'))
        .unwrap_or(s)
        .trim();
    let (date, time) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() {
        return None;
    }
    let time_no_frac = time.split('.').next()?;
    let mut t = time_no_frac.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let min: u32 = t.next()?.parse().ok()?;
    let sec: u32 = match t.next() {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    if t.next().is_some() {
        return None;
    }
    civil_to_unix_secs(year, month, day, hour, min, sec)
}

fn parse_apple_human_utc(s: &str) -> Option<i64> {
    // Normalize commas into whitespace so `"January 1, 2024"` and
    // `"January 1,2024"` both tokenize cleanly.
    let replaced = s.replace(',', " ");
    let mut tokens: Vec<&str> = replaced.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    // Optional leading weekday.
    if is_weekday(tokens[0]) {
        tokens.remove(0);
    }
    // Optional trailing timezone (`GMT` / `UTC`).
    if let Some(&last) = tokens.last()
        && (last.eq_ignore_ascii_case("gmt") || last.eq_ignore_ascii_case("utc"))
    {
        tokens.pop();
    }
    // Remaining: `Month Day Year HH:MM[:SS] [AM|PM]`
    if tokens.len() < 4 || tokens.len() > 5 {
        return None;
    }
    let month = parse_month(tokens[0])?;
    let day: u32 = tokens[1].parse().ok()?;
    let year: i64 = tokens[2].parse().ok()?;
    let mut time_parts = tokens[3].split(':');
    let mut hour: u32 = time_parts.next()?.parse().ok()?;
    let min: u32 = time_parts.next()?.parse().ok()?;
    let sec: u32 = match time_parts.next() {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    if time_parts.next().is_some() {
        return None;
    }
    if let Some(&ampm) = tokens.get(4) {
        if ampm.eq_ignore_ascii_case("am") {
            if hour == 0 || hour > 12 {
                return None;
            }
            if hour == 12 {
                hour = 0;
            }
        } else if ampm.eq_ignore_ascii_case("pm") {
            if hour == 0 || hour > 12 {
                return None;
            }
            if hour != 12 {
                hour += 12;
            }
        } else {
            return None;
        }
    }
    civil_to_unix_secs(year, month, day, hour, min, sec)
}

fn is_weekday(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "monday"
            | "tuesday"
            | "wednesday"
            | "thursday"
            | "friday"
            | "saturday"
            | "sunday"
            | "mon"
            | "tue"
            | "wed"
            | "thu"
            | "fri"
            | "sat"
            | "sun"
    )
}

fn parse_month(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "january" | "jan" => Some(1),
        "february" | "feb" => Some(2),
        "march" | "mar" => Some(3),
        "april" | "apr" => Some(4),
        "may" => Some(5),
        "june" | "jun" => Some(6),
        "july" | "jul" => Some(7),
        "august" | "aug" => Some(8),
        "september" | "sep" | "sept" => Some(9),
        "october" | "oct" => Some(10),
        "november" | "nov" => Some(11),
        "december" | "dec" => Some(12),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sidecar(name: &str, title: Option<&str>, ts: i64) -> TakeoutSidecar {
        let (base_lower, raw_base_lower, dup_num) = parse_sidecar_name(name);
        TakeoutSidecar {
            logical_folder: "Photos from 2023".into(),
            base_lower,
            raw_base_lower,
            dup_num,
            title_lower: title.map(|t| t.nfc().collect::<String>().to_lowercase()),
            taken_utc_secs: Some(ts),
            favorite: false,
        }
    }

    #[test]
    fn year_folders_localized() {
        assert!(is_year_folder("Photos from 2023"));
        assert!(is_year_folder("Fotos aus 2021"));
        assert!(is_year_folder("Photos de 2019"));
        assert!(is_year_folder("Fotos de 2020"));
        assert!(is_year_folder("Foto del 2022"));
        assert!(is_year_folder("Foto's uit 2024"));
        assert!(is_year_folder("2023 yılına ait fotoğraflar"));
        assert!(is_year_folder("2023 yılından fotoğraflar"));
        assert!(is_year_folder("2023 年の写真"));
        assert!(is_year_folder("Zdjęcia z roku 2023"));
        assert!(!is_year_folder("Summer 2023"));
        assert!(!is_year_folder("Photos from Italy"));
        assert!(!is_year_folder("Photos from 999"));
    }

    #[test]
    fn takeout_sidecar_matching_covers_all_google_rules() {
        let sidecars = vec![
            // 0: classic .json
            mk_sidecar("IMG_0001.jpg.json", Some("IMG_0001.jpg"), 1001),
            // 1: full .supplemental-metadata.json
            mk_sidecar(
                "IMG_0002.jpg.supplemental-metadata.json",
                Some("IMG_0002.jpg"),
                1002,
            ),
            // 2: truncated .supplemental-metad.json
            mk_sidecar(
                "PXL_20230715_123456.jpg.supplemental-metad.json",
                Some("PXL_20230715_123456.jpg"),
                1003,
            ),
            // 3: truncated .suppl.json
            mk_sidecar(
                "PXL_20230715_123456789_LONGNAME_1234.jpg.suppl.json",
                Some("PXL_20230715_123456789_LONGNAME_1234.jpg"),
                1004,
            ),
            // 4: truncated right at the dot (..json)
            mk_sidecar(
                "01234567890123456789012345678901234567890.jpg..json",
                Some("01234567890123456789012345678901234567890.jpg"),
                1005,
            ),
            // 5: truncated before the extension (46 chars + .json)
            mk_sidecar(
                "very_long_photo_name_0123456789012345678901234.json",
                Some("very_long_photo_name_012345678901234567890123456789.jpg"),
                1006,
            ),
            // 6: moved (1) suffix
            mk_sidecar("IMG_0001.jpg(1).json", Some("IMG_0001.jpg"), 1007),
            // 7: moved (2) suffix with supplemental-metadata
            mk_sidecar(
                "IMG_0001.jpg.supplemental-metadata(2).json",
                Some("IMG_0001.jpg"),
                1008,
            ),
            // 8: HEIC original for Live Photo + edited.jpg
            mk_sidecar("IMG_5000.HEIC.json", Some("IMG_5000.HEIC"), 1009),
            // 9: Motion photo .MP.jpg
            mk_sidecar(
                "PXL_20230801_100000.MP.jpg.supplemental-met.json",
                Some("PXL_20230801_100000.MP.jpg"),
                1010,
            ),
        ];
        let all: Vec<usize> = (0..sidecars.len()).collect();
        let ts = |name: &str| {
            match_takeout_sidecar(name, &all, &sidecars).and_then(|i| sidecars[i].taken_utc_secs)
        };

        assert_eq!(ts("IMG_0001.jpg"), Some(1001));
        assert_eq!(ts("IMG_0002.jpg"), Some(1002));
        assert_eq!(ts("PXL_20230715_123456.jpg"), Some(1003));
        assert_eq!(ts("PXL_20230715_123456789_LONGNAME_1234.jpg"), Some(1004));
        assert_eq!(ts("01234567890123456789012345678901234567890.jpg"), Some(1005));
        assert_eq!(
            ts("very_long_photo_name_012345678901234567890123456789.jpg"),
            Some(1006)
        );
        // Media filename itself truncated before extension too.
        assert_eq!(
            ts("very_long_photo_name_01234567890123456789012345.jpg"),
            Some(1006)
        );
        // Moved (1) and (2)
        assert_eq!(ts("IMG_0001(1).jpg"), Some(1007));
        assert_eq!(ts("IMG_0001(2).jpg"), Some(1008));
        // Unmatched (3) must NOT steal IMG_0001.jpg.json
        assert_eq!(ts("IMG_0001(3).jpg"), None);
        // Edited copies (English, German, French, Turkish)
        assert_eq!(ts("IMG_0001-edited.jpg"), Some(1001));
        assert_eq!(ts("IMG_0001-bearbeitet.jpg"), Some(1001));
        assert_eq!(ts("IMG_0001-modifié.jpg"), Some(1001));
        assert_eq!(ts("IMG_0001-düzenlendi.jpg"), Some(1001));
        assert_eq!(ts("IMG_0001-edited(1).jpg"), Some(1007));
        assert_eq!(ts("IMG_0001(1)-edited.jpg"), Some(1007));
        // Cross-extension edited copy (HEIC -> -edited.jpg)
        assert_eq!(ts("IMG_5000-edited.jpg"), Some(1009));
        // Live Photo companion MOV
        assert_eq!(ts("IMG_5000.MOV"), Some(1009));
        // Motion Photo companion video (with or without .MP)
        assert_eq!(ts("PXL_20230801_100000.MP.jpg"), Some(1010));
        assert_eq!(ts("PXL_20230801_100000.mp4"), Some(1010));
        assert_eq!(ts("PXL_20230801_100000.MP.mp4"), Some(1010));
        // No sidecar
        assert_eq!(ts("UNKNOWN_9999.jpg"), None);
    }

    #[test]
    fn csv_parser_handles_quotes_commas_and_crlf() {
        let raw = "\u{feff}imgName,favorite,originalCreationDate\r\n\
                   \"Beach, 2023.jpg\",yes,\"Monday January 1, 2024 12:34 PM GMT\"\r\n\
                   \"Quote \"\"Test\"\".HEIC\",no,\"Tuesday October 24, 2023 9:05 AM GMT\"\n\
                   plain.png,yes,2023-07-15T14:30:00Z";
        let rows = parse_csv(raw);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0], vec!["imgName", "favorite", "originalCreationDate"]);
        assert_eq!(
            rows[1],
            vec!["Beach, 2023.jpg", "yes", "Monday January 1, 2024 12:34 PM GMT"]
        );
        assert_eq!(
            rows[2],
            vec![
                "Quote \"Test\".HEIC",
                "no",
                "Tuesday October 24, 2023 9:05 AM GMT"
            ]
        );
        assert_eq!(rows[3], vec!["plain.png", "yes", "2023-07-15T14:30:00Z"]);
    }

    #[test]
    fn icloud_date_parser() {
        // Monday January 1, 2024 12:34 PM GMT -> 2024-01-01 12:34:00 UTC
        assert_eq!(
            parse_icloud_date_utc_secs("Monday January 1, 2024 12:34 PM GMT"),
            civil_to_unix_secs(2024, 1, 1, 12, 34, 0)
        );
        // 12:05 AM -> 00:05
        assert_eq!(
            parse_icloud_date_utc_secs("Sunday July 15, 2023 12:05 AM GMT"),
            civil_to_unix_secs(2023, 7, 15, 0, 5, 0)
        );
        // 3:45:12 PM -> 15:45:12
        assert_eq!(
            parse_icloud_date_utc_secs("Tuesday October 24, 2023 3:45:12 PM UTC"),
            civil_to_unix_secs(2023, 10, 24, 15, 45, 12)
        );
        // ISO-8601
        assert_eq!(
            parse_icloud_date_utc_secs("2023-07-15T14:30:45Z"),
            civil_to_unix_secs(2023, 7, 15, 14, 30, 45)
        );
        assert!(parse_icloud_date_utc_secs("not a date").is_none());
    }

    #[test]
    fn album_name_normalization() {
        assert_eq!(
            normalize_album_name("  Trip 05/2023  "),
            Some("Trip 05-2023".into())
        );
        assert_eq!(normalize_album_name("Cafe\u{301}"), Some("Café".into()));
        assert_eq!(normalize_album_name("   "), None);
        assert_eq!(normalize_album_name(".."), None);
    }
}

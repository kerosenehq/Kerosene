//! The photo timeline: what is in it, in which order, and the quick filters
//! (favorites, videos, RAW, screenshots, panoramas). Shared by the browser
//! and the phone so both show the same thing.
//!
//! Screenshots and panoramas are guesses from what the record holds: a
//! screenshot's name or a PNG with no camera; a panorama's name or a photo
//! at least twice as wide as it is tall.

use kerosene_crypto::{MediaKind, NodeId};

use crate::media::{MediaType, PHOTO_EXTENSIONS, media_type};
use crate::tree::{Entry, Tree};

/// A timeline filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Everything.
    All,
    /// Marked as favorites.
    Favorites,
    /// Videos.
    Videos,
    /// Camera RAW files.
    Raw,
    /// Screenshots (a guess).
    Screenshots,
    /// Panoramas (a guess).
    Panoramas,
}

impl Filter {
    /// Parses the name the web app and the phone use.
    pub fn parse(s: &str) -> Option<Filter> {
        Some(match s {
            "" | "all" => Filter::All,
            "favorites" => Filter::Favorites,
            "videos" => Filter::Videos,
            "raw" => Filter::Raw,
            "screenshots" => Filter::Screenshots,
            "panoramas" => Filter::Panoramas,
            _ => return None,
        })
    }
}

/// Photo formats that are not camera RAW.
const COMMON: &[&str] = &[
    "jpg", "jpeg", "jfif", "png", "gif", "webp", "heic", "heif", "avif", "tif", "tiff",
];

/// Names screenshots get from phones and desktops, lowercase.
const SCREENSHOT_NAMES: &[&str] = &[
    "screenshot",
    "screen shot",
    "screen_shot",
    "ekran görüntüsü",
    "ekran_görüntüsü",
    "bildschirmfoto",
    "capture d’écran",
    "capture d'écran",
    "captura de pantalla",
    "schermata",
    "скриншот",
];

fn ext(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// True for a video.
pub fn is_video(e: &Entry) -> bool {
    e.record.media == Some(MediaKind::Video) || media_type(e.name()) == Some(MediaType::Video)
}

/// True for a camera RAW file.
pub fn is_raw(e: &Entry) -> bool {
    let x = ext(e.name());
    PHOTO_EXTENSIONS.contains(&x.as_str()) && !COMMON.contains(&x.as_str())
}

/// True for what looks like a screenshot.
pub fn is_screenshot(e: &Entry) -> bool {
    if is_video(e) {
        return false;
    }
    let name = e.name().to_lowercase();
    SCREENSHOT_NAMES.iter().any(|s| name.contains(s)) || (ext(&name) == "png" && e.record.camera.is_none())
}

/// True for what looks like a panorama.
pub fn is_panorama(e: &Entry) -> bool {
    if is_video(e) || is_screenshot(e) {
        return false;
    }
    let name = e.name().to_lowercase();
    if name.starts_with("pano_") || name.starts_with("pano-") || name.contains("panorama") {
        return true;
    }
    matches!((e.record.width, e.record.height), (Some(w), Some(h)) if h > 0 && w >= 2 * h)
}

/// True if the item passes the filter.
pub fn matches(filter: Filter, e: &Entry) -> bool {
    match filter {
        Filter::All => true,
        Filter::Favorites => e.record.favorite.is_some(),
        Filter::Videos => is_video(e),
        Filter::Raw => is_raw(e),
        Filter::Screenshots => is_screenshot(e),
        Filter::Panoramas => is_panorama(e),
    }
}

/// When an item was taken, or failing that last changed: its timeline place.
pub fn taken(e: &Entry) -> i64 {
    e.record.taken.unwrap_or(e.record.modified)
}

/// The timeline, newest first: the live photos and videos in Photos, or in
/// one album, that pass the filter.
pub fn timeline(tree: &Tree, album: Option<&NodeId>, filter: Filter) -> Vec<(i64, NodeId)> {
    let mut items: Vec<(i64, NodeId)> = match album {
        Some(a) => tree
            .album_photos(a)
            .into_iter()
            .filter_map(|id| tree.get(&id).map(|e| (id, e)))
            .filter(|(_, e)| matches(filter, e))
            .map(|(id, e)| (taken(e), id))
            .collect(),
        None => tree
            .children(&tree.photos_root())
            .into_iter()
            .filter(|(_, e)| e.is_file() && matches(filter, e))
            .map(|(id, e)| (taken(e), id))
            .collect(),
    };
    items.sort_by(|a, b| b.cmp(a));
    items
}

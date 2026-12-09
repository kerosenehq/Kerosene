//! Content types by file extension. Unknown types are
//! `application/octet-stream`; active content (HTML, SVG, scripts) is never
//! served as such from the vault's origin.

/// The content type for a file name.
pub fn guess(name: &str) -> &'static str {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "heic" | "heif" => "image/heic",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "3gp" => "video/3gpp",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "ogg" | "oga" => "audio/ogg",
        "opus" => "audio/opus",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "csv" | "rs" | "py" | "sh" | "toml" | "yaml" | "yml" | "ini" => {
            "text/plain; charset=utf-8"
        }
        "json" => "application/json",
        "zip" => "application/zip",
        // Never served as active content from the vault's origin.
        "html" | "htm" | "svg" | "js" | "mjs" | "xml" | "xhtml" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// `Content-Disposition` with an RFC 5987 `filename*` (UTF-8,
/// percent-encoded outside RFC 5987's attr-char set).
pub fn disposition(kind: &str, name: &str) -> String {
    let mut out = format!("{kind}; filename*=UTF-8''");
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn active_content_is_never_served_as_such() {
        for n in ["x.html", "x.HTM", "x.svg", "x.js", "x.xhtml"] {
            assert!(super::guess(n).starts_with("text/plain"), "{n}");
        }
        assert_eq!(super::guess("photo.JPG"), "image/jpeg");
        assert_eq!(super::guess("photo.JFIF"), "image/jpeg");
        assert_eq!(super::guess("noext"), "application/octet-stream");
        assert_eq!(
            super::disposition("inline", "Çiçek 1.jpg"),
            "inline; filename*=UTF-8''%C3%87i%C3%A7ek%201.jpg"
        );
    }
}

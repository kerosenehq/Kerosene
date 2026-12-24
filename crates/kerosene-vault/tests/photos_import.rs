//! Integration tests for Google Takeout and iCloud Photos import:
//! sidecar/CSV matching, content deduplication, albums, favorites,
//! EXIF precedence, resume idempotency, crash recovery and plain folders.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use kerosene_crypto::{KdfParams, MediaKind, NodeId, Password, testing};
use kerosene_vault::media::{MediaInfo, MediaUpdate};
use kerosene_vault::{ImportOptions, ImportReport, OpenOptions, Unlock, Vault, import, import_many, verify};

fn kdf() -> KdfParams {
    testing::insecure_params(256, 1, 1).unwrap()
}

fn pw() -> Password {
    Password::new("test-password").unwrap()
}

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "photos-import-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn opts(dir: &Path) -> OpenOptions {
    OpenOptions {
        seen_dir: Some(dir.join("seen")),
        enforce_kdf_floor: false,
        accept_older_state: false,
    }
}

fn new_vault(dir: &Path) -> Vault {
    Vault::init(&dir.join("data"), &pw(), kdf(), &opts(dir))
        .unwrap()
        .0
}

fn reopen(dir: &Path) -> Vault {
    Vault::open(&dir.join("data"), Unlock::Password(&pw()), &opts(dir)).unwrap()
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn photos_by_name(v: &Vault) -> HashMap<String, NodeId> {
    let root = v.tree().photos_root();
    v.tree()
        .children(&root)
        .into_iter()
        .map(|(id, e)| (e.name().to_owned(), id))
        .collect()
}

fn album_names_of(v: &Vault, photo: &NodeId) -> HashSet<String> {
    v.tree()
        .albums_of(photo)
        .into_iter()
        .filter_map(|aid| v.tree().get(&aid).map(|e| e.name().to_owned()))
        .collect()
}

#[test]
fn takeout_fixture_import_dedup_albums_favorites_and_resume() {
    let dir = scratch("takeout");
    let mut v = new_vault(&dir);
    let photos_root = v.tree().photos_root();

    // Pre-create "Favorites Album" to verify a clash adds to the existing
    // album instead of creating "Favorites Album (1)".
    let existing_album = v.change(|e| e.create_album("Favorites Album")).unwrap();

    let part1 = fixtures_dir().join("takeout/part1");
    let part2 = fixtures_dir().join("takeout/part2");

    let r = import_many(
        &mut v,
        &[part1.as_path(), part2.as_path()],
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();

    // 16 unique photos/videos across both parts; 4 duplicate copies merged
    // (IMG_0001.jpg in 2 albums + LIVE_0001.HEIC and LIVE_0001.MOV in 1 album).
    assert_eq!(r.files, 16);
    assert_eq!(r.duplicates_merged, 4);
    assert_eq!(r.metadata_matched, 15);
    assert_eq!(r.metadata_missing, 1);
    assert_eq!(r.taken_from_metadata, 15);
    assert!(r.time_zone.is_some());
    // "Summer 2023 — Coast" is new; "Favorites Album" already existed.
    assert_eq!(r.albums_created, 1);
    // Summer 2023 — Coast has 3 items (IMG_0001, LIVE_0001.HEIC, LIVE_0001.MOV);
    // Favorites Album gained 1 item (IMG_0001).
    assert_eq!(r.album_items_created, 4);
    // Favorites: IMG_0001, IMG_0001-edited, IMG_0001-bearbeitet, IMG_0001-modifié,
    // LIVE_0001.HEIC, LIVE_0001.MOV = 6.
    assert_eq!(r.favorites_set, 6);
    assert_eq!(r.not_media, 0);
    assert_eq!(r.unrecognized_csv, 0);

    let by_name = photos_by_name(&v);
    assert_eq!(by_name.len(), 16, "no duplicate copies imported");

    // Albums: only "Favorites Album" (reused) and "Summer 2023 — Coast" (from metadata.json).
    // Localized "Fotos aus 2022" must NOT become an album.
    let album_names: HashSet<String> = v
        .tree()
        .albums()
        .into_iter()
        .map(|(_, e)| e.name().to_owned())
        .collect();
    assert_eq!(
        album_names,
        HashSet::from(["Favorites Album".to_owned(), "Summer 2023 — Coast".to_owned()])
    );

    // Classic .json + favorited + in both albums.
    let img1 = by_name["IMG_0001.jpg"];
    let img1_taken = v.tree().get(&img1).unwrap().record.taken.unwrap();
    assert!(v.tree().get(&img1).unwrap().record.favorite.is_some());
    assert_eq!(
        album_names_of(&v, &img1),
        HashSet::from(["Favorites Album".to_owned(), "Summer 2023 — Coast".to_owned()])
    );
    assert_eq!(v.tree().album_photos(&existing_album), vec![img1]);

    // Moved (1) suffix got its own timestamp (+3600s) and is not a favorite.
    let img1_dup = by_name["IMG_0001(1).jpg"];
    let img1_dup_taken = v.tree().get(&img1_dup).unwrap().record.taken.unwrap();
    assert_eq!(img1_dup_taken - img1_taken, 3_600_000);
    assert!(v.tree().get(&img1_dup).unwrap().record.favorite.is_none());

    // -edited, -bearbeitet, -modifié all share IMG_0001.jpg's taken & favorite.
    for edited in [
        "IMG_0001-edited.jpg",
        "IMG_0001-bearbeitet.jpg",
        "IMG_0001-modifié.jpg",
    ] {
        let id = by_name[edited];
        let rec = &v.tree().get(&id).unwrap().record;
        assert_eq!(rec.taken, Some(img1_taken), "{edited}");
        assert!(rec.favorite.is_some(), "{edited}");
    }

    // .supplemental-metadata.json, .supplemental-metad.json, .suppl.json,
    // truncated-before-extension, split-across-parts, and German year folder.
    for (name, delta_hours) in [
        ("IMG_0002.jpg", 2),
        ("PXL_20230715_123456.jpg", 3),
        ("PXL_20230715_123456789_LONGNAME_1234.jpg", 4),
        ("very_long_photo_name_012345678901234567890123456789.jpg", 5),
        ("LIVE_0001.HEIC", 6),
        ("LIVE_0001.MOV", 6),
        ("SPLIT_PART.jpg", 7),
    ] {
        let id = by_name[name];
        let rec = &v.tree().get(&id).unwrap().record;
        assert_eq!(
            rec.taken,
            Some(img1_taken + delta_hours * 3_600_000),
            "wrong taken for {name}"
        );
    }

    // Live Photo pair: both HEIC and MOV share taken, favorite, and album.
    let live_heic = by_name["LIVE_0001.HEIC"];
    let live_mov = by_name["LIVE_0001.MOV"];
    assert_eq!(
        v.tree().get(&live_heic).unwrap().record.taken,
        v.tree().get(&live_mov).unwrap().record.taken
    );
    assert!(v.tree().get(&live_heic).unwrap().record.favorite.is_some());
    assert!(v.tree().get(&live_mov).unwrap().record.favorite.is_some());
    assert_eq!(
        album_names_of(&v, &live_heic),
        HashSet::from(["Summer 2023 — Coast".to_owned()])
    );
    assert_eq!(
        album_names_of(&v, &live_mov),
        HashSet::from(["Summer 2023 — Coast".to_owned()])
    );

    // Motion Photo pair: .MP.jpg and .mp4 share taken.
    let mp_jpg = by_name["PXL_20230801_100000.MP.jpg"];
    let mp_vid = by_name["PXL_20230801_100000.mp4"];
    assert!(v.tree().get(&mp_jpg).unwrap().record.taken.is_some());
    assert_eq!(
        v.tree().get(&mp_jpg).unwrap().record.taken,
        v.tree().get(&mp_vid).unwrap().record.taken
    );

    // German year folder photo imported with its sidecar time and no albums.
    let de = by_name["DE_0001.jpg"];
    assert!(v.tree().get(&de).unwrap().record.taken.is_some());
    assert!(album_names_of(&v, &de).is_empty());

    // File with no sidecar imported with taken = None.
    let no_sc = by_name["NO_SIDECAR.jpg"];
    assert_eq!(v.tree().get(&no_sc).unwrap().record.taken, None);
    assert_eq!(v.tree().get(&no_sc).unwrap().record.favorite, None);

    // EXIF stays authoritative when set_media runs later:
    // - with EXIF taken -> EXIF replaces sidecar taken;
    // - without EXIF taken -> sidecar taken stays.
    let exif_time = 1_700_111_222_000;
    let img2 = by_name["IMG_0002.jpg"];
    let img2_sidecar_taken = v.tree().get(&img2).unwrap().record.taken.unwrap();
    v.change(|e| {
        e.set_media(
            &img1,
            &MediaUpdate {
                info: MediaInfo {
                    kind: Some(MediaKind::Photo),
                    taken: Some(exif_time),
                    ..Default::default()
                },
                derivatives: Vec::new(),
                done: true,
            },
        )?;
        e.set_media(
            &img2,
            &MediaUpdate {
                info: MediaInfo {
                    kind: Some(MediaKind::Photo),
                    taken: None,
                    ..Default::default()
                },
                derivatives: Vec::new(),
                done: true,
            },
        )
    })
    .unwrap();
    assert_eq!(v.tree().get(&img1).unwrap().record.taken, Some(exif_time));
    assert_eq!(
        v.tree().get(&img2).unwrap().record.taken,
        Some(img2_sidecar_taken)
    );

    // A video's own time is UTC moved to some client's time zone: it only
    // dates a file that has no date.
    let undated = by_name["NO_SIDECAR.jpg"];
    let guess = MediaUpdate {
        info: MediaInfo {
            taken_fallback: Some(1_600_000_000_000),
            ..Default::default()
        },
        derivatives: Vec::new(),
        done: true,
    };
    v.change(|e| {
        e.set_media(&live_mov, &guess)?;
        e.set_media(&undated, &guess)
    })
    .unwrap();
    let taken = |id| v.tree().get(id).unwrap().record.taken;
    assert_eq!(taken(&live_mov), taken(&live_heic), "sidecar time stays");
    assert_eq!(taken(&undated), Some(1_600_000_000_000));

    // Full cryptographic verification passes.
    assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

    // Reopen and run a second import: must change nothing at all.
    drop(v);
    let mut v = reopen(&dir);
    let seq_before = v.tree().seq();
    let again = import_many(
        &mut v,
        &[part1.as_path(), part2.as_path()],
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(again.files, 0);
    assert_eq!(again.skipped_existing, 20);
    assert_eq!(again.duplicates_merged, 0);
    assert_eq!(again.albums_created, 0);
    assert_eq!(again.album_items_created, 0);
    assert_eq!(again.favorites_set, 0);
    assert_eq!(again.metadata_matched, 0);
    assert_eq!(again.metadata_missing, 0);
    assert_eq!(again.taken_from_metadata, 0);
    assert!(again.time_zone.is_none());
    assert_eq!(v.tree().seq(), seq_before, "second run makes no vault writes");
    assert_eq!(
        v.tree().get(&img1).unwrap().record.taken,
        Some(exif_time),
        "re-run does not clobber EXIF taken"
    );
}

#[test]
fn icloud_fixture_import_and_unknown_csv_layout() {
    let dir = scratch("icloud");
    let mut v = new_vault(&dir);
    let photos_root = v.tree().photos_root();
    let icloud_src = fixtures_dir().join("icloud");

    let r = import(
        &mut v,
        &icloud_src,
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(r.files, 5);
    assert_eq!(r.metadata_matched, 4);
    assert_eq!(r.metadata_missing, 1);
    assert_eq!(r.taken_from_metadata, 4);
    assert!(r.time_zone.is_some());
    assert_eq!(r.albums_created, 2);
    // Coast Trip: Beach + ICLOUD_LIVE.HEIC + ICLOUD_LIVE.MOV (3); Highlights: Beach (1).
    assert_eq!(r.album_items_created, 4);
    // Beach, ICLOUD_LIVE.HEIC, ICLOUD_LIVE.MOV = 3.
    assert_eq!(r.favorites_set, 3);
    assert_eq!(r.unrecognized_csv, 0);

    let by_name = photos_by_name(&v);
    let beach = by_name["Beach, 2023.jpg"];
    assert!(v.tree().get(&beach).unwrap().record.taken.is_some());
    assert!(v.tree().get(&beach).unwrap().record.favorite.is_some());
    assert_eq!(
        album_names_of(&v, &beach),
        HashSet::from(["Coast Trip".to_owned(), "Highlights".to_owned()])
    );

    // Live Photo companion MOV inherits taken, favorite, and album from HEIC.
    let heic = by_name["ICLOUD_LIVE.HEIC"];
    let mov = by_name["ICLOUD_LIVE.MOV"];
    assert!(v.tree().get(&heic).unwrap().record.taken.is_some());
    assert_eq!(
        v.tree().get(&heic).unwrap().record.taken,
        v.tree().get(&mov).unwrap().record.taken
    );
    assert!(v.tree().get(&mov).unwrap().record.favorite.is_some());
    assert_eq!(album_names_of(&v, &mov), HashSet::from(["Coast Trip".to_owned()]));

    let plain = by_name["ICLOUD_PLAIN.jpg"];
    assert!(v.tree().get(&plain).unwrap().record.taken.is_some());
    assert!(v.tree().get(&plain).unwrap().record.favorite.is_none());

    let no_meta = by_name["ICLOUD_NO_META.jpg"];
    assert_eq!(v.tree().get(&no_meta).unwrap().record.taken, None);

    assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

    // Second run changes nothing.
    let seq = v.tree().seq();
    let again = import(
        &mut v,
        &icloud_src,
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(again.files, 0);
    assert_eq!(again.skipped_existing, 5);
    assert_eq!(again.albums_created, 0);
    assert_eq!(again.album_items_created, 0);
    assert_eq!(v.tree().seq(), seq);

    // Unknown iCloud CSV column layout: files still import without metadata,
    // and counts report the unrecognized CSVs.
    let bad_dir = scratch("icloud-unknown-csv");
    let mut v2 = new_vault(&bad_dir);
    let root2 = v2.tree().photos_root();
    let exp = bad_dir.join("export");
    fs::create_dir_all(exp.join("Photos")).unwrap();
    fs::create_dir_all(exp.join("Albums")).unwrap();
    fs::write(exp.join("Photo Details.csv"), "colA,colB\nfoo.jpg,2024\n").unwrap();
    fs::write(exp.join("Albums/Mystery.csv"), "unknownHeader\nfoo.jpg\n").unwrap();
    fs::write(exp.join("Photos/foo.jpg"), b"\xff\xd8\xff\xe0dummy\xff\xd9").unwrap();

    let r2 = import(&mut v2, &exp, root2, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(r2.files, 1);
    assert_eq!(r2.metadata_matched, 0);
    assert_eq!(r2.metadata_missing, 1);
    assert_eq!(r2.unrecognized_csv, 2);
    assert_eq!(r2.albums_created, 0);
    assert!(r2.time_zone.is_none());
    assert!(verify(&v2, true, 2, &mut |_, _| {}).unwrap().is_ok());
}

/// Simulates a crash where files were already committed to Photos without
/// their albums/favorites (or a pre-Takeout plain import), then verifies
/// running Takeout import finishes every album without duplicating files.
#[test]
fn half_made_album_recovery_finishes_on_next_run() {
    let dir = scratch("half-album");
    let mut v = new_vault(&dir);
    let photos_root = v.tree().photos_root();

    let src = dir.join("export");
    let year = src.join("Takeout/Google Photos/Photos from 2023");
    let album = src.join("Takeout/Google Photos/Road Trip");
    fs::create_dir_all(&year).unwrap();
    fs::create_dir_all(&album).unwrap();
    let img_bytes = b"\xff\xd8\xff\xe0road-trip-photo\xff\xd9";
    fs::write(year.join("PIC_1.jpg"), img_bytes).unwrap();
    fs::write(album.join("PIC_1.jpg"), img_bytes).unwrap();

    // First import ONLY the plain image (before sidecar/album exists), so
    // PIC_1.jpg is in Photos with no taken, no favorite, no albums.
    let pre = import(
        &mut v,
        &year.join("PIC_1.jpg"),
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(pre.files, 1);
    assert!(v.tree().albums().is_empty());

    // Now add the sidecar and run Takeout import across the full tree.
    fs::write(
        year.join("PIC_1.jpg.json"),
        r#"{"title":"PIC_1.jpg","photoTakenTime":{"timestamp":"1689410400"},"favorited":true}"#,
    )
    .unwrap();
    let recovered = import(&mut v, &src, photos_root, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(recovered.files, 0, "no duplicate copy created");
    assert_eq!(recovered.skipped_existing, 2);
    assert_eq!(recovered.albums_created, 1);
    assert_eq!(recovered.album_items_created, 1);
    assert_eq!(recovered.favorites_set, 1);
    assert_eq!(recovered.taken_from_metadata, 1);

    let by_name = photos_by_name(&v);
    assert_eq!(by_name.len(), 1);
    let pic = by_name["PIC_1.jpg"];
    assert!(v.tree().get(&pic).unwrap().record.taken.is_some());
    assert!(v.tree().get(&pic).unwrap().record.favorite.is_some());
    assert_eq!(album_names_of(&v, &pic), HashSet::from(["Road Trip".to_owned()]));
    assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

    // Next run changes nothing.
    let seq = v.tree().seq();
    let again = import(&mut v, &src, photos_root, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(again.albums_created, 0);
    assert_eq!(again.album_items_created, 0);
    assert_eq!(again.favorites_set, 0);
    assert_eq!(v.tree().seq(), seq);
}

#[test]
fn plain_folder_import_is_unchanged() {
    let dir = scratch("plain");
    let mut v = new_vault(&dir);
    let photos_root = v.tree().photos_root();

    let src = dir.join("plain");
    fs::create_dir_all(src.join("Vacation")).unwrap();
    fs::write(src.join("Vacation/a.jpg"), b"\xff\xd8\xff\xe0plain-a\xff\xd9").unwrap();
    fs::write(src.join("Vacation/notes.txt"), b"hello").unwrap();
    // An unrelated JSON file must not trigger Takeout mode.
    fs::write(src.join("Vacation/settings.json"), r#"{"theme":"dark"}"#).unwrap();

    let r = import(&mut v, &src, photos_root, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(r.files, 1);
    assert_eq!(r.not_media, 2);
    assert_eq!(r.metadata_matched, 0);
    assert_eq!(r.metadata_missing, 0);
    assert_eq!(r.albums_created, 0);
    assert_eq!(r.album_items_created, 0);
    assert_eq!(r.favorites_set, 0);
    assert!(r.time_zone.is_none());
    assert!(v.tree().albums().is_empty());
}

#[test]
fn takeout_skips_photos_already_in_vault_under_another_name() {
    let dir = scratch("in-vault");
    let mut v = new_vault(&dir);
    let photos_root = v.tree().photos_root();
    let part1 = fixtures_dir().join("takeout/part1");
    let part2 = fixtures_dir().join("takeout/part2");
    let img1 = fs::read(part1.join("Takeout/Google Photos/Photos from 2023/IMG_0001.jpg")).unwrap();

    // The phone uploaded IMG_0001.jpg earlier under its own name and time,
    // and another photo of the same size but different bytes.
    let phone = dir.join("phone");
    fs::create_dir_all(&phone).unwrap();
    fs::write(phone.join("PXL_phone_upload.jpg"), &img1).unwrap();
    let mut other = img1.clone();
    *other.last_mut().unwrap() ^= 0xff;
    fs::write(phone.join("PXL_same_size.jpg"), &other).unwrap();
    let r = import(&mut v, &phone, photos_root, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(r.files, 2);
    let uploaded = photos_by_name(&v)["PXL_phone_upload.jpg"];
    let same_size = photos_by_name(&v)["PXL_same_size.jpg"];

    let r = import_many(
        &mut v,
        &[part1.as_path(), part2.as_path()],
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    // 16 unique photos in the export, one of them already in the vault.
    assert_eq!(r.files, 15);
    assert_eq!(r.already_in_vault, 1);
    let by_name = photos_by_name(&v);
    assert_eq!(by_name.len(), 17);
    assert!(!by_name.contains_key("IMG_0001.jpg"), "imported a second copy");

    // The uploaded copy gets the export's albums, favorite and capture time.
    let e = v.tree().get(&uploaded).unwrap();
    assert!(e.record.favorite.is_some());
    assert!(e.record.taken.is_some());
    assert_eq!(
        album_names_of(&v, &uploaded),
        HashSet::from(["Favorites Album".to_owned(), "Summer 2023 — Coast".to_owned()])
    );
    // Same size, other content: left alone.
    let e = v.tree().get(&same_size).unwrap();
    assert!(e.record.favorite.is_none());
    assert!(album_names_of(&v, &same_size).is_empty());
    assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

    // A second run finds everything and writes nothing.
    let seq = v.tree().seq();
    let r = import_many(
        &mut v,
        &[part1.as_path(), part2.as_path()],
        photos_root,
        ImportOptions::default(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(r.files, 0);
    assert_eq!(v.tree().seq(), seq);
}

const Y2019: i64 = 1_560_000_000;
const Y2023: i64 = 1_690_000_000;

fn put(path: PathBuf, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn sidecar(title: &str, taken: i64, favorite: bool) -> Vec<u8> {
    format!(r#"{{"title":"{title}","photoTakenTime":{{"timestamp":"{taken}"}},"favorited":{favorite}}}"#)
        .into_bytes()
}

fn run_import(v: &mut Vault, sources: &[PathBuf]) -> ImportReport {
    let root = v.tree().photos_root();
    import_many(v, sources, root, ImportOptions::default(), &mut |_| {}).unwrap()
}

/// `(taken as a date, favorite, albums)` of the photo with this content size:
/// photos of one name get " (n)" names in an order these tests do not fix.
fn meta_by_size(v: &Vault, size: usize) -> (Option<i64>, bool, Vec<String>) {
    let found: Vec<_> = v
        .tree()
        .children(&v.tree().photos_root())
        .into_iter()
        .filter(|(_, e)| e.record.size == Some(size as u64))
        .collect();
    assert_eq!(found.len(), 1, "one photo of {size} bytes");
    let (id, e) = &found[0];
    let mut albums: Vec<String> = album_names_of(v, id).into_iter().collect();
    albums.sort();
    // Days, so that the test host's time zone does not matter.
    let day = e.record.taken.map(|t| (t + 43_200_000).div_euclid(86_400_000));
    (day, e.record.favorite.is_some(), albums)
}

fn near(day: Option<i64>, utc_secs: i64) -> bool {
    day.is_some_and(|d| (d - utc_secs / 86_400).abs() <= 1)
}

/// Cameras reuse names, uncompressed RAW files share sizes, and unpacking can
/// give every file one time: only the content tells such photos apart.
#[test]
fn same_name_size_and_time_with_other_content_is_imported() {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let raw = |root: &Path, year: &str, byte: u8| {
        let p = root.join(format!("Takeout/Google Photos/Photos from {year}/DSC00001.ARW"));
        put(p.clone(), &[byte; 4096]);
        let f = fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(time).unwrap();
    };

    // Two exports, one after the other.
    let dir = scratch("same-name-two-runs");
    let mut v = new_vault(&dir);
    raw(&dir.join("one"), "2019", 1);
    raw(&dir.join("two"), "2019", 2);
    assert_eq!(run_import(&mut v, &[dir.join("one")]).files, 1);
    let r = run_import(&mut v, &[dir.join("two")]);
    assert_eq!((r.files, r.skipped_existing), (1, 0));
    assert_eq!(photos_by_name(&v).len(), 2);
    // Both are found again.
    for export in ["one", "two"] {
        let r = run_import(&mut v, &[dir.join(export)]);
        assert_eq!((r.files, r.skipped_existing), (0, 1), "{export}");
    }
}

#[test]
fn icloud_parts_keep_their_own_rows_and_albums() {
    let dir = scratch("icloud-parts");
    let mut v = new_vault(&dir);
    let part = |n: u32| dir.join(format!("in/iCloud Photos Part {n} of 2"));
    let details = |rows: &str| format!("imgName,fileChecksum,favorite,originalCreationDate\n{rows}");
    put(part(1).join("Photos/IMG_0001.JPG"), &[1; 101]);
    put(part(2).join("Photos/IMG_0001.JPG"), &[2; 102]);
    put(
        part(1).join("Photos/Photo Details.csv"),
        details("IMG_0001.JPG,a,yes,\"Monday January 7, 2019 10:00 AM GMT\"\n").as_bytes(),
    );
    put(
        part(2).join("Photos/Photo Details.csv"),
        details("IMG_0001.JPG,b,no,\"Monday July 3, 2023 10:00 AM GMT\"\nONLY_ROW_HERE.JPG,c,yes,2023-07-04T10:00:00Z\n")
            .as_bytes(),
    );
    put(part(1).join("Albums/Winter.csv"), b"Images\nIMG_0001.JPG\n");
    put(part(2).join("Albums/Summer.csv"), b"Images\nIMG_0001.JPG\n");
    // Its row is in the other part, and no other file has this name.
    put(part(1).join("Photos/ONLY_ROW_HERE.JPG"), &[3; 103]);
    // A Live Photo in one part does not pair with a video of the other.
    put(part(2).join("Photos/IMG_0001.MOV"), &[4; 104]);

    let r = run_import(&mut v, &[dir.join("in")]);
    assert_eq!((r.files, r.metadata_ambiguous), (4, 0));
    let (day, fav, albums) = meta_by_size(&v, 101);
    assert!(near(day, 1_546_855_200) && fav);
    assert_eq!(albums, ["Winter"]);
    for size in [102, 104] {
        let (day, fav, albums) = meta_by_size(&v, size);
        assert!(near(day, 1_688_378_400) && !fav, "{size}");
        assert_eq!(albums, ["Summer"]);
    }
    let (day, fav, _) = meta_by_size(&v, 103);
    assert!(near(day, 1_688_464_800) && fav);
}

/// When nothing tells which photo a row means, none gets it, and it is counted.
#[test]
fn icloud_ambiguous_names_get_no_metadata() {
    let dir = scratch("icloud-ambiguous");
    let mut v = new_vault(&dir);
    let part = |n: u32| dir.join(format!("in/iCloud Photos Part {n} of 3"));
    for n in 1..=2u32 {
        put(
            part(n).join("Photos/IMG_0001.JPG"),
            &vec![n as u8; 100 + n as usize],
        );
        // Two different rows for one name, and an album list in one part only.
        put(
            part(n).join("Photos/IMG_0002.JPG"),
            &vec![n as u8; 200 + n as usize],
        );
        let csv = "imgName,favorite,originalCreationDate\n\
                   IMG_0002.JPG,yes,2019-01-07T10:00:00Z\nIMG_0002.JPG,no,2023-01-07T10:00:00Z\n";
        put(part(n).join("Photos/Photo Details.csv"), csv.as_bytes());
    }
    put(part(1).join("Albums/Trip.csv"), b"Images\nIMG_0001.JPG\n");
    let csv = b"imgName,favorite,originalCreationDate\nIMG_0001.JPG,yes,2019-01-07T10:00:00Z\n";
    put(part(3).join("Photos/Photo Details.csv"), csv);

    let r = run_import(&mut v, &[dir.join("in")]);
    assert_eq!((r.files, r.metadata_matched, r.metadata_ambiguous), (4, 0, 4));
    for size in [101, 102, 201, 202] {
        assert_eq!(meta_by_size(&v, size), (None, false, vec![]), "{size}");
    }
}

#[test]
fn a_video_with_its_own_metadata_is_not_a_live_photo() {
    let dir = scratch("own-video");
    let mut v = new_vault(&dir);
    let icloud = dir.join("in/iCloud Photos");
    put(icloud.join("Photos/IMG_0002.HEIC"), &[1; 101]);
    put(icloud.join("Photos/IMG_0002.MOV"), &[2; 102]);
    put(
        icloud.join("Photos/Photo Details.csv"),
        b"imgName,favorite,originalCreationDate\n\
          IMG_0002.HEIC,yes,2023-07-01T10:00:00Z\nIMG_0002.MOV,no,2017-01-01T10:00:00Z\n",
    );
    put(icloud.join("Albums/Wedding.csv"), b"Images\nIMG_0002.HEIC\n");
    run_import(&mut v, &[dir.join("in")]);
    assert_eq!(meta_by_size(&v, 101).2, ["Wedding"]);
    let (day, fav, albums) = meta_by_size(&v, 102);
    assert!(near(day, 1_483_264_800) && !fav && albums.is_empty());

    // The same in a Takeout, where a still of another format shares the stem too.
    let dir = scratch("own-video-takeout");
    let mut v = new_vault(&dir);
    let year = dir.join("Takeout/Google Photos/Photos from 2023");
    for (name, size, taken, fav) in [
        ("IMG_1.HEIC", 101, Y2023, true),
        ("IMG_1.MOV", 102, Y2019, false),
        ("IMG_2.HEIC", 103, Y2023, true),
        ("IMG_2.JPG", 104, Y2019, false),
    ] {
        put(year.join(name), &vec![1; size]);
        put(year.join(format!("{name}.json")), &sidecar(name, taken, fav));
    }
    put(year.join("IMG_2.MOV"), &[1; 105]);
    let r = run_import(&mut v, &[dir.join("Takeout")]);
    let (day, fav, _) = meta_by_size(&v, 102);
    assert!(near(day, Y2019) && !fav);
    assert!(!meta_by_size(&v, 104).1);
    // Two stills disagree: the video gets neither.
    assert_eq!(meta_by_size(&v, 105), (None, false, vec![]));
    assert_eq!(r.metadata_ambiguous, 1);
}

#[test]
fn a_sidecar_is_not_given_to_another_photo_of_the_same_name() {
    // 2023 has no sidecar; 2019's belongs to 2019's photo.
    let dir = scratch("other-year");
    let mut v = new_vault(&dir);
    let g = dir.join("Takeout/Google Photos");
    let s = sidecar("IMG_0001.jpg", Y2019, true);
    put(g.join("Photos from 2019/IMG_0001.jpg"), &[1; 101]);
    put(g.join("Photos from 2019/IMG_0001.jpg.json"), &s);
    put(g.join("Photos from 2023/IMG_0001.jpg"), &[2; 102]);
    // Nor is one whose photo is missing from the export.
    put(
        g.join("Photos from 2019/IMG_0009.jpg.json"),
        &sidecar("IMG_0009.jpg", Y2019, true),
    );
    put(g.join("Photos from 2023/IMG_0009.jpg"), &[2; 103]);
    // A photo of another name in an album folder still finds its sidecar.
    put(g.join("Trip/IMG_0005.jpg"), &[3; 104]);
    put(
        g.join("Photos from 2023/IMG_0005.jpg.json"),
        &sidecar("IMG_0005.jpg", Y2023, true),
    );
    run_import(&mut v, &[dir.join("Takeout")]);
    let (day, fav, _) = meta_by_size(&v, 101);
    assert!(near(day, Y2019) && fav);
    assert_eq!(meta_by_size(&v, 102), (None, false, vec![]));
    assert_eq!(meta_by_size(&v, 103), (None, false, vec![]));
    let (day, fav, albums) = meta_by_size(&v, 104);
    assert!(near(day, Y2023) && fav);
    assert_eq!(albums, ["Trip"]);

    // Two people's exports hold the same folder and file names.
    let dir = scratch("two-accounts");
    let mut v = new_vault(&dir);
    for (who, size, taken, fav) in [("a", 101, Y2023, true), ("b", 102, Y2023 + 9 * 86_400, false)] {
        let year = dir.join(who).join("Takeout/Google Photos/Photos from 2023");
        put(year.join("IMG_0001.jpg"), &vec![1; size]);
        put(
            year.join("IMG_0001.jpg.json"),
            &sidecar("IMG_0001.jpg", taken, fav),
        );
    }
    run_import(&mut v, &[dir.join("a"), dir.join("b")]);
    let (day, fav, _) = meta_by_size(&v, 101);
    assert!(near(day, Y2023) && fav);
    let (day, fav, _) = meta_by_size(&v, 102);
    assert!(near(day, Y2023 + 9 * 86_400) && !fav);
}

#[test]
fn year_folders_passed_as_sources_stay_apart() {
    let dir = scratch("year-sources");
    let mut v = new_vault(&dir);
    let year = |y: u32| dir.join(format!("Photos from {y}"));
    for (y, size, taken, fav) in [(2019, 101, Y2019, true), (2023, 102, Y2023, false)] {
        put(year(y).join("IMG_0001.jpg"), &vec![1; size]);
        put(
            year(y).join("IMG_0001.jpg.json"),
            &sidecar("IMG_0001.jpg", taken, fav),
        );
    }
    run_import(&mut v, &[year(2019), year(2023)]);
    let (day, fav, _) = meta_by_size(&v, 101);
    assert!(near(day, Y2019) && fav);
    let (day, fav, _) = meta_by_size(&v, 102);
    assert!(near(day, Y2023) && !fav);
}

#[test]
fn long_names_that_differ_after_the_cut_keep_their_own_sidecars() {
    let dir = scratch("long-names");
    let mut v = new_vault(&dir);
    let year = dir.join("Takeout/Google Photos/Photos from 2023");
    // Google cuts sidecar names at 46 characters.
    let cut = "Our long holiday in the mountains of Austria 0";
    assert_eq!(cut.len(), 46);
    for (n, size) in [(1, 101), (2, 102), (3, 103)] {
        put(year.join(format!("{cut}{n}.jpg")), &vec![1; size]);
    }
    put(
        year.join(format!("{cut}.json")),
        &sidecar(&format!("{cut}1.jpg"), Y2019, true),
    );
    put(
        year.join(format!("{cut}(1).json")),
        &sidecar(&format!("{cut}2.jpg"), Y2023, false),
    );
    run_import(&mut v, &[dir.join("Takeout")]);
    let (day, fav, _) = meta_by_size(&v, 101);
    assert!(near(day, Y2019) && fav);
    let (day, fav, _) = meta_by_size(&v, 102);
    assert!(near(day, Y2023) && !fav);
    // The third has no sidecar.
    assert_eq!(meta_by_size(&v, 103), (None, false, vec![]));
}

#[test]
fn oversized_metadata_and_absurd_dates_are_left_out() {
    let dir = scratch("oversized");
    let mut v = new_vault(&dir);
    let year = dir.join("Takeout/Google Photos/Photos from 2023");
    put(year.join("A.jpg"), &[1; 101]);
    put(
        year.join("A.jpg.json"),
        &sidecar("A.jpg", 99_999_999_999_999, true),
    );
    fs::File::create(year.join("big.json"))
        .unwrap()
        .set_len(300 << 20)
        .unwrap();
    let icloud = dir.join("iCloud Photos/Photos");
    put(icloud.join("B.jpg"), &[1; 102]);
    let csv = b"imgName,favorite,originalCreationDate\nB.jpg,yes,9223372036854775807-01-01 00:00\n";
    put(icloud.join("Photo Details.csv"), csv);
    let big = fs::File::create(icloud.join("Photo Details-1.csv")).unwrap();
    big.set_len(300 << 20).unwrap();

    let r = run_import(&mut v, &[dir.join("Takeout"), dir.join("iCloud Photos")]);
    assert_eq!((r.files, r.read_errors, r.taken_from_metadata), (2, 2, 0));
    for size in [101, 102] {
        assert_eq!(meta_by_size(&v, size), (None, true, vec![]), "{size}");
    }
}

//! Prints what the processor sees in an image (dimensions, EXIF, sizes).
fn main() {
    let bytes = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    match kerosene_media::process_image(&bytes) {
        Ok(o) => println!(
            "{:?} thumb={}B preview={}B hash={}B",
            o.info,
            o.thumb.len(),
            o.preview.len(),
            o.thumbhash.len()
        ),
        Err(e) => println!("error: {e}"),
    }
}

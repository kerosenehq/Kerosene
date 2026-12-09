//! Replays an input in-process (no sandbox) to see why the worker died.
fn main() {
    let path = std::env::args().nth(1).expect("path");
    let bytes = std::fs::read(path).unwrap();
    println!(
        "{:?}",
        kerosene_media::process_image(&bytes).map(|o| (o.info.width, o.info.height))
    );
}

//! Writes a small DNG for the canary: `sample_dng OUT "YYYY:MM:DD HH:MM:SS" MAKE`.
#[path = "../tests/common/dng.rs"]
mod dng;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, out, date, make] = args.as_slice() else {
        eprintln!("usage: sample_dng OUT DATE MAKE");
        std::process::exit(2);
    };
    let meta = dng::Meta {
        make,
        model: "Sample",
        date,
    };
    std::fs::write(out, dng::dng_with_preview(1200, 800, 600, 400, &meta)).expect("write");
}

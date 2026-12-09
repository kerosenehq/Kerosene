//! Bindings to the system LibRaw, generated only with the `raw` feature.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_RAW").is_some() {
        #[cfg(feature = "raw")]
        libraw();
    }
}

#[cfg(feature = "raw")]
fn libraw() {
    // libraw_r: the thread-safe build (no global state between instances).
    let lib = pkg_config::Config::new()
        .atleast_version("0.21")
        .probe("libraw_r")
        .expect("LibRaw 0.21+ (libraw_r) not found; install LibRaw-devel or libraw-dev");
    let mut builder = bindgen::Builder::default()
        .header_contents("wrapper.h", "#include <libraw/libraw.h>\n")
        .allowlist_function("libraw_.*")
        .allowlist_type("libraw_.*")
        .allowlist_type("LibRaw_.*")
        .allowlist_var("LIBRAW_.*")
        .rustified_enum("LibRaw_thumbnail_formats")
        .derive_debug(false)
        .layout_tests(false)
        .generate_comments(false);
    for path in &lib.include_paths {
        builder = builder.clang_arg(format!("-I{}", path.display()));
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("libraw.rs");
    builder
        .generate()
        .expect("bindgen failed on libraw.h")
        .write_to_file(out)
        .expect("writing libraw bindings");
}

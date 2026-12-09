use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(kerosene_pq_c_host)");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let c_dir = manifest_dir.join("c");
    let vendor_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("vendor");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let host = env::var("HOST").unwrap_or_default();
    let target = env::var("TARGET").unwrap_or_default();

    let is_wasm = target_arch == "wasm32";
    let is_native_linux_host = target_os == "linux" && target == host;

    if !is_wasm && !is_native_linux_host {
        return;
    }

    println!("cargo::rerun-if-changed={}", c_dir.display());
    println!(
        "cargo::rerun-if-changed={}",
        vendor_dir.join("mlkem-native").display()
    );
    println!(
        "cargo::rerun-if-changed={}",
        vendor_dir.join("mldsa-native").display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let clang = env::var("KEROSENE_WASM_CC").unwrap_or_else(|_| "clang".to_owned());

    let mut objects = Vec::new();
    for name in ["mlkem_all", "mldsa_all"] {
        let src = c_dir.join(format!("{name}.c"));
        let obj = out_dir.join(format!("{name}.o"));
        let mut cmd = Command::new(&clang);
        if is_wasm {
            cmd.args([
                "--target=wasm32-unknown-unknown",
                "-ffreestanding",
                "-nostdlib",
                "-fno-builtin-memcpy",
                "-fno-builtin-memset",
            ]);
            cmd.arg("-I").arg(c_dir.join("include"));
        } else {
            cmd.arg("-fPIC");
        }
        cmd.args(["-O2", "-Wall", "-Werror", "-Wno-unused-function"]);
        cmd.arg("-I").arg(&c_dir);
        cmd.arg("-I").arg(&vendor_dir);
        cmd.arg("-c").arg(&src).arg("-o").arg(&obj);

        let status = cmd
            .status()
            .unwrap_or_else(|e| panic!("failed to run {clang} for {name}.c: {e}"));
        assert!(status.success(), "{clang} failed compiling {name}.c");
        objects.push(obj);
    }

    let lib = out_dir.join("libkerosene_pq_c.a");
    let _ = std::fs::remove_file(&lib);
    let ar = if is_wasm {
        env::var("KEROSENE_WASM_AR").unwrap_or_else(|_| {
            Command::new(&clang)
                .arg("--print-prog-name=llvm-ar")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "llvm-ar".to_owned())
        })
    } else {
        "ar".to_owned()
    };
    let status = Command::new(&ar)
        .arg("crs")
        .arg(&lib)
        .args(&objects)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {ar}: {e}"));
    assert!(status.success(), "{ar} failed creating {}", lib.display());

    println!("cargo::rustc-link-search=native={}", out_dir.display());
    println!("cargo::rustc-link-lib=static=kerosene_pq_c");
    if is_native_linux_host {
        println!("cargo::rustc-cfg=kerosene_pq_c_host");
    }
}

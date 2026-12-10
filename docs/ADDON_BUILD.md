# Building Kerosene Verify for Firefox

Kerosene Verify checks every file of a Kerosene web app against a signed
release manifest before the browser runs it. Its one compiled file,
`mldsa_verify.wasm`, is built from C source in this repository. This guide
rebuilds the Firefox add-on from source.

## What the build produces

- `kerosene-verify-firefox.zip`: the add-on, ready to upload.
- The same files as an unpacked folder, under `ext/firefox`.

## Requirements

- Linux (tested on Fedora 45, x86-64) or any Linux with the tools below.
- `bash` and `python3` (standard library only; no packages to install).
- `clang` with the wasm32 target. Tested: clang 23.1.5.
- `rustc`, for its bundled `rust-lld` linker. Tested: rustc 1.99.1.
- No network access is needed.

## Steps

From the repository root:

    tools/build_firefox_addon.sh target/firefox-addon

The script:

1. compiles `extension/verifier/verify.c` with clang into WebAssembly, linked
   with rustc's `rust-lld`, using the vendored `vendor/mldsa-native` library;
2. copies the extension's JavaScript, HTML, CSS and icon into a Firefox
   folder, and writes the Firefox manifest from `extension/manifest.json`
   (`tools/build_extension.sh` does this; it drops the Chromium-only
   permissions);
3. packs that folder into `kerosene-verify-firefox.zip` with fixed file
   timestamps.

The WebAssembly is deterministic with the versions above: repeated builds give
the same bytes. Other clang or lld versions may produce different bytes, so
compare the file contents, not the zip's bytes.

## What to check

- `mldsa_verify.wasm` in the zip matches the one from your own build.
- The zip's `manifest.json` lists the add-on ID
  `{97df6c44-cd51-46a5-836e-96a59beadd31}` and `strict_min_version` 140.0.
- The JavaScript files match the files in `extension/` as written. They are
  not minified or bundled.

## Shipping the signed add-on

Mozilla returns a signed `.xpi`. Pass it to the release build with
`tools/build_release.sh --firefox-xpi FILE`: the script checks that it is
signed, carries the version in `extension/manifest.json` and the add-on ID
above, and pins the same public keys, then ships it as
`kerosene-verify-firefox.xpi` in place of the unsigned zip. The add-on has its
own version: when the extension changes, bump the version in
`extension/manifest.json` and have the add-on signed again.

## Third-party code

`vendor/mldsa-native` is the ML-DSA implementation from the mldsa-native
project. Its licence and version are in that folder.

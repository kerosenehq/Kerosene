Test files the UI tours upload.

- `example.heic`: an HEVC-coded HEIF (the kind iPhones write), from
  libheif 1.23.7's `examples/` (LGPL-3.0). Chromium and Firefox cannot
  decode it, so the Photos tour exercises the WebAssembly HEIC decoder.

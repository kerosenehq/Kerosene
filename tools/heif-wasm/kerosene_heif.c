// The media worker's HEIC decoder: libheif + libde265 built to WebAssembly
// by tools/heif-wasm/build.sh. It decodes the primary image of a HEIF file
// (rotation and mirroring applied, HDR cut to 8 bits) to RGBA and shrinks
// it by a whole factor so its long side stays at or above max_long; the
// browser scales the rest. It holds no keys and sees one file's plaintext.
//
//   kh_decode(data, len, max_long) -> RGBA pixels (free with free()), or 0
//   kh_info()                      -> int[4]: width, height, full width, full height
//   kh_error()                     -> why the last kh_decode returned 0

#include <emscripten/emscripten.h>
#include <libheif/heif.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char error[256];
static int info[4];

EMSCRIPTEN_KEEPALIVE const char *kh_error(void) { return error; }
EMSCRIPTEN_KEEPALIVE int *kh_info(void) { return info; }

static void fail(const char *where, const char *why) {
  snprintf(error, sizeof error, "%s: %s", where, why && *why ? why : "unknown error");
}

/// Averages each k x k block of an RGBA image into one pixel.
static uint8_t *shrink(const uint8_t *src, int stride, int w, int h, int k, int *ow, int *oh) {
  int nw = w / k, nh = h / k;
  uint8_t *out = malloc((size_t)nw * nh * 4);
  if (!out) return 0;
  uint32_t *acc = calloc((size_t)nw * 4, sizeof *acc);
  if (!acc) {
    free(out);
    return 0;
  }
  uint32_t n = (uint32_t)k * k;
  for (int y = 0; y < nh; y++) {
    memset(acc, 0, (size_t)nw * 4 * sizeof *acc);
    for (int dy = 0; dy < k; dy++) {
      const uint8_t *row = src + (size_t)(y * k + dy) * stride;
      for (int x = 0; x < nw; x++) {
        const uint8_t *p = row + (size_t)x * k * 4;
        uint32_t *a = acc + (size_t)x * 4;
        for (int dx = 0; dx < k; dx++, p += 4) {
          a[0] += p[0];
          a[1] += p[1];
          a[2] += p[2];
          a[3] += p[3];
        }
      }
    }
    uint8_t *o = out + (size_t)y * nw * 4;
    for (int i = 0; i < nw * 4; i++) o[i] = (uint8_t)((acc[i] + n / 2) / n);
  }
  free(acc);
  *ow = nw;
  *oh = nh;
  return out;
}

EMSCRIPTEN_KEEPALIVE uint8_t *kh_decode(const uint8_t *data, size_t len, int max_long) {
  error[0] = 0;
  memset(info, 0, sizeof info);
  uint8_t *out = 0;
  struct heif_context *ctx = heif_context_alloc();
  struct heif_image_handle *handle = 0;
  struct heif_image *img = 0;
  struct heif_decoding_options *opt = 0;
  if (!ctx) {
    fail("heif", "out of memory");
    goto done;
  }
  struct heif_error e = heif_context_read_from_memory_without_copy(ctx, data, len, 0);
  if (e.code) {
    fail("read", e.message);
    goto done;
  }
  e = heif_context_get_primary_image_handle(ctx, &handle);
  if (e.code) {
    fail("primary image", e.message);
    goto done;
  }
  opt = heif_decoding_options_alloc();
  if (!opt) {
    fail("heif", "out of memory");
    goto done;
  }
  opt->convert_hdr_to_8bit = 1;
  e = heif_decode_image(handle, &img, heif_colorspace_RGB, heif_chroma_interleaved_RGBA, opt);
  if (e.code) {
    fail("decode", e.message);
    goto done;
  }
  int w = heif_image_get_width(img, heif_channel_interleaved);
  int h = heif_image_get_height(img, heif_channel_interleaved);
  size_t stride = 0;
  const uint8_t *px = heif_image_get_plane_readonly2(img, heif_channel_interleaved, &stride);
  if (!px || w <= 0 || h <= 0) {
    fail("decode", "no pixels");
    goto done;
  }
  int longest = w > h ? w : h;
  int k = max_long > 0 ? longest / max_long : 1;
  if (k < 1) k = 1;
  int ow = w, oh = h;
  if (k > 1) {
    out = shrink(px, (int)stride, w, h, k, &ow, &oh);
  } else if ((out = malloc((size_t)w * h * 4))) {
    for (int y = 0; y < h; y++) memcpy(out + (size_t)y * w * 4, px + (size_t)y * stride, (size_t)w * 4);
  }
  if (!out) {
    fail("decode", "out of memory");
    goto done;
  }
  info[0] = ow;
  info[1] = oh;
  info[2] = w;
  info[3] = h;
done:
  if (img) heif_image_release(img);
  if (opt) heif_decoding_options_free(opt);
  if (handle) heif_image_handle_release(handle);
  if (ctx) heif_context_free(ctx);
  return out;
}

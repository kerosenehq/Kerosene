// HEIC and HEIF photos in browsers that cannot decode them (Chrome,
// Firefox): libheif and libde265 in WebAssembly (web/vendor/heif, built
// from pinned sources by tools/heif-wasm/build.sh). Used only by the media
// worker, which holds no keys, and loaded on the first HEIC it meets.

import createHeif, { type HeifModule } from '../../vendor/heif/heif.mjs';
import wasmUrl from '../../vendor/heif/heif.wasm?url';
import { IntegrityError, verifiedWasm } from './wasm';

export const HEIF_EXT = ['heic', 'heif', 'hif'];

/** HEVC brands: what tells HEIC apart from AVIF, which shares mif1. */
const BRANDS = new Set(['heic', 'heix', 'heim', 'heis', 'hevc', 'hevx', 'hevm', 'hevs']);

/** Whether a file's first bytes are an ISO-BMFF ftyp box naming an HEVC brand. */
export function isHeif(head: Uint8Array): boolean {
  if (head.length < 16) return false;
  const tag = (at: number) => String.fromCharCode(head[at], head[at + 1], head[at + 2], head[at + 3]);
  if (tag(4) !== 'ftyp') return false;
  const size = Math.min(head.length, ((head[0] << 24) | (head[1] << 16) | (head[2] << 8) | head[3]) >>> 0);
  if (BRANDS.has(tag(8))) return true;
  for (let at = 16; at + 4 <= size; at += 4) if (BRANDS.has(tag(at))) return true;
  return false;
}

/** Above this much WebAssembly memory, the module is dropped after a decode
 * so the worker gives the memory back (it only grows while loaded). */
const KEEP_MEMORY = 256 * 1024 * 1024;

let mod: Promise<HeifModule> | null = null;

function load(): Promise<HeifModule> {
  if (!mod) {
    mod = verifiedWasm(wasmUrl, 'heif').then(
      (bytes) =>
        new Promise<HeifModule>((resolve, reject) => {
          createHeif({
            instantiateWasm(imports, done) {
              WebAssembly.instantiate(bytes, imports).then(
                (r) => done(r.instance, r.module),
                (err) => reject(err),
              );
              return {};
            },
          }).then(resolve, reject);
        }),
    );
    // A failed fetch may work next time; a tampered module stays refused.
    mod.catch((e) => {
      if (!(e instanceof IntegrityError)) mod = null;
    });
  }
  return mod;
}

/** Decodes the primary image, upright, with its long side shrunk by a whole
 * factor to no less than maxLong. full is the decoded image's own size. */
export async function decodeHeif(file: Uint8Array, maxLong: number): Promise<{ pixels: ImageData; full: [number, number] }> {
  const m = await load();
  let src = 0;
  let poisoned = false;
  try {
    src = m._malloc(file.length);
    if (!src) {
      poisoned = true;
      throw new Error('out of memory');
    }
    m.HEAPU8.set(file, src);
    const out = m._kh_decode(src, file.length, maxLong);
    if (!out) throw new Error(m.UTF8ToString(m._kh_error()));
    try {
      const at = m._kh_info() >>> 2;
      const [w, h, fw, fh] = m.HEAP32.subarray(at, at + 4);
      if (w <= 0 || h <= 0) throw new Error('empty decoded image');
      const px = new Uint8ClampedArray(w * h * 4);
      px.set(m.HEAPU8.subarray(out, out + px.length));
      return { pixels: new ImageData(px, w, h), full: [fw, fh] };
    } finally {
      m._free(out);
    }
  } catch (err) {
    // A WebAssembly runtime trap (Aborted / OOM) leaves the Emscripten
    // instance permanently aborted; drop it so the next HEIC gets a fresh one.
    if (err instanceof WebAssembly.RuntimeError) poisoned = true;
    throw err;
  } finally {
    if (src && !poisoned) {
      try {
        m._free(src);
      } catch {
        poisoned = true;
      }
    }
    if (poisoned || m.HEAPU8.buffer.byteLength > KEEP_MEMORY) mod = null;
  }
}

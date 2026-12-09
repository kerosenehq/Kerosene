// Decodes ThumbHash placeholders to small PNGs off the main thread.
import { thumbHashToRGBA } from 'thumbhash';

function png(w: number, h: number, rgba: Uint8Array): Uint8Array {
  // Uncompressed PNG (stored deflate blocks): placeholders are ~32x32.
  const row = w * 4 + 1;
  const raw = new Uint8Array(row * h);
  for (let y = 0; y < h; y++) {
    raw[y * row] = 0;
    raw.set(rgba.subarray(y * w * 4, (y + 1) * w * 4), y * row + 1);
  }
  const blocks: number[] = [0x78, 0x01];
  for (let i = 0; i < raw.length; i += 65535) {
    const n = Math.min(65535, raw.length - i);
    blocks.push(i + n >= raw.length ? 1 : 0, n & 255, n >> 8, ~n & 255, (~n >> 8) & 255);
    for (let k = 0; k < n; k++) blocks.push(raw[i + k]);
  }
  let a = 1;
  let b = 0;
  for (const v of raw) {
    a = (a + v) % 65521;
    b = (b + a) % 65521;
  }
  blocks.push(b >> 8, b & 255, a >> 8, a & 255);
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const out: number[] = [137, 80, 78, 71, 13, 10, 26, 10];
  const chunk = (type: string, data: number[]) => {
    const len = data.length;
    out.push(len >>> 24, (len >>> 16) & 255, (len >>> 8) & 255, len & 255);
    const td = [...type].map((c) => c.charCodeAt(0)).concat(data);
    let crc = 0xffffffff;
    for (const v of td) crc = crcTable[(crc ^ v) & 255] ^ (crc >>> 8);
    crc = (crc ^ 0xffffffff) >>> 0;
    out.push(...td, crc >>> 24, (crc >>> 16) & 255, (crc >>> 8) & 255, crc & 255);
  };
  chunk('IHDR', [w >>> 24, (w >>> 16) & 255, (w >>> 8) & 255, w & 255, h >>> 24, (h >>> 16) & 255, (h >>> 8) & 255, h & 255, 8, 6, 0, 0, 0]);
  chunk('IDAT', blocks);
  chunk('IEND', []);
  return new Uint8Array(out);
}

// Results go back as blob: URLs made here (they stay valid while this
// worker lives, which is as long as the page), in chunks: creating a
// month's URLs on the main thread took 150 ms in one go, a dropped frame.
const CHUNK = 100;

self.onmessage = (e: MessageEvent<string[]>) => {
  let results: [string, string][] = [];
  for (const hash of e.data) {
    try {
      const bytes = Uint8Array.from(atob(hash), (c) => c.charCodeAt(0));
      const { w, h, rgba } = thumbHashToRGBA(bytes);
      const blob = new Blob([png(w, h, rgba) as BlobPart], { type: 'image/png' });
      results.push([hash, URL.createObjectURL(blob)]);
    } catch {
      /* malformed hash: no placeholder */
    }
    if (results.length === CHUNK) {
      (self as unknown as Worker).postMessage(results);
      results = [];
    }
  }
  (self as unknown as Worker).postMessage(results);
};

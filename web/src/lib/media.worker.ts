// The media worker: makes thumbnails, previews and media fields from a
// photo or video's plaintext. It holds no keys. Untrusted bytes are
// decoded here, never on the page's main thread: by the browser's own
// image decoders (createImageBitmap) or by the WebAssembly parsers of
// crates/kerosene-probe (EXIF, TIFF, the JPEG inside camera RAW, MP4/MOV
// boxes), or, for HEIC the browser cannot decode, by libheif (lib/heif.ts). What it returns is encoded WebP (JPEG where the browser cannot
// encode WebP) for the key worker to seal.
//
// Requests ({id, op, args}):
//   image {src, name}         a photo: Blob, or a /vault/file/ URL
//   frame {bitmap}            a video frame the page drew: encode only
//   video {src}               a video's MP4/MOV boxes: date, length, size
//   hevcFrame {src}           an HEVC MP4/MOV keyframe decoded via libheif/libde265

import init, { decode_tiff, exif, hevc_to_heic, mp4_box, mp4_hevc_poster, mp4_moov, raw_preview, thumbhash } from '../wasm/kerosene_probe.js';
import wasmUrl from '../wasm/kerosene_probe_bg.wasm?url';
import { HEIF_EXT, decodeHeif, isHeif } from './heif';
import { IntegrityError, verifiedWasm } from './wasm';

const ready = verifiedWasm(wasmUrl, 'kerosene_probe').then((bytes) => init({ module_or_path: bytes }));
ready.catch(() => {});

/** Grid thumbnail: short side 320, long side at most 1280 (panoramas). */
const THUMB_SHORT = 320;
const THUMB_LONG_MAX = 1280;
/** Viewer preview: long side 1920. */
const PREVIEW_LONG = 1920;
/** Biggest photo read whole into memory. */
const MAX_PHOTO = 256 * 1024 * 1024;
/** EXIF lives near the start: this much is enough for JPEG, PNG and HEIF. */
const EXIF_HEAD = 4 * 1024 * 1024;

const TIFF = ['tif', 'tiff'];
const RAW = ['dng', 'cr2', 'cr3', 'crw', 'nef', 'nrw', 'arw', 'srf', 'sr2', 'raf', 'orf', 'rw2', 'rwl', 'pef', 'srw', 'x3f', '3fr', 'fff', 'iiq', 'erf', 'mef', 'mos', 'mrw', 'kdc', 'dcr'];

type Fields = {
  kind: 'photo' | 'video';
  taken?: number | null;
  /** From a UTC time and this browser's time zone: only for a file without a date. */
  takenFallback?: number | null;
  width?: number | null;
  height?: number | null;
  duration?: number | null;
  camera?: string | null;
  position?: [number, number] | null;
  thumbhash?: string | null;
};
export type Made = { fields: Fields; thumb: Uint8Array | null; preview: Uint8Array | null; done: boolean; error?: string };

// ---------------------------------------------------------------------------
// Reading the source: a local Blob, or a URL the service worker serves.

type Source = { size: number; read(start: number, end: number): Promise<Uint8Array>; blob(): Promise<Blob> };

async function source(src: Blob | string): Promise<Source> {
  if (typeof src !== 'string') {
    return {
      size: src.size,
      read: async (a, b) => new Uint8Array(await src.slice(a, b).arrayBuffer()),
      blob: async () => src,
    };
  }
  const head = await fetch(src, { headers: { Range: 'bytes=0-0' } });
  const total = /\/(\d+)$/.exec(head.headers.get('Content-Range') ?? '')?.[1];
  await head.body?.cancel();
  if (!head.ok || !total) throw new Error(`cannot read ${src}: ${head.status}`);
  const size = Number(total);
  return {
    size,
    read: async (a, b) => {
      if (b <= a) return new Uint8Array(0);
      const r = await fetch(src, { headers: { Range: `bytes=${a}-${Math.min(b, size) - 1}` } });
      if (!r.ok) throw new Error(`read failed: ${r.status}`);
      return new Uint8Array(await r.arrayBuffer());
    },
    blob: async () => {
      const r = await fetch(src);
      if (!r.ok) throw new Error(`read failed: ${r.status}`);
      return r.blob();
    },
  };
}

function ext(name: string): string {
  const i = name.lastIndexOf('.');
  return i < 0 ? '' : name.slice(i + 1).toLowerCase();
}

// ---------------------------------------------------------------------------
// Pixels to thumbnails

function fit(w: number, h: number, scale: number): [number, number] {
  return [Math.max(1, Math.round(w * scale)), Math.max(1, Math.round(h * scale))];
}

let webp: boolean | null = null;

async function encode(bmp: ImageBitmap, quality: number): Promise<Uint8Array> {
  const c = new OffscreenCanvas(bmp.width, bmp.height);
  c.getContext('2d')!.drawImage(bmp, 0, 0);
  let blob: Blob | null = null;
  if (webp !== false) {
    blob = await c.convertToBlob({ type: 'image/webp', quality });
    webp = blob.type === 'image/webp';
  }
  // Safari encodes no WebP: JPEG instead (the key worker sniffs the type).
  if (!webp) blob = await c.convertToBlob({ type: 'image/jpeg', quality });
  return new Uint8Array(await blob!.arrayBuffer());
}

async function resized(bmp: ImageBitmap, w: number, h: number): Promise<ImageBitmap> {
  if (w === bmp.width && h === bmp.height) return createImageBitmap(bmp);
  return createImageBitmap(bmp, { resizeWidth: w, resizeHeight: h, resizeQuality: 'high' });
}

function b64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

/** Thumbnail, preview and ThumbHash from an upright bitmap. */
async function derive(bmp: ImageBitmap): Promise<{ thumb: Uint8Array; preview: Uint8Array; hash: string | null }> {
  const { width: w, height: h } = bmp;
  const [pw, ph] = fit(w, h, Math.min(1, PREVIEW_LONG / Math.max(w, h)));
  const preview = await resized(bmp, pw, ph);
  // The smaller ones come from the preview: cheaper, and as sharp.
  const ts = Math.min(1, THUMB_SHORT / Math.min(w, h), THUMB_LONG_MAX / Math.max(w, h));
  const [tw, th] = fit(w, h, ts);
  const thumb = await resized(preview, Math.min(tw, pw), Math.min(th, ph));
  const [hw, hh] = fit(thumb.width, thumb.height, Math.min(1, 100 / Math.max(thumb.width, thumb.height)));
  const small = await resized(thumb, Math.min(hw, 100), Math.min(hh, 100));
  const c = new OffscreenCanvas(small.width, small.height);
  const ctx = c.getContext('2d')!;
  ctx.drawImage(small, 0, 0);
  const px = ctx.getImageData(0, 0, small.width, small.height).data;
  const hash = thumbhash(small.width, small.height, new Uint8Array(px.buffer, px.byteOffset, px.byteLength));
  small.close();
  const out = { thumb: await encode(thumb, 0.72), preview: await encode(preview, 0.8), hash: hash ? b64(hash) : null };
  thumb.close();
  preview.close();
  return out;
}

/** Turns a bitmap upright by an EXIF orientation (1 to 8). */
async function orient(bmp: ImageBitmap, o: number): Promise<ImageBitmap> {
  if (o < 2 || o > 8) return bmp;
  const { width: w, height: h } = bmp;
  const swap = o >= 5;
  const c = new OffscreenCanvas(swap ? h : w, swap ? w : h);
  const ctx = c.getContext('2d')!;
  // The standard EXIF orientation transforms.
  const t: Record<number, [number, number, number, number, number, number]> = {
    2: [-1, 0, 0, 1, w, 0],
    3: [-1, 0, 0, -1, w, h],
    4: [1, 0, 0, -1, 0, h],
    5: [0, 1, 1, 0, 0, 0],
    6: [0, 1, -1, 0, h, 0],
    7: [0, -1, -1, 0, h, w],
    8: [0, -1, 1, 0, 0, w],
  };
  ctx.setTransform(...t[o]);
  ctx.drawImage(bmp, 0, 0);
  bmp.close();
  return createImageBitmap(c);
}

// ---------------------------------------------------------------------------
// Photos

type Exif = { taken: number | null; camera: string | null; position: [number, number] | null; orientation: number | null };

/** Cached once we know whether this browser decodes HEIC natively (Safari). */
let browserHeif: boolean | null = null;

async function photo(src: Blob | string, name: string): Promise<Made> {
  const s = await source(src);
  const e = ext(name);
  const head = await s.read(0, Math.min(s.size, EXIF_HEAD));
  let meta = JSON.parse(exif(head)) as Exif;
  const fields: Fields = { kind: 'photo', taken: meta.taken, camera: meta.camera, position: meta.position };
  const fail = (error: string): Made => ({ fields, thumb: null, preview: null, done: false, error });
  if (s.size > MAX_PHOTO) return fail('too large for the browser');
  let wholeBytes: Uint8Array | null = s.size <= head.length ? head : null;
  const whole = async () => {
    if (!wholeBytes) {
      wholeBytes = await s.read(0, s.size);
      if (fields.taken == null && fields.camera == null) {
        meta = JSON.parse(exif(wholeBytes)) as Exif;
        fields.taken ??= meta.taken;
        fields.camera ??= meta.camera;
        fields.position ??= meta.position;
      }
    }
    return wholeBytes;
  };
  const tiffMagic = (head[0] === 0x49 && head[1] === 0x49 && head[2] === 0x2a) || (head[0] === 0x4d && head[1] === 0x4d && head[3] === 0x2a);
  let bmp: ImageBitmap;
  let full: [number, number] | null = null;
  if (RAW.includes(e)) {
    // Camera RAW: the JPEG the camera embedded.
    const all = await whole();
    const p = JSON.parse(raw_preview(all)) as { start: number; len: number; orientation: number | null } | null;
    if (!p) return fail('no preview in this RAW file');
    const jpeg = all.slice(p.start, p.start + p.len);
    const inner = JSON.parse(exif(jpeg)) as Exif;
    fields.taken ??= inner.taken;
    fields.camera ??= inner.camera;
    try {
      bmp = await createImageBitmap(new Blob([jpeg], { type: 'image/jpeg' }));
    } catch {
      return fail('the RAW preview did not decode');
    }
    // The browser applied the JPEG's own orientation; the RAW's applies
    // when the JPEG states none.
    if (!inner.orientation && p.orientation) bmp = await orient(bmp, p.orientation);
  } else if (TIFF.includes(e) || tiffMagic) {
    // TIFF: browsers decode none, the image crate in WebAssembly does.
    let px;
    try {
      px = decode_tiff(await whole(), PREVIEW_LONG);
    } catch (err) {
      return fail(`TIFF: ${err instanceof Error ? err.message : err}`);
    }
    try {
      full = [px.full_width, px.full_height];
      bmp = await createImageBitmap(new ImageData(px.data() as Uint8ClampedArray<ArrayBuffer>, px.width, px.height));
    } finally {
      px.free();
    }
  } else {
    const heifLike = HEIF_EXT.includes(e) || isHeif(head);
    let nativeOk = false;
    bmp = null as unknown as ImageBitmap;
    if (!(heifLike && browserHeif === false)) {
      try {
        const blob = wholeBytes ? new Blob([wholeBytes as BlobPart]) : await s.blob();
        bmp = await createImageBitmap(blob);
        nativeOk = true;
        if (heifLike) browserHeif = true;
      } catch {
        if (heifLike) browserHeif = false;
      }
    }
    if (!nativeOk) {
      // HEIC outside Safari: libheif in WebAssembly. Anything else (a
      // broken file, a format it does not know): kerosene media can try.
      if (!heifLike) return fail('this browser cannot decode it');
      try {
        const r = await decodeHeif(await whole(), PREVIEW_LONG);
        full = r.full;
        bmp = await createImageBitmap(r.pixels);
      } catch (err) {
        if (err instanceof IntegrityError) throw err;
        return fail(`HEIC: ${err instanceof Error ? err.message : err}`);
      }
    }
  }
  fields.width = full ? full[0] : bmp.width;
  fields.height = full ? full[1] : bmp.height;
  const d = await derive(bmp);
  bmp.close();
  fields.thumbhash = d.hash;
  return { fields, thumb: d.thumb, preview: d.preview, done: true };
}

// ---------------------------------------------------------------------------
// Videos: the page draws the frame (a <video> needs a document); the boxes
// are read here. For HEVC MP4/MOV that the browser cannot play (e.g. Linux
// Chromium/Brave/Firefox), a single sync frame is extracted and decoded with
// libheif + libde265 in WebAssembly.

type Box = { kind: string; size: number; head: number };

async function findMoov(s: Source): Promise<Uint8Array | null> {
  let at = 0;
  for (let i = 0; i < 256 && at + 8 <= s.size; i++) {
    const b = JSON.parse(mp4_box(await s.read(at, Math.min(s.size, at + 16)))) as Box | null;
    if (!b) break;
    const end = b.size === 0 ? s.size : at + b.size;
    if (end > s.size || end <= at) break;
    if (b.kind === 'moov') {
      if (end - at > 64 * 1024 * 1024) break;
      return s.read(at, end);
    }
    at = end;
  }
  return null;
}

async function video(src: Blob | string): Promise<Partial<Fields>> {
  const s = await source(src);
  const moov = await findMoov(s);
  if (!moov) return {};
  const { taken, ...rest } = JSON.parse(mp4_moov(moov)) as { taken: number | null; duration: number | null; width: number | null; height: number | null };
  // MP4 stores UTC; records hold the wall clock (FORMAT.md field 15).
  return { ...rest, takenFallback: taken == null ? null : taken - new Date(taken).getTimezoneOffset() * 60_000 };
}

type HevcPoster = { width: number; height: number; irot: number; offset: number; length: number; hvcc: number[] };

async function hevcFrame(src: Blob | string): Promise<Made> {
  const s = await source(src);
  const moov = await findMoov(s);
  if (!moov) throw new Error('no moov box');
  const p = JSON.parse(mp4_hevc_poster(moov)) as HevcPoster | null;
  if (!p) throw new Error('not an HEVC MP4/MOV');
  if (p.offset + p.length > s.size) throw new Error('HEVC keyframe out of range');
  const sample = await s.read(p.offset, p.offset + p.length);
  const heic = hevc_to_heic(p.width, p.height, p.irot, new Uint8Array(p.hvcc), sample);
  if (!heic) throw new Error('could not wrap HEVC keyframe');
  const r = await decodeHeif(heic, PREVIEW_LONG);
  const bmp = await createImageBitmap(r.pixels);
  const d = await derive(bmp);
  bmp.close();
  const fields: Fields = { kind: 'video', width: r.full[0], height: r.full[1], thumbhash: d.hash };
  return { fields, thumb: d.thumb, preview: d.preview, done: true };
}

async function frame(bmp: ImageBitmap): Promise<Made> {
  const fields: Fields = { kind: 'video', width: bmp.width, height: bmp.height };
  const d = await derive(bmp);
  bmp.close();
  fields.thumbhash = d.hash;
  return { fields, thumb: d.thumb, preview: d.preview, done: true };
}

// ---------------------------------------------------------------------------

type Msg = { id: number; op: string; args: { src?: Blob | string; name?: string; bitmap?: ImageBitmap } };

self.onmessage = async (e: MessageEvent) => {
  const m = e.data as Msg;
  try {
    await ready;
    let result: unknown;
    if (m.op === 'image') result = await photo(m.args.src!, m.args.name!);
    else if (m.op === 'frame') result = await frame(m.args.bitmap!);
    else if (m.op === 'video') result = await video(m.args.src!);
    else if (m.op === 'hevcFrame') result = await hevcFrame(m.args.src!);
    else throw new Error(`unknown op ${m.op}`);
    const out = result as Partial<Made>;
    const transfer = [out.thumb, out.preview].filter((x): x is Uint8Array => !!x).map((x) => x.buffer as ArrayBuffer);
    (self as unknown as Worker).postMessage({ id: m.id, ok: true, result }, transfer);
  } catch (err) {
    const tampered = err instanceof IntegrityError;
    (self as unknown as Worker).postMessage({ id: m.id, ok: false, tampered, error: err instanceof Error ? err.message : String(err) });
  }
};

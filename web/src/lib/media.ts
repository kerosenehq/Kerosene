// Thumbnails, previews and media fields for photos and videos, made in the
// browser from plaintext (a local file before upload, or /vault/file/ for
// the backfill). Decoding happens in the media worker, which holds no
// keys; video frames come from a <video> element, decoded by the
// browser's own media stack. The result goes to the key worker, which
// seals it.

import type { Made } from './media.worker';
import { vault } from './vault';

export type { Made };

let worker: Worker | null = null;
let nextId = 1;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();

function call<T>(op: string, args: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
  if (!worker) {
    // Inline `new URL(...)`: the form Vite bundles.
    worker = new Worker(new URL('./media.worker.ts', import.meta.url), { type: 'module', name: 'kerosene-media' });
    worker.onmessage = (e: MessageEvent) => {
      const m = e.data as { id: number; ok: boolean; result?: unknown; error?: string; tampered?: boolean };
      const p = pending.get(m.id);
      pending.delete(m.id);
      if (m.tampered) {
        // The server changed the parsers' WebAssembly: lock, as for any lie.
        vault.reportTampered(m.error ?? 'changed WebAssembly');
        void vault.lock().catch(() => {});
      }
      if (m.ok) p?.resolve(m.result);
      else p?.reject(new Error(m.error ?? 'media worker failed'));
    };
    worker.onerror = () => {
      // A crashed worker (out of memory on a hostile file): fail what it
      // held and start a fresh one next time.
      for (const p of pending.values()) p.reject(new Error('media worker stopped'));
      pending.clear();
      worker?.terminate();
      worker = null;
    };
  }
  const id = nextId++;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    worker!.postMessage({ id, op, args }, transfer);
  });
}

let extensions: { photo: Set<string>; video: Set<string> } | null = null;

/** The photo and video extensions, from the key worker's Rust list. */
export function setMediaExtensions(photo: string[], video: string[]): void {
  extensions = { photo: new Set(photo), video: new Set(video) };
}

export function mediaKind(name: string): 'photo' | 'video' | null {
  const i = name.lastIndexOf('.');
  if (i < 0 || !extensions) return null;
  const e = name.slice(i + 1).toLowerCase();
  return extensions.photo.has(e) ? 'photo' : extensions.video.has(e) ? 'video' : null;
}

function once(el: HTMLMediaElement, ok: string, ms: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => done(new Error(`timed out waiting for ${ok}`)), ms);
    const done = (err?: Error) => {
      clearTimeout(t);
      el.removeEventListener(ok, onOk);
      el.removeEventListener('error', onErr);
      if (err) reject(err);
      else resolve();
    };
    const onOk = () => done();
    const onErr = () => done(new Error('the browser cannot play this video'));
    el.addEventListener(ok, onOk);
    el.addEventListener('error', onErr);
  });
}

async function captureFrame(v: HTMLVideoElement): Promise<ImageBitmap> {
  try {
    return await createImageBitmap(v);
  } catch {
    // Fallback for browsers/drivers where createImageBitmap(HTMLVideoElement)
    // fails on hardware-decoded or detached video surfaces.
    const c = document.createElement('canvas');
    c.width = v.videoWidth;
    c.height = v.videoHeight;
    const ctx = c.getContext('2d');
    if (!ctx) throw new Error('cannot capture video frame');
    ctx.drawImage(v, 0, 0);
    return createImageBitmap(c);
  }
}

/** A frame at 1 s (or mid-way through a shorter clip), falling back to the
 * first loaded frame if seeking times out or fails. */
async function poster(url: string): Promise<{ bitmap: ImageBitmap; duration: number | null }> {
  const v = document.createElement('video');
  v.muted = true;
  v.playsInline = true;
  v.preload = 'auto';
  try {
    const loaded = once(v, 'loadeddata', 30_000);
    v.src = url;
    v.load();
    if (v.readyState < 2) await loaded;
    else loaded.catch(() => {});
    if (!v.videoWidth || !v.videoHeight) throw new Error('no picture in this video');
    const d = Number.isFinite(v.duration) ? v.duration : null;
    const at = d ? Math.min(1, d / 2) : 0;
    if (at > 0) {
      try {
        const seeked = once(v, 'seeked', 10_000);
        v.currentTime = at;
        await seeked;
      } catch {
        // Keep the frame already decoded at loadeddata.
      }
    }
    if (!v.videoWidth || !v.videoHeight) throw new Error('no picture in this video');
    return { bitmap: await captureFrame(v), duration: d === null ? null : Math.round(d * 1000) };
  } finally {
    v.removeAttribute('src');
    v.load();
  }
}

/** Media for a photo or video: a local file, or a node's /vault/file/ URL. */
export async function makeMedia(src: Blob | string, name: string, kind: 'photo' | 'video'): Promise<Made> {
  if (kind === 'photo') {
    const made = await call<Made>('image', { src, name });
    if (!made.done) console.warn(`no thumbnail for ${name}: ${made.error}`);
    return made;
  }
  const boxes = call<{ takenFallback?: number | null; duration?: number | null; width?: number | null; height?: number | null }>('video', { src }).catch(() => ({}));
  const url = typeof src === 'string' ? src : URL.createObjectURL(src);
  try {
    let made: Made;
    let duration: number | null = null;
    try {
      const p = await poster(url);
      duration = p.duration;
      made = await call<Made>('frame', { bitmap: p.bitmap }, [p.bitmap]);
    } catch (e) {
      // Browser cannot decode this codec (e.g. HEVC/H.265 MP4 on Linux):
      // try decoding an HEVC keyframe in WebAssembly (libheif + libde265).
      const reason = e instanceof Error ? e.message : String(e);
      try {
        made = await call<Made>('hevcFrame', { src });
      } catch (hevcErr) {
        const hevcReason = hevcErr instanceof Error ? hevcErr.message : String(hevcErr);
        made = { fields: { kind: 'video' }, thumb: null, preview: null, done: false, error: `${reason} (${hevcReason})` };
      }
    }
    if (!made.done) console.warn(`no thumbnail for ${name}: ${made.error}`);
    const b = (await boxes) as { takenFallback?: number | null; duration?: number | null; width?: number | null; height?: number | null };
    made.fields.takenFallback = b.takenFallback ?? null;
    made.fields.duration = b.duration ?? duration;
    if (b.width && b.height) {
      made.fields.width = b.width;
      made.fields.height = b.height;
    }
    return made;
  } finally {
    if (typeof src !== 'string') URL.revokeObjectURL(url);
  }
}

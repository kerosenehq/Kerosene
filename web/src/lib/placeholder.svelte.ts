// ThumbHash placeholders without main-thread cost.
//
// A Web Worker decodes hashes to small PNGs, a month at a time, and hands
// back short blob: URLs (cheap to put in a style, unlike data: URLs). Until a
// placeholder is ready, the tile shows the photo's average colour, which
// takes microseconds to read from the hash.
import { thumbHashToAverageRGBA } from 'thumbhash';

const urls = new Map<string, string>();
const colors = new Map<string, string>();
const queued = new Set<string>();
let worker: Worker | null = null;
let batch: string[] = [];
let timer: ReturnType<typeof setTimeout> | null = null;

/** Bumped when new placeholders are ready, so views re-render. */
export const ready = $state({ version: 0 });

function decode(hash: string): Uint8Array {
  return Uint8Array.from(atob(hash), (c) => c.charCodeAt(0));
}

function flush() {
  timer = null;
  if (!batch.length) return;
  worker ??= (() => {
    const w = new Worker(new URL('./placeholder.worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (e: MessageEvent<[string, string][]>) => {
      if (!e.data.length) return;
      for (const [hash, url] of e.data) {
        urls.set(hash, url);
        queued.delete(hash);
      }
      ready.version++;
    };
    return w;
  })();
  worker.postMessage(batch);
  batch = [];
}

/** Queues hashes for decoding (for example a whole month as it loads). */
export function prepare(hashes: (string | null | undefined)[]): void {
  for (const h of hashes) {
    if (!h || urls.has(h) || queued.has(h)) continue;
    queued.add(h);
    batch.push(h);
  }
  if (batch.length && !timer) timer = setTimeout(flush, 0);
}

/** The placeholder image URL, if decoded; queues it otherwise. */
export function placeholder(hash: string | null | undefined): string | null {
  if (!hash) return null;
  const u = urls.get(hash);
  if (!u) prepare([hash]);
  return u ?? null;
}

/** The average colour, for the instant before the placeholder is ready. */
export function averageColor(hash: string | null | undefined): string | null {
  if (!hash) return null;
  let c = colors.get(hash);
  if (!c) {
    try {
      const { r, g, b } = thumbHashToAverageRGBA(decode(hash));
      c = `rgb(${Math.round(r * 255)} ${Math.round(g * 255)} ${Math.round(b * 255)})`;
    } catch {
      return null;
    }
    colors.set(hash, c);
  }
  return c;
}

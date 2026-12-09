// Background thumbnail backfill: files still waiting for thumbnails (CLI
// imports, or uploads from a browser that could not decode them) are worked
// through in the background by one open tab, one file at a time, newest
// first. It steps aside while uploads run. What this browser cannot decode
// (codecs it cannot play, RAW without a preview, a HEIC libheif refuses) is
// skipped until the next unlock and left for `kerosene media`.

import { makeMedia, setMediaExtensions } from './media';
import { uploads } from './uploads.svelte';
import { vault } from './vault';

type Item = { id: string; name: string; kind: 'photo' | 'video' | 'other'; size: number; known: boolean };

let running = false;
let again = false;

/** Loads the photo and video extensions from the key worker's list. */
export async function initMedia(): Promise<void> {
  const e = await vault.call<{ photo: string[]; video: string[] }>('mediaExtensions');
  setMediaExtensions(e.photo, e.video);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function one(item: Item): Promise<void> {
  if (item.kind === 'other') {
    await vault.call('skipMedia', { id: item.id });
    return;
  }
  try {
    const made = await makeMedia(`/vault/file/${item.id}`, item.name, item.kind);
    // Fields alone are written once; a later try writes only if it decodes.
    if (made.done || !item.known) await vault.call('attachMedia', { id: item.id, made });
    if (!made.done) await vault.call('skipMedia', { id: item.id });
  } catch (e) {
    console.warn(`backfill failed for ${item.name}: ${e instanceof Error ? e.message : e}`);
    await vault.call('skipMedia', { id: item.id }).catch(() => {});
  }
}

async function run(): Promise<void> {
  do {
    again = false;
    for (;;) {
      while (uploads.running > 0) await sleep(2000);
      const queue = await vault.call<Item[]>('mediaQueue', { limit: 8 }).catch(() => [] as Item[]);
      if (!queue.length) break;
      for (const item of queue) {
        await one(item);
        if (uploads.running > 0) break;
      }
    }
  } while (again);
}

/** Starts the backfill if this tab can take it; nudges a running one. */
export function startBackfill(): void {
  if (running) {
    again = true;
    return;
  }
  running = true;
  const go = () => run().finally(() => (running = false));
  // One tab of this browser at a time.
  if (navigator.locks) {
    void navigator.locks
      .request('kerosene-media-backfill', { ifAvailable: true }, async (lock) => {
        if (lock) await go();
        else running = false;
      })
      .catch(() => (running = false));
  } else void go();
}

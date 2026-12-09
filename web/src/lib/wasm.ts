// Loading WebAssembly that matches this release, byte for byte.
//
// The SHA-256 of each module is built into the script that loads it
// (src/wasm/integrity.json, written by scripts/build-wasm.mjs). Where the
// verifying extension checks the scripts, this carries its check on to
// the WebAssembly those scripts fetch, including the key worker's, whose
// fetches the extension cannot see.

import integrity from '../wasm/integrity.json';

export class IntegrityError extends Error {}

function hex(b: ArrayBuffer): string {
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

/** The module's bytes, or an IntegrityError if they are not this release's. */
export async function verifiedWasm(url: string, name: keyof typeof integrity): Promise<ArrayBuffer> {
  const r = await fetch(url, { cache: 'no-store' });
  if (!r.ok) throw new Error(`cannot load ${name}: ${r.status}`);
  const bytes = await r.arrayBuffer();
  if (hex(await crypto.subtle.digest('SHA-256', bytes)) !== integrity[name]) {
    throw new IntegrityError(`${name}.wasm does not match this release: the server changed it`);
  }
  return bytes;
}

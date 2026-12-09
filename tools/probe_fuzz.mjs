// Mutation fuzzing of the media worker's WebAssembly (kerosene-probe as
// shipped in web/src/wasm), in V8: mirrors the Rust media worker fuzz test
// (crates/kerosene-media/tests/worker.rs) over the cargo-fuzz seeds, each
// input through every parser the media worker calls. A Rust panic in WASM
// is a trap (WebAssembly.RuntimeError): counted as a crash, the module is
// loaded again, and the input saved under target/probe-fuzz/.
//   node tools/probe_fuzz.mjs [cases]      (default 20000)
import { readFileSync, readdirSync, mkdirSync, writeFileSync } from 'node:fs';

const root = new URL('..', import.meta.url).pathname;
const cases = Number(process.argv[2] ?? 20000);
const wasmBytes = readFileSync(`${root}/web/src/wasm/kerosene_probe_bg.wasm`);
let loads = 0;

async function load() {
  // A fresh module instance: a trapped one is not reused.
  const m = await import(`${root}/web/src/wasm/kerosene_probe.js?n=${loads++}`);
  m.initSync({ module: wasmBytes });
  return m;
}

const seeds = [];
for (const dir of readdirSync(`${root}/crates/kerosene-probe/fuzz/seeds`)) {
  for (const f of readdirSync(`${root}/crates/kerosene-probe/fuzz/seeds/${dir}`)) {
    seeds.push(new Uint8Array(readFileSync(`${root}/crates/kerosene-probe/fuzz/seeds/${dir}/${f}`)));
  }
}

// xorshift64 PRNG matching the Rust fuzz helper.
let state = 0x9e3779b97f4a7c15n;
function next() {
  state ^= (state << 13n) & 0xffffffffffffffffn;
  state ^= state >> 7n;
  state ^= (state << 17n) & 0xffffffffffffffffn;
  return Number(state & 0xffffffffn);
}

function mutate(seed) {
  let v = Array.from(seed);
  switch (next() % 5) {
    case 0:
      for (let k = 0; k < 1 + (next() % 16); k++) v[next() % v.length] = next() & 0xff;
      break;
    case 1:
      v = v.slice(0, next() % v.length);
      break;
    case 2: {
      const i = next() % Math.max(1, v.length - 4);
      const vals = [[0xff, 0xff, 0xff, 0xff], [0, 0, 0, 0], [0x7f, 0xff, 0xff, 0xff], [0, 0, 1, 0]][next() % 4];
      vals.forEach((b, k) => i + k < v.length && (v[i + k] = b));
      break;
    }
    case 3: {
      const i = next() % v.length;
      const n = next() % 64;
      v.splice(i, 0, ...v.slice(i, i + n));
      break;
    }
    default: {
      const a = next() % v.length;
      const b = next() % v.length;
      [v[a], v[b]] = [v[b], v[a]];
    }
  }
  return new Uint8Array(v);
}

/** Every parser the media worker uses, as it uses them. */
function run(m, input) {
  JSON.parse(m.exif(input));
  const p = JSON.parse(m.raw_preview(input));
  if (p && (p.start + p.len > input.length || p.len < 128)) throw new Error('preview outside the input');
  // The box walk of media.worker.ts, on an in-memory file.
  let at = 0;
  for (let i = 0; i < 64 && at + 8 <= input.length; i++) {
    const b = JSON.parse(m.mp4_box(input.subarray(at, at + 16)));
    if (!b) break;
    const end = b.size === 0 ? input.length : at + b.size;
    if (end > input.length) break;
    if (b.kind === 'moov') {
      JSON.parse(m.mp4_moov(input.subarray(at, end)));
      break;
    }
    at = end;
  }
  JSON.parse(m.mp4_moov(input));
  let decoded = false;
  try {
    const px = m.decode_tiff(input, 256);
    decoded = true;
    if (px.data().length !== px.width * px.height * 4) throw new Error('pixel count');
    if (px.width <= 100 && px.height <= 100) m.thumbhash(px.width, px.height, px.data());
    px.free();
  } catch (e) {
    if (e instanceof WebAssembly.RuntimeError) throw e;
    // A refused TIFF is an Error from Rust: expected.
  }
  return decoded;
}

const out = `${root}/target/probe-fuzz`;
mkdirSync(out, { recursive: true });
let m = await load();
let decoded = 0;
let previews = 0;
let crashes = 0;
const t0 = performance.now();
for (let c = 0; c < cases; c++) {
  const input = mutate(seeds[next() % seeds.length]);
  try {
    if (run(m, input)) decoded++;
    if (JSON.parse(m.raw_preview(input))) previews++;
  } catch (e) {
    crashes++;
    writeFileSync(`${out}/crash-${crashes}.bin`, input);
    console.log(`crash ${crashes}: ${e instanceof Error ? e.message : e}`);
    m = await load();
  }
}
const secs = (performance.now() - t0) / 1000;
console.log(`${cases} mutated inputs through exif, raw_preview, the MP4 box walk, mp4_moov, decode_tiff and thumbhash in ${secs.toFixed(1)} s: ${decoded} TIFFs decoded, ${previews} RAW previews found, ${crashes} traps; ${loads} module loads`);
process.exit(crashes ? 1 : 0);

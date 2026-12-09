// Kerosene's signed release manifest (FORMAT.md 12): fetched from the
// server, believed only if both signatures hold under the release keys
// this extension was built with. Supports manifest v1 (Ed25519 + ML-DSA-65)
// and manifest v2 (Ed25519 + ML-DSA-87) according to keys.json.

const api = globalThis.browser ?? globalThis.chrome;
const CONTEXT_V1 = new TextEncoder().encode('kerosene web app manifest v1\0');
const CONTEXT_V2 = new TextEncoder().encode('kerosene web app manifest v2\0');
const PK65 = 1952;
const SIG65 = 3309;
const PK87 = 2592;
const SIG87 = 4627;

export class Refused extends Error {}

const b64 = (s) => {
  if (typeof s !== 'string') throw new Refused('a signature is missing');
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};

let keys = null;
let mldsa = null;

async function load() {
  keys ??= await (await fetch(api.runtime.getURL('keys.json'))).json();
  if (!mldsa) {
    const bytes = await (await fetch(api.runtime.getURL('mldsa_verify.wasm'))).arrayBuffer();
    mldsa = (await WebAssembly.instantiate(bytes)).instance.exports;
  }
}

/** ML-DSA-65 or ML-DSA-87 (mldsa-native, the code AWS-LC uses), pure, empty context. */
function mldsaVerify(level, pk, sig, msg) {
  const pkLen = level === 87 ? PK87 : PK65;
  const sigLen = level === 87 ? SIG87 : SIG65;
  if (pk.length !== pkLen || sig.length !== sigLen || msg.length > mldsa.kerosene_msg_max()) return false;
  const mem = new Uint8Array(mldsa.memory.buffer, mldsa.kerosene_buf(), pkLen + sigLen + msg.length);
  mem.set(pk, 0);
  mem.set(sig, pkLen);
  mem.set(msg, pkLen + sigLen);
  return (level === 87 ? mldsa.kerosene_verify_87(msg.length) : mldsa.kerosene_verify_65(msg.length)) === 0;
}

async function ed25519Verify(pk, sig, msg) {
  const key = await crypto.subtle.importKey('raw', pk, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, sig, msg);
}

/** Checks a v1 or v2 manifest envelope; returns {version, files}. Both
 * signatures must hold: either one missing or wrong refuses the whole app. */
export async function verifyManifest(bytes) {
  await load();
  let env;
  try {
    env = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Refused('the manifest is not JSON');
  }
  const kind = env?.kerosene_manifest;
  if (kind !== 1 && kind !== 2) throw new Refused('not a supported Kerosene manifest version');
  const body = b64(env.body);
  const ctx = kind === 2 ? CONTEXT_V2 : CONTEXT_V1;
  const msg = new Uint8Array(ctx.length + body.length);
  msg.set(ctx);
  msg.set(body, ctx.length);
  if (!(await ed25519Verify(b64(keys.ed25519), b64(env.ed25519), msg))) {
    throw new Refused('the Ed25519 signature does not verify');
  }
  if (kind === 1) {
    if (typeof keys.ml_dsa_65 !== 'string') throw new Refused('this extension does not trust ML-DSA-65 manifests');
    if (!mldsaVerify(65, b64(keys.ml_dsa_65), b64(env.ml_dsa_65), msg)) {
      throw new Refused('the ML-DSA-65 signature does not verify');
    }
  } else {
    if (typeof keys.ml_dsa_87 !== 'string') throw new Refused('this extension does not trust ML-DSA-87 manifests');
    if (!mldsaVerify(87, b64(keys.ml_dsa_87), b64(env.ml_dsa_87), msg)) {
      throw new Refused('the ML-DSA-87 signature does not verify');
    }
  }
  const m = JSON.parse(new TextDecoder().decode(body));
  if (typeof m.version !== 'string' || typeof m.files !== 'object' || !m.files['/index.html']) {
    throw new Refused('the manifest lists no app');
  }
  return { version: m.version, files: m.files };
}

/** -1, 0 or 1: dotted numeric versions, a pre-release tag sorting first. */
export function compareVersions(a, b) {
  const parse = (v) => {
    const [core, pre] = v.split('-', 2);
    return { nums: core.split('.').map((x) => Number(x) || 0), pre: pre ?? null };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d) return Math.sign(d);
  }
  if (x.pre === y.pre) return 0;
  if (x.pre === null) return 1;
  if (y.pre === null) return -1;
  return x.pre < y.pre ? -1 : 1;
}

export async function sha256Hex(bytes) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map((x) => x.toString(16).padStart(2, '0')).join('');
}

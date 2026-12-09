// The extension's ML-DSA-65 and ML-DSA-87 verifier (mldsa-native as
// WebAssembly) against signatures made by kerosene-release (AWS-LC): every
// valid v1 (ML-DSA-65) and v2 (ML-DSA-87) manifest passes, any changed byte of
// signature, message or key fails, add-mldsa87 preserves the v1 keys, and
// Ed25519 through WebCrypto agrees too.
//   node tools/ext_verifier_test.mjs <mldsa_verify.wasm> <kerosene-release binary> <scratch dir>
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const [wasm, release, dir] = process.argv.slice(2);
rmSync(dir, { recursive: true, force: true });
const { instance } = await WebAssembly.instantiate(readFileSync(wasm));
const x = instance.exports;
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const ctx1 = new TextEncoder().encode('kerosene web app manifest v1\0');
const ctx2 = new TextEncoder().encode('kerosene web app manifest v2\0');

function ml65(pk, sig, msg) {
  const mem = new Uint8Array(x.memory.buffer, x.kerosene_buf(), 1952 + 3309 + msg.length);
  mem.set(pk, 0);
  mem.set(sig, 1952);
  mem.set(msg, 1952 + 3309);
  return x.kerosene_verify_65(msg.length) === 0;
}

function ml87(pk, sig, msg) {
  const mem = new Uint8Array(x.memory.buffer, x.kerosene_buf(), 2592 + 4627 + msg.length);
  mem.set(pk, 0);
  mem.set(sig, 2592);
  mem.set(msg, 2592 + 4627);
  return x.kerosene_verify_87(msg.length) === 0;
}

let n = 0;
for (let k = 0; k < 3; k++) {
  const d = `${dir}/${k}`;
  mkdirSync(`${d}/dist`, { recursive: true });
  execFileSync(release, ['keygen', `${d}/key`, `${d}/pub.json`]);
  const other = JSON.parse((execFileSync(release, ['keygen', `${d}/key2`, `${d}/pub2.json`]), readFileSync(`${d}/pub2.json`, 'utf8')));
  const pub = JSON.parse(readFileSync(`${d}/pub.json`, 'utf8'));
  const ek = await crypto.subtle.importKey('raw', b64(pub.ed25519), { name: 'Ed25519' }, false, ['verify']);

  for (let i = 0; i < 6; i++) {
    writeFileSync(`${d}/dist/index.html`, `<!doctype html><p>${k}.${i} ${'x'.repeat(i * 97)}`);

    // v1 manifest (ML-DSA-65)
    execFileSync(release, ['sign', `${d}/dist`, `${d}/key`, `1.${i}.0`]);
    execFileSync(release, ['verify', `${d}/dist`, `${d}/pub.json`]);
    const env1 = JSON.parse(readFileSync(`${d}/dist/kerosene-manifest.json`, 'utf8'));
    assert.equal(env1.kerosene_manifest, 1);
    const body1 = b64(env1.body);
    const msg1 = new Uint8Array([...ctx1, ...body1]);
    const sig65 = b64(env1.ml_dsa_65);
    const pk65 = b64(pub.ml_dsa_65);
    assert.ok(ml65(pk65, sig65, msg1), 'a valid ML-DSA-65 signature verifies');
    for (const at of [0, 100, 3308]) {
      const s = sig65.slice();
      s[at] ^= 1;
      assert.ok(!ml65(pk65, s, msg1), `ML-DSA-65 signature byte ${at} changed`);
    }
    const m1 = msg1.slice();
    m1[m1.length - 2] ^= 1;
    assert.ok(!ml65(pk65, sig65, m1), 'ML-DSA-65 message changed');
    assert.ok(!ml65(b64(other.ml_dsa_65), sig65, msg1), 'ML-DSA-65 another key');
    assert.ok(await crypto.subtle.verify('Ed25519', ek, b64(env1.ed25519), msg1), 'Ed25519 v1 verifies');
    assert.ok(!(await crypto.subtle.verify('Ed25519', ek, b64(env1.ed25519), m1)), 'Ed25519 v1 refuses changed message');
    n++;

    // v2 manifest (ML-DSA-87)
    execFileSync(release, ['sign', '--v2', `${d}/dist`, `${d}/key`, `2.${i}.0`]);
    execFileSync(release, ['verify', `${d}/dist`, `${d}/pub.json`]);
    const env2 = JSON.parse(readFileSync(`${d}/dist/kerosene-manifest.json`, 'utf8'));
    assert.equal(env2.kerosene_manifest, 2);
    const body2 = b64(env2.body);
    const msg2 = new Uint8Array([...ctx2, ...body2]);
    const sig87 = b64(env2.ml_dsa_87);
    const pk87 = b64(pub.ml_dsa_87);
    assert.ok(ml87(pk87, sig87, msg2), 'a valid ML-DSA-87 signature verifies');
    for (const at of [0, 100, 4626]) {
      const s = sig87.slice();
      s[at] ^= 1;
      assert.ok(!ml87(pk87, s, msg2), `ML-DSA-87 signature byte ${at} changed`);
    }
    const m2 = msg2.slice();
    m2[m2.length - 2] ^= 1;
    assert.ok(!ml87(pk87, sig87, m2), 'ML-DSA-87 message changed');
    assert.ok(!ml87(b64(other.ml_dsa_87), sig87, msg2), 'ML-DSA-87 another key');
    assert.ok(await crypto.subtle.verify('Ed25519', ek, b64(env2.ed25519), msg2), 'Ed25519 v2 verifies');
    assert.ok(!(await crypto.subtle.verify('Ed25519', ek, b64(env2.ed25519), m2)), 'Ed25519 v2 refuses changed message');
    n++;
  }
}

// Verify add-mldsa87 upgrades a 64-byte v1 keyfile while keeping Ed25519 + ML-DSA-65 identical.
const up = `${dir}/upgrade`;
mkdirSync(`${up}/dist`, { recursive: true });
writeFileSync(`${up}/dist/index.html`, '<!doctype html><p>upgrade');
execFileSync(release, ['keygen', `${up}/full.key`, `${up}/full.json`]);
const v1Seed = readFileSync(`${up}/full.key`).subarray(0, 64);
writeFileSync(`${up}/v1.key`, v1Seed);
execFileSync(release, ['add-mldsa87', `${up}/v1.key`, `${up}/v2.key`, `${up}/v2.json`]);
const fullPub = JSON.parse(readFileSync(`${up}/full.json`, 'utf8'));
const v2Pub = JSON.parse(readFileSync(`${up}/v2.json`, 'utf8'));
assert.equal(v2Pub.ed25519, fullPub.ed25519, 'add-mldsa87 preserves Ed25519 key');
assert.equal(v2Pub.ml_dsa_65, fullPub.ml_dsa_65, 'add-mldsa87 preserves ML-DSA-65 key');
assert.notEqual(v2Pub.ml_dsa_87, fullPub.ml_dsa_87, 'add-mldsa87 generates fresh ML-DSA-87 key');
execFileSync(release, ['sign', '--v2', `${up}/dist`, `${up}/v2.key`, '3.0.0']);
execFileSync(release, ['verify', `${up}/dist`, `${up}/v2.json`]);
const upEnv = JSON.parse(readFileSync(`${up}/dist/kerosene-manifest.json`, 'utf8'));
assert.ok(ml87(b64(v2Pub.ml_dsa_87), b64(upEnv.ml_dsa_87), new Uint8Array([...ctx2, ...b64(upEnv.body)])), 'upgraded ML-DSA-87 verifies in WASM');

rmSync(dir, { recursive: true, force: true });
console.log(`${n} v1/v2 manifests from AWS-LC + add-mldsa87 upgrade: every signature verified in the extension's WebAssembly, every changed byte refused`);

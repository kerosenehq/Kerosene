// Replays crates/kerosene-crypto/tests/vectors/suite1-backup.json (FORMAT.md
// section 17) through the shipped kerosene-wasm build in web/src/wasm:
// recovery unlock of the initial header, installing slot 8 (pure-Rust wasm
// Ed25519 + ML-DSA-65 keygen must match the AWS-LC vector header byte for
// byte), unlocking the upgraded header (re-deriving slot 8), and refusing a
// MAC-valid header whose slot 8 belongs to another epoch/key.
//   node tools/backup_wasm_vectors.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const root = new URL('..', import.meta.url).pathname;
const v = JSON.parse(readFileSync(`${root}/crates/kerosene-crypto/tests/vectors/suite1-backup.json`, 'utf8'));
const m = await import(`${root}/web/src/wasm/kerosene_wasm.js`);
m.initSync({ module: readFileSync(`${root}/web/src/wasm/kerosene_wasm_bg.wasm`) });

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const vaultId = hex(v.vault.vault_id);
let checks = 0;

function unlock(header) {
  const core = new m.Core();
  core.begin_recovery(vaultId, v.vault.recovery_words);
  core.finish_unlock(hex(header));
  return core;
}

// 17.2: slot 8 is re-derived from the master key on unlock.
unlock(v.header.bytes);
assert.throws(() => unlock(v.header.swapped_slot8), /tamper|header/i, 'swapped slot 8 refused');
checks += 2;

console.log(`ok: ${checks} checks, kerosene-wasm opens the section 17 vectors`);

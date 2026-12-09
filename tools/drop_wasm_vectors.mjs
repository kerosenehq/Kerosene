// Replays crates/kerosene-crypto/tests/vectors/suite1-drop.json (FORMAT.md
// section 16) through the shipped kerosene-wasm build in web/src/wasm, the
// code the browser runs: recovery unlock of the header (slot 7 is
// re-derived through the pure-Rust wasm ML-KEM-768 and must match), refusal
// of a MAC-valid header with a swapped slot 7, opening the sealed drop item,
// loading the vault with its kind-6 log page, and the activity view.
//   node tools/drop_wasm_vectors.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const root = new URL('..', import.meta.url).pathname;
const v = JSON.parse(readFileSync(`${root}/crates/kerosene-crypto/tests/vectors/suite1-drop.json`, 'utf8'));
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

// 16.2: slot 7 is re-derived from the master key on unlock.
const core = unlock(v.header.bytes);
assert.throws(() => unlock(v.header.swapped_slot7), /tamper|header/i, 'swapped slot 7 refused');
checks += 2;

// 16.3: the sealed drop item opens to its entries.
const item = { id: '00112233445566778899aabbccddeeff', data: Buffer.from(v.item.bytes, 'hex').toString('base64') };
const opened = JSON.parse(core.open_drop_items(JSON.stringify([item])));
assert.equal(opened.skipped, 0);
assert.deepEqual(opened.deleteIds, [item.id]);
assert.equal(opened.failedUnlocks, v.item.entries.filter((e) => e.event === 5).reduce((a, e) => a + e.detail, 0));
assert.deepEqual(
  opened.entries.map((e) => [e.timeMs, e.event, e.detail]),
  v.item.entries.map((e) => [e.time, e.event, e.detail]),
  'drop entries',
);
checks += 4;

// A flipped byte is skipped, not opened, and not marked for deletion.
const bad = Buffer.from(v.item.bytes, 'hex');
bad[bad.length - 1] ^= 1;
const refused = JSON.parse(core.open_drop_items(JSON.stringify([{ id: item.id, data: bad.toString('base64') }])));
assert.equal(refused.skipped, 1);
assert.deepEqual(refused.deleteIds, []);
checks += 1;

// 16.4: the vault with its log page loads, and the activity view is newest first.
assert.equal(core.load(hex(v.feed), -1), v.state.counter);
const log = JSON.parse(core.activity_log(0));
const want = [...v.page_entries].reverse();
assert.deepEqual(
  log.map((e) => [e.timeMs, e.event, e.deviceId ?? '', e.detail]),
  want.map((e) => [e.time, e.event, /^0+$/.test(e.device_id) ? '' : e.device_id, e.detail]),
  'activity log',
);
// The log page is not a file or folder.
const roots = JSON.parse(core.roots());
assert.deepEqual(JSON.parse(core.list(roots.files)).children, [], 'files root empty');
assert.deepEqual(JSON.parse(core.list(roots.photos)).children, [], 'photos root empty');
checks += 3;

// Appending stages a write without touching the loaded tree.
const staged = JSON.parse(core.append_log(JSON.stringify([{ timeMs: 1764300300000, event: 6, detail: 1 }]), 1764300300000));
assert.ok(staged.write, 'append_log stages a write');
core.discard();
assert.equal(JSON.parse(core.activity_log(0)).length, v.page_entries.length);
checks += 1;

// 16.5: kind-2 locked drop upload rejected when roster is absent (no uploader enrolled).
const upItem = {
  id: 'ffeeddccbbaa99887766554433221100',
  data: Buffer.from(v.drop_upload.item_bytes, 'hex').toString('base64'),
};
const rejNoRoster = JSON.parse(core.open_drop_items_full(JSON.stringify([upItem]), 1764300600000));
assert.equal(rejNoRoster.uploads.length, 0, 'untrusted uploader without roster must be rejected');
assert.deepEqual(rejNoRoster.deleteIds, [upItem.id]);
assert.equal(rejNoRoster.entries.length, 1);
assert.equal(rejNoRoster.entries[0].event, 21, 'DropUploadRejected logged');
assert.equal(rejNoRoster.entries[0].detail, 2, 'UNKNOWN_OR_REVOKED reason');
assert.equal(rejNoRoster.deleteBlobs.length, 2, 'main + thumb drop blobs marked for cleanup');
checks += 3;

console.log(`ok: ${checks} checks, kerosene-wasm opens the section 16 vectors`);

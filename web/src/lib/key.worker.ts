// The key worker: the one place in the browser that holds vault keys.
//
// It runs as a SharedWorker (one for every tab of the origin) or, where
// those are missing, as a dedicated worker per tab. Its WebAssembly Core
// holds the master key, every subkey and every file key; none of them ever
// becomes a JavaScript value. Pages and the service worker talk to it over
// MessagePorts with small requests; it does every vault request itself:
// the unlock proof, the records feed and its deltas, sealed writes, sealed
// uploads, and the decryption of downloads.
//
// Three values cross JavaScript once per unlock or reload, because they
// travel over the network: K_auth and K_server (to the server, which keeps
// only their effect) and the session secret (from the server, to reopen
// the reload bundle). The buffers that carried them are zeroed after use.

import init, {
  Core,
  Media,
  Upload,
  Zip,
  blob_header_len,
  build_setup,
  media_extensions,
  parse_setup_code,
  passphrase,
  password_bits,
  qr_svg,
} from '../wasm/kerosene_wasm.js';
import wasmUrl from '../wasm/kerosene_wasm_bg.wasm?url';
import { IntegrityError, verifiedWasm } from './wasm';

type Port = { postMessage(msg: unknown, transfer?: Transferable[]): void; onmessage: ((e: MessageEvent) => void) | null; start?(): void };
type Seen = { counter: number; m: number; t: number; digest?: string } | null;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Args = Record<string, any>;

// A changed module is a server that lies: every page that connects is
// told, and nothing in this worker runs.
let integrityError: string | null = null;
const ready = verifiedWasm(wasmUrl, 'kerosene_wasm')
  .then((bytes) => init({ module_or_path: bytes }))
  .catch((e) => {
    if (e instanceof IntegrityError) {
      integrityError = e.message;
      broadcast({ event: 'tampered', error: e.message });
    }
    throw e;
  });
ready.catch(() => {});
let core: Core | null = null;
const pages = new Set<Port>();
let events: EventSource | null = null;
let refreshing: Promise<void> | null = null;
let deltaWanted = false;
let rosterLoaded = false;
/** When this worker last pruned versions (FORMAT.md 15.4). */
let lastPrune = 0;
let lastFailedUnlocks = 0;
let dropIngesting = false;
let backupSigning = false;

// ---------------------------------------------------------------------------
// Errors and requests

class Failure extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly retryAfter?: number,
  ) {
    super(message);
  }
}

/** An HTTP-like status for an error, so pages can tell a taken name (409)
 * or a missing item (404) from a refusal (400). Core errors carry text. */
function fail(e: unknown): { status: number; error: string } {
  if (e instanceof Failure) return { status: e.status, error: e.message };
  const error = e instanceof Error ? e.message : String(e);
  let status = 400;
  if (error === 'locked' || error === 'records not loaded') status = 401;
  else if (error === 'not found' || error === 'no such blob') status = 404;
  else if (error.includes('already exists')) status = 409;
  else if (error.includes('failed a check')) status = 502;
  return { status, error };
}

async function request(
  method: string,
  path: string,
  body?: BodyInit,
  type?: string,
  signal?: AbortSignal,
  extra?: Record<string, string>,
): Promise<Response> {
  const headers: Record<string, string> = { ...extra };
  if (method !== 'GET') headers['X-Kerosene'] = '1';
  if (type) headers['Content-Type'] = type;
  let r: Response;
  try {
    r = await fetch(path, { method, headers, body, credentials: 'same-origin', cache: 'no-store', signal });
  } catch (e) {
    throw new Failure(0, signal?.aborted ? 'aborted' : e instanceof Error ? e.message : 'network error');
  }
  if (!r.ok) {
    let msg = r.statusText;
    try {
      msg = (await r.json()).error ?? msg;
    } catch {
      /* not JSON */
    }
    if (r.status === 401 && core?.unlocked && !path.startsWith('/api/unlock')) wipe();
    const retryHeader = r.headers.get('Retry-After');
    const retryAfter = retryHeader !== null ? Number(retryHeader) : undefined;
    throw new Failure(r.status, msg, Number.isFinite(retryAfter) ? retryAfter : undefined);
  }
  return r;
}

async function bytes(r: Response): Promise<Uint8Array> {
  return new Uint8Array(await r.arrayBuffer());
}

function need(): Core {
  if (!core?.unlocked) throw new Failure(401, 'locked');
  return core;
}

function broadcast(msg: unknown, except?: Port): void {
  for (const p of pages) if (p !== except) p.postMessage(msg);
}

function b64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

function unb64(s: string): Uint8Array {
  const raw = atob(s);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

// ---------------------------------------------------------------------------
// Unlock, reload, lock

/** Loads every record, checked against the sealed state and what this
 * browser has seen; reports the new counter for the page to remember. */
async function loadAll(seen: Seen): Promise<void> {
  const c = need();
  const feed = await bytes(await request('GET', '/api/records.bin?since=0'));
  try {
    c.load_anchored(feed, seen ? seen.counter : -1, seen?.digest ?? '');
  } catch (e) {
    // Every refusal of the feed (a record that does not open, a state
    // that does not match, a counter below what this browser saw) means
    // the server sent what the vault never held.
    const error = fail(e).error;
    broadcast({ event: 'tampered', error });
    throw new Failure(502, error);
  }
  watch();
  reportSeen();
}

function reportSeen(): void {
  if (!core?.unlocked) return;
  const [m, t] = core.kdf_cost();
  let digest = '';
  try {
    digest = core.state_digest();
  } catch {
    /* tree not loaded yet */
  }
  broadcast({ event: 'seen', vault: core.vault_id(), counter: core.seq, m, t, digest });
}

async function signPendingBackupsInner(): Promise<{ signed: number[] }> {
  const c = need();
  const list = (await (await request('GET', '/api/backup/pending')).json()) as {
    configured: boolean;
    pending: { counter: number; manifest: string }[];
  };
  if (!list.configured || !list.pending.length) return { signed: [] };
  const signed: number[] = [];
  for (const item of list.pending) {
    if (item.counter > c.seq) await refresh().catch(() => {});
    const manifestBytes = unb64(item.manifest);
    let payload: string;
    if (c.seq === item.counter) {
      payload = c.sign_backup_manifest(manifestBytes);
    } else {
      const [feed, hdr] = await Promise.all([
        bytes(await request('GET', `/api/backup/pending/${item.counter}/records.bin`)),
        bytes(await request('GET', `/api/backup/pending/${item.counter}/header`)),
      ]);
      payload = c.sign_backup_manifest_with_feed(manifestBytes, feed, hdr);
    }
    await request('POST', '/api/backup/sign', payload, 'application/json');
    signed.push(item.counter);
  }
  return { signed };
}

async function signPendingBackups(): Promise<{ signed: number[] }> {
  need();
  if (typeof navigator !== 'undefined' && navigator.locks) {
    return navigator.locks.request('kerosene-backup-sign', { ifAvailable: true }, async (lock) => {
      if (!lock) return { signed: [] };
      return signPendingBackupsInner();
    });
  }
  if (backupSigning) return { signed: [] };
  backupSigning = true;
  try {
    return await signPendingBackupsInner();
  } finally {
    backupSigning = false;
  }
}

async function backupStatus(): Promise<unknown> {
  need();
  return (await request('GET', '/api/backup/status')).json();
}

async function backupNow(): Promise<unknown> {
  need();
  const snapshot = await (await request('POST', '/api/backup/snapshot')).json();
  const { signed } = await signPendingBackups();
  const status = await backupStatus();
  return { snapshot, signed, status };
}

async function loadRoster(): Promise<void> {
  if (rosterLoaded || !core?.unlocked) return;
  try {
    const r = (await (await request('GET', '/api/devices/roster')).json()) as { roster: string | null };
    if (r.roster && core?.unlocked) core.load_roster(unb64(r.roster));
    rosterLoaded = true;
  } catch {
    /* roster optional */
  }
}

async function appendClientEvents(list: { timeMs: number; event: number; deviceId?: string; detail?: number }[]): Promise<void> {
  if (!list.length || !core?.unlocked) return;
  try {
    await write((c) => c.append_log(JSON.stringify(list), Date.now()));
  } catch {
    /* best-effort client activity entry */
  }
}

async function fetchDropBlobHead(blob: string): Promise<{ header: string; length: number } | null> {
  try {
    const r = (await (await request('GET', `/api/drop/blobs/${blob}/head`)).json()) as {
      header: string;
      length: number;
    };
    return r;
  } catch (e) {
    if (e instanceof Failure && e.status === 404) return null;
    throw e;
  }
}

async function ingestDropInner(): Promise<{ ingested: number; failedUnlocks: number }> {
  const c = need();
  await loadRoster();
  const list = (await (await request('GET', '/api/drop')).json()) as { items: { id: string; size: number }[] };
  if (!list.items.length) return { ingested: 0, failedUnlocks: 0 };
  const fetched: { id: string; data: string }[] = [];
  for (const item of list.items) {
    try {
      const data = await bytes(await request('GET', `/api/drop/${item.id}`));
      fetched.push({ id: item.id, data: b64(data) });
    } catch (e) {
      if (e instanceof Failure && e.status === 404) continue;
      throw e;
    }
  }
  if (!fetched.length) return { ingested: 0, failedUnlocks: 0 };
  const opened = JSON.parse(c.open_drop_items_full(JSON.stringify(fetched), Date.now())) as {
    entries: { timeMs: number; event: number; deviceId: string; detail: number }[];
    deleteIds: string[];
    deleteBlobs: string[];
    uploads: {
      itemId: string;
      deviceId: string;
      blob: string;
      size: number;
      thumbBlob: string | null;
      thumbSize: number | null;
    }[];
    failedUnlocks: number;
    skipped: number;
  };
  const extraEntries: { timeMs: number; event: number; deviceId: string; detail: number }[] = [];
  const deleteIds = [...opened.deleteIds];
  const deleteBlobs = [...opened.deleteBlobs];
  const ingestedBy = new Map<string, number>();
  let photosIngested = 0;

  for (const u of opened.uploads) {
    try {
      const mainHead = await fetchDropBlobHead(u.blob);
      const thumbHead = u.thumbBlob ? await fetchDropBlobHead(u.thumbBlob) : null;
      let outcome: 'ok' | 'duplicate' | 'bad_blob' = 'bad_blob';
      let badBlobs: string[] = u.thumbBlob ? [u.blob, u.thumbBlob] : [u.blob];

      for (let attempt = 0; attempt < 8; attempt++) {
        const res = JSON.parse(
          c.stage_drop_upload(
            u.itemId,
            mainHead?.header ?? undefined,
            mainHead?.length ?? undefined,
            thumbHead?.header ?? undefined,
            thumbHead?.length ?? undefined,
            Date.now(),
          ),
        ) as { status: 'ok' | 'duplicate' | 'bad_blob'; write?: string; blobs?: string[] };

        if (res.status === 'duplicate') {
          outcome = 'duplicate';
          break;
        }
        if (res.status === 'bad_blob') {
          outcome = 'bad_blob';
          badBlobs = res.blobs ?? badBlobs;
          break;
        }
        try {
          const r = (await (await request('POST', '/api/write', res.write!, 'application/json')).json()) as {
            seq: number;
          };
          c.commit(r.seq);
          reportSeen();
          outcome = 'ok';
          break;
        } catch (e) {
          c.discard();
          if (e instanceof Failure && e.status === 409) {
            await refresh();
            continue;
          }
          outcome = 'bad_blob';
          break;
        }
      }

      if (outcome === 'ok') {
        await request('POST', '/api/drop/delete', JSON.stringify({ ids: [u.itemId] }), 'application/json');
        ingestedBy.set(u.deviceId, (ingestedBy.get(u.deviceId) ?? 0) + 1);
        photosIngested++;
      } else if (outcome === 'duplicate') {
        deleteIds.push(u.itemId);
      } else {
        extraEntries.push({ timeMs: Date.now(), event: 21, deviceId: u.deviceId, detail: 4 });
        deleteIds.push(u.itemId);
        deleteBlobs.push(...badBlobs);
      }
    } finally {
      c.discard_pending_drop_upload(u.itemId);
    }
  }

  for (const [dev, count] of ingestedBy) {
    extraEntries.push({ timeMs: Date.now(), event: 22, deviceId: dev, detail: count });
  }
  const allEntries = [...opened.entries, ...extraEntries];
  if (allEntries.length > 0) {
    await write((coreRef) => coreRef.append_log(JSON.stringify(allEntries), Date.now()));
  }
  if (deleteIds.length > 0 || deleteBlobs.length > 0) {
    await request(
      'POST',
      '/api/drop/delete',
      JSON.stringify({ ids: deleteIds, blobs: deleteBlobs }),
      'application/json',
    );
  }
  if (photosIngested > 0) {
    broadcast({ event: 'changed' });
  }
  if (opened.failedUnlocks > 0) {
    lastFailedUnlocks += opened.failedUnlocks;
    broadcast({ event: 'failedUnlocks', count: lastFailedUnlocks });
  }
  return { ingested: deleteIds.length + photosIngested, failedUnlocks: opened.failedUnlocks };
}

async function ingestDrop(): Promise<{ ingested: number; failedUnlocks: number }> {
  need();
  if (typeof navigator !== 'undefined' && navigator.locks) {
    return navigator.locks.request('kerosene-drop-ingest', { ifAvailable: true }, async (lock) => {
      if (!lock) return { ingested: 0, failedUnlocks: 0 };
      return ingestDropInner();
    });
  }
  if (dropIngesting) return { ingested: 0, failedUnlocks: 0 };
  dropIngesting = true;
  try {
    return await ingestDropInner();
  } finally {
    dropIngesting = false;
  }
}

async function checkSetupCode(code: string): Promise<object> {
  await ready;
  const raw = parse_setup_code(code);
  try {
    await request('POST', '/api/setup/check', raw as BufferSource, 'application/octet-stream');
    return {};
  } finally {
    raw.fill(0);
  }
}

async function setupVault(code: string, password: string): Promise<{ bundle: string; words: string[] }> {
  await ready;
  const raw = parse_setup_code(code);
  let built: { body: Uint8Array; words: string[] } | null = null;
  try {
    built = build_setup(raw, password, Date.now()) as { body: Uint8Array; words: string[] };
    let params = '';
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const r = await request('POST', '/api/setup', built.body as BufferSource, 'application/octet-stream');
          const data = (await r.json()) as { params?: string };
          if (!data.params) throw new Failure(502, 'server did not return vault parameters');
          params = data.params;
          break;
        } catch (e) {
          if (e instanceof Failure && e.status === 429 && attempt < 3) {
            const secs =
              e.retryAfter !== undefined && e.retryAfter > 0 ? Math.min(e.retryAfter, 5) : 2;
            await new Promise((resolve) => setTimeout(resolve, secs * 1000));
            continue;
          }
          throw e;
        }
      }
    } finally {
      built.body.fill(0);
    }
    const { bundle } = await unlock(password, params, null);
    return { bundle, words: built.words };
  } catch (e) {
    built?.words?.fill('');
    throw e;
  } finally {
    raw.fill(0);
  }
}

async function unlock(password: string, params: string, seen: Seen, hwSecret?: Uint8Array): Promise<{ bundle: string }> {
  try {
    await ready;
    dropCore();
    core = new Core();
    const c = core;
    let auth: Uint8Array | null = null;
    try {
      try {
        auth = hwSecret
          ? c.begin_unlock_hw(unb64(params), password, hwSecret, seen?.m ?? 0, seen?.t ?? 0)
          : c.begin_unlock(unb64(params), password, seen?.m ?? 0, seen?.t ?? 0);
      } catch (e) {
        const error = fail(e).error;
        if (error.includes('weaker password-hashing')) {
          broadcast({ event: 'tampered', error });
          throw new Failure(502, error);
        }
        throw e;
      }
      const header = await bytes(await request('POST', '/api/unlock/proof?target=password', auth as BufferSource, 'application/octet-stream'));
      const server = c.finish_unlock(header);
      try {
        await request('POST', '/api/unlock/key', server as BufferSource, 'application/octet-stream');
      } finally {
        server.fill(0);
      }
      auth.fill(0);
      auth = null;
      const bundle = await sealBundle(c);
      await loadAll(seen);
      rosterLoaded = false;
      lastFailedUnlocks = 0;
      void loadRoster();
      return { bundle };
    } catch (e) {
      c.lock();
      throw e;
    } finally {
      auth?.fill(0);
    }
  } finally {
    hwSecret?.fill(0);
  }
}

async function unlockRecovery(phrase: string, params: string, seen: Seen): Promise<{ bundle: string }> {
  await ready;
  dropCore();
  core = new Core();
  const c = core;
  let auth: Uint8Array | null = null;
  try {
    const vaultId = unb64(params).slice(0, 16);
    auth = c.begin_recovery(vaultId, phrase);
    const header = await bytes(await request('POST', '/api/unlock/proof?target=recovery', auth as BufferSource, 'application/octet-stream'));
    const server = c.finish_unlock(header);
    try {
      await request('POST', '/api/unlock/key', server as BufferSource, 'application/octet-stream');
    } finally {
      server.fill(0);
    }
    auth.fill(0);
    auth = null;
    const bundle = await sealBundle(c);
    await loadAll(seen);
    rosterLoaded = false;
    lastFailedUnlocks = 0;
    void loadRoster();
    return { bundle };
  } catch (e) {
    c.lock();
    throw e;
  } finally {
    auth?.fill(0);
  }
}

async function sealBundle(c: Core): Promise<string> {
  const secret = await bytes(await request('GET', '/api/session/secret'));
  try {
    return b64(c.seal_session(secret));
  } finally {
    secret.fill(0);
  }
}

async function restore(bundle: string, seen: Seen): Promise<void> {
  await ready;
  if (core?.unlocked && core.seq > 0) return; // another tab got here first
  dropCore();
  core = new Core();
  const c = core;
  try {
    const secret = await bytes(await request('GET', '/api/session/secret'));
    try {
      c.open_session(secret, unb64(bundle));
    } finally {
      secret.fill(0);
    }
    await loadAll(seen);
  } catch (e) {
    c.lock();
    throw e;
  }
}

function dropCore(): void {
  core?.lock();
  core?.free();
  core = null;
}

/** Drops every key: the server locked, or this tab asked to. */
function wipe(): void {
  events?.close();
  events = null;
  core?.lock();
  for (const job of uploadsByKey.values()) {
    job.abort?.abort();
    job.gen++;
    job.upload?.free();
    job.upload = null;
  }
  uploadsByKey.clear();
  zipPlans.clear();
  mediaSkipped.clear();
  rosterLoaded = false;
  lastFailedUnlocks = 0;
  broadcast({ event: 'locked' });
}

// ---------------------------------------------------------------------------
// Changing the password: the new header is built here; the server checks
// the current password's proof and stores it. The keys do not change, so
// open tabs and reload bundles keep working.

async function sha256B64(data: Uint8Array): Promise<string> {
  return b64(new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource)));
}

type NewHwFactor = { prfSalt: Uint8Array; credId: Uint8Array; rpId: string; secret: Uint8Array };

async function changePassword(
  params: string,
  current: string,
  next: string,
  currentHwSecret?: Uint8Array,
  newHw?: NewHwFactor,
): Promise<object> {
  const c = need();
  let auth: Uint8Array | null = null;
  try {
    auth = currentHwSecret
      ? c.begin_password_change_hw(unb64(params), current, currentHwSecret)
      : c.begin_password_change(unb64(params), current);
    for (let attempt = 0; attempt < 2; attempt++) {
      const header = await bytes(await request('POST', '/api/header/current', auth as BufferSource, 'application/octet-stream'));
      const base = await sha256B64(header);
      const fresh = newHw
        ? c.finish_password_change_with_hw(header, next, newHw.prfSalt, newHw.credId, newHw.rpId, newHw.secret)
        : c.finish_password_change(header, next);
      try {
        await request('PUT', '/api/header', JSON.stringify({ header: b64(fresh), base, target: 'password', auth: b64(auth) }), 'application/json');
        reportSeen();
        const now = Date.now();
        const evs: { timeMs: number; event: number }[] = [];
        if (next !== current) evs.push({ timeMs: now, event: 7 });
        if (newHw && !currentHwSecret) evs.push({ timeMs: now, event: 11 });
        else if (!newHw && currentHwSecret) evs.push({ timeMs: now, event: 12 });
        else if (!evs.length) evs.push({ timeMs: now, event: 7 });
        void appendClientEvents(evs);
        return {};
      } catch (e) {
        if (e instanceof Failure && e.status === 409 && attempt === 0) continue;
        throw e;
      }
    }
    throw new Failure(409, 'the vault changed, try again');
  } finally {
    if (core === c) c.clear_pending_change();
    auth?.fill(0);
    currentHwSecret?.fill(0);
    newHw?.secret?.fill(0);
  }
}

async function rotateRecovery(params: string, current: string, currentHwSecret?: Uint8Array): Promise<{ words: string[] }> {
  const c = need();
  let auth: Uint8Array | null = null;
  try {
    auth = currentHwSecret
      ? c.begin_password_change_hw(unb64(params), current, currentHwSecret)
      : c.begin_password_change(unb64(params), current);
    for (let attempt = 0; attempt < 2; attempt++) {
      const header = await bytes(await request('POST', '/api/header/current', auth as BufferSource, 'application/octet-stream'));
      const base = await sha256B64(header);
      const res = c.rotate_recovery(header) as { header: Uint8Array; words: string[] };
      try {
        await request('PUT', '/api/header', JSON.stringify({ header: b64(res.header), base, target: 'password', auth: b64(auth) }), 'application/json');
        reportSeen();
        void appendClientEvents([{ timeMs: Date.now(), event: 8 }]);
        return { words: res.words };
      } catch (e) {
        res.words.fill('');
        if (e instanceof Failure && e.status === 409 && attempt === 0) continue;
        throw e;
      }
    }
    throw new Failure(409, 'the vault changed, try again');
  } finally {
    if (core === c) c.clear_pending_change();
    auth?.fill(0);
    currentHwSecret?.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Devices blocked by a panic lock: the banner offers Revoke or Keep.

async function blockedDevices(): Promise<{ id: string; name: string | null }[]> {
  const c = need();
  const r = (await (await request('GET', '/api/devices/blocked')).json()) as { blocked: string[] };
  if (!r.blocked.length) return [];
  await loadRoster();
  return r.blocked.map((id) => ({ id, name: c.device_name(id) ?? null }));
}

async function keepDevice(id: string): Promise<object> {
  await request('POST', '/api/devices/unblock', JSON.stringify({ device_id: id }), 'application/json');
  return {};
}

async function revokeDevice(params: string, current: string, id: string, currentHwSecret?: Uint8Array): Promise<object> {
  const c = need();
  let auth: Uint8Array | null = null;
  try {
    auth = currentHwSecret
      ? c.begin_password_change_hw(unb64(params), current, currentHwSecret)
      : c.begin_password_change(unb64(params), current);
    for (let attempt = 0; attempt < 2; attempt++) {
      const header = await bytes(await request('POST', '/api/header/current', auth as BufferSource, 'application/octet-stream'));
      const r = (await (await request('GET', '/api/devices/roster')).json()) as { roster: string | null };
      if (!r.roster) throw new Failure(409, 'no devices enrolled');
      const res = JSON.parse(c.revoke_device(header, unb64(r.roster), id)) as {
        removed: boolean;
        header?: string;
        roster?: string;
        auth?: unknown[];
      };
      if (!res.removed) {
        // Not in the roster (already revoked): the block is all that is left.
        await keepDevice(id);
        return {};
      }
      try {
        await request(
          'PUT',
          '/api/devices/roster',
          JSON.stringify({ header: res.header, roster: res.roster, auth: res.auth, target: 'password', auth_proof: b64(auth) }),
          'application/json',
        );
        c.commit_roster(unb64(res.roster!));
        reportSeen();
        void appendClientEvents([{ timeMs: Date.now(), event: 10, deviceId: id }]);
        return {};
      } catch (e) {
        if (e instanceof Failure && e.status === 409 && attempt === 0) continue;
        throw e;
      }
    }
    throw new Failure(409, 'the vault changed, try again');
  } finally {
    if (core === c) c.clear_pending_change();
    auth?.fill(0);
    currentHwSecret?.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Live changes: the server announces change numbers; fetch what changed.

function watch(): void {
  if (events) return;
  events = new EventSource('/api/events');
  events.onmessage = (ev) => {
    let msg: { kind: string; seq?: number };
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.kind === 'locked') wipe();
    else if (msg.kind === 'changed' && core?.unlocked && (msg.seq ?? 0) > core.seq) void refresh().catch(() => {});
    else if (msg.kind === 'resync' && core?.unlocked) void refresh().catch(() => {});
  };
  // EventSource reconnects by itself; after a gap, catch up.
  events.onopen = () => {
    if (core?.unlocked && core.seq > 0) void refresh().catch(() => {});
  };
}

/** Brings the tree up to date with a checked delta. A delta that fails a
 * check is a server that lies: the keys are dropped and the page warns. */
function refresh(): Promise<void> {
  if (refreshing) {
    deltaWanted = true;
    return refreshing;
  }
  refreshing = (async () => {
    do {
      deltaWanted = false;
      const c = need();
      const before = c.seq;
      const feed = await bytes(await request('GET', `/api/records.bin?since=${before}`));
      try {
        c.apply_delta(feed);
      } catch (e) {
        const error = fail(e).error;
        broadcast({ event: 'tampered', error });
        wipe();
        throw new Failure(502, error);
      }
      if (c.seq !== before) {
        broadcast({ event: 'changed' });
        reportSeen();
      }
    } while (deltaWanted);
  })().finally(() => (refreshing = null));
  return refreshing;
}

// ---------------------------------------------------------------------------
// Writes: stage in the Core, send, commit; on 409 fetch the delta and
// stage again from the new state. One write at a time: the Core holds one
// staged write.

let writeQueue: Promise<unknown> = Promise.resolve();

function write(stage: (c: Core) => string): Promise<Args> {
  const run = writeQueue.then(() => writeNow(stage));
  writeQueue = run.catch(() => {});
  return run;
}

async function writeNow(stage: (c: Core) => string): Promise<Args> {
  if (refreshing) await refreshing.catch(() => {});
  for (let attempt = 0; ; attempt++) {
    const c = need();
    const out = JSON.parse(stage(c));
    if (!out.write) {
      delete out.write;
      return out;
    }
    let r: Response;
    try {
      r = await request('POST', '/api/write', out.write, 'application/json');
    } catch (e) {
      c.discard();
      if (e instanceof Failure && e.status === 409 && attempt < 5) {
        await refresh();
        continue;
      }
      throw e;
    }
    c.commit((await r.json()).seq);
    delete out.write;
    broadcast({ event: 'changed' });
    reportSeen();
    return out;
  }
}

// ---------------------------------------------------------------------------
// Uploads: sealed here, sent as raw parts, resumable by re-sealing.

const SEALED_CHUNK = 65536 + 16;
const HEADER = 28;
/** Plaintext read and sealed at a time. */
const READ = 4 * 1024 * 1024;
/** Ciphertext sent per request. */
const SEND = 16 * 1024 * 1024;

/** What the media worker made for a photo or video (see media.worker.ts). */
type Made = { fields: Record<string, unknown>; thumb: Uint8Array | null; preview: Uint8Array | null; done: boolean };

/** Seals a small blob (a thumbnail or preview) and sends it in one part.
 * The returned Upload holds its key until a Media takes it. */
async function sealSmall(bytes: Uint8Array, sent: string[], signal?: AbortSignal): Promise<Upload> {
  const up = new Upload(bytes.length);
  try {
    up.seek(0);
    const a = up.seal(bytes);
    const b = up.finish();
    const body = new Uint8Array(a.length + b.length);
    body.set(a);
    body.set(b, a.length);
    const r = await request('POST', '/api/uploads', JSON.stringify({ blob: up.blob_id, length: body.length }), 'application/json', signal);
    const id = (await r.json()).id as string;
    sent.push(id);
    await request('PATCH', `/api/uploads/${id}`, body, 'application/octet-stream', signal, { 'Upload-Offset': '0' });
    return up;
  } catch (e) {
    up.free();
    throw e;
  }
}

/** Seals and sends a tab's media, then runs `commit` with it (a write
 * that attaches it). If that fails, the derivative uploads are cancelled:
 * the server keeps unfinished uploads until told otherwise. */
async function withMedia<T>(made: Made, signal: AbortSignal | undefined, commit: (m: Media) => Promise<T>): Promise<T> {
  const m = new Media(JSON.stringify(made.fields), made.done);
  const sent: string[] = [];
  try {
    if (made.thumb) m.attach(1, await sealSmall(made.thumb, sent, signal));
    if (made.preview) m.attach(2, await sealSmall(made.preview, sent, signal));
    return await commit(m);
  } catch (e) {
    for (const id of sent) void request('DELETE', `/api/uploads/${id}`).catch(() => {});
    throw e;
  } finally {
    m.free();
  }
}

/** Files this browser could not make media for, until it reloads: left
 * for a browser or a `kerosene media` run that can. */
const mediaSkipped = new Set<string>();

type Job = { upload: Upload | null; serverId: string | null; abort: AbortController | null; gen: number; running: Promise<unknown> };
const uploadsByKey = new Map<string, Job>();

async function upload(
  port: Port,
  key: string,
  file: File,
  parent: string,
  name: string,
  modified: number,
  made: Made | null,
  replace: string,
): Promise<{ id: string; name: string }> {
  need().check_upload(parent, name);
  let job = uploadsByKey.get(key);
  if (!job) {
    job = { upload: new Upload(file.size), serverId: null, abort: null, gen: 0, running: Promise.resolve() };
    uploadsByKey.set(key, job);
  }
  // A paused run may still be unwinding: let it stop before this one seals.
  const j = job;
  j.gen++;
  j.abort?.abort();
  await j.running.catch(() => {});
  const run = uploadRun(port, key, j, j.gen, file, parent, name, modified, made, replace);
  j.running = run;
  return run;
}

async function uploadRun(
  port: Port,
  key: string,
  job: Job,
  gen: number,
  file: File,
  parent: string,
  name: string,
  modified: number,
  made: Made | null,
  replace: string,
): Promise<{ id: string; name: string }> {
  const alive = () => {
    if (job.gen !== gen || !job.upload) throw new Failure(0, 'aborted');
    return job.upload;
  };
  const abort = new AbortController();
  job.abort = abort;
  const up = alive();
  const length = up.file_len;
  const progress = (sent: number) => port.postMessage({ event: 'upload', key, sent: Math.min(file.size, Math.round((sent / length) * file.size)) });
  if (!job.serverId) {
    const r = await request('POST', '/api/uploads', JSON.stringify({ blob: up.blob_id, length }), 'application/json', abort.signal);
    job.serverId = (await r.json()).id as string;
  }
  // Where the server is, and from which chunk to seal again.
  let offset = (await (await request('GET', `/api/uploads/${job.serverId}`, undefined, undefined, abort.signal)).json()).offset as number;
  progress(offset);
  if (offset < length) {
    const chunk = offset < HEADER ? 0 : Math.floor((offset - HEADER) / SEALED_CHUNK);
    let skip = offset - alive().seek(chunk);
    let pos = chunk * 65536;
    let pending: Uint8Array[] = [];
    let pendingLen = 0;
    let inflight: Promise<void> | null = null;
    const send = async (parts: Uint8Array[], at: number, len: number) => {
      const body = new Uint8Array(len);
      let o = 0;
      for (const p of parts) {
        body.set(p, o);
        o += p.length;
      }
      const r = await request('PATCH', `/api/uploads/${job.serverId}`, body, 'application/octet-stream', abort.signal, { 'Upload-Offset': String(at) });
      progress((await r.json()).offset);
    };
    const push = async (ct: Uint8Array, last: boolean) => {
      if (skip > 0) {
        const drop = Math.min(skip, ct.length);
        ct = ct.subarray(drop);
        skip -= drop;
      }
      if (ct.length) {
        pending.push(ct);
        pendingLen += ct.length;
      }
      if (pendingLen >= SEND || (last && pendingLen > 0)) {
        // One part on the wire while the next is sealed.
        if (inflight) await inflight;
        const parts = pending;
        const len = pendingLen;
        pending = [];
        pendingLen = 0;
        inflight = send(parts, offset, len);
        offset += len;
        // Failures surface at the next await of `inflight`.
        inflight.catch(() => {});
      }
    };
    while (pos < file.size) {
      const end = Math.min(file.size, pos + READ);
      const plain = new Uint8Array(await file.slice(pos, end).arrayBuffer());
      if (plain.length !== end - pos) throw new Failure(0, 'the file changed while it was read');
      const sealed = alive().seal(plain);
      plain.fill(0);
      await push(sealed, false);
      pos = end;
    }
    await push(alive().finish(), true);
    if (inflight) await inflight;
  }
  // Thumbnails and the preview were made from the local file: sealed and
  // sent now, attached in the same write as the file.
  const add = (media: Media | null) =>
    write((c) =>
      media
        ? c.add_file_media(parent, name, alive(), media, modified, Date.now(), replace)
        : c.add_file(parent, name, alive(), modified, Date.now(), replace),
    );
  const out = (await (made ? withMedia(made, abort.signal, add) : add(null))) as { id: string; name: string };
  alive().free();
  job.upload = null;
  uploadsByKey.delete(key);
  return out;
}

async function cancelUpload(key: string): Promise<void> {
  const job = uploadsByKey.get(key);
  if (!job) return;
  uploadsByKey.delete(key);
  job.gen++;
  job.abort?.abort();
  await job.running.catch(() => {});
  job.upload?.free();
  job.upload = null;
  if (job.serverId) await request('DELETE', `/api/uploads/${job.serverId}`).catch(() => {});
}

function pauseUpload(key: string): void {
  const job = uploadsByKey.get(key);
  if (!job) return;
  job.gen++;
  job.abort?.abort();
}

// ---------------------------------------------------------------------------
// Reads for the service worker: plaintext ranges, streamed in pieces with
// credit, so a slow reader (a paused video, a slow disk) holds back the
// fetches instead of piling plaintext up in memory.

/** Chunks per request to the server: 1 MiB of plaintext per piece. */
const GROUP = 16;
/** Pieces sent before the service worker asks for more. */
const WINDOW = 4;

type Info = { blob: string; len: number; size: number; name: string; mime: string; modified: number };

function info(id: string, kind: number): Info {
  return JSON.parse(need().blob_info(id, kind));
}

/** A byte range [start, end) of a blob's ciphertext. */
async function range(blob: string, start: number, end: number, signal: AbortSignal): Promise<Uint8Array> {
  const r = await request('GET', `/api/blobs/${blob}`, undefined, undefined, signal, { Range: `bytes=${start}-${end - 1}` });
  const b = await bytes(r);
  if (b.length !== end - start) throw new Failure(502, 'short blob read');
  return b;
}

/** One stream to the service worker. */
class Flow {
  credit = WINDOW;
  cancelled = false;
  readonly abort = new AbortController();
  private wake: (() => void) | null = null;
  constructor(
    readonly port: Port,
    readonly rid: number,
  ) {}
  grant(n: number): void {
    this.credit += n;
    this.wake?.();
  }
  cancel(): void {
    this.cancelled = true;
    this.abort.abort();
    this.wake?.();
  }
  async send(piece: Uint8Array): Promise<void> {
    while (this.credit <= 0 && !this.cancelled) await new Promise<void>((r) => (this.wake = r));
    this.wake = null;
    if (this.cancelled) throw new Failure(0, 'cancelled');
    this.credit--;
    this.port.postMessage({ rid: this.rid, chunk: piece }, [piece.buffer]);
  }
}

/** Plaintext bytes [a, b] of one blob, piece by piece. */
async function pump(
  flow: Flow,
  id: string,
  kind: number,
  blob: string,
  a: number,
  b: number,
  each?: (piece: Uint8Array) => void,
  before?: (piece: Uint8Array) => void,
): Promise<void> {
  if (b < a) return;
  const reader = need().reader(id, kind, await range(blob, 0, blob_header_len(), flow.abort.signal));
  try {
    let at = a;
    while (at <= b) {
      const stop = Math.min(b, at + GROUP * 65536 - 1);
      const [first, start, end] = reader.span(at, stop);
      const sealed = await range(blob, start, end, flow.abort.signal);
      if (flow.cancelled) throw new Failure(0, 'cancelled');
      const plain = reader.open(first, sealed);
      const base = first * 65536;
      const piece = plain.slice(at - base, stop - base + 1);
      plain.fill(0);
      each?.(piece);
      before?.(piece);
      await flow.send(piece);
      at = stop + 1;
    }
  } finally {
    reader.free();
  }
}

/** Parses a single `bytes=` range against `size`: [start, end] inclusive,
 * null for the whole body, or 'bad' for a range that cannot be served. */
function parseRange(h: string | null, size: number): [number, number] | null | 'bad' {
  if (!h) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(h.trim());
  if (!m || (!m[1] && !m[2])) return null;
  let a: number;
  let b: number;
  if (!m[1]) {
    a = Math.max(0, size - Number(m[2]));
    b = size - 1;
  } else {
    a = Number(m[1]);
    b = m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
  }
  if (a > b || a >= size) return 'bad';
  return [a, b];
}

/** `open`: a node's file, thumbnail or preview. Answers {rid, head} with
 * the status and headers' facts, then the body as {rid, chunk}…{rid, done}. */
async function openStream(flow: Flow, id: string, kind: number, rangeHeader: string | null): Promise<void> {
  const i = info(id, kind);
  const r = parseRange(rangeHeader, i.size);
  if (r === 'bad') {
    flow.port.postMessage({ rid: flow.rid, head: { status: 416, size: i.size, mime: i.mime, name: i.name } });
    flow.port.postMessage({ rid: flow.rid, done: true });
    return;
  }
  const [a, b] = r ?? [0, i.size - 1];
  const head = { status: r ? 206 : 200, start: a, end: b, size: i.size, mime: i.mime, name: i.name };
  if (kind === 0) flow.port.postMessage({ rid: flow.rid, head });
  // Thumbnails and previews are WebP, or JPEG from a browser that encodes
  // no WebP: the first bytes say which.
  let first = kind !== 0;
  await pump(flow, id, kind, i.blob, a, b, undefined, (piece) => {
    if (!first) return;
    first = false;
    const jpeg = a === 0 && piece[0] === 0xff && piece[1] === 0xd8;
    flow.port.postMessage({ rid: flow.rid, head: { ...head, mime: jpeg ? 'image/jpeg' : head.mime } });
  });
  if (first) flow.port.postMessage({ rid: flow.rid, head });
  flow.port.postMessage({ rid: flow.rid, done: true });
}

// ZIP archives: plans registered by a page, streamed to the service worker.
type Plan = { name: string; entries: { path: string; id?: string; dir: boolean; size?: number; mtime: number }[] };
const zipPlans = new Map<string, Plan>();

async function zipStream(flow: Flow, token: string): Promise<void> {
  const plan = zipPlans.get(token);
  if (!plan) throw new Failure(404, 'no such archive');
  zipPlans.delete(token);
  flow.port.postMessage({ rid: flow.rid, head: { status: 200, name: plan.name, mime: 'application/zip' } });
  const zip = new Zip();
  const out = async (b: Uint8Array) => {
    if (b.length) await flow.send(b);
  };
  try {
    for (const e of plan.entries) {
      if (e.dir) {
        await out(zip.dir(e.path, e.mtime));
        continue;
      }
      await out(zip.begin(e.path, e.size!, e.mtime));
      if (e.size! > 0) {
        const i = info(e.id!, 0);
        await pump(flow, e.id!, 0, i.blob, 0, e.size! - 1, (piece) => zip.data(piece));
      }
      await out(zip.end());
    }
    await out(zip.finish());
    flow.port.postMessage({ rid: flow.rid, done: true });
  } finally {
    zip.free();
  }
}

/** Requests from the service worker. */
function serveSW(port: Port): void {
  const flows = new Map<number, Flow>();
  port.onmessage = (e: MessageEvent) => {
    const m = e.data as { op: string; rid: number; args?: Args; credit?: number };
    if (m.op === 'credit') {
      flows.get(m.rid)?.grant(m.credit ?? 1);
      return;
    }
    if (m.op === 'cancel') {
      flows.get(m.rid)?.cancel();
      flows.delete(m.rid);
      return;
    }
    const a = m.args ?? {};
    const flow = new Flow(port, m.rid);
    flows.set(m.rid, flow);
    const job = m.op === 'open' ? openStream(flow, a.id, a.kind, a.range ?? null) : m.op === 'zip' ? zipStream(flow, a.token) : Promise.reject(new Failure(400, 'unknown request'));
    job
      .catch((err) => {
        if (!flow.cancelled) port.postMessage({ rid: m.rid, ...fail(err) });
      })
      .finally(() => flows.delete(m.rid));
  };
  port.start?.();
}

// ---------------------------------------------------------------------------
// Requests from pages

type Msg = { id?: number; op: string; args?: Args };

async function handle(port: Port, m: Msg): Promise<unknown> {
  const a = m.args ?? {};
  switch (m.op) {
    case 'state':
      await ready;
      return { unlocked: !!core?.unlocked && core.seq > 0 };
    case 'checkSetupCode':
      return checkSetupCode(a.code);
    case 'setupVault':
      return setupVault(a.code, a.password);
    case 'unlock':
    case 'unlockRecovery': {
      const r = m.op === 'unlock' ? await unlock(a.password, a.params, a.seen, a.hwSecret) : await unlockRecovery(a.phrase, a.params, a.seen);
      // Other open tabs leave their unlock form, as they leave the drive at lock.
      broadcast({ event: 'unlocked' }, port);
      return r;
    }
    case 'restore':
      return restore(a.bundle, a.seen);
    case 'bundle':
      return { bundle: await sealBundle(need()) };
    case 'lock': {
      // The server's `locked` event can wipe first and the page can start a
      // new unlock before this request returns: never wipe that new core.
      // `panic` ("Lock everything now") is logged as a panic lock.
      const held = core;
      const body = a.panic ? JSON.stringify({ reason: 'panic' }) : undefined;
      await request('POST', '/api/lock', body, body ? 'application/json' : undefined).catch(() => {});
      if (core === held) wipe();
      return {};
    }
    case 'roots':
      return JSON.parse(need().roots());
    case 'list':
      return JSON.parse(need().list(a.id));
    case 'search':
      return JSON.parse(need().search(a.q, 500));
    case 'trash':
      return JSON.parse(need().trash());
    case 'detail':
      return JSON.parse(need().detail(a.id));
    case 'photoBuckets':
      return JSON.parse(need().photo_buckets(a.album ?? '', a.filter ?? ''));
    case 'photoBucket':
      return JSON.parse(need().photo_bucket(a.month, a.album ?? '', a.filter ?? ''));
    case 'photoRange':
      return JSON.parse(need().photo_range(a.album ?? '', a.filter ?? '', a.from, a.to));
    case 'albums':
      return JSON.parse(need().albums());
    case 'albumsOf':
      return JSON.parse(need().albums_of(a.id));
    case 'createAlbum':
      return write((c) => c.create_album(a.name, JSON.stringify(a.ids ?? []), Date.now()));
    case 'renameAlbum':
      return write((c) => c.rename_album(a.id, a.name, Date.now()));
    case 'deleteAlbum':
      return write((c) => c.delete_album(a.id, Date.now()));
    case 'albumAdd':
      return write((c) => c.album_add(a.album, JSON.stringify(a.ids), Date.now()));
    case 'albumRemove':
      return write((c) => c.album_remove(a.album, JSON.stringify(a.ids), Date.now()));
    case 'albumCover':
      return write((c) => c.set_album_cover(a.album, a.cover ?? '', Date.now()));
    case 'setFavorite':
      return write((c) => c.set_favorite(JSON.stringify(a.ids), !!a.favorite, Date.now()));
    case 'mkdir':
      return write((c) => c.mkdir(a.parent, a.name, Date.now()));
    case 'rename':
      return write((c) => c.rename(a.id, a.name, Date.now()));
    case 'move':
      return write((c) => c.move_to(JSON.stringify(a.ids), a.target, Date.now()));
    case 'trashNodes':
      return write((c) => c.trash_nodes(JSON.stringify(a.ids), Date.now()));
    case 'restoreNodes':
      return write((c) => c.restore(JSON.stringify(a.ids), Date.now()));
    case 'purge':
      return write((c) => c.purge(JSON.stringify(a.ids), Date.now()));
    case 'emptyTrash':
      return write((c) => c.empty_trash(Date.now()));
    case 'upload':
      return upload(port, a.key, a.file, a.parent, a.name, a.modified, a.media ?? null, a.replace ?? '');
    case 'versions':
      return JSON.parse(need().versions(a.id));
    case 'restoreVersion':
      return write((c) => c.restore_version(a.id, Date.now()));
    case 'deleteVersion':
      return write((c) => c.delete_version(a.id, Date.now()));
    case 'versionSettings':
      return JSON.parse(need().version_settings());
    case 'setVersionSettings':
      return write((c) => c.set_version_settings(a.keepVersions, a.keepDays, Date.now()));
    case 'pruneVersions': {
      // Retention runs on clients (only they can read dates): once a day.
      if (Date.now() - lastPrune < 86_400_000) return { pruned: 0 };
      lastPrune = Date.now();
      return write((c) => c.prune_versions(Date.now()));
    }
    case 'passphrase':
      await ready;
      return { passphrase: passphrase() };
    case 'passwordBits': {
      await ready;
      const [bits, weakBelow] = password_bits(a.password);
      return { bits, weakBelow };
    }
    case 'changePassword':
      return changePassword(a.params, a.current, a.next, a.currentHwSecret, a.newHw);
    case 'rotateRecovery':
      return rotateRecovery(a.params, a.current, a.currentHwSecret);
    case 'ingestDrop':
      return ingestDrop();
    case 'backupStatus':
      return backupStatus();
    case 'backupNow':
      return backupNow();
    case 'signPendingBackups':
      return signPendingBackups();
    case 'blockedDevices':
      return blockedDevices();
    case 'keepDevice':
      return keepDevice(a.id);
    case 'revokeDevice':
      return revokeDevice(a.params, a.current, a.id, a.currentHwSecret);
    case 'activity': {
      await loadRoster();
      return {
        entries: JSON.parse(need().activity_log(a.limit ?? 200)),
        failedUnlocks: lastFailedUnlocks,
      };
    }
    case 'clearFailedBanner':
      lastFailedUnlocks = 0;
      return {};
    case 'vaultId':
      return { vaultId: need().vault_id() };
    case 'setupQr': {
      const c = need();
      const fp = String(a.fingerprint ?? '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
      const [m, t] = c.kdf_cost();
      const digest = c.state_digest();
      const v = c.vault_id();
      const fbs = Array.isArray(a.fallbacks)
        ? (a.fallbacks as unknown[])
            .filter((x): x is string => typeof x === 'string' && x.length > 0)
            .slice(0, 2)
        : [];
      const fbSuffix = fbs.map((fb) => `&fb=${fb}`).join('');
      const url = `https://${a.address}/setup#fp=${fp}&v=${v}&c=${c.seq}&d=${digest}&m=${m}&t=${t}${fbSuffix}`;
      return { url, qr: qr_svg(url) };
    }
    case 'mediaExtensions':
      return JSON.parse(media_extensions());
    case 'mediaQueue':
      return JSON.parse(need().media_queue(a.limit ?? 20, JSON.stringify([...mediaSkipped])));
    case 'skipMedia':
      mediaSkipped.add(a.id);
      return {};
    case 'attachMedia':
      return withMedia(a.made as Made, undefined, (media) => write((c) => c.set_media(a.id, media, Date.now())));
    case 'cancelUpload':
      return cancelUpload(a.key);
    case 'pauseUpload':
      pauseUpload(a.key);
      return {};
    case 'zipPlan': {
      const plan = JSON.parse(need().zip_plan(JSON.stringify(a.ids))) as Plan;
      const token = crypto.randomUUID();
      zipPlans.set(token, plan);
      setTimeout(() => zipPlans.delete(token), 60_000);
      return { token, name: plan.name };
    }
    case 'albumZipPlan': {
      const plan = JSON.parse(need().album_zip_plan(a.album)) as Plan;
      const token = crypto.randomUUID();
      zipPlans.set(token, plan);
      setTimeout(() => zipPlans.delete(token), 60_000);
      return { token, name: plan.name };
    }
    case 'swPort':
      serveSW(a.port as MessagePort);
      return {};
    default:
      throw new Failure(400, `unknown request ${m.op}`);
  }
}

function serve(port: Port): void {
  pages.add(port);
  ready.catch(() => integrityError && port.postMessage({ event: 'tampered', error: integrityError }));
  port.onmessage = async (e: MessageEvent) => {
    const m = e.data as Msg;
    if (m.op === 'bye') {
      pages.delete(port);
      return;
    }
    // A page back from the back/forward cache said bye when it left.
    pages.add(port);
    try {
      const result = await handle(port, m);
      port.postMessage({ id: m.id, ok: true, result });
    } catch (err) {
      port.postMessage({ id: m.id, ok: false, ...fail(err) });
    }
  };
  port.start?.();
}

// SharedWorker: one connection per tab. Dedicated worker: the scope itself.
const scope = self as unknown as { onconnect?: ((e: MessageEvent) => void) | null } & Port;
if ('onconnect' in scope) scope.onconnect = (e: MessageEvent) => serve(e.ports[0] as unknown as Port);
else serve(scope);

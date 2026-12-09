// Kerosene Verify: refuses a Kerosene web app that is not exactly a
// signed release.
//
// For each origin the user protects, every document, script, style and
// app file the tab loads (the page, its workers and its service worker)
// is hashed before the browser uses it and compared with the release
// manifest, whose Ed25519 and ML-DSA-65 signatures must both hold. One
// changed byte, or a file the manifest does not list, and the page is
// replaced by a warning. WebAssembly is checked by the verified scripts
// that load it (web/src/lib/wasm.ts).
//
// Chromium: the debugger API's Fetch domain holds each response until it
// is checked. A gate page (declarativeNetRequest redirect) makes sure no
// protected page loads in a tab before the debugger is attached to it.
// Firefox: webRequest.filterResponseData holds each response instead.

import { Refused, compareVersions, sha256Hex, verifyManifest } from './verify.js';

const api = globalThis.browser ?? globalThis.chrome;
const chromium = !!globalThis.chrome?.debugger && !globalThis.browser?.webRequest?.filterResponseData;
const MANIFEST = '/kerosene-manifest.json';

// ---------------------------------------------------------------------------
// Settings: protected origins and the newest release seen for each.

async function settings() {
  const s = await api.storage.local.get(['origins', 'versions']);
  return { origins: s.origins ?? [], versions: s.versions ?? {} };
}

async function protect(origin) {
  const s = await settings();
  if (!s.origins.includes(origin)) s.origins.push(origin);
  await api.storage.local.set({ origins: s.origins });
  // What the browser cached from this origin before it was checked would
  // never pass through the check: drop it.
  // (The HTTP cache cannot be cleared for one origin in every browser:
  // all of it goes, once, when a server is first protected.)
  await api.browsingData.remove({}, { cache: true }).catch(() => {});
  await api.browsingData.remove({ origins: [origin] }, { cacheStorage: true, serviceWorkers: true }).catch(() => {});
  await syncRules();
}

async function unprotect(origin) {
  const s = await settings();
  await api.storage.local.set({ origins: s.origins.filter((o) => o !== origin) });
  await syncRules();
}

/** The manifest an origin serves, checked: signatures, then no older
 * release than one already seen there (a downgrade to a release with a
 * known hole is refused). */
async function release(origin) {
  let r;
  try {
    r = await fetch(origin + MANIFEST, { cache: 'no-store', credentials: 'omit' });
  } catch (e) {
    throw new Refused(`the server's release manifest could not be fetched (${e.message})`);
  }
  if (!r.ok) throw new Refused(`the server has no signed release manifest (${r.status})`);
  const m = await verifyManifest(new Uint8Array(await r.arrayBuffer()));
  const s = await settings();
  const seen = s.versions[origin];
  if (seen && compareVersions(m.version, seen) < 0) {
    throw new Refused(`the server offers release ${m.version}, older than ${seen} seen here before`);
  }
  if (seen !== m.version) await api.storage.local.set({ versions: { ...s.versions, [origin]: m.version } });
  return m;
}

/** What a response must hash to, or null when it needs no check. */
function expected(files, path, kind, attachment) {
  const want = files[path];
  if (want) return want;
  if (kind === 'document') return attachment ? null : files['/index.html']; // client-side routes
  if (kind === 'script' || kind === 'style') return 'unlisted';
  return null;
}

function blockedUrl(origin, reason) {
  return api.runtime.getURL(`blocked.html#${encodeURIComponent(JSON.stringify({ origin, reason }))}`);
}

// ---------------------------------------------------------------------------
// Chromium

// Chromium stops an idle extension service worker and starts it again on
// the next event; the debugger stays attached. What a tab is checked
// against lives in session storage, so a restarted worker carries on.
const tabs = new Map(); // tabId -> {origin, version, files}

/** The last checks made, for the console and tests. */
const log = [];
let logTimer = null;
function note(line) {
  log.push(line);
  if (log.length > 500) log.splice(0, log.length - 500);
  logTimer ??= setTimeout(() => {
    logTimer = null;
    void api.storage.session.set({ log });
  }, 200);
}

const restored = chromium
  ? api.storage.session.get(['tabs', 'log']).then((s) => {
      for (const [k, v] of Object.entries(s.tabs ?? {})) tabs.set(Number(k), v);
      log.unshift(...(s.log ?? []));
    })
  : Promise.resolve();

function saveTabs() {
  return api.storage.session.set({ tabs: Object.fromEntries(tabs) });
}

function timed(p, ms = 3000) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('no answer')), ms))]);
}

function reEscape(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Protected origins load in a tab only once the debugger holds it: other
 * tabs are sent through the gate page first. */
async function syncRules() {
  if (!chromium) return;
  await restored;
  const { origins } = await settings();
  const rules = origins.map((o, i) => ({
    id: 10 + i,
    priority: 1,
    action: { type: 'redirect', redirect: { regexSubstitution: `${api.runtime.getURL('gate.html')}#\\0` } },
    condition: { regexFilter: `^${reEscape(o)}(/.*)?$`, resourceTypes: ['main_frame'] },
  }));
  if (tabs.size) rules.push({ id: 1, priority: 2, action: { type: 'allow' }, condition: { tabIds: [...tabs.keys()], resourceTypes: ['main_frame'] } });
  const old = await api.declarativeNetRequest.getSessionRules();
  await api.declarativeNetRequest.updateSessionRules({ removeRuleIds: old.map((r) => r.id), addRules: rules });
}

const send = (target, method, params = {}) => api.debugger.sendCommand(target, method, params);

function patterns(state) {
  const base = ['Document', 'Script', 'Stylesheet'].map((resourceType) => ({ urlPattern: `${state.origin}/*`, resourceType, requestStage: 'Response' }));
  // Worker scripts, WebAssembly and other app files arrive as "Other" or
  // "Fetch": every listed path, whatever its type.
  const listed = Object.keys(state.files).map((p) => ({ urlPattern: `${state.origin}${p.replace(/[*?\\]/g, '\\$&')}*`, requestStage: 'Response' }));
  return [...base, ...listed];
}

/** The page: every byte from the network, through the check (nothing from
 * a cache filled while unprotected), and its workers held until checked. */
async function arm(target, state) {
  await timed(send(target, 'Network.enable')).catch(() => {});
  await timed(send(target, 'Network.setCacheDisabled', { cacheDisabled: true })).catch(() => {});
  await send(target, 'Fetch.enable', { patterns: patterns(state) });
  await send(target, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
}

async function block(tabId, origin, reason) {
  note(`BLOCKED ${origin}: ${reason}`);
  tabs.delete(tabId);
  await saveTabs();
  await api.debugger.detach({ tabId }).catch((e) => note(`detach: ${e.message}`));
  await syncRules();
  await api.tabs.update(tabId, { url: blockedUrl(origin, reason) }).catch((e) => note(`show warning: ${e.message}`));
}

/** The gate page asks to open `url` in its tab. */
async function open(tabId, url) {
  const origin = new URL(url).origin;
  const state = { origin, ...(await release(origin)) };
  try {
    await api.debugger.attach({ tabId }, '1.3');
  } catch (e) {
    if (!String(e.message).includes('Another debugger')) throw e;
    await api.debugger.detach({ tabId }).catch(() => {});
    await api.debugger.attach({ tabId }, '1.3');
  }
  tabs.set(tabId, state);
  await saveTabs();
  await arm({ tabId }, state);
  await syncRules();
  await send({ tabId }, 'Page.navigate', { url });
}

if (chromium) {
  api.debugger.onEvent.addListener(async (source, method, params) => {
    await restored;
    const state = tabs.get(source.tabId);
    if (!state) {
      // Not a tab this extension checks any more: nothing may pass unchecked.
      if (method === 'Fetch.requestPaused') {
        const target = source.sessionId ? { tabId: source.tabId, sessionId: source.sessionId } : { tabId: source.tabId };
        await send(target, 'Fetch.failRequest', { requestId: params.requestId, errorReason: 'BlockedByClient' }).catch(() => {});
      }
      return;
    }
    const target = source.sessionId ? { tabId: source.tabId, sessionId: source.sessionId } : { tabId: source.tabId };
    if (method === 'Target.attachedToTarget') {
      // A worker or service worker: checked like the page, then let run.
      // Another origin's worker (another extension's) is let go untouched.
      const child = { tabId: source.tabId, sessionId: params.sessionId };
      const t = params.targetInfo;
      note(`checking ${t.type} ${t.url}`);
      // A dedicated worker is attached before its script loads: no URL yet.
      if (!t.url || t.url.startsWith(state.origin + '/')) {
        // Fetch only: the Network domain never answers a paused service
        // worker. Its main script skips the HTTP cache anyway.
        for (const [m, p] of [
          ['Fetch.enable', { patterns: patterns(state) }],
          ['Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }],
        ]) {
          await timed(send(child, m, p)).then(() => note(`${t.type} ${m} ok`), (e) => note(`${t.type} ${m}: ${e.message}`));
        }
      }
      await send(child, 'Runtime.runIfWaitingForDebugger').catch(() => {});
      return;
    }
    if (method !== 'Fetch.requestPaused') return;
    const { requestId, request, resourceType, responseHeaders = [] } = params;
    const u = new URL(request.url);
    const pass = () => send(target, 'Fetch.continueRequest', { requestId }).catch(() => {});
    if (u.origin !== state.origin || params.responseStatusCode === undefined) return pass();
    const kind = resourceType === 'Document' ? 'document' : resourceType === 'Script' ? 'script' : resourceType === 'Stylesheet' ? 'style' : 'other';
    const attachment = responseHeaders.some((h) => h.name.toLowerCase() === 'content-disposition' && /attachment/i.test(h.value));
    const want = expected(state.files, u.pathname, kind, attachment);
    if (!want) return pass();
    let got = 'unreadable';
    try {
      const b = await send(target, 'Fetch.getResponseBody', { requestId });
      const bytes = b.base64Encoded ? Uint8Array.from(atob(b.body), (c) => c.charCodeAt(0)) : new TextEncoder().encode(b.body);
      got = await sha256Hex(bytes);
    } catch {
      /* no body: refused below */
    }
    note(`${u.pathname} ${got === want ? 'matches' : 'DIFFERS'}`);
    if (got === want) return pass();
    await send(target, 'Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
    const what = want === 'unlisted' ? `${u.pathname} is not part of release ${state.version}` : `${u.pathname} differs from release ${state.version}`;
    await block(source.tabId, state.origin, what);
  });

  const forget = async (tabId) => {
    await restored;
    if (!tabs.delete(tabId)) return;
    await saveTabs();
    await syncRules();
  };
  // Closed, or the user stopped the check: the next load goes through the
  // gate again.
  api.debugger.onDetach.addListener((source) => forget(source.tabId));
  api.tabs.onRemoved.addListener((tabId) => forget(tabId));

  api.webNavigation.onCommitted.addListener(async (d) => {
    await restored;
    const state = tabs.get(d.tabId);
    if (d.frameId !== 0 || !state || d.url.startsWith(state.origin + '/') || d.url === state.origin) return;
    tabs.delete(d.tabId);
    await saveTabs();
    await api.debugger.detach({ tabId: d.tabId }).catch(() => {});
    await syncRules();
  });

  api.runtime.onStartup.addListener(syncRules);
  api.runtime.onInstalled.addListener(syncRules);
}

// ---------------------------------------------------------------------------
// Firefox: each response is held by a stream filter until checked.

const releases = new Map(); // origin -> Promise<{version, files}>

/** The warning in the tab that asked, or, for a shared or service worker's
 * request (no tab), in every tab of the origin. */
async function warn(tabId, origin, reason) {
  // (Match patterns cannot name a port: compare origins instead.)
  const ids = tabId >= 0 ? [tabId] : (await api.tabs.query({})).filter((t) => t.url && t.url.startsWith(`${origin}/`)).map((t) => t.id);
  for (const id of ids) await api.tabs.update(id, { url: blockedUrl(origin, reason) }).catch(() => {});
}
const attachments = new Set(); // request IDs answered as downloads

if (!chromium) {
  const types = ['main_frame', 'sub_frame', 'script', 'stylesheet', 'xmlhttprequest', 'object', 'other', 'image', 'font', 'media'];
  api.webRequest.onBeforeRequest.addListener(
    async (d) => {
      const u = new URL(d.url);
      // The manifest proves itself (signatures), and the extension's own
      // fetch of it must not wait on itself.
      if (u.pathname === MANIFEST || (d.originUrl ?? '').startsWith('moz-extension:')) return {};
      const { origins } = await settings();
      if (!origins.includes(u.origin)) return {};
      if (d.type === 'main_frame') releases.delete(u.origin); // every load re-reads the manifest
      if (!releases.has(u.origin)) releases.set(u.origin, release(u.origin));
      let m;
      try {
        m = await releases.get(u.origin);
      } catch (e) {
        releases.delete(u.origin);
        await warn(d.tabId, u.origin, e.message);
        return { cancel: true };
      }
      const kind = d.type === 'main_frame' || d.type === 'sub_frame' ? 'document' : d.type === 'script' ? 'script' : d.type === 'stylesheet' ? 'style' : 'other';
      if (!m.files[u.pathname] && kind === 'other') return {};
      const filter = api.webRequest.filterResponseData(d.requestId);
      const parts = [];
      filter.ondata = (e) => parts.push(new Uint8Array(e.data));
      filter.onstop = async () => {
        const len = parts.reduce((n, p) => n + p.length, 0);
        const all = new Uint8Array(len);
        let o = 0;
        for (const p of parts) {
          all.set(p, o);
          o += p.length;
        }
        const want = expected(m.files, u.pathname, kind, attachments.delete(d.requestId));
        if (!want || (await sha256Hex(all)) === want) {
          filter.write(all);
          filter.close();
          return;
        }
        filter.close();
        const what = want === 'unlisted' ? `${u.pathname} is not part of release ${m.version}` : `${u.pathname} differs from release ${m.version}`;
        await warn(d.tabId, u.origin, what);
      };
      return {};
    },
    { urls: ['https://*/*', 'http://*/*'], types },
    ['blocking'],
  );
  // Responses of a protected origin are never stored: each load is checked
  // again, and a refused response (cut short) cannot come back from the
  // cache. A download is a document with Content-Disposition: attachment.
  api.webRequest.onHeadersReceived.addListener(
    async (d) => {
      const { origins } = await settings();
      if (!origins.includes(new URL(d.url).origin)) return {};
      const headers = (d.responseHeaders ?? []).filter((h) => !['cache-control', 'expires', 'etag', 'last-modified'].includes(h.name.toLowerCase()));
      headers.push({ name: 'Cache-Control', value: 'no-store' });
      if (headers.some((h) => h.name.toLowerCase() === 'content-disposition' && /attachment/i.test(h.value ?? ''))) attachments.add(d.requestId);
      return { responseHeaders: headers };
    },
    { urls: ['https://*/*', 'http://*/*'], types },
    ['blocking', 'responseHeaders'],
  );
}

// ---------------------------------------------------------------------------
// Messages: the gate page, the popup, and tests.

api.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    switch (msg?.op) {
      case 'open':
        return open(sender.tab.id, msg.url).then(
          () => ({ ok: true }),
          async (e) => {
            await block(sender.tab.id, new URL(msg.url).origin, e instanceof Refused ? e.message : `verification failed: ${e.message}`);
            return { ok: false };
          },
        );
      case 'protect':
        await protect(msg.origin);
        return { ok: true };
      case 'unprotect':
        await unprotect(msg.origin);
        return { ok: true };
      case 'status': {
        await restored;
        const s = await settings();
        return { ...s, attached: [...tabs.values()].map((t) => ({ origin: t.origin, version: t.version })) };
      }
      default:
        return { ok: false };
    }
  })().then(reply, (e) => reply({ ok: false, error: String(e) }));
  return true;
});

// Origins protected from the start: a build may carry preset.json (see
// tools/build_extension.sh --protect), for a household's own server.
void fetch(api.runtime.getURL('preset.json'))
  .then((r) => (r.ok ? r.json() : []))
  .then(async (origins) => {
    const s = await settings();
    for (const o of origins) if (!s.origins.includes(o)) await protect(o);
  })
  .catch(() => {});

// For tests and the console.
globalThis.kerosene = { protect, unprotect, settings, log: async () => (await api.storage.session.get('log')).log ?? log };

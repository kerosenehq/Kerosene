// The verified web app in Chromium with Kerosene Verify.
//   node tools/ui/verify.mjs <server-url> <password> <out-dir> <extension-dir> <older-manifest.json> <photo.jpg>
//
// An HTTPS proxy sits between the browser and a real server running a
// signed release. Honest, the app runs: unlock, reload, a client-side
// route, an upload with its thumbnail. Then, one at a time and each in a
// fresh browser profile, it changes one byte of a served script, style
// or WebAssembly file, or serves a manifest missing a signature, with a
// changed body, or of an older release. Every change must stop the app
// before it runs: the extension's warning page, or, for the key worker's
// WebAssembly (out of the extension's sight), the app's own refusal.
import { mkdirSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import https from 'node:https';
import assert from 'node:assert/strict';
import { withExtension } from './extension.mjs';

const [server, password, out, extension, olderManifest, photo] = process.argv.slice(2);
// Never hang a test run: a stuck case fails the whole test.
setTimeout(() => {
  console.log('verify.mjs: timed out after 15 minutes');
  process.exit(1);
}, 15 * 60_000).unref();
mkdirSync(out, { recursive: true });
const target = new URL(server);

// ---------------------------------------------------------------------------
// The proxy: honest, or one lie at a time.

/** {path: RegExp, change(body) -> body} or null. */
let lie = null;
let lied = 0;

execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', `${out}/proxy.key`, '-out', `${out}/proxy.crt`], { stdio: 'ignore' });
const proxy = https.createServer({ key: readFileSync(`${out}/proxy.key`), cert: readFileSync(`${out}/proxy.crt`) }, (req, res) => {
  const headers = { ...req.headers, host: target.host };
  if (headers.origin) headers.origin = target.origin;
  const up = https.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers, rejectUnauthorized: false, servername: 'localhost' }, (r) => {
    const path = new URL(req.url ?? '/', 'https://x').pathname;
    if (!lie || !lie.path.test(path) || r.statusCode !== 200) {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
      return;
    }
    const chunks = [];
    r.on('data', (c) => chunks.push(c));
    r.on('end', () => {
      const body = lie.change(Buffer.from(Buffer.concat(chunks)));
      lied++;
      res.writeHead(r.statusCode, { ...r.headers, 'content-length': String(body.length) });
      res.end(body);
    });
  });
  up.on('error', () => res.destroy());
  req.pipe(up);
});
await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
const base = `https://localhost:${proxy.address().port}`;
console.log(`proxy ${base} -> ${server}`);

// ---------------------------------------------------------------------------

const flip = (b) => {
  // A byte in the middle: what an attacker would change, past any header.
  const i = Math.floor(b.length / 2);
  b[i] ^= 0x01;
  return b;
};
const manifest = (f) => (b) => Buffer.from(JSON.stringify(f(JSON.parse(b.toString()))));
const served = await new Promise((resolve, reject) =>
  https
    .get(`${server}/kerosene-manifest.json`, { rejectUnauthorized: false }, (r) => {
      const c = [];
      r.on('data', (d) => c.push(d));
      r.on('end', () => resolve(JSON.parse(Buffer.from(JSON.parse(Buffer.concat(c).toString()).body, 'base64').toString())));
    })
    .on('error', reject),
);
console.log(`server runs release ${served.version}: ${Object.keys(served.files).length} files`);
const assets = (re) => {
  const p = Object.keys(served.files).find((f) => re.test(f));
  assert.ok(p, `no served file matches ${re}`);
  return p;
};

async function session(fn) {
  const v = await withExtension(extension, new URL(base).origin);
  const page = await v.ctx.newPage();
  try {
    return await fn(page, v);
  } finally {
    await v.close();
  }
}

async function unlock(page) {
  await page.goto(base);
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
  await page.waitForSelector('.bar', { timeout: 30_000 });
}

async function upload(page) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser', { timeout: 15_000 }), page.click('.bar [aria-label="Upload files"]', { timeout: 15_000 })]);
  await chooser.setFiles([photo]);
  // The same photo again: the name is taken, keep both.
  const keep = page.locator('.modal [data-choice="keep"]');
  await keep.waitFor({ timeout: 3_000 }).then(() => keep.click(), () => {});
}

async function blockedReason(page) {
  const r = await outcome(page);
  assert.ok(r.startsWith('blocked'), r);
  return r;
}

/** Whichever comes first: the warning page, the app's tamper notice, or
 * the unlocked app (the lie went unnoticed). Polled: the warning is an
 * extension page, which navigation waits do not follow. */
async function outcome(page) {
  const end = Date.now() + 40_000;
  let ranSince = 0;
  while (Date.now() < end) {
    if (/blocked\.html/.test(page.url())) {
      await page.waitForSelector('#reason').catch(() => {});
      return `blocked: ${(await page.textContent('#reason').catch(() => '')).trim()}`;
    }
    if (await page.$('text=failed a check').catch(() => null)) return 'refused by the app: the server sent data that failed a check';
    if (await page.$('.bar').catch(() => null)) {
      ranSince ||= Date.now();
      if (Date.now() - ranSince > 4000) return 'RAN';
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return `no outcome (at ${page.url()})`;
}

const results = [];
function record(name, result) {
  console.log(`  ${name}: ${result}`);
  results.push({ name, result });
}

// Honest: the release runs, all of it.
const only = process.env.ONLY;
if (!only) console.log('- honest server: the signed release runs');
if (!only) await session(async (page, v) => {
  await unlock(page);
  await page.reload();
  await page.waitForSelector('.bar');
  await page.goto(`${base}/photos`);
  await page.waitForSelector('.photos');
  // An upload into Photos: the media worker and its WebAssembly load too.
  await upload(page);
  await page.waitForFunction(() => [...document.querySelectorAll('.photos .tile img')].some((i) => i.complete && i.naturalWidth > 0), null, { timeout: 60_000 });
  const log = await v.log();
  const checked = new Set(log.filter((l) => l.endsWith(' matches')).map((l) => l.split(' ')[0]));
  console.log(`  ${checked.size} distinct files checked, none differed: ${[...checked].sort().join(', ')}`);
  assert.ok(!log.some((l) => l.endsWith(' DIFFERS')), log.join('\n'));
  for (const p of ['/', '/sw.js']) assert.ok(checked.has(p), `${p} was checked`);
  for (const re of [/^\/assets\/index-.*\.js$/, /^\/assets\/index-.*\.css$/, /^\/assets\/key\.worker-/, /^\/assets\/media\.worker-/]) {
    assert.ok([...checked].some((p) => re.test(p)), `a file like ${re} was checked\n${log.join('\n')}`);
  }
  await page.screenshot({ path: `${out}/verify-01-honest.png` });
  record('honest', 'ran');
});

// One changed byte, file by file.
const files = [
  ['index.html', /^\/index\.html$/, 'open', '/'],
  ['the main script', /^\/assets\/index-.*\.js$/, 'open'],
  ['the stylesheet', /^\/assets\/index-.*\.css$/, 'open'],
  ['the key worker script', /^\/assets\/key\.worker-.*\.js$/, 'open'],
  ['the service worker', /^\/sw\.js$/, 'unlock'],
  ['the media worker script', /^\/assets\/media\.worker-.*\.js$/, 'upload'],
  ['the media parsers (WebAssembly)', /^\/assets\/kerosene_probe_bg-.*\.wasm$/, 'upload'],
  ['the key worker (WebAssembly)', /^\/assets\/kerosene_wasm_bg-.*\.wasm$/, 'open'],
  ['a pdf.js decoder', /^\/pdfjs\/jbig2_nowasm_fallback\.js$/, 'pdf'],
];
for (const [name, re, when, served] of files) {
  if (only && !name.includes(only)) continue;
  console.log(`- one changed byte in ${name}`);
  const path = served ?? assets(re);
  lie = { path: path === '/' ? /^\/$/ : new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`), change: flip };
  lied = 0;
  const result = await session(async (page) => {
    if (when === 'open') {
      await page.goto(base).catch(() => {});
      return outcome(page);
    }
    if (when === 'pdf') {
      // What pdf.js's worker would fetch, through the service worker.
      const later = lie;
      lie = null;
      await unlock(page);
      lie = later;
      await page.evaluate(() => fetch('/pdfjs/jbig2_nowasm_fallback.js').catch(() => null));
      return outcome(page);
    }
    if (when === 'unlock') {
      // The service worker is registered at unlock.
      await page.goto(base);
      await page.fill('input[type=password]', password);
      await page.click('button.unlock');
      return outcome(page);
    }
    // The media worker starts with an upload: the lie starts once the
    // honest part is running.
    const later = lie;
    lie = null;
    await unlock(page);
    lie = later;
    await page.goto(`${base}/photos`).catch(() => {});
    // The backfill may start the media worker before any upload does.
    await page.waitForSelector('.photos', { timeout: 15_000 }).catch(() => {});
    if (!/blocked\.html/.test(page.url())) await upload(page).catch(() => {});
    return outcome(page);
  });
  assert.ok(lied > 0, `the proxy changed ${path}`);
  assert.ok(result.startsWith('blocked') || result.startsWith('refused'), `${name}: ${result}`);
  record(name, result);
}

// The manifest itself.
const cases = [
  ['a manifest without the Ed25519 signature', manifest(({ ed25519, ...rest }) => rest)],
  ['a manifest without the ML-DSA-65 signature', manifest(({ ml_dsa_65, ...rest }) => rest)],
  ['a manifest with one file hash changed', manifest((m) => {
    const body = JSON.parse(Buffer.from(m.body, 'base64').toString());
    const k = Object.keys(body.files).find((p) => p.endsWith('.js'));
    body.files[k] = body.files[k].replace(/^./, (c) => (c === '0' ? '1' : '0'));
    return { ...m, body: Buffer.from(JSON.stringify(body)).toString('base64') };
  })],
  ['an older signed release than one seen before', () => readFileSync(olderManifest)],
];
for (const [name, change] of cases) {
  if (only && !name.includes(only)) continue;
  console.log(`- ${name}`);
  lie = null;
  const result = await session(async (page, v) => {
    if (name.startsWith('an older')) {
      // The current release seen first; then a new tab is offered the
      // older one (a checked tab keeps the manifest it verified).
      await page.goto(base);
      await page.waitForSelector('input[type=password]');
      page = await v.ctx.newPage();
    }
    lie = { path: /^\/kerosene-manifest\.json$/, change };
    lied = 0;
    await page.goto(`${base}/`).catch(() => {});
    return outcome(page);
  });
  assert.ok(lied > 0, 'the proxy changed the manifest');
  assert.ok(result.startsWith('blocked'), `${name}: ${result}`);
  record(name, result);
}
lie = null;

await session(async (page) => {
  await page.goto(base).catch(() => {});
  lie = { path: /^\/assets\/index-.*\.css$/, change: flip };
  await page.reload().catch(() => {});
  await blockedReason(page);
  await page.screenshot({ path: `${out}/verify-02-blocked.png` });
  lie = null;
});

console.log(`\n${results.length} cases: the honest release ran; every changed byte and every bad manifest was stopped`);
// Keep-alive sockets from the browser would hold close() (and the process) open.
proxy.closeAllConnections();
proxy.close();
// And the proxy's own keep-alive sockets to the server (Node's global agent).
https.globalAgent.destroy();

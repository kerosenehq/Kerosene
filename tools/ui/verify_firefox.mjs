// Kerosene Verify in Firefox, driven over WebDriver BiDi (no geckodriver):
// the honest signed app loads, a changed byte in the main script, the key
// worker script or the stylesheet is blocked, and a manifest missing its
// ML-DSA-65 signature is refused.
//   node tools/ui/verify_firefox.mjs <server-url> <out-dir> <extension-dir> <proxy-port>
// The extension must be built with --protect https://localhost:<proxy-port>.
// FIREFOX=/path overrides /usr/bin/firefox.
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from "node:path";
import https from 'node:https';
import assert from 'node:assert/strict';

const [server, out, extensionArg, proxyPort] = process.argv.slice(2);
// Firefox installs an extension only from an absolute path.
const extension = resolve(extensionArg);
mkdirSync(out, { recursive: true });
const target = new URL(server);

// The lying proxy, as in verify.mjs.
let lie = null;
let lied = 0;
let manifests = 0;
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', `${out}/proxy.key`, '-out', `${out}/proxy.crt`], { stdio: 'ignore' });
const proxy = https.createServer({ key: readFileSync(`${out}/proxy.key`), cert: readFileSync(`${out}/proxy.crt`) }, (req, res) => {
  console.log(`proxy: ${req.method} ${req.url}`);
  const headers = { ...req.headers, host: target.host };
  if (headers.origin) headers.origin = target.origin;
  const up = https.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers, rejectUnauthorized: false, servername: 'localhost' }, (r) => {
    const path = new URL(req.url ?? '/', 'https://x').pathname;
    if (path === '/kerosene-manifest.json') manifests++;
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
await new Promise((r) => proxy.listen(Number(proxyPort), '127.0.0.1', r));
const base = `https://localhost:${proxy.address().port}`;

// Firefox with a known extension UUID, so its pages have a known address.
const uuid = '5b0c3f6e-2c1a-4f7e-9d5a-6a1e0c0b7a11';
const profile = mkdtempSync(join(tmpdir(), 'kerosene-ff-'));
writeFileSync(
  `${profile}/user.js`,
  [
    `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ '{97df6c44-cd51-46a5-836e-96a59beadd31}': uuid }))});`,
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
  ].join('\n') + '\n',
);
const port = 9000 + Math.floor(Math.random() * 1000);
const ff = spawn(process.env.FIREFOX ?? '/usr/bin/firefox', ['--headless', '--no-remote', '--profile', profile, `--remote-debugging-port=${port}`, 'about:blank'], {
  stdio: 'ignore',
  // Reading the extension's warning page over BiDi needs this.
  env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
});
let ws;
for (let i = 0; i < 100 && !ws; i++) {
  await new Promise((r) => setTimeout(r, 200));
  try {
    const s = new WebSocket(`ws://127.0.0.1:${port}/session`);
    await new Promise((ok, fail) => ((s.onopen = ok), (s.onerror = fail)));
    ws = s;
  } catch {
    /* not up yet */
  }
}
assert.ok(ws, 'Firefox remote agent');
let id = 0;
const waiting = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && waiting.has(msg.id)) {
    const w = waiting.get(msg.id);
    waiting.delete(msg.id);
    msg.type === 'error' ? w.reject(new Error(`${w.method}: ${msg.error}: ${msg.message}`)) : w.resolve(msg.result);
  }
};
const cmd = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const i = ++id;
    waiting.set(i, { resolve, reject, method });
    ws.send(JSON.stringify({ id: i, method, params }));
  });

const result = { cases: [] };
try {
  await cmd('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
  const installed = await cmd('webExtension.install', { extensionData: { type: 'path', path: extension } });
  console.log(`installed: ${JSON.stringify(installed)}`);
  const { contexts } = await cmd('browsingContext.getTree', {});
  const ctx = contexts[0].context;
  const evaluate = async (expression) => (await cmd('script.evaluate', { expression, target: { context: ctx }, awaitPromise: true })).result?.value;
  const go = (url) => cmd('browsingContext.navigate', { context: ctx, url, wait: 'complete' }).catch(() => {});
  async function outcome() {
    for (let i = 0; i < 150; i++) {
      try {
        const url = (await cmd('browsingContext.getTree', { root: ctx })).contexts[0].url;
        if (url.includes('blocked.html')) return `blocked: ${await evaluate(`document.getElementById('reason')?.textContent`)}`;
        if (await evaluate(`!!document.querySelector('input[type=password]')`)) return 'RAN';
      } catch (e) {
        // Firefox's remote agent can fail a call made while the page is
        // being replaced (the extension's redirect); ask again.
        if (i % 25 === 0) console.log(`outcome: bidi call failed: ${e.message}`);
      }
      await new Promise((r) => setTimeout(r, 200));
    }
    const url = (await cmd('browsingContext.getTree', { root: ctx }).catch(() => ({ contexts: [{ url: '?' }] }))).contexts[0].url;
    console.log(`outcome: no outcome; page url is ${url}`);
    return 'no outcome';
  }

  const manifest = JSON.parse(execFileSync('curl', ['-sk', `${server}/kerosene-manifest.json`]).toString());
  const files = Object.keys(JSON.parse(Buffer.from(manifest.body, 'base64').toString()).files);
  const flip = (b) => {
    b[Math.floor(b.length / 2)] ^= 1;
    return b;
  };
  for (const [name, re] of [
    ['the main script', /^\/assets\/index-.*\.js$/],
    ['the stylesheet', /^\/assets\/index-.*\.css$/],
    ['the key worker script', /^\/assets\/key\.worker-.*\.js$/],
  ]) {
    const path = files.find((f) => re.test(f));
    lie = { path: new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`), change: flip };
    lied = 0;
    await cmd('network.setCacheBehavior', { cacheBehavior: 'bypass' }).catch(() => {});
    await go('about:blank');
    // Long enough for the last page's shared worker to end.
    await new Promise((r) => setTimeout(r, 4000));
    await go(base);
    const r = await outcome();
    assert.ok(lied > 0, `${name}: the proxy changed it`);
    assert.ok(r.startsWith('blocked'), `${name}: ${r}`);
    result.cases.push([name, r]);
  }
  // Honest, after the changed files: a refused response must not have
  // left anything behind (the extension makes protected responses no-store).
  lie = null;
  await go('about:blank');
  await new Promise((r) => setTimeout(r, 4000));
  await go(base);
  const honest = await outcome();
  assert.equal(honest, 'RAN', 'the honest signed app loads');
  assert.ok(manifests > 0, 'the extension fetched the signed manifest');
  result.cases.push(['honest', 'ran']);

  lie = { path: /^\/kerosene-manifest\.json$/, change: (b) => { const e = JSON.parse(b); delete e.ml_dsa_65; return Buffer.from(JSON.stringify(e)); } };
  await go('about:blank');
  await go(base);
  const r = await outcome();
  assert.ok(r.startsWith('blocked'), `missing ML-DSA-65: ${r}`);
  result.cases.push(['a manifest without the ML-DSA-65 signature', r]);
  lie = null;
} finally {
  await cmd('session.end').catch(() => {});
  ff.kill();
  proxy.close();
  rmSync(profile, { recursive: true, force: true });
}
for (const [n, r] of result.cases) console.log(`  firefox, ${n}: ${r}`);
console.log('ok');

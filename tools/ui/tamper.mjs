// The tampered-server test in the browser.
//   node tools/ui/tamper.mjs <server-url> <password> <out-dir>
//
// A lying HTTPS proxy sits between Chromium and a real Kerosene server and
// rewrites what the server sends: the records feed on unlock, a delta while
// a tab is open, blob bytes on a download, and (FORMAT.md 16) the activity
// log pages and the header's slot 7 on unlock. Each lie must be refused by
// the key worker, with the keys dropped and nothing shown; with the proxy
// honest again the vault must open as before.
import { chromium } from 'playwright-core';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import assert from 'node:assert/strict';

const [server, password, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const target = new URL(server);

// ---------------------------------------------------------------------------
// The records feed (crates/kerosene-client/src/feed.rs)

function parseFeed(b) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let o = 0;
  const take = (n) => b.subarray(o, (o += n));
  assert.equal(Buffer.from(take(4)).toString(), 'KRF1');
  const seq = take(8);
  const stateLen = v.getUint16(o);
  o += 2;
  const state = take(stateLen);
  const nNodes = v.getUint32(o);
  const nDeleted = v.getUint32(o + 4);
  o += 8;
  const nodes = [];
  for (let i = 0; i < nNodes; i++) {
    const id = take(16);
    const nseq = take(8);
    const tag = take(32);
    const len = v.getUint16(o);
    o += 2;
    const record = take(len);
    const start = o;
    const flags = b[o++];
    if (flags & 1) o += 86;
    const nd = b[o++];
    o += nd * 87;
    nodes.push({ id: Buffer.from(id).toString('hex'), nseq, tag, record: Buffer.from(record), rest: b.subarray(start, o) });
  }
  const deleted = [];
  for (let i = 0; i < nDeleted; i++) deleted.push(take(16));
  assert.equal(o, b.length, 'feed parsed to its end');
  return { seq, state, nodes, deleted };
}

function encodeFeed(f) {
  const parts = [Buffer.from('KRF1'), f.seq];
  const u16 = Buffer.alloc(2);
  u16.writeUInt16BE(f.state.length);
  parts.push(u16, f.state);
  const counts = Buffer.alloc(8);
  counts.writeUInt32BE(f.nodes.length, 0);
  counts.writeUInt32BE(f.deleted.length, 4);
  parts.push(counts);
  for (const n of f.nodes) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(n.record.length);
    parts.push(Buffer.from(n.id, 'hex'), n.nseq, n.tag, len, n.record, n.rest);
  }
  parts.push(...f.deleted);
  return Buffer.concat(parts.map((p) => Buffer.from(p)));
}

// ---------------------------------------------------------------------------
// The proxy

let mode = 'honest';
let lied = 0;
const fullFeeds = [];
const rewrite = {
  /** Lies about a full feed (since=0); `old` is an earlier honest one. */
  full: null,
  /** Lies about a delta. */
  delta: null,
  /** Lies about /api/status (e.g. lowering Argon2id cost). */
  status: null,
  /** Lies about the header returned by the unlock proof. */
  header: null,
};
// Finished drop ingests (the key worker's POST /api/drop/delete).
let dropDeletes = 0;

execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', `${out}/proxy.key`, '-out', `${out}/proxy.crt`], { stdio: 'ignore' });

const proxy = https.createServer({ key: readFileSync(`${out}/proxy.key`), cert: readFileSync(`${out}/proxy.crt`) }, (req, res) => {
  const headers = { ...req.headers, host: target.host };
  if (headers.origin) headers.origin = target.origin;
  const up = https.request(
    { host: target.hostname, port: target.port, method: req.method, path: req.url, headers, rejectUnauthorized: false, servername: 'localhost' },
    (r) => {
      const path = req.url ?? '';
      const feed = path.startsWith('/api/records.bin');
      const blob = path.startsWith('/api/blobs/');
      const status = path === '/api/status';
      const proof = path.startsWith('/api/unlock/proof');
      if (path === '/api/drop/delete' && r.statusCode === 200) r.on('end', () => dropDeletes++);
      if (!(feed || blob || (status && rewrite.status) || (proof && rewrite.header)) || r.statusCode >= 300) {
        res.writeHead(r.statusCode, r.headers);
        r.pipe(res);
        return;
      }
      const chunks = [];
      r.on('data', (c) => chunks.push(c));
      r.on('end', () => {
        let body = Buffer.concat(chunks);
        const full = path.includes('since=0');
        if (feed && full) fullFeeds.push(body);
        if (status && rewrite.status) {
          body = rewrite.status(body);
          lied++;
        } else if (proof && rewrite.header) {
          body = rewrite.header(body);
          lied++;
        } else if (feed && full && rewrite.full) {
          body = rewrite.full(body);
          lied++;
        } else if (feed && !full && rewrite.delta) {
          const lie = rewrite.delta(body);
          if (lie) {
            body = lie;
            lied++;
          }
        } else if (blob && mode === 'blob' && body.length > 28) {
          body = Buffer.from(body);
          body[body.length - 1] ^= 1; // the last chunk's tag
          lied++;
        }
        const h = { ...r.headers, 'content-length': String(body.length) };
        res.writeHead(r.statusCode, h);
        res.end(body);
      });
    },
  );
  up.on('error', () => res.destroy());
  req.pipe(up);
});
await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
const base = `https://localhost:${proxy.address().port}`;

// ---------------------------------------------------------------------------
// The browser

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
const row = (name) => page.locator('.row', { hasText: name }).first();
const step = (s) => console.log(`- ${s}`);
const TAMPERED = 'failed a check';

async function until(fn, what, ms = 30_000) {
  const end = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > end) throw new Error(what);
    await new Promise((r) => setTimeout(r, 50));
  }
}
async function unlock() {
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
}
async function unlockOk() {
  await unlock();
  await page.waitForSelector('.bar', { timeout: 60_000 }).catch(async (e) => {
    await page.screenshot({ path: `${out}/tamper-failed.png` }).catch(() => {});
    const detail = await page.getAttribute('.error[title]', 'title', { timeout: 1000 }).catch(() => 'none');
    console.error(`unlock did not open the drive: ${detail}; ${(await page.textContent('body').catch(() => '')).slice(0, 200).replace(/\s+/g, ' ')}`);
    throw e;
  });
}
/** An honest unlock that waits for the key worker to ingest the server's
 * drop items into the activity log (every unlock leaves one). */
async function unlockSettled() {
  const before = dropDeletes;
  await unlockOk();
  await until(() => dropDeletes > before, 'the drop box was not ingested after unlock');
}
async function lock() {
  await page.click('button.lock-btn');
  await page.waitForSelector('input[type=password]');
}
/** An unlock against a lying feed: refused, no drive shown, the warning up. */
async function refused(name, lie, what = 'full') {
  const before = lied;
  rewrite[what] = lie;
  await unlock();
  await until(() => lied > before, `${name}: the proxy did not lie`);
  // The unlock form's own error, set by this attempt.
  await page.waitForSelector('button.unlock:not(:has(.spinner))');
  const said = (await page.locator('.error').allInnerTexts()).join(' ');
  assert.ok(said.includes(TAMPERED), `${name}: the page said: ${said}`);
  assert.equal(await page.locator('.bar').count(), 0, `${name}: the drive was shown`);
  await page.screenshot({ path: `${out}/tamper-${name}.png` });
  rewrite[what] = null;
  console.log(`  refused: ${name}`);
}

await page.goto(base);
await unlockOk();

step('honest setup: a folder, a file, a rename');
const MARKER = 'tamper-marker-7d1f0c';
writeFileSync(`${out}/secret.txt`, `${MARKER}\n`.repeat(4000)); // 2 chunks
await page.click('.add-btn');
await page.click('[role=menuitem]:has-text("New folder")');
await page.keyboard.type('a');
await page.keyboard.press('Enter');
await row('a').waitFor();
await page.setInputFiles('input[type=file]:not([webkitdirectory]):not([accept])', [`${out}/secret.txt`]);
await page.waitForFunction(() => document.querySelectorAll('.tray li.done').length === 1, null, { timeout: 60_000 });
await lock();
await unlockSettled();
const older = fullFeeds.at(-1);
await row('a').click();
await page.keyboard.press('F2');
await page.keyboard.type('b');
await page.keyboard.press('Enter');
await row('b').waitFor();
await lock();
await unlockSettled();
const newer = fullFeeds.at(-1);
await lock();
await unlockSettled();
const newest = fullFeeds.at(-1);
await lock();

// Between the last two unlocks only the activity log changed: those nodes
// are the sealed log pages (record kind 6), the rest is files and folders.
const changed = (a, b) =>
  parseFeed(b)
    .nodes.filter((n) => {
      const o = parseFeed(a).nodes.find((x) => x.id === n.id);
      return !o || !o.record.equals(n.record);
    })
    .map((n) => n.id);
const logIds = new Set(changed(newer, newest));
assert.ok(logIds.size >= 1, 'found the activity log page');

// The node whose record changed with the rename: folder a/b.
const fo = parseFeed(older);
const fn = parseFeed(newer);
const renamed = fn.nodes.findIndex((n) => {
  const o = fo.nodes.find((x) => x.id === n.id);
  return o && !logIds.has(n.id) && !o.record.equals(n.record);
});
assert.ok(renamed >= 0, 'found the renamed node');

step('lies about the full feed, on unlock');
await refused('flipped-byte', (b) => {
  const f = parseFeed(b);
  f.nodes[renamed].record = Buffer.from(f.nodes[renamed].record);
  f.nodes[renamed].record[40] ^= 1;
  return encodeFeed(f);
});
await refused('dropped-record', (b) => {
  const f = parseFeed(b);
  f.nodes.splice(renamed, 1);
  return encodeFeed(f);
});
await refused('replayed-record', (b) => {
  const f = parseFeed(b);
  const id = f.nodes[renamed].id;
  f.nodes[renamed] = parseFeed(older).nodes.find((n) => n.id === id);
  return encodeFeed(f);
});
await refused('moved-record', (b) => {
  const f = parseFeed(b);
  const other = (renamed + 1) % f.nodes.length;
  f.nodes[renamed].record = f.nodes[other].record;
  return encodeFeed(f);
});
await refused('rolled-back-state', () => older);

step('lies about the activity log and the drop key (FORMAT.md 16)');
const logOf = (f) => f.nodes.findIndex((n) => logIds.has(n.id));
await refused('deleted-log-page', (b) => {
  const f = parseFeed(b);
  const i = logOf(f);
  assert.ok(i >= 0, 'log page in the feed');
  f.nodes.splice(i, 1);
  return encodeFeed(f);
});
await refused('replayed-log-page', (b) => {
  const f = parseFeed(b);
  const i = logOf(f);
  const old = parseFeed(newer).nodes.find((n) => n.id === f.nodes[i].id);
  assert.ok(old && !old.record.equals(f.nodes[i].record), 'an older version of the log page');
  f.nodes[i] = old;
  return encodeFeed(f);
});
await refused(
  'swapped-slot-7',
  (b) => {
    // Walk the header's slots (FORMAT.md 4) and change the drop public key.
    const h = Buffer.from(b);
    let o = 29;
    let found = false;
    for (let i = 0; i < h[28]; i++) {
      const type = h[o];
      const len = h.readUInt16BE(o + 3);
      if (type === 7) {
        assert.equal(len, 1220, 'slot 7 body length');
        h[o + 5 + 4 + 7] ^= 0x40; // a byte of pk_x
        found = true;
      }
      o += 5 + len;
    }
    assert.ok(found, 'the header has slot 7');
    return h;
  },
  'header',
);

step('honest again: the vault opens');
await unlockOk();
await row('b').waitFor();
await row('secret.txt').waitFor();

step('a lie in a delta while the tab is open');
// Another device (straight to the server, not through the proxy) changes
// the vault; the tab fetches the delta through the proxy.
const device = await browser.newContext({ ignoreHTTPSErrors: true });
const other = await device.newPage();
await other.goto(server);
await other.fill('input[type=password]', password);
await other.click('button.unlock');
await other.waitForSelector('.bar', { timeout: 30_000 }).catch(async (e) => {
  console.log('other device:', (await other.locator('.error, .hint').allInnerTexts()).join(' | '));
  throw e;
});
let deltaLie = 0;
rewrite.delta = (b) => {
  const f = parseFeed(b);
  if (!f.nodes.length) return null;
  deltaLie++;
  f.nodes[0].record = Buffer.from(f.nodes[0].record);
  f.nodes[0].record[40] ^= 1;
  return encodeFeed(f);
};
await other.click('.add-btn');
await other.click('[role=menuitem]:has-text("New folder")');
await other.keyboard.type('from the other device');
await other.keyboard.press('Enter');
await until(() => deltaLie > 0, 'delta: the proxy did not lie');
await page.waitForSelector('input[type=password]', { timeout: 30_000 });
await page.waitForSelector(`text=${TAMPERED}`);
assert.equal(await page.locator('.bar').count(), 0, 'delta: the drive was still shown');
await page.screenshot({ path: `${out}/tamper-delta.png` });
console.log('  refused: flipped byte in a delta');
rewrite.delta = (b) => {
  // A delta that leaves out what changed but keeps the new state.
  const f = parseFeed(b);
  if (!f.nodes.length) return null;
  deltaLie++;
  f.nodes = [];
  return encodeFeed(f);
};
await unlockOk();
const n = deltaLie;
await other.keyboard.press('Escape');
await other.click('.add-btn');
await other.click('[role=menuitem]:has-text("New folder")');
await other.keyboard.type('another one');
await other.keyboard.press('Enter');
await until(() => deltaLie > n, 'dropped delta: the proxy did not lie');
await page.waitForSelector('input[type=password]', { timeout: 30_000 });
await page.waitForSelector(`text=${TAMPERED}`);
console.log('  refused: a delta with the change left out');
rewrite.delta = null;
await device.close();

step('a tampered blob: the download fails, no plaintext');
await unlockOk();
mode = 'blob';
await row('secret.txt').dblclick();
await page.waitForSelector('.viewer .text .note:not(:has-text("Loading"))', { timeout: 30_000 });
const shown = await page.locator('.viewer .text').innerText();
assert.ok(!shown.includes(MARKER), 'plaintext from a tampered blob was shown');
await page.screenshot({ path: `${out}/tamper-blob.png` });
console.log(`  refused: tampered blob (viewer says: ${shown.trim().slice(0, 80)})`);
mode = 'honest';
await page.keyboard.press('Escape');
await row('secret.txt').dblclick();
await page.waitForSelector(`.viewer .text pre:has-text("${MARKER}")`, { timeout: 30_000 });
console.log('  honest again: the file opens');

step('first-contact rollback anchor on a brand-new browser');
// Grab the current verified seen state (vault, counter, digest, m, t) and CA
// fingerprint from the already-trusted browser, then open a brand-new browser
// context seeded ONLY by visiting /setup#fp=...&v=...&c=...&d=...&m=...&t=...
const trustedAnchor = await page.evaluate(async () => {
  const seenKey = Object.keys(localStorage).find((k) => k.startsWith('kerosene.seen.'));
  const v = seenKey.slice('kerosene.seen.'.length);
  const seen = JSON.parse(localStorage.getItem(seenKey));
  const dev = await (await fetch('/api/devices', { credentials: 'same-origin' })).json();
  const fp = dev.fingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  return { fp, v, ...seen };
});
assert.ok(trustedAnchor.digest && trustedAnchor.digest.length === 64, 'trusted browser saved state digest');
const anchorUrl = (a) =>
  `${base}/setup#fp=${a.fp}&v=${a.v}&c=${a.counter}&d=${a.digest}&m=${a.m}&t=${a.t}`;

async function testFreshAnchored(name, anchor, setupLie, clearLie) {
  const freshCtx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
  const p = await freshCtx.newPage();
  p.on('pageerror', (e) => errors.push(e.message));
  await p.goto(anchorUrl(anchor));
  await p.waitForSelector('text=Vault state pinned for first unlock', { timeout: 15_000 });
  const before = lied;
  setupLie();
  await p.goto(base);
  await p.waitForSelector('input[type=password]', { timeout: 15_000 });
  await p.fill('input[type=password]', password);
  await p.click('button.unlock');
  await p.waitForSelector(`text=${TAMPERED}`, { timeout: 30_000 });
  assert.equal(await p.locator('.bar').count(), 0, `${name}: drive was shown`);
  assert.ok(lied > before, `${name}: proxy did not lie`);
  clearLie();
  await freshCtx.close();
  console.log(`  refused on first contact: ${name}`);
}

// 1. First-contact rollback: proxy serves `older` feed (counter < anchor.counter).
await testFreshAnchored(
  'first-contact rollback',
  trustedAnchor,
  () => {
    rewrite.full = () => older;
  },
  () => {
    rewrite.full = null;
  },
);

// 2. First-contact same-counter fork: anchor has a different digest at the exact
//    same counter as the server's current state.
const forkedAnchor = {
  ...trustedAnchor,
  digest: (trustedAnchor.digest[0] === '0' ? '1' : '0') + trustedAnchor.digest.slice(1),
};
await testFreshAnchored(
  'first-contact same-counter fork',
  forkedAnchor,
  () => {
    rewrite.full = (b) => b; // honest feed at same counter, mismatches pinned digest
  },
  () => {
    rewrite.full = null;
  },
);

// 3. First-contact Argon2id downgrade: anchor pins a higher t_cost than the
//    server offers (keeping m_cost >= 256 MiB so only the anchor pin catches it).
const strongerKdfAnchor = { ...trustedAnchor, t: trustedAnchor.t + 2 };
await testFreshAnchored(
  'first-contact Argon2id downgrade',
  strongerKdfAnchor,
  () => {
    rewrite.status = (b) => b; // honest server offers lower t than the anchor pinned
  },
  () => {
    rewrite.status = null;
  },
);

await browser.close();
// Event streams keep connections open: close them, or close() waits.
proxy.closeAllConnections();
proxy.close();
if (errors.length) {
  console.log('page errors:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('ok');
process.exit(0);

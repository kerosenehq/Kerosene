// The drop box and activity log in the browser (FORMAT.md 16).
//   node tools/ui/activity.mjs <server-url> <password> <out-dir>
//
// Wrong passwords against the locked server must show up, after the next
// unlock, as a banner ("3 failed unlock attempts since your last unlock")
// and in Settings > Activity, newest first. Then two tabs unlocking at once
// with drop items waiting: only one ingests them (no duplicate entries).
import { chromium } from 'playwright-core';
import { mkdirSync } from 'node:fs';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';

const [server, password, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const step = (s) => console.log(`- ${s}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A wrong unlock proof straight to the server (another client guessing). */
function wrongProof() {
  const u = new URL('/api/unlock/proof?target=password', server);
  return new Promise((resolve, reject) => {
    const req = https.request(
      u,
      { method: 'POST', rejectUnauthorized: false, headers: { 'x-kerosene': '1', 'content-type': 'application/octet-stream' } },
      (r) => {
        r.resume();
        r.on('end', () => resolve(r.statusCode));
      },
    );
    req.on('error', reject);
    req.end(randomBytes(32));
  });
}

/** `n` wrong guesses, each after the server's backoff from the last one has
 * passed (an attempt during the backoff counts too, which would skew `n`). */
async function guess(n) {
  for (let i = 0; i < n; i++) {
    assert.equal(await wrongProof(), 401, 'a wrong guess is refused as wrong');
    await sleep(1000 * 2 ** i + 400);
  }
}

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
const errors = [];
async function open() {
  const p = await ctx.newPage();
  p.on('pageerror', (e) => errors.push(e.message));
  await p.goto(server);
  return p;
}
async function unlock(p) {
  await p.fill('input[type=password]', password);
  await p.click('button.unlock');
  await p.waitForSelector('.bar', { timeout: 60_000 });
}
async function activity(p) {
  await p.click(`button[aria-label="Settings"]`);
  await p.click('[role=menuitem]:has-text("Activity")');
  await p.waitForSelector('.log-row', { timeout: 30_000 });
  const rows = await p.locator('.log-row').evaluateAll((els) =>
    els.map((e) => ({ event: Number(e.dataset.event), text: e.querySelector('.log-text').textContent.trim(), time: e.querySelector('time').getAttribute('datetime') })),
  );
  return rows;
}
async function closeModal(p) {
  await p.click('.box button.primary');
}

step('first unlock: the server started, the vault unlocked');
const page = await open();
await unlock(page);
let rows = await activity(page);
assert.ok(rows.some((r) => r.event === 13), `server start logged: ${JSON.stringify(rows)}`);
assert.equal(rows[0].event, 1, 'newest first: the unlock');
await closeModal(page);
await page.click('button.lock-btn');
await page.waitForSelector('input[type=password]');

step('3 wrong passwords while locked');
await guess(3);
await unlock(page);
const banner = page.locator('.failed-banner');
await banner.waitFor({ timeout: 30_000 });
assert.equal((await banner.locator('.failed-banner-text').innerText()).trim(), '3 failed unlock attempts since your last unlock');
await page.screenshot({ path: `${out}/activity-banner.png` });
await banner.locator('button.btn-line').click();
await page.waitForSelector('.log-row');
rows = await page.locator('.log-row').evaluateAll((els) =>
  els.map((e) => ({ event: Number(e.dataset.event), text: e.querySelector('.log-text').textContent.trim(), time: e.querySelector('time').getAttribute('datetime') })),
);
assert.equal(rows[0].event, 1, `newest first: ${JSON.stringify(rows.slice(0, 4))}`);
assert.equal(rows[1].text, '3 failed unlock attempts');
assert.ok(rows.some((r) => r.text === 'Vault locked (manual)'), 'the manual lock');
for (let i = 1; i < rows.length; i++) assert.ok(rows[i - 1].time >= rows[i].time, 'sorted newest first');
await page.screenshot({ path: `${out}/activity-log.png` });
await closeModal(page);
await banner.locator('button.icon-btn').click();
await banner.waitFor({ state: 'detached' });
console.log(`  ${rows.length} entries, banner and log as expected`);

step('two tabs unlock at once with drop items waiting: one ingest');
await page.click('button.lock-btn');
await page.waitForSelector('input[type=password]');
await guess(2);
const tab2 = await open();
await tab2.waitForSelector('input[type=password]');
// One key worker serves both tabs; both Drives mount and ask to ingest.
await Promise.all([unlock(page), tab2.waitForSelector('.bar', { timeout: 60_000 })]);
await Promise.all([page.locator('.failed-banner').waitFor(), tab2.locator('.failed-banner').waitFor()]);
for (const p of [page, tab2]) {
  assert.equal((await p.locator('.failed-banner-text').innerText()).trim(), '2 failed unlock attempts since your last unlock');
}
await sleep(1500); // let any second ingest finish, were there one
rows = await activity(tab2);
const failures = rows.filter((r) => r.event === 5);
assert.deepEqual(failures.map((r) => r.text), ['2 failed unlock attempts', '3 failed unlock attempts'], 'each batch once');
const keys = rows.map((r) => `${r.time}|${r.event}|${r.text}`);
assert.equal(new Set(keys).size, keys.length, 'no duplicate entries');
const unlocks = rows.filter((r) => r.event === 1).length;
assert.equal(unlocks, 3, 'three unlocks, each logged once');
await tab2.screenshot({ path: `${out}/activity-two-tabs.png` });

await browser.close();
if (errors.length) {
  console.log('page errors:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('activity: ok');

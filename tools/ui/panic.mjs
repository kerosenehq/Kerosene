// Panic lock in the browser (FORMAT.md 13.6).
//   node tools/ui/panic.mjs <server-url> <password> <out-dir> <kerosene-bin> <data-dir> \
//        <devA.key> <devB-id> <device-passphrase>
//
// 1. Two tabs unlocked; Settings > Lock everything now in one: both end on
//    the unlock form, and Activity shows a panic lock.
// 2. Device A panics from the CLI and blocks device B (timed: under a
//    second on the LAN is the exit target). The next unlock shows the
//    blocked banner with B's name; Keep lifts the block.
// 3. A blocks B again; Revoke (with the password) removes B for good.
import { chromium } from 'playwright-core';
import { mkdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';

const [server, password, out, bin, data, devKey, devB, devPass] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const step = (s) => console.log(`- ${s}`);

/** `kerosene panic` signed by device A; returns the wall time in ms. */
function cliPanic(block) {
  const args = ['--data', data, '--allow-unlocked-memory', '--device-key', devKey, '--password-fd', '0', 'panic', '--url', server, '--ca', `${data}/tls/ca.crt`];
  if (block) args.push('--block', block);
  const t0 = performance.now();
  const r = spawnSync(bin, args, { input: `${devPass}\n`, encoding: 'utf8' });
  const ms = performance.now() - t0;
  assert.equal(r.status, 0, `kerosene panic failed: ${r.stderr}`);
  return ms;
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
async function activityRows(p) {
  await p.click(`button[aria-label="Settings"]`);
  await p.click('[role=menuitem]:has-text("Activity")');
  await p.waitForSelector('.log-row', { timeout: 30_000 });
  const rows = await p.locator('.log-row').evaluateAll((els) =>
    els.map((e) => ({ event: Number(e.dataset.event), text: e.querySelector('.log-text').textContent.trim() })),
  );
  await p.click('.box button.primary');
  return rows;
}

step('Lock everything now from one of two tabs');
const page = await open();
await unlock(page);
const tab2 = await open();
await tab2.waitForSelector('.bar', { timeout: 60_000 });
await page.click(`button[aria-label="Settings"]`);
await page.click('[data-action="lock-everything"]');
await page.screenshot({ path: `${out}/panic-confirm.png` });
await page.click('.modal button.danger, [role=dialog] button.danger');
await Promise.all([
  page.waitForSelector('input[type=password]', { timeout: 15_000 }),
  tab2.waitForSelector('input[type=password]', { timeout: 15_000 }),
]);
await unlock(page);
let rows = await activityRows(page);
assert.ok(rows.some((r) => r.text === 'Panic lock (Lock everything now)'), `panic logged: ${JSON.stringify(rows.slice(0, 5))}`);
assert.ok(rows.some((r) => r.text === 'Vault locked (panic)'), 'lock reason panic');

step('device A panics from the CLI and blocks device B');
const ms = cliPanic(devB);
console.log(`  kerosene panic --block: ${ms.toFixed(0)} ms (process start, keyfile Argon2id, sign, send)`);
await page.waitForSelector('input[type=password]', { timeout: 15_000 });
await unlock(page);
const banner = page.locator(`.blocked-banner[data-blocked="${devB}"]`);
await banner.waitFor({ timeout: 30_000 });
const text = (await banner.locator('.text').innerText()).trim();
assert.equal(text, 'A panic blocked Lost laptop. It cannot unlock until you revoke or keep it.');
await page.screenshot({ path: `${out}/panic-blocked-banner.png` });
rows = await activityRows(page);
assert.ok(rows.some((r) => r.text === 'Panic lock from device (Phone)'), `device panic logged: ${JSON.stringify(rows.slice(0, 6))}`);
assert.ok(rows.some((r) => r.text === 'Device blocked by panic (Lost laptop)'), 'block logged');

step('Keep lifts the block');
await banner.locator('button:has-text("Keep")').click();
await banner.waitFor({ state: 'detached', timeout: 15_000 });

step('block again, then Revoke with the password');
cliPanic(devB);
await page.waitForSelector('input[type=password]', { timeout: 15_000 });
await unlock(page);
await banner.waitFor({ timeout: 30_000 });
await banner.locator('button:has-text("Revoke")').click();
await page.fill('.modal input[type=password], [role=dialog] input[type=password]', password);
await page.screenshot({ path: `${out}/panic-revoke.png` });
await page.click('.modal button.danger[type=submit], [role=dialog] button.danger[type=submit]');
await banner.waitFor({ state: 'detached', timeout: 60_000 });
rows = await activityRows(page);
assert.ok(rows.some((r) => r.event === 10 && r.text.startsWith('Device revoked')), `revoke logged: ${JSON.stringify(rows.slice(0, 6))}`);
// After a reload no banner comes back: the server's block list is empty.
await page.reload();
await page.waitForSelector('.bar', { timeout: 60_000 });
await page.waitForTimeout(1500);
assert.equal(await page.locator('.blocked-banner').count(), 0, 'no banner after revoke');

await browser.close();
if (errors.length) {
  console.log('page errors:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('panic: ok');

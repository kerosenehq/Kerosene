// Signed online backups in the browser (FORMAT.md section 17).
//   node tools/ui/backups.mjs <kerosene-bin> <work-dir> <password>
//
// 1. Fresh vault with --backup-dir and --backup-every 0:
//    - 7-day stale backup banner appears on unlock (no signed backup yet).
//    - Upload keep-me.txt and delete-me.txt; Settings > Backups > Back up now
//      writes and signs generation 1 and clears the stale banner.
//    - Delete delete-me.txt (trash + empty trash) and back up again (gen 2).
//    - Settings > Activity shows backup taken & signed entries.
// 2. Restart same vault with --backup-every 2s:
//    - CLI import unlocks and writes sched.txt; scheduler writes an unsigned
//      snapshot (manifest present, manifest.sig absent).
//    - Browser unlocks; key worker automatically verifies and signs it
//      (manifest.sig appears and Settings > Backups shows it Signed).
// 3. Verify --deep, restore generation 1 (with --allow-older) into a new dir,
//    serve it, unlock in Chromium: both keep-me.txt and delete-me.txt are
//    back with exact bytes, and creating a folder works on the restored vault.
import { chromium } from 'playwright-core';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import https from 'node:https';
import assert from 'node:assert/strict';

const [bin, work, password] = process.argv.slice(2);
assert.ok(bin && work && password, 'usage: node tools/ui/backups.mjs <bin> <work-dir> <password>');
rmSync(work, { recursive: true, force: true });
const out = `${work}/shots`;
const vaultDir = `${work}/vault`;
const bkpDir = `${work}/bkp`;
const stateDir = `${work}/seen`;
const restoreDir = `${work}/restored`;
mkdirSync(out, { recursive: true });
mkdirSync(bkpDir, { recursive: true });

const step = (s) => console.log(`- ${s}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];

function cli(args, extraDir = vaultDir) {
  const r = spawnSync(
    bin,
    ['--data', extraDir, '--state-dir', stateDir, '--allow-unlocked-memory', '--password-fd', '0', ...args],
    { input: `${password}\n`, encoding: 'utf8' },
  );
  assert.equal(r.status, 0, `kerosene ${args.join(' ')} failed:\n${r.stdout}\n${r.stderr}`);
  return r.stdout;
}

function probe(url) {
  return new Promise((resolve) => {
    const req = https.get(`${url}/api/status`, { rejectUnauthorized: false }, (r) => {
      r.resume();
      r.on('end', () => resolve(r.statusCode === 200));
    });
    req.on('error', () => resolve(false));
  });
}

async function startServer(dataDir, port, extraArgs = []) {
  const url = `https://localhost:${port}`;
  const child = spawn(
    bin,
    ['--data', dataDir, '--allow-unlocked-memory', 'serve', '--listen', `127.0.0.1:${port}`, ...extraArgs],
    { stdio: 'pipe' },
  );
  procs.push(child);
  let logs = '';
  child.stderr.on('data', (d) => (logs += d.toString()));
  child.stdout.on('data', (d) => (logs += d.toString()));
  for (let i = 0; i < 100; i++) {
    if (await probe(url)) return { child, url };
    if (child.exitCode !== null) throw new Error(`server exited early (${child.exitCode}):\n${logs}`);
    await sleep(100);
  }
  throw new Error(`server on ${port} did not start:\n${logs}`);
}

async function stopServer(child) {
  if (!child || child.exitCode !== null) return;
  child.kill('SIGTERM');
  for (let i = 0; i < 50; i++) {
    if (child.exitCode !== null) return;
    await sleep(100);
  }
  child.kill('SIGKILL');
}

function newestGen() {
  const snapDir = `${bkpDir}/snapshots`;
  if (!existsSync(snapDir)) return 0;
  const nums = readdirSync(snapDir)
    .map((n) => Number(n))
    .filter((n) => Number.isFinite(n) && n > 0)
    .sort((a, b) => a - b);
  return nums.length ? nums[nums.length - 1] : 0;
}

const fileInput = 'input[type=file]:not([webkitdirectory]):not([accept])';
async function uploadFile(page, name, content) {
  const f = `${work}/${name}`;
  writeFileSync(f, content);
  const before = await page.locator('.tray li.done').count();
  await page.setInputFiles(fileInput, [f]);
  await page.waitForFunction((n) => document.querySelectorAll('.tray li.done').length > n, before, { timeout: 60_000 });
  await page.locator('.row', { hasText: name }).first().waitFor({ timeout: 30_000 });
}

let browser;
const errors = [];
try {
  step('init vault and start server with --backup-dir --backup-every 0');
  cli(['init']);
  const srv1 = await startServer(vaultDir, 18495, ['--backup-dir', bkpDir, '--backup-every', '0']);

  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
    args: ['--ignore-certificate-errors'],
  });

  const ctx1 = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true, acceptDownloads: true });
  const page = await ctx1.newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(srv1.url);
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
  await page.waitForSelector('.bar', { timeout: 60_000 });

  step('7-day stale backup banner appears when no signed backup exists');
  const stale = page.locator('[data-backup-stale-banner]');
  await stale.waitFor({ timeout: 20_000 });
  await page.screenshot({ path: `${out}/backups-stale-banner.png` });

  step('upload keep-me.txt and delete-me.txt, then Back up now');
  await uploadFile(page, 'keep-me.txt', 'keep me safe\n');
  await uploadFile(page, 'delete-me.txt', 'vanishing file\n');
  await page.click('button[aria-label="Settings"]');
  await page.click('[data-action="backups"]');
  await page.waitForSelector('[data-backup-last]:has-text("Never")', { timeout: 20_000 });
  await page.click('[data-action="backup-now"]');
  await page.waitForSelector('.gen-row[data-signed="1"]', { timeout: 30_000 });
  const gen1 = Number(await page.locator('.gen-row[data-signed="1"]').first().getAttribute('data-counter'));
  assert.ok(gen1 > 0, `expected positive gen1 counter, got ${gen1}`);
  await page.screenshot({ path: `${out}/backups-modal.png` });
  await page.click('.modal button:has-text("Close")');
  await stale.waitFor({ state: 'detached', timeout: 10_000 });

  step('delete delete-me.txt, empty trash, take generation 2');
  await page.locator('.tray .tray-close').click().catch(() => {});
  await page.locator('.row', { hasText: 'delete-me.txt' }).first().click({ button: 'right' });
  await page.click('[role=menuitem]:has-text("Move to trash")');
  await page.locator('.row', { hasText: 'delete-me.txt' }).waitFor({ state: 'detached', timeout: 15_000 });
  await page.click('.rail-nav button:has-text("Trash")');
  await page.click('button:has-text("Empty trash")');
  await page.click('.modal button.danger');
  await page.waitForSelector('.state.empty', { timeout: 15_000 });

  await page.click('button[aria-label="Settings"]');
  await page.click('[data-action="backups"]');
  await page.click('[data-action="backup-now"]');
  await page.waitForFunction(
    (g1) => {
      const rows = [...document.querySelectorAll('.gen-row[data-signed="1"]')];
      return rows.some((r) => Number(r.getAttribute('data-counter')) > g1);
    },
    gen1,
    { timeout: 30_000 },
  );
  const gen2 = newestGen();
  assert.ok(gen2 > gen1, `expected gen2 (${gen2}) > gen1 (${gen1})`);
  await page.click('.modal button:has-text("Close")');

  step('Settings > Activity shows backup taken and signed events');
  await page.click('button[aria-label="Settings"]');
  await page.click('[role=menuitem]:has-text("Activity")');
  await page.waitForSelector('.log-row[data-event="19"]', { timeout: 20_000 });
  const events = await page.locator('.log-row').evaluateAll((els) => els.map((e) => Number(e.dataset.event)));
  assert.ok(events.includes(18), `expected BackupTaken (18) in activity: ${events}`);
  assert.ok(events.includes(19), `expected BackupSigned (19) in activity: ${events}`);
  await page.click('.box button.primary');

  await ctx1.close();
  await stopServer(srv1.child);

  step('scheduled backup writes unsigned manifest; next browser unlock signs it');
  const srv2 = await startServer(vaultDir, 18496, ['--backup-dir', bkpDir, '--backup-every', '2s']);
  const schedFile = `${work}/sched.txt`;
  writeFileSync(schedFile, 'scheduled test\n');
  const e2eeScript = new URL('../e2ee_client.py', import.meta.url).pathname;
  for (const cmdArgs of [
    ['start', schedFile, 'sched.txt'],
    ['resume'],
  ]) {
    const r = spawnSync(
      'python3',
      ['-I', e2eeScript, '--url', srv2.url, '--ca', `${vaultDir}/tls/ca.crt`, '--state', `${work}/sched-up.json`, '--password-fd', '0', ...cmdArgs],
      { input: `${password}\n`, encoding: 'utf8' },
    );
    assert.equal(r.status, 0, `e2ee_client.py ${cmdArgs[0]} failed:\n${r.stdout}\n${r.stderr}`);
  }
  let gen3 = 0;
  for (let i = 0; i < 60; i++) {
    const cand = newestGen();
    if (cand > gen2 && existsSync(`${bkpDir}/snapshots/${cand}/manifest`)) {
      gen3 = cand;
      break;
    }
    await sleep(200);
  }
  assert.ok(gen3 > gen2, `scheduled backup did not create a snapshot after ${gen2}`);
  assert.equal(existsSync(`${bkpDir}/snapshots/${gen3}/manifest.sig`), false, 'scheduled snapshot must start unsigned');

  // Signing records an activity-log event, so a 2 s schedule would take one
  // more pending snapshot after the browser signs and make `verify` below
  // depend on timing. Sign from a server without a schedule.
  await stopServer(srv2.child);
  const srv2b = await startServer(vaultDir, 18496, ['--backup-dir', bkpDir]);
  assert.equal(newestGen(), gen3, `a snapshot newer than #${gen3} appeared before signing`);

  const ctx2 = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
  const page2 = await ctx2.newPage();
  page2.on('pageerror', (e) => errors.push(e.message));
  await page2.goto(srv2b.url);
  await page2.fill('input[type=password]', password);
  await page2.click('button.unlock');
  await page2.waitForSelector('.bar', { timeout: 60_000 });

  let signedOnDisk = false;
  for (let i = 0; i < 60; i++) {
    if (existsSync(`${bkpDir}/snapshots/${gen3}/manifest.sig`)) {
      signedOnDisk = true;
      break;
    }
    await sleep(200);
  }
  assert.ok(signedOnDisk, `browser key worker did not sign scheduled snapshot #${gen3}`);
  await page2.click('button[aria-label="Settings"]');
  await page2.click('[data-action="backups"]');
  await page2.waitForSelector(`.gen-row[data-counter="${gen3}"][data-signed="1"]`, { timeout: 20_000 });
  await ctx2.close();
  await stopServer(srv2b.child);

  step('verify --deep, restore generation 1 (with deleted file), serve and tour in Chromium');
  cli(['backup', 'verify', bkpDir, '--deep']);
  cli(['restore', `${bkpDir}/snapshots/${gen1}`, restoreDir, '--allow-older', '--deep']);
  const srv3 = await startServer(restoreDir, 18498);

  const ctx3 = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true, acceptDownloads: true });
  const page3 = await ctx3.newPage();
  page3.on('pageerror', (e) => errors.push(e.message));
  await page3.goto(srv3.url);
  await page3.fill('input[type=password]', password);
  await page3.click('button.unlock');
  await page3.waitForSelector('.bar', { timeout: 60_000 });

  await page3.locator('.row', { hasText: 'keep-me.txt' }).first().waitFor({ timeout: 20_000 });
  await page3.locator('.row', { hasText: 'delete-me.txt' }).first().waitFor({ timeout: 20_000 });
  assert.equal(await page3.locator('.row', { hasText: 'sched.txt' }).count(), 0, 'older generation should not have sched.txt');

  // Download delete-me.txt from the restored vault and verify plaintext bytes.
  await page3.locator('.row', { hasText: 'delete-me.txt' }).first().click();
  const [dl] = await Promise.all([
    page3.waitForEvent('download'),
    page3.locator('.row.sel [aria-label="Download"]').click(),
  ]);
  const dlPath = `${work}/restored-delete-me.txt`;
  await dl.saveAs(dlPath);
  assert.equal(readFileSync(dlPath, 'utf8'), 'vanishing file\n', 'restored file bytes mismatch');

  // Confirm the restored server accepts new writes (create a folder).
  await page3.click('.add-btn');
  await page3.click('[role=menuitem]:has-text("New folder")');
  await page3.fill('.modal input[type=text], [role=dialog] input', 'After restore');
  await page3.click('.modal button[type=submit], [role=dialog] button[type=submit]');
  await page3.locator('.row', { hasText: 'After restore' }).first().waitFor({ timeout: 15_000 });
  await page3.screenshot({ path: `${out}/backups-restored.png` });

  await ctx3.close();
  await stopServer(srv3.child);

  if (errors.length) {
    console.log('page errors:\n' + errors.join('\n'));
    process.exit(1);
  }
  console.log(`backups: ok (gen1=${gen1}, gen2=${gen2}, scheduled gen3=${gen3}, restored gen1 served & verified)`);
} finally {
  for (const p of procs) {
    try {
      await stopServer(p);
    } catch {
      /* best effort */
    }
  }
  await browser?.close().catch(() => {});
}

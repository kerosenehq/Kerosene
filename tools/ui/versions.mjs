// File versions in the browser (FORMAT.md 15.4).
//   node tools/ui/versions.mjs <server-url> <password> <out-dir>
//
// Uploading over an existing name asks Replace / Keep both / Skip; Replace
// keeps the old content as a version. The details panel lists versions,
// downloads one with its old bytes, restores it (the replaced content
// becomes a version), and deletes one. Settings > Versions shows the limits
// and the space used, and saving stricter limits prunes.
import { chromium } from 'playwright-core';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const [server, password, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const step = (s) => console.log(`- ${s}`);

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true, acceptDownloads: true });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
if (process.env.VERBOSE) page.on('console', (m) => console.log(`  [console.${m.type()}] ${m.text()}`));
await page.goto(server);
await page.fill('input[type=password]', password);
await page.click('button.unlock');
await page.waitForSelector('.bar', { timeout: 60_000 });

const NAME = 'versioned-notes.txt';
const row = () => page.locator('.row', { hasText: NAME }).first();
const input = 'input[type=file]:not([webkitdirectory]):not([accept])';
const local = (n, text) => {
  const dir = `${out}/v${n}`;
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}/${NAME}`, text);
  return `${dir}/${NAME}`;
};
const doneCount = () => page.locator('.tray li.done').count();
async function upload(path, choice) {
  const before = await doneCount();
  await page.setInputFiles(input, [path]);
  if (choice) {
    await page.waitForSelector('.modal:has-text("This name is taken")');
    await page.screenshot({ path: `${out}/versions-conflict.png` });
    await page.click(`.modal [data-choice="${choice}"]`);
  }
  if (choice !== 'skip') await page.waitForFunction((n) => document.querySelectorAll('.tray li.done').length > n, before, { timeout: 60_000 });
}
async function versionRows() {
  await page.waitForSelector('.versions ul, .versions .muted:not(:has-text("…"))');
  return page.locator('.versions .v-row').count();
}

step('upload, then the same name again: Skip, Keep both, Replace');
await upload(local(1, 'first version\n'));
await row().waitFor();
await upload(local(2, 'second, a bit longer\n'), 'skip');
await page.waitForTimeout(500);
assert.equal(await page.locator('.row', { hasText: 'versioned-notes' }).count(), 1, 'Skip added nothing');
await upload(local(3, 'kept beside\n'), 'keep');
await page.locator('.row', { hasText: 'versioned-notes (1).txt' }).waitFor();
await upload(local(4, 'second, a bit longer\n'), 'replace');

step('details: one version, download it, restore it');
// The finished uploads' tray sits over the bottom of the details panel.
await page.click('.tray .tray-close');
await row().click();
await page.click('[aria-label="Details"]');
assert.equal(await versionRows(), 1, 'one version after Replace');
await page.screenshot({ path: `${out}/versions-details.png` });
const [dl] = await Promise.all([page.waitForEvent('download'), page.click('.versions .v-row [aria-label="Download"]')]);
assert.match(dl.suggestedFilename(), /^versioned-notes \(version \d{4}-\d\d-\d\d \d\d\.\d\d\.\d\d\)\.txt$/);
await dl.saveAs(`${out}/old.txt`);
assert.equal(readFileSync(`${out}/old.txt`, 'utf8'), 'first version\n', 'the version holds the old bytes');

await page.click('.versions .v-row .v-restore');
await page.waitForSelector('.toast:has-text("Restored the version")');
await page.waitForTimeout(300);
assert.equal(await versionRows(), 1, 'the replaced content became the version');
const [cur] = await Promise.all([page.waitForEvent('download'), page.click('.row.sel [aria-label="Download"]')]);
await cur.saveAs(`${out}/current.txt`);
assert.equal(readFileSync(`${out}/current.txt`, 'utf8'), 'first version\n', 'restore brought the old content back');

step('delete the version');
await page.click('.versions .v-row [aria-label="Delete this version"]');
await page.click('.versions .v-row button:has-text("Delete for good")');
await page.waitForSelector('.versions .muted:has-text("No earlier versions")');
await page.click('.panel [aria-label="Close"]');

step('Settings > Versions: space used, stricter limits prune');
await upload(local(5, 'third\n'), 'replace');
await page.click('button[aria-label="Settings"]');
await page.click('[data-action="version-settings"]');
await page.waitForSelector('.modal [data-field="space"]:has-text("1 version")');
await page.screenshot({ path: `${out}/versions-settings.png` });
await page.fill('.modal [data-field="keep-versions"]', '0');
await page.fill('.modal [data-field="keep-days"]', '0');
await page.click('.modal button[type=submit]');
await page.waitForSelector('.toast:has-text("1 older version was deleted")');
await page.click('button[aria-label="Settings"]');
await page.click('[data-action="version-settings"]');
await page.waitForSelector('.modal [data-field="space"]:has-text("0 versions")');
await page.fill('.modal [data-field="keep-versions"]', '10');
await page.fill('.modal [data-field="keep-days"]', '30');
await page.click('.modal button[type=submit]');
await page.waitForSelector('.modal', { state: 'detached' });

await browser.close();
if (errors.length) {
  console.log('page errors:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('versions: ok');

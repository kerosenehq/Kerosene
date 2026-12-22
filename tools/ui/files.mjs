// End-to-end tour of file management in the real UI.
//   node tools/ui/files.mjs <base-url> <password> <out-dir> <fixtures-dir> <video.mp4> [initial-recovery-phrase]
// EXTENSION=<dir>: the desktop tabs run with Kerosene Verify checking the
// served app (the phone, like a real one, without).
import { chromium } from 'playwright-core';
import { withExtension } from './extension.mjs';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const [base, password, out, fixtures, video, initialRecoveryArg] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const desktop = { colorScheme: 'dark', viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true, acceptDownloads: true };
const verified = process.env.EXTENSION ? await withExtension(process.env.EXTENSION, new URL(base).origin, desktop) : null;
const ctx = verified ? verified.ctx : await browser.newContext(desktop);
const errors = [];
const page = await ctx.newPage();
page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
page.on('pageerror', (e) => errors.push(e.message));
const shot = (n) => page.screenshot({ path: `${out}/${n}.png` });
// A failing step leaves a picture of where it stopped.
let active = page;
process.on('uncaughtException', async (e) => {
  await active.screenshot({ path: `${out}/files-failed.png` }).catch(() => {});
  if (globalThis.apiLog) console.error(globalThis.apiLog.join('\n'));
  console.error(`unlock error detail: ${await active.getAttribute('.error[title]', 'title', { timeout: 1000 }).catch(() => 'none')}`);
  console.error(`failed at ${active.url()}: ${(await active.textContent('body').catch(() => '')).slice(0, 300).replace(/\s+/g, ' ')}`);
  console.error(e);
  process.exit(1);
});
const row = (name) => page.locator('.row', { hasText: name }).first();
const step = (s) => console.log(`- ${s}`);

await page.goto(base);
await page.fill('input[type=password]', password);
await page.click('button.unlock');
await page.waitForSelector('.bar');

step('new folder');
await page.click('.add-btn');
await page.click('[role=menuitem]:has-text("New folder")');
await page.keyboard.type('Projects');
await shot('files-01-new-folder');
await page.keyboard.press('Enter');
await row('Projects').waitFor();

step('upload fixtures');
await page.setInputFiles('input[type=file]:not([webkitdirectory]):not([accept])', readdirSync(fixtures).map((f) => `${fixtures}/${f}`));
await page.waitForFunction(() => document.querySelectorAll('.tray li.done').length === 5, null, { timeout: 60_000 });
await row('photo.png').waitFor();

step('download one file: the same bytes');
await row('data.bin').click();
const [single] = await Promise.all([page.waitForEvent('download'), page.click('.row.sel [aria-label="Download"]')]);
assert.equal(single.suggestedFilename(), 'data.bin');
await single.saveAs(`${out}/data.bin`);
assert.ok(readFileSync(`${out}/data.bin`).equals(readFileSync(`${fixtures}/data.bin`)), 'downloaded bytes differ');
await page.keyboard.press('Escape');

step('reload: the tab reopens without the password');
await page.reload();
await row('photo.png').waitFor();
assert.equal(await page.locator('input[type=password]').count(), 0);

step('context menu and image viewer');
await row('photo.png').click({ button: 'right' });
await page.waitForSelector('.menu[role=menu]');
await shot('files-02-context-menu');
await page.click('.menu [role=menuitem]:has-text("Preview")');
await page.waitForSelector('.viewer img');
await page.waitForFunction(() => document.querySelector('.viewer img')?.complete);
await page.waitForSelector('.viewer .v-zoom');
await shot('files-03-viewer-image');
await page.keyboard.press('+');
await page.keyboard.press('+');
await shot('files-04-viewer-zoom');

step('PDF viewer (pdf.js, no wasm, no eval)');
await page.keyboard.press('Escape');
await row('guide.pdf').dblclick();
await page.waitForSelector('.pdf canvas', { timeout: 20_000 });
await page.waitForFunction(() => {
  const c = document.querySelector('.pdf canvas');
  return c && c.width > 300;
}, null, { timeout: 20_000 });
await page.waitForTimeout(400);
assert.equal(await page.locator('.viewer .v-zoom').count(), 0, 'zoom bar hidden for PDF');
await shot('files-05-viewer-pdf');

step('text viewer and arrow navigation');
await page.keyboard.press('Escape');
await row('notes.md').dblclick();
await page.waitForSelector('.text pre');
assert.equal(await page.locator('.viewer .v-zoom').count(), 0, 'zoom bar hidden for text');
await shot('files-06-viewer-text');
await page.keyboard.press('Escape');

step('video: streamed through the service worker with Range requests');
await page.setInputFiles('input[type=file]:not([webkitdirectory]):not([accept])', [video]);
await page.waitForSelector('.tray li.done:has-text("clip.mp4")', { timeout: 60_000 });
await row('clip.mp4').dblclick();
await page.waitForSelector('.viewer video');
await page.waitForFunction(() => {
  const v = document.querySelector('.viewer video');
  return v && v.readyState >= 2 && v.currentTime > 0.3;
}, null, { timeout: 20_000 });
const seeked = await page.evaluate(async () => {
  const v = document.querySelector('.viewer video');
  v.pause();
  v.currentTime = v.duration - 0.5;
  await new Promise((r) => v.addEventListener('seeked', r, { once: true }));
  return v.currentTime;
});
assert.ok(seeked > 1, `seek landed at ${seeked}`);
assert.equal(await page.locator('.viewer .v-zoom').count(), 0, 'zoom bar hidden for video');
await shot('files-06b-viewer-video');
await page.keyboard.press('Escape');

step('rename with F2');
await row('notes.md').click();
await page.keyboard.press('F2');
await page.keyboard.type('notes-renamed');
await page.keyboard.press('Enter');
await row('notes-renamed.md').waitFor();

step('drag a file onto a folder');
await row('notes-renamed.md').dragTo(row('Projects'));
await page.waitForSelector('.row:has-text("notes-renamed.md")', { state: 'detached' });

step('move dialog');
await row('photo.png').click({ button: 'right' });
await page.click('.menu [role=menuitem]:has-text("Move to…")');
await page.waitForSelector('.modal .folder');
await shot('files-07-move-dialog');
await page.click('.modal .folder:has-text("Projects")');
await page.click('.modal button:has-text("Move here")');
await page.waitForSelector('.row:has-text("photo.png")', { state: 'detached' });

step('search across folders');
await page.keyboard.press('/');
await page.keyboard.type('renamed');
await page.waitForSelector('.row:has-text("notes-renamed.md") .loc');
await shot('files-08-search');
await page.keyboard.press('Escape');
await page.waitForSelector('.crumb.current:has-text("files")');

step('details panel');
await row('Projects').click();
await page.click('[aria-label="Details"]');
await page.waitForSelector('.panel dd:has-text("2 files")');
await shot('files-09-details');
await page.click('.panel [aria-label="Close"]');

step('trash, undo, trash view, restore, empty');
await row('guide.pdf').click();
await page.keyboard.press('Delete');
await page.waitForSelector('.toast:has-text("Undo")');
await shot('files-10-trash-undo');
await page.click('.toast button:has-text("Undo")');
await row('guide.pdf').waitFor();
await row('guide.pdf').click();
await page.keyboard.press('Delete');
await page.waitForSelector('.row:has-text("guide.pdf")', { state: 'detached' });
await page.click('.sidebar .item:has-text("Trash")');
await row('guide.pdf').waitFor();
await shot('files-11-trash-view');
await row('guide.pdf').click({ button: 'right' });
await page.click('.menu [role=menuitem]:has-text("Restore")');
await page.waitForSelector('.state:has-text("The trash is empty")');
await page.click('.sidebar .item:has-text("files")');
await row('data.bin').click();
await page.keyboard.press('Delete');
await page.click('.sidebar .item:has-text("Trash")');
await row('data.bin').waitFor();
await page.click('button:has-text("Empty trash")');
await shot('files-12-empty-trash-confirm');
await page.click('.modal button.danger');
await page.waitForSelector('.state:has-text("The trash is empty")');

step('ZIP download of a folder, checked by Python');
await page.click('.sidebar .item:has-text("files")');
await row('Projects').click();
const [download] = await Promise.all([page.waitForEvent('download'), page.click('.row.sel [aria-label="Download"]')]);
assert.equal(download.suggestedFilename(), 'Projects.zip');
const zipPath = `${out}/Projects.zip`;
await download.saveAs(zipPath);
const listing = execFileSync('python3', ['-I', '-c', 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print(sorted(z.namelist()))', zipPath]).toString();
assert.ok(listing.includes('Projects/photo.png') && listing.includes('Projects/notes-renamed.md'), listing);

step('live update in a second tab');
const other = await ctx.newPage();
await other.goto(base);
await other.waitForSelector('.row');
await page.keyboard.press('Escape'); // clear the selection
await page.click('.add-btn');
await page.click('[role=menuitem]:has-text("New folder")');
await page.keyboard.type('From tab one');
await page.keyboard.press('Enter');
await other.waitForSelector('.row:has-text("From tab one")', { timeout: 5000 });

step('change password: a generated passphrase, then back (weak: a second confirmation)');
await other.close();
const changePassword = async (current, next, { generate = false, weak = false } = {}) => {
  await page.click('[aria-label="Settings"]');
  await page.click('[role=menuitem]:has-text("Change password")');
  await page.fill('.modal input[autocomplete=current-password]', current);
  if (generate) {
    await page.click('.modal button:has-text("Generate a passphrase")');
    next = await page.inputValue('.modal input[type=text]');
    assert.equal(next.split(' ').length, 7, `a seven-word passphrase: ${next}`);
  } else await page.fill('.modal input[autocomplete=new-password] >> nth=0', next);
  await page.fill('.modal input[autocomplete=new-password] >> nth=1', next);
  if (weak) {
    await page.waitForSelector('.modal .warn');
    assert.ok(await page.locator('.modal button[type=submit]').isDisabled(), 'a weak password needs the box ticked');
    await page.check('.modal label.check input');
  }
  await page.click('.modal button[type=submit]');
  // The dialog closes once the server holds the new header (a toast from
  // an earlier change may still be showing).
  await page.waitForSelector('.modal', { state: 'detached', timeout: 60_000 });
  await page.waitForSelector('.toast:has-text("Password changed")');
  return next;
};
const phrase = await changePassword(password, '', { generate: true });
await page.click('button.lock-btn');
await page.waitForSelector('input[type=password]');
await page.fill('input[type=password]', password);
await page.click('button.unlock');
await page.waitForSelector('text=/wrong|not right|incorrect/i', { timeout: 30_000 });
await page.fill('input[type=password]', phrase);
await page.click('button.unlock');
await page.waitForSelector('.row');
await changePassword(phrase, password, { weak: true });

step('rotate recovery phrase: numbered grid, no copy button, 3-word check, recovery unlock (old refused, new works)');
const rotateRecovery = async (currentPw, { testMismatch = false } = {}) => {
  await page.click('[aria-label="Settings"]');
  await page.click('[role=menuitem]:has-text("New recovery phrase")');
  await page.fill('.modal input[autocomplete="current-password"]', currentPw);
  await page.click('.modal button[type=submit]');
  await page.waitForSelector('.modal ol.word-grid li.word-cell', { timeout: 60_000 });
  const words = await page.locator('.modal ol.word-grid li.word-cell .word-val').allInnerTexts();
  assert.equal(words.length, 24, `expected 24 words, got ${words.length}`);
  assert.equal(await page.locator('.modal button:has-text("Copy")').count(), 0, 'recovery modal must not have a copy button');
  await shot('files-12b-rotate-recovery');
  await page.click('.modal button:has-text("I wrote them down")');
  const checkInputs = page.locator('.modal input[data-check-word]');
  assert.equal(await checkInputs.count(), 3, 'expected 3 confirmation word inputs');
  if (testMismatch) {
    for (let i = 0; i < 3; i++) await checkInputs.nth(i).fill('wrongword');
    await page.click('.modal button[type=submit]');
    await page.waitForSelector('.modal ol.word-grid', { timeout: 10_000 });
    await page.waitForSelector('.modal .error', { timeout: 10_000 });
    await page.click('.modal button:has-text("I wrote them down")');
  }
  for (let i = 0; i < 3; i++) {
    const idx = Number(await checkInputs.nth(i).getAttribute('data-check-word')) - 1;
    await checkInputs.nth(i).fill(words[idx]);
  }
  await page.click('.modal button[type=submit]');
  await page.waitForSelector('.modal', { state: 'detached', timeout: 30_000 });
  await page.waitForSelector('.toast:has-text("Recovery phrase rotated")');
  return words.join(' ');
};
const oldRecovery = initialRecoveryArg || (await rotateRecovery(password));
const newRecovery = await rotateRecovery(password, { testMismatch: true });
assert.notEqual(newRecovery, oldRecovery, 'rotated recovery phrase must differ from old one');
await page.click('button.lock-btn');
await page.waitForSelector('input[type=password]');
await page.click('button.link:has-text("Recovery phrase")');
await page.waitForSelector('textarea');
await page.fill('textarea', oldRecovery);
await page.click('button.unlock');
await page.waitForSelector('.unlock-status.error', { timeout: 30_000 });
await page.waitForTimeout(1200);
await page.fill('textarea', newRecovery);
await page.click('button.unlock');
await page.waitForSelector('.row', { timeout: 60_000 });

step('phone width');
const phone = await browser.newContext({ colorScheme: 'dark', viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2, ignoreHTTPSErrors: true });
const p = await phone.newPage();
active = p;
const apiLog = [];
p.on('response', (r) => r.url().includes('/api/') && apiLog.push(`${r.request().method()} ${new URL(r.url()).pathname} ${r.status()}`));
p.on('console', (m) => apiLog.push(`console ${m.type()}: ${m.text()}`));
globalThis.apiLog = apiLog;
await p.goto(base);
await p.fill('input[type=password]', password);
await p.tap('button.unlock');
await p.waitForSelector('.row');
await p.tap('.row:has-text("Projects") .more');
await p.waitForSelector('.menu[role=menu]');
await p.screenshot({ path: `${out}/files-13-phone-menu.png` });

await browser.close();
if (verified) {
  const log = await verified.log();
  assert.ok(!log.some((l) => l.endsWith(' DIFFERS')), log.join('\n'));
  console.log(`  verified release ${JSON.stringify(await verified.versions())}; ${log.length} files checked, none differed`);
  await verified.close();
}
const unexpected = errors.filter((e) => !e.includes('401'));
if (unexpected.length) {
  console.log('browser errors:\n' + unexpected.join('\n'));
  process.exit(1);
}
console.log('ok');

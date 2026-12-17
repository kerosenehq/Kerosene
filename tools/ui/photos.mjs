// Photos tour: the backfill makes thumbnails for what the CLI imported,
// then upload into Photos (button, drop, phone button) with thumbnails made
// in the browser for JPEG, PNG, TIFF, a camera RAW and an MP4, the
// timeline, the viewer (preview first), the type filter, Files and search
// staying clear of Photos, grid thumbnails for media in Files, and Move to
// Photos.
//   node tools/ui/photos.mjs <base-url> <password> <out-dir> <photos-dir> <pdf> <files-photo> <cli-photos-dir>
import { chromium } from 'playwright-core';
import { readdirSync, readFileSync } from 'node:fs';
import { basename } from 'node:path';
import assert from 'node:assert/strict';

const [base, password, out, photos, pdf, filesPhoto, cliPhotos] = process.argv.slice(2);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const errors = [];
const all = [];
async function session(name, opts, fn) {
  const ctx = await browser.newContext({ colorScheme: 'dark', ignoreHTTPSErrors: true, ...opts });
  const page = await ctx.newPage();
  page.on('console', (m) => m.type() === 'error' && !m.text().includes('401') && !m.text().includes('415') && errors.push(`${name}: ${m.text()}`));
  page.on('pageerror', (e) => errors.push(`${name}: ${e.message}`));
  page.on('console', (m) => all.push(`${m.type()}: ${m.text()}`));
  page.on('console', (m) => m.type() === 'warning' && m.text().startsWith('no thumbnail') && console.log(`  ${name}: ${m.text()}`));
  await page.goto(base);
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
  await page.waitForSelector('.bar');
  await fn(page);
  await ctx.close();
}
const media = readdirSync(photos).map((f) => `${photos}/${f}`);
// Already in the vault from `kerosene import --photos`, waiting for media.
const cli = cliPhotos ? readdirSync(cliPhotos) : [];
const k = cli.length;
const videos = [...media, ...cli].filter((f) => f.endsWith('.mp4')).length;
const tilesWithThumbs = (n) => {
  const imgs = [...document.querySelectorAll('.photos .tile img')];
  return imgs.length === n && imgs.every((i) => i.complete && i.naturalWidth > 0);
};
const filesItem = '.sidebar .item:has-text("files")'; // the Files root

// Tall enough that the timeline (virtualized) renders every month at once.
await session('desktop', { viewport: { width: 1440, height: 2800 } }, async (page) => {
  await page.click('.sidebar .item:has-text("Photos")');
  if (k) {
    console.log(`- the backfill makes thumbnails for ${k} files the CLI imported`);
    const t0 = Date.now();
    await page.waitForFunction(tilesWithThumbs, k, { timeout: 60_000 });
    console.log(`  done ${Date.now() - t0} ms after opening Photos`);
  } else await page.waitForSelector('.photos .empty');
  console.log('- Photos upload button: photos and a video go in, the PDF is skipped');
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click('.bar [aria-label="Upload files"]')]);
  assert.ok(chooser.isMultiple());
  assert.match(await chooser.element().getAttribute('accept'), /\.jpg.*\.mp4/);
  await chooser.setFiles([...media, pdf]);
  await page.waitForSelector(`.toast.error:has-text("Skipped ${basename(pdf)}")`);
  await page.waitForFunction((n) => document.querySelectorAll('.tray li.done').length === n, media.length, { timeout: 60_000 });

  console.log('- the timeline shows every upload with its thumbnail, made in this browser');
  await page.waitForFunction(tilesWithThumbs, media.length + k, { timeout: 60_000 }).catch(async (e) => {
    const tiles = await page.$$eval('.photos .tile', (ts) => ts.map((t) => t.getAttribute('title') + ' ' + (t.querySelector('img') ? 'img' : 'none')));
    console.log(`  expected ${media.length + k}, tiles: ${JSON.stringify(tiles)}`);
    console.log(`  console: ${JSON.stringify(all.slice(-20))}`);
    throw e;
  });
  assert.equal(await page.locator('.photos .tile .badge').count(), videos, 'the videos');
  const kinds = await page.evaluate(async () => {
    // Every thumbnail is a real image of the expected size.
    const imgs = [...document.querySelectorAll('.photos .tile img')];
    return imgs.map((i) => [i.naturalWidth, i.naturalHeight]);
  });
  assert.ok(kinds.every(([w, h]) => Math.min(w, h) <= 320 && Math.min(w, h) >= 100), JSON.stringify(kinds));
  const months = await page.$$eval('.photos .month .mname', (m) => m.map((x) => x.textContent));
  console.log(`  months: ${months.join(', ')}`);
  assert.ok(months.length >= 3, 'photos grouped by EXIF month');
  await page.screenshot({ path: `${out}/photos-01-timeline.png` });

  // The JPEG lands on the upload tray, which floats over the timeline while
  // uploads are listed: it must upload like a drop on the timeline itself.
  console.log('- dropping on Photos: the PDF is skipped, the JPEG (dropped on the upload tray) goes in');
  const jpeg = [...readFileSync(media.find((f) => f.endsWith('.jpg')))];
  await page.waitForSelector('.tray');
  await page.evaluate(
    ({ jpeg }) => {
      const drop = (target, file) => {
        const dt = new DataTransfer();
        dt.items.add(file);
        for (const type of ['dragenter', 'dragover', 'drop']) target.dispatchEvent(new DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
      };
      drop(document.querySelector('.main'), new File(['%PDF-1.4'], 'report.pdf', { type: 'application/pdf' }));
      drop(document.querySelector('.tray'), new File([new Uint8Array(jpeg)], 'IMG_0099.jpg', { type: 'image/jpeg' }));
    },
    { jpeg },
  );
  await page.waitForSelector('.toast.error:has-text("Skipped report.pdf")');
  await page.waitForFunction(tilesWithThumbs, media.length + k + 1, { timeout: 60_000 });

  console.log('- viewer shows the preview first');
  await page.click('.photos .tile:not(:has(.badge)) >> nth=0'); // a photo, not the video
  await page.waitForSelector('.viewer img');
  const src = await page.$eval('.viewer img', (i) => i.getAttribute('src'));
  assert.ok(src.startsWith('/vault/preview/'), src);
  await page.waitForFunction(() => document.querySelector('.viewer img')?.complete);
  await page.screenshot({ path: `${out}/photos-02-viewer.png` });
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('Escape');

  console.log('- Files and search do not show what is in Photos');
  await page.click(filesItem);
  await page.waitForSelector('.crumb.current');
  assert.equal(await page.locator('.row:has-text("IMG_0001.jpg")').count(), 0);
  await page.keyboard.press('/');
  await page.keyboard.type('IMG_00');
  await page.waitForSelector('.state:has-text("No files or folders match")');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.crumb.current');

  console.log('- a photo uploaded to Files stays there, with a thumbnail in the grid');
  const name = basename(filesPhoto);
  await page.setInputFiles('input[type=file]:not([webkitdirectory]):not([accept])', [filesPhoto]);
  await page.locator(`.row:has-text("${name}")`).waitFor();
  await page.click('[aria-label="Grid view"]');
  await page.waitForFunction(() => [...document.querySelectorAll('.tile .art.photo img')].some((i) => i.complete && i.naturalWidth > 0), null, { timeout: 60_000 });
  await page.screenshot({ path: `${out}/photos-03-grid.png` });
  await page.click('[aria-label="List view"]');

  console.log('- Move to Photos: only for photos and videos, one action');
  await page.locator('.row:has-text("guide.pdf")').click({ button: 'right' });
  await page.waitForSelector('.menu[role=menu]');
  assert.equal(await page.locator('.menu [role=menuitem]:has-text("Move to Photos")').count(), 0, 'not offered for a PDF');
  await page.keyboard.press('Escape');
  await page.locator(`.row:has-text("${name}")`).click({ button: 'right' });
  await page.waitForSelector('.menu[role=menu]');
  await page.screenshot({ path: `${out}/photos-04-move-to-photos.png` });
  await page.click('.menu [role=menuitem]:has-text("Move to Photos")');
  await page.waitForSelector('.toast:has-text("to Photos")');
  await page.locator(`.row:has-text("${name}")`).waitFor({ state: 'detached' });
  await page.click('.sidebar .item:has-text("Photos")');
  await page.waitForFunction(tilesWithThumbs, media.length + k + 2, { timeout: 60_000 });

  console.log('- Move to Files: select in the timeline, pick a folder');
  const tile = (n) => page.locator('.photos .tile').nth(n);
  await tile(0).hover();
  await tile(0).locator('.check').click();
  await page.waitForSelector('.bar .count:has-text("1 selected")');
  await tile(1).click(); // while selecting, a click selects instead of opening
  await page.waitForSelector('.bar .count:has-text("2 selected")');
  assert.equal(await page.locator('.viewer').count(), 0);
  await tile(1).click();
  await page.waitForSelector('.bar .count:has-text("1 selected")');
  const moving = await tile(0).evaluate((el) => el.closest('[data-month]').dataset.month);
  console.log(`  moving one item from ${moving}`);
  await page.screenshot({ path: `${out}/photos-05-photos-selection.png` });
  await page.click('[aria-label="Move to Files"]');
  await page.click('.modal button:has-text("Move here")');
  await page.waitForSelector('.toast:has-text("Moved 1 item")');
  await page.waitForFunction(tilesWithThumbs, media.length + k + 1, { timeout: 30_000 });
  assert.equal(await page.locator('.bar .count').count(), 0, 'selection cleared');
  await page.click(filesItem);
  await page.waitForSelector('.crumb.current');
  // The breadcrumb renders before the listing does; give the rows time to arrive.
  const isMedia = (n) => /\.(jpe?g|mp4)$/i.test(n);
  await page
    .waitForFunction(
      (re) => [...document.querySelectorAll('.row .name .text')].some((x) => new RegExp(re, 'i').test(x.textContent.trim())),
      '\\.(jpe?g|mp4)$',
      { timeout: 30_000 },
    )
    .catch(() => {});
  const filesNow = await page.$$eval('.row .name .text', (r) => r.map((x) => x.textContent.trim()));
  assert.ok(filesNow.some(isMedia), `a photo or video is back in Files: ${filesNow}`);
});

await session('phone', { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 }, async (page) => {
  await page.tap('.tabbar .tab:has-text("Photos")');
  await page.waitForFunction(() => [...document.querySelectorAll('.photos .tile img')].some((i) => i.complete && i.naturalWidth > 0));
  console.log('- phone: a long press selects');
  await page.locator('.photos .tile').first().dispatchEvent('pointerdown', { pointerType: 'touch', clientX: 50, clientY: 300 });
  await page.waitForSelector('.photos .tile.sel', { timeout: 2000 });
  await page.locator('.photos .tile').first().dispatchEvent('pointerup', { pointerType: 'touch' });
  await page.waitForSelector('.bar .count:has-text("1 selected")');
  await page.screenshot({ path: `${out}/photos-06-phone-selection.png` });
  await page.tap('[aria-label="Clear selection"]');
  await page.waitForSelector('.photos .tile.sel', { state: 'detached' });
  console.log('- phone upload button opens a photo and video picker');
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.tap('.fab')]);
  assert.match(await chooser.element().getAttribute('accept'), /^image\/\*,video\/\*/);
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${out}/photos-07-phone.png` });
});

await browser.close();
if (errors.length) {
  console.log('browser errors:\n' + errors.join('\n'));
  process.exit(1);
}
console.log('ok');

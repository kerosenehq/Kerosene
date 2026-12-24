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

  console.log('- viewer shows the preview first, fits portrait and landscape photos, and zoom bar works');
  const readZoom = async () => {
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    return page.evaluate(() => {
      const img = document.querySelector('.viewer img');
      const stage = document.querySelector('.viewer .v-stage');
      const pctText = document.querySelector('.viewer .v-zpct')?.textContent?.trim() ?? '';
      return {
        pct: parseInt(pctText, 10),
        width: img ? img.getBoundingClientRect().width : 0,
        zoomed: !!stage?.classList.contains('zoomed'),
        scrollW: stage?.scrollWidth ?? 0,
        scrollH: stage?.scrollHeight ?? 0,
        clientW: stage?.clientWidth ?? 0,
        clientH: stage?.clientHeight ?? 0,
      };
    });
  };
  const checkFit = async (label) => {
    await page.waitForSelector('.viewer img');
    await page.waitForFunction(() => {
      const i = document.querySelector('.viewer img');
      return i && i.complete && i.naturalWidth > 0;
    });
    await page.waitForSelector('.viewer .v-zoom');
    // Wait two frames so ResizeObserver and layout settle after any viewport change.
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    const m = await page.evaluate(() => {
      const img = document.querySelector('.viewer img');
      const stage = document.querySelector('.viewer .v-stage');
      const bar = document.querySelector('.viewer .v-zoom');
      const pctText = document.querySelector('.viewer .v-zpct')?.textContent?.trim() ?? '';
      const ir = img.getBoundingClientRect();
      const sr = stage.getBoundingClientRect();
      const br = bar.getBoundingClientRect();
      return {
        ir: { left: ir.left, right: ir.right, top: ir.top, bottom: ir.bottom, width: ir.width, height: ir.height },
        sr: { left: sr.left, right: sr.right, top: sr.top, bottom: sr.bottom, cw: stage.clientWidth, ch: stage.clientHeight, sw: stage.scrollWidth, sh: stage.scrollHeight },
        br: { top: br.top, bottom: br.bottom },
        vp: { w: window.innerWidth, h: window.innerHeight },
        pct: parseInt(pctText, 10),
        zoomed: stage.classList.contains('zoomed'),
      };
    });
    assert.equal(m.zoomed, false, `${label}: should open in fit mode`);
    assert.ok(m.ir.width > 10 && m.ir.height > 10, `${label}: image visible ${JSON.stringify(m.ir)}`);
    assert.ok(m.ir.left >= m.sr.left - 1 && m.ir.right <= m.sr.right + 1, `${label}: fits stage width ${JSON.stringify(m)}`);
    assert.ok(m.ir.top >= m.sr.top - 1 && m.ir.bottom <= m.sr.bottom + 1, `${label}: fits stage height ${JSON.stringify(m)}`);
    assert.ok(m.ir.bottom <= m.br.top + 1, `${label}: image sits above zoom bar ${JSON.stringify(m)}`);
    assert.ok(m.br.bottom <= m.vp.h + 1, `${label}: zoom bar fits inside viewport ${JSON.stringify(m)}`);
    assert.ok(m.sr.sh <= m.sr.ch + 1 && m.sr.sw <= m.sr.cw + 1, `${label}: stage does not clip ${JSON.stringify(m.sr)}`);
    return m;
  };

  // Portrait photo (IMG_0002.jpg, 1200x1600): preview first, fits 1366x768 & 1920x1080, zoom bar controls.
  await page.click('.photos .tile[aria-label="IMG_0002.jpg"]');
  await page.waitForSelector('.viewer img');
  const src = await page.$eval('.viewer img', (i) => i.getAttribute('src'));
  assert.ok(src.startsWith('/vault/preview/'), src);
  await page.setViewportSize({ width: 1366, height: 768 });
  const p1366 = await checkFit('portrait 1366x768');
  assert.ok(p1366.pct < 100, `portrait should scale down at 1366x768, got ${p1366.pct}%`);
  await page.screenshot({ path: `${out}/photos-02-viewer.png` });

  // Mouse-only zoom bar: +, -, and percentage toggle (fit <-> 100%).
  await page.click('.viewer [aria-label="Zoom in"]');
  const zPlus = await readZoom();
  assert.ok(zPlus.zoomed && zPlus.pct > p1366.pct && zPlus.width > p1366.ir.width, `zoom in: ${JSON.stringify(zPlus)} vs ${p1366.pct}%`);
  await page.click('.viewer [aria-label="Zoom out"]');
  const zMid = await readZoom();
  assert.ok(zMid.pct < zPlus.pct && zMid.width < zPlus.width, `zoom out: ${JSON.stringify(zMid)} vs ${JSON.stringify(zPlus)}`);
  await page.click('.viewer [aria-label="Zoom out"]');
  const zSmall = await readZoom();
  assert.ok(zSmall.pct < p1366.pct && zSmall.width < p1366.ir.width, `zoom below fit: ${JSON.stringify(zSmall)} vs ${p1366.pct}%`);
  await page.click('.viewer .v-zpct');
  const zFit = await readZoom();
  assert.equal(zFit.zoomed, false, 'clicking percentage from zoomed returns to fit');
  assert.equal(zFit.pct, p1366.pct, `fit pct restored: ${zFit.pct} vs ${p1366.pct}`);
  await page.click('.viewer .v-zpct');
  const z100 = await readZoom();
  assert.equal(z100.zoomed, true, 'clicking percentage from fit enters 100%');
  assert.equal(z100.pct, 100, `expected 100%, got ${z100.pct}%`);
  assert.ok(Math.abs(z100.width - 1200) <= 2, `100% width should match 1200px, got ${z100.width}`);
  assert.ok(z100.scrollH > z100.clientH, `100% portrait should be scrollable: ${JSON.stringify(z100)}`);
  // Marking a favorite keeps the zoom and its controls.
  const heart = page.locator('.viewer .v-actions [aria-label="Favorite"]');
  for (const on of ['true', 'false']) {
    await heart.click();
    await page.waitForFunction((on) => document.querySelector('.viewer .v-actions [aria-label="Favorite"]')?.getAttribute('aria-pressed') === on, on);
    await page.waitForTimeout(300);
    assert.deepEqual(await readZoom(), z100, `favorite ${on} keeps the zoom`);
  }
  await page.keyboard.press('0');
  assert.equal((await readZoom()).zoomed, false, '0 returns to fit after a favorite');
  await page.keyboard.press('+');
  await page.waitForFunction(() => document.querySelector('.viewer .v-stage')?.classList.contains('zoomed'));

  // Add to album opens over the viewer and keeps its keys.
  await page.click('.viewer [aria-label="Add to album"]');
  const field = page.locator('.modal input.field');
  await field.click();
  await page.keyboard.type('Trip 2020-10+=');
  assert.equal(await field.inputValue(), 'Trip 2020-10+=');
  await page.keyboard.press('Home');
  await page.keyboard.press('Delete');
  assert.equal(await field.inputValue(), 'rip 2020-10+=');
  const shown = await page.getAttribute('.viewer', 'aria-label');
  await page.keyboard.press('ArrowRight');
  await page.locator('.modal h2').click();
  await page.keyboard.press('Delete');
  await page.waitForTimeout(300);
  assert.equal(await page.getAttribute('.viewer', 'aria-label'), shown, 'the viewer ignores keys typed in the dialog');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.modal', { state: 'detached' });
  assert.equal(await page.locator('.viewer').count(), 1, 'Escape closes only the dialog');

  await page.click('.viewer .v-zpct');
  const zFitAgain = await checkFit('portrait 1366x768 after 100%');
  assert.equal(zFitAgain.pct, p1366.pct);

  await page.setViewportSize({ width: 1920, height: 1080 });
  const p1920 = await checkFit('portrait 1920x1080');
  assert.ok(p1920.pct > p1366.pct && p1920.pct < 100, `1920x1080 fit ${p1920.pct}% should exceed 1366x768 fit ${p1366.pct}%`);
  await page.keyboard.press('Escape');

  // Landscape photo (IMG_0001.jpg, 1600x1200): fits 1920x1080 & 1366x768, percentage toggle.
  await page.click('.photos .tile[aria-label="IMG_0001.jpg"]');
  const l1920 = await checkFit('landscape 1920x1080');
  assert.ok(l1920.pct < 100, `landscape 1600x1200 scales down at 1920x1080, got ${l1920.pct}%`);
  await page.setViewportSize({ width: 1366, height: 768 });
  const l1366 = await checkFit('landscape 1366x768');
  assert.ok(l1366.pct < l1920.pct, `1366x768 fit ${l1366.pct}% < 1920x1080 fit ${l1920.pct}%`);
  await page.click('.viewer .v-zpct');
  const l100 = await readZoom();
  assert.equal(l100.pct, 100);
  assert.ok(Math.abs(l100.width - 1600) <= 2, `100% landscape width should match 1600px, got ${l100.width}`);
  await page.keyboard.press('Escape');

  // Video hides the zoom bar.
  await page.setViewportSize({ width: 1440, height: 2800 });
  await page.click('.photos .tile[aria-label="clip.mp4"]');
  await page.waitForSelector('.viewer video');
  assert.equal(await page.locator('.viewer .v-zoom').count(), 0, 'zoom bar hidden for video');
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

  console.log('- phone: portrait and landscape photos fit, pinch zooms, drag pans');
  const checkPhoneFit = async (name) => {
    await page.tap(`.photos .tile[aria-label="${name}"]`);
    await page.waitForSelector('.viewer img');
    await page.waitForFunction(() => {
      const i = document.querySelector('.viewer img');
      return i && i.complete && i.naturalWidth > 0;
    });
    await page.waitForSelector('.viewer .v-zoom');
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    const m = await page.evaluate(() => {
      const img = document.querySelector('.viewer img');
      const stage = document.querySelector('.viewer .v-stage');
      const bar = document.querySelector('.viewer .v-zoom');
      const ir = img.getBoundingClientRect();
      const sr = stage.getBoundingClientRect();
      const br = bar.getBoundingClientRect();
      return {
        ir: { left: ir.left, right: ir.right, top: ir.top, bottom: ir.bottom, width: ir.width, height: ir.height },
        sr: { left: sr.left, right: sr.right, top: sr.top, bottom: sr.bottom },
        br: { top: br.top, bottom: br.bottom },
        vp: { w: window.innerWidth, h: window.innerHeight },
        pct: parseInt(document.querySelector('.viewer .v-zpct')?.textContent?.trim() ?? '', 10),
      };
    });
    assert.ok(m.ir.left >= m.sr.left - 1 && m.ir.right <= m.sr.right + 1, `phone ${name}: width ${JSON.stringify(m)}`);
    assert.ok(m.ir.top >= m.sr.top - 1 && m.ir.bottom <= m.sr.bottom + 1, `phone ${name}: height ${JSON.stringify(m)}`);
    assert.ok(m.ir.bottom <= m.br.top + 1 && m.br.bottom <= m.vp.h + 1, `phone ${name}: zoom bar ${JSON.stringify(m)}`);
    return m;
  };

  const phonePortrait = await checkPhoneFit('IMG_0002.jpg');
  // Pinch out with two touch pointers.
  await page.evaluate(() => {
    const stage = document.querySelector('.viewer .v-stage');
    const r = stage.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    const emit = (type, id, x, y) =>
      stage.dispatchEvent(new PointerEvent(type, { pointerId: id, pointerType: 'touch', clientX: x, clientY: y, bubbles: true }));
    emit('pointerdown', 1, cx - 30, cy);
    emit('pointerdown', 2, cx + 30, cy);
    emit('pointermove', 1, cx - 75, cy);
    emit('pointermove', 2, cx + 75, cy);
    emit('pointerup', 1, cx - 75, cy);
    emit('pointerup', 2, cx + 75, cy);
  });
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  const pinchedPct = await page.$eval('.viewer .v-zpct', (el) => parseInt(el.textContent.trim(), 10));
  assert.ok(pinchedPct > phonePortrait.pct, `pinch should zoom in: ${pinchedPct}% vs ${phonePortrait.pct}%`);

  // Switch to 100% and drag-to-pan with one touch pointer.
  await page.tap('.viewer .v-zpct'); // back to fit
  await page.waitForFunction(() => !document.querySelector('.viewer .v-stage')?.classList.contains('zoomed'));
  await page.tap('.viewer .v-zpct'); // 100%
  await page.waitForFunction(() => document.querySelector('.viewer .v-zpct')?.textContent?.trim() === '100%');
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  const panned = await page.evaluate(() => {
    const stage = document.querySelector('.viewer .v-stage');
    const before = { x: stage.scrollLeft, y: stage.scrollTop };
    const r = stage.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    const emit = (type, x, y) =>
      stage.dispatchEvent(new PointerEvent(type, { pointerId: 3, pointerType: 'touch', clientX: x, clientY: y, bubbles: true }));
    emit('pointerdown', cx, cy);
    emit('pointermove', cx - 60, cy - 80);
    emit('pointerup', cx - 60, cy - 80);
    return { before, after: { x: stage.scrollLeft, y: stage.scrollTop } };
  });
  assert.ok(
    panned.after.x !== panned.before.x || panned.after.y !== panned.before.y,
    `touch drag should pan: ${JSON.stringify(panned)}`,
  );
  await page.tap('.viewer [aria-label="Close"]');
  await page.waitForSelector('.viewer', { state: 'detached' });

  await checkPhoneFit('IMG_0001.jpg');
  await page.tap('.viewer [aria-label="Close"]');
  await page.waitForSelector('.viewer', { state: 'detached' });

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

// Albums and timeline tour: quick filters (videos, RAW, screenshots,
// panoramas, favorites), month and day select checks, shift-click ranges,
// favorites, Add to album (new and existing), the album grid, an album's
// own timeline, cover, remove, rename, a duplicate name, delete, and a
// reload in between to show albums come back from the server's sealed
// records and pass the state check.
//   node tools/ui/albums.mjs <base-url> <password> <out-dir> <photo-count>
// The vault holds <photo-count> items in Photos (see albums.sh), among them
// one video, one DNG, one screenshot PNG and one panorama, over 3+ months.
import { chromium } from 'playwright-core';
import assert from 'node:assert/strict';
import { copyFileSync, readFileSync } from 'node:fs';

const [base, password, out, countArg, sampleJpeg] = process.argv.slice(2);
const total = Number(countArg);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
const errors = [];
const ctx = await browser.newContext({ colorScheme: 'dark', ignoreHTTPSErrors: true, viewport: { width: 1440, height: 2200 } });
const page = await ctx.newPage();
page.on('console', (m) => m.type() === 'error' && !m.text().includes('401') && errors.push(m.text()));
page.on('pageerror', (e) => errors.push(e.message));

async function unlock() {
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
  await page.waitForSelector('.bar');
}
const tiles = () => page.locator('.photos .tile[data-loaded="1"]');
async function waitTiles(n) {
  await page.waitForFunction((n) => document.querySelectorAll('.photos .tile[data-loaded="1"]').length === n, n, { timeout: 60_000 });
}
const selected = () => page.locator('.photos .tile.sel').count();
async function chip(label) {
  await page.click(`.chips .chip:has-text("${label}")`);
}
const clear = () => page.click('.bar [aria-label="Clear selection"]');

await page.goto(base);
await unlock();
await page.click('.sidebar .item:has-text("Photos")');
console.log('- thumbnails for everything the CLI imported');
await page.waitForFunction((n) => [...document.querySelectorAll('.photos .tile img')].filter((i) => i.complete && i.naturalWidth > 0).length === n, total, { timeout: 120_000 });
const navItems = await page.$$eval('.sidebar .item span', (t) => t.map((x) => x.textContent.trim()));
assert.ok(navItems.includes('Photos') && navItems.includes('Albums'), `rail has Photos and Albums: ${navItems}`);
const days = await page.locator('.photos .month.day').count();
const months = (await page.locator('.photos .month').count()) - days;
console.log(`  ${total} items, ${months} months, ${days} days`);
assert.ok(months >= 3 && days > months, 'month headers with day headers under them');
await page.screenshot({ path: `${out}/albums-01-timeline.png` });

console.log('- quick filters');
for (const [label, n] of [['Videos', 1], ['RAW', 1], ['Screenshots', 1], ['Panoramas', 1]]) {
  await chip(label);
  await waitTiles(n);
}
await chip('Favorites');
await page.waitForSelector('.photos .empty:has-text("Nothing here")');
await chip('All');
await waitTiles(total);

console.log('- the month check selects the whole month, again clears it');
const firstMonth = page.locator('.photos .month:not(.day)').first();
const monthCount = Number((await firstMonth.locator('.mcount').textContent()).match(/\d+/)[0]);
await firstMonth.locator('.hcheck').click();
await page.waitForFunction((n) => document.querySelectorAll('.photos .tile.sel').length === n, monthCount);
assert.equal(await firstMonth.locator('.hcheck').getAttribute('aria-checked'), 'true');
await page.screenshot({ path: `${out}/albums-02-month-selected.png` });
await firstMonth.locator('.hcheck').click();
await page.waitForFunction(() => document.querySelectorAll('.photos .tile.sel').length === 0);

console.log('- a day check selects that day only; the month shows mixed');
const multiDay = await page.evaluate(() => {
  // A month with more than one day.
  const heads = [...document.querySelectorAll('.photos .month')];
  for (let i = 0; i < heads.length; i++) {
    if (heads[i].classList.contains('day')) continue;
    let n = 0;
    for (let j = i + 1; j < heads.length && heads[j].classList.contains('day'); j++) n++;
    if (n > 1) return i;
  }
  return -1;
});
assert.ok(multiDay >= 0, 'a month with two days');
const dayHead = page.locator('.photos .month').nth(multiDay + 1);
const dayCount = Number((await dayHead.locator('.mcount').textContent()).match(/\d+/)[0]);
await dayHead.hover();
await dayHead.locator('.hcheck').click();
await page.waitForFunction((n) => document.querySelectorAll('.photos .tile.sel').length === n, dayCount);
assert.equal(await page.locator('.photos .month').nth(multiDay).locator('.hcheck').getAttribute('aria-checked'), 'mixed');
await clear();

console.log('- shift-click selects the range, across months');
await tiles().nth(0).locator('.check').click();
await tiles().nth(4).click({ modifiers: ['Shift'] });
await page.waitForFunction(() => document.querySelectorAll('.photos .tile.sel').length === 5);
const rangeIds = await page.$$eval('.photos .tile.sel', (t) => t.length);
assert.equal(rangeIds, 5);
await page.screenshot({ path: `${out}/albums-03-range.png` });

console.log('- favorites: the heart marks them, the filter finds them');
await page.click('.bar [aria-label="Add to favorites"]');
await page.waitForSelector('.toast:has-text("to favorites")');
await page.waitForFunction(() => document.querySelectorAll('.photos .tile .fav.on').length === 5);
assert.equal(await page.locator('.bar [aria-label="Remove from favorites"]').count(), 1, 'the heart shows they are favorites');

console.log('- Add to album: a new album with the selection');
await page.click('.bar [aria-label="Add to album"]');
await page.fill('.modal input.field', 'Yaz 2024');
await page.screenshot({ path: `${out}/albums-04-picker.png` });
await page.click('.modal button:has-text("New album")');
await page.waitForSelector('.toast:has-text("Added 5 items to Yaz 2024")');
assert.equal(await selected(), 0, 'selection cleared');

console.log('- Add to album again: an existing album, one already in it');
await tiles().nth(4).locator('.check').click();
await tiles().nth(5).click({ modifiers: ['Shift'] });
await page.click('.bar [aria-label="Add to album"]');
await page.click('.modal .row:has-text("Yaz 2024")');
await page.waitForSelector('.toast:has-text("Added 1 item to Yaz 2024")');

console.log('- reload: albums and favorites come back from the sealed records');
await page.reload();
await page.waitForSelector('.bar');
if (await page.locator('input[type=password]').count()) await unlock();
await page.click('.sidebar .item:has-text("Albums")');
await page.waitForSelector('.albums .card');
assert.equal(await page.locator('.albums .card').count(), 1);
assert.match(await page.locator('.albums .card .sub').textContent(), /^6 items/);
await page.waitForFunction(() => document.querySelector('.albums .card img')?.complete);
await page.screenshot({ path: `${out}/albums-05-grid.png` });

console.log('- the album: its own timeline, filters work in it');
await page.click('.albums .card .name');
await page.waitForSelector('.crumb.current:has-text("Yaz 2024")');
await waitTiles(6);
await chip('Favorites');
await waitTiles(5);
await chip('All');
await waitTiles(6);
await page.screenshot({ path: `${out}/albums-06-album.png` });

console.log('- cover: one photo, then back to automatic');
const last = tiles().nth(5);
const coverId = await page.evaluate(() => {
  const t = [...document.querySelectorAll('.photos .tile[data-loaded="1"]')][5];
  return t.querySelector('img').getAttribute('src').split('/').pop();
});
await last.locator('.check').click();
await page.click('.bar [aria-label="Use as album cover"]');
await page.waitForSelector('.toast:has-text("Album cover changed")');
await page.waitForSelector('.bar [aria-label="Use the newest photo as cover"]');

console.log('- remove from album: the photo stays in Photos');
await tiles().nth(0).locator('.check').click();
await page.click('.bar [aria-label="Remove from album"]');
await page.waitForSelector('.toast:has-text("Removed 1 item from Yaz 2024")');
await waitTiles(5);

console.log('- rename, and a duplicate name is refused');
await page.click('.bar [aria-label="Rename album"]');
await page.fill('.modal input.field', 'Summer');
await page.click('.modal button:has-text("Save")');
await page.waitForSelector('.crumb.current:has-text("Summer")');
await page.click('.crumb:has-text("Albums")');
await page.waitForSelector('.albums .card:has-text("Summer")');
const cover = await page.$eval('.albums .card img', (i) => i.getAttribute('src').split('/').pop());
assert.equal(cover, coverId, 'the chosen cover shows on the card');
await page.click('.bar button:has-text("New album")');
await page.fill('.modal input.field', 'Summer');
await page.click('.modal button:has-text("Create")');
await page.waitForSelector('.modal .error:has-text("already exists")');
await page.fill('.modal input.field', 'Empty one');
await page.click('.modal button:has-text("Create")');
await page.waitForSelector('.crumb.current:has-text("Empty one")');
await page.waitForSelector('.photos .empty:has-text("This album is empty")');
await page.screenshot({ path: `${out}/albums-07-empty-album.png` });

console.log('- drop into an open album: overlay names the album, non-media skipped, JPEG added');
const jpeg = [...readFileSync(sampleJpeg)];
await page.evaluate(
  ({ jpeg }) => {
    const dt = new DataTransfer();
    dt.items.add(new File(['%PDF-1.4'], 'notes.pdf', { type: 'application/pdf' }));
    dt.items.add(new File([new Uint8Array(jpeg)], 'ALBUM_DROP.jpg', { type: 'image/jpeg' }));
    const main = document.querySelector('.main');
    main.dispatchEvent(new DragEvent('dragenter', { dataTransfer: dt, bubbles: true, cancelable: true }));
  },
  { jpeg },
);
await page.waitForSelector('.drop-overlay:has-text("Empty one")');
await page.evaluate(
  ({ jpeg }) => {
    const dt = new DataTransfer();
    dt.items.add(new File(['%PDF-1.4'], 'notes.pdf', { type: 'application/pdf' }));
    dt.items.add(new File([new Uint8Array(jpeg)], 'ALBUM_DROP.jpg', { type: 'image/jpeg' }));
    const main = document.querySelector('.main');
    for (const type of ['dragover', 'drop']) main.dispatchEvent(new DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
  },
  { jpeg },
);
await page.waitForSelector('.toast.error:has-text("Skipped notes.pdf")');
await waitTiles(1);
await page.waitForSelector('.crumb-meta:has-text("1 item")');

console.log('- + button in an open album uploads into the album');
const plusFile = `${out}/ALBUM_PLUS.jpg`;
copyFileSync(sampleJpeg, plusFile);
await page.setViewportSize({ width: 390, height: 844 });
await page.waitForSelector('.fab');
const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click('.fab')]);
await chooser.setFiles([plusFile]);
await waitTiles(2);
await page.setViewportSize({ width: 1440, height: 2200 });
await page.waitForSelector('.crumb-meta:has-text("2 items")');

console.log('- conflict answered with Replace adds the replacing file to the album');
await page.evaluate(
  ({ jpeg }) => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(jpeg)], 'IMG_0001.jpg', { type: 'image/jpeg' }));
    const main = document.querySelector('.main');
    for (const type of ['dragenter', 'dragover', 'drop']) main.dispatchEvent(new DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
  },
  { jpeg },
);
await page.waitForSelector('.modal:has-text("This name is taken")');
await page.click('.modal button:has-text("Replace")');
await waitTiles(3);
await page.waitForSelector('.crumb-meta:has-text("3 items")');

console.log('- delete albums: photos stay');
await page.click('.bar [aria-label="Delete album"]');
await page.click('.modal button:has-text("Delete album")');
await page.waitForSelector('.albums .card:has-text("Summer")');
await page.click('.albums .card:has-text("Summer") [aria-label="Album options"]');
await page.click('.menu button:has-text("Delete album"), [role=menu] button:has-text("Delete album")');
await page.click('.modal button:has-text("Delete album")');
await page.waitForSelector('.albums-wrap .empty:has-text("No albums yet")');
await page.click('.sidebar .item:has-text("Photos")');
await waitTiles(total + 2);
await chip('Favorites');
await waitTiles(5);
await chip('All');

console.log('- phone width: chips scroll, tabs fit');
await page.setViewportSize({ width: 390, height: 844 });
await page.waitForTimeout(300);
const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
assert.equal(overflow, false, 'no horizontal page scroll');
await page.screenshot({ path: `${out}/albums-08-phone.png` });

await browser.close();
assert.deepEqual(errors, [], errors.join('\n'));
console.log('albums tour: ok');

// Photo timeline at scale: time to first thumbnails, frame timing while
// scrolling, and a scrubber jump.
//   node tools/ui/photos_scroll.mjs <base-url> <password> <out.png>
// HEADED=1 opens a real window (GPU raster, frames paced by the display);
// headless Chromium paints in software on the CPU.
// SELECTING=1 selects a photo first, so every tile shows its check circle.
import { chromium } from 'playwright-core';

const [base, password, png] = process.argv.slice(2);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', headless: !process.env.HEADED, args: ['--ignore-certificate-errors'] });
const page = await (await browser.newContext({ colorScheme: 'dark', viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true })).newPage();
await page.goto(base);
await page.fill('input[type=password]', password);
await page.click('button.unlock');
await page.waitForSelector('.bar');

const t0 = Date.now();
await page.goto(`${base}/photos`);
await page.waitForSelector('.photos .tile');
const firstTiles = Date.now() - t0;
await page.waitForFunction(() => {
  const imgs = [...document.querySelectorAll('.photos .tile img')];
  return imgs.length > 20 && imgs.filter((i) => i.complete && i.naturalWidth > 0).length > 20;
}, null, { timeout: 30_000 });
const firstThumbs = Date.now() - t0;
if (process.env.SELECTING) {
  await page.locator('.photos .tile').first().hover();
  await page.locator('.photos .tile .check').first().click();
  await page.waitForSelector('.photos .tile.selecting');
}
const sections = await page.$$eval('.photos .month', (m) => m.length);
const scrollHeight = await page.$eval('.photos .scroller', (s) => s.scrollHeight);

async function fling(px, ms) {
  return page.evaluate(
    async ([px, ms]) => {
      const s = document.querySelector('.photos .scroller');
      const deltas = [];
      let last = performance.now();
      const end = last + ms;
      await new Promise((resolve) => {
        const tick = (now) => {
          deltas.push(now - last);
          last = now;
          s.scrollTop += px;
          if (s.scrollTop + s.clientHeight >= s.scrollHeight - 2) s.scrollTop = 0;
          if (now < end) requestAnimationFrame(tick);
          else resolve();
        };
        requestAnimationFrame(tick);
      });
      return deltas.slice(1);
    },
    [px, ms],
  );
}

function stats(frames) {
  frames.sort((a, b) => a - b);
  const avg = frames.reduce((a, b) => a + b, 0) / frames.length;
  return {
    fps: +(1000 / avg).toFixed(1),
    p95: +frames[Math.floor(frames.length * 0.95)].toFixed(1),
    p99: +frames[Math.floor(frames.length * 0.99)].toFixed(1),
    over33: frames.filter((f) => f > 33.4).length,
    frames: frames.length,
  };
}

const wheel = stats(await fling(120, 5000));
const fast = stats(await fling(1500, 5000));

// Scrubber: jump to the middle, time until thumbnails show there.
const box = await page.locator('.photos .scrubber').boundingBox();
const tj = Date.now();
await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
await page.waitForFunction(() => {
  const s = document.querySelector('.photos .scroller');
  const visible = [...document.querySelectorAll('.photos .tile')].filter((t) => {
    const y = new DOMMatrix(getComputedStyle(t).transform).m42;
    return y >= s.scrollTop && y < s.scrollTop + s.clientHeight;
  });
  return visible.length > 10 && visible.every((t) => {
    const img = t.querySelector('img');
    return img && img.complete && img.naturalWidth > 0;
  });
}, null, { timeout: 30_000 });
const jumpMs = Date.now() - tj;
await page.screenshot({ path: png });
const refresh = await page.evaluate(() => new Promise((r) => { let n = 0; const t0 = performance.now(); const f = () => (++n < 120 ? requestAnimationFrame(f) : r(+(120000 / (performance.now() - t0)).toFixed(1))); requestAnimationFrame(f); }));
console.log(JSON.stringify({ idleFps: refresh, firstTilesMs: firstTiles, firstThumbsMs: firstThumbs, months: sections, scrollHeightPx: scrollHeight, wheel120: wheel, fling1500: fast, scrubberJumpToThumbsMs: jumpMs }));
await browser.close();

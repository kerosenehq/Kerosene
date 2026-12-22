// Video dates: MP4 files store UTC, Photos shows local time. A video from a
// Google Takeout keeps the date of its sidecar after this browser made its
// thumbnail, and an uploaded one gets its own time in the browser's time
// zone. See video_time.sh for the files; TZ must be Europe/Istanbul.
//   TZ=Europe/Istanbul node tools/ui/video_time.mjs <base-url> <password> <upload.mp4>
import { chromium } from 'playwright-core';
import assert from 'node:assert/strict';

const [base, password, upload] = process.argv.slice(2);
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser', args: ['--ignore-certificate-errors'] });
// Tall enough that the timeline (virtualized) renders every month at once.
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US', viewport: { width: 1440, height: 2000 } });
const page = await ctx.newPage();
await page.goto(base);
await page.fill('input[type=password]', password);
await page.click('button.unlock');
await page.waitForSelector('.bar');
assert.equal(await page.evaluate(() => new Date(0).getTimezoneOffset()), -120, 'the browser runs in Istanbul');

const thumbs = (n) =>
  page.waitForFunction(
    (n) => {
      const imgs = [...document.querySelectorAll('.photos .tile img')];
      return imgs.length === n && imgs.every((i) => i.complete && i.naturalWidth > 0);
    },
    n,
    { timeout: 60_000 },
  );
/** The timeline as "July 2024: 21", newest first. */
const days = () =>
  page.evaluate(() => {
    const out = [];
    let month = '';
    for (const h of document.querySelectorAll('.photos .month')) {
      const label = h.querySelector('.mname').textContent;
      if (h.classList.contains('day')) out.push(`${month}: ${label.match(/\d+/)[0]}`);
      else month = label;
    }
    return out;
  });

console.log('- imported videos keep the dates of their Takeout sidecars');
await page.click('.sidebar .item:has-text("Photos")');
await thumbs(2);
assert.deepEqual(await days(), ['July 2024: 21', 'March 2023: 11']);

console.log("- an uploaded video gets its own time in the browser's time zone");
const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click('.bar [aria-label="Upload files"]')]);
await chooser.setFiles([upload]);
await thumbs(3);
assert.deepEqual(await days(), ['July 2024: 21', 'March 2023: 11', 'January 2022: 16']);

await browser.close();
console.log('video dates: OK');

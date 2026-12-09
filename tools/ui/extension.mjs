// A Chromium context with Kerosene Verify loaded and `origin` protected.
//   EXTENSION=<dir> (tools/build_extension.sh OUT -> OUT/chromium)
import { chromium } from 'playwright-core';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export async function withExtension(dir, origin, options = {}) {
  const profile = mkdtempSync(join(tmpdir(), 'kerosene-verify-'));
  const ctx = await chromium.launchPersistentContext(profile, {
    executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
    headless: true,
    args: ['--ignore-certificate-errors', `--disable-extensions-except=${dir}`, `--load-extension=${dir}`],
    ignoreHTTPSErrors: true,
    ...options,
  });
  const sw = ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')) ?? (await ctx.waitForEvent('serviceworker'));
  await sw.evaluate((o) => globalThis.kerosene.protect(o), origin);
  const id = new URL(sw.url()).host;
  /** Runs `fn` in an extension page: works whether or not the extension's
   * service worker is the one this context first saw. */
  const inExtension = async (fn, arg) => {
    const page = await ctx.newPage();
    try {
      await page.goto(`chrome-extension://${id}/blocked.html`);
      return await page.evaluate(fn, arg);
    } finally {
      await page.close();
    }
  };
  const log = () => inExtension(async () => (await chrome.storage.session.get('log')).log ?? []);
  const versions = () => inExtension(async () => (await chrome.storage.local.get('versions')).versions ?? {});
  const close = async () => {
    await ctx.close();
    rmSync(profile, { recursive: true, force: true });
  };
  return { ctx, sw, id, close, log, versions };
}

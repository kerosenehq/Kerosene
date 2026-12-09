// Headless Chromium E2E test for Optional Hardware Second Factor (WebAuthn PRF).
//   node tools/ui/webauthn_2fa.mjs <server-url> <password> <out-dir>
//
// Uses Chrome DevTools Protocol's Virtual WebAuthn Authenticator with `hasPrf: true`
// against a real `kerosene serve` instance on https://localhost:<port>:
//   1. Unlock with password only, create a marker folder.
//   2. Enable Hardware 2FA via Settings -> Hardware 2FA.
//   3. Verify /api/status advertises `hw_factor` (32-byte prf_salt, cred_id, rp_id).
//   4. Lock and verify the Unlock screen displays the hardware-key-required badge.
//   5. Unlock with password + virtual PRF authenticator -> marker folder visible.
//   6. Change password while 2FA is active -> verify 2FA stays enabled after lock,
//      and unlock with the new password + virtual PRF authenticator succeeds.
//   7. Disable Hardware 2FA -> verify /api/status has `hw_factor: null`.
//   8. Remove the virtual authenticator, lock, and verify password-only unlock
//      succeeds with the new password and marker folder intact.

import { chromium } from 'playwright-core';
import { mkdirSync } from 'node:fs';
import assert from 'node:assert/strict';

const [server, initialPassword, out, initialRecoveryArg] = process.argv.slice(2);
if (!server || !initialPassword || !out) {
  console.error('usage: node tools/ui/webauthn_2fa.mjs <server-url> <password> <out-dir> [initial-recovery-phrase]');
  process.exit(2);
}
mkdirSync(out, { recursive: true });

// WebAuthn requires a domain name (localhost), never a raw IP literal (127.0.0.1).
const u = new URL(server);
if (u.hostname === '127.0.0.1' || u.hostname === '[::1]') u.hostname = 'localhost';
const base = u.toString().replace(/\/$/, '');

const step = (s) => console.log(`- ${s}`);

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
  args: ['--ignore-certificate-errors'],
});
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));

const cdp = await ctx.newCDPSession(page);
await cdp.send('WebAuthn.enable');
const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: {
    protocol: 'ctap2',
    transport: 'internal',
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
    hasPrf: true,
  },
});

async function getStatus() {
  return await page.evaluate(async () => {
    const r = await fetch('/api/status', { cache: 'no-store' });
    return await r.json();
  });
}

async function unlockOk(pw) {
  await page.fill('input[type=password]', pw);
  await page.click('button.unlock');
  await page.waitForSelector('.bar', { timeout: 60_000 }).catch(async (e) => {
    await page.screenshot({ path: `${out}/hw2fa-unlock-failed.png` }).catch(() => {});
    const detail = await page.getAttribute('.error[title]', 'title', { timeout: 1000 }).catch(() => 'none');
    const txt = (await page.locator('.error').allInnerTexts().catch(() => [])).join(' | ');
    console.error(`unlock failed: ${txt} (detail: ${detail})`);
    throw e;
  });
}

async function lock() {
  await page.click('button.lock-btn');
  await page.waitForSelector('input[type=password]', { timeout: 30_000 });
}

async function waitDialogClosed(label) {
  await page.waitForSelector('[role="dialog"]', { state: 'detached', timeout: 60_000 }).catch(async (e) => {
    const errText = (await page.locator('[role="dialog"] .error').allInnerTexts().catch(() => [])).join(' | ');
    const warnText = (await page.locator('[role="dialog"] .warn').allInnerTexts().catch(() => [])).join(' | ');
    console.error(`${label}: dialog stayed open; error="${errText}" warn="${warnText}"`);
    throw e;
  });
}

try {
  step(`open ${base} and unlock with initial password`);
  await page.goto(base);
  const s0 = await getStatus();
  assert.equal(s0.hw_factor, null, 'initial vault should not have hw_factor');
  await unlockOk(initialPassword);

  step('create marker folder');
  await page.click('.add-btn');
  await page.click('[role=menuitem]:has-text("New folder")');
  await page.keyboard.type('hw2fa-check');
  await page.keyboard.press('Enter');
  await page.locator('.row', { hasText: 'hw2fa-check' }).first().waitFor({ timeout: 30_000 });

  step('enable Hardware 2FA via Settings -> Hardware 2FA');
  await page.click('[aria-label="Settings"]');
  await page.click('.menu-pop button:has-text("Hardware 2FA")');
  await page.waitForSelector('form input[type=password]', { timeout: 15_000 });
  await page.fill('form input[type=password]', initialPassword);
  await page.click('button:has-text("Enable hardware 2FA")');
  await waitDialogClosed('enable hw2fa');

  const s1 = await getStatus();
  assert.ok(s1.hw_factor, 'status should advertise hw_factor after enabling');
  assert.equal(Buffer.from(s1.hw_factor.prf_salt, 'base64').length, 32, 'prf_salt must be 32 bytes');
  assert.ok(Buffer.from(s1.hw_factor.cred_id, 'base64').length > 0, 'cred_id must be non-empty');
  assert.equal(s1.hw_factor.rp_id, 'localhost', 'rp_id should match localhost');

  step('lock and verify hardware-key badge on unlock screen');
  await lock();
  await page.waitForSelector('.hw-badge', { timeout: 15_000 });
  const badgeText = await page.locator('.hw-badge').innerText();
  assert.ok(badgeText.includes('Hardware security key required'), `unexpected badge: ${badgeText}`);

  step('unlock with password + virtual WebAuthn PRF authenticator');
  await unlockOk(initialPassword);
  await page.locator('.row', { hasText: 'hw2fa-check' }).first().waitFor({ timeout: 30_000 });

  step('change password while Hardware 2FA is active (must preserve 2FA)');
  const newPassword = `${initialPassword}-rotated-2fa`;
  await page.click('[aria-label="Settings"]');
  await page.click('.menu-pop button:has-text("Change password")');
  await page.waitForSelector('input[autocomplete="current-password"]', { timeout: 15_000 });
  await page.fill('input[autocomplete="current-password"]', initialPassword);
  const newInputs = page.locator('input[autocomplete="new-password"]');
  await newInputs.nth(0).fill(newPassword);
  await newInputs.nth(1).fill(newPassword);
  // If weak-password checkbox appears (unlikely for a long test password), accept it.
  const keepWeak = page.locator('label.check input[type=checkbox]');
  if (await keepWeak.isVisible().catch(() => false)) {
    await keepWeak.check();
  }
  await page.click('form button[type=submit]');
  await waitDialogClosed('change password with hw2fa');

  const s2 = await getStatus();
  assert.ok(s2.hw_factor, 'hw_factor must still be present after password change');
  assert.equal(s2.hw_factor.cred_id, s1.hw_factor.cred_id, 'cred_id should be preserved across password change');

  step('lock and unlock with rotated password + virtual WebAuthn PRF');
  await lock();
  await page.waitForSelector('.hw-badge', { timeout: 15_000 });
  await unlockOk(newPassword);
  await page.locator('.row', { hasText: 'hw2fa-check' }).first().waitFor({ timeout: 30_000 });

  step('rotate recovery phrase while Hardware 2FA is active, lock, and unlock via recovery (old refused, new works)');
  const rotateRecovery2fa = async (pw) => {
    await page.click('[aria-label="Settings"]');
    await page.click('.menu-pop button:has-text("New recovery phrase")');
    await page.waitForSelector('[role="dialog"] input[autocomplete="current-password"]', { timeout: 15_000 });
    await page.fill('[role="dialog"] input[autocomplete="current-password"]', pw);
    await page.click('[role="dialog"] button[type=submit]');
    await page.waitForSelector('[role="dialog"] ol.word-grid li.word-cell', { timeout: 60_000 });
    const words = await page.locator('[role="dialog"] ol.word-grid li.word-cell .word-val').allInnerTexts();
    assert.equal(words.length, 24, `expected 24 recovery words, got ${words.length}`);
    assert.equal(await page.locator('[role="dialog"] button:has-text("Copy")').count(), 0, 'no copy button');
    await page.click('[role="dialog"] button:has-text("I wrote them down")');
    const checks = page.locator('[role="dialog"] input[data-check-word]');
    assert.equal(await checks.count(), 3, 'expected 3 confirmation words');
    for (let i = 0; i < 3; i++) {
      const idx = Number(await checks.nth(i).getAttribute('data-check-word')) - 1;
      await checks.nth(i).fill(words[idx]);
    }
    await page.click('[role="dialog"] button[type=submit]');
    await waitDialogClosed('rotate recovery with hw2fa');
    return words.join(' ');
  };
  const oldRec = initialRecoveryArg || (await rotateRecovery2fa(newPassword));
  const newRec = await rotateRecovery2fa(newPassword);
  assert.notEqual(newRec, oldRec, 'new recovery phrase must differ from old');
  const s2b = await getStatus();
  assert.ok(s2b.hw_factor, 'hw_factor must stay active after recovery rotation');

  await lock();
  await page.click('button.link:has-text("Recovery phrase")');
  await page.waitForSelector('textarea', { timeout: 15_000 });
  await page.fill('textarea', oldRec);
  await page.click('button.unlock');
  await page.waitForSelector('.unlock-status.error', { timeout: 30_000 });
  await page.waitForTimeout(1200);
  await page.fill('textarea', newRec);
  await page.click('button.unlock');
  await page.waitForSelector('.bar', { timeout: 60_000 });
  await page.locator('.row', { hasText: 'hw2fa-check' }).first().waitFor({ timeout: 30_000 });

  step('disable Hardware 2FA via Settings -> Hardware 2FA');
  await page.click('[aria-label="Settings"]');
  await page.click('.menu-pop button:has-text("Hardware 2FA")');
  await page.waitForSelector('button:has-text("Disable hardware 2FA")', { timeout: 15_000 });
  await page.fill('form input[type=password]', newPassword);
  await page.click('button:has-text("Disable hardware 2FA")');
  await waitDialogClosed('disable hw2fa');

  const s3 = await getStatus();
  assert.equal(s3.hw_factor, null, 'hw_factor should be null after disabling');

  step('remove virtual authenticator, lock, and verify password-only unlock succeeds');
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await lock();
  assert.equal(await page.locator('.hw-badge').count(), 0, 'hw-badge should be gone after disabling');
  await unlockOk(newPassword);
  await page.locator('.row', { hasText: 'hw2fa-check' }).first().waitFor({ timeout: 30_000 });

  assert.deepEqual(errors, [], `unexpected page errors: ${errors.join('; ')}`);
  console.log('PASS: WebAuthn PRF Hardware 2FA E2E verified');
} finally {
  await browser.close();
}

// Browser vault setup end-to-end test in headless Chromium:
//   node tools/ui/browser_setup.mjs <kerosene-bin> <work-dir> <password>
//
// 1. Starts `kerosene serve` on an empty data dir (setup mode).
// 2. Checks `/api/status` reports `setup: true`, `DATA/setup-code` exists (0600),
//    and the server log never prints the setup code.
// 3. Runs `kerosene setup-code` to obtain the code and `/setup#fp=...&code=...` link.
// 4. Opens `/setup#fp=...&code=...` in Chromium: verifies CA match, verifies `#code=`
//    is scrubbed from the URL bar, clicks "Open Kerosene" -> `/`.
// 5. On `/`: verifies `#code=` is scrubbed, tests a wrong code (401), then submits
//    the real code, sets a password, creates the vault, confirms 3 of the 24 recovery
//    words (after checking wrong-word rejection), and enters the Drive.
// 6. Verifies `DATA/setup-code` was deleted and `POST /api/setup/check` returns 404.
// 7. Uploads a file, locks, unlocks with the password, verifies the file persists.
// 8. Stops the server and runs CLI `kerosene verify` on the browser-made vault
//    (Tree::load unchanged).
import { chromium } from 'playwright-core';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import https from 'node:https';
import assert from 'node:assert/strict';

const [bin, work, password] = process.argv.slice(2);
assert.ok(bin && work && password, 'usage: node tools/ui/browser_setup.mjs <bin> <work-dir> <password>');
rmSync(work, { recursive: true, force: true });
const out = `${work}/shots`;
const dataDir = `${work}/vault`;
const stateDir = `${work}/seen`;
const sampleFile = `${work}/browser-setup-hello.txt`;
mkdirSync(out, { recursive: true });
writeFileSync(sampleFile, 'hello from a browser-created Kerosene vault\n');

const step = (s) => console.log(`- ${s}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const port = Number(process.env.KEROSENE_SETUP_PORT || 18499);
const listenAddr = process.env.KEROSENE_SETUP_LISTEN || `127.0.0.1:${port}`;
const base = process.env.KEROSENE_SETUP_BASE || `https://localhost:${port}`;
let serverLogs = '';
let child = null;

function probe(url) {
  return new Promise((resolve) => {
    const req = https.get(`${url}/api/status`, { rejectUnauthorized: false }, (r) => {
      let body = '';
      r.on('data', (d) => (body += d));
      r.on('end', () => {
        try {
          resolve(r.statusCode === 200 ? JSON.parse(body) : null);
        } catch {
          resolve(null);
        }
      });
    });
    req.on('error', () => resolve(null));
  });
}

async function stopServer() {
  if (!child || child.exitCode !== null) return;
  child.kill('SIGTERM');
  for (let i = 0; i < 50 && child.exitCode === null; i++) await sleep(100);
  if (child.exitCode === null) child.kill('SIGKILL');
}

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
  args: ['--ignore-certificate-errors'],
});
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => {
  if (m.type() === 'error') console.error('[browser console.error]', m.text());
});

try {
  step(`start kerosene serve on an empty data directory (setup mode, listen ${listenAddr}, base ${base})`);
  child = spawn(bin, ['--data', dataDir, '--allow-unlocked-memory', 'serve', '--listen', listenAddr], {
    stdio: 'pipe',
  });
  child.stderr.on('data', (d) => (serverLogs += d.toString()));
  child.stdout.on('data', (d) => (serverLogs += d.toString()));

  let status = null;
  for (let i = 0; i < 100; i++) {
    status = await probe(base);
    if (status) break;
    if (child.exitCode !== null) throw new Error(`server exited early (${child.exitCode}):\n${serverLogs}`);
    await sleep(100);
  }
  assert.ok(status, `server did not start:\n${serverLogs}`);
  assert.equal(status.setup, true, `expected setup: true, got ${JSON.stringify(status)}`);
  assert.equal(status.unlocked, false);

  const codePath = `${dataDir}/setup-code`;
  assert.ok(existsSync(codePath), 'DATA/setup-code should exist');
  assert.equal(statSync(codePath).mode & 0o777, 0o600, 'DATA/setup-code must be 0600');

  step('read setup code and link via `kerosene setup-code`');
  const sc = spawnSync(
    bin,
    ['--data', dataDir, '--allow-unlocked-memory', 'setup-code', '--url', base],
    { encoding: 'utf8' },
  );
  assert.equal(sc.status, 0, `setup-code failed:\n${sc.stdout}\n${sc.stderr}`);
  const codeMatch = sc.stdout.match(/^Setup code:\s+([A-Z2-7-]+)$/m);
  assert.ok(codeMatch, `could not parse setup code from:\n${sc.stdout}`);
  const setupCode = codeMatch[1];
  const linkMatch = sc.stdout.match(/^\s+(https:\/\/\S+\/setup#fp=[0-9a-f]+&code=[A-Z2-7-]+)$/m);
  assert.ok(linkMatch, `could not parse setup link from:\n${sc.stdout}`);
  const setupLink = linkMatch[1];

  assert.ok(!serverLogs.includes(setupCode), 'setup code MUST NOT appear in server logs');
  assert.ok(serverLogs.includes('setup mode:'), 'server logs should mention setup mode');

  step('open /setup#fp=...&code=... and verify CA match + hash scrubbing');
  await page.goto(setupLink);
  await page.locator('.check.match').waitFor({ timeout: 15_000 });
  const hashOnSetup = await page.evaluate(() => location.hash);
  assert.ok(!hashOnSetup.includes('code='), `expected #code= scrubbed on /setup, got ${hashOnSetup}`);
  await page.screenshot({ path: `${out}/01-device-setup.png` });

  step('follow Open Kerosene link to browser vault setup');
  await page.locator('.open-row a.btn').click();
  await page.locator('[data-testid="setup-code-input"]').waitFor({ timeout: 15_000 });
  await page.locator('.check.match').waitFor({ timeout: 15_000 });
  const hashOnRoot = await page.evaluate(() => location.hash);
  assert.equal(hashOnRoot, '', `expected location.hash scrubbed on /, got ${hashOnRoot}`);
  const prefilled = await page.inputValue('[data-testid="setup-code-input"]');
  assert.equal(prefilled, setupCode, 'setup code should be prefilled from link');
  await page.screenshot({ path: `${out}/02-browser-setup-code.png` });

  step('reject wrong setup code, then accept real setup code');
  await page.fill('[data-testid="setup-code-input"]', 'AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA');
  await page.click('[data-testid="setup-code-submit"]');
  await page.locator('.error', { hasText: 'Wrong setup code' }).waitFor({ timeout: 15_000 });

  await page.fill('[data-testid="setup-code-input"]', setupCode);
  await page.click('[data-testid="setup-code-submit"]');
  await page.locator('[data-testid="setup-password"]').waitFor({ timeout: 15_000 });
  await page.screenshot({ path: `${out}/03-browser-setup-password.png` });

  step('enter password and create vault (full 256 MiB Argon2id in WASM)');
  await page.fill('[data-testid="setup-password"]', password);
  await page.fill('[data-testid="setup-password-repeat"]', password);
  // Weak-password checkbox may appear if password is short; accept if shown.
  const keepWeak = page.locator('[data-testid="setup-keep-weak"]');
  if (await keepWeak.isVisible().catch(() => false)) {
    await keepWeak.check();
  }
  await page.click('[data-testid="setup-create-submit"]');

  await Promise.race([
    page.locator('[data-word-index="24"]').waitFor({ timeout: 120_000 }),
    page.locator('.error').waitFor({ timeout: 120_000 }).then(async () => {
      const txt = await page.locator('.error').allInnerTexts();
      throw new Error(`browser setup showed error: ${txt.join(' | ')}`);
    }),
  ]).catch(async (e) => {
    const errs = await page.locator('.error').allInnerTexts().catch(() => []);
    const statusTxt = await page.locator('[role="status"]').allInnerTexts().catch(() => []);
    const btnDisabled = await page.locator('[data-testid="setup-create-submit"]').isDisabled().catch(() => null);
    console.error('setup failed; .error =', errs, 'status =', statusTxt, 'btnDisabled =', btnDisabled, 'pageerrors =', errors);
    throw e;
  });
  await page.screenshot({ path: `${out}/04-browser-setup-recovery.png` });

  const words = [];
  for (let i = 1; i <= 24; i++) {
    const w = (await page.locator(`[data-word-index="${i}"] .word-val`).innerText()).trim();
    assert.ok(w.length > 0, `word #${i} should not be empty`);
    words.push(w);
  }

  step('verify DATA/setup-code deleted and /api/setup/check now returns 404');
  assert.ok(!existsSync(codePath), 'DATA/setup-code must be deleted after setup');
  const checkAfter = await page.evaluate(async () => {
    const r = await fetch('/api/setup/check', {
      method: 'POST',
      headers: { 'X-Kerosene': '1', 'Content-Type': 'application/octet-stream' },
      body: new Uint8Array(16),
    });
    return r.status;
  });
  assert.equal(checkAfter, 404, `expected /api/setup/check -> 404 after setup, got ${checkAfter}`);

  step('verify 3-word recovery confirmation (reject wrong word, then accept right words)');
  await page.click('[data-testid="setup-recovery-written"]');
  const inputs = page.locator('input[data-check-word]');
  assert.equal(await inputs.count(), 3, 'must ask for 3 recovery words');
  // Deliberately enter wrong words first.
  for (let i = 0; i < 3; i++) await inputs.nth(i).fill('notaword');
  await page.click('[data-testid="setup-recovery-confirm"]');
  await page.locator('.error', { hasText: 'did not match' }).waitFor({ timeout: 15_000 });

  // Now enter the real 3 words.
  await page.click('[data-testid="setup-recovery-written"]');
  for (let i = 0; i < 3; i++) {
    const inp = inputs.nth(i);
    const idx = Number(await inp.getAttribute('data-check-word'));
    await inp.fill(words[idx - 1]);
  }
  await page.click('[data-testid="setup-recovery-confirm"]');
  await page.waitForSelector('.bar', { timeout: 60_000 });

  step('upload a file, lock, unlock, and confirm file persists');
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'),
    (async () => {
      await page.click('.add-btn');
      await page.click('[role=menuitem]:has-text("Upload files")');
    })(),
  ]);
  await chooser.setFiles(sampleFile);
  await page.locator('.row', { hasText: 'browser-setup-hello.txt' }).first().waitFor({ timeout: 30_000 });

  await page.click('button.lock-btn');
  await page.waitForSelector('input[type=password]', { timeout: 30_000 });
  await page.fill('input[type=password]', password);
  await page.click('button.unlock');
  await page.waitForSelector('.bar', { timeout: 60_000 });
  await page.locator('.row', { hasText: 'browser-setup-hello.txt' }).first().waitFor({ timeout: 30_000 });

  assert.deepEqual(errors, [], `unexpected page errors: ${errors.join('; ')}`);

  step('stop server and verify browser-made vault with CLI `kerosene verify`');
  await stopServer();

  const ver = spawnSync(
    bin,
    ['--data', dataDir, '--state-dir', stateDir, '--allow-unlocked-memory', '--password-fd', '0', 'verify'],
    { input: `${password}\n`, encoding: 'utf8' },
  );
  assert.equal(ver.status, 0, `kerosene verify failed:\n${ver.stdout}\n${ver.stderr}`);
  assert.ok(ver.stdout.includes('OK'), `expected OK in verify output:\n${ver.stdout}`);

  const exportedPath = `${work}/exported-hello.txt`;
  const exp = spawnSync(
    bin,
    [
      '--data',
      dataDir,
      '--state-dir',
      stateDir,
      '--allow-unlocked-memory',
      '--password-fd',
      '0',
      'export',
      exportedPath,
      '--from',
      '/browser-setup-hello.txt',
    ],
    { input: `${password}\n`, encoding: 'utf8' },
  );
  assert.equal(exp.status, 0, `kerosene export failed:\n${exp.stdout}\n${exp.stderr}`);
  assert.equal(
    readFileSync(exportedPath, 'utf8'),
    'hello from a browser-created Kerosene vault\n',
    'exported file contents must match uploaded file',
  );

  console.log('browser_setup: PASS');
} finally {
  await browser.close().catch(() => {});
  await stopServer().catch(() => {});
}

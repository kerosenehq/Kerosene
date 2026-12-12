<script lang="ts">
  // The page a new device opens from the QR code: download the CA, check it
  // against the fingerprint the code carried (#fp=…), install it, open
  // Kerosene. Works while the vault is locked; needs no session.
  import { onDestroy, onMount } from 'svelte';
  import { buildMobileconfig } from '../lib/mobileconfig';
  import { sha256Hex } from '../lib/sha256';
  import { t } from '../lib/strings';
  import { pinFirstContactAnchor } from '../lib/vault';
  import Logo from './Logo.svelte';

  type Os = 'android' | 'ios' | 'windows' | 'mac' | 'linux';
  const osNames: Record<Os, string> = {
    ios: 'iPhone and iPad',
    mac: 'macOS',
    linux: 'Linux',
    android: 'Android',
    windows: 'Windows',
  };

  function detectOs(): Os {
    const ua = navigator.userAgent;
    if (/Android/i.test(ua)) return 'android';
    if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
    if (/Windows/i.test(ua)) return 'windows';
    if (/Mac OS X/i.test(ua)) return 'mac';
    return 'linux';
  }

  let selectedOs = $state<Os>(detectOs());
  let showOtherOs = $state(false);
  const allOs: Os[] = ['ios', 'mac', 'linux', 'android', 'windows'];
  let otherOs = $derived(allOs.filter((o) => o !== selectedOs));
  let isApple = $derived(selectedOs === 'ios' || selectedOs === 'mac');

  const frag = new URLSearchParams(location.hash.slice(1));
  const expected = (frag.get('fp') ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
  let setupCode = $state((frag.get('code') ?? '').trim());
  let check = $state<'checking' | 'match' | 'mismatch' | 'nocode' | 'failed'>('checking');
  let actual = $state('');
  let anchorPinned = $state(false);
  let mobileconfigUrl = $state<string | null>(null);
  let copiedCmd = $state(false);

  const pretty = (hex: string) => hex.toUpperCase().match(/../g)?.join(':') ?? '';
  let canDownload = $derived(check === 'match' || check === 'nocode');
  let openHref = $derived(
    check === 'match' && setupCode ? `/#fp=${actual}&code=${encodeURIComponent(setupCode)}` : '/'
  );
  let trustCommand = $derived(
    actual ? `kerosene trust --url ${location.origin} --fingerprint ${pretty(actual)}` : ''
  );

  function revokeMobileconfig() {
    if (mobileconfigUrl) {
      URL.revokeObjectURL(mobileconfigUrl);
      mobileconfigUrl = null;
    }
    setupCode = '';
  }

  onDestroy(revokeMobileconfig);

  onMount(async () => {
    // Scrub any one-time setup code from the URL fragment so it does not sit
    // in the address bar or browser history.
    if (setupCode) {
      try {
        const clean = expected ? `#fp=${expected}` : '';
        history.replaceState(null, '', location.pathname + location.search + clean);
      } catch {
        /* ignore */
      }
    }
    try {
      const pem = await (await fetch('/ca.crt', { cache: 'no-store' })).text();
      const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      actual = await sha256Hex(der);
      check = !expected ? 'nocode' : actual === expected ? 'match' : 'mismatch';
      if (check === 'match' || check === 'nocode') {
        const xml = buildMobileconfig(b64, actual, location.hostname);
        const blob = new Blob([xml], { type: 'application/x-apple-aspen-config' });
        mobileconfigUrl = URL.createObjectURL(blob);
      }
      if (check === 'match') {
        const v = (frag.get('v') ?? '').toLowerCase();
        const d = (frag.get('d') ?? '').toLowerCase();
        const c = Number(frag.get('c'));
        const m = Number(frag.get('m'));
        const tc = Number(frag.get('t'));
        if (v && d && Number.isFinite(c) && Number.isFinite(m) && Number.isFinite(tc)) {
          anchorPinned = pinFirstContactAnchor({ vault: v, counter: c, digest: d, m, t: tc });
        }
      }
    } catch {
      check = 'failed';
    }
  });

  async function copyTrustCmd() {
    if (!trustCommand) return;
    try {
      await navigator.clipboard.writeText(trustCommand);
      copiedCmd = true;
      setTimeout(() => (copiedCmd = false), 2000);
    } catch {
      /* clipboard may be unavailable before TLS is trusted */
    }
  }
</script>

<div class="setup-page">
  <div class="setup">
    <header><Logo width={40} small /></header>
    <h1>{t.setupTitle}</h1>
    <p class="intro">{t.setupIntro}</p>

    <div class="check {check}" role="status">
      {#if check === 'checking'}{t.setupChecking}
      {:else if check === 'match'}✓ {t.setupMatch}
      {:else if check === 'mismatch'}✕ {t.setupMismatch}
      {:else if check === 'nocode'}{t.setupNoCode}
      {:else}{t.setupFailed}{/if}
    </div>
    {#if actual}
      <p class="fp"><span>{t.fingerprint}</span><code>{pretty(actual)}</code></p>
    {/if}
    {#if anchorPinned}
      <p class="fp"><span>✓ {t.setupAnchorPinned}</span></p>
    {/if}

    <div class="platform-head">
      <h2>{osNames[selectedOs]}</h2>
      <button type="button" class="link-btn" onclick={() => (showOtherOs = !showOtherOs)}>
        {showOtherOs ? t.setupOtherHide : t.setupOther}
      </button>
    </div>

    {#if showOtherOs}
      <div class="os-picker" role="group" aria-label={t.setupOther}>
        {#each otherOs as o (o)}
          <button
            type="button"
            class="os-chip"
            onclick={() => {
              selectedOs = o;
              showOtherOs = false;
            }}>{osNames[o]}</button
          >
        {/each}
      </div>
    {/if}

    {#if isApple}
      <div class="download-row">
        <a
          class="btn primary"
          class:disabled={!canDownload || !mobileconfigUrl}
          href={canDownload && mobileconfigUrl ? mobileconfigUrl : undefined}
          download="kerosene-ca.mobileconfig"
          data-testid="download-mobileconfig"
        >
          {t.setupDownloadProfile}
        </a>
        <a
          class="raw-link"
          class:disabled={!canDownload}
          href={canDownload ? '/ca.crt' : undefined}
          download="kerosene-ca.crt"
        >
          {t.setupDownloadRawCert}
        </a>
      </div>
    {/if}

    {#if selectedOs === 'ios'}
      <ol class="steps">
        <li>Tap <strong>{t.setupDownloadProfile}</strong> above and tap <strong>Allow</strong>.</li>
        <li>Open <strong>Settings → Profile Downloaded → Install</strong> (the profile is unsigned; it installs only this CA).</li>
        <li>Open <strong>Settings → General → About → Certificate Trust Settings</strong> and turn on full trust for <strong>Kerosene local CA</strong>.</li>
        <li>Return here and <a href={openHref}>open Kerosene</a>.</li>
      </ol>
    {:else if selectedOs === 'mac'}
      <ol class="steps">
        <li>Click <strong>{t.setupDownloadProfile}</strong> above and open <code>kerosene-ca.mobileconfig</code>.</li>
        <li>Open <strong>System Settings → General → Device Management</strong> (or <strong>Profiles</strong>) and install <strong>Kerosene</strong>.</li>
        <li>Open <strong>Keychain Access</strong>, double-click <strong>Kerosene local CA</strong>, and set SSL to <strong>Always Trust</strong>.</li>
        <li>Restart your browser and <a href={openHref}>open Kerosene</a>.</li>
      </ol>
    {:else if selectedOs === 'linux'}
      <ol class="steps">
        <li>
          Run on this Linux machine (adds the CA to Chrome/Chromium and Firefox automatically):
          {#if trustCommand && canDownload}
            <div class="cmd-box">
              <code>{trustCommand}</code>
              <button type="button" class="copy-btn" onclick={copyTrustCmd}>
                {copiedCmd ? t.setupCopied : t.setupCopyCmd}
              </button>
            </div>
          {/if}
        </li>
        <li>Restart your browser and <a href={openHref}>open Kerosene</a>.</li>
        <li>
          Without the <code>kerosene</code> CLI, download
          <a class:disabled={!canDownload} href={canDownload ? '/ca.crt' : undefined} download="kerosene-ca.crt">kerosene-ca.crt</a>
          and import it via <code>certutil</code> (Chrome/Chromium) or Firefox’s Certificate Authorities settings.
        </li>
      </ol>
    {:else if selectedOs === 'android'}
      <ol class="steps">
        <li><strong>Recommended:</strong> install the Kerosene Android app and scan the <em>Add a device</em> QR code inside the app — no system certificate setup is needed.</li>
        <li>
          For a browser instead, download
          <a class="inline-btn" class:disabled={!canDownload} href={canDownload ? '/ca.crt' : undefined} download="kerosene-ca.crt">kerosene-ca.crt</a>.
        </li>
        <li>Open <strong>Settings → Security and privacy → More security settings → Encryption and credentials → Install a certificate → CA certificate</strong> and pick <code>kerosene-ca.crt</code>.</li>
        <li>In Firefox, also enable <strong>Use third-party root certificates</strong>, then <a href={openHref}>open Kerosene</a>.</li>
      </ol>
    {:else}
      <ol class="steps">
        <li>
          Download
          <a class="inline-btn" class:disabled={!canDownload} href={canDownload ? '/ca.crt' : undefined} download="kerosene-ca.crt">kerosene-ca.crt</a>
          and open it.
        </li>
        <li>Click <strong>Install Certificate → Local Machine → Trusted Root Certification Authorities</strong>.</li>
        <li>Restart your browser and <a href={openHref}>open Kerosene</a>.</li>
      </ol>
    {/if}

    <div class="open-row">
      <a class="btn" href={openHref}>{t.setupOpen}</a>
    </div>
  </div>
</div>

<style>
  .setup-page {
    height: 100%;
    overflow: auto;
    padding: 32px 16px 48px;
    background: var(--ground);
  }
  .setup {
    max-width: 620px;
    margin: 0 auto;
    padding: 32px 32px 36px;
    background: var(--sheet);
    border-radius: var(--r-sheet);
    box-shadow: var(--shadow-sheet);
  }
  header {
    margin-bottom: 20px;
  }
  h1 {
    font-size: 28px;
    font-weight: 600;
    letter-spacing: -0.025em;
    margin: 0;
  }
  .intro {
    color: var(--ink-2);
    line-height: 1.5;
  }
  .check {
    border-radius: 14px;
    padding: 14px 16px;
    margin: 16px 0 8px;
    background: var(--hover);
    line-height: 1.45;
  }
  .check.match {
    background: color-mix(in srgb, var(--ok) 15%, var(--hover));
  }
  .check.mismatch,
  .check.failed {
    background: color-mix(in srgb, var(--danger) 18%, var(--hover));
    color: var(--danger);
    font-weight: 600;
  }
  .fp {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--ink-3);
  }
  .fp code {
    word-break: break-all;
    color: var(--ink);
  }
  .platform-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin: 22px 0 10px;
  }
  h2 {
    font-size: 17px;
    font-weight: 600;
    margin: 0;
  }
  .link-btn {
    background: none;
    border: 0;
    padding: 0;
    color: var(--ink-3);
    font-size: 13px;
    cursor: pointer;
    text-decoration: underline;
    text-underline-offset: 2px;
  }
  .link-btn:hover {
    color: var(--ink);
  }
  .os-picker {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin: 0 0 14px;
  }
  .os-chip {
    border: 1px solid var(--line);
    background: var(--hover);
    color: var(--ink);
    border-radius: 999px;
    padding: 5px 12px;
    font-size: 13px;
    cursor: pointer;
  }
  .os-chip:hover {
    background: var(--line);
  }
  .download-row {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
    margin: 12px 0 16px;
  }
  .raw-link {
    font-size: 13px;
    color: var(--ink-3);
  }
  .steps {
    padding-left: 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    line-height: 1.5;
    color: var(--ink-2);
    margin: 12px 0 22px;
  }
  .steps li {
    overflow-wrap: anywhere;
  }
  .steps a {
    color: var(--ink);
    font-weight: 500;
  }
  .cmd-box {
    margin-top: 8px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--hover);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .cmd-box code {
    font-size: 12.5px;
    word-break: break-all;
    color: var(--ink);
  }
  .copy-btn {
    align-self: flex-start;
    border: 1px solid var(--line);
    background: var(--sheet);
    color: var(--ink);
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 12.5px;
    cursor: pointer;
  }
  .open-row {
    margin-top: 8px;
  }
  .btn {
    display: inline-flex;
    text-decoration: none;
  }
  .disabled {
    pointer-events: none;
    opacity: 0.4;
  }
</style>

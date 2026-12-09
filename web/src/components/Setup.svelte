<script lang="ts">
  // The page a new device opens from the QR code: download the CA, check it
  // against the fingerprint the code carried (#fp=…), install it, open
  // Kerosene. Works while the vault is locked; needs no session.
  import { onMount } from 'svelte';
  import { sha256Hex } from '../lib/sha256';
  import { t } from '../lib/strings';
  import { pinFirstContactAnchor } from '../lib/vault';
  import Logo from './Logo.svelte';

  type Os = 'android' | 'ios' | 'windows' | 'mac' | 'linux';
  const steps: Record<Os, { name: string; text: string }> = {
    android: {
      name: 'Android',
      text: 'Settings → Security and privacy → More security settings → Encryption and credentials → Install a certificate → CA certificate → choose kerosene-ca.crt. Chrome then trusts it; in Firefox turn on “Use third-party root certificates”.',
    },
    ios: {
      name: 'iPhone and iPad',
      text: 'Open the downloaded profile: Settings → Profile Downloaded → Install. Then Settings → General → About → Certificate Trust Settings → turn on full trust for “Kerosene local CA”.',
    },
    windows: {
      name: 'Windows',
      text: 'Open kerosene-ca.crt → Install Certificate → Local Machine → “Trusted Root Certification Authorities”. Restart the browser.',
    },
    mac: { name: 'macOS', text: 'Open kerosene-ca.crt; in Keychain Access set it to “Always Trust” for SSL. Restart the browser.' },
    linux: {
      name: 'Linux',
      text: 'Chrome and Chromium: install the NSS tools (Debian/Ubuntu: libnss3-tools; Fedora: nss-tools), then run certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n kerosene -i kerosene-ca.crt (create the database first with certutil -d sql:$HOME/.pki/nssdb -N --empty-password if it does not exist). Restart the browser. Firefox: Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import, then turn on “Trust this CA to identify websites”.',
    },
  };

  function detectOs(): Os {
    const ua = navigator.userAgent;
    if (/Android/i.test(ua)) return 'android';
    if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
    if (/Windows/i.test(ua)) return 'windows';
    if (/Mac OS X/i.test(ua)) return 'mac';
    return 'linux';
  }

  const os = detectOs();
  const others = (Object.keys(steps) as Os[]).filter((o) => o !== os);
  const frag = new URLSearchParams(location.hash.slice(1));
  const expected = (frag.get('fp') ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
  let check = $state<'checking' | 'match' | 'mismatch' | 'nocode' | 'failed'>('checking');
  let actual = $state('');
  let anchorPinned = $state(false);

  const pretty = (hex: string) => hex.toUpperCase().match(/../g)?.join(':') ?? '';

  onMount(async () => {
    try {
      const pem = await (await fetch('/ca.crt', { cache: 'no-store' })).text();
      const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      actual = await sha256Hex(der);
      check = !expected ? 'nocode' : actual === expected ? 'match' : 'mismatch';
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

    <ol>
      <li>
        <h2>{t.setupStep1}</h2>
        <a class="btn primary" class:disabled={check === 'mismatch'} href="/ca.crt" download="kerosene-ca.crt">kerosene-ca.crt</a>
      </li>
      <li>
        <h2>{t.setupStep2}</h2>
        <p><strong>{steps[os].name}:</strong> {steps[os].text}</p>
        <details>
          <summary>{t.setupOther}</summary>
          {#each others as o (o)}
            <p><strong>{steps[o].name}:</strong> {steps[o].text}</p>
          {/each}
        </details>
      </li>
      <li>
        <h2>{t.setupStep3}</h2>
        <a class="btn" href="/">{t.setupOpen}</a>
      </li>
    </ol>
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
  ol {
    padding-left: 20px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  h2 {
    font-size: 16px;
    font-weight: 600;
    margin: 0 0 8px;
  }
  li p {
    line-height: 1.5;
    margin: 6px 0;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }
  .btn {
    display: inline-flex;
    text-decoration: none;
  }
  .btn.disabled {
    pointer-events: none;
    opacity: 0.4;
  }
  details summary {
    cursor: pointer;
    color: var(--ink-3);
    margin-top: 6px;
  }
</style>

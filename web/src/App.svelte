<script lang="ts">
  import { onMount } from 'svelte';
  import { api, onLocked, type HwFactorPublic, type Status } from './lib/api';
  import { t } from './lib/strings';
  import { uploads } from './lib/uploads.svelte';
  import { vault, VaultError } from './lib/vault';
  import { initMedia, startBackfill } from './lib/backfill';
  import Unlock from './components/Unlock.svelte';
  import Drive from './components/Drive.svelte';
  import Setup from './components/Setup.svelte';
  import BrowserSetup from './components/BrowserSetup.svelte';

  // /setup is for a device being added: no vault, no session needed.
  const setupPage = location.pathname === '/setup';

  let phase = $state<'loading' | 'setup' | 'locked' | 'unlocked'>('loading');
  let entering = $state(false);
  let notice = $state('');
  let version = $state('');
  let appVersion = $state<string | null>(null);
  let params = $state<string | null>(null);
  let hwFactor = $state<HwFactorPublic | null>(null);

  async function refreshStatus() {
    try {
      const s = await api.status();
      version = s.version;
      params = s.params;
      hwFactor = s.hw_factor ?? null;
    } catch {
      /* ignore transient fetch failure on lock */
    }
  }

  async function start() {
    let s: Status;
    try {
      s = await api.status();
    } catch {
      phase = 'locked';
      return;
    }
    version = s.version;
    params = s.params;
    hwFactor = s.hw_factor ?? null;
    if (s.setup) {
      phase = 'setup';
      return;
    }
    try {
      phase = (await api.resume(s)) ? 'unlocked' : 'locked';
    } catch (e) {
      // A tamper warning that arrived first stays: it says why.
      if (notice !== t.tampered)
        notice =
          e instanceof VaultError && e.status === 495
            ? t.untrustedCertificate
            : e instanceof Error && e.message.includes('service worker')
              ? t.noServiceWorker
              : t.unlockFailed;
      phase = 'locked';
    }
  }

  onMount(() => {
    if (setupPage) return;
    void start();
    void api.manifestVersion().then((v) => {
      appVersion = v;
    });
    const offLocked = onLocked(() => {
      if (phase === 'unlocked' && !notice) notice = t.lockedOut;
      phase = 'locked';
      entering = false;
      // The server may have new parameters (a changed password or hardware 2FA).
      void refreshStatus();
    });
    // Another tab unlocked: this one takes the keys from the shared worker.
    const offUnlocked = vault.onUnlocked(() => {
      if (phase !== 'locked') return;
      void api
        .status()
        .then((s) => api.resume(s))
        .then((ok) => ok && phase === 'locked' && unlocked())
        .catch(() => {});
    });
    const offTampered = vault.onTampered(() => (notice = t.tampered));
    // New files waiting for thumbnails (an import, another device): the
    // backfill looks again.
    const offChanged = vault.onChanged(() => phase === 'unlocked' && startBackfill());
    return () => {
      offLocked();
      offUnlocked();
      offTampered();
      offChanged();
    };
  });

  $effect(() => {
    if (phase !== 'unlocked') return;
    void initMedia()
      .then(startBackfill)
      .catch(() => {});
  });

  function unlocked() {
    notice = '';
    entering = true;
    phase = 'unlocked';
    uploads.resumeLocked();
    setTimeout(() => (entering = false), 1000);
  }

  async function setupComplete() {
    try {
      await api.finishSetup();
      void refreshStatus();
      unlocked();
    } catch (e) {
      notice =
        e instanceof VaultError && e.status === 495
          ? t.untrustedCertificate
          : e instanceof Error && e.message.includes('service worker')
            ? t.noServiceWorker
            : t.unlockFailed;
      phase = 'locked';
      void refreshStatus();
    }
  }
</script>

<!-- Shared SVG gradients for obsidian folder glyphs -->
<svg width="0" height="0" class="svg-defs" aria-hidden="true">
  <defs>
    <linearGradient id="g-folder" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="var(--folder-top)" />
      <stop offset="1" stop-color="var(--folder-bottom)" />
    </linearGradient>
    <linearGradient id="g-chrome" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="var(--chrome-1)" />
      <stop offset=".42" stop-color="var(--chrome-2)" />
      <stop offset=".7" stop-color="var(--chrome-3)" />
      <stop offset="1" stop-color="var(--chrome-4)" />
    </linearGradient>
  </defs>
</svg>

{#if setupPage}
  <Setup />
{:else if phase === 'setup'}
  <BrowserSetup {version} onComplete={setupComplete} />
{:else if phase === 'unlocked'}
  <Drive
    hw2faOn={!!hwFactor}
    {entering}
    {version}
    {appVersion}
    onStatusChange={() => void refreshStatus()}
    onLock={() => {
      phase = 'locked';
      entering = false;
      void refreshStatus();
    }}
  />
{:else if phase === 'locked'}
  <Unlock onUnlocked={unlocked} {notice} {params} {hwFactor} {version} />
{/if}

<style>
  .svg-defs {
    position: absolute;
    pointer-events: none;
  }
</style>

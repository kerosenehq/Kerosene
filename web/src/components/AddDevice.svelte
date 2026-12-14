<script lang="ts">
  // Settings → Add a device: a QR code per LAN address, built locally in
  // the trusted browser with the CA fingerprint and this vault's verified
  // first-contact rollback anchor (see Setup.svelte).
  import { onMount } from 'svelte';
  import { api, type DeviceSetup } from '../lib/api';
  import { t } from '../lib/strings';
  import { vault } from '../lib/vault';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();
  let setup = $state<DeviceSetup | null>(null);
  let error = $state('');
  let copied = $state('');

  onMount(async () => {
    try {
      const s = await api.devices();
      const links = await Promise.all(
        s.links.map(async (link) => {
          const fallbackAddrs = (link.fallbacks ?? []).map((f) => f.address);
          const built = await vault.call<{ url: string; qr: string }>('setupQr', {
            address: link.address,
            fingerprint: s.fingerprint,
            fallbacks: fallbackAddrs,
          });
          const fallbacks = await Promise.all(
            fallbackAddrs.map(async (addr) => {
              const fbBuilt = await vault.call<{ url: string; qr: string }>('setupQr', {
                address: addr,
                fingerprint: s.fingerprint,
              });
              return { address: addr, url: fbBuilt.url };
            }),
          );
          return { address: link.address, url: built.url, qr: built.qr, fallbacks };
        }),
      );
      setup = { fingerprint: s.fingerprint, links };
    } catch (e) {
      error = String((e as Error)?.message ?? e);
    }
  });

  async function copy(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      copied = url;
    } catch {
      /* clipboard unavailable: the link is shown as text */
    }
  }
</script>

<Modal title={t.addDevice} {onClose} wide>
  {#if error}
    <p class="error">{error}</p>
  {:else if !setup}
    <p class="muted">…</p>
  {:else if setup.links.length === 0}
    <p>{t.addDeviceLocalOnly}</p>
  {:else}
    <p class="muted">{t.addDeviceHint}</p>
    {#each setup.links as link (link.url)}
      <div class="link">
        {#if link.qr}
          <img class="qr" alt={link.url} src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(link.qr)}`} />
        {/if}
        <code>{link.url.replace(/#.*/, '')}</code>
        <button class="btn" onclick={() => copy(link.url)}>{copied === link.url ? t.copied : t.copyLink}</button>
        {#if link.fallbacks && link.fallbacks.length > 0}
          <div class="fallbacks">
            {#each link.fallbacks as fb (fb.url)}
              <div class="fallback-row">
                <span class="fallback-label">{t.addDeviceFallback}</span>
                <code>{fb.url.replace(/#.*/, '')}</code>
                <button class="btn btn-sm" onclick={() => copy(fb.url)}>{copied === fb.url ? t.copied : t.copyLink}</button>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {/each}
  {/if}
  {#if setup}
    <p class="fp"><span>{t.fingerprint}</span><code>{setup.fingerprint}</code></p>
  {/if}
  <div class="buttons"><button class="btn" onclick={onClose}>{t.close}</button></div>
</Modal>

<style>
  .muted {
    color: var(--muted);
    line-height: 1.45;
  }
  .error {
    color: var(--danger);
  }
  .link {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    margin: 12px 0;
  }
  .qr {
    width: 200px;
    height: 200px;
    border-radius: 8px;
    background: #fff;
  }
  .fallbacks {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin-top: 4px;
    font-size: 12px;
    color: var(--muted);
  }
  .fallback-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: 6px;
  }
  .fallback-label {
    color: var(--muted);
  }
  .btn-sm {
    padding: 3px 8px;
    font-size: 12px;
  }
  .fp {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    color: var(--muted);
  }
  .fp code {
    word-break: break-all;
    color: var(--text);
  }
</style>

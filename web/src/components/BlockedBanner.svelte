<script lang="ts">
  // A device blocked by a panic lock. The locked server could only block it;
  // a key holder decides: Revoke removes it from the roster for good (asks
  // for the password, plus the hardware key when 2FA is on), Keep lifts the
  // block. Either one clears the server's block list.
  import { api } from '../lib/api';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import { vault } from '../lib/vault';
  import { evaluateHardwareFactor } from '../lib/webauthn';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  let { device, onDone }: { device: { id: string; name: string | null }; onDone: () => void } = $props();

  let name = $derived(device.name ?? `${t.blockedUnknown} (${device.id.slice(0, 8)}…)`);
  let asking = $state(false);
  let current = $state('');
  let busy = $state(false);
  let error = $state('');

  async function keep() {
    if (busy) return;
    busy = true;
    try {
      await api.keepDevice(device.id);
      toasts.show(t.blockedKeptToast(name));
      onDone();
    } catch (err) {
      toasts.error(err);
    } finally {
      busy = false;
    }
  }

  async function revoke(e: Event) {
    e.preventDefault();
    if (!current || busy) return;
    error = '';
    busy = true;
    let hwSecret: Uint8Array | null = null;
    try {
      const s = await api.status();
      if (!s.params) throw new Error('Vault parameters unavailable.');
      const args: Record<string, unknown> = { params: s.params, current, id: device.id };
      if (s.hw_factor) {
        hwSecret = await evaluateHardwareFactor(s.hw_factor);
        args.currentHwSecret = hwSecret.slice();
      }
      await vault.call<object>('revokeDevice', args);
      toasts.show(t.blockedRevokedToast(name));
      asking = false;
      onDone();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      hwSecret?.fill(0);
      current = '';
      busy = false;
    }
  }
</script>

<div class="blocked-banner" role="alert" data-blocked={device.id}>
  <Icon name="alert" size={18} />
  <span class="text">{t.blockedBanner(name)}</span>
  <button type="button" class="btn-line small" disabled={busy} onclick={() => ((asking = true), (error = ''))}>
    {t.blockedRevoke}
  </button>
  <button type="button" class="btn-line small" disabled={busy} onclick={keep}>{t.blockedKeep}</button>
</div>

{#if asking}
  <Modal title={t.revokeDeviceTitle} onClose={() => ((asking = false), (current = ''))}>
    <form onsubmit={revoke}>
      <p class="muted">{t.revokeDeviceIntro(name)}</p>
      <label>
        {t.currentPassword}
        <input type="password" autocomplete="current-password" bind:value={current} disabled={busy} required />
      </label>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <div class="buttons">
        <button type="button" class="btn" onclick={() => ((asking = false), (current = ''))} disabled={busy}>
          {t.close}
        </button>
        <button type="submit" class="btn danger" disabled={busy || !current}>
          {busy ? t.revokingDevice : t.blockedRevoke}
        </button>
      </div>
    </form>
  </Modal>
{/if}

<style>
  .blocked-banner {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 0 20px 10px;
    padding: 10px 14px;
    border-radius: 10px;
    border: 1px solid color-mix(in srgb, var(--danger, #e05252) 45%, transparent);
    background: color-mix(in srgb, var(--danger, #e05252) 12%, transparent);
    color: var(--ink);
    font-size: 13.5px;
  }
  .text {
    flex: 1;
    font-weight: 500;
  }
  .small {
    height: 30px;
    padding: 0 10px;
    font-size: 12.5px;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 13px;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .error {
    color: var(--danger, #e05252);
    margin: 0;
  }
  .muted {
    margin: 0;
  }
</style>

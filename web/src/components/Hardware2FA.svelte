<script lang="ts">
  // Settings → Hardware 2FA (FORMAT.md 14).
  // Enrolls or disables a WebAuthn PRF (FIDO2 hmac-secret) key by rebuilding
  // the authenticated vault header inside the key worker. The 24-word recovery
  // phrase and paired devices remain independent.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import { vault } from '../lib/vault';
  import {
    enrollHardwareFactor,
    evaluateHardwareFactor,
    isIpHost,
    webauthnSupported,
    type HwFactorPublic,
  } from '../lib/webauthn';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();

  let loading = $state(true);
  let hwFactor = $state<HwFactorPublic | null>(null);
  let password = $state('');
  let busy = $state(false);
  let error = $state('');

  const supported = webauthnSupported();
  const ipHost = isIpHost();

  async function loadStatus() {
    loading = true;
    error = '';
    try {
      const s = await api.status();
      hwFactor = s.hw_factor ?? null;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void loadStatus();
  });

  async function enable(e: Event) {
    e.preventDefault();
    if (!password || busy) return;
    busy = true;
    error = '';
    let secret: Uint8Array | null = null;
    try {
      const { vaultId } = await vault.call<{ vaultId: string }>('vaultId');
      const enrolled = await enrollHardwareFactor(vaultId);
      secret = enrolled.secret;
      const s = await api.status();
      if (!s.params) throw new Error('Vault parameters unavailable.');
      await vault.call('changePassword', {
        params: s.params,
        current: password,
        next: password,
        newHw: {
          prfSalt: enrolled.prfSalt,
          credId: enrolled.credId,
          rpId: enrolled.rpId,
          secret: enrolled.secret.slice(),
        },
      });
      toasts.show(t.hw2faEnabledToast, { ms: 7000 });
      onClose();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      secret?.fill(0);
      password = '';
      busy = false;
    }
  }

  async function disable(e: Event) {
    e.preventDefault();
    if (!password || !hwFactor || busy) return;
    busy = true;
    error = '';
    let secret: Uint8Array | null = null;
    try {
      secret = await evaluateHardwareFactor(hwFactor);
      const s = await api.status();
      if (!s.params) throw new Error('Vault parameters unavailable.');
      await vault.call('changePassword', {
        params: s.params,
        current: password,
        next: password,
        currentHwSecret: secret.slice(),
      });
      toasts.show(t.hw2faDisabledToast, { ms: 7000 });
      onClose();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      secret?.fill(0);
      password = '';
      busy = false;
    }
  }
</script>

<Modal title={t.hardware2fa} {onClose}>
  {#if loading}
    <p class="muted">{t.loading}</p>
  {:else}
    <div class="box">
      <p class="status">
        <span class="dot" class:on={!!hwFactor}></span>
        <strong>{hwFactor ? t.hw2faStatusOn : t.hw2faStatusOff}</strong>
      </p>
      <p class="muted">{t.hw2faIntro}</p>
      <p class="muted">{t.hw2faRecoveryNote}</p>

      {#if !supported}
        <p class="warn">{t.hw2faUnsupported}</p>
      {:else if ipHost}
        <p class="warn">{t.hw2faIpWarning(location.hostname)}</p>
      {:else if !hwFactor}
        <form onsubmit={enable}>
          <label>
            {t.currentPassword}
            <input type="password" autocomplete="current-password" bind:value={password} disabled={busy} required />
          </label>
          {#if error}<p class="error" role="alert">{error}</p>{/if}
          <div class="buttons">
            <button type="button" class="btn" onclick={onClose} disabled={busy}>{t.close}</button>
            <button type="submit" class="btn primary" disabled={busy || !password}>
              {busy ? t.hw2faWorking : t.hw2faEnable}
            </button>
          </div>
        </form>
      {:else}
        <form onsubmit={disable}>
          <label>
            {t.currentPassword}
            <input type="password" autocomplete="current-password" bind:value={password} disabled={busy} required />
          </label>
          {#if error}<p class="error" role="alert">{error}</p>{/if}
          <div class="buttons">
            <button type="button" class="btn" onclick={onClose} disabled={busy}>{t.close}</button>
            <button type="submit" class="btn danger" disabled={busy || !password}>
              {busy ? t.hw2faWorking : t.hw2faDisable}
            </button>
          </div>
        </form>
      {/if}

      {#if !supported || ipHost}
        <div class="buttons">
          <button type="button" class="btn" onclick={onClose}>{t.close}</button>
        </div>
      {/if}
    </div>
  {/if}
</Modal>

<style>
  .box,
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .status {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
  }
  .dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--muted);
  }
  .dot.on {
    background: var(--ok, #22a06b);
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .muted {
    margin: 0;
    color: var(--muted);
  }
  .warn {
    color: var(--warn, #c80);
    margin: 0;
  }
  .error {
    color: var(--danger, #d33);
    margin: 0;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>

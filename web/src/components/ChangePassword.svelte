<script lang="ts">
  // Settings → Change password. The key worker builds the new header from
  // the current one (after checking it opens to the keys it holds); the
  // server only checks the current password's proof and stores it. A
  // generated seven-word passphrase is offered; a weak password needs a
  // second confirmation.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import { vault } from '../lib/vault';
  import { evaluateHardwareFactor, unb64 } from '../lib/webauthn';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();
  let current = $state('');
  let next = $state('');
  let repeat = $state('');
  let generated = $state('');
  let weak = $state<{ bits: number; aim: number } | null>(null);
  let keepWeak = $state(false);
  let hwActive = $state(false);
  let busy = $state(false);
  let error = $state('');

  onMount(() => {
    void api
      .status()
      .then((s) => (hwActive = !!s.hw_factor))
      .catch(() => {});
  });

  async function generate() {
    const r = await vault.call<{ passphrase: string }>('passphrase');
    generated = r.passphrase;
    next = r.passphrase;
    repeat = '';
  }

  $effect(() => {
    const pw = next;
    if (!pw) {
      weak = null;
      return;
    }
    void vault.call<{ bits: number; weakBelow: number }>('passwordBits', { password: pw }).then((r) => {
      if (pw === next) weak = r.bits < r.weakBelow ? { bits: r.bits, aim: r.weakBelow } : null;
    });
  });

  async function submit(e: Event) {
    e.preventDefault();
    error = '';
    if (next !== repeat) {
      error = t.passwordsDiffer;
      return;
    }
    if (weak && !keepWeak) return;
    busy = true;
    let hwSecret: Uint8Array | null = null;
    try {
      const s = await api.status();
      if (s.hw_factor) {
        hwSecret = await evaluateHardwareFactor(s.hw_factor);
        await vault.call('changePassword', {
          params: s.params,
          current,
          next,
          currentHwSecret: hwSecret.slice(),
          newHw: {
            prfSalt: unb64(s.hw_factor.prf_salt),
            credId: unb64(s.hw_factor.cred_id),
            rpId: s.hw_factor.rp_id ?? '',
            secret: hwSecret.slice(),
          },
        });
      } else {
        await vault.call('changePassword', { params: s.params, current, next });
      }
      toasts.show(t.passwordChanged, { ms: 7000 });
      onClose();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      hwSecret?.fill(0);
      busy = false;
      current = next = repeat = generated = '';
    }
  }
</script>

<Modal title={t.changePassword} {onClose}>
  <form onsubmit={submit}>
    <label>{t.currentPassword}<input type="password" autocomplete="current-password" bind:value={current} required /></label>
    <label>{t.newPassword}<input type={generated ? 'text' : 'password'} autocomplete="new-password" bind:value={next} required /></label>
    <button type="button" class="btn" onclick={generate}>{t.generatePassphrase}</button>
    {#if generated}<p class="muted">{t.passphraseHint}</p>{/if}
    <label>{t.repeatPassword}<input type="password" autocomplete="new-password" bind:value={repeat} required /></label>
    {#if weak}
      <p class="warn">{t.weakPassword(weak.bits, weak.aim)}</p>
      <label class="check"><input type="checkbox" bind:checked={keepWeak} />{t.keepWeak}</label>
    {/if}
    {#if hwActive}<p class="muted">{t.hw2faChangePasswordHint}</p>{/if}
    {#if error}<p class="error">{error}</p>{/if}
    <div class="buttons">
      <button type="button" class="btn" onclick={onClose}>{t.close}</button>
      <button type="submit" class="btn primary" disabled={busy || !current || !next || (weak !== null && !keepWeak)}>{busy ? t.changingPassword : t.changePassword}</button>
    </div>
  </form>
</Modal>

<style>
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  label.check {
    flex-direction: row;
    align-items: center;
    gap: 8px;
  }
  .warn {
    color: var(--warn, #c80);
    margin: 0;
  }
  .error {
    color: var(--danger, #d33);
    margin: 0;
  }
  .muted {
    margin: 0;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>

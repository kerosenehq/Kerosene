<script lang="ts">
  // Settings → Versions: how long a file's earlier contents are kept
  // (FORMAT.md 15.4, the kind 7 settings record) and the space they use.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { formatSize } from '../lib/format';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();

  let keepVersions = $state(10);
  let keepDays = $state(30);
  let space = $state<{ count: number; bytes: number } | null>(null);
  let busy = $state(false);
  let error = $state('');

  onMount(async () => {
    try {
      const s = await api.versionSettings();
      keepVersions = s.keep_versions;
      keepDays = s.keep_days;
      space = { count: s.count, bytes: s.bytes };
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  });

  async function save(e: Event) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    try {
      const r = await api.setVersionSettings(keepVersions, keepDays);
      toasts.show(t.versionSettingsSaved(r.pruned));
      onClose();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t.versionSettings} {onClose}>
  <form onsubmit={save}>
    <p class="muted">{t.versionSettingsIntro}</p>
    <label>
      {t.keepVersions}
      <input type="number" min="0" max="10000" step="1" bind:value={keepVersions} required disabled={busy} data-field="keep-versions" />
    </label>
    <label>
      {t.keepDays}
      <input type="number" min="0" max="36500" step="1" bind:value={keepDays} required disabled={busy} data-field="keep-days" />
    </label>
    {#if space}<p class="muted" data-field="space">{t.versionSpace(space.count, formatSize(space.bytes))}</p>{/if}
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <div class="buttons">
      <button type="button" class="btn" onclick={onClose} disabled={busy}>{t.cancel}</button>
      <button type="submit" class="btn primary" disabled={busy}>{t.save}</button>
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
    gap: 6px;
    font-size: 13px;
  }
  .muted {
    margin: 0;
    font-size: 13px;
    color: var(--muted);
  }
  .error {
    margin: 0;
    color: var(--danger, #e05252);
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>

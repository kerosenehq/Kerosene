<script lang="ts">
  // Settings → Activity: shows the vault's sealed device activity log
  // (FORMAT.md section 16), newest first, with device names resolved from the
  // opened roster.
  import { onMount } from 'svelte';
  import { api, type ActivityEntry } from '../lib/api';
  import { t } from '../lib/strings';
  import { vault } from '../lib/vault';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();

  let entries = $state<ActivityEntry[]>([]);
  let loading = $state(true);
  let error = $state('');

  async function load(ingestFirst = false) {
    loading = true;
    error = '';
    try {
      if (ingestFirst) await api.ingestDrop().catch(() => {});
      const r = await api.activity(200);
      entries = r.entries;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  function formatTime(ms: number): string {
    if (!ms) return '';
    try {
      return new Date(ms).toLocaleString(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
    } catch {
      return new Date(ms).toISOString();
    }
  }

  function deviceLabel(e: ActivityEntry): string | null {
    if (e.deviceName) return e.deviceName;
    if (e.deviceId) return e.deviceId.slice(0, 8);
    return null;
  }

  onMount(() => {
    void load(true);
    const offChanged = vault.onChanged(() => void load(false));
    return () => offChanged();
  });
</script>

<Modal title={t.activity} {onClose} wide>
  <div class="box">
    <p class="muted">{t.activityIntro}</p>
    {#if error}
      <p class="error" role="alert">{error}</p>
    {:else if loading && !entries.length}
      <p class="muted">{t.loading}</p>
    {:else if !entries.length}
      <p class="muted empty">{t.activityEmpty}</p>
    {:else}
      <ul class="log-list" aria-label={t.activity}>
        {#each entries as entry (entry.seq)}
          <li class="log-row" class:warn={entry.event === 5 || entry.event === 14 || entry.event === 20 || entry.event === 21} data-event={entry.event}>
            <span class="log-text">{t.activityEvent(entry.event, entry.detail, deviceLabel(entry))}</span>
            <time class="log-time" datetime={new Date(entry.timeMs).toISOString()}>{formatTime(entry.timeMs)}</time>
          </li>
        {/each}
      </ul>
    {/if}
    <div class="buttons">
      <button type="button" class="btn" onclick={() => void load(true)} disabled={loading}>{t.activityRefresh}</button>
      <button type="button" class="btn primary" onclick={onClose}>{t.close}</button>
    </div>
  </div>
</Modal>

<style>
  .box {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }
  .muted {
    margin: 0;
    color: var(--ink-3);
    font-size: 13px;
    line-height: 1.45;
  }
  .empty {
    padding: 18px 0;
    text-align: center;
  }
  .error {
    margin: 0;
    color: var(--danger);
    font-size: 13px;
  }
  .log-list {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 360px;
    overflow-y: auto;
    border-radius: var(--r-ctl);
    box-shadow: inset 0 0 0 1px var(--line-2);
  }
  .log-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 16px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--line);
    font-size: 13.5px;
  }
  .log-text {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .log-row:last-child {
    border-bottom: none;
  }
  .log-row.warn .log-text {
    color: var(--danger, #e05252);
    font-weight: 500;
  }
  .log-time {
    flex: none;
    color: var(--ink-3);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 4px;
  }
</style>

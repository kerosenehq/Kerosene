<script lang="ts">
  // Settings → Backups: shows the server's configured backup status,
  // snapshot generations (signed or pending signature), and "Back up now"
  // (FORMAT.md section 17).
  import { onMount } from 'svelte';
  import { api, type BackupStatus } from '../lib/api';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import Modal from './Modal.svelte';

  let {
    onClose,
    onUpdated,
  }: {
    onClose: () => void;
    onUpdated?: (status: BackupStatus) => void;
  } = $props();

  let status = $state<BackupStatus | null>(null);
  let loading = $state(true);
  let running = $state(false);
  let error = $state('');

  async function load(signFirst = false) {
    loading = true;
    error = '';
    try {
      if (signFirst) await api.signPendingBackups().catch(() => {});
      const s = await api.backupStatus();
      status = s;
      onUpdated?.(s);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function runBackupNow() {
    running = true;
    error = '';
    try {
      const res = await api.backupNow();
      status = res.status;
      onUpdated?.(res.status);
      toasts.show(t.backupDoneToast(res.snapshot.counter));
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      running = false;
    }
  }

  function formatTime(ms: number | null): string {
    if (!ms) return t.backupNever;
    try {
      return new Date(ms).toLocaleString(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
    } catch {
      return new Date(ms).toISOString();
    }
  }

  function formatSchedule(secs: number | null, keep: number): string {
    let base: string;
    if (!secs || secs <= 0) base = t.backupManualOnly;
    else if (secs % 3600 === 0) base = t.backupEveryHours(secs / 3600);
    else if (secs % 60 === 0) base = t.backupEveryMinutes(secs / 60);
    else base = t.backupEverySeconds(secs);
    return `${base} · ${t.backupKeeping(keep)}`;
  }

  onMount(() => {
    void load(true);
  });
</script>

<Modal title={t.backups} {onClose} wide>
  <div class="box">
    <p class="muted">{t.backupsIntro}</p>
    {#if error}
      <p class="error" role="alert">{error}</p>
    {/if}
    {#if loading && !status}
      <p class="muted">{t.loading}</p>
    {:else if status && !status.configured}
      <p class="muted empty" data-backups-unconfigured="1">{t.backupsNotConfigured}</p>
    {:else if status}
      <dl class="meta">
        <div class="meta-row">
          <dt>{t.backupLast}</dt>
          <dd data-backup-last>{formatTime(status.last_signed_ms)}</dd>
        </div>
        <div class="meta-row">
          <dt>{t.backupSchedule}</dt>
          <dd>{formatSchedule(status.every_secs, status.keep)}</dd>
        </div>
      </dl>

      {#if status.last_error}
        <p class="error" role="alert">{t.backupLastError(status.last_error)}</p>
      {/if}

      {#if !status.generations.length}
        <p class="muted empty">{t.backupEmpty}</p>
      {:else}
        <ul class="gen-list" aria-label={t.backupGenerations}>
          {#each status.generations as g (g.counter)}
            <li class="gen-row" data-counter={g.counter} data-signed={g.signed ? '1' : '0'}>
              <div class="gen-main">
                <span class="gen-id">#{g.counter}</span>
                <span class="gen-blobs">{t.backupBlobs(g.blob_count)}</span>
                <span class="badge" class:signed={g.signed} class:pending={!g.signed}>
                  {g.signed ? t.backupSigned : t.backupPending}
                </span>
              </div>
              <time class="gen-time" datetime={new Date(g.created).toISOString()}>{formatTime(g.created)}</time>
            </li>
          {/each}
        </ul>
      {/if}
    {/if}

    <div class="buttons">
      {#if status?.configured}
        <button
          type="button"
          class="btn primary"
          data-action="backup-now"
          onclick={() => void runBackupNow()}
          disabled={running || loading}
        >
          {running ? t.backingUp : t.backupNow}
        </button>
      {/if}
      <button type="button" class="btn" class:primary={!status?.configured} onclick={onClose}>{t.close}</button>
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
    padding: 16px 0;
    text-align: center;
  }
  .error {
    margin: 0;
    color: var(--danger, #e05252);
    font-size: 13px;
  }
  .meta {
    margin: 0;
    padding: 10px 14px;
    border-radius: var(--r-ctl);
    box-shadow: inset 0 0 0 1px var(--line-2);
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 13px;
  }
  .meta-row {
    display: flex;
    justify-content: space-between;
    gap: 12px;
  }
  .meta-row dt {
    color: var(--ink-3);
  }
  .meta-row dd {
    margin: 0;
    color: var(--ink);
    font-weight: 500;
    text-align: right;
  }
  .gen-list {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 300px;
    overflow-y: auto;
    border-radius: var(--r-ctl);
    box-shadow: inset 0 0 0 1px var(--line-2);
  }
  .gen-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--line);
    font-size: 13.5px;
  }
  .gen-row:last-child {
    border-bottom: none;
  }
  .gen-main {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }
  .gen-id {
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .gen-blobs {
    color: var(--ink-3);
    font-size: 12.5px;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
  }
  .badge.signed {
    background: color-mix(in srgb, #2e9e5b 18%, transparent);
    color: #2e9e5b;
  }
  .badge.pending {
    background: color-mix(in srgb, var(--danger, #e05252) 15%, transparent);
    color: var(--danger, #e05252);
  }
  .gen-time {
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

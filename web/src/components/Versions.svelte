<script lang="ts">
  // A file's earlier contents (FORMAT.md 15.4), newest first, in the
  // details panel: Download, Restore (the current content becomes a
  // version, so it can be undone) and Delete.
  import { api, startDownload, type FileVersion, type Id } from '../lib/api';
  import { formatDate, formatSize } from '../lib/format';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import Icon from './Icon.svelte';

  let { file, onChanged }: { file: Id; onChanged?: () => void } = $props();

  let list = $state<FileVersion[] | null>(null);
  let busy = $state<Id | null>(null);
  let confirmDelete = $state<Id | null>(null);

  async function load(id: Id) {
    try {
      list = await api.versions(id);
    } catch {
      list = [];
    }
  }

  $effect(() => {
    list = null;
    confirmDelete = null;
    void load(file);
  });

  async function restore(v: FileVersion) {
    busy = v.id;
    try {
      await api.restoreVersion(v.id);
      toasts.show(t.versionRestored(formatDate(v.replaced)));
      onChanged?.();
      await load(file);
    } catch (e) {
      toasts.error(e);
    } finally {
      busy = null;
    }
  }

  async function remove(v: FileVersion) {
    busy = v.id;
    try {
      await api.deleteVersion(v.id);
      confirmDelete = null;
      await load(file);
    } catch (e) {
      toasts.error(e);
    } finally {
      busy = null;
    }
  }
</script>

<section class="versions" aria-label={t.versions}>
  <h3>{t.versions}</h3>
  {#if list === null}
    <p class="muted">…</p>
  {:else if list.length === 0}
    <p class="muted">{t.noVersions}</p>
  {:else}
    <ul>
      {#each list as v (v.id)}
        <li class="v-row" data-version={v.id}>
          <div class="v-text">
            <span class="v-date">{formatDate(v.replaced)}</span>
            <span class="v-size">{formatSize(v.size)}</span>
          </div>
          {#if confirmDelete === v.id}
            <button type="button" class="btn-line small danger-text" disabled={busy !== null} onclick={() => remove(v)}>
              {t.deleteVersionConfirm}
            </button>
            <button type="button" class="icon-btn" aria-label={t.cancel} onclick={() => (confirmDelete = null)}>
              <Icon name="x" size={16} />
            </button>
          {:else}
            <button
              type="button"
              class="icon-btn"
              aria-label={t.download}
              title={t.download}
              onclick={() => startDownload(api.contentUrl(v.id, true))}
            >
              <Icon name="download" size={16} />
            </button>
            <button
              type="button"
              class="icon-btn v-restore"
              aria-label={t.restoreVersion}
              title={t.restoreVersion}
              disabled={busy !== null}
              onclick={() => restore(v)}
            >
              <Icon name="restore" size={16} />
            </button>
            <button
              type="button"
              class="icon-btn"
              aria-label={t.deleteVersion}
              title={t.deleteVersion}
              disabled={busy !== null}
              onclick={() => (confirmDelete = v.id)}
            >
              <Icon name="trash" size={16} />
            </button>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</section>

<style>
  .versions {
    margin: 22px 0 0;
  }
  h3 {
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--muted);
    margin: 0 0 8px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .v-row {
    display: flex;
    align-items: center;
    gap: 4px;
    min-height: 36px;
  }
  .v-text {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .v-date {
    font-size: 13px;
    color: var(--ink);
  }
  .v-size {
    font-size: 12px;
    color: var(--muted);
  }
  .muted {
    font-size: 13px;
    color: var(--muted);
    margin: 0;
  }
  .small {
    height: 28px;
    padding: 0 8px;
    font-size: 12px;
  }
  .danger-text {
    color: var(--danger, #e05252);
  }
</style>

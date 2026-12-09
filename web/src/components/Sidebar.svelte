<script lang="ts">
  import type { Storage } from '../lib/api';
  import { formatSize } from '../lib/format';
  import { t } from '../lib/strings';
  import Icon from './Icon.svelte';

  let {
    storage,
    trashCount = 0,
    current,
    onHome,
    onPhotos,
    onAlbums,
    onTrash,
    onDropHome,
  }: {
    storage: Storage | null;
    trashCount?: number;
    current: 'files' | 'photos' | 'albums' | 'trash';
    onHome: () => void;
    onPhotos: () => void;
    onAlbums: () => void;
    onTrash: () => void;
    onDropHome: (e: DragEvent) => void;
  } = $props();

  let homeDrop = $state(false);

  let totalBytes = $derived(storage ? storage.disk_total || storage.used + storage.disk_free : 0);
  let usedPct = $derived(
    storage && totalBytes > 0
      ? Math.min(100, Math.max(storage.used > 0 ? 1 : 0, (storage.used / totalBytes) * 100))
      : 0,
  );
</script>

<aside class="rail sidebar" aria-label={t.sectionsLabel}>
  <nav class="rail-nav">
    <button
      class="rail-item item"
      class:on={current === 'files'}
      class:drop={homeDrop}
      onclick={onHome}
      ondragover={(e) => {
        if (e.dataTransfer?.types.includes('application/x-kerosene')) {
          e.preventDefault();
          homeDrop = true;
        }
      }}
      ondragleave={() => (homeDrop = false)}
      ondrop={(e) => {
        e.preventDefault();
        homeDrop = false;
        onDropHome(e);
      }}
    >
      <Icon name="files" stroke={current === 'files' ? 1.9 : 1.6} />
      <span>{t.myFiles}</span>
    </button>
    <button class="rail-item item" class:on={current === 'photos'} onclick={onPhotos}>
      <Icon name="photos" stroke={current === 'photos' ? 1.9 : 1.6} />
      <span>{t.photos}</span>
    </button>
    <button class="rail-item item" class:on={current === 'albums'} onclick={onAlbums}>
      <Icon name="albums" stroke={current === 'albums' ? 1.9 : 1.6} />
      <span>{t.albums}</span>
    </button>
    <button class="rail-item item" class:on={current === 'trash'} onclick={onTrash}>
      <Icon name="trash" stroke={current === 'trash' ? 1.9 : 1.6} />
      <span>{t.trash}</span>
      {#if trashCount > 0}<em class="rail-count">{trashCount}</em>{/if}
    </button>
  </nav>

  {#if storage}
    <div
      class="storage"
      role="meter"
      aria-valuemin="0"
      aria-valuemax="100"
      aria-valuenow={Math.round(usedPct)}
      aria-label={t.storageLabel}
    >
      <p class="st-line"><strong>{formatSize(storage.used)}</strong> {t.ofTotal(formatSize(totalBytes))}</p>
      <div class="st-bar"><i style:width="{usedPct}%"></i></div>
    </div>
  {/if}
</aside>

<style>
  .rail {
    grid-area: rail;
    display: flex;
    flex-direction: column;
    padding: 8px 14px 6px 14px;
    min-height: 0;
  }
  .rail-nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .rail-item {
    position: relative;
    display: flex;
    align-items: center;
    gap: 13px;
    height: 42px;
    padding: 0 14px;
    border-radius: 12px;
    color: var(--ink-2);
    font-weight: 500;
    font-size: 14.5px;
    text-align: left;
    transition: background 0.15s, color 0.15s;
  }
  .rail-item:hover {
    color: var(--ink);
    background: color-mix(in srgb, var(--sheet) 55%, transparent);
  }
  .rail-item.on {
    color: var(--ink);
    background: var(--sheet);
    box-shadow: 0 1px 2px rgba(20, 21, 26, 0.05);
  }
  :global(:root[data-theme='dark']) .rail-item.on {
    background: var(--select);
    box-shadow: none;
  }
  .rail-item.drop {
    outline: 2px solid var(--ink);
    background: var(--select);
  }
  .rail-count {
    margin-left: auto;
    font-style: normal;
    font-size: 12.5px;
    color: var(--ink-3);
  }

  .storage {
    margin-top: auto;
    padding: 0 14px 10px;
  }
  .st-line {
    margin: 0 0 9px;
    color: var(--ink-3);
    font-size: 13px;
  }
  .st-line strong {
    color: var(--ink);
    font-weight: 600;
  }
  .st-bar {
    height: 4px;
    border-radius: 4px;
    background: var(--line-2);
    overflow: hidden;
  }
  .st-bar i {
    display: block;
    height: 100%;
    border-radius: 4px;
    background: var(--ink);
  }

  @media (max-width: 760px) {
    .rail {
      display: none;
    }
  }
</style>

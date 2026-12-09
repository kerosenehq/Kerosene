<script lang="ts">
  import { api, type Detail, type Id, type NodeItem } from '../lib/api';
  import { browserDraws, fileKindLabel, fileType, formatDate, formatSize, placeName } from '../lib/format';
  import { typeIcon } from '../lib/icons';
  import { t } from '../lib/strings';
  import FolderGlyph from './FolderGlyph.svelte';
  import Icon from './Icon.svelte';
  import Versions from './Versions.svelte';

  let {
    open = false,
    item,
    selected = [],
    onClose,
    onNavigate,
    onDownload,
    onRename,
    onMove,
    onRestore,
    onChanged,
  }: {
    open?: boolean;
    item: NodeItem | null;
    selected?: NodeItem[];
    onClose: () => void;
    onNavigate: (id: Id) => void;
    onDownload?: (item: NodeItem) => void;
    onRename?: (item: NodeItem) => void;
    onMove?: (item: NodeItem) => void;
    onRestore?: (item: NodeItem) => void;
    /** The item's content changed here (a version restored). */
    onChanged?: () => void;
  } = $props();

  let detail = $state<Detail | null>(null);
  let failed = $state(false);
  let dims = $state<{ w: number; h: number } | null>(null);

  $effect(() => {
    const id = open ? item?.id : undefined;
    detail = null;
    failed = false;
    dims = null;
    if (id === undefined) return;
    let stale = false;
    api
      .detail(id)
      .then((d) => {
        if (!stale) detail = d;
      })
      .catch(() => {
        if (!stale) failed = true;
      });
    return () => {
      stale = true;
    };
  });

  let locationPath = $derived(detail && item ? detail.path.filter((p) => p.id !== item.id) : []);
  let type = $derived(item ? fileType(item.name, item.kind) : 'file');
  let kindLabel = $derived(item ? fileKindLabel(item.name, item.kind, item.mime) : '');
  let isRoot = $derived(item ? item.id === api.home() || item.id === api.photosRoot() : false);
  let previewSrc = $derived.by(() => {
    if (!item || item.trashed) return null;
    if (item.thumb) return api.thumbUrl(item.id, 320);
    if (type === 'image' && browserDraws(item.name) && item.size < 30_000_000) return api.contentUrl(item.id);
    return null;
  });
</script>

{#if open}
  <button type="button" class="d-scrim" aria-label={t.close} onclick={onClose}></button>
{/if}

<aside class="details panel" class:open aria-label={t.details} aria-hidden={!open}>
  <header class="d-head">
    <h2>{t.details}</h2>
    <button type="button" class="icon-btn" aria-label={t.close} onclick={onClose}>
      <Icon name="x" size={20} />
    </button>
  </header>

  <div class="d-body">
    {#if selected.length > 1}
      <div class="d-preview">
        <FolderGlyph width={96} height={78} />
      </div>
      <p class="d-name">{t.itemCount(selected.length)}</p>
      <p class="d-kind">
        {selected
          .slice(0, 3)
          .map((c) => c.name)
          .join(', ')}{selected.length > 3 ? t.andMore : ''}
      </p>
    {:else if item}
      <div class="d-preview">
        {#if type === 'folder'}
          <FolderGlyph width={96} height={78} />
        {:else if previewSrc}
          <img
            src={previewSrc}
            alt=""
            loading="lazy"
            onload={(e) => {
              const img = e.currentTarget as HTMLImageElement;
              if (img.naturalWidth && img.naturalHeight && !item.thumb) {
                dims = { w: img.naturalWidth, h: img.naturalHeight };
              }
            }}
          />
        {:else}
          <span class="tile-big k-{type}">
            <Icon name={typeIcon[type]} size={30} stroke={1.3} />
          </span>
        {/if}
      </div>

      <p class="d-name" title={item.name}>{isRoot ? (item.id === api.home() ? t.myFiles : t.photos) : item.name}</p>
      <p class="d-kind">{kindLabel}</p>

      <dl class="facts">
        <dt>{t.kind}</dt>
        <dd>{kindLabel}</dd>

        {#if item.kind === 'folder'}
          {#if detail?.contents}
            <dt>{t.contents}</dt>
            <dd>{t.contains(detail.contents.files, detail.contents.folders)}</dd>
          {/if}
        {:else}
          <dt>{t.size}</dt>
          <dd>{formatSize(item.size)}</dd>
        {/if}

        {#if dims}
          <dt>{t.dimensions}</dt>
          <dd>{dims.w} × {dims.h}</dd>
        {/if}

        <dt>{t.modifiedLabel}</dt>
        <dd>{formatDate(item.modified)}</dd>

        {#if item.trashed}
          <dt>{t.colTrashed}</dt>
          <dd>{formatDate(item.trashed)}</dd>
        {/if}

        <dt>{t.location}</dt>
        <dd class="path">
          {#if item.trashed}
            {t.trash}
          {:else if detail && locationPath.length}
            {#each locationPath as p, i (p.id)}
              {#if i > 0}<span class="sep"> / </span>{/if}
              <button type="button" class="loc-link" onclick={() => onNavigate(p.id)}>{placeName(p)}</button>
            {/each}
          {:else if detail}
            {t.myFiles}
          {:else if failed}
            —
          {:else}
            …
          {/if}
        </dd>
      </dl>

      {#if !isRoot}
        <div class="d-actions">
          {#if item.trashed}
            {#if onRestore}
              <button type="button" class="btn-ink" onclick={() => onRestore(item)}>
                <Icon name="restore" size={18} stroke={2} />{t.restore}
              </button>
            {/if}
          {:else}
            {#if onDownload}
              <button type="button" class="btn-ink" onclick={() => onDownload(item)}>
                <Icon name="download" size={18} stroke={2} />{t.download}
              </button>
            {/if}
            {#if onRename}
              <button type="button" class="btn-line" aria-label={t.rename} title={t.rename} onclick={() => onRename(item)}>
                <Icon name="pencil" size={18} />
              </button>
            {/if}
            {#if onMove}
              <button type="button" class="btn-line" aria-label={t.move} title={t.move} onclick={() => onMove(item)}>
                <Icon name="folderMove" size={18} />
              </button>
            {/if}
          {/if}
        </div>
      {/if}

      {#if item.kind !== 'folder' && !item.trashed}
        <Versions file={item.id} {onChanged} />
      {/if}

      <div class="d-seal">
        <span class="seal-ic"><Icon name="shield" size={20} /></span>
        <div>
          <strong>{t.encryptedTitle}</strong>
          {t.encryptedBody(item.kind === 'folder')}
        </div>
      </div>
    {/if}
  </div>
</aside>

<style>
  .d-scrim {
    display: none;
  }
  .details {
    grid-area: details;
    width: 0;
    overflow: hidden;
    min-height: 0;
    display: flex;
    flex-direction: column;
    background: var(--sheet);
    border-radius: var(--r-sheet);
    transition: width 0.28s var(--ease), margin 0.28s var(--ease);
  }
  .details.open {
    width: 336px;
    margin-left: 14px;
    box-shadow: var(--shadow-sheet);
  }
  .details > * {
    width: 336px;
  }
  .d-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 18px 14px 6px 24px;
    flex: none;
  }
  .d-head h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
  .d-body {
    padding: 8px 24px 24px;
    overflow-y: auto;
    flex: 1;
    min-height: 0;
    scrollbar-width: thin;
  }
  .d-preview {
    aspect-ratio: 4 / 3;
    border-radius: 14px;
    background: var(--hover);
    display: grid;
    place-items: center;
    overflow: hidden;
    margin-bottom: 18px;
  }
  .d-preview img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: block;
  }
  .tile-big {
    width: 70px;
    height: 84px;
    border-radius: 14px;
    display: grid;
    place-items: center;
    background: var(--sheet);
    box-shadow: inset 0 0 0 1px var(--line);
  }
  .d-name {
    margin: 0;
    font-size: 19px;
    line-height: 1.25;
    font-weight: 600;
    letter-spacing: -0.015em;
    overflow-wrap: anywhere;
  }
  .d-kind {
    margin: 4px 0 18px;
    color: var(--ink-3);
    font-size: 13px;
  }
  .facts {
    margin: 0;
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 11px 18px;
    font-size: 13.5px;
  }
  .facts dt {
    color: var(--ink-3);
  }
  .facts dd {
    margin: 0;
    text-align: right;
    color: var(--ink);
    overflow-wrap: anywhere;
  }
  .loc-link {
    color: var(--ink);
    text-decoration: underline;
    text-decoration-color: var(--line-2);
    text-underline-offset: 2px;
  }
  .loc-link:hover {
    text-decoration-color: var(--ink);
  }
  .sep {
    color: var(--ink-3);
  }
  .d-actions {
    display: flex;
    gap: 8px;
    margin-top: 18px;
  }
  .d-actions .btn-ink {
    flex: 1;
    justify-content: center;
  }
  .d-seal {
    display: flex;
    gap: 12px;
    margin-top: 22px;
    padding: 14px;
    border-radius: 14px;
    background: var(--hover);
    color: var(--ink-2);
    font-size: 13px;
    line-height: 1.45;
  }
  .seal-ic {
    color: var(--ok);
    margin-top: 1px;
    flex: none;
  }
  .d-seal strong {
    display: block;
    color: var(--ink);
    font-weight: 600;
    margin-bottom: 2px;
  }

  @media (max-width: 760px) {
    .d-scrim {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 69;
      background: rgba(0, 0, 0, 0.45);
    }
    .details {
      position: fixed;
      inset: auto 0 0 0;
      z-index: 70;
      border-radius: 26px 26px 0 0;
      max-height: 82dvh;
      width: auto;
      margin: 0;
      box-shadow: var(--shadow-pop);
      transition: none;
    }
    .details.open {
      width: auto;
      margin: 0;
    }
    .details:not(.open) {
      display: none;
    }
    .details > * {
      width: auto;
    }
    .d-head .icon-btn {
      width: 44px;
      height: 44px;
    }
    .d-body {
      padding-bottom: calc(24px + env(safe-area-inset-bottom));
    }
  }
</style>

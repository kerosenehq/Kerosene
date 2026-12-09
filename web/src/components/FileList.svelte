<script lang="ts">
  // A virtualized list or grid: only the rows in view exist in the DOM, so a
  // folder of 100,000 items scrolls like one of 100.
  import { onMount } from 'svelte';
  import { api, type Id, type NodeItem } from '../lib/api';
  import { placeholder } from '../lib/placeholder.svelte';
  import { fileType, formatRowDate, formatSize, placeName } from '../lib/format';
  import { typeIcon } from '../lib/icons';
  import { t } from '../lib/strings';
  import FolderGlyph from './FolderGlyph.svelte';
  import Icon from './Icon.svelte';

  type SortKey = 'name' | 'modified' | 'size';
  type Mods = { shiftKey: boolean; ctrlKey: boolean; metaKey: boolean };

  let {
    items,
    view,
    mode = 'folder',
    selection,
    focus,
    sortKey,
    sortDir,
    columns = $bindable(1),
    onOpen,
    onSelect,
    onSelectAll,
    onSort,
    onContext,
    onDownload,
    onRestore,
    onDragItems,
    onDropOn,
    onLocation,
  }: {
    items: NodeItem[];
    view: 'list' | 'grid';
    mode?: 'folder' | 'search' | 'trash';
    selection: Set<Id>;
    focus: number;
    sortKey: SortKey;
    sortDir: 1 | -1;
    columns?: number;
    onOpen: (item: NodeItem, index: number) => void;
    onSelect: (index: number, e: Mods | null, toggle?: boolean) => void;
    onSelectAll: () => void;
    onSort: (key: SortKey) => void;
    onContext: (index: number, x: number, y: number) => void;
    onDownload: (item: NodeItem) => void;
    onRestore: (item: NodeItem) => void;
    onDragItems: (index: number, e: DragEvent) => void;
    onDropOn: (folder: NodeItem, e: DragEvent) => void;
    onLocation: (folderId: Id) => void;
  } = $props();

  const GRID_MIN_W = 176;
  const GRID_GAP = 14;
  const OVERSCAN = 6;

  const phoneQuery = matchMedia('(max-width: 760px)');
  let phone = $state(phoneQuery.matches);
  let ROW = $derived(phone ? 56 : 44);

  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let height = $state(600);
  let width = $state(800);
  let dropTarget = $state<Id | null>(null);

  onMount(() => {
    const onMedia = () => (phone = phoneQuery.matches);
    phoneQuery.addEventListener('change', onMedia);
    const ro = new ResizeObserver(([e]) => {
      height = e.contentRect.height;
      width = e.contentRect.width;
    });
    if (scroller) ro.observe(scroller);
    return () => {
      ro.disconnect();
      phoneQuery.removeEventListener('change', onMedia);
    };
  });

  let padX = $derived(phone ? 8 : 20);
  let innerW = $derived(Math.max(180, width - padX * 2));
  let gridCols = $derived(Math.max(1, Math.floor((innerW + GRID_GAP) / ((phone ? 150 : GRID_MIN_W) + GRID_GAP))));
  let cardW = $derived((innerW - GRID_GAP * (gridCols - 1)) / gridCols);
  let cardH = $derived(Math.round((cardW - 16) * 0.75 + 78));
  let gridRowH = $derived(cardH + GRID_GAP);

  $effect(() => {
    columns = view === 'grid' ? gridCols : 1;
  });

  let wide = $derived(mode === 'search');
  let rowH = $derived(view === 'grid' ? gridRowH : ROW);
  let rowCount = $derived(Math.ceil(items.length / columns));
  let first = $derived(Math.max(0, Math.floor(scrollTop / rowH) - OVERSCAN));
  let last = $derived(Math.min(rowCount, Math.ceil((scrollTop + height) / rowH) + OVERSCAN));
  let rows = $derived(Array.from({ length: Math.max(0, last - first) }, (_, i) => first + i));
  let selectAllState = $derived<'false' | 'true' | 'mixed'>(
    selection.size === 0 ? 'false' : items.length > 0 && selection.size === items.length ? 'true' : 'mixed',
  );

  // Keep the focused item in view.
  $effect(() => {
    if (!scroller || focus < 0) return;
    const r = Math.floor(focus / columns);
    const top = r * rowH;
    if (top < scroller.scrollTop) scroller.scrollTop = top;
    else if (top + rowH > scroller.scrollTop + height) scroller.scrollTop = top + rowH - height;
  });

  // One set of listeners on the container (event delegation): rows are
  // recycled while scrolling, so they carry only a data-i attribute.
  function hit(e: Event): { i: number; item: NodeItem; el: HTMLElement } | null {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-i]');
    if (!el) return null;
    const i = Number(el.dataset.i);
    const item = items[i];
    return item ? { i, item, el } : null;
  }

  function onClick(e: MouseEvent) {
    const h = hit(e);
    if (!h) return;
    const target = e.target as HTMLElement;
    if (target.closest('.cb')) {
      e.stopPropagation();
      onSelect(h.i, null, true);
    } else if (target.closest('.act-download')) {
      e.stopPropagation();
      onDownload(h.item);
    } else if (target.closest('.act-restore')) {
      e.stopPropagation();
      onRestore(h.item);
    } else if (target.closest('.more')) {
      e.stopPropagation();
      const r = target.closest('.more')!.getBoundingClientRect();
      onContext(h.i, r.left, r.bottom + 4);
    } else if (target.closest('.loc')) {
      e.stopPropagation();
      if (mode !== 'trash' && h.item.parent) onLocation(h.item.parent.id);
    } else if (phone) {
      // On phones a tap opens unless a selection is active.
      if (selection.size > 0) onSelect(h.i, null, true);
      else onOpen(h.item, h.i);
    } else {
      onSelect(h.i, e);
    }
  }

  function onDblClick(e: MouseEvent) {
    const h = hit(e);
    if (h && !(e.target as HTMLElement).closest('.cb, .acts, .loc, .more')) onOpen(h.item, h.i);
  }

  function onKeyDown(e: KeyboardEvent) {
    if (e.key !== 'Enter') return;
    const h = hit(e);
    if (h && !(e.target as HTMLElement).closest('button')) {
      e.preventDefault();
      onOpen(h.item, h.i);
    }
  }

  function onContextMenu(e: MouseEvent) {
    const h = hit(e);
    if (!h) return;
    e.preventDefault();
    onContext(h.i, e.clientX, e.clientY);
  }

  function onDragStart(e: DragEvent) {
    const h = hit(e);
    if (h && mode !== 'trash') onDragItems(h.i, e);
  }

  function accepts(e: DragEvent): boolean {
    const types = e.dataTransfer?.types ?? [];
    return mode !== 'trash' && (types.includes('application/x-kerosene') || types.includes('Files'));
  }

  function onDragOver(e: DragEvent) {
    const h = hit(e);
    if (!h || h.item.kind !== 'folder' || !accepts(e) || selection.has(h.item.id)) {
      dropTarget = null;
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer!.dropEffect = e.dataTransfer!.types.includes('Files') ? 'copy' : 'move';
    dropTarget = h.item.id;
  }

  function onDrop(e: DragEvent) {
    const h = hit(e);
    const target = dropTarget;
    dropTarget = null;
    if (!h || target === null || h.item.id !== target) return;
    e.preventDefault();
    e.stopPropagation();
    onDropOn(h.item, e);
  }

  let dateLabel = $derived(mode === 'trash' ? t.colTrashed : t.colModified);
  const dateOf = (item: NodeItem) => (mode === 'trash' ? (item.trashed ?? 0) : item.modified);

  function onThumbError(e: Event) {
    const img = e.currentTarget as HTMLImageElement;
    const tries = Number(img.dataset.retry ?? '0');
    if (tries >= 2) return;
    img.dataset.retry = String(tries + 1);
    const base = img.src.split('?')[0];
    setTimeout(() => {
      if (img.isConnected) img.src = `${base}?r=${tries + 1}`;
    }, 1000 * (tries + 1));
  }
</script>

{#if view === 'list'}
  <div class="list-head" class:wide role="row">
    <span class="cb-cell">
      <button
        type="button"
        class="cb"
        role="checkbox"
        aria-checked={selectAllState}
        aria-label={t.selectAll}
        onclick={onSelectAll}
      >
        <Icon name="check" size={13} stroke={2.8} />
      </button>
    </span>
    <span class="lh-cell" role="columnheader" aria-sort={sortKey === 'name' ? (sortDir === 1 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" class="lh-btn lh-name" class:sort={sortKey === 'name'} onclick={() => onSort('name')}>
        {t.colName}
        {#if sortKey === 'name'}
          <Icon name={sortDir === 1 ? 'arrowUp' : 'arrowDown'} size={14} stroke={2} />
        {/if}
      </button>
    </span>
    {#if wide}
      <span class="lh-loc" role="columnheader">{t.colLocation}</span>
    {/if}
    <span class="lh-cell" role="columnheader" aria-sort={sortKey === 'modified' ? (sortDir === 1 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" class="lh-btn lh-mod" class:sort={sortKey === 'modified'} onclick={() => onSort('modified')}>
        {dateLabel}
        {#if sortKey === 'modified'}
          <Icon name={sortDir === 1 ? 'arrowUp' : 'arrowDown'} size={14} stroke={2} />
        {/if}
      </button>
    </span>
    <span class="lh-cell lh-cell-size hcell size" role="columnheader" aria-sort={sortKey === 'size' ? (sortDir === 1 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" class="lh-btn lh-size" class:sort={sortKey === 'size'} onclick={() => onSort('size')}>
        {#if sortKey === 'size'}
          <Icon name={sortDir === 1 ? 'arrowUp' : 'arrowDown'} size={14} stroke={2} />
        {/if}
        {t.colSize}
      </button>
    </span>
    <span class="lh-act"></span>
  </div>
{/if}

<div
  class="rows scroller"
  class:grid-mode={view === 'grid'}
  class:selecting={selection.size > 1}
  bind:this={scroller}
  onscroll={() => (scrollTop = scroller!.scrollTop)}
  onclick={onClick}
  ondblclick={onDblClick}
  onkeydown={onKeyDown}
  oncontextmenu={onContextMenu}
  ondragstart={onDragStart}
  ondragover={onDragOver}
  ondragleave={(e) => !scroller?.contains(e.relatedTarget as Node) && (dropTarget = null)}
  ondrop={onDrop}
  ondragend={() => (dropTarget = null)}
  role="grid"
  aria-label={t.myFiles}
  aria-rowcount={items.length}
  tabindex="-1"
>
  <div class="space" style:height="{rowCount * rowH + (view === 'grid' ? 24 : 90)}px">
    {#if view === 'list'}
      <!-- Unkeyed: a fixed pool of rows is reused and updated in place. -->
      {#each rows as i}
        {@const item = items[i]}
        {@const type = fileType(item.name, item.kind)}
        {@const sel = selection.has(item.id)}
        <div
          class="row"
          class:wide
          class:sel
          class:selected={sel}
          class:focused={focus === i}
          class:drop={dropTarget === item.id}
          style:transform="translateY({i * ROW}px)"
          style:height="{ROW}px"
          role="row"
          aria-selected={sel}
          data-i={i}
          title={item.name}
          tabindex="0"
          draggable={mode !== 'trash'}
        >
          <span class="cb-cell">
            <button
              type="button"
              class="cb check"
              role="checkbox"
              aria-checked={sel ? 'true' : 'false'}
              aria-label={t.selectItem(item.name)}
              tabindex="-1"
            >
              <Icon name="check" size={13} stroke={2.8} />
            </button>
          </span>
          <div class="name">
            <span class="ti k-{type}">
              {#if type === 'folder'}
                <FolderGlyph width={20} height={16} />
              {:else}
                <Icon name={typeIcon[type]} size={20} stroke={1.7} />
              {/if}
            </span>
            <span class="text">{item.name}</span>
          </div>
          {#if wide}
            <div class="location">
              {#if item.parent}
                <button type="button" class="loc">{placeName(item.parent)}</button>
              {/if}
            </div>
          {/if}
          <div class="mod">{formatRowDate(dateOf(item))}</div>
          <div class="size">{item.kind === 'file' ? formatSize(item.size) : '—'}</div>
          <div class="acts">
            {#if mode === 'trash'}
              <button type="button" class="icon-btn act-restore" aria-label={t.restore} title={t.restore}>
                <Icon name="restore" size={18} />
              </button>
            {:else}
              <button type="button" class="icon-btn act-download" aria-label={t.download} title={t.download}>
                <Icon name="download" size={18} />
              </button>
            {/if}
            <button type="button" class="icon-btn more" aria-label={t.more} title={t.more}>
              <Icon name="more" size={18} />
            </button>
          </div>
        </div>
      {/each}
    {:else}
      {#each rows as r (r)}
        {#each items.slice(r * columns, r * columns + columns) as item, c (item.id)}
          {@const i = r * columns + c}
          {@const type = fileType(item.name, item.kind)}
          {@const sel = selection.has(item.id)}
          <div
            class="tile"
            class:sel
            class:selected={sel}
            class:focused={focus === i}
            class:drop={dropTarget === item.id}
            style:transform="translate({c * (cardW + GRID_GAP)}px, {10 + r * gridRowH}px)"
            style:width="{cardW}px"
            style:height="{cardH}px"
            role="gridcell"
            aria-selected={sel}
            data-i={i}
            title={item.name}
            tabindex="0"
            draggable={mode !== 'trash'}
          >
            <span class="cb-cell tcb">
              <button
                type="button"
                class="cb check"
                role="checkbox"
                aria-checked={sel ? 'true' : 'false'}
                aria-label={t.selectItem(item.name)}
                tabindex="-1"
              >
                <Icon name="check" size={13} stroke={2.8} />
              </button>
            </span>
            <div class="g-name">
              {#if item.thumb}
                {@const ph = placeholder(item.hash)}
                <div class="ti art photo" style:background-image={ph ? `url(${ph})` : null}>
                  <img src={api.thumbUrl(item.id)} alt="" decoding="async" draggable="false" onerror={onThumbError} />
                </div>
              {:else}
                <div class="ti art k-{type}">
                  {#if type === 'folder'}
                    <FolderGlyph width={64} height={52} />
                  {:else}
                    <Icon name={typeIcon[type]} size={44} stroke={1.2} />
                  {/if}
                </div>
              {/if}
              <span class="tname">{item.name}</span>
            </div>
            <div class="tmod">{formatRowDate(dateOf(item))}</div>
          </div>
        {/each}
      {/each}
    {/if}
  </div>
</div>

<style>
  .list-head,
  .row {
    display: grid;
    grid-template-columns: 40px minmax(0, 1fr) 150px 96px 84px;
    align-items: center;
    column-gap: 12px;
  }
  .list-head.wide,
  .row.wide {
    grid-template-columns: 40px minmax(0, 1fr) minmax(110px, 180px) 150px 96px 84px;
  }
  .list-head {
    flex: none;
    height: 40px;
    margin: 0 20px;
    padding: 0 12px 0 4px;
    border-bottom: 1px solid var(--line);
    color: var(--ink-3);
    font-size: 13px;
    font-weight: 500;
  }
  .lh-cell {
    display: flex;
    align-items: center;
  }
  .lh-cell-size {
    justify-content: flex-end;
  }
  .lh-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    justify-self: start;
    color: var(--ink-3);
    font-weight: 500;
    padding: 4px 6px;
    margin-left: -6px;
    border-radius: 6px;
  }
  .lh-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }
  .lh-btn.sort {
    color: var(--ink);
    font-weight: 600;
  }
  .lh-size {
    justify-self: end;
    margin-left: 0;
    margin-right: -6px;
  }
  .lh-loc {
    color: var(--ink-3);
  }

  .rows {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    outline: none;
    contain: strict;
    scrollbar-width: thin;
  }
  .space {
    position: relative;
    margin: 0 20px;
  }

  .row {
    position: absolute;
    left: 0;
    right: 0;
    contain: layout style paint;
    padding: 0 12px 0 4px;
    border-bottom: 1px solid var(--line);
    cursor: default;
    user-select: none;
  }
  .row:hover {
    background: var(--hover);
  }
  .row.sel {
    background: var(--select);
  }
  .row.drop,
  .tile.drop {
    background: var(--select);
    outline: 2px solid var(--ink);
    outline-offset: -2px;
  }

  .row .name {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .row .name .text {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .row .mod,
  .row .size {
    color: var(--ink-2);
    font-size: 13.5px;
    white-space: nowrap;
  }
  .row .size {
    text-align: right;
  }
  .row .location {
    min-width: 0;
    overflow: hidden;
  }
  .loc {
    max-width: 100%;
    padding: 3px 6px;
    margin-left: -6px;
    border-radius: 6px;
    color: var(--ink-2);
    font-size: 13px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .loc:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .row .acts {
    display: flex;
    justify-content: flex-end;
    gap: 2px;
    opacity: 0;
    transition: opacity 0.12s;
  }
  .row:hover .acts,
  .row.sel .acts,
  .row:focus-within .acts {
    opacity: 1;
  }
  .row .acts .icon-btn {
    width: 32px;
    height: 32px;
  }

  /* Checkbox: its own column, never overlaps the icon */
  .cb-cell {
    display: grid;
    place-items: center;
  }
  .cb {
    position: relative;
    display: grid;
    place-items: center;
    width: 18px;
    height: 18px;
    border-radius: 5px;
    box-shadow: inset 0 0 0 1.5px var(--line-2);
    background: var(--sheet);
    color: var(--btn-ink);
    opacity: 0;
    transition: opacity 0.1s, background 0.1s;
  }
  .cb :global(.ic) {
    opacity: 0;
  }
  .cb:hover {
    box-shadow: inset 0 0 0 1.5px var(--ink-3);
  }
  .row:hover .cb,
  .tile:hover .cb,
  .list-head .cb,
  .selecting .cb,
  .cb[aria-checked='true'],
  .cb[aria-checked='mixed'],
  .cb:focus-visible {
    opacity: 1;
  }
  .cb[aria-checked='true'],
  .cb[aria-checked='mixed'] {
    background: var(--btn-bg);
    box-shadow: none;
  }
  .cb[aria-checked='true'] :global(.ic) {
    opacity: 1;
  }
  .cb[aria-checked='mixed']::after {
    content: '';
    position: absolute;
    left: 4.5px;
    top: 8px;
    width: 9px;
    height: 2px;
    border-radius: 2px;
    background: var(--btn-ink);
  }

  /* Type icon */
  .ti {
    width: 20px;
    height: 20px;
    flex: none;
    display: grid;
    place-items: center;
  }

  /* Grid view cards */
  .tile {
    position: absolute;
    top: 0;
    left: 0;
    contain: layout style paint;
    display: flex;
    flex-direction: column;
    align-items: stretch;
    padding: 8px 8px 12px;
    border-radius: 16px;
    cursor: default;
    user-select: none;
  }
  .tile:hover {
    background: var(--hover);
  }
  .tile.sel {
    background: var(--select);
  }
  .tcb {
    position: absolute;
    top: 14px;
    left: 14px;
    z-index: 1;
  }
  .g-name {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
    min-width: 0;
  }
  .tile .ti {
    width: 100%;
    height: auto;
    aspect-ratio: 4 / 3;
    border-radius: 12px;
    background: var(--hover);
    overflow: hidden;
  }
  .tile .ti.photo {
    background-size: cover;
    background-position: center;
  }
  .tile .ti img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    border-radius: 12px;
    display: block;
  }
  .tname {
    padding: 0 4px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tmod {
    padding: 0 4px;
    font-size: 12.5px;
    color: var(--ink-3);
    white-space: nowrap;
  }

  @media (max-width: 760px) {
    .list-head {
      display: none;
    }
    .space {
      margin: 0 8px;
    }
    .row,
    .row.wide {
      grid-template-columns: 0 minmax(0, 1fr) auto;
      column-gap: 0;
      padding: 0 4px 0 8px;
    }
    .selecting .row,
    .selecting .row.wide {
      grid-template-columns: 36px minmax(0, 1fr) auto;
    }
    .row .cb-cell {
      overflow: hidden;
    }
    .row .cb,
    .row:hover .cb {
      opacity: 0;
    }
    .selecting .row .cb-cell {
      overflow: visible;
    }
    .selecting .row .cb,
    .row .cb[aria-checked='true'] {
      opacity: 1;
    }
    .row .name {
      gap: 14px;
    }
    .row .ti {
      width: 22px;
      height: 22px;
    }
    .row .mod,
    .row .size,
    .row .location {
      display: none;
    }
    .row .acts {
      opacity: 1;
    }
    .row .acts .act-download,
    .row .acts .act-restore {
      display: none;
    }
    .row .acts .icon-btn {
      width: 44px;
      height: 44px;
    }
  }
</style>

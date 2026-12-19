<script lang="ts">
  // The album grid: stacked cover cards with name, item count and date span.
  import { api, type Album } from '../lib/api';
  import { averageColor, placeholder, prepare, ready } from '../lib/placeholder.svelte';
  import { t } from '../lib/strings';
  import ContextMenu, { type MenuItem } from './ContextMenu.svelte';
  import Icon from './Icon.svelte';

  let {
    reloadKey = 0,
    onOpen,
    onNew,
    onDownload,
    onRename,
    onDelete,
  }: {
    reloadKey?: number;
    onOpen: (album: Album) => void;
    onNew: () => void;
    onDownload: (album: Album) => void;
    onRename: (album: Album) => void;
    onDelete: (album: Album) => void;
  } = $props();

  let albums = $state.raw<Album[]>([]);
  let loaded = $state(false);
  let menu = $state<{ x: number; y: number; items: MenuItem[] } | null>(null);

  $effect(() => {
    void reloadKey;
    void api
      .albums()
      .then((a) => {
        prepare(a.map((x) => x.cover?.hash ?? null));
        albums = a;
        loaded = true;
      })
      .catch(() => {});
  });

  const dateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', year: 'numeric', timeZone: 'UTC' });
  function span(a: Album): string {
    if (a.newest == null || a.oldest == null) return '';
    return t.albumSpan(dateFmt.format(new Date(a.oldest)), dateFmt.format(new Date(a.newest)));
  }

  function openMenu(e: MouseEvent, a: Album) {
    e.preventDefault();
    e.stopPropagation();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    menu = {
      x: e.type === 'contextmenu' ? e.clientX : r.left,
      y: e.type === 'contextmenu' ? e.clientY : r.bottom + 4,
      items: [
        { label: t.open, icon: 'albums', run: () => onOpen(a) },
        ...(a.count > 0 ? [{ label: t.downloadAlbum, icon: 'download' as const, run: () => onDownload(a) }] : []),
        { label: t.renameAlbum, icon: 'pencil', run: () => onRename(a) },
        { label: t.deleteAlbum, icon: 'trash', danger: true, run: () => onDelete(a) },
      ],
    };
  }
</script>

<div class="albums-wrap">
  {#if loaded && albums.length === 0}
    <div class="empty">
      <div class="art"><Icon name="albums" size={40} stroke={1.3} /></div>
      <p class="big">{t.albumsEmpty}</p>
      <p>{t.albumsHint}</p>
      <button type="button" class="btn-ink" onclick={onNew}>
        <Icon name="plus" size={18} stroke={2} />{t.newAlbum}
      </button>
    </div>
  {:else}
    <div class="albums" role="list">
      {#each albums as a (a.id)}
        {@const ph = ready.version >= 0 ? placeholder(a.cover?.hash) : null}
        <div class="album card" oncontextmenu={(e) => openMenu(e, a)} role="listitem">
          <button
            type="button"
            class="album-stack"
            onclick={() => onOpen(a)}
            aria-label={a.name}
          >
            <span class="stack-card back2" style:background-color={averageColor(a.cover?.hash)}></span>
            <span class="stack-card back1" style:background-color={averageColor(a.cover?.hash)}></span>
            <span
              class="stack-card front"
              style:background-color={averageColor(a.cover?.hash)}
              style:background-image={ph ? `url(${ph})` : null}
            >
              {#if a.cover?.thumb}
                <img src={api.thumbUrl(a.cover.id)} alt="" decoding="async" draggable="false" />
              {:else if !a.cover}
                <Icon name="albums" size={38} stroke={1.3} />
              {/if}
            </span>
          </button>
          <div class="meta">
            <div class="text">
              <button type="button" class="name" onclick={() => onOpen(a)} title={a.name}>
                <strong>{a.name}</strong>
              </button>
              <small class="sub">{[t.photoCount(a.count), span(a)].filter(Boolean).join(' · ')}</small>
            </div>
            <button
              type="button"
              class="icon-btn album-more"
              aria-label={t.albumMenu}
              title={t.albumMenu}
              onclick={(e) => openMenu(e, a)}
            >
              <Icon name="more" size={18} />
            </button>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>

{#if menu}
  <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => (menu = null)} />
{/if}

<style>
  .albums-wrap {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    position: relative;
  }
  .albums {
    padding: 4px 28px 100px 32px;
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 26px 18px;
    align-content: start;
  }
  .album {
    text-align: left;
    min-width: 0;
  }
  .album-stack {
    position: relative;
    display: block;
    width: 100%;
    aspect-ratio: 1;
    margin-bottom: 12px;
  }
  .stack-card {
    position: absolute;
    inset: 0;
    border-radius: 14px;
    background-color: var(--hover);
    overflow: hidden;
    display: grid;
    place-items: center;
    color: var(--ink-3);
    transition: transform 0.3s var(--ease);
  }
  .stack-card.back2 {
    transform: translate(10px, -8px) rotate(3deg) scale(0.94);
    opacity: 0.45;
    box-shadow: inset 0 0 0 1px var(--line);
  }
  .stack-card.back1 {
    transform: translate(5px, -4px) rotate(1.5deg) scale(0.97);
    opacity: 0.72;
    box-shadow: inset 0 0 0 1px var(--line);
  }
  .stack-card.front {
    background-size: cover;
    background-position: center;
    box-shadow: inset 0 0 0 1px var(--line);
  }
  .stack-card.front img {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: block;
  }
  .album:hover .stack-card.back2 {
    transform: translate(14px, -10px) rotate(4deg) scale(0.94);
  }
  .album:hover .stack-card.front {
    transform: translateY(-2px);
  }

  .meta {
    display: flex;
    align-items: flex-start;
    gap: 4px;
  }
  .text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .name {
    text-align: left;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .name strong {
    display: block;
    font-weight: 600;
    font-size: 15px;
    color: var(--ink);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sub {
    color: var(--ink-3);
    font-size: 13px;
  }
  .album-more {
    width: 32px;
    height: 32px;
    flex: none;
  }

  .empty {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 24px;
    text-align: center;
    color: var(--ink-2);
  }
  .empty p {
    margin: 0;
    max-width: 420px;
  }
  .empty .btn-ink {
    margin-top: 12px;
  }
  .art {
    display: grid;
    place-items: center;
    width: 80px;
    height: 80px;
    margin-bottom: 8px;
    border-radius: 22px;
    background: var(--hover);
    color: var(--ink-3);
  }
  .big {
    color: var(--ink);
    font-weight: 600;
    font-size: 16px;
  }

  @media (max-width: 760px) {
    .albums {
      padding: 4px 18px 30px;
      grid-template-columns: 1fr 1fr;
      gap: 20px 14px;
    }
  }
</style>

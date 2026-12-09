<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { api, type Id, type Listing } from '../lib/api';
  import { t } from '../lib/strings';
  import FolderGlyph from './FolderGlyph.svelte';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  let {
    ids,
    start,
    onMove,
    onClose,
  }: { ids: Id[]; start: Id; onMove: (target: Id, name: string) => Promise<void>; onClose: () => void } = $props();

  let listing = $state<Listing | null>(null);
  let error = $state('');
  let busy = $state(false);
  const moving = new Set(untrack(() => ids));

  async function open(id: Id) {
    try {
      listing = await api.list(id);
      error = '';
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  }

  onMount(() => void open(start));

  let folders = $derived((listing?.children ?? []).filter((c) => c.kind === 'folder'));
  // A folder cannot go into itself or below itself.
  let blocked = $derived(!listing || moving.has(listing.folder.id) || listing.path.some((p) => moving.has(p.id)));
  let here = $derived(listing ? (listing.folder.id === api.home() ? t.myFiles : listing.folder.name) : '');

  async function move() {
    if (!listing || blocked) return;
    busy = true;
    try {
      await onMove(listing.folder.id, here);
      onClose();
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t.moveTitle(ids.length)} {onClose} wide>
  <nav class="crumbs">
    {#if listing}
      {#each [...listing.path, { id: listing.folder.id, name: listing.folder.name }] as c, i (c.id)}
        {#if i > 0}<Icon name="chevronRight" size={14} />{/if}
        <button class="crumb" onclick={() => open(c.id)}>{c.id === api.home() ? t.myFiles : c.name}</button>
      {/each}
    {/if}
  </nav>
  <div class="list">
    {#each folders as f (f.id)}
      <button class="folder" disabled={moving.has(f.id)} onclick={() => open(f.id)}>
        <span class="ficon"><FolderGlyph width={20} height={16} /></span>
        <span class="name">{f.name}</span>
        <Icon name="chevronRight" size={16} />
      </button>
    {:else}
      <p class="none">{listing ? t.emptyFolder : t.loading}</p>
    {/each}
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  <div class="buttons">
    <button class="btn" onclick={onClose}>{t.cancel}</button>
    <button class="btn primary" disabled={blocked || busy} onclick={move}>{t.moveHere}</button>
  </div>
</Modal>

<style>
  .crumbs {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 2px;
    color: var(--faint);
  }
  .crumb {
    border: 0;
    background: none;
    padding: 3px 6px;
    border-radius: 6px;
    color: var(--muted);
    cursor: pointer;
    font-weight: 600;
  }
  .crumb:hover {
    background: var(--hover);
    color: var(--text);
  }
  .list {
    min-height: 180px;
    max-height: 42vh;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .folder {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border: 0;
    border-bottom: 1px solid var(--border);
    background: none;
    cursor: pointer;
    text-align: left;
    color: var(--faint);
  }
  .folder:hover:not(:disabled) {
    background: var(--hover);
  }
  .folder:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .ficon {
    color: var(--folder);
    display: grid;
  }
  .name {
    flex: 1;
    color: var(--text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .none {
    padding: 16px;
    color: var(--faint);
    margin: 0;
  }
</style>

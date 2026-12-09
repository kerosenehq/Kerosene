<script lang="ts">
  // "Add to album": pick an album, or name a new one that is created with
  // the selection in it (one write).
  import { onMount } from 'svelte';
  import { api, type Album, type Id } from '../lib/api';
  import { averageColor, placeholder, prepare, ready } from '../lib/placeholder.svelte';
  import { t } from '../lib/strings';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  let { ids, onDone, onClose }: { ids: Id[]; onDone: (album: { id: Id; name: string }, added: number, created: boolean) => void; onClose: () => void } = $props();

  let albums = $state.raw<Album[]>([]);
  let name = $state('');
  let error = $state('');
  let busy = $state(false);

  onMount(() => {
    void api.albums().then((a) => {
      prepare(a.map((x) => x.cover?.hash ?? null));
      albums = a;
    });
  });

  async function add(a: Album) {
    if (busy) return;
    busy = true;
    try {
      const r = await api.albumAdd(a.id, ids);
      onDone({ id: a.id, name: a.name }, r.added, false);
      onClose();
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function create(e: SubmitEvent) {
    e.preventDefault();
    const n = name.trim().normalize('NFC');
    if (!n || busy) return;
    if (albums.some((a) => a.name === n)) {
      error = t.albumNameTaken;
      return;
    }
    busy = true;
    try {
      const r = await api.createAlbum(n, ids);
      onDone({ id: r.id, name: n }, r.added, true);
      onClose();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t.addToAlbumTitle(ids.length)} {onClose}>
  <form class="new" onsubmit={create}>
    <input class="field" bind:value={name} placeholder={t.albumName} maxlength="255" spellcheck="false" />
    <button class="btn primary" type="submit" disabled={!name.trim() || busy}><Icon name="plus" />{t.newAlbumWith}</button>
  </form>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if albums.length}
    <ul class="list">
      {#each albums as a (a.id)}
        {@const ph = ready.version >= 0 ? placeholder(a.cover?.hash) : null}
        <li>
          <button class="row" disabled={busy} onclick={() => add(a)}>
            <span class="thumb" style:background-color={averageColor(a.cover?.hash)} style:background-image={ph ? `url(${ph})` : null}>
              {#if a.cover?.thumb}<img src={api.thumbUrl(a.cover.id)} alt="" />{:else if !a.cover}<Icon name="album" size={18} />{/if}
            </span>
            <span class="label">
              <span class="aname">{a.name}</span>
              <span class="count">{t.photoCount(a.count)}</span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
  <div class="buttons">
    <button type="button" class="btn" onclick={onClose}>{t.cancel}</button>
  </div>
</Modal>

<style>
  .new {
    display: flex;
    gap: 8px;
  }
  .new .field {
    flex: 1;
    min-width: 0;
  }
  .new .btn {
    flex: none;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    max-height: 46vh;
    overflow-y: auto;
  }
  .row {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 6px;
    border: 0;
    border-radius: var(--radius-sm);
    background: none;
    text-align: left;
    cursor: pointer;
  }
  .row:hover:not(:disabled) {
    background: var(--hover);
  }
  .thumb {
    position: relative;
    flex: none;
    display: grid;
    place-items: center;
    width: 44px;
    height: 44px;
    border-radius: 8px;
    overflow: hidden;
    background-color: var(--surface-2);
    background-size: cover;
    background-position: center;
    color: var(--faint);
  }
  .thumb img {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
  }
  .label {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .aname {
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .count {
    color: var(--faint);
    font-size: 12.5px;
  }
</style>

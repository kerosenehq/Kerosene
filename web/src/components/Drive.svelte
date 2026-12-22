<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    ApiError,
    startDownload,
    type Album,
    type BackupStatus,
    type Id,
    type Listing,
    type NodeItem,
    type PhotoFilter,
    type PhotoItem,
    type Storage,
  } from '../lib/api';
  import { vault } from '../lib/vault';
  import { theme } from '../lib/theme.svelte';
  import AlbumPicker from './AlbumPicker.svelte';
  import Albums from './Albums.svelte';
  import Photos from './Photos.svelte';
  import { formatSize } from '../lib/format';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import { uploads, entryFiles, uploadEntries, uploadFileList } from '../lib/uploads.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import ContextMenu, { type MenuItem } from './ContextMenu.svelte';
  import DetailsPanel from './DetailsPanel.svelte';
  import FileList from './FileList.svelte';
  import Icon from './Icon.svelte';
  import Logo from './Logo.svelte';
  import MoveDialog from './MoveDialog.svelte';
  import NameDialog from './NameDialog.svelte';
  import AddDevice from './AddDevice.svelte';
  import Activity from './Activity.svelte';
  import Backups from './Backups.svelte';
  import BlockedBanner from './BlockedBanner.svelte';
  import ConflictDialog from './ConflictDialog.svelte';
  import VersionSettings from './VersionSettings.svelte';
  import type { ConflictChoice } from '../lib/uploads.svelte';
  import ChangePassword from './ChangePassword.svelte';
  import Hardware2FA from './Hardware2FA.svelte';
  import RotateRecovery from './RotateRecovery.svelte';
  import Sidebar from './Sidebar.svelte';
  import Toasts from './Toasts.svelte';
  import Tray from './Tray.svelte';
  import Viewer, { type ViewerFile } from './Viewer.svelte';

  let {
    hw2faOn = false,
    entering = false,
    version = '',
    appVersion = null,
    onStatusChange,
    onLock,
  }: {
    hw2faOn?: boolean;
    entering?: boolean;
    version?: string;
    appVersion?: string | null;
    onStatusChange?: () => void;
    onLock: () => void;
  } = $props();

  type SortKey = 'name' | 'modified' | 'size';
  type Route =
    | { kind: 'folder'; id: Id }
    | { kind: 'trash' }
    | { kind: 'photos' }
    | { kind: 'albums' }
    | { kind: 'album'; id: Id }
    | { kind: 'search'; q: string };
  const HOME = api.home();
  const DRAG_TYPE = 'application/x-kerosene';
  /** Set on every drag that starts on this page (the logo, a thumbnail, a
   * row): the browser may offer it as a file, but it is not one to upload.
   * A mark on the drag itself, not a page flag: dragend is lost when the
   * dragged row leaves the DOM (a move reloads the list), and a flag left
   * set would silently ignore every later drop from outside. */
  const PAGE_DRAG_TYPE = 'application/x-kerosene-page';

  function readPref<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
    try {
      const v = localStorage.getItem(key) as T | null;
      return v && allowed.includes(v) ? v : fallback;
    } catch {
      return fallback;
    }
  }
  function writePref(key: string, value: string) {
    try {
      localStorage.setItem(key, value);
    } catch {
      /* private mode */
    }
  }

  function routeFromUrl(): Route {
    const path = location.pathname;
    const m = path.match(/^\/folder\/([0-9a-f]{32})$/);
    if (m) return { kind: 'folder', id: m[1] };
    if (path === '/trash') return { kind: 'trash' };
    if (path === '/photos') return { kind: 'photos' };
    if (path === '/photos/albums') return { kind: 'albums' };
    const a = path.match(/^\/photos\/albums\/([0-9a-f]{32})$/);
    if (a) return { kind: 'album', id: a[1] };
    if (path === '/search') return { kind: 'search', q: new URLSearchParams(location.search).get('q') ?? '' };
    return { kind: 'folder', id: HOME };
  }
  function urlOf(r: Route): string {
    if (r.kind === 'trash') return '/trash';
    if (r.kind === 'photos') return '/photos';
    if (r.kind === 'albums') return '/photos/albums';
    if (r.kind === 'album') return `/photos/albums/${r.id}`;
    if (r.kind === 'search') return `/search?q=${encodeURIComponent(r.q)}`;
    return r.id === HOME ? '/' : `/folder/${r.id}`;
  }

  const initial = routeFromUrl();
  let route = $state<Route>(initial);
  let lastFolder = $state<Id>(initial.kind === 'folder' ? initial.id : HOME);
  // Raw state: listings are replaced wholesale, never mutated in place. Deep
  // proxies over 100,000 items made sorting and scrolling slow.
  let listing = $state.raw<Listing | null>(null);
  let rawItems = $state.raw<NodeItem[]>([]);
  let loaded = $state(false);
  let loadError = $state('');
  let storage = $state<Storage | null>(null);
  let trashCount = $state(0);
  let albumsCount = $state(0);
  let view = $state<'list' | 'grid'>(readPref('kerosene.view', 'list', ['list', 'grid'] as const));
  let sortKey = $state<SortKey>(readPref('kerosene.sort', 'name', ['name', 'modified', 'size'] as const));
  let sortDir = $state<1 | -1>(readPref('kerosene.dir', 'asc', ['asc', 'desc'] as const) === 'asc' ? 1 : -1);
  let query = $state(initial.kind === 'search' ? initial.q : '');
  let mobileSearchOpen = $state(false);
  let selection = $state(new Set<Id>());
  /** Photos selected in the timeline (Photos has its own grid). */
  let photoSelection = $state(new Set<Id>());
  let focus = $state(-1);
  let anchor = -1;
  let columns = $state(1);
  let settingsOpen = $state(false);
  let addOpen = $state(false);
  let fabMenuOpen = $state(false);
  let addDeviceOpen = $state(false);
  let activityOpen = $state(false);
  let backupsOpen = $state(false);
  let changePasswordOpen = $state(false);
  let rotateRecoveryOpen = $state(false);
  let hw2faOpen = $state(false);
  let versionSettingsOpen = $state(false);
  /** An upload asking what to do with a taken name. */
  let conflict = $state<{ name: string; left: number; answer: (c: ConflictChoice, all: boolean) => void } | null>(null);
  let failedUnlocksBanner = $state(0);
  /** Shown when --backup-dir is configured and no signed backup exists within 7 days. */
  let backupStaleBanner = $state(false);
  let backupBannerDismissed = $state(false);
  /** Devices a panic blocked: one banner each, until revoked or kept. */
  let blockedDevices = $state<{ id: string; name: string | null }[]>([]);
  let detailsOpen = $state(false);
  let dragDepth = $state(0);
  let crumbDrop = $state<Id | null>(null);
  let menu = $state<{ x: number; y: number; items: (MenuItem | null)[] } | null>(null);
  let dialog = $state<
    | { kind: 'newFolder' }
    | { kind: 'rename'; item: NodeItem }
    | { kind: 'move'; ids: Id[] }
    | { kind: 'purge'; ids: Id[] }
    | { kind: 'emptyTrash' }
    | { kind: 'panicLock' }
    | null
  >(null);
  let viewer = $state<{ files: ViewerFile[]; index: number; isPhoto: boolean } | null>(null);
  let photoTotalCount = $state(0);
  let photosKey = $state(0);
  /** The timeline's quick filter (Photos and albums). */
  let photoFilter = $state<PhotoFilter>('');
  /** The album open in the album route. */
  let album = $state.raw<Album | null>(null);
  let albumDialog = $state<
    | { kind: 'new' }
    | { kind: 'rename'; album: Album }
    | { kind: 'delete'; album: Album }
    | { kind: 'add'; ids: Id[] }
    | null
  >(null);
  /** Every selected photo (whose data is loaded) is a favorite. */
  let selectionFavorite = $state(false);
  let searchInput: HTMLInputElement | undefined = $state();
  let fileInput: HTMLInputElement | undefined = $state();
  let folderInput: HTMLInputElement | undefined = $state();
  let photoInput: HTMLInputElement | undefined = $state();

  // The Photos root and the extensions it accepts, from the server.
  let photosMeta = $state.raw<{ root: Id; extensions: Set<string> } | null>(null);
  let photosMetaLoading: Promise<{ root: Id; extensions: Set<string> }> | null = null;
  function loadPhotosMeta() {
    photosMetaLoading ??= api.photoBuckets().then(
      (r) => (photosMeta = { root: r.root, extensions: new Set(r.extensions) }),
      (e) => {
        photosMetaLoading = null;
        throw e;
      },
    );
    return photosMetaLoading;
  }
  function isMedia(name: string, meta = photosMeta): boolean {
    const dot = name.lastIndexOf('.');
    return !!meta && dot >= 0 && meta.extensions.has(name.slice(dot + 1).toLowerCase());
  }
  let photoAccept = $derived(['image/*', 'video/*', ...[...(photosMeta?.extensions ?? [])].map((e) => `.${e}`)].join(','));

  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

  let items = $derived.by(() => {
    const shown = rawItems.slice();
    const dateOf = (n: NodeItem) => (route.kind === 'trash' ? (n.trashed ?? 0) : n.modified);
    shown.sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'folder' ? -1 : 1; // folders first
      let d = 0;
      if (sortKey === 'name') d = collator.compare(a.name, b.name);
      else if (sortKey === 'modified') d = dateOf(a) - dateOf(b);
      else d = a.size - b.size;
      // Ties are always broken by name, A to Z.
      return d ? d * sortDir : collator.compare(a.name, b.name);
    });
    return shown;
  });
  let folderCount = $derived(rawItems.reduce((acc, it) => acc + (it.kind === 'folder' ? 1 : 0), 0));
  let fileCount = $derived(rawItems.length - folderCount);
  let selected = $derived(items.filter((i) => selection.has(i.id)));

  function photosMovable(list: NodeItem[]): boolean {
    return route.kind !== 'trash' && !isPhotoRoute && list.length > 0 && list.every((i) => i.kind === 'file' && isMedia(i.name));
  }
  let isPhotoRoute = $derived(route.kind === 'photos' || route.kind === 'albums' || route.kind === 'album');
  let mode = $derived(isPhotoRoute ? 'folder' : (route.kind as 'folder' | 'trash' | 'search'));
  let currentFolder = $derived(route.kind === 'folder' ? route.id : null);
  let sidebarSection = $derived<'files' | 'photos' | 'albums' | 'trash'>(
    route.kind === 'trash'
      ? 'trash'
      : route.kind === 'photos'
        ? 'photos'
        : route.kind === 'albums' || route.kind === 'album'
          ? 'albums'
          : 'files',
  );

  let showFileSelbar = $derived(!isPhotoRoute && selection.size >= 2);
  let showPhotoSelbar = $derived((route.kind === 'photos' || route.kind === 'album') && photoSelection.size > 0);

  let sortLabel = $derived(
    sortKey === 'modified'
      ? sortDir === -1
        ? t.sortNewest
        : t.sortOldest
      : sortKey === 'size'
        ? t.sortSizeDesc
        : sortDir === 1
          ? t.sortNameAsc
          : t.sortNameDesc,
  );

  function cycleSort() {
    if (sortKey === 'modified' && sortDir === -1) {
      sortKey = 'name';
      sortDir = 1;
    } else if (sortKey === 'name' && sortDir === 1) {
      sortKey = 'size';
      sortDir = -1;
    } else {
      sortKey = 'modified';
      sortDir = -1;
    }
    writePref('kerosene.sort', sortKey);
    writePref('kerosene.dir', sortDir === 1 ? 'asc' : 'desc');
  }

  // ---------------------------------------------------------------- loading

  let loadSeq = 0;
  async function load() {
    const seq = ++loadSeq;
    const r = route;
    try {
      let next: NodeItem[];
      if (r.kind === 'folder') {
        const l = await api.list(r.id);
        if (seq !== loadSeq) return;
        listing = l;
        next = l.children;
      } else if (r.kind === 'photos') {
        next = [];
      } else if (r.kind === 'albums') {
        const al = await api.albums().catch(() => [] as Album[]);
        if (seq !== loadSeq) return;
        albumsCount = al.length;
        next = [];
      } else if (r.kind === 'album') {
        const all = await api.albums();
        if (seq !== loadSeq) return;
        albumsCount = all.length;
        const found = all.find((a) => a.id === r.id) ?? null;
        if (!found) {
          navigate({ kind: 'albums' }, true);
          return;
        }
        album = found;
        next = [];
      } else if (r.kind === 'trash') {
        next = await api.trashList();
        trashCount = next.length;
      } else {
        next = r.q.trim().length >= 2 ? await api.search(r.q) : [];
      }
      if (seq !== loadSeq) return;
      rawItems = next;
      loaded = true;
      loadError = '';
      const ids = new Set(next.map((n) => n.id));
      if ([...selection].some((id) => !ids.has(id))) selection = new Set([...selection].filter((id) => ids.has(id)));
    } catch (e) {
      if (seq !== loadSeq) return;
      if (e instanceof ApiError && e.status === 404 && r.kind === 'folder' && r.id !== HOME) {
        navigate({ kind: 'folder', id: HOME }, true);
        return;
      }
      if (!(e instanceof ApiError && e.status === 401)) loadError = e instanceof Error ? e.message : String(e);
    }
  }

  async function refreshTrashCount() {
    const list = await api.trashList().catch(() => null);
    if (list) trashCount = list.length;
  }

  let reloadTimer: ReturnType<typeof setTimeout> | null = null;
  function scheduleReload() {
    if (reloadTimer) return;
    reloadTimer = setTimeout(() => {
      reloadTimer = null;
      void load();
      void refreshStorage();
      void refreshTrashCount();
    }, 250);
  }

  async function refreshStorage() {
    storage = await api.storage().catch(() => storage);
  }

  function closeMenus() {
    settingsOpen = false;
    addOpen = false;
    fabMenuOpen = false;
  }

  function navigate(r: Route, replace = false) {
    closeMenus();
    // The section already shown: nothing to load again.
    if (r.kind !== 'search' && urlOf(r) === urlOf(route)) return;
    if (r.kind !== 'album' || album?.id !== r.id) album = null;
    if (r.kind === 'photos' || r.kind === 'albums' || r.kind === 'album') detailsOpen = false;
    route = r;
    if (r.kind === 'folder') lastFolder = r.id;
    if (r.kind !== 'search') {
      query = '';
      mobileSearchOpen = false;
    }
    selection = new Set();
    photoSelection = new Set();
    focus = -1;
    loaded = false;
    rawItems = [];
    if (r.kind !== 'folder') listing = null;
    const url = urlOf(r);
    if (replace) history.replaceState(null, '', url);
    else history.pushState(null, '', url);
    void load();
  }

  let photosTimer: ReturnType<typeof setTimeout> | null = null;
  function refreshPhotos() {
    if (photosTimer) return;
    photosTimer = setTimeout(() => {
      photosTimer = null;
      photosKey++;
    }, 250);
  }

  const BACKUP_STALE_MS = 7 * 86_400_000;
  function updateBackupBanner(s: BackupStatus) {
    if (!s.configured) {
      backupStaleBanner = false;
      return;
    }
    const stale = s.last_signed_ms === null || Date.now() - s.last_signed_ms > BACKUP_STALE_MS;
    backupStaleBanner = stale && !backupBannerDismissed;
  }

  onMount(() => {
    void load();
    void refreshStorage();
    void refreshTrashCount();
    void loadPhotosMeta().catch(() => {});
    // Sign pending scheduled backups first (fast path while seq matches),
    // then check backup freshness and ingest drop items (which picks up
    // BackupTaken / BackupSigned log events).
    void (async () => {
      await api.signPendingBackups().catch(() => {});
      await api.backupStatus().then(updateBackupBanner).catch(() => {});
      await api
        .ingestDrop()
        .then((r) => {
          if (r.failedUnlocks > 0) failedUnlocksBanner = Math.max(failedUnlocksBanner, r.failedUnlocks);
        })
        .catch(() => {});
    })();
    void refreshBlocked();
    void api.pruneVersions().catch(() => {});
    uploads.askConflict = (name, left) =>
      new Promise((resolve) => {
        conflict = {
          name,
          left,
          answer: (choice, all) => {
            conflict = null;
            resolve({ choice, all });
          },
        };
      });
    void api
      .activity(1)
      .then((r) => {
        if (r.failedUnlocks > 0) failedUnlocksBanner = Math.max(failedUnlocksBanner, r.failedUnlocks);
      })
      .catch(() => {});
    const onPop = () => {
      route = routeFromUrl();
      if (route.kind !== 'album' || album?.id !== route.id) album = null;
      query = route.kind === 'search' ? route.q : '';
      selection = new Set();
      photoSelection = new Set();
      focus = -1;
      void load();
    };
    const onDocClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (!target.closest('.menu-anchor') && !target.closest('.fab-wrap')) closeMenus();
    };
    const onPageDragStart = (e: DragEvent) => e.dataTransfer?.setData(PAGE_DRAG_TYPE, '');
    document.addEventListener('dragstart', onPageDragStart, true);
    window.addEventListener('popstate', onPop);
    document.addEventListener('click', onDocClick);
    uploads.onFileDone = (parent, addedAlbum) => {
      if (route.kind === 'folder' && route.id === parent) scheduleReload();
      else if (isPhotoRoute && parent === photosMeta?.root) {
        refreshPhotos();
        if (addedAlbum && (route.kind === 'albums' || (route.kind === 'album' && route.id === addedAlbum))) {
          scheduleReload();
        }
        void refreshStorage();
      } else void refreshStorage();
    };
    uploads.onAlbumAddFailed = () => {
      toasts.show(t.albumUploadAddFailed, { error: true, ms: 8000 });
    };

    const offChanged = vault.onChanged(() => {
      if (isPhotoRoute) {
        refreshPhotos();
        if (route.kind === 'album' || route.kind === 'albums') scheduleReload();
      } else scheduleReload();
      void refreshStorage();
      void refreshTrashCount();
    });
    const offFailed = vault.onFailedUnlocks((count) => {
      if (count > 0) failedUnlocksBanner = Math.max(failedUnlocksBanner, count);
    });
    return () => {
      window.removeEventListener('popstate', onPop);
      document.removeEventListener('dragstart', onPageDragStart, true);
      document.removeEventListener('click', onDocClick);
      uploads.onFileDone = null;
      uploads.onAlbumAddFailed = null;
      uploads.askConflict = null;
      offChanged();
      offFailed();
    };
  });

  // ---------------------------------------------------------------- search

  let searchTimer: ReturnType<typeof setTimeout> | null = null;
  function onSearchInput() {
    if (searchTimer) clearTimeout(searchTimer);
    searchTimer = setTimeout(runSearch, 250);
  }
  function runSearch() {
    const q = query.trim();
    if (q.length >= 2) navigate({ kind: 'search', q }, route.kind === 'search');
    else if (route.kind === 'search' && q.length === 0) navigate({ kind: 'folder', id: lastFolder }, true);
  }

  // ---------------------------------------------------------------- selection

  function select(index: number, e: { shiftKey: boolean; ctrlKey: boolean; metaKey: boolean } | null, toggle = false) {
    const item = items[index];
    if (!item) return;
    const next = new Set(selection);
    if (e?.shiftKey && anchor >= 0) {
      const [a, b] = anchor < index ? [anchor, index] : [index, anchor];
      if (!(e.ctrlKey || e.metaKey)) next.clear();
      for (let i = a; i <= b; i++) next.add(items[i].id);
    } else if (toggle || e?.ctrlKey || e?.metaKey) {
      if (next.has(item.id)) next.delete(item.id);
      else next.add(item.id);
      anchor = index;
    } else {
      next.clear();
      next.add(item.id);
      anchor = index;
    }
    selection = next;
    focus = index;
  }

  function selectAll() {
    selection = selection.size === items.length ? new Set() : new Set(items.map((i) => i.id));
  }

  function setSort(key: SortKey) {
    if (sortKey === key) sortDir = sortDir === 1 ? -1 : 1;
    else {
      sortKey = key;
      sortDir = key === 'name' ? 1 : -1;
    }
    writePref('kerosene.sort', sortKey);
    writePref('kerosene.dir', sortDir === 1 ? 'asc' : 'desc');
  }

  function setView(v: 'list' | 'grid') {
    view = v;
    writePref('kerosene.view', v);
  }

  // ---------------------------------------------------------------- actions

  function open(item: NodeItem) {
    if (route.kind === 'trash') return;
    if (item.kind === 'folder') {
      navigate({ kind: 'folder', id: item.id });
      return;
    }
    const files = items.filter((i) => i.kind === 'file');
    viewer = { files, index: Math.max(0, files.findIndex((f) => f.id === item.id)), isPhoto: false };
  }

  async function download(list: NodeItem[]) {
    if (list.length === 1 && list[0].kind === 'file') {
      startDownload(api.contentUrl(list[0].id, true), list[0].name);
      return;
    }
    try {
      toasts.show(t.preparingZip);
      startDownload(await api.archiveUrl(list.map((i) => i.id)));
    } catch (e) {
      toasts.error(e);
    }
  }

  async function downloadPhotos(ids: Id[]) {
    if (!ids.length) return;
    if (ids.length === 1) {
      startDownload(api.contentUrl(ids[0], true));
      return;
    }
    try {
      toasts.show(t.preparingZip);
      startDownload(await api.archiveUrl(ids));
    } catch (e) {
      toasts.error(e);
    }
  }

  async function downloadAlbum(a: Album) {
    if (!a.count) return;
    try {
      toasts.show(t.preparingZip);
      startDownload(await api.albumArchiveUrl(a.id));
    } catch (e) {
      toasts.error(e);
    }
  }

  async function trashItems(list: NodeItem[]): Promise<boolean> {
    if (!list.length) return false;
    const ids = list.map((i) => i.id);
    try {
      await api.trash(ids);
      selection = new Set();
      scheduleReload();
      toasts.show(t.trashed(ids.length), {
        action: {
          label: t.undo,
          run: () => void api.restore(ids).then(scheduleReload, (e) => toasts.error(e)),
        },
      });
      return true;
    } catch (e) {
      toasts.error(e);
      return false;
    }
  }

  async function trashPhotos(ids: Id[]): Promise<boolean> {
    if (!ids.length) return false;
    try {
      await api.trash(ids);
      photoSelection = new Set();
      refreshPhotos();
      scheduleReload();
      toasts.show(t.trashed(ids.length), {
        action: {
          label: t.undo,
          run: () =>
            void api.restore(ids).then(
              () => (refreshPhotos(), scheduleReload()),
              (e) => toasts.error(e),
            ),
        },
      });
      return true;
    } catch (e) {
      toasts.error(e);
      return false;
    }
  }

  async function restoreItems(list: NodeItem[]) {
    try {
      await api.restore(list.map((i) => i.id));
      selection = new Set();
      scheduleReload();
      toasts.show(t.restored(list.length));
    } catch (e) {
      toasts.error(e);
    }
  }

  async function moveItems(ids: Id[], target: Id, name: string) {
    await api.move(ids, target);
    selection = new Set();
    photoSelection = new Set();
    if (isPhotoRoute) refreshPhotos();
    scheduleReload();
    toasts.show(t.moved(ids.length, name));
  }

  // ---------------------------------------------------------------- albums

  async function setFavorite(ids: Id[], favorite: boolean): Promise<boolean> {
    try {
      await api.setFavorite(ids, favorite);
      toasts.show(favorite ? t.favorited(ids.length) : t.unfavorited(ids.length));
      if (!favorite && photoFilter === 'favorites') photoSelection = new Set();
      refreshPhotos();
      return true;
    } catch (e) {
      toasts.error(e);
      return false;
    }
  }

  async function removeFromAlbum(a: Album, ids: Id[]) {
    try {
      const r = await api.albumRemove(a.id, ids);
      photoSelection = new Set();
      refreshPhotos();
      scheduleReload();
      toasts.show(t.removedFromAlbum(r.removed, a.name));
    } catch (e) {
      toasts.error(e);
    }
  }

  async function setCover(a: Album, id: Id | null) {
    try {
      await api.albumCover(a.id, id);
      photoSelection = new Set();
      scheduleReload();
      toasts.show(t.coverSet);
    } catch (e) {
      toasts.error(e);
    }
  }

  async function albumNameError(name: string, except?: Id): Promise<string | null> {
    const all = await api.albums().catch(() => [] as Album[]);
    return all.some((a) => a.name === name.normalize('NFC') && a.id !== except) ? t.albumNameTaken : null;
  }

  async function moveToPhotos(list: NodeItem[]) {
    try {
      const meta = await loadPhotosMeta();
      await moveItems(
        list.map((i) => i.id),
        meta.root,
        t.photos,
      );
    } catch (e) {
      toasts.error(e);
    }
  }

  async function uploadToPhotos(files: File[], albumId?: Id) {
    let meta;
    try {
      meta = await loadPhotosMeta();
    } catch (e) {
      toasts.error(e);
      return;
    }
    const skipped = files.filter((f) => !isMedia(f.name, meta)).map((f) => f.name);
    if (skipped.length) toasts.show(t.photosSkipped(skipped), { error: true, ms: 8000 });
    const ok = files.filter((f) => isMedia(f.name, meta));
    if (ok.length) await uploads.add(ok.map((file) => ({ file, parent: meta.root, album: albumId })));
  }

  async function createFolder(name: string): Promise<string | null> {
    if (currentFolder === null) return null;
    try {
      const node = await api.mkdir(currentFolder, name);
      await load();
      const idx = items.findIndex((i) => i.id === node.id);
      if (idx >= 0) select(idx, null);
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  async function rename(item: NodeItem, name: string): Promise<string | null> {
    try {
      await api.rename(item.id, name);
      await load();
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  async function lockNow() {
    closeMenus();
    onLock();
    await api.lock().catch(() => {});
  }

  async function panicLockNow() {
    closeMenus();
    onLock();
    await api.panicLock().catch(() => {});
  }

  async function refreshBlocked() {
    try {
      blockedDevices = await api.blockedDevices();
    } catch {
      /* banner only */
    }
  }

  function contextFor(index: number, x: number, y: number) {
    const item = items[index];
    if (!item) return;
    if (!selection.has(item.id)) select(index, null);
    const list = selection.has(item.id) && selection.size > 1 ? selected : [item];
    const one = list.length === 1 ? list[0] : null;
    let menuItems: (MenuItem | null)[];
    if (route.kind === 'trash') {
      menuItems = [
        { label: t.restore, icon: 'restore', run: () => void restoreItems(list) },
        { label: t.details, icon: 'info', run: () => (detailsOpen = true) },
        null,
        { label: t.deleteForever, icon: 'trash', danger: true, run: () => (dialog = { kind: 'purge', ids: list.map((i) => i.id) }) },
      ];
    } else {
      const zip = list.length > 1 || list[0].kind === 'folder';
      menuItems = [
        one ? { label: one.kind === 'folder' ? t.open : t.preview, icon: one.kind === 'folder' ? 'folder' : 'eye', run: () => open(one), hint: 'Enter' } : null,
        { label: zip ? t.downloadZip : t.download, icon: zip ? 'zip' : 'download', run: () => void download(list) },
        null,
        one ? { label: t.rename, icon: 'pencil', run: () => (dialog = { kind: 'rename', item: one }), hint: 'F2' } : null,
        { label: t.moveTo, icon: 'folderMove', run: () => (dialog = { kind: 'move', ids: list.map((i) => i.id) }) },
        photosMovable(list) ? { label: t.moveToPhotos, icon: 'photos', run: () => void moveToPhotos(list) } : null,
        route.kind === 'search' && one?.parent
          ? { label: t.location, icon: 'folder', run: () => navigate({ kind: 'folder', id: one.parent!.id }) }
          : null,
        { label: t.details, icon: 'info', run: () => (detailsOpen = true) },
        null,
        { label: t.toTrash, icon: 'trash', danger: true, run: () => void trashItems(list), hint: 'Del' },
      ];
    }
    const cleaned = menuItems.filter((m, i, a) => m !== null || (i > 0 && a[i - 1] !== null));
    menu = { x, y, items: cleaned.filter((m, i) => !(m === null && (i === 0 || i === cleaned.length - 1))) };
  }

  // ---------------------------------------------------------------- drag & drop

  function dragItems(index: number, e: DragEvent) {
    const item = items[index];
    if (!selection.has(item.id)) select(index, null);
    const ids = selection.has(item.id) ? [...selection] : [item.id];
    e.dataTransfer!.setData(DRAG_TYPE, JSON.stringify(ids));
    e.dataTransfer!.effectAllowed = 'move';
  }

  async function dropInto(folderId: Id, folderName: string, e: DragEvent) {
    const dt = e.dataTransfer;
    if (!dt) return;
    const internal = dt.getData(DRAG_TYPE);
    if (internal) {
      const ids = (JSON.parse(internal) as Id[]).filter((id) => id !== folderId);
      if (ids.length) await moveItems(ids, folderId, folderName).catch((err) => toasts.error(err));
      return;
    }
    if (dt.types.includes(PAGE_DRAG_TYPE)) return;
    // Read the items now: the browser empties dt once this handler returns.
    const entries = Array.from(dt.items)
      .map((i) => i.webkitGetAsEntry?.())
      .filter((x): x is FileSystemEntry => !!x);
    const files = Array.from(dt.files);
    try {
      if (entries.length) await uploadEntries(entries, folderId);
      else await uploadFileList(files, folderId);
    } catch (err) {
      toasts.error(err);
    }
  }

  let canDrop = $derived(currentFolder !== null || route.kind === 'photos' || route.kind === 'album');
  /** Files dragged in from outside the page, to upload. */
  function outsideFiles(e: DragEvent): boolean {
    const types = e.dataTransfer?.types ?? [];
    return types.includes('Files') && !types.includes(PAGE_DRAG_TYPE);
  }
  function onDragEnter(e: DragEvent) {
    if (!canDrop || !outsideFiles(e)) return;
    e.preventDefault();
    dragDepth++;
  }
  function onDragLeave() {
    dragDepth = Math.max(0, dragDepth - 1);
  }
  function onDragOver(e: DragEvent) {
    if (canDrop && outsideFiles(e)) {
      e.preventDefault();
      e.dataTransfer!.dropEffect = 'copy';
    }
  }
  async function onDrop(e: DragEvent) {
    e.preventDefault();
    dragDepth = 0;
    const dt = e.dataTransfer;
    if (!dt || dt.types.includes(DRAG_TYPE) || !outsideFiles(e)) return;
    if (route.kind === 'photos' || route.kind === 'album') {
      const entries = Array.from(dt.items)
        .map((i) => i.webkitGetAsEntry?.())
        .filter((x): x is FileSystemEntry => !!x);
      const files = Array.from(dt.files);
      try {
        await uploadToPhotos(
          entries.length ? await entryFiles(entries) : files,
          route.kind === 'album' ? route.id : undefined,
        );
      } catch (err) {
        toasts.error(err);
      }
      return;
    }
    if (currentFolder === null) return;
    await dropInto(currentFolder, '', e);
  }

  function crumbOver(e: DragEvent, id: Id) {
    if (!e.dataTransfer?.types.includes(DRAG_TYPE) && !outsideFiles(e)) return;
    e.preventDefault();
    e.stopPropagation();
    crumbDrop = id;
  }

  function pickFiles(folder: boolean) {
    closeMenus();
    if (isPhotoRoute && !folder) {
      photoInput?.click();
      return;
    }
    if (currentFolder === null) navigate({ kind: 'folder', id: lastFolder });
    (folder ? folderInput : fileInput)?.click();
  }

  async function onPicked(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const files = Array.from(input.files ?? []);
    input.value = '';
    if (files.length) await uploadFileList(files, currentFolder ?? lastFolder);
  }

  async function onPhotosPicked(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const files = Array.from(input.files ?? []);
    input.value = '';
    if (files.length) await uploadToPhotos(files, route.kind === 'album' ? route.id : undefined);
  }

  function onFabClick(e: MouseEvent) {
    e.stopPropagation();
    if (route.kind === 'photos' || route.kind === 'album') {
      pickFiles(false);
    } else if (route.kind === 'albums') {
      albumDialog = { kind: 'new' };
    } else {
      settingsOpen = false;
      addOpen = false;
      fabMenuOpen = !fabMenuOpen;
    }
  }

  // ---------------------------------------------------------------- keyboard

  function onKey(e: KeyboardEvent) {
    if (viewer || dialog || albumDialog || menu) return;
    const target = e.target as HTMLElement;
    const typing = target.tagName === 'INPUT' || target.tagName === 'TEXTAREA';
    if (e.key === 'Escape') {
      if (typing && target === searchInput) {
        query = '';
        mobileSearchOpen = false;
        searchInput?.blur();
        runSearch();
      } else {
        selection = new Set();
        photoSelection = new Set();
        closeMenus();
      }
      return;
    }
    if (typing) return;
    const step = view === 'grid' ? columns : 1;
    if (e.key === '/') {
      e.preventDefault();
      mobileSearchOpen = true;
      searchInput?.focus();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a') {
      e.preventDefault();
      selectAll();
    } else if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'u' && route.kind !== 'trash') {
      e.preventDefault();
      pickFiles(false);
    } else if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'n' && route.kind === 'folder') {
      e.preventDefault();
      dialog = { kind: 'newFolder' };
    } else if (e.key === 'ArrowDown' || (view === 'grid' && e.key === 'ArrowRight')) {
      e.preventDefault();
      select(Math.min(items.length - 1, Math.max(0, focus + (e.key === 'ArrowRight' ? 1 : step))), e.shiftKey ? e : null);
    } else if (e.key === 'ArrowUp' && e.altKey) {
      e.preventDefault();
      goUp();
    } else if (e.key === 'ArrowUp' || (view === 'grid' && e.key === 'ArrowLeft')) {
      e.preventDefault();
      select(Math.max(0, focus - (e.key === 'ArrowLeft' ? 1 : step)), e.shiftKey ? e : null);
    } else if ((e.key === 'Enter' || e.key === ' ') && focus >= 0 && items[focus]) {
      e.preventDefault();
      open(items[focus]);
    } else if (e.key === 'F2' && selected.length === 1 && route.kind !== 'trash') {
      e.preventDefault();
      dialog = { kind: 'rename', item: selected[0] };
    } else if (e.key === 'Delete' && (route.kind === 'photos' || route.kind === 'album') && photoSelection.size) {
      e.preventDefault();
      void trashPhotos([...photoSelection]);
    } else if (e.key === 'Delete' && selected.length) {
      e.preventDefault();
      if (route.kind === 'trash') dialog = { kind: 'purge', ids: selected.map((i) => i.id) };
      else void trashItems(selected);
    } else if (e.key === 'Backspace') {
      e.preventDefault();
      goUp();
    } else if (e.key === 'Home') {
      select(0, null);
    } else if (e.key === 'End') {
      select(items.length - 1, null);
    }
  }

  function goUp() {
    const path = listing?.path ?? [];
    if (route.kind === 'folder' && path.length) navigate({ kind: 'folder', id: path[path.length - 1].id });
  }

  let crumbs = $derived(
    route.kind === 'folder' && listing
      ? [...listing.path, { id: listing.folder.id, name: listing.folder.name }].map((p) => ({
          id: p.id,
          name: p.id === HOME ? t.myFiles : p.name,
        }))
      : [],
  );
  let ancestorCrumbs = $derived(crumbs.slice(0, -1));
  let currentCrumbName = $derived(crumbs.at(-1)?.name ?? t.myFiles);

  const chips: { value: PhotoFilter; label: string }[] = [
    { value: '', label: t.filterAll },
    { value: 'favorites', label: t.favorites },
    { value: 'videos', label: t.videos },
    { value: 'raw', label: t.raw },
    { value: 'screenshots', label: t.screenshots },
    { value: 'panoramas', label: t.panoramas },
  ];

  function openPhotos(list: PhotoItem[], index: number) {
    const files: ViewerFile[] = list.map((p) => ({
      id: p.id,
      name: p.name,
      kind: 'file',
      size: p.size,
      modified: p.taken,
      thumb: p.thumb,
      hash: p.hash ?? undefined,
      favorite: p.favorite,
      width: p.width,
      height: p.height,
    }));
    viewer = { files, index, isPhoto: true };
  }
  let detailItem = $derived(
    selected.length === 1 ? selected[0] : selected.length === 0 && route.kind === 'folder' ? (listing?.folder ?? null) : null,
  );
</script>

<svelte:window onkeydown={onKey} />

<div class="app drive" class:show-details={detailsOpen} class:entering>
  <header class="top">
    <a
      class="brand"
      href="/"
      aria-label={t.homeAria}
      onclick={(e) => {
        e.preventDefault();
        navigate({ kind: 'folder', id: HOME });
      }}
    >
      <Logo width={40} small />
    </a>

    <div class="search" class:open={mobileSearchOpen}>
      <button
        type="button"
        class="search-ic"
        aria-label={t.searchPlaceholder}
        onclick={() => {
          mobileSearchOpen = true;
          requestAnimationFrame(() => searchInput?.focus());
        }}
      >
        <Icon name="search" size={20} />
      </button>
      <input
        bind:this={searchInput}
        bind:value={query}
        oninput={onSearchInput}
        onkeydown={(e) => e.key === 'Enter' && (e.preventDefault(), runSearch())}
        onblur={() => {
          if (!query.trim()) mobileSearchOpen = false;
        }}
        placeholder={t.searchPlaceholder}
        aria-label={t.searchPlaceholder}
        type="search"
        spellcheck="false"
      />
      <kbd>/</kbd>
    </div>

    <div class="top-actions">
      <button type="button" class="lock-btn" onclick={lockNow} title={t.lockNow} aria-label={t.lockNow}>
        <Icon name="lock" size={17} />
        <span class="lock-label">{t.lock}</span>
      </button>
      <button
        type="button"
        class="icon-btn theme-btn"
        data-action="toggle-theme"
        aria-label={theme.current === 'dark' ? t.switchToLight : t.switchToDark}
        title={theme.current === 'dark' ? t.switchToLight : t.switchToDark}
        onclick={() => theme.toggle()}
      >
        <Icon name={theme.current === 'dark' ? 'sun' : 'moon'} size={20} />
      </button>
      <div class="menu-anchor">
        <button
          type="button"
          class="icon-btn"
          aria-label={t.settings}
          title={t.settings}
          aria-haspopup="menu"
          aria-expanded={settingsOpen}
          onclick={(e) => {
            e.stopPropagation();
            addOpen = false;
            fabMenuOpen = false;
            settingsOpen = !settingsOpen;
          }}
        >
          <Icon name="sliders" size={20} />
        </button>
        {#if settingsOpen}
          <div class="pop menu-pop" role="menu">
            <button role="menuitem" onclick={() => ((settingsOpen = false), (activityOpen = true))}>
              <Icon name="clock" size={20} />{t.activity}
            </button>
            <button role="menuitem" data-action="backups" onclick={() => ((settingsOpen = false), (backupsOpen = true))}>
              <Icon name="shield" size={20} />{t.backups}
            </button>
            <button role="menuitem" onclick={() => ((settingsOpen = false), (addDeviceOpen = true))}>
              <Icon name="device" size={20} />{t.addDevice}
            </button>
            <button role="menuitem" onclick={() => ((settingsOpen = false), (changePasswordOpen = true))}>
              <Icon name="key" size={20} />{t.changePassword}
            </button>
            <button role="menuitem" onclick={() => ((settingsOpen = false), (rotateRecoveryOpen = true))}>
              <Icon name="retry" size={20} />{t.newRecoveryPhrase}
            </button>
            <button role="menuitem" data-action="version-settings" onclick={() => ((settingsOpen = false), (versionSettingsOpen = true))}>
              <Icon name="clock" size={20} />{t.versionSettings}
            </button>
            <button role="menuitem" onclick={() => ((settingsOpen = false), (hw2faOpen = true))}>
              <Icon name="shield" size={20} />{t.hardware2fa}
              <span class="pop-note" class:off={!hw2faOn}>{hw2faOn ? t.stateOn : t.stateOff}</span>
            </button>
            <button
              role="menuitem"
              class="panic-item"
              data-action="lock-everything"
              title={t.lockEverythingHint}
              onclick={() => ((settingsOpen = false), (dialog = { kind: 'panicLock' }))}
            >
              <Icon name="alert" size={20} />{t.lockEverything}
            </button>
            <hr />
            <div class="pop-version" data-testid="settings-version">
              <div class="pop-version-row">
                <span>{t.serverVersion}</span>
                <span>{version ? `v${version}` : '—'}</span>
              </div>
              <div class="pop-version-row">
                <span>{t.webAppVersion}</span>
                <span>{appVersion ? `v${appVersion}` : t.unsignedBuild}</span>
              </div>
            </div>
          </div>
        {/if}
      </div>
    </div>
  </header>

  <Sidebar
    {storage}
    {trashCount}
    current={sidebarSection}
    onHome={() => navigate({ kind: 'folder', id: HOME })}
    onPhotos={() => navigate({ kind: 'photos' })}
    onAlbums={() => navigate({ kind: 'albums' })}
    onTrash={() => navigate({ kind: 'trash' })}
    onDropHome={(e) => dropInto(HOME, t.myFiles, e)}
  />

  <main
    class="sheet main"
    class:photos-sheet={route.kind === 'photos' || route.kind === 'album'}
    class:selecting={selection.size > 1}
    ondragenter={onDragEnter}
    ondragleave={onDragLeave}
    ondragover={onDragOver}
    ondrop={onDrop}
  >
    <header
      class="sheet-head bar"
      class:photos-head={route.kind === 'photos' || route.kind === 'album'}
      class:has-selbar={showFileSelbar || showPhotoSelbar}
    >
      <div class="crumbs">
        {#if route.kind === 'folder'}
          {#if ancestorCrumbs.length}
            <nav class="crumb-trail" aria-label="Breadcrumb">
              {#each ancestorCrumbs as c (c.id)}
                <button
                  type="button"
                  class="crumb"
                  class:drop={crumbDrop === c.id}
                  onclick={() => navigate({ kind: 'folder', id: c.id })}
                  ondragover={(e) => crumbOver(e, c.id)}
                  ondragleave={() => (crumbDrop = null)}
                  ondrop={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    crumbDrop = null;
                    void dropInto(c.id, c.name, e);
                  }}>{c.name}</button
                >
                <Icon name="chevronRight" size={14} stroke={2} />
              {/each}
            </nav>
          {/if}
          <h1 class="crumb-title crumb current" aria-current="page">{currentCrumbName}</h1>
          <p class="crumb-meta">{loaded ? t.folderMeta(folderCount, fileCount) : ''}</p>
        {:else if route.kind === 'trash'}
          <h1 class="crumb-title">{t.trash}</h1>
          <p class="crumb-meta">{t.trashHint}</p>
        {:else if route.kind === 'search'}
          <h1 class="crumb-title">{t.searchResults(route.q)}</h1>
          <p class="crumb-meta">{loaded ? t.searchMeta(items.length) : t.searching}</p>
        {:else if route.kind === 'photos'}
          <h1 class="crumb-title">{t.photos}</h1>
          {#if photoTotalCount > 0}<p class="crumb-meta">{t.photoCount(photoTotalCount)}</p>{/if}
        {:else if route.kind === 'albums'}
          <h1 class="crumb-title">{t.albums}</h1>
          <p class="crumb-meta">{t.albumCount(albumsCount)}</p>
        {:else if route.kind === 'album' && album}
          <nav class="crumb-trail" aria-label="Breadcrumb">
            <button type="button" class="crumb" onclick={() => navigate({ kind: 'albums' })}>{t.albums}</button>
            <Icon name="chevronRight" size={14} stroke={2} />
          </nav>
          <h1 class="crumb-title crumb current" aria-current="page" title={album.name}>{album.name}</h1>
          <p class="crumb-meta">{t.photoCount(album.count)}</p>
        {/if}
      </div>

      <div class="sheet-tools" class:tools-hidden={showFileSelbar || showPhotoSelbar}>
        {#if route.kind === 'photos' || route.kind === 'album'}
          <div class="chips" role="group" aria-label={t.photos}>
            {#each chips as c (c.value)}
              <button
                type="button"
                class="chip"
                class:on={photoFilter === c.value}
                aria-pressed={photoFilter === c.value}
                onclick={() => ((photoFilter = c.value), (photoSelection = new Set()))}
              >
                {c.label}
              </button>
            {/each}
          </div>
          {#if route.kind === 'photos'}
            <button type="button" class="btn-ink" aria-label={t.uploadFiles} onclick={() => pickFiles(false)}>
              <Icon name="upload" size={18} stroke={2} />{t.upload}
            </button>
          {:else if album}
            {@const a = album}
            {#if a.count > 0}
              <button type="button" class="icon-btn" title={t.downloadAlbum} aria-label={t.downloadAlbum} onclick={() => void downloadAlbum(a)}>
                <Icon name="download" size={20} />
              </button>
            {/if}
            {#if a.chosenCover}
              <button type="button" class="icon-btn" title={t.autoCover} aria-label={t.autoCover} onclick={() => setCover(a, null)}>
                <Icon name="cover" size={20} />
              </button>
            {/if}
            <button type="button" class="icon-btn" title={t.renameAlbum} aria-label={t.renameAlbum} onclick={() => (albumDialog = { kind: 'rename', album: a })}>
              <Icon name="pencil" size={20} />
            </button>
            <button type="button" class="icon-btn danger" title={t.deleteAlbum} aria-label={t.deleteAlbum} onclick={() => (albumDialog = { kind: 'delete', album: a })}>
              <Icon name="trash" size={20} />
            </button>
          {/if}
        {:else if route.kind === 'albums'}
          <button type="button" class="btn-ink" onclick={() => (albumDialog = { kind: 'new' })}>
            <Icon name="plus" size={18} stroke={2} />{t.newAlbum}
          </button>
        {:else}
          <button type="button" class="sort-btn" onclick={cycleSort}>
            {sortLabel}<Icon name="chevronDown" size={16} />
          </button>
          <div class="seg" role="group" aria-label={t.viewLabel}>
            <button type="button" class:on={view === 'list'} aria-label={t.listView} title={t.listView} onclick={() => setView('list')}>
              <Icon name="list" size={18} />
            </button>
            <button type="button" class:on={view === 'grid'} aria-label={t.gridView} title={t.gridView} onclick={() => setView('grid')}>
              <Icon name="grid" size={18} />
            </button>
          </div>
          <button
            type="button"
            class="icon-btn info-btn"
            class:on={detailsOpen}
            aria-label={t.details}
            title={t.details}
            onclick={() => (detailsOpen = !detailsOpen)}
          >
            <Icon name="info" size={20} />
          </button>
          {#if route.kind === 'trash'}
            {#if items.length}
              <button type="button" class="btn-line" onclick={() => (dialog = { kind: 'emptyTrash' })}>
                <Icon name="trash" size={18} />{t.emptyTrash}
              </button>
            {/if}
          {:else}
            <div class="menu-anchor add-anchor">
              <button
                type="button"
                class="btn-ink add-btn"
                aria-haspopup="menu"
                aria-expanded={addOpen}
                onclick={(e) => {
                  e.stopPropagation();
                  settingsOpen = false;
                  fabMenuOpen = false;
                  addOpen = !addOpen;
                }}
              >
                <Icon name="plus" size={18} stroke={2} />{t.add}
              </button>
              {#if addOpen}
                <div class="pop pop-right" role="menu">
                  <button role="menuitem" onclick={() => pickFiles(false)}>
                    <Icon name="upload" size={20} />{t.uploadFiles}<kbd>U</kbd>
                  </button>
                  <button role="menuitem" onclick={() => pickFiles(true)}>
                    <Icon name="folderUp" size={20} />{t.uploadFolder}
                  </button>
                  <button
                    role="menuitem"
                    onclick={() => {
                      addOpen = false;
                      if (currentFolder === null) navigate({ kind: 'folder', id: lastFolder });
                      dialog = { kind: 'newFolder' };
                    }}
                  >
                    <Icon name="folderPlus" size={20} />{t.newFolder}<kbd>N</kbd>
                  </button>
                </div>
              {/if}
            </div>
          {/if}
        {/if}
      </div>

      {#if showFileSelbar}
        <div class="selbar">
          <button type="button" class="icon-btn" aria-label={t.clearSelection} onclick={() => (selection = new Set())}>
            <Icon name="x" size={20} />
          </button>
          <strong class="count">{t.selected(selection.size)}</strong>
          <span class="selbar-gap"></span>
          {#if route.kind === 'trash'}
            <button type="button" class="tbtn" aria-label={t.restore} onclick={() => restoreItems(selected)}>
              <Icon name="restore" size={18} /><span>{t.restore}</span>
            </button>
            <button
              type="button"
              class="tbtn danger"
              aria-label={t.deleteForever}
              onclick={() => (dialog = { kind: 'purge', ids: selected.map((i) => i.id) })}
            >
              <Icon name="trash" size={18} /><span>{t.deleteForever}</span>
            </button>
          {:else}
            <button type="button" class="tbtn" aria-label={t.download} onclick={() => download(selected)}>
              <Icon name="download" size={18} /><span>{t.download}</span>
            </button>
            <button
              type="button"
              class="tbtn"
              aria-label={t.moveTo}
              onclick={() => (dialog = { kind: 'move', ids: selected.map((i) => i.id) })}
            >
              <Icon name="folderMove" size={18} /><span>{t.move}</span>
            </button>
            {#if photosMovable(selected)}
              <button type="button" class="tbtn" aria-label={t.moveToPhotos} onclick={() => moveToPhotos(selected)}>
                <Icon name="photos" size={18} /><span>{t.photos}</span>
              </button>
            {/if}
            <button type="button" class="tbtn danger" aria-label={t.toTrash} onclick={() => trashItems(selected)}>
              <Icon name="trash" size={18} /><span>{t.trash}</span>
            </button>
          {/if}
        </div>
      {:else if showPhotoSelbar}
        {@const ids = [...photoSelection]}
        <div class="selbar">
          <button type="button" class="icon-btn" aria-label={t.clearSelection} onclick={() => (photoSelection = new Set())}>
            <Icon name="x" size={20} />
          </button>
          <strong class="count">{t.selected(photoSelection.size)}</strong>
          <span class="selbar-gap"></span>
          <button
            type="button"
            class="tbtn"
            aria-label={selectionFavorite ? t.removeFavorite : t.addFavorite}
            aria-pressed={selectionFavorite}
            onclick={() => setFavorite(ids, !selectionFavorite)}
          >
            <Icon name="heart" size={18} fill={selectionFavorite} /><span>{t.favorite}</span>
          </button>
          <button type="button" class="tbtn" aria-label={t.download} onclick={() => void downloadPhotos(ids)}>
            <Icon name="download" size={18} /><span>{t.download}</span>
          </button>
          <button type="button" class="tbtn" aria-label={t.addToAlbum} onclick={() => (albumDialog = { kind: 'add', ids })}>
            <Icon name="albums" size={18} /><span>{t.addToAlbum}</span>
          </button>
          {#if route.kind === 'album' && album}
            {@const a = album}
            <button type="button" class="tbtn" aria-label={t.removeFromAlbum} onclick={() => removeFromAlbum(a, ids)}>
              <Icon name="albumRemove" size={18} /><span>{t.remove}</span>
            </button>
            {#if ids.length === 1}
              <button type="button" class="tbtn" aria-label={t.setCover} onclick={() => setCover(a, ids[0])}>
                <Icon name="cover" size={18} /><span>{t.setCover}</span>
              </button>
            {/if}
          {/if}
          <button type="button" class="tbtn" aria-label={t.moveToFiles} onclick={() => (dialog = { kind: 'move', ids })}>
            <Icon name="folderMove" size={18} /><span>{t.move}</span>
          </button>
          <button type="button" class="tbtn danger" aria-label={t.toTrash} onclick={() => trashPhotos(ids)}>
            <Icon name="trash" size={18} /><span>{t.trash}</span>
          </button>
        </div>
      {/if}
    </header>

    {#each blockedDevices as device (device.id)}
      <BlockedBanner
        {device}
        onDone={() => {
          blockedDevices = blockedDevices.filter((d) => d.id !== device.id);
          void refreshBlocked();
        }}
      />
    {/each}

    {#if backupStaleBanner}
      <div class="failed-banner backup-banner" data-backup-stale-banner="1" role="status">
        <Icon name="alert" size={18} />
        <span class="failed-banner-text">{t.backupStaleBanner}</span>
        <button
          type="button"
          class="btn-line small"
          onclick={() => {
            backupsOpen = true;
          }}
        >
          {t.backupView}
        </button>
        <button
          type="button"
          class="icon-btn"
          aria-label={t.dismiss}
          onclick={() => {
            backupBannerDismissed = true;
            backupStaleBanner = false;
          }}
        >
          <Icon name="x" size={16} />
        </button>
      </div>
    {/if}

    {#if failedUnlocksBanner > 0}
      <div class="failed-banner" role="alert">
        <Icon name="alert" size={18} />
        <span class="failed-banner-text">{t.activityBanner(failedUnlocksBanner)}</span>
        <button
          type="button"
          class="btn-line small"
          onclick={() => {
            activityOpen = true;
          }}
        >
          {t.activityView}
        </button>
        <button
          type="button"
          class="icon-btn"
          aria-label={t.dismiss}
          onclick={() => {
            failedUnlocksBanner = 0;
            void api.clearFailedBanner().catch(() => {});
          }}
        >
          <Icon name="x" size={16} />
        </button>
      </div>
    {/if}

    {#if route.kind === 'photos' || route.kind === 'album'}
      {#if route.kind === 'photos'}
        <Photos
          onOpen={openPhotos}
          onFavorite={(id, favorite) => setFavorite([id], favorite)}
          reloadKey={photosKey}
          scope={{ filter: photoFilter }}
          bind:selection={photoSelection}
          bind:allFavorite={selectionFavorite}
          bind:totalCount={photoTotalCount}
        />
      {:else if album}
        {#key album.id}
          <Photos
            onOpen={openPhotos}
            onFavorite={(id, favorite) => setFavorite([id], favorite)}
            reloadKey={photosKey}
            scope={{ album: album.id, filter: photoFilter }}
            bind:selection={photoSelection}
            bind:allFavorite={selectionFavorite}
          />
        {/key}
      {/if}
    {:else if route.kind === 'albums'}
      <Albums
        reloadKey={photosKey}
        onOpen={(a) => navigate({ kind: 'album', id: a.id })}
        onNew={() => (albumDialog = { kind: 'new' })}
        onDownload={(a) => void downloadAlbum(a)}
        onRename={(a) => (albumDialog = { kind: 'rename', album: a })}
        onDelete={(a) => (albumDialog = { kind: 'delete', album: a })}
      />
    {:else if loadError}
      <div class="state"><p>{loadError}</p><button class="btn" onclick={load}>{t.retry}</button></div>
    {:else if loaded && items.length === 0}
      <div class="state empty">
        <div class="empty-art">
          <Icon name={route.kind === 'trash' ? 'trash' : route.kind === 'search' ? 'search' : 'files'} size={40} stroke={1.3} />
        </div>
        {#if route.kind === 'trash'}
          <p class="big">{t.trashEmpty}</p>
          <p>{t.trashHint}</p>
        {:else if route.kind === 'search'}
          <p class="big">{route.q.trim().length < 2 ? t.searchPlaceholder : t.noResults}</p>
        {:else}
          <p class="big">{t.emptyFolder}</p>
          <p>{t.emptyHint}</p>
        {/if}
      </div>
    {:else if loaded}
      <FileList
        {items}
        {view}
        {mode}
        {selection}
        {focus}
        {sortKey}
        {sortDir}
        bind:columns
        onOpen={open}
        onSelect={select}
        onSelectAll={selectAll}
        onSort={setSort}
        onContext={contextFor}
        onDownload={(item) => void download([item])}
        onRestore={(item) => void restoreItems([item])}
        onDragItems={dragItems}
        onDropOn={(folder, e) => dropInto(folder.id, folder.name, e)}
        onLocation={(id) => navigate({ kind: 'folder', id })}
      />
    {/if}

    {#if dragDepth > 0}
      <div class="drop-overlay">
        <Icon name="upload" size={34} />
        <p>{t.dropHere} <strong>{route.kind === 'photos' ? t.photos : route.kind === 'album' ? (album?.name ?? t.albums) : currentCrumbName}</strong></p>
      </div>
    {/if}
  </main>

  <DetailsPanel
    open={detailsOpen}
    item={detailItem}
    {selected}
    onClose={() => (detailsOpen = false)}
    onNavigate={(id) => navigate(id === photosMeta?.root ? { kind: 'photos' } : { kind: 'folder', id })}
    onDownload={(item) => void download([item])}
    onRename={(item) => (dialog = { kind: 'rename', item })}
    onMove={(item) => (dialog = { kind: 'move', ids: [item.id] })}
    onRestore={(item) => void restoreItems([item])}
    onChanged={() => scheduleReload()}
  />

  <nav class="tabbar" aria-label={t.sectionsLabel}>
    <button type="button" class="tab" class:on={sidebarSection === 'files'} onclick={() => navigate({ kind: 'folder', id: HOME })}>
      <Icon name="files" stroke={sidebarSection === 'files' ? 1.9 : 1.6} />
      <span>{t.myFiles}</span>
    </button>
    <button type="button" class="tab" class:on={sidebarSection === 'photos'} onclick={() => navigate({ kind: 'photos' })}>
      <Icon name="photos" stroke={sidebarSection === 'photos' ? 1.9 : 1.6} />
      <span>{t.photos}</span>
    </button>
    <div class="fab-wrap">
      <button type="button" class="fab" aria-label={t.add} onclick={onFabClick}>
        <Icon name="plus" size={24} stroke={2} />
      </button>
      {#if fabMenuOpen}
        <div class="pop fab-pop" role="menu">
          <button role="menuitem" onclick={() => pickFiles(false)}>
            <Icon name="upload" size={20} />{t.uploadFiles}
          </button>
          <button role="menuitem" onclick={() => pickFiles(true)}>
            <Icon name="folderUp" size={20} />{t.uploadFolder}
          </button>
          <button
            role="menuitem"
            onclick={() => {
              fabMenuOpen = false;
              if (currentFolder === null) navigate({ kind: 'folder', id: lastFolder });
              dialog = { kind: 'newFolder' };
            }}
          >
            <Icon name="folderPlus" size={20} />{t.newFolder}
          </button>
        </div>
      {/if}
    </div>
    <button type="button" class="tab" class:on={sidebarSection === 'albums'} onclick={() => navigate({ kind: 'albums' })}>
      <Icon name="albums" stroke={sidebarSection === 'albums' ? 1.9 : 1.6} />
      <span>{t.albums}</span>
    </button>
    <button type="button" class="tab" class:on={sidebarSection === 'trash'} onclick={() => navigate({ kind: 'trash' })}>
      <Icon name="trash" stroke={sidebarSection === 'trash' ? 1.9 : 1.6} />
      <span>{t.trash}</span>
    </button>
  </nav>
</div>

<input bind:this={fileInput} type="file" multiple hidden onchange={onPicked} />
<input bind:this={folderInput} type="file" multiple hidden webkitdirectory onchange={onPicked} />
<input bind:this={photoInput} type="file" multiple hidden accept={photoAccept} onchange={onPhotosPicked} />

{#if menu}
  <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => (menu = null)} />
{/if}

{#if activityOpen}
  <Activity onClose={() => (activityOpen = false)} />
{/if}
{#if backupsOpen}
  <Backups onClose={() => (backupsOpen = false)} onUpdated={updateBackupBanner} />
{/if}
{#if changePasswordOpen}
  <ChangePassword onClose={() => (changePasswordOpen = false)} />
{/if}
{#if rotateRecoveryOpen}
  <RotateRecovery onClose={() => (rotateRecoveryOpen = false)} />
{/if}
{#if versionSettingsOpen}
  <VersionSettings onClose={() => (versionSettingsOpen = false)} />
{/if}
{#if conflict}
  <ConflictDialog name={conflict.name} left={conflict.left} onChoose={conflict.answer} />
{/if}
{#if hw2faOpen}
  <Hardware2FA
    onClose={() => {
      hw2faOpen = false;
      onStatusChange?.();
    }}
  />
{/if}
{#if addDeviceOpen}
  <AddDevice onClose={() => (addDeviceOpen = false)} />
{/if}
{#if dialog?.kind === 'newFolder'}
  <NameDialog title={t.newFolder} placeholder={t.folderName} submitLabel={t.create} onSubmit={createFolder} onClose={() => (dialog = null)} />
{:else if dialog?.kind === 'rename'}
  {@const item = dialog.item}
  <NameDialog
    title={t.rename}
    initial={item.name}
    placeholder={t.newName}
    submitLabel={t.save}
    onSubmit={(n) => rename(item, n)}
    onClose={() => (dialog = null)}
  />
{:else if dialog?.kind === 'move'}
  {@const ids = dialog.ids}
  <MoveDialog
    {ids}
    start={currentFolder ?? (isPhotoRoute ? HOME : lastFolder)}
    onMove={(target, name) => moveItems(ids, target, name)}
    onClose={() => (dialog = null)}
  />
{:else if dialog?.kind === 'purge'}
  {@const ids = dialog.ids}
  <ConfirmDialog
    title={t.deleteTitle(ids.length)}
    body={t.deleteBody}
    confirmLabel={t.deleteForever}
    danger
    onConfirm={async () => {
      try {
        const r = await api.purge(ids);
        selection = new Set();
        scheduleReload();
        toasts.show(t.deletedFreed(formatSize(r.freed)));
      } catch (e) {
        toasts.error(e);
      }
    }}
    onClose={() => (dialog = null)}
  />
{:else if dialog?.kind === 'panicLock'}
  <ConfirmDialog
    title={t.lockEverything}
    body={t.lockEverythingConfirm}
    confirmLabel={t.lockEverything}
    danger
    onConfirm={() => panicLockNow()}
    onClose={() => (dialog = null)}
  />
{:else if dialog?.kind === 'emptyTrash'}
  <ConfirmDialog
    title={t.emptyTrashTitle}
    body={t.emptyTrashBody}
    confirmLabel={t.emptyTrash}
    danger
    onConfirm={async () => {
      try {
        const r = await api.emptyTrash();
        scheduleReload();
        toasts.show(t.deletedFreed(formatSize(r.freed)));
      } catch (e) {
        toasts.error(e);
      }
    }}
    onClose={() => (dialog = null)}
  />
{/if}

{#if albumDialog?.kind === 'new'}
  <NameDialog
    title={t.newAlbum}
    placeholder={t.albumName}
    submitLabel={t.create}
    onSubmit={async (name) => {
      const taken = await albumNameError(name);
      if (taken) return taken;
      try {
        const r = await api.createAlbum(name.normalize('NFC'));
        toasts.show(t.albumCreated(name));
        navigate({ kind: 'album', id: r.id });
        return null;
      } catch (e) {
        return e instanceof Error ? e.message : String(e);
      }
    }}
    onClose={() => (albumDialog = null)}
  />
{:else if albumDialog?.kind === 'rename'}
  {@const a = albumDialog.album}
  <NameDialog
    title={t.renameAlbum}
    initial={a.name}
    placeholder={t.albumName}
    submitLabel={t.save}
    onSubmit={async (name) => {
      const taken = await albumNameError(name, a.id);
      if (taken) return taken;
      try {
        await api.renameAlbum(a.id, name.normalize('NFC'));
        refreshPhotos();
        scheduleReload();
        return null;
      } catch (e) {
        return e instanceof Error ? e.message : String(e);
      }
    }}
    onClose={() => (albumDialog = null)}
  />
{:else if albumDialog?.kind === 'delete'}
  {@const a = albumDialog.album}
  <ConfirmDialog
    title={t.deleteAlbumTitle(a.name)}
    body={t.deleteAlbumBody}
    confirmLabel={t.deleteAlbum}
    danger
    onConfirm={async () => {
      try {
        await api.deleteAlbum(a.id);
        toasts.show(t.albumDeleted(a.name));
        if (route.kind === 'album') navigate({ kind: 'albums' }, true);
        else refreshPhotos();
      } catch (e) {
        toasts.error(e);
      }
    }}
    onClose={() => (albumDialog = null)}
  />
{:else if albumDialog?.kind === 'add'}
  <AlbumPicker
    ids={albumDialog.ids}
    onDone={(a, added, created) => {
      photoSelection = new Set();
      refreshPhotos();
      toasts.show(
        created ? `${t.albumCreated(a.name)} · ${t.addedToAlbum(added, a.name)}` : t.addedToAlbum(added, a.name),
        {
          action: { label: t.open, run: () => navigate({ kind: 'album', id: a.id }) },
        },
      );
    }}
    onClose={() => (albumDialog = null)}
  />
{/if}

{#if viewer}
  <Viewer
    files={viewer.files}
    index={viewer.index}
    isPhoto={viewer.isPhoto}
    onClose={() => (viewer = null)}
    onTrash={route.kind === 'trash' ? undefined : (item) => (isPhotoRoute ? trashPhotos([item.id]) : trashItems([item]))}
    onFavorite={viewer.isPhoto ? (id, favorite) => setFavorite([id], favorite) : undefined}
    onAddToAlbum={viewer.isPhoto ? (id) => (albumDialog = { kind: 'add', ids: [id] }) : undefined}
  >
    {#snippet details(item: ViewerFile, open: boolean, close: () => void)}
      <DetailsPanel
        {open}
        {item}
        onClose={close}
        onNavigate={(id) => {
          viewer = null;
          navigate(id === photosMeta?.root ? { kind: 'photos' } : { kind: 'folder', id });
        }}
        onDownload={(it) => void download([it])}
        onChanged={() => (isPhotoRoute ? refreshPhotos() : scheduleReload())}
      />
    {/snippet}
  </Viewer>
{/if}

<Tray ondragenter={onDragEnter} ondragleave={onDragLeave} ondragover={onDragOver} ondrop={onDrop} />
<Toasts />

<style>
  .app {
    height: 100vh;
    height: 100dvh;
    display: grid;
    grid-template-columns: 236px minmax(0, 1fr) auto;
    grid-template-rows: 68px minmax(0, 1fr);
    grid-template-areas:
      'top top top'
      'rail sheet details';
    padding: 0 14px 14px 0;
  }
  .app.entering .sheet,
  .app.entering :global(.details) {
    animation: focus-in 0.8s var(--ease) both;
  }
  .app.entering :global(.details) {
    animation-delay: 0.08s;
  }
  .app.entering :global(.rail),
  .app.entering .top {
    animation: fade 0.6s 0.15s var(--ease) both;
  }
  @keyframes focus-in {
    from {
      opacity: 0;
      filter: blur(14px);
      transform: scale(0.985);
    }
  }
  @keyframes fade {
    from {
      opacity: 0;
    }
  }

  /* Top bar sits directly on the ground */
  .top {
    grid-area: top;
    display: flex;
    align-items: center;
    gap: 20px;
    padding: 0 0 0 26px;
    min-width: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    width: 196px;
    flex: none;
    color: var(--ink);
    text-decoration: none;
  }
  .search {
    flex: 1;
    max-width: 620px;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 10px;
    height: 42px;
    padding: 0 10px 0 15px;
    background: var(--sheet);
    border-radius: 999px;
    color: var(--ink-3);
    box-shadow: 0 0 0 1px var(--line);
    transition: box-shadow 0.15s;
    cursor: text;
  }
  .search:focus-within {
    box-shadow: 0 0 0 1.5px var(--ink);
  }
  .search-ic {
    display: grid;
    place-items: center;
    color: inherit;
    flex: none;
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: none;
    color: var(--ink);
  }
  .search input::placeholder {
    color: var(--ink-3);
  }
  .top-actions {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 6px;
    flex: none;
  }
  .lock-btn {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 36px;
    padding: 0 14px 0 12px;
    border-radius: 999px;
    color: var(--ink-2);
    box-shadow: inset 0 0 0 1px var(--line-2);
    transition: background 0.15s, color 0.15s;
  }
  .lock-btn:hover {
    background: var(--sheet);
    color: var(--ink);
  }
  .lock-label {
    font-weight: 500;
  }

  /* Sheet */
  .sheet {
    grid-area: sheet;
    position: relative;
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
    background: var(--sheet);
    border-radius: var(--r-sheet);
    box-shadow: var(--shadow-sheet);
    overflow: hidden;
  }
  .sheet-head {
    position: relative;
    flex: none;
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 20px;
    padding: 26px 28px 18px 32px;
  }
  .photos-head {
    padding-bottom: 14px;
  }
  .crumbs {
    min-width: 0;
  }
  .crumb-trail {
    display: flex;
    align-items: center;
    gap: 2px;
    min-height: 22px;
    color: var(--ink-3);
    font-size: 13.5px;
    flex-wrap: nowrap;
    overflow: hidden;
  }
  .crumb-trail button {
    padding: 2px 6px;
    border-radius: 6px;
    color: var(--ink-3);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 220px;
  }
  .crumb-trail button:first-child {
    margin-left: -6px;
  }
  .crumb-trail button:hover,
  .crumb-trail button.drop {
    color: var(--ink);
    background: var(--hover);
  }
  .crumb-trail button.drop {
    outline: 2px solid var(--ink);
  }
  .crumb-trail :global(.ic) {
    color: var(--line-2);
  }
  .crumb-title {
    margin: 4px 0 0;
    font-size: 32px;
    line-height: 1.1;
    font-weight: 600;
    letter-spacing: -0.03em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .crumb-meta {
    margin: 6px 0 0;
    color: var(--ink-3);
    font-size: 13px;
  }
  .sheet-tools {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: none;
  }
  .sheet-tools.tools-hidden,
  .sheet-head.has-selbar .crumb-title,
  .sheet-head.has-selbar .crumb-meta {
    visibility: hidden;
  }
  .sort-btn {
    display: none;
    align-items: center;
    gap: 4px;
    height: 34px;
    padding: 0 6px 0 2px;
    color: var(--ink-2);
    font-weight: 500;
    font-size: 14px;
  }
  .icon-btn.danger:hover {
    color: var(--danger);
  }

  /* Photo filter chips */
  .chips {
    display: flex;
    gap: 4px;
    margin-right: 6px;
  }
  .chip {
    height: 32px;
    padding: 0 13px;
    border-radius: 999px;
    color: var(--ink-2);
    font-weight: 500;
    font-size: 13.5px;
    white-space: nowrap;
    transition: background 0.15s, color 0.15s;
  }
  .chip:hover {
    background: var(--hover);
    color: var(--ink);
  }
  .chip.on {
    background: var(--btn-bg);
    color: var(--btn-ink);
  }

  /* Selection bar */
  .selbar {
    position: absolute;
    inset: auto 20px 14px 20px;
    height: 50px;
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 0 8px 0 6px;
    background: var(--btn-bg);
    color: var(--btn-ink);
    border-radius: 999px;
    animation: selin 0.22s var(--ease);
  }
  @keyframes selin {
    from {
      opacity: 0;
      transform: translateY(6px);
    }
  }
  .selbar strong {
    font-weight: 600;
    margin-left: 4px;
  }
  .selbar-gap {
    flex: 1;
  }
  .selbar .icon-btn {
    color: inherit;
    width: 38px;
    height: 38px;
  }
  .selbar .icon-btn:hover,
  .selbar .tbtn:hover {
    background: color-mix(in srgb, var(--btn-ink) 12%, transparent);
  }
  .tbtn {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 38px;
    padding: 0 13px;
    border-radius: 999px;
    font-weight: 500;
  }
  .tbtn.danger {
    color: #ff8e92;
  }
  :global(:root[data-theme='dark']) .selbar .tbtn.danger {
    color: #c8333a;
  }

  /* Empty / error states */
  .state {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 40px 16px;
    color: var(--ink-2);
    text-align: center;
  }
  .state p {
    margin: 0;
  }
  .empty-art {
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
    font-size: 16px;
    font-weight: 600;
  }

  /* Drop overlay */
  .drop-overlay {
    position: absolute;
    inset: 12px;
    z-index: 20;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    border: 2px dashed var(--ink);
    border-radius: 16px;
    background: color-mix(in srgb, var(--sheet) 88%, var(--select));
    color: var(--ink);
    pointer-events: none;
  }
  .drop-overlay p {
    margin: 0;
  }

  /* Mobile tabbar */
  .tabbar {
    display: none;
  }
  .fab-wrap {
    position: relative;
    display: grid;
    place-items: center;
  }
  .fab-pop {
    top: auto;
    bottom: calc(100% + 12px);
    right: 50%;
    transform: translateX(50%);
    transform-origin: bottom center;
  }

  @media (max-width: 760px) {
    .app {
      grid-template-columns: minmax(0, 1fr);
      grid-template-rows: 60px minmax(0, 1fr) auto;
      grid-template-areas:
        'top'
        'sheet'
        'tabs';
      padding: 0;
    }
    .brand {
      width: auto;
    }
    .brand :global(.word) {
      display: none;
    }
    .brand :global(.mark) {
      width: 44px !important;
    }
    .top {
      padding: 6px 12px 0 18px;
      gap: 6px;
    }
    .search {
      flex: none;
      order: 2;
      width: 44px;
      height: 44px;
      padding: 0;
      justify-content: center;
      margin-left: auto;
      box-shadow: none;
      background: none;
      color: var(--ink-2);
    }
    .search-ic {
      width: 44px;
      height: 44px;
    }
    .top-actions .icon-btn {
      width: 44px;
      height: 44px;
    }
    .search input,
    .search kbd {
      display: none;
    }
    .search.open {
      flex: 1;
      width: auto;
      padding: 0 12px;
      background: var(--sheet);
      box-shadow: 0 0 0 1.5px var(--ink);
      justify-content: flex-start;
    }
    .search.open input {
      display: block;
      font-size: 16px;
    }
    .top-actions {
      order: 3;
      margin-left: 0;
    }
    .lock-btn {
      padding: 0 10px;
      height: 34px;
    }
    .lock-label {
      display: none;
    }

    .sheet {
      border-radius: 26px 26px 0 0;
      box-shadow: none;
      margin-top: 4px;
    }
    .sheet-head {
      flex-direction: column;
      align-items: stretch;
      padding: 20px 18px 10px;
      gap: 12px;
    }
    .crumb-title {
      font-size: 32px;
    }
    .sheet-tools {
      justify-content: space-between;
    }
    .sheet-tools .add-anchor,
    .sheet-tools .btn-ink,
    .sheet-tools .info-btn {
      display: none;
    }
    .sort-btn {
      display: inline-flex;
      margin-right: auto;
      min-height: 44px;
    }
    .seg button {
      width: 40px;
      height: 38px;
    }
    .chips {
      overflow-x: auto;
      scrollbar-width: none;
      margin: 0 -18px;
      padding: 0 18px;
    }
    .chips::-webkit-scrollbar {
      display: none;
    }
    .chip {
      flex: none;
      height: 38px;
    }
    .selbar {
      inset: auto 10px 10px 10px;
      overflow-x: auto;
      scrollbar-width: none;
    }
    .selbar strong {
      white-space: nowrap;
    }
    .selbar .icon-btn,
    .selbar .tbtn {
      width: 38px;
      height: 38px;
      flex: none;
      padding: 0;
      justify-content: center;
    }
    .selbar .tbtn span {
      display: none;
    }

    .tabbar {
      grid-area: tabs;
      display: grid;
      grid-template-columns: 1fr 1fr 64px 1fr 1fr;
      align-items: center;
      padding: 6px 10px calc(10px + env(safe-area-inset-bottom));
      background: var(--sheet);
      border-top: 1px solid var(--line);
    }
    .tab {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 3px;
      padding: 6px 0;
      min-height: 44px;
      justify-content: center;
      color: var(--ink-3);
      font-size: 11.5px;
      font-weight: 500;
    }
    .tab.on {
      color: var(--ink);
    }
    .fab {
      justify-self: center;
      display: grid;
      place-items: center;
      width: 52px;
      height: 52px;
      border-radius: 999px;
      background: var(--btn-bg);
      color: var(--btn-ink);
      box-shadow: 0 10px 24px -10px rgba(0, 0, 0, 0.5);
    }
  }

  .panic-item {
    color: var(--danger, #e05252);
  }
  .pop-version {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 4px 10px 6px;
    color: var(--ink-3);
    font-size: 12px;
  }
  .pop-version-row {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    font-variant-numeric: tabular-nums;
  }
  .failed-banner {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 0 20px 10px;
    padding: 10px 14px;
    border-radius: 10px;
    border: 1px solid color-mix(in srgb, var(--danger, #e05252) 45%, transparent);
    background: color-mix(in srgb, var(--danger, #e05252) 12%, transparent);
    color: var(--ink);
    font-size: 13.5px;
  }
  .failed-banner-text {
    flex: 1;
    font-weight: 500;
  }
  .failed-banner .small {
    height: 30px;
    padding: 0 10px;
    font-size: 12.5px;
  }
  .backup-banner {
    border-color: color-mix(in srgb, #d9822b 45%, transparent);
    background: color-mix(in srgb, #d9822b 12%, transparent);
  }
</style>

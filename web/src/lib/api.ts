// What the pages use. Listings, search and every change go through the
// key worker (vault.ts), which keeps the checked tree and seals writes; file
// bytes come through the service worker at /vault/... URLs. Only lock
// state, disk usage and device setup are asked of the server directly.
// Node IDs are 32 hex characters. Arrays are copied before they are sent:
// Svelte state proxies cannot cross postMessage.

import { vault, VaultError } from './vault';
import type { HwFactorPublic } from './webauthn';

export type { HwFactorPublic };

export type FileVersion = { id: Id; replaced: number; modified: number; size: number };
export type VersionSettings = { keep_versions: number; keep_days: number; count: number; bytes: number };
export type Id = string;
export type Kind = 'folder' | 'file';

/** A folder as a location. The two roots have no name; `root` says which. */
export interface Place {
  id: Id;
  name: string;
  root?: 'files' | 'photos';
}

export interface NodeItem {
  id: Id;
  name: string;
  kind: Kind;
  size: number;
  modified: number;
  mime?: string;
  /** When it went to the trash (trash view). */
  trashed?: number;
  /** Containing folder (search and trash views). */
  parent?: Place | null;
  /** ThumbHash placeholder, base64 (photos and videos). */
  hash?: string;
  /** A thumbnail and preview can be fetched. */
  thumb?: boolean;
}

export interface PhotoItem {
  id: Id;
  name: string;
  kind: 'photo' | 'video';
  taken: number;
  /** `YYYY-MM-DD` of `taken`. */
  day: string;
  favorite: boolean;
  size: number;
  width: number | null;
  height: number | null;
  duration: number | null;
  hash: string | null;
  thumb: boolean;
}

/** A timeline quick filter. */
export type PhotoFilter = '' | 'favorites' | 'videos' | 'raw' | 'screenshots' | 'panoramas';

/** What a timeline shows: all of Photos or one album, through a filter. */
export interface PhotoScope {
  album?: Id;
  filter?: PhotoFilter;
}

export interface PhotoBucket {
  month: string;
  count: number;
  days: { day: string; count: number }[];
}

export interface Album {
  id: Id;
  name: string;
  count: number;
  /** The chosen cover if it is still in the album, else the newest photo. */
  cover: { id: Id; hash: string | null; thumb: boolean } | null;
  /** The cover the user picked, if any. */
  chosenCover: Id | null;
  newest: number | null;
  oldest: number | null;
  modified: number;
}

export interface Detail {
  node: NodeItem;
  path: Place[];
  contents: { files: number; folders: number; bytes: number } | null;
}

export interface Listing {
  folder: NodeItem & { root?: 'files' | 'photos' };
  path: Place[];
  children: NodeItem[];
}

export interface Storage {
  used: number;
  files: number;
  disk_free: number;
  disk_total: number;
}

export { VaultError as ApiError };

/** Listeners called when the vault locks (here, in another tab, or on
 * the server). */
export const onLocked = vault.onLocked;

async function server<T>(method: string, path: string): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== 'GET') headers['X-Kerosene'] = '1';
  const resp = await fetch(path, { method, headers, credentials: 'same-origin', cache: 'no-store' });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new VaultError(resp.status, data.error ?? resp.statusText);
  return data as T;
}

/** Setup links for other devices (leading with .local plus IP fallbacks) and the CA fingerprint. */
export type DeviceFallbackLink = { address: string; url: string };
export type DeviceSetupLink = {
  address: string;
  url: string;
  qr: string | null;
  fallbacks?: DeviceFallbackLink[];
};
export type DeviceSetup = { fingerprint: string; links: DeviceSetupLink[] };

export type Status = {
  setup?: boolean;
  unlocked: boolean;
  session: boolean;
  version: string;
  e2ee: boolean;
  params: string | null;
  hw_factor: HwFactorPublic | null;
  backup_configured?: boolean;
};

export interface BackupGeneration {
  counter: number;
  created: number;
  signed: boolean;
  blob_count: number;
  roster_version: number;
}

export interface BackupStatus {
  configured: boolean;
  every_secs: number | null;
  keep: number;
  last_run_ms: number | null;
  last_error: string | null;
  last_signed_ms: number | null;
  generations: BackupGeneration[];
}

export interface BackupNowResult {
  snapshot: {
    counter: number;
    signed: boolean;
    already_present: boolean;
    copied: number;
    copied_bytes: number;
    unchanged: number;
    pruned: number;
    pruned_generations: number;
  };
  signed: number[];
  status: BackupStatus;
}

export interface ActivityEntry {
  seq: number;
  timeMs: number;
  event: number;
  deviceId: string | null;
  deviceName: string | null;
  detail: number;
}

let roots: { files: Id; photos: Id } | null = null;

export const api = {
  devices: () => server<DeviceSetup>('GET', '/api/devices'),
  status: () => server<Status>('GET', '/api/status'),
  /** Web app version from `/kerosene-manifest.json` (signature is verified by Kerosene Verify, not the page), or null if unsigned. */
  manifestVersion: async (): Promise<string | null> => {
    try {
      const resp = await fetch('/kerosene-manifest.json', {
        credentials: 'same-origin',
        cache: 'no-cache',
      });
      if (!resp.ok) return null;
      const ct = resp.headers.get('content-type') ?? '';
      if (!ct.includes('json')) return null;
      const env = (await resp.json()) as { body?: unknown };
      if (typeof env.body !== 'string') return null;
      const raw = atob(env.body);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
      const body = JSON.parse(new TextDecoder().decode(bytes)) as { version?: unknown };
      return typeof body.version === 'string' && body.version.trim() ? body.version.trim() : null;
    } catch {
      return null;
    }
  },
  storage: () => server<Storage>('GET', '/api/storage'),

  /** After a page load: true if this tab can carry on without the password. */
  resume: async (s: Status) => {
    const ok = await vault.resume(s.params, s.session);
    if (ok) roots = await vault.call('roots');
    return ok;
  },
  checkSetupCode: (code: string) => vault.checkSetupCode(code),
  setupVault: async (code: string, password: string) => {
    const r = await vault.setupVault(code, password);
    roots = await vault.call('roots');
    return r;
  },
  finishSetup: async () => {
    await vault.finishSetup();
    if (!roots) roots = await vault.call('roots');
  },
  unlock: async (password: string, params: string, hwSecret?: Uint8Array) => {
    await vault.unlock(password, params, hwSecret);
    roots = await vault.call('roots');
  },
  unlockRecovery: async (phrase: string, params: string) => {
    await vault.unlockRecovery(phrase, params);
    roots = await vault.call('roots');
  },
  lock: () => vault.lock(),
  /** "Lock everything now": locks the server for everyone, logged as a panic. */
  panicLock: () => vault.call<void>('lock', { panic: true }),
  /** Devices a panic blocked, with roster names when known. */
  blockedDevices: () => vault.call<{ id: string; name: string | null }[]>('blockedDevices'),
  keepDevice: (id: string) => vault.call<object>('keepDevice', { id }),
  /** The root of Files. Valid once unlocked. */
  home: (): Id => roots!.files,
  photosRoot: (): Id => roots!.photos,

  list: (id: Id) => vault.call<Listing>('list', { id }),
  mkdir: (parent: Id, name: string) => vault.call<{ id: Id }>('mkdir', { parent, name }),
  rename: (id: Id, name: string) => vault.call<object>('rename', { id, name }),
  move: (ids: Id[], target: Id) => vault.call<object>('move', { ids: [...ids], target }),
  trash: (ids: Id[]) => vault.call<object>('trashNodes', { ids: [...ids] }),
  restore: (ids: Id[]) => vault.call<object>('restoreNodes', { ids: [...ids] }),
  purge: (ids: Id[]) => vault.call<{ freed: number }>('purge', { ids: [...ids] }),
  emptyTrash: () => vault.call<{ freed: number }>('emptyTrash'),
  trashList: () => vault.call<NodeItem[]>('trash'),
  search: (q: string) => vault.call<NodeItem[]>('search', { q }),
  detail: (id: Id) => vault.call<Detail>('detail', { id }),
  /** The timeline's months and days, plus the Photos root and the file extensions it accepts. */
  photoBuckets: (scope: PhotoScope = {}) =>
    vault.call<{ buckets: PhotoBucket[]; pending: number; root: Id; extensions: string[] }>('photoBuckets', { album: scope.album ?? '', filter: scope.filter ?? '' }),
  photoBucket: (month: string, scope: PhotoScope = {}) => vault.call<PhotoItem[]>('photoBucket', { month, album: scope.album ?? '', filter: scope.filter ?? '' }),
  /** Every ID between two photos of a timeline, both included (shift-click). */
  photoRange: (from: Id, to: Id, scope: PhotoScope = {}) => vault.call<Id[]>('photoRange', { from, to, album: scope.album ?? '', filter: scope.filter ?? '' }),
  albums: () => vault.call<Album[]>('albums'),
  albumsOf: (id: Id) => vault.call<Id[]>('albumsOf', { id }),
  createAlbum: (name: string, ids: Id[] = []) => vault.call<{ id: Id; added: number }>('createAlbum', { name, ids: [...ids] }),
  renameAlbum: (id: Id, name: string) => vault.call<object>('renameAlbum', { id, name }),
  deleteAlbum: (id: Id) => vault.call<object>('deleteAlbum', { id }),
  albumAdd: (album: Id, ids: Id[]) => vault.call<{ added: number }>('albumAdd', { album, ids: [...ids] }),
  albumRemove: (album: Id, ids: Id[]) => vault.call<{ removed: number }>('albumRemove', { album, ids: [...ids] }),
  /** `cover` null: back to the newest photo. */
  albumCover: (album: Id, cover: Id | null) => vault.call<object>('albumCover', { album, cover: cover ?? '' }),
  setFavorite: (ids: Id[], favorite: boolean) => vault.call<object>('setFavorite', { ids: [...ids], favorite }),
  ingestDrop: () => vault.call<{ ingested: number; failedUnlocks: number }>('ingestDrop'),
  backupStatus: () => vault.call<BackupStatus>('backupStatus'),
  backupNow: () => vault.call<BackupNowResult>('backupNow'),
  signPendingBackups: () => vault.call<{ signed: number[] }>('signPendingBackups'),
  activity: (limit = 200) => vault.call<{ entries: ActivityEntry[]; failedUnlocks: number }>('activity', { limit }),
  clearFailedBanner: () => vault.call<object>('clearFailedBanner'),
  /** A file's earlier contents, newest first (FORMAT.md 15.4). */
  versions: (id: Id) => vault.call<FileVersion[]>('versions', { id }),
  restoreVersion: (id: Id) => vault.call<{ id: Id }>('restoreVersion', { id }),
  deleteVersion: (id: Id) => vault.call<{ freed: number }>('deleteVersion', { id }),
  versionSettings: () => vault.call<VersionSettings>('versionSettings'),
  setVersionSettings: (keepVersions: number, keepDays: number) =>
    vault.call<{ pruned: number }>('setVersionSettings', { keepVersions, keepDays }),
  /** At most once a day per worker; a no-op otherwise. */
  pruneVersions: () => vault.call<{ pruned: number }>('pruneVersions'),

  contentUrl: (id: Id, download = false) => `/vault/file/${id}${download ? '?download=1' : ''}`,
  thumbUrl: (id: Id, size: 320 | 1920 = 320) => `/vault/${size === 320 ? 'thumb' : 'preview'}/${id}`,
  archiveUrl: async (ids: Id[]) => `/vault/zip/${(await vault.call<{ token: string }>('zipPlan', { ids: [...ids] })).token}`,
  albumArchiveUrl: async (album: Id) => `/vault/zip/${(await vault.call<{ token: string }>('albumZipPlan', { album })).token}`,
};

/** Triggers a browser download of a same-origin URL. A /vault/ URL is
 * opened in a hidden frame: Chromium sends an <a download> click past the
 * service worker, but a frame's navigation reaches it, and the response's
 * `attachment` disposition turns it into a download. */
export function startDownload(url: string, name = ''): void {
  if (url.startsWith('/vault/')) {
    const f = document.createElement('iframe');
    f.hidden = true;
    f.src = url.includes('?') || url.startsWith('/vault/zip/') ? url : `${url}?download=1`;
    document.body.appendChild(f);
    // The download outlives the frame once it has started.
    setTimeout(() => f.remove(), 60_000);
    return;
  }
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// Upload queue: three files at a time, each sealed by the key worker.
//
// The key worker seals each file under a new file key, pads it and sends
// the ciphertext in 16 MiB parts. If a part fails (network drop, phone
// sleep, server restart) it asks the server where to continue and seals
// again from that chunk; bytes the server already has are not sent again.
// The name and folder are added only once the last byte has landed.
//
// A file whose name is taken in its folder asks first: Replace (the old
// content is kept as a version), Keep both (" (1)"), or Skip.

import { api, ApiError, type Id } from './api';
import { makeMedia, mediaKind, type Made } from './media';
import { vault } from './vault';

const CONCURRENCY = 3;

export type Status = 'queued' | 'uploading' | 'paused' | 'waiting' | 'locked' | 'done' | 'failed';

export class Transfer {
  readonly key = crypto.randomUUID();
  name = $state('');
  status = $state<Status>('queued');
  sent = $state(0);
  speed = $state(0);
  error = $state('');
  renamed = $state(false);
  attempts = 0;
  /** Thumbnails made from the local file, kept across retries. */
  made: Promise<Made | null> | null = null;
  lastSent = 0;
  lastTime = 0;
  /** The file this upload replaces (its old content becomes a version). */
  replace: Id | null = null;
  constructor(
    readonly file: File,
    readonly parent: Id,
    readonly album: Id | null = null,
  ) {
    this.name = file.name;
  }
  get size(): number {
    return this.file.size;
  }
  get active(): boolean {
    return this.status === 'uploading' || this.status === 'waiting';
  }
}

export type ConflictChoice = 'replace' | 'keep' | 'skip';

class UploadManager {
  items = $state<Transfer[]>([]);
  /** Called with the folder ID (and album ID, if added to one) after each finished file. */
  onFileDone: ((parent: Id, album: Id | null) => void) | null = null;
  /** Called when an upload succeeded into Photos but adding it to the target album failed. */
  onAlbumAddFailed: ((album: Id, err: unknown) => void) | null = null;
  /** Asks what to do with a file whose name is taken; `all` applies the
   * choice to the rest of this batch. Without it, both are kept. */
  askConflict: ((name: string, left: number) => Promise<{ choice: ConflictChoice; all: boolean }>) | null = null;

  constructor() {
    vault.onUpload((key, sent) => {
      const t = this.items.find((x) => x.key === key);
      if (!t || t.status !== 'uploading') return;
      t.sent = sent;
      const now = performance.now();
      const dt = (now - t.lastTime) / 1000;
      if (dt >= 0.5) {
        const rate = Math.max(0, (sent - t.lastSent) / dt);
        t.speed = t.speed ? t.speed * 0.6 + rate * 0.4 : rate;
        t.lastSent = sent;
        t.lastTime = now;
      }
    });
  }

  get running(): number {
    return this.items.filter((t) => t.active).length;
  }

  /** The batch being added. Batches take turns: one conflict dialog at a
   * time, or a second drop's question would replace the first's and leave
   * that batch waiting for an answer that never comes. */
  private adding: Promise<void> = Promise.resolve();

  /** Queues files, asking first about names already taken. */
  add(files: { file: File; parent: Id; album?: Id }[]): Promise<void> {
    const turn = this.adding.then(() => this.addNow(files));
    this.adding = turn.catch(() => {});
    return turn;
  }

  private async addNow(files: { file: File; parent: Id; album?: Id }[]): Promise<void> {
    const taken = new Map<Id, Map<string, Id>>();
    const existing = async (parent: Id): Promise<Map<string, Id>> => {
      let m = taken.get(parent);
      if (!m) {
        m = new Map();
        try {
          for (const c of (await api.list(parent)).children) if (c.kind === 'file') m.set(c.name, c.id);
        } catch {
          /* listing failed: the upload renames on a clash as before */
        }
        taken.set(parent, m);
      }
      return m;
    };
    let always: ConflictChoice | null = null;
    const claimed = new Set<Id>();
    const out: Transfer[] = [];
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const t = new Transfer(f.file, f.parent, f.album ?? null);
      const hit = (await existing(f.parent)).get(f.file.name);
      if (hit && !claimed.has(hit)) {
        let choice: ConflictChoice | null = always;
        if (!choice) {
          const left = files.length - i - 1;
          const r = this.askConflict ? await this.askConflict(f.file.name, left) : { choice: 'keep' as const, all: false };
          choice = r.choice;
          if (r.all) always = choice;
        }
        if (choice === 'skip') continue;
        if (choice === 'replace') {
          t.replace = hit;
          claimed.add(hit);
        }
      }
      out.push(t);
    }
    this.items.push(...out);
    this.pump();
  }

  private pump(): void {
    let free = CONCURRENCY - this.running;
    for (const t of this.items) {
      if (free <= 0) break;
      if (t.status === 'queued') {
        free--;
        void this.run(t);
      }
    }
  }

  pause(t: Transfer): void {
    if (t.status === 'done') return;
    t.status = 'paused';
    t.speed = 0;
    void vault.call('pauseUpload', { key: t.key }).catch(() => {});
    this.pump();
  }

  resume(t: Transfer): void {
    if (t.status === 'paused' || t.status === 'failed' || t.status === 'locked') {
      t.status = 'queued';
      t.error = '';
      t.attempts = 0;
      this.pump();
    }
  }

  async cancel(t: Transfer): Promise<void> {
    const wasActive = t.status !== 'done';
    t.status = 'paused';
    this.items = this.items.filter((x) => x !== t);
    if (wasActive) await vault.call('cancelUpload', { key: t.key }).catch(() => {});
    this.pump();
  }

  clearFinished(): void {
    this.items = this.items.filter((t) => t.status !== 'done');
  }

  /** After an unlock: continue everything that stopped for the lock. */
  resumeLocked(): void {
    for (const t of this.items) if (t.status === 'locked') t.status = 'queued';
    this.pump();
  }

  private async run(t: Transfer): Promise<void> {
    t.status = 'uploading';
    t.lastSent = t.sent;
    t.lastTime = performance.now();
    try {
      // Thumbnails, preview and media fields come from the local file,
      // before it is sealed: nothing is downloaded again.
      const kind = mediaKind(t.file.name);
      if (kind && !t.made) t.made = makeMedia(t.file, t.file.name, kind).catch((e) => {
          console.warn(`no thumbnail for ${t.file.name}: ${e instanceof Error ? e.message : e}`);
          return null;
        });
      const made = t.made ? await t.made : null;
      if ((t.status as Status) !== 'uploading') return;
      const r = await vault.call<{ id: Id; name: string }>('upload', {
        key: t.key,
        file: t.file,
        parent: t.parent,
        name: t.file.name,
        modified: t.file.lastModified || Date.now(),
        media: made,
        replace: t.replace ?? '',
      });
      if ((t.status as Status) !== 'uploading') return; // cancelled meanwhile
      let addedAlbum: Id | null = null;
      if (t.album) {
        try {
          await api.albumAdd(t.album, [r.id]);
          addedAlbum = t.album;
        } catch (e) {
          this.onAlbumAddFailed?.(t.album, e);
        }
      }
      t.renamed = r.name !== t.file.name;
      t.name = r.name;
      t.sent = t.size;
      t.status = 'done';
      t.speed = 0;
      t.attempts = 0;
      this.onFileDone?.(t.parent, addedAlbum);
    } catch (e) {
      // A pause or cancel lands as an aborted request.
      if ((t.status as Status) !== 'uploading') return;
      const status = e instanceof ApiError ? e.status : 0;
      t.speed = 0;
      if (status === 401) {
        t.status = 'locked';
      } else if (status === 0 || status === 409 || status === 503 || status === 502 || status === 504) {
        // Network trouble or an offset mismatch: back off, ask the server, continue.
        t.status = 'waiting';
        t.attempts++;
        const delay = Math.min(30_000, 500 * 2 ** Math.min(t.attempts, 6));
        await new Promise((r) => setTimeout(r, delay));
        if ((t.status as Status) === 'waiting') {
          t.status = 'queued';
          this.pump();
        }
        return;
      } else {
        t.status = 'failed';
        t.error = e instanceof Error ? e.message : String(e);
      }
    } finally {
      if (!t.active) this.pump();
    }
  }
}

export const uploads = new UploadManager();

// ---------------------------------------------------------------------------
// Folders: dropped directory entries and <input webkitdirectory> lists.

const folderCache = new Map<string, Id>();

async function ensureFolder(parent: Id, name: string): Promise<Id> {
  const key = `${parent}/${name}`;
  const cached = folderCache.get(key);
  if (cached !== undefined) return cached;
  let id: Id;
  try {
    id = (await api.mkdir(parent, name)).id;
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 409) throw e;
    const existing = (await api.list(parent)).children.find((c) => c.kind === 'folder' && c.name === name);
    if (!existing) throw e;
    id = existing.id;
  }
  folderCache.set(key, id);
  return id;
}

async function ensurePath(parent: Id, parts: string[]): Promise<Id> {
  let id = parent;
  for (const p of parts) id = await ensureFolder(id, p);
  return id;
}

/** Files from an <input>, keeping folder structure if they carry one. */
export async function uploadFileList(files: File[], parent: Id): Promise<void> {
  const out: { file: File; parent: Id }[] = [];
  for (const file of files) {
    const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath ?? '';
    const parts = rel ? rel.split('/').slice(0, -1) : [];
    out.push({ file, parent: parts.length ? await ensurePath(parent, parts) : parent });
  }
  folderCache.clear();
  await uploads.add(out);
}

function readAll(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  return new Promise((resolve, reject) => {
    const all: FileSystemEntry[] = [];
    const next = () =>
      reader.readEntries((batch) => {
        if (batch.length === 0) resolve(all);
        else {
          all.push(...batch);
          next();
        }
      }, reject);
    next();
  });
}

function entryFile(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

/** The files among dropped items, folders walked recursively and
 * flattened: for Photos, which has no folders. */
export async function entryFiles(entries: FileSystemEntry[]): Promise<File[]> {
  const out: File[] = [];
  async function walk(entry: FileSystemEntry): Promise<void> {
    if (entry.isFile) out.push(await entryFile(entry as FileSystemFileEntry));
    else if (entry.isDirectory) for (const child of await readAll((entry as FileSystemDirectoryEntry).createReader())) await walk(child);
  }
  for (const e of entries) await walk(e);
  return out;
}

/** Dropped items: files, and folders walked recursively. */
export async function uploadEntries(entries: FileSystemEntry[], parent: Id): Promise<void> {
  const out: { file: File; parent: Id }[] = [];
  async function walk(entry: FileSystemEntry, into: Id): Promise<void> {
    if (entry.isFile) {
      out.push({ file: await entryFile(entry as FileSystemFileEntry), parent: into });
    } else if (entry.isDirectory) {
      const id = await ensureFolder(into, entry.name);
      for (const child of await readAll((entry as FileSystemDirectoryEntry).createReader())) await walk(child, id);
    }
  }
  for (const e of entries) await walk(e, parent);
  folderCache.clear();
  await uploads.add(out);
}

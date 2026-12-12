// The page's side of the key worker. A page never holds keys: it asks the
// key worker for listings and changes, and hands the service worker a port
// to it so /vault/... URLs can be served.
//
// What a tab keeps:
// - sessionStorage `kerosene.bundle`: the reload bundle (the master key
//   sealed under a secret only the server's session holds, FORMAT.md
//   11.10), so a reload does not ask for the password again.
// - localStorage `kerosene.seen.<vault ID>`: the highest change counter and
//   Argon2id cost this browser has seen, so a server that rolls the vault
//   back or lowers the cost is caught (FORMAT.md 11.4, 11.7).

type Seen = { counter: number; m: number; t: number; digest?: string };
type Reply = { id: number; ok: boolean; result?: unknown; error?: string; status?: number };
type WorkerEvent =
  | { event: 'locked' }
  | { event: 'changed' }
  | { event: 'tampered'; error: string }
  | { event: 'seen'; vault: string; counter: number; m: number; t: number; digest?: string }
  | { event: 'upload'; key: string; sent: number }
  | { event: 'failedUnlocks'; count: number }
  | { event: 'unlocked' };

export class VaultError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const BUNDLE = 'kerosene.bundle';

let port: MessagePort | Worker | null = null;
let nextId = 1;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();

const lockedFns = new Set<() => void>();
const unlockedFns = new Set<() => void>();
const changedFns = new Set<() => void>();
const tamperedFns = new Set<(error: string) => void>();
const uploadFns = new Set<(key: string, sent: number) => void>();
const failedUnlocksFns = new Set<(count: number) => void>();

function listen<T>(set: Set<T>, fn: T): () => void {
  set.add(fn);
  return () => set.delete(fn);
}

function store(kind: 'session' | 'local', key: string, value?: string | null): string | null {
  try {
    const s = kind === 'session' ? sessionStorage : localStorage;
    if (value === undefined) return s.getItem(key);
    if (value === null) s.removeItem(key);
    else s.setItem(key, value);
  } catch {
    /* storage blocked: reloads ask for the password, no rollback memory */
  }
  return null;
}

function seenOf(vault: string): Seen | null {
  try {
    const v = JSON.parse(store('local', `kerosene.seen.${vault}`) ?? 'null');
    return v && typeof v.counter === 'number' ? v : null;
  } catch {
    return null;
  }
}

/** Remembers only increases: a lower value never replaces a higher one. */
function remember(e: { vault: string; counter: number; m: number; t: number; digest?: string }): void {
  const old = seenOf(e.vault);
  const oldCounter = old?.counter ?? 0;
  const counter = Math.max(oldCounter, e.counter);
  const digest =
    e.counter > oldCounter
      ? e.digest || undefined
      : e.counter === oldCounter
        ? old?.digest || e.digest || undefined
        : old?.digest;
  const next: Seen = {
    counter,
    m: Math.max(old?.m ?? 0, e.m),
    t: Math.max(old?.t ?? 0, e.t),
    ...(digest ? { digest } : {}),
  };
  store('local', `kerosene.seen.${e.vault}`, JSON.stringify(next));
}

/** Pins a first-contact rollback anchor received out-of-band (e.g. from the
 * Add a device QR fragment), never lowering any value already remembered. */
export function pinFirstContactAnchor(anchor: {
  vault: string;
  counter: number;
  digest: string;
  m: number;
  t: number;
}): boolean {
  if (
    !/^[0-9a-f]{32}$/.test(anchor.vault) ||
    !/^[0-9a-f]{64}$/.test(anchor.digest) ||
    !Number.isSafeInteger(anchor.counter) ||
    anchor.counter < 1 ||
    !Number.isSafeInteger(anchor.m) ||
    anchor.m < 262_144 ||
    !Number.isSafeInteger(anchor.t) ||
    anchor.t < 1
  ) {
    return false;
  }
  remember(anchor);
  return true;
}

/** The vault ID (hex) from the public parameters: their first 16 bytes. */
function vaultOf(params: string): string {
  const raw = atob(params);
  let s = '';
  for (let i = 0; i < 16 && i < raw.length; i++) s += raw.charCodeAt(i).toString(16).padStart(2, '0');
  return s;
}

function onMessage(e: MessageEvent): void {
  const m = e.data as Reply | WorkerEvent;
  if ('event' in m) {
    switch (m.event) {
      case 'locked':
        store('session', BUNDLE, null);
        for (const fn of lockedFns) fn();
        break;
      case 'unlocked':
        for (const fn of unlockedFns) fn();
        break;
      case 'changed':
        for (const fn of changedFns) fn();
        break;
      case 'tampered':
        for (const fn of tamperedFns) fn(m.error);
        break;
      case 'seen':
        remember(m);
        break;
      case 'upload':
        for (const fn of uploadFns) fn(m.key, m.sent);
        break;
      case 'failedUnlocks':
        for (const fn of failedUnlocksFns) fn(m.count);
        break;
    }
    return;
  }
  const p = pending.get(m.id);
  if (!p) return;
  pending.delete(m.id);
  if (m.ok) p.resolve(m.result);
  else p.reject(new VaultError(m.status ?? 0, m.error ?? 'failed'));
}

function connect(): MessagePort | Worker {
  if (port) return port;
  // Each `new URL(...)` stays inline: that is the form Vite bundles.
  if (typeof SharedWorker !== 'undefined') {
    try {
      const w = new SharedWorker(new URL('./key.worker.ts', import.meta.url), { type: 'module', name: 'kerosene-keys' });
      w.port.onmessage = onMessage;
      w.port.start();
      port = w.port;
      window.addEventListener('pagehide', () => w.port.postMessage({ op: 'bye' }));
      // Back from the back/forward cache: any request signs this tab up
      // for events again (a reply to ID 0 is ignored).
      window.addEventListener('pageshow', (e: PageTransitionEvent) => e.persisted && w.port.postMessage({ id: 0, op: 'state' }));
      return port;
    } catch {
      /* fall through to a dedicated worker */
    }
  }
  const w = new Worker(new URL('./key.worker.ts', import.meta.url), { type: 'module', name: 'kerosene-keys' });
  w.onmessage = onMessage;
  port = w;
  return port;
}

function call<T>(op: string, args?: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
  const p = connect();
  const id = nextId++;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    p.postMessage({ id, op, args }, transfer);
  });
}

// ---------------------------------------------------------------------------
// The service worker

let swStarted: Promise<void> | null = null;
let pinger: ReturnType<typeof setInterval> | null = null;

async function givePort(): Promise<void> {
  const reg = await navigator.serviceWorker.ready;
  const ch = new MessageChannel();
  await call('swPort', { port: ch.port1 }, [ch.port1]);
  (navigator.serviceWorker.controller ?? reg.active)?.postMessage({ kind: 'port' }, [ch.port2]);
}

/** Registers the service worker, waits until it controls this page (only
 * then do /vault/ URLs reach it) and hands it a port to the key worker. */
function startServiceWorker(): Promise<void> {
  if (swStarted) return swStarted;
  swStarted = (async () => {
    if (!('serviceWorker' in navigator)) throw new VaultError(0, 'this browser has no service workers');
    const sw = navigator.serviceWorker;
    sw.addEventListener('message', (e) => {
      const m = e.data as { kind?: string; error?: string };
      if (m?.kind === 'needPort') void givePort();
      // A pdf.js file the server changed: lock, as for any lie.
      if (m?.kind === 'tampered') {
        for (const fn of tamperedFns) fn(m.error ?? 'a changed file');
        void call('lock').catch(() => {});
      }
    });
    sw.addEventListener('controllerchange', () => void givePort());
    // In development Vite serves /sw.js as a module (see vite.config.ts).
    try {
      await sw.register('/sw.js', { scope: '/', type: import.meta.env.DEV ? 'module' : 'classic' });
    } catch (e) {
      // Browsers register a service worker only over a trusted certificate:
      // clicking past a warning is not enough.
      if (/certificate|SSL/i.test(e instanceof Error ? e.message : String(e))) throw new VaultError(495, 'untrusted certificate');
      throw e;
    }
    if (!sw.controller) {
      await new Promise<void>((resolve) => {
        const done = () => resolve();
        sw.addEventListener('controllerchange', done, { once: true });
        setTimeout(done, 5000);
      });
    }
    await givePort();
    pinger ??= setInterval(() => navigator.serviceWorker.controller?.postMessage({ kind: 'ping' }), 20_000);
  })();
  swStarted.catch(() => (swStarted = null));
  return swStarted;
}

// ---------------------------------------------------------------------------
// The vault

export const vault = {
  /** After a page load: true if the keys are back (another tab of this
   * browser holds them, or this tab's reload bundle reopened them). */
  async resume(params: string | null, session: boolean): Promise<boolean> {
    const s = await call<{ unlocked: boolean }>('state');
    if (s.unlocked) {
      // Keep a bundle in this tab too, for when it is the last one open.
      if (!store('session', BUNDLE)) {
        const b = await call<{ bundle: string }>('bundle').catch(() => null);
        if (b) store('session', BUNDLE, b.bundle);
      }
      await startServiceWorker();
      return true;
    }
    const bundle = store('session', BUNDLE);
    if (!bundle || !session || !params) return false;
    try {
      await call('restore', { bundle, seen: seenOf(vaultOf(params)) });
    } catch (e) {
      if (e instanceof VaultError && e.status === 401) {
        store('session', BUNDLE, null);
        return false;
      }
      throw e;
    }
    await startServiceWorker();
    return true;
  },

  async checkSetupCode(code: string): Promise<void> {
    await call('checkSetupCode', { code });
  },

  async setupVault(code: string, password: string): Promise<{ words: string[] }> {
    const r = await call<{ bundle: string; words: string[] }>('setupVault', { code, password });
    store('session', BUNDLE, r.bundle);
    return { words: r.words };
  },

  async finishSetup(): Promise<void> {
    await startServiceWorker();
  },

  async unlock(password: string, params: string, hwSecret?: Uint8Array): Promise<void> {
    const args: Record<string, unknown> = { password, params, seen: seenOf(vaultOf(params)) };
    const transfer: Transferable[] = [];
    if (hwSecret) {
      const copy = hwSecret.slice();
      args.hwSecret = copy;
      transfer.push(copy.buffer);
    }
    const r = await call<{ bundle: string }>('unlock', args, transfer);
    store('session', BUNDLE, r.bundle);
    await startServiceWorker();
  },

  async unlockRecovery(phrase: string, params: string): Promise<void> {
    const r = await call<{ bundle: string }>('unlockRecovery', { phrase, params, seen: seenOf(vaultOf(params)) });
    store('session', BUNDLE, r.bundle);
    await startServiceWorker();
  },

  lock: () => call<void>('lock'),
  call,

  onLocked: (fn: () => void) => listen(lockedFns, fn),
  /** Another tab of this browser unlocked the vault. */
  onUnlocked: (fn: () => void) => listen(unlockedFns, fn),
  onChanged: (fn: () => void) => listen(changedFns, fn),
  onTampered: (fn: (error: string) => void) => listen(tamperedFns, fn),
  /** A check outside the key worker found the server lying. */
  reportTampered: (error: string) => {
    for (const fn of tamperedFns) fn(error);
  },
  onUpload: (fn: (key: string, sent: number) => void) => listen(uploadFns, fn),
  onFailedUnlocks: (fn: (count: number) => void) => listen(failedUnlocksFns, fn),
};

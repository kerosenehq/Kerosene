// The service worker: turns /vault/... URLs into plaintext responses, so
// <img>, <video>, <audio>, the PDF viewer and downloads work on files the
// server only holds sealed. It holds no keys: each request goes to the key
// worker over a MessagePort a page handed over, and the key worker streams
// the plaintext back piece by piece, on credit.
//
//   /vault/file/<id>[?download=1]   a file, with Range support
//   /vault/thumb/<id>               its thumbnail
//   /vault/preview/<id>             its large preview
//   /vault/zip/<token>              an archive a page planned
//
// A service worker can be stopped while idle and then loses its ports; a
// request that finds none asks the open pages for a fresh one.
//
// This file must stay free of runtime imports: it is built as one plain
// script (the JSON below is inlined at build time).

/// <reference lib="webworker" />
import pdfjs from './wasm/pdfjs-integrity.json';
const sw = self as unknown as ServiceWorkerGlobalScope;

type Head = { status: number; start?: number; end?: number; size?: number; mime: string; name: string };
type Msg = { rid: number; head?: Head; chunk?: Uint8Array; done?: boolean; error?: string; status?: number };

sw.addEventListener('install', () => void sw.skipWaiting());
sw.addEventListener('activate', (e) => e.waitUntil(sw.clients.claim()));

// ---------------------------------------------------------------------------
// Ports to the key worker, one per page that sent one.

const ports = new Map<string, MessagePort>();
const waiting: (() => void)[] = [];
const streams = new Map<number, Stream>();
let nextRid = 1;

sw.addEventListener('message', (e) => {
  const from = e.source as Client | null;
  const data = e.data as { kind?: string };
  if (data?.kind === 'port' && e.ports[0] && from) {
    const port = e.ports[0];
    ports.get(from.id)?.close();
    ports.set(from.id, port);
    port.onmessage = (m) => deliver(m.data as Msg);
    port.start();
    for (const w of waiting.splice(0)) w();
  }
  // {kind: 'ping'} needs no answer: receiving it keeps this worker alive
  // while a long download streams.
});

function deliver(m: Msg): void {
  streams.get(m.rid)?.take(m);
}

/** A port for a request from `clientId`: its own page's, else any open
 * page's (downloads are navigations and carry no client). */
async function portFor(clientId: string): Promise<MessagePort> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const open = new Set((await sw.clients.matchAll({ type: 'window' })).map((c) => c.id));
    for (const id of ports.keys()) if (!open.has(id)) ports.delete(id);
    const own = clientId ? ports.get(clientId) : undefined;
    if (own) return own;
    const any = ports.values().next();
    if (!any.done) return any.value;
    // Stopped and restarted: ask the pages for a port, then look again.
    const arrived = new Promise<void>((r) => waiting.push(r));
    for (const c of await sw.clients.matchAll({ type: 'window' })) c.postMessage({ kind: 'needPort' });
    await Promise.race([arrived, new Promise((r) => setTimeout(r, 5000))]);
  }
  throw new Error('no open Kerosene page');
}

// ---------------------------------------------------------------------------
// Streams from the key worker

class Stream {
  readonly rid = nextRid++;
  private queue: Uint8Array[] = [];
  private done = false;
  private error: Error | null = null;
  private wake: (() => void) | null = null;
  private headed!: (h: Head) => void;
  private failed!: (e: Error) => void;
  readonly head = new Promise<Head>((res, rej) => {
    this.headed = res;
    this.failed = rej;
  });
  constructor(readonly port: MessagePort) {
    streams.set(this.rid, this);
  }
  take(m: Msg): void {
    if (m.head) this.headed(m.head);
    else if (m.chunk) this.queue.push(m.chunk);
    else if (m.done) this.done = true;
    else if (m.error !== undefined) {
      this.error = Object.assign(new Error(m.error), { status: m.status ?? 500 });
      this.failed(this.error);
    }
    if (this.done || this.error) streams.delete(this.rid);
    this.wake?.();
  }
  /** The body: each piece handed on earns the key worker one more. */
  body(): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>(
      {
        pull: async (c) => {
          while (!this.queue.length && !this.done && !this.error) await new Promise<void>((r) => (this.wake = r));
          this.wake = null;
          const piece = this.queue.shift();
          if (piece) {
            c.enqueue(piece);
            if (!this.done) this.port.postMessage({ op: 'credit', rid: this.rid, credit: 1 });
          } else if (this.error) c.error(this.error);
          else c.close();
        },
        cancel: () => {
          streams.delete(this.rid);
          this.port.postMessage({ op: 'cancel', rid: this.rid });
        },
      },
      { highWaterMark: 0 },
    );
  }
}

// ---------------------------------------------------------------------------
// Responses

/** `filename*` per RFC 6266/5987. */
function disposition(kind: 'inline' | 'attachment', name: string): string {
  const enc = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `${kind}; filename*=UTF-8''${enc}`;
}

function headers(h: Head, download: boolean): Headers {
  return new Headers({
    'Content-Type': h.mime,
    'Content-Disposition': disposition(download ? 'attachment' : 'inline', h.name),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    // Plaintext from the vault is never a page of this origin.
    'Content-Security-Policy': "sandbox; default-src 'none'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'unsafe-inline'",
  });
}

function problem(status: number, text: string): Response {
  return new Response(text, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
}

const KINDS: Record<string, number> = { file: 0, thumb: 1, preview: 2 };

async function respond(e: FetchEvent, url: URL): Promise<Response> {
  const [, , what, arg] = url.pathname.split('/');
  if (!arg || (what !== 'zip' && !(what in KINDS)) || !/^[0-9a-f-]+$/.test(arg)) return problem(404, 'not found');
  let port: MessagePort;
  try {
    port = await portFor(e.clientId);
  } catch {
    return problem(503, 'Kerosene is locked or no page is open');
  }
  const s = new Stream(port);
  const download = what === 'zip' || url.searchParams.get('download') === '1';
  if (what === 'zip') port.postMessage({ op: 'zip', rid: s.rid, args: { token: arg } });
  else port.postMessage({ op: 'open', rid: s.rid, args: { id: arg, kind: KINDS[what], range: e.request.headers.get('Range') } });
  e.request.signal?.addEventListener('abort', () => port.postMessage({ op: 'cancel', rid: s.rid }));
  let h: Head;
  try {
    h = await Promise.race([
      s.head,
      new Promise<never>((_, rej) => setTimeout(() => rej(Object.assign(new Error('the key worker did not answer'), { status: 504 })), 15000)),
    ]);
  } catch (err) {
    streams.delete(s.rid);
    const status = (err as { status?: number }).status ?? 500;
    if (status === 504) for (const [id, p] of ports) if (p === port) ports.delete(id);
    return problem(status === 401 ? 401 : status === 404 ? 404 : status, (err as Error).message);
  }
  const hd = headers(h, download);
  if (h.status === 416) {
    hd.set('Content-Range', `bytes */${h.size}`);
    return new Response(null, { status: 416, headers: hd });
  }
  if (h.size !== undefined) {
    hd.set('Accept-Ranges', 'bytes');
    hd.set('Content-Length', String(h.size === 0 ? 0 : h.end! - h.start! + 1));
    if (h.status === 206) hd.set('Content-Range', `bytes ${h.start}-${h.end}/${h.size}`);
  }
  return new Response(s.body(), { status: h.status, headers: hd });
}

// ---------------------------------------------------------------------------
// pdf.js's decoders, fonts and CMaps, loaded by its worker: checked here
// against the hashes built into this script (the verifying extension
// checks this script, but cannot see a worker's own fetches).

async function checked(req: Request, want: string): Promise<Response> {
  const r = await fetch(req, { cache: 'no-store' });
  const body = await r.arrayBuffer();
  const got = [...new Uint8Array(await crypto.subtle.digest('SHA-256', body))].map((x) => x.toString(16).padStart(2, '0')).join('');
  if (!r.ok || got !== want) {
    const error = `${new URL(req.url).pathname} does not match this release: the server changed it`;
    for (const c of await sw.clients.matchAll({ type: 'window' })) c.postMessage({ kind: 'tampered', error });
    return Response.error();
  }
  return new Response(body, { status: 200, headers: { 'Content-Type': r.headers.get('Content-Type') ?? 'application/octet-stream' } });
}

sw.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || e.request.method !== 'GET') return;
  if (url.pathname.startsWith('/pdfjs/')) {
    const want = (pdfjs as Record<string, string>)[url.pathname];
    e.respondWith(want ? checked(e.request, want) : Promise.resolve(Response.error()));
    return;
  }
  if (!url.pathname.startsWith('/vault/')) return;
  e.respondWith(respond(e, url));
});

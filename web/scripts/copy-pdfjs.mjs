// Copies pdf.js's non-WebAssembly decoders, CMaps and standard fonts into
// public/pdfjs, so the PDF viewer works without 'wasm-unsafe-eval' in the
// CSP and without fetching anything from outside the app.
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
const src = 'node_modules/pdfjs-dist';
const out = 'public/pdfjs';
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const f of readdirSync(`${src}/wasm`)) if (f.endsWith('_nowasm_fallback.js')) cpSync(`${src}/wasm/${f}`, `${out}/${f}`);
cpSync(`${src}/cmaps`, `${out}/cmaps`, { recursive: true });
cpSync(`${src}/standard_fonts`, `${out}/standard_fonts`, { recursive: true });

// Their SHA-256, for the service worker: pdf.js's worker loads them, and a
// worker's own fetches are out of the verifying extension's sight, so the
// service worker (which the extension verifies) checks them instead.
const hashes = {};
const walk = (dir) => {
  for (const f of readdirSync(dir)) {
    const p = `${dir}/${f}`;
    if (statSync(p).isDirectory()) walk(p);
    else hashes[p.slice('public'.length)] = createHash('sha256').update(readFileSync(p)).digest('hex');
  }
};
walk(out);
mkdirSync('src/wasm', { recursive: true });
writeFileSync('src/wasm/pdfjs-integrity.json', JSON.stringify(hashes) + '\n');

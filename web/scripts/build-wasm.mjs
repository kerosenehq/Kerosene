// Builds the WebAssembly into src/wasm/: the key worker's core
// (crates/kerosene-wasm) and the media worker's parsers
// (crates/kerosene-probe, which holds no keys): cargo for wasm32, then wasm-bindgen, whose CLI must be the
// version Cargo.toml pins. Incremental: cargo rebuilds only what changed.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));
const want = readFileSync(`${root}/crates/kerosene-wasm/Cargo.toml`, 'utf8').match(/^wasm-bindgen = "=(.+)"$/m)[1];
let have;
try {
  have = execFileSync('wasm-bindgen', ['--version']).toString().split(' ')[1].trim();
} catch {
  throw new Error(`wasm-bindgen not found: cargo install wasm-bindgen-cli --version ${want} --locked`);
}
if (have !== want) throw new Error(`wasm-bindgen is ${have}; kerosene-wasm pins ${want}`);

// Panic and assert messages carry source paths. Map this machine's paths
// (home directory, user name) to fixed ones so the shipped WebAssembly does
// not reveal who built it. For rustc the last matching prefix wins.
const home = homedir();
const cargoHome = process.env.CARGO_HOME || `${home}/.cargo`;
const src = root.replace(/\/$/, '');
const rustflags = [
  ...(process.env.RUSTFLAGS ?? '').split(' ').filter(Boolean),
  `--remap-path-prefix=${home}=/home/build`,
  `--remap-path-prefix=${cargoHome}=/cargo`,
  `--remap-path-prefix=${src}=/src`,
];
const cflags = [process.env.CFLAGS ?? '', `-ffile-prefix-map=${cargoHome}=/cargo`, `-ffile-prefix-map=${src}=/src`];

const jobs = process.env.CARGO_BUILD_JOBS ?? '2';
execFileSync('cargo', ['build', '-q', '-j', jobs, '--release', '--target', 'wasm32-unknown-unknown', '-p', 'kerosene-wasm', '-p', 'kerosene-probe'], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: rustflags.join('\x1f'), CFLAGS: cflags.join(' ').trim() },
});
mkdirSync('src/wasm', { recursive: true });
for (const name of ['kerosene_wasm', 'kerosene_probe']) {
  execFileSync('wasm-bindgen', ['--target', 'web', '--out-dir', 'src/wasm', `${root}/target/wasm32-unknown-unknown/release/${name}.wasm`], {
    stdio: 'inherit',
  });
}

// The SHA-256 of each WebAssembly file, for the JavaScript that loads it:
// it refuses bytes that differ (see lib/wasm.ts). The workers' own fetches
// are out of the verifying extension's sight (a SharedWorker's are), so
// the check rides on the scripts the extension does verify.
const hashes = {};
for (const name of ['kerosene_wasm', 'kerosene_probe']) {
  hashes[name] = createHash('sha256').update(readFileSync(`src/wasm/${name}_bg.wasm`)).digest('hex');
}
// The HEIC decoder is built by tools/heif-wasm/build.sh and committed.
// Refuse one that is not what that script last wrote (BUILD.txt).
hashes.heif = createHash('sha256').update(readFileSync('vendor/heif/heif.wasm')).digest('hex');
if (!readFileSync('vendor/heif/BUILD.txt', 'utf8').includes(`${hashes.heif}  heif.wasm`)) {
  throw new Error('vendor/heif/heif.wasm differs from vendor/heif/BUILD.txt: rerun tools/heif-wasm/build.sh');
}
writeFileSync('src/wasm/integrity.json', JSON.stringify(hashes, null, 2) + '\n');

// Types for heif.mjs, the Emscripten loader tools/heif-wasm/build.sh writes.

export interface HeifModule {
  HEAPU8: Uint8Array;
  HEAP32: Int32Array;
  UTF8ToString(ptr: number): string;
  _malloc(n: number): number;
  _free(ptr: number): void;
  /** RGBA pixels (free with _free), or 0: see _kh_error. */
  _kh_decode(data: number, len: number, maxLong: number): number;
  /** int[4]: width, height, full width, full height of the last decode. */
  _kh_info(): number;
  _kh_error(): number;
}

export default function createHeif(options: {
  instantiateWasm(imports: WebAssembly.Imports, done: (instance: WebAssembly.Instance, module: WebAssembly.Module) => void): object;
}): Promise<HeifModule>;

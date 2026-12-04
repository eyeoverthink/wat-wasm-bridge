export const DEFAULT_MULTI_FUNC_WAT: string;

export function assembleWatToWasm(watSource: string): Uint8Array;
/** Unsupported parts are listed as `;; unsupported:` comments; `strict: true` throws instead. */
export function disassembleWasmToWat(wasmInput: Uint8Array | ArrayBuffer, options?: { strict?: boolean }): string;
export function crc32(bytes: Uint8Array): number;
export function buildZipStore(entries: Array<{ name: string; data: Uint8Array | string }>): Uint8Array;
export function fnv1a64(bytes: Uint8Array): bigint;
export function merkle41Fnv1a64(bytes: Uint8Array | number[]): { leaves: number; rootHex: string };
/** Throws on a callsign outside [A-Za-z0-9][A-Za-z0-9_./-]{0,31}, a merkleRoot that is not 0x + hex, or freqMhz outside 100-1100. */
export function generateEsp32LoraSketch(options?: {
  callsign?: string;
  freqMhz?: number;
  merkleRoot?: string;
}): string;

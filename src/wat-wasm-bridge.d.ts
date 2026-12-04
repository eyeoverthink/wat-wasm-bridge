export const DEFAULT_MULTI_FUNC_WAT: string;

export function assembleWatToWasm(watSource: string): Uint8Array;
export function disassembleWasmToWat(wasmInput: Uint8Array | ArrayBuffer): string;
export function crc32(bytes: Uint8Array): number;
export function buildZipStore(entries: Array<{ name: string; data: Uint8Array | string }>): Uint8Array;
export function fnv1a64(bytes: Uint8Array): bigint;
export function merkle41Fnv1a64(bytes: Uint8Array | number[]): { leaves: number; rootHex: string };
export function generateEsp32LoraSketch(options?: {
  callsign?: string;
  freqMhz?: number;
  merkleRoot?: string;
}): string;

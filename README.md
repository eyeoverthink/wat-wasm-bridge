<!-- status-badge:start -->
[![Status: Maintained](https://img.shields.io/badge/status-Maintained-blue)](#current-status-dec-14-2026) [![ci.yml](https://github.com/eyeoverthink/wat-wasm-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eyeoverthink/wat-wasm-bridge/actions/workflows/ci.yml)
<!-- status-badge:end -->

# `@eyeoverthink/wat-wasm-bridge`

Zero-dependency **WAT-to-WASM assembler** (with per-function local scoping), **real WASM-to-WAT disassembler** (round-tripping `WAT -> WASM -> WAT -> WASM`), **CRC32 PKZIP STORE builder**, **FNV-1a 64 Merkle-41 prover**, and **ESP32 LoRa sketch generator**.

<!-- status-2026-12-14:start -->
## Current status (Dec 14, 2026)

- **What it is:** A zero-dependency WAT-to-WASM assembler with a real WASM-to-WAT disassembler, CRC32 PKZIP builder, and ESP32 LoRa sketch emitter.
- **Live / maintained:** Live and maintained: https://eyeoverthink.github.io/wat-wasm-bridge/
- **Just merged:** #1, faithful disassembly, WAT string escapes and a safe ESP32 sketch (version 1.1.0, not published to npm).
- **Open PRs pending:** None.
<!-- status-2026-12-14:end -->

**Live Studio:** https://eyeoverthink.github.io/wat-wasm-bridge/

```bash
npm test
```

## Supported subset (1.1.0)

- **Assembler:** function imports `(import "m" "n" (func ...))` (before any `func`), `func` with params/results/locals, `memory` with a minimum and optional maximum, active `data` segments with an `(i32.const N)` offset, top-level `(export "n" (func X))` / `(memory X)`, and the opcodes `i32.const`, `local.get/set/tee`, `call` plus 19 plain ones. String literals use the text-format escapes (`\t \n \r \" \' \`, `\hh`, `\u{...}`). Integer literals may be decimal or `0x` hex with `_` separators; anything else is a syntax error. Anything outside the subset (tables, globals, `block`/`loop`/`if`, loads/stores) is refused rather than ignored. The assembler checks syntax, not types: run `WebAssembly.validate` on the result.
- **Disassembler:** function indices count imports first, so exports and calls keep pointing at the same function; data segments and memory maximums are kept. Parts it cannot express are listed as `;; unsupported: ...` comments (reassembling would lose them); `disassembleWasmToWat(bytes, { strict: true })` throws instead.
- **ESP32 sketch:** values are written into C source, so `callsign` must match `[A-Za-z0-9][A-Za-z0-9_./-]{0,31}`, `merkleRoot` must be `0x` + 1-64 hex digits and `freqMhz` 100-1100; anything else throws.
- **ZIP:** entries set the UTF-8 name flag and a fixed valid DOS date (1980-01-01). No ZIP64.
- **Merkle-41** uses FNV-1a 64 with no leaf/node separation: a change detector, not a cryptographic commitment.

## License

Apache-2.0

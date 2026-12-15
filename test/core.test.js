import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MULTI_FUNC_WAT,
  assembleWatToWasm,
  disassembleWasmToWat,
  buildZipStore,
  merkle41Fnv1a64,
  generateEsp32LoraSketch
} from "../src/wat-wasm-bridge.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("Multi-function WAT->WASM isolates per-function locals and passes WebAssembly.validate", async () => {
  const wasm = assembleWatToWasm(DEFAULT_MULTI_FUNC_WAT);
  assert.equal(WebAssembly.validate(wasm), true);
  const { instance } = await WebAssembly.instantiate(wasm);
  assert.equal(instance.exports.add(20, 22), 42);
  assert.equal(instance.exports.mul_xor(6, 7), 42 ^ 90);
});

test("Real WASM->WAT disassembler round-trips back through assembleWatToWasm", async () => {
  const wasm1 = assembleWatToWasm(DEFAULT_MULTI_FUNC_WAT);
  const watOut = disassembleWasmToWat(wasm1);
  assert.match(watOut, /i32\.add/);
  assert.match(watOut, /i32\.mul/);
  assert.match(watOut, /i32\.xor/);

  const wasm2 = assembleWatToWasm(watOut);
  assert.equal(WebAssembly.validate(wasm2), true);
  const { instance } = await WebAssembly.instantiate(wasm2);
  assert.equal(instance.exports.add(20, 22), 42);
  assert.equal(instance.exports.mul_xor(6, 7), 42 ^ 90);
});

test("CRC32 PKZIP STORE + Merkle-41 + ESP32 LoRa sketch", () => {
  const zip = buildZipStore([
    { name: "hello.txt", data: "fraymus" },
    { name: "module.wasm", data: assembleWatToWasm(DEFAULT_MULTI_FUNC_WAT) }
  ]);
  assert.equal(zip[0], 0x50); // 'P'
  assert.equal(zip[1], 0x4b); // 'K'
  const m = merkle41Fnv1a64(zip);
  assert.equal(m.leaves, 41);
  assert.match(m.rootHex, /^0x[0-9a-f]{16}$/);

  const ino = generateEsp32LoraSketch({ merkleRoot: m.rootHex });
  assert.match(ino, /#include <LoRa\.h>/);
  assert.ok(ino.includes(m.rootHex));
});

test("Repo parity: src/wat-wasm-bridge.js matches docs/wat-wasm-bridge.js", (t) => {
  const docsPath = path.join(ROOT, "docs", "wat-wasm-bridge.js");
  if (!fs.existsSync(docsPath)) { t.skip("docs/ not included in published npm tarball"); return; }
  const src = fs.readFileSync(path.join(ROOT, "src", "wat-wasm-bridge.js"), "utf8");
  const docs = fs.readFileSync(docsPath, "utf8");
  assert.equal(docs, src);
});

// ---------------------------------------------------------------------------
// Regression tests for the 2026-12-04 review.
// ---------------------------------------------------------------------------

const memOf = (wasm, n) => new Uint8Array(new WebAssembly.Instance(new WebAssembly.Module(wasm)).exports.mem.buffer, 0, n);

test("Review: data segments survive the round trip", () => {
  const w1 = assembleWatToWasm('(module (memory (export "mem") 1 2) (data (i32.const 3) "hello") (func (export "f") (result i32) i32.const 1))');
  assert.equal(WebAssembly.validate(w1), true);
  const wat = disassembleWasmToWat(w1);
  assert.match(wat, /\(data \(i32\.const 3\) "hello"\)/);
  assert.match(wat, /\(memory \(export "mem"\) 1 2\)/);
  const w2 = assembleWatToWasm(wat);
  assert.deepEqual(Buffer.from(memOf(w2, 8)), Buffer.from([0, 0, 0, 104, 101, 108, 108, 111]));
  assert.ok(Buffer.from(w2).equals(Buffer.from(w1)), "byte-identical round trip");

  // every byte value, including quotes and backslashes, comes back
  const all = Array.from({ length: 256 }, (_, i) => i);
  const w3 = assembleWatToWasm(`(module (memory (export "mem") 1) (data (i32.const 0) ${all.map((b) => "\\" + b.toString(16).padStart(2, "0")).join("").replace(/^/, '"').replace(/$/, '"')}))`);
  const w4 = assembleWatToWasm(disassembleWasmToWat(w3));
  assert.deepEqual(Array.from(memOf(w4, 256)), all);
});

test("Review: an imported function keeps the function index space (export and call stay correct)", async () => {
  // (import "e" "g" (func (result i32))) (func (export "f") (result i32) call 0)
  const imp = Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 0x60, 0, 1, 0x7f, 2, 7, 1, 1, 0x65, 1, 0x67, 0, 0, 3, 2, 1, 0, 7, 5, 1, 1, 0x66, 0, 1, 10, 6, 1, 4, 0, 0x10, 0, 0x0b]);
  assert.equal(WebAssembly.validate(imp), true);
  const wat = disassembleWasmToWat(imp);
  assert.match(wat, /\(import "e" "g" \(func \(result i32\)\)\)/);
  const re = assembleWatToWasm(wat);
  assert.equal(WebAssembly.validate(re), true);
  const { instance } = await WebAssembly.instantiate(re, { e: { g: () => 41 } });
  assert.deepEqual(Object.keys(instance.exports), ["f"]);
  assert.equal(instance.exports.f(), 41); // calls the import, not itself
  // (not byte-identical: the assembler emits one type per function where the original shares one)
  assert.ok(Buffer.from(assembleWatToWasm(disassembleWasmToWat(re))).equals(Buffer.from(re)));

  // an exported import is kept as a top-level export
  const w = assembleWatToWasm('(module (import "e" "g" (func $g (param i32) (result i32))) (export "g2" (func $g)) (func (export "h") (param i32) (result i32) local.get 0 call $g))');
  const back = assembleWatToWasm(disassembleWasmToWat(w));
  const inst = (await WebAssembly.instantiate(back, { e: { g: (x) => x * 2 } })).instance.exports;
  assert.equal(inst.g2(5), 10);
  assert.equal(inst.h(7), 14);
});

test("Review: unsupported parts are reported, never silently dropped", () => {
  // (module (global i32 (i32.const 7)) (func))
  const withGlobal = Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 6, 6, 1, 0x7f, 0, 0x41, 7, 0x0b, 10, 4, 1, 2, 0, 0x0b]);
  assert.equal(WebAssembly.validate(withGlobal), true);
  assert.match(disassembleWasmToWat(withGlobal), /;; unsupported: global section/);
  assert.throws(() => disassembleWasmToWat(withGlobal, { strict: true }), /Unsupported/);
  assert.throws(() => assembleWatToWasm("(module (global i32 (i32.const 0)))"), /Unsupported module field/);
});

test("Review: WAT string escapes follow the text format", () => {
  const BS = "\\";
  const w = assembleWatToWasm(`(module (memory (export "mem") 1) (data (i32.const 0) "${BS}00${BS}01${BS}n${BS}t${BS}"${BS}${BS}${BS}u{e9}A"))`);
  assert.deepEqual(Array.from(memOf(w, 9)), [0x00, 0x01, 0x0a, 0x09, 0x22, 0x5c, 0xc3, 0xa9, 0x41]);
  assert.throws(() => assembleWatToWasm(`(module (data (i32.const 0) "${BS}q"))`), SyntaxError);
  assert.throws(() => assembleWatToWasm('(module (data (i32.const 0) "unterminated))'), SyntaxError);
});

test("Review: i32.const parses hex and refuses garbage", async () => {
  const run = (lit) => new WebAssembly.Instance(new WebAssembly.Module(assembleWatToWasm(`(module (func (export "f") (result i32) i32.const ${lit}))`))).exports.f();
  assert.equal(run("0x10"), 16);
  assert.equal(run("-0x10"), -16);
  assert.equal(run("1_000"), 1000);
  assert.equal(run("4294967295"), -1);
  assert.throws(() => run("abc"), SyntaxError);
  assert.throws(() => run("4294967296"), RangeError);
});

test("Review: the ESP32 sketch refuses values that would inject C code", () => {
  assert.throws(() => generateEsp32LoraSketch({ callsign: 'X";\nvoid evil(){ }\nconst char* Y = "' }), TypeError);
  assert.throws(() => generateEsp32LoraSketch({ callsign: "" }), TypeError);
  assert.throws(() => generateEsp32LoraSketch({ merkleRoot: '0x1"; evil(); "' }), TypeError);
  assert.throws(() => generateEsp32LoraSketch({ freqMhz: Number.NaN }), RangeError);
  const ok = generateEsp32LoraSketch({ callsign: "KD2ABC/7", merkleRoot: "0xdeadbeef", freqMhz: 868.1 });
  assert.ok(ok.includes('const char* FRAY_CALLSIGN = "KD2ABC/7";'));
  assert.ok(ok.includes("868100000L"));
});

test("Review: ZIP entries carry the UTF-8 flag and a valid DOS date", () => {
  const zip = buildZipStore([{ name: "caf\u00e9.txt", data: "x" }]);
  const dv = new DataView(zip.buffer);
  assert.equal(dv.getUint16(6, true) & 0x0800, 0x0800);
  const date = dv.getUint16(12, true);
  assert.equal(((date >> 5) & 0x0f) >= 1, true); // month 1..12
  const cd = zip.length - 22 - (46 + new TextEncoder().encode("caf\u00e9.txt").length);
  assert.equal(dv.getUint32(cd, true), 0x02014b50);
  assert.equal(dv.getUint16(cd + 8, true) & 0x0800, 0x0800);
});

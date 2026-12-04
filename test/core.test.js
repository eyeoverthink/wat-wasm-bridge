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

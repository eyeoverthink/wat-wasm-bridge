/**
 * @eyeoverthink/wat-wasm-bridge
 * Zero-dependency WAT-to-WASM assembler (per-function local scoping),
 * real WASM-to-WAT disassembler, IEEE 802.3 CRC-32 PKZIP STORE builder,
 * FNV-1a 64 Merkle-41 prover, and ESP32 LoRa sketch emitter.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const DEFAULT_MULTI_FUNC_WAT = `(module
  (func $add (export "add") (param $a i32) (param $b i32) (result i32)
    (local $tmp i32)
    local.get $a
    local.get $b
    i32.add
    local.set $tmp
    local.get $tmp
  )
  (func $mul_xor (export "mul_xor") (param $x i32) (param $y i32) (result i32)
    (local $acc i32)
    local.get $x
    local.get $y
    i32.mul
    i32.const 90
    i32.xor
    local.set $acc
    local.get $acc
  )
)`;

function encodeUleb128(value) {
  const out = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function encodeSleb128(value) {
  const out = [];
  let v = value | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const sign = (b & 0x40) !== 0;
    if ((v === 0 && !sign) || (v === -1 && sign)) {
      out.push(b);
      return out;
    }
    out.push(b | 0x80);
  }
}

function readUleb128(bytes, state) {
  let result = 0;
  let shift = 0;
  while (true) {
    const b = bytes[state.pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
}

function readSleb128(bytes, state) {
  let result = 0;
  let shift = 0;
  let b;
  do {
    b = bytes[state.pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while ((b & 0x80) !== 0);
  if (shift < 32 && (b & 0x40) !== 0) {
    result |= (~0 << shift);
  }
  return result | 0;
}

function tokenizeWat(src) {
  const tokens = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === ";" && src[i + 1] === ";") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push({ type: ch, value: ch });
      i++;
      continue;
    }
    if (ch === '"') {
      i++;
      let str = "";
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\" && i + 1 < src.length) {
          i++;
          str += src[i++];
        } else {
          str += src[i++];
        }
      }
      i++; // closing quote
      tokens.push({ type: "STR", value: str });
      continue;
    }
    let atom = "";
    while (i < src.length && !/[\s()]/.test(src[i])) atom += src[i++];
    tokens.push({ type: "ATOM", value: atom });
  }
  return tokens;
}

function parseSExprs(tokens) {
  let pos = 0;
  function parseOne() {
    const tok = tokens[pos++];
    if (!tok) throw new SyntaxError("Unexpected EOF");
    if (tok.type === "(") {
      const list = [];
      while (pos < tokens.length && tokens[pos].type !== ")") {
        list.push(parseOne());
      }
      if (pos >= tokens.length) throw new SyntaxError("Unclosed '('");
      pos++; // ')'
      return list;
    }
    if (tok.type === ")") throw new SyntaxError("Unexpected ')'");
    return tok;
  }
  const root = [];
  while (pos < tokens.length) root.push(parseOne());
  return root;
}

const VALTYPE_TO_BYTE = { i32: 0x7f, i64: 0x7e, f32: 0x7d, f64: 0x7c };
const BYTE_TO_VALTYPE = { 0x7f: "i32", 0x7e: "i64", 0x7d: "f32", 0x7c: "f64" };

const SIMPLE_OPS = {
  "unreachable": 0x00,
  "nop": 0x01,
  "end": 0x0b,
  "return": 0x0f,
  "drop": 0x1a,
  "i32.eqz": 0x45,
  "i32.eq": 0x46,
  "i32.ne": 0x47,
  "i32.lt_s": 0x48,
  "i32.gt_s": 0x4a,
  "i32.add": 0x6a,
  "i32.sub": 0x6b,
  "i32.mul": 0x6c,
  "i32.div_s": 0x6d,
  "i32.and": 0x71,
  "i32.or": 0x72,
  "i32.xor": 0x73,
  "i32.shl": 0x74,
  "i32.shr_u": 0x76
};

function makeSection(id, body) {
  return [id, ...encodeUleb128(body.length), ...body];
}

/**
 * Assemble WAT source into a spec-valid WebAssembly 1.0 binary.
 * Each function maintains its own isolated parameter & local index scope.
 * @param {string} watSource
 * @returns {Uint8Array}
 */
export function assembleWatToWasm(watSource) {
  const exprs = parseSExprs(tokenizeWat(String(watSource ?? "")));
  if (exprs.length !== 1 || !Array.isArray(exprs[0]) || exprs[0][0]?.value !== "module") {
    throw new SyntaxError("Expected top-level (module ...)");
  }
  const modItems = exprs[0].slice(1);
  const funcs = [];
  const memories = [];
  const dataSegments = [];
  const funcNameToIndex = new Map();

  // First pass: collect function signatures and names for call resolution
  for (const item of modItems) {
    if (!Array.isArray(item) || item.length === 0) continue;
    const head = item[0]?.value;
    if (head === "func") {
      const idx = funcs.length;
      let cursor = 1;
      let funcName = null;
      if (item[cursor]?.type === "ATOM" && item[cursor].value.startsWith("$")) {
        funcName = item[cursor].value;
        funcNameToIndex.set(funcName, idx);
        cursor++;
      }
      const exports = [];
      const params = [];
      const results = [];
      const locals = [];
      // CRITICAL: per-function isolated local map (never shared across functions!)
      const localMap = new Map();
      const instrAtoms = [];

      for (; cursor < item.length; cursor++) {
        const node = item[cursor];
        if (Array.isArray(node)) {
          const tag = node[0]?.value;
          if (tag === "export" && node[1]?.type === "STR") {
            exports.push(node[1].value);
          } else if (tag === "param") {
            let pIdx = 1;
            if (node[pIdx]?.type === "ATOM" && node[pIdx].value.startsWith("$")) {
              localMap.set(node[pIdx].value, params.length);
              pIdx++;
            }
            for (; pIdx < node.length; pIdx++) {
              const vt = VALTYPE_TO_BYTE[node[pIdx]?.value];
              if (!vt) throw new SyntaxError(`Unsupported param type: ${node[pIdx]?.value}`);
              params.push(vt);
            }
          } else if (tag === "result") {
            for (let rIdx = 1; rIdx < node.length; rIdx++) {
              const vt = VALTYPE_TO_BYTE[node[rIdx]?.value];
              if (!vt) throw new SyntaxError(`Unsupported result type: ${node[rIdx]?.value}`);
              results.push(vt);
            }
          } else if (tag === "local") {
            let lIdx = 1;
            if (node[lIdx]?.type === "ATOM" && node[lIdx].value.startsWith("$")) {
              localMap.set(node[lIdx].value, params.length + locals.length);
              lIdx++;
            }
            for (; lIdx < node.length; lIdx++) {
              const vt = VALTYPE_TO_BYTE[node[lIdx]?.value];
              if (!vt) throw new SyntaxError(`Unsupported local type: ${node[lIdx]?.value}`);
              locals.push(vt);
            }
          } else {
            throw new SyntaxError(`Unsupported S-expression inside func: ${tag}`);
          }
        } else if (node?.type === "ATOM") {
          instrAtoms.push(node.value);
        }
      }

      funcs.push({ idx, funcName, exports, params, results, locals, localMap, instrAtoms });
    } else if (head === "memory") {
      let cursor = 1;
      const exports = [];
      let minPages = 1;
      for (; cursor < item.length; cursor++) {
        const node = item[cursor];
        if (Array.isArray(node) && node[0]?.value === "export" && node[1]?.type === "STR") {
          exports.push(node[1].value);
        } else if (node?.type === "ATOM" && /^\d+$/.test(node.value)) {
          minPages = Number.parseInt(node.value, 10);
        }
      }
      memories.push({ exports, minPages });
    } else if (head === "data") {
      // (data (i32.const 0) "text")
      let offset = 0;
      let str = "";
      for (let c = 1; c < item.length; c++) {
        const node = item[c];
        if (Array.isArray(node) && node[0]?.value === "i32.const") {
          offset = Number.parseInt(node[1]?.value ?? "0", 10);
        } else if (node?.type === "STR") {
          str += node.value;
        }
      }
      dataSegments.push({ offset, bytes: textEncoder.encode(str) });
    }
  }

  // Type section
  const typeBodies = [];
  for (const f of funcs) {
    typeBodies.push(0x60, ...encodeUleb128(f.params.length), ...f.params, ...encodeUleb128(f.results.length), ...f.results);
  }
  const typeSec = funcs.length ? makeSection(0x01, [...encodeUleb128(funcs.length), ...typeBodies]) : [];
  const funcSec = funcs.length ? makeSection(0x03, [...encodeUleb128(funcs.length), ...funcs.map((_, i) => i)]) : [];

  const memSec = memories.length
    ? makeSection(0x05, [...encodeUleb128(memories.length), ...memories.flatMap((m) => [0x00, ...encodeUleb128(m.minPages)])])
    : [];

  // Export section
  const exportEntries = [];
  let exportCount = 0;
  for (const f of funcs) {
    for (const ex of f.exports) {
      const nb = textEncoder.encode(ex);
      exportEntries.push(nb.length, ...nb, 0x00, ...encodeUleb128(f.idx));
      exportCount++;
    }
  }
  for (let mIdx = 0; mIdx < memories.length; mIdx++) {
    for (const ex of memories[mIdx].exports) {
      const nb = textEncoder.encode(ex);
      exportEntries.push(nb.length, ...nb, 0x02, ...encodeUleb128(mIdx));
      exportCount++;
    }
  }
  const exportSec = exportCount ? makeSection(0x07, [...encodeUleb128(exportCount), ...exportEntries]) : [];

  // Code section
  const resolveLocal = (f, atom) => {
    if (atom.startsWith("$")) {
      if (!f.localMap.has(atom)) throw new SyntaxError(`Unknown local '${atom}' in func #${f.idx}`);
      return f.localMap.get(atom);
    }
    const n = Number.parseInt(atom, 10);
    const total = f.params.length + f.locals.length;
    if (!Number.isInteger(n) || n < 0 || n >= total) {
      throw new RangeError(`Invalid local index ${atom} in func #${f.idx} (max ${total - 1})`);
    }
    return n;
  };

  const codeBodies = [];
  for (const f of funcs) {
    const body = [];
    // Local declarations: group consecutive identical valtypes
    if (f.locals.length === 0) {
      body.push(0x00);
    } else {
      const groups = [];
      for (const vt of f.locals) {
        if (groups.length > 0 && groups[groups.length - 1][1] === vt) groups[groups.length - 1][0]++;
        else groups.push([1, vt]);
      }
      body.push(...encodeUleb128(groups.length));
      for (const [count, vt] of groups) body.push(...encodeUleb128(count), vt);
    }

    const atoms = f.instrAtoms;
    for (let i = 0; i < atoms.length; i++) {
      const op = atoms[i];
      if (op in SIMPLE_OPS) {
        body.push(SIMPLE_OPS[op]);
      } else if (op === "i32.const") {
        const val = Number.parseInt(atoms[++i], 10);
        body.push(0x41, ...encodeSleb128(val));
      } else if (op === "local.get" || op === "local.set" || op === "local.tee") {
        const idx = resolveLocal(f, atoms[++i]);
        const code = op === "local.get" ? 0x20 : op === "local.set" ? 0x21 : 0x22;
        body.push(code, ...encodeUleb128(idx));
      } else if (op === "call") {
        const target = atoms[++i];
        const fnIdx = target.startsWith("$") ? funcNameToIndex.get(target) : Number.parseInt(target, 10);
        if (fnIdx == null || !Number.isInteger(fnIdx)) throw new SyntaxError(`Unknown call target '${target}'`);
        body.push(0x10, ...encodeUleb128(fnIdx));
      } else {
        throw new SyntaxError(`Unsupported instruction '${op}'`);
      }
    }
    body.push(0x0b); // function end
    codeBodies.push(...encodeUleb128(body.length), ...body);
  }
  const codeSec = funcs.length ? makeSection(0x0a, [...encodeUleb128(funcs.length), ...codeBodies]) : [];

  // Data section
  const dataEntries = [];
  for (const d of dataSegments) {
    dataEntries.push(0x00, 0x41, ...encodeSleb128(d.offset), 0x0b, ...encodeUleb128(d.bytes.length), ...d.bytes);
  }
  const dataSec = dataSegments.length ? makeSection(0x0b, [...encodeUleb128(dataSegments.length), ...dataEntries]) : [];

  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...exportSec, ...codeSec, ...dataSec
  ]);
}

const REV_SIMPLE_OPS = Object.fromEntries(Object.entries(SIMPLE_OPS).map(([k, v]) => [v, k]));

/**
 * Real WASM-to-WAT disassembler: parses sections, signatures, exports, locals, and opcodes
 * back into valid, re-assemblable WAT source.
 * @param {Uint8Array|ArrayBuffer} wasmInput
 * @returns {string}
 */
export function disassembleWasmToWat(wasmInput) {
  const bytes = wasmInput instanceof Uint8Array ? wasmInput : new Uint8Array(wasmInput);
  if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new Error("Invalid WASM magic header");
  }
  const state = { pos: 8 };
  const types = [];
  const funcTypeIndices = [];
  const memories = [];
  const funcExports = new Map();
  const memExports = new Map();
  const codeBodies = [];

  while (state.pos < bytes.length) {
    const secId = bytes[state.pos++];
    const secLen = readUleb128(bytes, state);
    const secEnd = state.pos + secLen;

    if (secId === 0x01) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        state.pos++; // 0x60
        const pCount = readUleb128(bytes, state);
        const params = [];
        for (let p = 0; p < pCount; p++) params.push(BYTE_TO_VALTYPE[bytes[state.pos++]] || "i32");
        const rCount = readUleb128(bytes, state);
        const results = [];
        for (let r = 0; r < rCount; r++) results.push(BYTE_TO_VALTYPE[bytes[state.pos++]] || "i32");
        types.push({ params, results });
      }
    } else if (secId === 0x03) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) funcTypeIndices.push(readUleb128(bytes, state));
    } else if (secId === 0x05) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const flags = bytes[state.pos++];
        const min = readUleb128(bytes, state);
        if (flags & 1) readUleb128(bytes, state);
        memories.push({ min });
      }
    } else if (secId === 0x07) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const nLen = readUleb128(bytes, state);
        const name = textDecoder.decode(bytes.subarray(state.pos, state.pos + nLen));
        state.pos += nLen;
        const kind = bytes[state.pos++];
        const idx = readUleb128(bytes, state);
        if (kind === 0x00) {
          if (!funcExports.has(idx)) funcExports.set(idx, []);
          funcExports.get(idx).push(name);
        } else if (kind === 0x02) {
          if (!memExports.has(idx)) memExports.set(idx, []);
          memExports.get(idx).push(name);
        }
      }
    } else if (secId === 0x0a) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const bodyLen = readUleb128(bytes, state);
        const bodyEnd = state.pos + bodyLen;
        const localGroups = readUleb128(bytes, state);
        const locals = [];
        for (let g = 0; g < localGroups; g++) {
          const n = readUleb128(bytes, state);
          const vt = BYTE_TO_VALTYPE[bytes[state.pos++]] || "i32";
          for (let k = 0; k < n; k++) locals.push(vt);
        }
        const instrs = [];
        while (state.pos < bodyEnd - 1) {
          const op = bytes[state.pos++];
          if (op === 0x41) {
            instrs.push(`i32.const ${readSleb128(bytes, state)}`);
          } else if (op === 0x20 || op === 0x21 || op === 0x22) {
            const mn = op === 0x20 ? "local.get" : op === 0x21 ? "local.set" : "local.tee";
            instrs.push(`${mn} ${readUleb128(bytes, state)}`);
          } else if (op === 0x10) {
            instrs.push(`call ${readUleb128(bytes, state)}`);
          } else if (REV_SIMPLE_OPS[op]) {
            instrs.push(REV_SIMPLE_OPS[op]);
          } else {
            instrs.push(`;; op_0x${op.toString(16)}`);
          }
        }
        state.pos = bodyEnd;
        codeBodies.push({ locals, instrs });
      }
    } else {
      state.pos = secEnd;
    }
  }

  const lines = ["(module"];
  for (let i = 0; i < funcTypeIndices.length; i++) {
    const sig = types[funcTypeIndices[i]] || { params: [], results: [] };
    const exList = (funcExports.get(i) || []).map((e) => `(export ${JSON.stringify(e)})`).join(" ");
    const pList = sig.params.map((p) => `(param ${p})`).join(" ");
    const rList = sig.results.length ? `(result ${sig.results.join(" ")})` : "";
    const header = ["  (func", exList, pList, rList].filter(Boolean).join(" ");
    lines.push(header);
    const body = codeBodies[i] || { locals: [], instrs: [] };
    for (const l of body.locals) lines.push(`    (local ${l})`);
    for (const ins of body.instrs) lines.push(`    ${ins}`);
    lines.push("  )");
  }
  for (let m = 0; m < memories.length; m++) {
    const exList = (memExports.get(m) || []).map((e) => `(export ${JSON.stringify(e)})`).join(" ");
    lines.push(`  (memory ${exList} ${memories[m].min})`.replace(/\s+/g, " ").replace(" (memory", "  (memory"));
  }
  lines.push(")");
  return lines.join("\n");
}

// IEEE 802.3 CRC-32
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Build a spec-valid PKZIP (STORE mode 0) archive with IEEE 802.3 CRC-32.
 * @param {Array<{ name: string, data: Uint8Array|string }>} entries
 * @returns {Uint8Array}
 */
export function buildZipStore(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = textEncoder.encode(entry.name);
    const dataBytes = typeof entry.data === "string" ? textEncoder.encode(entry.data) : entry.data;
    const sum = crc32(dataBytes);

    const lfh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint32(14, sum, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lfh.set(nameBytes, 30);
    localParts.push(lfh, dataBytes);

    const cd = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint32(16, sum, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
    cdParts.push(cd);

    offset += lfh.length + dataBytes.length;
  }

  const cdLen = cdParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdLen, true);
  ev.setUint32(16, offset, true);

  const out = new Uint8Array(offset + cdLen + 22);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

export function fnv1a64(bytes) {
  let h = 14695981039346656037n;
  for (let i = 0; i < bytes.length; i++) {
    h ^= BigInt(bytes[i]);
    h = BigInt.asUintN(64, h * 1099511628211n);
  }
  return h;
}

export function merkle41Fnv1a64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  const chunkSize = Math.max(1, Math.ceil(arr.length / 41));
  let level = [];
  for (let i = 0; i < 41; i++) {
    const start = i * chunkSize;
    const slice = start < arr.length ? arr.subarray(start, Math.min(arr.length, start + chunkSize)) : new Uint8Array(0);
    level.push(fnv1a64(slice));
  }
  if (level.length % 2 === 1) level.push(level[level.length - 1]);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const pair = new Uint8Array(16);
      const dv = new DataView(pair.buffer);
      dv.setBigUint64(0, level[i], true);
      dv.setBigUint64(8, level[i + 1], true);
      next.push(fnv1a64(pair));
    }
    level = next;
    if (level.length > 1 && level.length % 2 === 1) level.push(level[level.length - 1]);
  }
  return {
    leaves: 41,
    rootHex: "0x" + level[0].toString(16).padStart(16, "0")
  };
}

export function generateEsp32LoraSketch({ callsign = "FRAYMUS-V3", freqMhz = 915.0, merkleRoot = "0x0" } = {}) {
  const hz = Math.round(freqMhz * 1e6);
  return [
    "#include <SPI.h>",
    "#include <LoRa.h>",
    "",
    `const char* FRAY_CALLSIGN = "${callsign}";`,
    `const char* FRAY_MERKLE_ROOT = "${merkleRoot}";`,
    `const long  LORA_FREQ_HZ = ${hz}L;`,
    "",
    "void setup() {",
    "  Serial.begin(115200);",
    "  if (!LoRa.begin(LORA_FREQ_HZ)) { while (1) delay(100); }",
    "}",
    "",
    "void loop() {",
    "  LoRa.beginPacket();",
    "  LoRa.print(FRAY_CALLSIGN);",
    "  LoRa.print(\"|\");",
    "  LoRa.print(FRAY_MERKLE_ROOT);",
    "  LoRa.endPacket();",
    "  delay(3000);",
    "}",
    ""
  ].join("\n");
}

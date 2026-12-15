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
  for (let n = 0; n < 5; n++) {
    if (state.pos >= bytes.length) throw new Error("Truncated LEB128");
    const b = bytes[state.pos++];
    result += (b & 0x7f) * 2 ** shift;
    if ((b & 0x80) === 0) {
      if (result > 0xffffffff) throw new Error("LEB128 value exceeds u32");
      return result;
    }
    shift += 7;
  }
  throw new Error("LEB128 longer than 5 bytes");
}

function readSleb128(bytes, state) {
  let result = 0;
  let shift = 0;
  let b;
  let n = 0;
  do {
    if (state.pos >= bytes.length || n++ >= 5) throw new Error("Truncated or overlong SLEB128");
    b = bytes[state.pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while ((b & 0x80) !== 0);
  if (shift < 32 && (b & 0x40) !== 0) {
    result |= (~0 << shift);
  }
  return result | 0;
}

const SIMPLE_ESCAPES = { t: 0x09, n: 0x0a, r: 0x0d, '"': 0x22, "'": 0x27, "\\": 0x5c };
const isHex = (c) => c !== undefined && /^[0-9a-fA-F]$/.test(c);

/**
 * Reads a WAT string literal starting just after its opening quote and returns its bytes.
 * Escapes per the WebAssembly text format: \t \n \r \" \' \\, \hh (one byte), \u{hex} (UTF-8).
 */
function readWatString(src, start) {
  const out = [];
  let i = start;
  for (;;) {
    if (i >= src.length) throw new SyntaxError("Unterminated string literal");
    const c = src[i];
    if (c === '"') return { bytes: Uint8Array.from(out), end: i + 1 };
    if (c === "\\") {
      const n = src[i + 1];
      if (isHex(n) && isHex(src[i + 2])) {
        out.push(Number.parseInt(src.slice(i + 1, i + 3), 16));
        i += 3;
      } else if (n !== undefined && n in SIMPLE_ESCAPES) {
        out.push(SIMPLE_ESCAPES[n]);
        i += 2;
      } else if (n === "u" && src[i + 2] === "{") {
        const close = src.indexOf("}", i + 3);
        const hex = close === -1 ? "" : src.slice(i + 3, close);
        if (!/^[0-9a-fA-F](?:_?[0-9a-fA-F])*$/.test(hex)) throw new SyntaxError("Invalid \\u{...} escape");
        const cp = Number.parseInt(hex.replace(/_/g, ""), 16);
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) throw new SyntaxError(`Invalid code point U+${hex}`);
        out.push(...textEncoder.encode(String.fromCodePoint(cp)));
        i = close + 1;
      } else {
        throw new SyntaxError(`Invalid string escape '\\${n ?? ""}'`);
      }
      continue;
    }
    const cp = src.codePointAt(i);
    if (cp < 0x20 || cp === 0x7f) throw new SyntaxError("Control character in string literal (use an escape)");
    const ch = String.fromCodePoint(cp);
    out.push(...textEncoder.encode(ch));
    i += ch.length;
  }
}

/** Parses a WAT integer literal (decimal or 0x hex, optional sign, `_` separators) to a BigInt. */
function parseWatInt(atom, what) {
  const m = /^([+-]?)(0x[0-9a-fA-F](?:_?[0-9a-fA-F])*|[0-9](?:_?[0-9])*)$/.exec(String(atom ?? ""));
  if (!m) throw new SyntaxError(`Invalid ${what} literal '${atom ?? ""}'`);
  const v = BigInt(m[2].replace(/_/g, ""));
  return m[1] === "-" ? -v : v;
}

/** i32 literal: accepts -2^31 .. 2^32-1 (unsigned values wrap, as in the text format). */
function parseI32(atom) {
  const v = parseWatInt(atom, "i32");
  if (v < -(2n ** 31n) || v > 2n ** 32n - 1n) throw new RangeError(`i32 literal out of range: ${atom}`);
  return Number(BigInt.asIntN(32, v));
}

/** Unsigned 32-bit index or count (no sign allowed). */
function parseU32(atom, what) {
  if (/^[+-]/.test(String(atom ?? ""))) throw new SyntaxError(`Invalid ${what} '${atom}'`);
  const v = parseWatInt(atom, what);
  if (v > 0xffffffffn) throw new RangeError(`${what} out of range: ${atom}`);
  return Number(v);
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
      const bytes = readWatString(src, i + 1);
      i = bytes.end;
      tokens.push({ type: "STR", value: textDecoder.decode(bytes.bytes), bytes: bytes.bytes });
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
  const imports = []; // function imports only; they come first in the function index space
  const funcs = [];
  const memories = [];
  const dataSegments = [];
  const topExports = []; // (export "name" (func X)) / (export "name" (memory X))
  const funcNameToIndex = new Map();

  const parseSignature = (nodes, startIdx, localMap) => {
    const params = [];
    const results = [];
    for (let k = startIdx; k < nodes.length; k++) {
      const node = nodes[k];
      if (!Array.isArray(node)) throw new SyntaxError(`Unexpected token '${node?.value}' in signature`);
      const tag = node[0]?.value;
      if (tag === "param") {
        let pIdx = 1;
        if (node[pIdx]?.type === "ATOM" && node[pIdx].value.startsWith("$")) {
          if (localMap) localMap.set(node[pIdx].value, params.length);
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
      } else {
        throw new SyntaxError(`Unsupported S-expression in signature: ${tag}`);
      }
    }
    return { params, results };
  };

  // Imports must precede function definitions (function index space: imports first).
  for (const item of modItems) {
    if (!Array.isArray(item) || item.length === 0) continue;
    if (item[0]?.value !== "import") continue;
    if (item[1]?.type !== "STR" || item[2]?.type !== "STR" || !Array.isArray(item[3]) || item[3][0]?.value !== "func" || item.length !== 4) {
      throw new SyntaxError('Only function imports are supported: (import "mod" "name" (func ...))');
    }
    const desc = item[3];
    let cursor = 1;
    let funcName = null;
    if (desc[cursor]?.type === "ATOM" && desc[cursor].value.startsWith("$")) {
      funcName = desc[cursor].value;
      cursor++;
    }
    const sig = parseSignature(desc, cursor, null);
    const idx = imports.length;
    if (funcName) {
      if (funcNameToIndex.has(funcName)) throw new SyntaxError(`Duplicate function name ${funcName}`);
      funcNameToIndex.set(funcName, idx);
    }
    imports.push({ idx, module: item[1].bytes, name: item[2].bytes, ...sig });
  }

  // First pass: collect function signatures and names for call resolution
  let sawFunc = false;
  for (const item of modItems) {
    if (!Array.isArray(item) || item.length === 0) throw new SyntaxError("Unexpected token at module level");
    const head = item[0]?.value;
    if (head === "import") {
      if (sawFunc) throw new SyntaxError("Imports must come before function definitions");
      continue;
    }
    if (head === "func") {
      sawFunc = true;
      const idx = imports.length + funcs.length;
      let cursor = 1;
      let funcName = null;
      if (item[cursor]?.type === "ATOM" && item[cursor].value.startsWith("$")) {
        funcName = item[cursor].value;
        if (funcNameToIndex.has(funcName)) throw new SyntaxError(`Duplicate function name ${funcName}`);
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
            exports.push(node[1].bytes);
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
        } else {
          throw new SyntaxError("Unexpected string inside func body");
        }
      }

      funcs.push({ idx, funcName, exports, params, results, locals, localMap, instrAtoms });
    } else if (head === "memory") {
      let cursor = 1;
      const exports = [];
      const limits = [];
      for (; cursor < item.length; cursor++) {
        const node = item[cursor];
        if (Array.isArray(node) && node[0]?.value === "export" && node[1]?.type === "STR") {
          exports.push(node[1].bytes);
        } else if (node?.type === "ATOM" && !node.value.startsWith("$")) {
          limits.push(parseU32(node.value, "memory limit"));
        } else if (!(node?.type === "ATOM" && node.value.startsWith("$") && cursor === 1)) {
          throw new SyntaxError("Unsupported memory declaration");
        }
      }
      if (limits.length < 1 || limits.length > 2) throw new SyntaxError("memory needs a minimum and an optional maximum");
      memories.push({ exports, minPages: limits[0], maxPages: limits[1] });
    } else if (head === "data") {
      // (data (i32.const 0) "text" "more")
      let offset = null;
      const parts = [];
      for (let c = 1; c < item.length; c++) {
        const node = item[c];
        if (Array.isArray(node) && node[0]?.value === "i32.const" && node.length === 2 && offset === null) {
          offset = parseI32(node[1]?.value);
        } else if (Array.isArray(node) && node[0]?.value === "offset" && Array.isArray(node[1]) && node[1][0]?.value === "i32.const" && offset === null) {
          offset = parseI32(node[1][1]?.value);
        } else if (node?.type === "STR") {
          parts.push(node.bytes);
        } else {
          throw new SyntaxError("Only active data segments (data (i32.const N) \"...\") are supported");
        }
      }
      if (offset === null) throw new SyntaxError("data segment needs an (i32.const N) offset");
      let total = 0;
      for (const p of parts) total += p.length;
      const bytes = new Uint8Array(total);
      let o = 0;
      for (const p of parts) { bytes.set(p, o); o += p.length; }
      dataSegments.push({ offset, bytes });
    } else if (head === "export") {
      // (export "name" (func X)) | (export "name" (memory X))
      const desc = item[2];
      if (item[1]?.type !== "STR" || !Array.isArray(desc) || item.length !== 3 || desc.length !== 2) {
        throw new SyntaxError('Expected (export "name" (func X)) or (export "name" (memory X))');
      }
      const kind = desc[0]?.value;
      if (kind !== "func" && kind !== "memory") throw new SyntaxError(`Unsupported export kind: ${kind}`);
      topExports.push({ name: item[1].bytes, kind, ref: desc[1]?.value });
    } else {
      throw new SyntaxError(`Unsupported module field: ${head}`);
    }
  }
  const totalFuncs = imports.length + funcs.length;

  // Type section
  // One type per function (imports first), in function index order.
  const typeBodies = [];
  for (const f of [...imports, ...funcs]) {
    typeBodies.push(0x60, ...encodeUleb128(f.params.length), ...f.params, ...encodeUleb128(f.results.length), ...f.results);
  }
  const typeSec = totalFuncs ? makeSection(0x01, [...encodeUleb128(totalFuncs), ...typeBodies]) : [];
  const importBodies = [];
  for (const imp of imports) {
    importBodies.push(...encodeUleb128(imp.module.length), ...imp.module, ...encodeUleb128(imp.name.length), ...imp.name, 0x00, ...encodeUleb128(imp.idx));
  }
  const importSec = imports.length ? makeSection(0x02, [...encodeUleb128(imports.length), ...importBodies]) : [];
  const funcSec = funcs.length ? makeSection(0x03, [...encodeUleb128(funcs.length), ...funcs.map((f) => encodeUleb128(f.idx)).flat()]) : [];

  const memSec = memories.length
    ? makeSection(0x05, [
        ...encodeUleb128(memories.length),
        ...memories.flatMap((m) =>
          m.maxPages === undefined
            ? [0x00, ...encodeUleb128(m.minPages)]
            : [0x01, ...encodeUleb128(m.minPages), ...encodeUleb128(m.maxPages)]
        )
      ])
    : [];

  // Export section
  const exportEntries = [];
  let exportCount = 0;
  for (const f of funcs) {
    for (const nb of f.exports) {
      exportEntries.push(...encodeUleb128(nb.length), ...nb, 0x00, ...encodeUleb128(f.idx));
      exportCount++;
    }
  }
  for (let mIdx = 0; mIdx < memories.length; mIdx++) {
    for (const nb of memories[mIdx].exports) {
      exportEntries.push(...encodeUleb128(nb.length), ...nb, 0x02, ...encodeUleb128(mIdx));
      exportCount++;
    }
  }
  for (const ex of topExports) {
    let target;
    if (ex.kind === "func") {
      target = String(ex.ref ?? "").startsWith("$") ? funcNameToIndex.get(ex.ref) : parseU32(ex.ref, "function index");
      if (target == null || target >= totalFuncs) throw new SyntaxError(`Unknown export target '${ex.ref}'`);
    } else {
      target = parseU32(ex.ref, "memory index");
      if (target >= memories.length) throw new SyntaxError(`Unknown memory '${ex.ref}'`);
    }
    exportEntries.push(...encodeUleb128(ex.name.length), ...ex.name, ex.kind === "func" ? 0x00 : 0x02, ...encodeUleb128(target));
    exportCount++;
  }
  const exportSec = exportCount ? makeSection(0x07, [...encodeUleb128(exportCount), ...exportEntries]) : [];

  // Code section
  const resolveLocal = (f, atom) => {
    if (atom.startsWith("$")) {
      if (!f.localMap.has(atom)) throw new SyntaxError(`Unknown local '${atom}' in func #${f.idx}`);
      return f.localMap.get(atom);
    }
    const n = parseU32(atom, "local index");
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
        const val = parseI32(atoms[++i]);
        body.push(0x41, ...encodeSleb128(val));
      } else if (op === "local.get" || op === "local.set" || op === "local.tee") {
        const idx = resolveLocal(f, atoms[++i]);
        const code = op === "local.get" ? 0x20 : op === "local.set" ? 0x21 : 0x22;
        body.push(code, ...encodeUleb128(idx));
      } else if (op === "call") {
        const target = atoms[++i];
        if (target === undefined) throw new SyntaxError("call needs a target");
        const fnIdx = target.startsWith("$") ? funcNameToIndex.get(target) : parseU32(target, "function index");
        if (fnIdx == null || fnIdx >= totalFuncs) throw new SyntaxError(`Unknown call target '${target}'`);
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
    ...typeSec, ...importSec, ...funcSec, ...memSec, ...exportSec, ...codeSec, ...dataSec
  ]);
}

const REV_SIMPLE_OPS = Object.fromEntries(Object.entries(SIMPLE_OPS).map(([k, v]) => [v, k]));

/** A WAT string literal for raw bytes: printable ASCII as is, everything else as \hh. */
function watString(bytes) {
  let out = '"';
  for (const b of bytes) {
    if (b >= 0x20 && b < 0x7f && b !== 0x22 && b !== 0x5c) out += String.fromCharCode(b);
    else out += "\\" + b.toString(16).padStart(2, "0");
  }
  return out + '"';
}

const SECTION_NAMES = {
  0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory", 6: "global",
  7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount"
};

/**
 * Real WASM-to-WAT disassembler: parses sections, signatures, function imports, exports, memory limits,
 * active data segments, locals, and opcodes back into re-assemblable WAT source.
 *
 * Function indices count imported functions first (as the binary format does), so calls and exports keep
 * pointing at the same function. Anything outside the supported subset (tables, globals, start, elements,
 * non-function imports, passive segments, unsupported opcodes, custom sections) is reported as a
 * `;; unsupported: ...` comment, because reassembling would not reproduce it; pass `{ strict: true }` to
 * throw instead.
 * @param {Uint8Array|ArrayBuffer} wasmInput
 * @param {{ strict?: boolean }} [options]
 * @returns {string}
 */
export function disassembleWasmToWat(wasmInput, options = {}) {
  const strict = options.strict === true;
  const bytes = wasmInput instanceof Uint8Array ? wasmInput : new Uint8Array(wasmInput);
  if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new Error("Invalid WASM magic header");
  }
  const state = { pos: 8 };
  const types = [];
  const imports = []; // function imports: { module, name, typeIdx }
  const funcTypeIndices = [];
  const memories = [];
  const exportsList = []; // { name, kind, idx }
  const codeBodies = [];
  const dataSegments = [];
  const unsupported = [];
  const unsupportedNote = (msg) => {
    if (strict) throw new Error(`Unsupported: ${msg}`);
    unsupported.push(msg);
  };
  const readName = () => {
    const n = readUleb128(bytes, state);
    if (state.pos + n > bytes.length) throw new Error("Truncated name");
    const v = bytes.slice(state.pos, state.pos + n);
    state.pos += n;
    return v;
  };

  while (state.pos < bytes.length) {
    const secId = bytes[state.pos++];
    const secLen = readUleb128(bytes, state);
    const secEnd = state.pos + secLen;
    if (secEnd > bytes.length) throw new Error(`Section ${secId} is truncated`);

    if (secId === 0x01) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        if (bytes[state.pos++] !== 0x60) throw new Error("Unsupported type form");
        const pCount = readUleb128(bytes, state);
        const params = [];
        for (let p = 0; p < pCount; p++) params.push(BYTE_TO_VALTYPE[bytes[state.pos++]] || "i32");
        const rCount = readUleb128(bytes, state);
        const results = [];
        for (let r = 0; r < rCount; r++) results.push(BYTE_TO_VALTYPE[bytes[state.pos++]] || "i32");
        types.push({ params, results });
      }
    } else if (secId === 0x02) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const module = readName();
        const name = readName();
        const kind = bytes[state.pos++];
        if (kind === 0x00) {
          imports.push({ module, name, typeIdx: readUleb128(bytes, state) });
        } else {
          unsupportedNote(`import of kind ${kind} (${watString(module)} ${watString(name)})`);
          // skip the descriptor so parsing can continue
          if (kind === 0x01) { state.pos++; const f = bytes[state.pos++]; readUleb128(bytes, state); if (f & 1) readUleb128(bytes, state); }
          else if (kind === 0x02) { const f = bytes[state.pos++]; readUleb128(bytes, state); if (f & 1) readUleb128(bytes, state); }
          else if (kind === 0x03) { state.pos += 2; }
          else throw new Error(`Unknown import kind ${kind}`);
        }
      }
      state.pos = secEnd;
    } else if (secId === 0x03) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) funcTypeIndices.push(readUleb128(bytes, state));
    } else if (secId === 0x05) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const flags = bytes[state.pos++];
        const min = readUleb128(bytes, state);
        const max = flags & 1 ? readUleb128(bytes, state) : undefined;
        if (flags & 2) unsupportedNote(`shared memory ${i}`);
        memories.push({ min, max });
      }
    } else if (secId === 0x07) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const name = readName();
        const kind = bytes[state.pos++];
        const idx = readUleb128(bytes, state);
        if (kind === 0x00 || kind === 0x02) exportsList.push({ name, kind, idx });
        else unsupportedNote(`export ${watString(name)} of kind ${kind}`);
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
            unsupportedNote(`opcode 0x${op.toString(16)} in function ${imports.length + i}`);
            instrs.push(`;; unsupported: op_0x${op.toString(16)}`);
            state.pos = bodyEnd - 1; // the rest of this body cannot be decoded reliably
          }
        }
        state.pos = bodyEnd;
        codeBodies.push({ locals, instrs });
      }
    } else if (secId === 0x0b) {
      const count = readUleb128(bytes, state);
      for (let i = 0; i < count; i++) {
        const flags = readUleb128(bytes, state);
        if (flags !== 0) {
          unsupportedNote(`data segment ${i} with flags ${flags}`);
          break;
        }
        if (bytes[state.pos++] !== 0x41) {
          unsupportedNote(`data segment ${i} with a non-constant offset`);
          break;
        }
        const offset = readSleb128(bytes, state);
        if (bytes[state.pos++] !== 0x0b) {
          unsupportedNote(`data segment ${i} with a complex offset expression`);
          break;
        }
        const len = readUleb128(bytes, state);
        if (state.pos + len > secEnd) throw new Error("Truncated data segment");
        dataSegments.push({ offset, bytes: bytes.slice(state.pos, state.pos + len) });
        state.pos += len;
      }
      state.pos = secEnd;
    } else if (secId === 0x00) {
      const name = readName();
      unsupportedNote(`custom section ${watString(name)} (${secEnd - state.pos} bytes)`);
      state.pos = secEnd;
    } else if (secId === 0x0c) {
      state.pos = secEnd; // datacount: implied by the data section
    } else {
      unsupportedNote(`${SECTION_NAMES[secId] ?? "unknown"} section (id ${secId})`);
      state.pos = secEnd;
    }
    if (state.pos !== secEnd) throw new Error(`Section ${secId} length mismatch`);
  }

  const sigOf = (typeIdx) => types[typeIdx] || { params: [], results: [] };
  const sigText = (sig) => [
    sig.params.map((p) => `(param ${p})`).join(" "),
    sig.results.length ? `(result ${sig.results.join(" ")})` : ""
  ].filter(Boolean).join(" ");

  const numImports = imports.length;
  const inlineFuncExports = new Map(); // local function index space -> names
  const inlineMemExports = new Map();
  const topLevel = [];
  for (const ex of exportsList) {
    if (ex.kind === 0x00 && ex.idx >= numImports) {
      if (!inlineFuncExports.has(ex.idx)) inlineFuncExports.set(ex.idx, []);
      inlineFuncExports.get(ex.idx).push(ex.name);
    } else if (ex.kind === 0x02) {
      if (!inlineMemExports.has(ex.idx)) inlineMemExports.set(ex.idx, []);
      inlineMemExports.get(ex.idx).push(ex.name);
    } else {
      topLevel.push(ex);
    }
  }

  const lines = ["(module"];
  for (const note of unsupported) lines.push(`  ;; unsupported: ${note}`);
  for (const imp of imports) {
    const sig = sigText(sigOf(imp.typeIdx));
    lines.push(`  (import ${watString(imp.module)} ${watString(imp.name)} (func${sig ? " " + sig : ""}))`);
  }
  for (let i = 0; i < funcTypeIndices.length; i++) {
    const globalIdx = numImports + i;
    const exList = (inlineFuncExports.get(globalIdx) || []).map((e) => `(export ${watString(e)})`).join(" ");
    const header = ["  (func", exList, sigText(sigOf(funcTypeIndices[i]))].filter(Boolean).join(" ");
    lines.push(header);
    const body = codeBodies[i] || { locals: [], instrs: [] };
    for (const l of body.locals) lines.push(`    (local ${l})`);
    for (const ins of body.instrs) lines.push(`    ${ins}`);
    lines.push("  )");
  }
  for (let m = 0; m < memories.length; m++) {
    const exList = (inlineMemExports.get(m) || []).map((e) => `(export ${watString(e)})`).join(" ");
    const limits = memories[m].max === undefined ? `${memories[m].min}` : `${memories[m].min} ${memories[m].max}`;
    lines.push(["  (memory", exList, limits].filter(Boolean).join(" ") + ")");
  }
  for (const ex of topLevel) lines.push(`  (export ${watString(ex.name)} (func ${ex.idx}))`);
  for (const d of dataSegments) lines.push(`  (data (i32.const ${d.offset}) ${watString(d.bytes)})`);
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
const DOS_DATE_1980_01_01 = (0 << 9) | (1 << 5) | 1; // fixed, valid date keeps output deterministic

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
    lv.setUint16(6, 0x0800, true); // bit 11: names are UTF-8
    lv.setUint16(12, DOS_DATE_1980_01_01, true);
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
    cv.setUint16(8, 0x0800, true); // bit 11: names are UTF-8
    cv.setUint16(14, DOS_DATE_1980_01_01, true);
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

const CALLSIGN_RE = /^[A-Za-z0-9][A-Za-z0-9_./-]{0,31}$/;
const MERKLE_ROOT_RE = /^0x[0-9a-fA-F]{1,64}$/;

/**
 * Returns an ESP32 LoRa Arduino sketch. The values are written into C source, so they are checked first:
 * callsign must be 1-32 characters of A-Z a-z 0-9 _ . / - (starting with a letter or digit), merkleRoot must be
 * 0x followed by 1-64 hex digits, and freqMhz a finite number between 100 and 1100. Anything else throws.
 */
export function generateEsp32LoraSketch({ callsign = "FRAYMUS-V3", freqMhz = 915.0, merkleRoot = "0x0" } = {}) {
  if (typeof callsign !== "string" || !CALLSIGN_RE.test(callsign)) {
    throw new TypeError("callsign must be 1-32 characters of A-Z a-z 0-9 _ . / - starting with a letter or digit");
  }
  if (typeof merkleRoot !== "string" || !MERKLE_ROOT_RE.test(merkleRoot)) {
    throw new TypeError("merkleRoot must be 0x followed by 1-64 hex digits");
  }
  if (typeof freqMhz !== "number" || !Number.isFinite(freqMhz) || freqMhz < 100 || freqMhz > 1100) {
    throw new RangeError("freqMhz must be a number between 100 and 1100");
  }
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

/* @ts-self-types="./leakcheck_wasm.d.ts" */

/**
 * omitly#1267: the Safe to Send verdict for a PDF checked as presented —
 * the same check, verdict mapping, sections and audit v2 report as the
 * desktop "Check any PDF" (`omitly_seal::check::free_check`, over
 * `check_presented`). Returns JSON
 * `{ verdict: "safe_to_send"|"needs_review"|"cannot_verify", blocking,
 * result: <CheckResult>, report: <audit v2 report>|null, reason_code }`.
 * The report is unsealed (omitly#1821): its `signature` is `null`, because
 * no seal covers a browser check.
 *
 * The three states are verdicts about the CHECK, scoped to what it covers
 * (`result.checked` / `result.not_checked`), never a statement that the
 * document is safe. Always returns JSON: a file over
 * `FREE_CHECK_MAX_BYTES` or a fault in the check is `cannot_verify` with a
 * fixed `reason_code`, never a throw.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function check(bytes) {
    let deferred2_0;
    let deferred2_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        wasm.check(retptr, ptr0, len0);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred2_0 = r0;
        deferred2_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred2_0, deferred2_1, 1);
    }
}
exports.check = check;

/**
 * Engine/version string for the page footer ("scanned locally by Omitly vX"):
 * the release this wasm was built for, or `dev` (see `stamped_version`).
 * @returns {string}
 */
function engine_version() {
    let deferred1_0;
    let deferred1_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        wasm.engine_version(retptr);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred1_0 = r0;
        deferred1_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred1_0, deferred1_1, 1);
    }
}
exports.engine_version = engine_version;

/**
 * Extract a PDF's text page by page, with PII spans, entirely client-side —
 * the wasm twin of `extract_text`, giving `extract_pdf_text` the same
 * zero-install fallback its four detection siblings (`scan`/`locate`, native
 * names `find`/`locate_text`) already have (omitly#1169). It was the one
 * free MCP tool that silently required a native engine while its siblings
 * ran on bundled wasm.
 *
 * Called from JS as `extract_text(new Uint8Array(arrayBuffer), masked)`.
 * Output shape is `{ ok, masked, pages: [{ page, contentDecoded, text,
 * spans: [{ kind, start, end }] }] }` — deliberately identical to
 * `omitly-cli`'s native `extract_text` command (`do_extract_text` in
 * `crates/omitly-cli/src/main.rs`), so the MCP server's
 * `toOutputExtractedPage` mapping works unchanged regardless of which engine
 * produced the result.
 *
 * `spans[].start`/`end` are CHAR (Unicode scalar value) offsets, never byte
 * offsets — see `TextSpan`'s doc comment in `redaction_core::detect` for
 * why (a mask replacement character is 3 UTF-8 bytes but 1 char, so only
 * char offsets stay valid across the masked/raw distinction; this crate has
 * been bitten by byte-vs-char confusion before, omitly#744's `café`
 * fixture). This binding does not recompute them, only serializes what
 * `extract_text` already produced in char space — verified unchanged by
 * this crate's own non-ASCII regression test.
 *
 * Unlike the native path, region narrowing (`extract_text_in`) is not
 * exposed here: wasm always scans every pattern, the same "more results,
 * never fewer" posture `findViaEngineOrWasm` already applies to
 * `find_sensitive_regions`'s wasm fallback.
 * @param {Uint8Array} bytes
 * @param {boolean} masked
 * @returns {string}
 */
function extract_text(bytes, masked) {
    let deferred2_0;
    let deferred2_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        wasm.extract_text(retptr, ptr0, len0, masked);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred2_0 = r0;
        deferred2_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred2_0, deferred2_1, 1);
    }
}
exports.extract_text = extract_text;

/**
 * True when this build carries the public development licence key. A release lane requires
 * `false`: `verify_seal_provenance_trusted()` alone is also true on a debug build with the
 * dev key (`cfg!(debug_assertions)`), so it cannot prove the production key is baked in.
 * @returns {boolean}
 */
function licence_key_is_dev() {
    const ret = wasm.licence_key_is_dev();
    return ret !== 0;
}
exports.licence_key_is_dev = licence_key_is_dev;

/**
 * Locate literal strings (names, addresses — whatever the caller's own entity
 * recognition turns up) and return their masked positions, the wasm twin of the
 * engine's `find_text`. Lets the standalone MCP offer `locate_text` without a
 * native binary. `needles_json` is a JSON array of strings; returns the same
 * `ScanResult` shape as `scan` (kind is "text").
 * @param {Uint8Array} bytes
 * @param {string} needles_json
 * @returns {string}
 */
function locate(bytes, needles_json) {
    let deferred3_0;
    let deferred3_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(needles_json, wasm.__wbindgen_export2, wasm.__wbindgen_export4);
        const len1 = WASM_VECTOR_LEN;
        wasm.locate(retptr, ptr0, len0, ptr1, len1);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred3_0 = r0;
        deferred3_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred3_0, deferred3_1, 1);
    }
}
exports.locate = locate;

/**
 * Scan PDF bytes for residual sensitive text and return a JSON `ScanResult`.
 *
 * Called from JS as `scan(new Uint8Array(arrayBuffer))`. Always returns JSON;
 * parse errors come back as `{ ok: false, error }` rather than throwing, so the
 * UI has one code path. A non-empty `leaks` list on an *already-redacted* file
 * is the whole point: it means the redaction only painted over the data.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function scan(bytes) {
    let deferred2_0;
    let deferred2_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        wasm.scan(retptr, ptr0, len0);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred2_0 = r0;
        deferred2_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred2_0, deferred2_1, 1);
    }
}
exports.scan = scan;

/**
 * omitly#2076: the free `verify_seal` command in the browser/npm wasm. The SAME core as the
 * native CLI (`omitly_seal::verify_seal_json`), so the JSON field names and values are the
 * `verify_seal` contract's. Errors come back as `{"ok":false,"error":...}`, never a throw.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function verify_seal(bytes) {
    let deferred2_0;
    let deferred2_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        wasm.verify_seal(retptr, ptr0, len0);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred2_0 = r0;
        deferred2_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export3(deferred2_0, deferred2_1, 1);
    }
}
exports.verify_seal = verify_seal;

/**
 * Exposed so the parity test can compare it with the native release value.
 * @returns {boolean}
 */
function verify_seal_provenance_trusted() {
    const ret = wasm.verify_seal_provenance_trusted();
    return ret !== 0;
}
exports.verify_seal_provenance_trusted = verify_seal_provenance_trusted;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg_getRandomValues_cc7f052a444bb2ce: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_now_42ff8350889827c0: function() {
            const ret = Date.now();
            return ret;
        },
        __wbindgen_object_drop_ref: function(arg0) {
            takeObject(arg0);
        },
    };
    return {
        __proto__: null,
        "./leakcheck_wasm_bg.js": import0,
    };
}

function addHeapObject(obj) {
    if (heap_next === heap.length) heap.push(heap.length + 1);
    const idx = heap_next;
    heap_next = heap[idx];

    heap[idx] = obj;
    return idx;
}

function dropObject(idx) {
    if (idx < 1028) return;
    heap[idx] = heap_next;
    heap_next = idx;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function getObject(idx) { return heap[idx]; }

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        wasm.__wbindgen_export(addHeapObject(e));
    }
}

let heap = new Array(1024).fill(undefined);
heap.push(undefined, null, true, false);

let heap_next = heap.length;

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeObject(idx) {
    const ret = getObject(idx);
    dropObject(idx);
    return ret;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
cachedTextDecoder.decode();
function decodeText(ptr, len) {
    return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

const wasmPath = `${__dirname}/leakcheck_wasm_bg.wasm`;
const wasmBytes = require('fs').readFileSync(wasmPath);
const wasmModule = new WebAssembly.Module(wasmBytes);
let wasmInstance = new WebAssembly.Instance(wasmModule, __wbg_get_imports());
let wasm = wasmInstance.exports;

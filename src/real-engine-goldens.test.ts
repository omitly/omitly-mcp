/**
 * omitly#1864, round 4: the strict parsers against what the REAL engines send. `testing/goldens/*.json` are
 * captured from the built native `omitly-redact` and the built wasm (`testing/capture-goldens.mjs`) over the
 * repository's test PDFs: scans, checks, locates, seal verifications (real v1 and v2 seals, a removed seal,
 * a forged and a tampered one) and sidecar verifies. A parser written beside a fake cannot show it is right;
 * these show that every real reply is READ (never refused) and gives the verdict its content gives, and that
 * the same replies with one field taken away are refused (fail closed).
 *
 * The Rust each rule comes from is cited in replies.ts. This file also settles which fields each engine sends
 * on a scan (the review asked): the native `find` (crates/omitly-cli/src/main.rs `do_find`) and the wasm
 * `scan` (crates/leakcheck-wasm/src/lib.rs `ScanResult`) BOTH send `ok`, `clean`, `count`, `total_findings`,
 * `regions` (wasm: `leaks`), `survivors`, `off_page`, `coverage` and `scan_complete`. The older note that the
 * native `find` returns only `{ok, count, regions}` is the contract golden's floor
 * (contract/cases/find.json lists only those keys; extra keys are allowed), not what the engine sends.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import * as path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseCheckVerdict, parseLocateReply, parseRedactAudit, parseScanReply, parseSealReply, parseSidecarVerifyReply } from "./replies.js";
import { createHash } from "node:crypto";
import { normalizeSealResult } from "./seal.js";
import { capped, isFailure, passOutcome, sealCaps, type Issued } from "./outcome.js";
import { checkLegOf, scanLegOf } from "./replies.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GOLDENS = path.join(HERE, "..", "src", "testing", "goldens");
const WORKSPACE = path.join(HERE, "..", "..");
const EXE = process.platform === "win32" ? ".exe" : "";
const ENGINE =
  process.env.OMITLY_TEST_REDACT_BIN ??
  [path.join(WORKSPACE, "target", "debug", `omitly-redact${EXE}`), path.join(WORKSPACE, "target", "release", `omitly-redact${EXE}`)].find((p) => existsSync(p));
const IN_WORKSPACE = existsSync(path.join(WORKSPACE, "Cargo.toml"));
const skipEngine = !ENGINE && !(IN_WORKSPACE && process.env.CI) ? "no omitly-redact build (run `cargo build -p omitly-cli`)" : false;

const native: any = JSON.parse(readFileSync(path.join(GOLDENS, "native.json"), "utf8"));
const wasm: any = JSON.parse(readFileSync(path.join(GOLDENS, "wasm.json"), "utf8"));

/** What the wasm `scan` sends, in the shape the server reads (`wasmScanToFindShape` in index.ts). */
const wasmAsFind = (r: any) => ({
  ok: true,
  scan_complete: r.scan_complete,
  clean: r.clean,
  count: r.count,
  total_findings: r.total_findings,
  regions: r.leaks,
  survivors: r.survivors,
  off_page: r.off_page,
  coverage: r.coverage,
});

/** Expected outcome per test PDF: the real engine's verdict beside what its own scan found. The same table
 *  holds for the native engine and the wasm (they are one Rust function). */
const OUTCOME: Record<string, string> = {
  "tests/fixtures/sample.pdf": "needs_review", // engine: Needs Review itself since omitly#1930 (4 visible values since omitly#2043), and the scan lists the same 4
  "tests/fixtures/covered-text.pdf": "not_a_pass", // text under a box: blocking
  "tests/fixtures/invisible-text.pdf": "needs_review",
  "tests/fixtures/encrypted-aes256-survivor.pdf": "incomplete", // nothing could be read
  "tests/fixtures/au-corpus/05-scanned-raster.pdf": "needs_review", // image-only: the engine asks for review; scan incomplete
  "tests/fixtures/au-corpus/07-incremental-update-prior-revision.pdf": "needs_review",
  "tests/fixtures/au-corpus/08-acroform-fields.pdf": "needs_review",
  "scripts/fixtures/leakcheck/form-xobject-under-box.pdf": "not_a_pass",
  // The check refuses it unread (`input_too_large`), but the scan lists the survivor: a failed redaction.
  "(generated: tests/fixtures/covered-text.pdf plus a 66 MiB unreferenced stream)": "not_a_pass",
  "tests/fixtures/clean-text.pdf": "safe_to_send", // the positive control (contract T17): the only golden that reaches a pass
  // omitly#2057 (contract C6b): a pasted 300 x 129 pt image beside real text. The engine's check says Safe to Send; the server caps it (W18).
  "omitly-mcp/tests/fixtures/large-image-2057/E-pasted-300x129.pdf": "needs_review",
  // The redaction's own output carries the engine's bound report: the check relied on it (C2b, W6), so it is needs_review (T16, T17b).
  "(redact_entities output of tests/fixtures/sample.pdf)": "needs_review",
};

/** The pipeline over a real golden pair (contract §2): the snapshot digest is the sha256 of the real fixture file; the files that are
 *  not in the repository (the generated big file, the redaction's output) use the digest their check reported. */
function pipelineOutcome(pdf: string, check: any, scan: any, engine: "native" | "wasm"): Issued {
  const file = path.join(WORKSPACE, pdf);
  const snap = existsSync(file) ? createHash("sha256").update(readFileSync(file)).digest("hex") : (check.result?.sha256 ?? "");
  const parsed = parseScanReply(scan, { engine });
  if (!parsed.ok) throw new Error(`${pdf}: ${parsed.reason}`);
  const out = passOutcome({ check: checkLegOf(check), scan: scanLegOf(parsed.value, engine), snapshotSha256: snap });
  if (isFailure(out)) throw new Error(`${pdf}: row 0: ${out.failure}`);
  return out;
}

test("native goldens: every real `find` reply is read, and says what its content gives", () => {
  assert.ok(native.find.length >= 9);
  for (const e of native.find) {
    const p = parseScanReply(e.reply, { narrowed: Boolean(e.regions) });
    assert.equal(p.ok, true, `${e.pdf}: ${p.ok ? "" : p.reason}`);
    if (p.ok) {
      // omitly#2011: `clean` also needs a complete scan (a file nothing could be read from has no findings and is not clean).
      assert.equal(p.value.clean, p.value.total === 0 && e.reply.scan_complete === true, e.pdf);
      assert.equal(p.value.scanComplete, e.reply.scan_complete, e.pdf);
    }
  }
  // A region narrowing lists fewer items than it counts (main.rs `do_find`): a strict parser for the
  // un-narrowed reply would refuse it.
  const narrowed = native.find.find((e: any) => e.regions);
  assert.ok(narrowed.reply.total_findings > narrowed.reply.regions.length + narrowed.reply.survivors.length + narrowed.reply.off_page.length);
  assert.equal(parseScanReply(narrowed.reply).ok, false, "the same reply is refused when no narrowing was asked for");
});

test("native goldens: every real `check` reply is read, and every outcome is the one its content gives", () => {
  const finds = new Map<string, any>(native.find.filter((e: any) => !e.regions).map((e: any) => [e.pdf, e.reply]));
  for (const e of native.check) {
    const c = e.reply.check;
    const p = parseCheckVerdict(c);
    assert.equal(p.ok, true, `${e.pdf}: ${p.ok ? "" : p.reason}`);
    const f = finds.get(e.pdf);
    assert.equal(pipelineOutcome(e.pdf, c, f, "native").outcome, OUTCOME[e.pdf], e.pdf);
  }
  // omitly#1930: the engine lowers a would-be Safe to Send over visible sensitive-looking text itself. sample.pdf's real check is a non-blocking
  // Needs Review, with the visible-text line in `review` (not `information`) and the verdict's own summary.
  const sample = native.check.find((e: any) => e.pdf === "tests/fixtures/sample.pdf").reply.check;
  assert.equal(sample.verdict, "needs_review");
  assert.equal(sample.blocking, false);
  assert.equal(sample.result.state, "needs_review");
  assert.equal(sample.result.blocking, false);
  assert.equal(sample.result.summary, "Sensitive-looking text is visible in this file. Review it before sending.");
  assert.ok(sample.result.review.some((i: any) => i.text.startsWith("Sensitive-looking text is visible on pages 1 and 2 (4 values)")), "the line is in review");
  assert.ok(!sample.result.information.some((i: any) => i.text.startsWith("Sensitive-looking text is visible")), "and no longer in information");
  // Positive control: the engine's Safe to Send is real, and clean-text.pdf reaches a pass through the whole pipeline.
  const clean = native.check.find((e: any) => e.pdf === "tests/fixtures/clean-text.pdf").reply.check;
  assert.equal(clean.verdict, "safe_to_send");
  assert.equal(pipelineOutcome("tests/fixtures/clean-text.pdf", clean, finds.get("tests/fixtures/clean-text.pdf"), "native").outcome, "safe_to_send");
});

test("native goldens: every real `locate_text` reply is read", () => {
  for (const e of native.locate_text) assert.equal(parseLocateReply(e.reply).ok, true, e.pdf);
});

/** What each real seal reply is, through the whole chain: parser, normaliser, outcome. */
const SEAL_EXPECT: Record<string, { verdict: string; userVerdict: string | null; sealRemoved: boolean; outcome: string }> = {
  // omitly#1821 part C: every sealed v1 vector (and the v3.2.0 file, whose report is in the older schema) is the older-format
  // answer: never valid, never "no seal", never a removed or invalid seal, whatever the file's report says.
  "docs/test-vectors/positive/clean-sealed.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/positive/seal-at-boundary.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/compat/v3.2.0.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/compat/v5.3.0.pdf": { verdict: "unsupported_schema", userVerdict: "safe_to_send", sealRemoved: false, outcome: "incomplete" }, // the file's own report says nothing to review; a seal is not a check
  "docs/test-vectors/negative/stripped-seal.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/negative/tampered-content.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/negative/forged-signature.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "docs/test-vectors/negative/corrupt-audit-json.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "tests/fixtures/sample.pdf": { verdict: "no_report", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
  "(redact_entities output of tests/fixtures/sample.pdf)": { verdict: "unsupported_schema", userVerdict: "safe_to_send", sealRemoved: false, outcome: "incomplete" },
  // omitly#1821 part C review: a report in the older schema beside a REAL seal v2. A seal that does not bind it (29: wrong binding, 31: none) was
  // checked and failed: `seal_invalid`, with the v2 seal fields and no report claim. A seal that binds it (01b) keeps the older-format answer.
  "docs/test-vectors/seal-v2/29-report-binding-wrong.pdf": { verdict: "seal_invalid", userVerdict: null, sealRemoved: false, outcome: "not_a_pass" },
  "docs/test-vectors/seal-v2/31-report-binding-absent.pdf": { verdict: "seal_invalid", userVerdict: null, sealRemoved: false, outcome: "not_a_pass" },
  "docs/test-vectors/seal-v2/01b-valid-with-bound-report.pdf": { verdict: "seal_older_format", userVerdict: null, sealRemoved: false, outcome: "incomplete" },
};

test("native goldens: every real `verify_seal` reply (v1, v2, removed, forged, tampered) is read and gives its outcome", () => {
  assert.equal(native.verify_seal.length, Object.keys(SEAL_EXPECT).length);
  for (const e of native.verify_seal) {
    const want = SEAL_EXPECT[e.pdf]!;
    const p = parseSealReply(e.reply);
    assert.equal(p.ok, true, `${e.pdf}: ${p.ok ? "" : p.reason}`);
    const n = normalizeSealResult(e.reply);
    assert.equal(n.verdict, want.verdict, e.pdf);
    assert.equal(n.userVerdict, want.userVerdict, e.pdf);
    assert.equal(n.sealRemoved, want.sealRemoved, e.pdf);
    // Contract §3.5: a seal is integrity only: the outcome is the seal table's row, then at least `incomplete`; never safe_to_send.
    assert.equal(capped(null, sealCaps(n)).outcome, want.outcome, e.pdf);
  }
  // The real v2 pass carries the gate fields the v2 rules read (omitly-seal lib.rs `verify_report_bytes`).
  const v2 = native.verify_seal.find((e: any) => e.pdf.startsWith("docs/test-vectors/compat/v5.3.0")).reply;
  assert.equal(v2.auditV2SealValid, true);
  assert.equal(v2.auditV2ValidationError, null);
  assert.equal(v2.auditV2Overall, "pass");
  // omitly#1821 part C: a real older-format reply carries no validity and no claim, and no field that reads as one.
  for (const e of native.verify_seal.filter((x: any) => x.reply.verdict === "seal_older_format")) {
    assert.equal(e.reply.sealValid, null, e.pdf);
    for (const k of ["allPassed", "metadataScrubbed", "regionCount", "pageCount", "warnings", "inputSha256", "outputSha256", "sourceFilename", "outputFilename", "sealFingerprint"]) {
      assert.equal(e.reply[k], null, `${e.pdf}: ${k}`);
    }
    assert.equal(typeof e.reply.carriesAuditReport, "boolean", e.pdf);
  }
  assert.equal(native.verify_seal.filter((x: any) => x.reply.verdict === "seal_older_format").length, 8, "every v1 vector, compat/v3.2.0.pdf and vector 01b");
  // A failed seal beside an older-schema report: no claim, the seal's own fields present.
  for (const f of ["29-report-binding-wrong.pdf", "31-report-binding-absent.pdf"]) {
    const r = native.verify_seal.find((e: any) => e.pdf.endsWith(f)).reply;
    assert.equal(r.verdict, "seal_invalid", f);
    assert.equal(r.sealValid, false, f);
    assert.equal(r.sealVersion, "v2", f);
    assert.ok(Array.isArray(r.sealLegs) && r.sealLegs.length > 0, f);
    for (const k of ["allPassed", "metadataScrubbed", "regionCount", "pageCount", "warnings", "inputSha256", "outputSha256", "sourceFilename", "outputFilename"]) {
      assert.equal(r[k], null, `${f}: ${k}`);
    }
  }
});

test("native goldens: the real sidecar `verify` replies (a pass, and a fail over text that still renders) are read", () => {
  const [pass, fail] = native.verify;
  assert.equal(parseSidecarVerifyReply(pass.reply).ok, true);
  assert.equal(pass.reply.verdict, "pass");
  assert.equal(pass.reply.metadataScrubbed, true);
  assert.equal(parseSidecarVerifyReply(fail.reply).ok, true);
  assert.equal(fail.reply.verdict, "fail");
  // The engine's verdict is `compute_all_pass` (main.rs): the same pass with the metadata not scrubbed is a fail, and the
  // reply that says pass beside it contradicts itself.
  assert.equal(parseSidecarVerifyReply({ ...pass.reply, metadataScrubbed: false }).ok, false);
  assert.equal(parseSidecarVerifyReply({ ...pass.reply, metadataScrubbed: false, verdict: "fail" }).ok, true);
});

test("wasm goldens: every real `scan`, `check` and `locate` reply is read, and gives the same outcomes as the native engine", () => {
  const scans = new Map<string, any>(wasm.scan.map((e: any) => [e.pdf, e.reply]));
  for (const e of wasm.scan) {
    const p = parseScanReply(wasmAsFind(e.reply));
    assert.equal(p.ok, true, `${e.pdf}: ${p.ok ? "" : p.reason}`);
  }
  for (const e of wasm.check) {
    const p = parseCheckVerdict(e.reply);
    assert.equal(p.ok, true, `${e.pdf}: ${p.ok ? "" : p.reason}`);
    assert.equal(pipelineOutcome(e.pdf, e.reply, wasmAsFind(scans.get(e.pdf)), "wasm").outcome, OUTCOME[e.pdf], e.pdf);
  }
  // The wasm check is the same Rust function: since omitly#1930 its sample.pdf reply is the same non-blocking Needs Review, and clean-text.pdf is a Safe to Send.
  const wsample = wasm.check.find((e: any) => e.pdf === "tests/fixtures/sample.pdf").reply;
  assert.equal(wsample.verdict, "needs_review");
  assert.equal(wsample.result.state, "needs_review");
  assert.ok(wsample.result.review.some((i: any) => i.text.startsWith("Sensitive-looking text is visible")), "wasm: the line is in review");
  assert.equal(wasm.check.find((e: any) => e.pdf === "tests/fixtures/clean-text.pdf").reply.verdict, "safe_to_send");
  for (const e of wasm.locate) assert.equal(parseLocateReply({ ok: e.reply.ok, count: e.reply.count, regions: e.reply.leaks }).ok, true);
});

test("both engines send every field a scan verdict depends on: taking any one away makes the strict parser refuse (fail closed)", () => {
  const REQUIRED = ["ok", "clean", "count", "total_findings", "regions", "survivors", "off_page", "coverage"];
  const COVERAGE = ["pages_total", "pages_scanned", "pages_failed", "not_scanned"];
  const replies: [string, any][] = [
    ...native.find.filter((e: any) => !e.regions).map((e: any) => [`native ${e.pdf}`, e.reply] as [string, any]),
    ...wasm.scan.map((e: any) => [`wasm ${e.pdf}`, wasmAsFind(e.reply)] as [string, any]),
  ];
  for (const [name, reply] of replies) {
    // Present in the real reply (this is the answer to "what does each engine send"), and the reply is read.
    for (const k of REQUIRED) assert.ok(k in reply, `${name}: the engine sends ${k}`);
    for (const k of COVERAGE) assert.ok(k in reply.coverage, `${name}: the engine sends coverage.${k}`);
    assert.equal(typeof reply.scan_complete, "boolean", `${name}: the engine sends scan_complete`);
    assert.equal(parseScanReply(reply).ok, true, name);
    for (const k of REQUIRED) {
      const { [k]: _gone, ...rest } = reply;
      assert.equal(parseScanReply(rest).ok, false, `${name}: without ${k}`);
    }
    for (const k of COVERAGE) {
      const { [k]: _gone, ...cov } = reply.coverage;
      assert.equal(parseScanReply({ ...reply, coverage: cov }).ok, false, `${name}: without coverage.${k}`);
    }
  }
  // The one field an older engine may lack is `scan_complete`, and then the scan reads as not complete: never complete.
  const { scan_complete: _s, ...noFlag } = native.find[0].reply;
  const { scan_complete: _c, ...noInner } = noFlag.coverage;
  const old = parseScanReply({ ...noFlag, coverage: noInner });
  assert.equal(old.ok && old.value.scanComplete, null);
});

test("native `find` sends under_redaction on page regions only (main.rs do_find); a survivor and a wasm leak carry none", () => {
  const sample = native.find.find((e: any) => e.pdf === "tests/fixtures/covered-text.pdf").reply;
  assert.equal(typeof sample.regions[0].under_redaction, "boolean");
  assert.equal("under_redaction" in sample.survivors[0], false);
  assert.equal("under_redaction" in wasm.scan.find((e: any) => e.reply.leaks?.length > 0).reply.leaks[0], false);
  assert.equal(parseScanReply({ ...sample, regions: [{ ...sample.regions[0], under_redaction: "yes" }] }).ok, false);
});

// ---- no drift: every captured reply is what the built engines send today (omitly#2081) ----------------------------------------------------------------
//
// These goldens are replayed by many tests as "what the real engine says". An engine change that moves a verdict, a finding or a review line
// makes them stale without failing anything unless they are compared with the live engines: until omitly#2081 this compared one PDF
// (covered-text.pdf) and two of its fields. It now compares EVERY reply it can re-run, whole, with a short list of what legitimately differs:
//   - `checkedAt`: the clock of the run that made the reply (masked on both sides);
//   - `report`: the audit v2 report a check carries, which the capture elides because the server never reads it (dropped from the live side).
// Nothing else is masked: a changed count, preview, coordinate, verdict, review line, hash or key fingerprint fails.
// To refresh after an intended engine change: `cargo build -p omitly-cli && (cd omitly-mcp && npm run build:wasm) && node omitly-mcp/src/testing/capture-goldens.mjs`,
// then explain every changed value (git log -S on the cause) before committing it: a golden is an oracle, not a snapshot to accept.
const OUTPUT_GOLDEN = "(redact_entities output of tests/fixtures/sample.pdf)";
/** Generated entries that are not re-run, each for a stated reason. Any other entry named "(...)" that has no source file fails by name in the tests below. */
const NOT_RERUN = {
  // generated by the capture (covered-text.pdf plus a 66 MiB stream: pdf-lib stamps its own dates into it, so its hash is not reproducible)
  big: "(generated: tests/fixtures/covered-text.pdf plus a 66 MiB unreferenced stream)",
};
const VOLATILE = "<per run>";
const comparable = (reply: any): any => JSON.parse(JSON.stringify(reply, (k, v) => (k === "checkedAt" ? VOLATILE : v)));
const dropReport = (reply: any): any => {
  if (reply?.check) delete reply.check.report;
  if (reply?.report) delete reply.report;
  return reply;
};
/** The file a golden entry was made from: a repository file, or the committed redaction output. Undefined for a generated one. */
const sourceOf = (pdf: string): string | undefined => {
  if (pdf === OUTPUT_GOLDEN) return path.join(GOLDENS, "redact-entities-output.pdf");
  if (pdf === NOT_RERUN.big || pdf.startsWith("(")) return undefined;
  return path.join(WORKSPACE, pdf);
};
/**
 * The array sections of a golden file must be exactly the ones a drift test re-runs plus the ones it states it does not (and why). A section nobody
 * thought about, added to a golden file by the capture, fails here by name instead of going uncompared.
 */
const assertEverySectionIsAccounted = (name: string, golden: any, rerun: string[], notRerun: string[]) => {
  const present = Object.keys(golden).filter((k) => Array.isArray(golden[k])).sort();
  assert.deepEqual(present, [...rerun, ...notRerun].sort(), `${name}: a golden section no drift test re-runs or explicitly excludes`);
};
const WASM_JS = path.join(HERE, "..", "wasm", "leakcheck_wasm.js");
const skipWasm = !existsSync(WASM_JS) && !process.env.CI ? "no wasm build (run `npm run build:wasm`)" : false;

test("[real wasm] every captured scan and check is what the built wasm sends today (no drift, every file)", { skip: skipWasm }, () => {
  const w = createRequire(import.meta.url)(WASM_JS);
  let compared = 0;
  const skipped: string[] = [];
  for (const [kind, entries] of [["scan", wasm.scan], ["check", wasm.check]] as const) {
    for (const e of entries) {
      const file = sourceOf(e.pdf);
      if (!file) {
        skipped.push(`${kind} ${e.pdf}`);
        continue;
      }
      const live = JSON.parse(w[kind](new Uint8Array(readFileSync(file))));
      assert.deepEqual(comparable(dropReport(live)), comparable(e.reply), `wasm ${kind} ${e.pdf}: the golden is stale (recapture it, and explain each change)`);
      compared++;
    }
  }
  // The locate golden too (a different call, same engine).
  for (const e of wasm.locate) {
    const live = JSON.parse(w.locate(new Uint8Array(readFileSync(path.join(WORKSPACE, e.pdf))), JSON.stringify(e.needles)));
    assert.deepEqual(live, e.reply, `wasm locate ${e.pdf}`);
    compared++;
  }
  assert.deepEqual(skipped, [`scan ${NOT_RERUN.big}`, `check ${NOT_RERUN.big}`], "only the generated big file is not re-run: any other entry without a source file is named here");
  assert.ok(compared > 0);
  assertEverySectionIsAccounted("wasm.json", wasm, ["scan", "check", "locate"], []);
});

test("[real engines] every captured native find, check, verify_seal and locate_text is what the built omitly-redact sends today (no drift, every file)", { skip: skipEngine }, () => {
  // A throwaway data directory: nothing here may touch a real licence or trial state. These four commands read the file and write nothing.
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-drift-"));
  try {
    const run = (req: unknown) =>
      JSON.parse(spawnSync(ENGINE!, [], { input: JSON.stringify(req), env: { ...process.env, OMITLY_DATA_DIR: path.join(dir, "data") }, encoding: "utf8", maxBuffer: 1 << 26 }).stdout);
    let compared = 0;
    const skipped: string[] = [];
    for (const command of ["find", "check", "verify_seal", "locate_text"] as const) {
      for (const e of native[command]) {
        const file = sourceOf(e.pdf);
        if (!file) {
          skipped.push(`${command} ${e.pdf}`);
          continue;
        }
        const req: any = { command, pdfPath: file };
        if (e.regions) req.regions = e.regions;
        if (e.texts) req.texts = e.texts;
        assert.deepEqual(comparable(dropReport(run(req))), comparable(e.reply), `native ${command} ${e.pdf}${e.regions ? ` regions=${JSON.stringify(e.regions)}` : ""}: the golden is stale (recapture it, and explain each change)`);
        compared++;
      }
    }
    assert.deepEqual(skipped, [`find ${NOT_RERUN.big}`, `check ${NOT_RERUN.big}`], "only the generated big file is not re-run: any other entry without a source file is named here");
    assert.ok(compared > 0);
    // `verify`, `redact` and `redact_entities` are not re-run: a redaction needs qpdf (a plain Node image has none) and writes a new key, time and hash every run;
    // `verify` reads the sidecar of such a run. They are recaptured together with redact-entities-output.pdf, by capture-goldens.mjs.
    assertEverySectionIsAccounted("native.json", native, ["find", "check", "verify_seal", "locate_text"], ["verify", "redact", "redact_entities"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---- the test stubs say what the real engine says (review: Kimi LOW) ---------------------------------------------

const STUBS = path.join(HERE, "..", "src", "testing");
const runStub = (file: string, req: unknown, env: Record<string, string> = {}) =>
  JSON.parse(spawnSync(process.execPath, [path.join(STUBS, file)], { input: JSON.stringify(req), encoding: "utf8", env: { ...process.env, ...env } }).stdout);
const keySet = (o: any) => new Set(Object.keys(o));
const subset = (a: Set<string>, b: Set<string>) => [...a].filter((k) => !b.has(k));

test("the test stubs (routing-stub, fake-engine) invent no field the real engine does not send, and send every field the strict parsers need", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-stubs-"));
  const doc = path.join(dir, "doc.txt");
  writeFileSync(doc, "contact fake.canary@example.test here");
  const realFind = native.find[0].reply;
  const realCovered = native.find.find((e: any) => e.pdf === "tests/fixtures/covered-text.pdf").reply;
  const realVerify = native.verify[0].reply;
  const realCheck = native.check[0].reply.check;
  for (const [name, reply] of [
    ["routing-stub", runStub("routing-stub.mjs", { command: "find", pdfPath: doc }, { OMITLY_ROUTING_STUB_SCAN_COMPLETE: "true" })],
    ["fake-engine", runStub("fake-engine.mjs", { command: "find", pdfPath: doc }, { FAKE_ENGINE_CANARY_EMAIL: "fake.canary@example.test" })],
  ] as const) {
    assert.deepEqual(subset(keySet(reply), keySet(realFind)), [], `${name} find: a field the real engine does not send`);
    assert.deepEqual(subset(keySet(reply.coverage), keySet(realFind.coverage)), [], `${name} find coverage`);
    assert.deepEqual(subset(keySet(reply.regions[0]), keySet(realCovered.regions[0])), [], `${name} find region`);
    assert.deepEqual(subset(keySet(realCovered.regions[0]), keySet(reply.regions[0])), [], `${name} find region lacks a field the real one has`);
    const parsed = parseScanReply(reply);
    assert.equal(parsed.ok, true, `${name}: ${parsed.ok ? "" : parsed.reason}`);
  }
  const stubVerify = runStub("routing-stub.mjs", { command: "verify", pdfPath: doc });
  assert.deepEqual(subset(keySet(stubVerify), keySet(realVerify)), [], "routing-stub verify");
  assert.equal(parseSidecarVerifyReply(stubVerify).ok, true);
  const stubCheck = runStub("fake-engine.mjs", { command: "check", pdfPath: doc }).check;
  assert.deepEqual(subset(keySet(stubCheck.result), keySet(realCheck.result)), [], "fake-engine check result");
  assert.equal(parseCheckVerdict(stubCheck).ok, true);
  const stubSeal = runStub("fake-engine.mjs", { command: "verify_seal", pdfPath: doc });
  const realSeal = native.verify_seal.find((e: any) => e.pdf.endsWith("clean-sealed.pdf")).reply;
  assert.deepEqual(subset(keySet(stubSeal), keySet(realSeal)), [], "fake-engine verify_seal");
  assert.equal(parseSealReply(stubSeal).ok, true);
});

test("native goldens: the real redaction audits (a v2 pass, and a real review_required) are read; the pass carries the whole nested result and only the trial notice as a warning", async () => {
  const pass = native.redact_entities[0].reply.audit;
  const review = native.redact[0].reply.audit;
  assert.equal(parseRedactAudit(pass).ok, true);
  assert.equal(parseRedactAudit(review).ok, true);
  assert.equal(pass.verdict, "pass");
  assert.equal(review.verdict, "fail");
  assert.equal(review.userVerdict, "needs_review");
  assert.deepEqual(pass.warnings.filter((w: string) => !w.startsWith("Marked as evaluation output.")), []);
  // The fake engine's redaction audit is read too (it is what the leak-canary suite drives).
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-stubs-redact-"));
  const doc = path.join(dir, "doc.txt");
  writeFileSync(doc, "x");
  const fake = runStub("fake-engine.mjs", { command: "redact", pdfPath: doc, outputPath: path.join(dir, "out.txt"), regions: [{ page: 0, x: 1, y: 2, width: 3, height: 4 }] });
  assert.equal(parseRedactAudit(fake.audit).ok, true);
});

// omitly#2057 step 2 (engine): every real scan reply, native and wasm, carries `coverage.large_image_pages`
// (a page-number list, sorted, distinct, inside `raster_pages` and outside `raster_only_pages`). Every test PDF of
// the repository is `[]`: none holds a large image beside text (the image-only scan, au-corpus 05, is held by
// `raster_only_pages` already, so it is not listed here too). The strict parsers read the key from MR B on.
test("goldens: every real scan reply carries large_image_pages, empty for the repository's test PDFs except E", () => {
  const covs: { where: string; cov: any }[] = [
    ...native.find.map((e: any) => ({ where: `native find ${e.pdf}`, cov: e.reply.coverage })),
    ...wasm.scan.map((e: any) => ({ where: `wasm scan ${e.pdf}`, cov: e.reply.coverage })),
  ];
  assert.ok(covs.length >= 18);
  for (const { where, cov } of covs) {
    assert.ok(Array.isArray(cov.large_image_pages), `${where}: large_image_pages is present`);
    // omitly#2057 MR B: `[]` for every golden except E, the pasted image beside text (contract C6b).
    assert.deepEqual(cov.large_image_pages, where.includes("large-image-2057/E-pasted") ? [0] : [], where);
    const sorted = [...cov.large_image_pages].sort((a: number, b: number) => a - b);
    assert.deepEqual(cov.large_image_pages, sorted, where);
    for (const p of cov.large_image_pages) {
      assert.ok(cov.raster_pages.includes(p) && !cov.raster_only_pages.includes(p), where);
    }
  }
});

/**
 * omitly#2067: the MCPB bundle's `check_redaction` returns the full server's structured result — `checkRedactionOutputSchema` in
 * ../../src/index.ts: scanComplete, clean, totalFindings, byKind, regions, survivors, offPage, coverage, verdict, outcome and evaluation —
 * built by `structuredCheck` (verdict.js) from what the check pipeline already computed. Run by `node --test mcpb/server/*.test.js`.
 *
 * The pure function is driven over a table of scan replies x check replies, each put through the SAME exported pieces the bundle's
 * `runCheckPipeline` uses (index.js itself cannot be loaded here: it serves stdio as it loads), and its result is held to the full
 * server's own exported schema when the build is present. The last test starts the real bundle server over stdio with the real wasm.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { cpSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { parseScanReply, parseCheckVerdict, scanLegOf, checkLegOf, disclosureLabel } = require("./replies.js");
const { passOutcome, isFailure } = require("./outcome.js");
const { applyScanToVerdict, reconcileVerdict, structuredCheck, structuredViolation, sourceCategory, engineLine } = require("./verdict.js");

const OUTCOMES = ["safe_to_send", "needs_review", "not_a_pass", "incomplete"];
const KEYS = ["scanComplete", "clean", "totalFindings", "byKind", "regions", "survivors", "offPage", "coverage", "verdict", "outcome", "evaluation"];
const REGION_KEYS = ["page", "x", "y", "width", "height", "kind", "preview"];
const SECTIONS = ["checked", "notChecked", "problems", "review", "information", "decisions", "reasons"];
const RESULT_KEYS = ["state", "blocking", "summary", "pagesTotal", "pagesRead", ...SECTIONS, "checkedAt", "omitlyVersion", "sha256", "sizeBytes", "decisionChannel"];
const COVERAGE_KEYS = ["pagesScanned", "pagesTotal", "notScanned", "priorRevisionsScanned", "metadataScanned", "acroformScanned", "attachmentsScanned", "formXobjectsScanned", "annotationAppearancesScanned", "pagesFailedCount", "pagesWithLargeImages"];
const SNAP = "a".repeat(64);
const UNAVAILABLE = { verdict: "cannot_verify", blocking: false, result: null, reason_code: "check_unavailable" };

/** A COMPLETED check pipeline result, built as `runCheckPipeline` in index.js builds it, on the same exported pieces: the scan reply
 *  through its strict parser, the check reply through its contract, the one issuer, then the verdict rules. null where the pipeline stops
 *  at row 0 (the bundle returns isError, text only, and builds no result). */
function pipeline(scanReply, checkReply) {
  const parsed = parseScanReply(scanReply, { engine: "wasm" });
  if (!parsed.ok) return null;
  const engineVerdict = parseCheckVerdict(checkReply).ok ? checkReply : UNAVAILABLE;
  if (engineVerdict.reason_code === "check_unavailable") return null;
  const leg = scanLegOf(parsed.value, "wasm");
  const issued = passOutcome({ check: checkLegOf(engineVerdict), scan: leg, snapshotSha256: SNAP });
  if (isFailure(issued)) return null;
  const complete = leg.topComplete === true && leg.covComplete === true;
  const facts = { found: parsed.value.total, complete, survivors: parsed.value.survivors.length };
  const verdict = reconcileVerdict(applyScanToVerdict(engineVerdict, facts), issued);
  return { ok: true, issued, engineVerdict, verdict, res: scanReply, parsed, complete, facts };
}

// The wasm's replies, in their own shape. Every coverage key the scan sends (contract C6), a one-page file read whole.
const COV = {
  pages_total: 1, pages_scanned: 1, pages_failed: [], not_scanned: [], prior_revisions_scanned: false, metadata_scanned: false, acroform_scanned: false, attachments_scanned: false,
  form_xobjects_scanned: 0, annotation_appearances_scanned: 0, raster_pages: [], raster_only_pages: [], large_image_pages: [], survivor_pages_failed: [], prior_revisions_failed: [], embedded_streams_failed: 0,
  acroform_tree_incomplete: false, xmp_stream_unread: false, attachment_content_unread: false, attachment_tree_unread: false, scan_complete: true,
};
const scan = (over = {}) => ({ ok: true, scan_complete: true, count: 0, clean: true, total_findings: 0, regions: [], survivors: [], off_page: [], coverage: { ...COV }, ...over });
const leak = { page: 0, kind: "email", preview: "••.••••@••••••e.com", x: 171.364, y: 676.4, width: 121.548, height: 14.4 };

/** [label, the scan's reply, whether the scan read the whole file]. */
const SCANS = [
  ["a clean, complete scan", scan(), true],
  ["findings on the page", scan({ clean: false, count: 2, total_findings: 2, regions: [leak, { ...leak, kind: "card", preview: "•••• •••• •••• 1111" }] }), true],
  ["text under a redaction mark", scan({ clean: false, count: 0, total_findings: 1, survivors: [{ ...leak, under_redaction: true }] }), true],
  [
    "off-page findings",
    scan({
      clean: false, count: 0, total_findings: 2,
      off_page: [{ source: "prior-revision", kind: "tfn", preview: "••• ••• ••2 587" }, { source: "attachment:secret-notes.txt", kind: "email", preview: "•••@••••.•••" }],
    }),
    true,
  ],
  [
    "a page and a stream that could not be read",
    scan({
      scan_complete: false, clean: false,
      coverage: {
        ...COV, pages_scanned: 0, pages_failed: [0], survivor_pages_failed: [0], embedded_streams_failed: 1, scan_complete: false,
        not_scanned: ["1 embedded content stream(s) that failed to parse or could not be fully decoded", "attachment 'secret-notes.txt' was truncated"],
      },
    }),
    false,
  ],
  ["completeness not reported", scan({ scan_complete: undefined, coverage: { ...COV, scan_complete: undefined } }), false],
];

/** The wasm `check`'s result, in its own shape (camelCase; `canWrite`, `producer` and `report` are the engine's own). */
const result = (state, over = {}) => ({
  state, blocking: false, summary: "Every mandatory check that applies to this file passed. 1 page checked.",
  pagesTotal: 1, pagesRead: 1,
  checked: [{ text: "No text found under any black or white box (1 page)" }], notChecked: [], problems: [], review: [], information: [], decisions: [], reasons: [],
  checkedAt: "2026-11-13T01:00:00Z", omitlyVersion: "5.6.6", sha256: SNAP, sizeBytes: 630, canWrite: false, producer: null, decisionChannel: "none",
  ...over,
});

/** [label, the check's reply]. */
const CHECKS = [
  ["the engine's Safe to Send, bound to the bytes", { verdict: "safe_to_send", blocking: false, result: result("safe_to_send"), report: null, reason_code: null }],
  [
    "Needs Review, not blocking",
    {
      verdict: "needs_review", blocking: false, report: null, reason_code: null,
      result: result("needs_review", {
        summary: "No problems found, but 1 item needs a person to look at it before this file is sent. 1 page checked.",
        review: [{ text: "Page content is an image only on page 1, so any text there was not read.", pages: [1] }],
      }),
    },
  ],
  [
    "Needs Review, blocking",
    {
      verdict: "needs_review", blocking: true, report: null, reason_code: null,
      result: result("needs_review", {
        blocking: true, summary: "This file should not be sent. 1 check found content a reader can recover. 1 page checked.", checked: [],
        problems: [{ text: "Text is still in the file under a painted box on page 1. Anyone can copy it out.", pages: [1] }],
      }),
    },
  ],
  [
    "Cannot Verify with its result (an encrypted file)",
    {
      verdict: "cannot_verify", blocking: false, report: null, reason_code: null,
      result: result("cannot_verify", {
        summary: "Omitly could not complete every check, so it cannot say whether this file is safe to send.", pagesTotal: 0, pagesRead: 0, checked: [],
        reasons: [{ text: "The file is password-protected (encrypted), so its contents could not be read. Remove the password (save a copy without one) and check that copy." }],
      }),
    },
  ],
  ["a refusal: Cannot Verify, no result, input_too_large", { verdict: "cannot_verify", blocking: false, result: null, report: null, reason_code: "input_too_large" }],
];

/** Every scan x check pair with its pipeline result and its structured result. */
function rows() {
  const out = [];
  for (const [scanName, sc, complete] of SCANS) {
    for (const [checkName, ck] of CHECKS) {
      const p = pipeline(sc, ck);
      if (!p) continue;
      out.push({ name: `${scanName} / ${checkName}`, scan: sc, complete, p, s: structuredCheck(p) });
    }
  }
  return out;
}

const pick = (r) => ({ page: r.page, x: r.x, y: r.y, width: r.width, height: r.height, kind: r.kind, preview: r.preview });
const line = (i) => (i.pages === undefined ? { text: i.text } : { text: i.text, pages: i.pages });

function deepFreeze(v) {
  if (!v || typeof v !== "object") return v;
  Object.freeze(v);
  for (const x of Object.values(v)) deepFreeze(x);
  return v;
}

test("every scan x check: the structured result carries the pipeline's own outcome and scan fact, and never Safe to Send beside a finding", () => {
  let rowsSeen = 0;
  let passes = 0;
  let withFindings = 0;
  let incomplete = 0;
  let underMark = 0;
  for (const { name, scan: sc, complete, p } of rows()) {
    // The builder is output only: it must not need to change anything it was given.
    const s = structuredCheck(deepFreeze(p));
    rowsSeen += 1;
    assert.deepEqual(Object.keys(s), KEYS, name);
    // `outcome` is the issuer's value, untouched.
    assert.equal(s.outcome, p.issued.outcome, name);
    assert.ok(OUTCOMES.includes(s.outcome), name);
    // `scanComplete` is the scan's own fact: false whenever the scan is not known to have read everything.
    assert.equal(s.scanComplete, p.complete, name);
    assert.equal(s.scanComplete, complete, `${name}: true only when both of the scan's completeness flags are true`);
    const listed = sc.regions.length + sc.survivors.length + sc.off_page.length;
    assert.equal(s.totalFindings, sc.total_findings, name);
    assert.equal(s.clean, sc.total_findings === 0, name);
    assert.equal(s.regions.length + s.survivors.length + s.offPage.length, listed, name);
    // No Safe to Send beside a finding, or beside a scan that did not read everything.
    if (!s.clean || s.totalFindings > 0 || listed > 0 || !s.scanComplete) assert.notEqual(s.verdict.verdict, "safe_to_send", name);
    assert.equal(s.outcome === "safe_to_send", s.verdict.verdict === "safe_to_send", name);
    if (s.survivors.length > 0) assert.equal(s.outcome, "not_a_pass", name);
    if (s.outcome === "safe_to_send") passes += 1;
    if (s.totalFindings > 0) withFindings += 1;
    if (!s.scanComplete) incomplete += 1;
    if (s.survivors.length > 0) underMark += 1;
    // Masked previews only, and only the known fields.
    assert.deepEqual(s.regions, sc.regions.map(pick), name);
    assert.deepEqual(s.survivors, sc.survivors.map(pick), name);
    assert.deepEqual(s.offPage, sc.off_page.map((f) => ({ source: sourceCategory(f.source), kind: f.kind, preview: f.preview })), name);
    for (const r of [...s.regions, ...s.survivors]) {
      assert.deepEqual(Object.keys(r), REGION_KEYS, name);
      assert.ok(typeof r.preview === "string" && r.preview.includes("•"), `${name}: the preview is the engine's mask`);
    }
    for (const f of s.offPage) assert.deepEqual(Object.keys(f), ["source", "kind", "preview"], name);
    const tally = {};
    for (const r of [...sc.regions, ...sc.survivors, ...sc.off_page]) tally[r.kind] = (tally[r.kind] ?? 0) + 1;
    assert.deepEqual(s.byKind, tally, name);
    // Coverage: the scan's own counts and flags, and for what was not scanned the text's label for each line.
    const cov = sc.coverage;
    const pagesLine = cov.pages_failed.length ? [`${cov.pages_failed.length} page(s) that could not be parsed`] : [];
    assert.deepEqual(s.coverage, {
      pagesScanned: cov.pages_scanned,
      pagesTotal: cov.pages_total,
      notScanned: [...new Set([...cov.not_scanned.map(disclosureLabel), ...pagesLine])],
      priorRevisionsScanned: !!cov.prior_revisions_scanned,
      metadataScanned: !!cov.metadata_scanned,
      acroformScanned: !!cov.acroform_scanned,
      attachmentsScanned: !!cov.attachments_scanned,
      formXobjectsScanned: cov.form_xobjects_scanned,
      annotationAppearancesScanned: cov.annotation_appearances_scanned,
      pagesFailedCount: cov.pages_failed.length,
      pagesWithLargeImages: cov.large_image_pages.length,
    }, name);
    assert.equal(s.evaluation, true, `${name}: the free tier on every result`);
    // The verdict is the one the text prints, in the output form: its word, blocking and reason code as they stand.
    assert.deepEqual(Object.keys(s.verdict), ["verdict", "blocking", "result", "reason_code"], name);
    assert.equal(s.verdict.verdict, p.verdict.verdict, name);
    assert.equal(s.verdict.blocking, p.verdict.blocking, name);
    assert.equal(s.verdict.reason_code, p.verdict.reason_code ?? null, name);
    assert.equal(s.verdict.result === null, p.verdict.result === null, name);
    if (p.verdict.result) {
      assert.deepEqual(Object.keys(s.verdict.result), RESULT_KEYS, name);
      for (const k of ["state", "blocking", "summary", "pagesTotal", "pagesRead", "checkedAt", "omitlyVersion", "sha256", "sizeBytes"]) assert.equal(s.verdict.result[k], p.verdict.result[k], `${name}: verdict.result.${k}`);
      for (const k of SECTIONS) assert.deepEqual(s.verdict.result[k], p.verdict.result[k].map(line), `${name}: verdict.result.${k}`);
      assert.equal(s.verdict.result.decisionChannel, "none", name);
    }
    assert.ok(!/"(canWrite|producer|report)"/.test(JSON.stringify(s.verdict)), `${name}: the engine's own fields stay with the engine`);
  }
  assert.equal(rowsSeen, SCANS.length * CHECKS.length, "every pair here is a completed check: a row-0 reply has no result to build");
  assert.ok(passes >= 1 && withFindings >= 1 && incomplete >= 1 && underMark >= 1, "the table holds a pass, a result with findings, an incomplete scan and text under a mark");
});

const RAW = "raw.secret@example.test";
const NAME = "secret-notes.txt";

test("only the known fields leave: raw text on an engine region, survivor, off-page entry, check line or not-scanned line never reaches the result", () => {
  // The real wasm sends none of these extra fields; they are what a regressed engine might add, and the strict parsers let them through.
  const region = { ...leak, text: RAW, value: RAW, raw_text: RAW, matched: RAW, under_redaction: true };
  const sc = scan({
    scan_complete: false, clean: false, count: 1, total_findings: 3, raw: RAW, regions: [region], survivors: [region],
    off_page: [{ source: `attachment:${NAME}`, kind: "email", preview: "•••@••••.•••", text: RAW, filename: NAME }],
    coverage: {
      ...COV, pages_scanned: 0, pages_failed: [0], embedded_streams_failed: 1, scan_complete: false,
      not_scanned: [`attachment '${NAME}' was truncated`, `document information, form fields and attachments: could not read ${RAW}`],
    },
  });
  const ck = {
    verdict: "needs_review", blocking: false, extra: RAW, rawText: RAW, reason_code: null, report: { text: RAW },
    result: result("needs_review", { review: [{ text: "Look at this page", pages: [1], rawText: RAW }], canWrite: "yes", producer: RAW }),
  };
  const p = pipeline(sc, ck);
  assert.ok(p, "the replies pass the bundle's strict parsers");
  const s = structuredCheck(p);
  const json = JSON.stringify(s);
  assert.ok(!json.includes(RAW), `raw document text reached the result:\n${json}`);
  assert.ok(!json.includes(NAME), `an attachment's name reached the result:\n${json}`);
  assert.deepEqual(s.regions, [pick(region)]);
  assert.deepEqual(s.survivors, [pick(region)]);
  assert.deepEqual(s.offPage, [{ source: "attachment", kind: "email", preview: "•••@••••.•••" }]);
  // Not-scanned lines show as the fixed labels the text prints (replies.js `disclosureLabel`), plus the server's own line for a failed page.
  assert.deepEqual(Object.keys(s.coverage), COVERAGE_KEYS);
  assert.deepEqual(s.coverage.notScanned, ["an attachment", "document information, form fields and attachments", "1 page(s) that could not be parsed"]);
  assert.deepEqual(s.verdict.result.review, [{ text: "Look at this page", pages: [1] }]);
  assert.ok(!/"(canWrite|producer|report|rawText|extra)"/.test(JSON.stringify(s.verdict)), JSON.stringify(s.verdict));
});

test("an off-page source is its category, and decisionChannel is read from its closed set", () => {
  const offPage = (source) => scan({ clean: false, count: 0, total_findings: 1, off_page: [{ source, kind: "email", preview: "•••@••••.•••" }] });
  for (const [source, want] of [
    ["prior-revision", "revision"], ["form-field", "form"], ["form-xobject:page1/X1", "form-xobject"], ["annotation:page1", "annotation"],
    ["metadata:Author", "metadata"], ["metadata:XMP", "metadata"], ["attachment:secret-notes.txt", "attachment"], ["something-else:with-a-name", "other"],
  ]) {
    const s = structuredCheck(pipeline(offPage(source), CHECKS[1][1]));
    assert.deepEqual(s.offPage, [{ source: want, kind: "email", preview: "•••@••••.•••" }], source);
  }
  assert.equal(sourceCategory(undefined), "other");
  assert.equal(sourceCategory(42), "other");
  // The full server refuses a result whose decisionChannel is outside the set; this bundle's pipeline reads that reply as any other, so
  // the structured result says "none sent" (null) for it rather than carry an engine string the schema has no room for.
  for (const [sent, want] of [["none", "none"], ["cli", "cli"], ["human-desktop", "human-desktop"], ["mcp-agent", "mcp-agent"], [undefined, null], ["robot 078-05-1120", null]]) {
    const r = result("needs_review");
    if (sent === undefined) delete r.decisionChannel;
    else r.decisionChannel = sent;
    const s = structuredCheck(pipeline(scan(), { verdict: "needs_review", blocking: false, result: r, report: null, reason_code: null }));
    assert.equal(s.verdict.result.decisionChannel, want, String(sent));
    assert.ok(!JSON.stringify(s).includes("robot"), String(sent));
  }
});

// ---- a row that can tell fields apart -------------------------------------------------------------------------------------------
// The table above cannot. On every row pagesRead equals pagesTotal, the seven sections are empty, the coverage flags are all false and the
// counts are all zero, so a wrong mapping (`pagesRead: r.pagesTotal`) or two swapped sections passed it. The row below gives each of those
// fields a value of its own, and every assertion is against a value written here, never against the reply through the code's own mapping.
// No real reply lists a line under all seven headings; that is the point of this one.

test("every field by its own value: three of five pages read, a distinct line in each of the seven sections, every coverage flag set", () => {
  // A Needs Review may read fewer pages than the file has: `parseCheckVerdict` requires pagesRead == pagesTotal for a pass only.
  const sc = scan({
    scan_complete: false, clean: false, count: 1, total_findings: 2,
    regions: [{ page: 1, kind: "email", preview: "•••e@example.com", x: 72, y: 612.5, width: 121.5, height: 14.4 }],
    off_page: [{ source: "form-field:owner", kind: "tfn", preview: "••• ••• ••2 587" }],
    // Four pages read and one that was not. The scan's own rule is pages_scanned + pages_failed == pages_total, and a failed page means it
    // did not read everything, so this scan is not complete.
    coverage: {
      ...COV, pages_total: 5, pages_scanned: 4, pages_failed: [4], scan_complete: false,
      prior_revisions_scanned: true, metadata_scanned: true, acroform_scanned: true, attachments_scanned: true,
      form_xobjects_scanned: 2, annotation_appearances_scanned: 3,
    },
  });
  const ck = {
    verdict: "needs_review", blocking: false, report: null, reason_code: null,
    result: result("needs_review", {
      summary: "No problems found, but 2 items need a person to look at them before this file is sent. 3 of 5 pages checked.",
      pagesTotal: 5, pagesRead: 3,
      checked: [{ text: "No text found under any black or white box (3 pages)", pages: [1, 2, 3] }],
      notChecked: [{ text: "Pages 4 and 5 could not be read, so nothing here covers them.", pages: [4, 5] }],
      problems: [{ text: "Text is still in the file under a painted box on page 2. Anyone can copy it out.", pages: [2] }],
      review: [{ text: "Page 1 is an image only, so any text there was not read.", pages: [1] }],
      information: [{ text: "The file has 2 attachments, and both were read.", pages: [3] }],
      decisions: [{ text: "The person accepted 2 proposals, on pages 1 and 3.", pages: [1, 3] }],
      reasons: [{ text: "Page 5 is encrypted, so its text could not be read.", pages: [5] }],
      checkedAt: "2026-12-01T09:30:00Z", sizeBytes: 48213, decisionChannel: "mcp-agent",
    }),
  };
  const p = pipeline(sc, ck);
  assert.ok(p, "the replies pass the bundle's strict parsers");
  const s = structuredCheck(p);
  // Written out again by hand, not read back off `ck`. Within the verdict's result no two fields share a value (5 is not 3, and neither is
  // the scan's 4; every section's text and page list is its own). In coverage only the four scanned flags do: all true.
  const WANT = {
    scanComplete: false,
    clean: false,
    totalFindings: 2,
    byKind: { email: 1, tfn: 1 },
    regions: [{ page: 1, x: 72, y: 612.5, width: 121.5, height: 14.4, kind: "email", preview: "•••e@example.com" }],
    survivors: [],
    offPage: [{ source: "form", kind: "tfn", preview: "••• ••• ••2 587" }],
    coverage: {
      pagesScanned: 4,
      pagesTotal: 5,
      notScanned: ["1 page(s) that could not be parsed"],
      priorRevisionsScanned: true,
      metadataScanned: true,
      acroformScanned: true,
      attachmentsScanned: true,
      formXobjectsScanned: 2,
      annotationAppearancesScanned: 3,
      pagesFailedCount: 1,
      pagesWithLargeImages: 0,
    },
    verdict: {
      verdict: "needs_review",
      blocking: false,
      reason_code: null,
      result: {
        state: "needs_review",
        blocking: false,
        summary: "No problems found, but 2 items need a person to look at them before this file is sent. 3 of 5 pages checked.",
        pagesTotal: 5,
        pagesRead: 3,
        checked: [{ text: "No text found under any black or white box (3 pages)", pages: [1, 2, 3] }],
        // The second line is the pipeline's own for a scan that did not read everything (verdict.js `applyScanToVerdict`), not the engine's.
        notChecked: [
          { text: "Pages 4 and 5 could not be read, so nothing here covers them.", pages: [4, 5] },
          { text: "The pattern scan could not read all of this file, so nothing here covers the part it could not read." },
        ],
        problems: [{ text: "Text is still in the file under a painted box on page 2. Anyone can copy it out.", pages: [2] }],
        review: [{ text: "Page 1 is an image only, so any text there was not read.", pages: [1] }],
        information: [{ text: "The file has 2 attachments, and both were read.", pages: [3] }],
        decisions: [{ text: "The person accepted 2 proposals, on pages 1 and 3.", pages: [1, 3] }],
        reasons: [{ text: "Page 5 is encrypted, so its text could not be read.", pages: [5] }],
        checkedAt: "2026-12-01T09:30:00Z",
        omitlyVersion: "5.6.6",
        sha256: SNAP,
        sizeBytes: 48213,
        decisionChannel: "mcp-agent",
      },
    },
    outcome: "needs_review",
    evaluation: true,
  };
  assert.deepEqual(Object.keys(s), KEYS);
  for (const key of KEYS.filter((k) => k !== "verdict")) assert.deepEqual(s[key], WANT[key], key);
  assert.deepEqual(Object.keys(s.verdict), ["verdict", "blocking", "result", "reason_code"]);
  for (const key of ["verdict", "blocking", "reason_code"]) assert.deepEqual(s.verdict[key], WANT.verdict[key], `verdict.${key}`);
  assert.deepEqual(Object.keys(s.verdict.result), RESULT_KEYS);
  for (const key of RESULT_KEYS) assert.deepEqual(s.verdict.result[key], WANT.verdict.result[key], `verdict.result.${key}`);
});

// ---- the last line: the plugin's own refusal of a result that contradicts itself ----------------------------------------------------------
// The plugin refuses its own result through `superRefine` on `checkRedactionOutputSchema` (src/index.ts); `structuredViolation` is that
// rule, and `check_redaction` returns a fixed refusal when it fires. Each rule below is given results that only IT can refuse, so a reason
// proves that rule fired. None can fire on a real pipeline's result: the two that stand return null.

/** A real structured result: the pipeline over the table's scan `i` and check `j`. */
const fromTable = (i, j) => structuredCheck(pipeline(SCANS[i][1], CHECKS[j][1]));

test("the last line (a): Safe to Send beside anything that denies a pass is refused", () => {
  const pass = fromTable(0, 0);
  assert.equal(pass.outcome, "safe_to_send");
  // The real pass, with one thing that denies a pass put back each time and the verdict left saying Safe to Send.
  const denies = [
    ["`clean` is false", { clean: false }],
    ["a finding is counted", { totalFindings: 1 }],
    ["a region is listed", { regions: [leak] }],
    ["a survivor is listed", { survivors: [{ ...leak, under_redaction: true }] }],
    ["an off-page finding is listed", { offPage: [{ source: "metadata:Author", kind: "email", preview: "•••@••••.•••" }] }],
    ["the scan did not read everything", { scanComplete: false }],
  ];
  for (const [what, over] of denies) {
    assert.equal(structuredViolation({ ...pass, ...over }), "a result with findings, or from a scan that did not read everything, cannot carry Safe to Send", what);
  }
});

test("the last line (b): `outcome` and `verdict.verdict` disagreeing about a pass is refused, whichever one says Safe to Send", () => {
  const review = fromTable(1, 1);
  assert.equal(review.outcome, "needs_review");
  assert.equal(review.verdict.verdict, "needs_review");
  assert.equal(structuredViolation({ ...review, outcome: "safe_to_send" }), "outcome and verdict.verdict disagree about a pass", "the outcome says Safe to Send and the verdict does not");
  assert.equal(structuredViolation({ ...fromTable(0, 0), outcome: "needs_review" }), "outcome and verdict.verdict disagree about a pass", "the verdict says Safe to Send and the outcome does not");
});

test("the last line (c): text under a redaction mark beside an outcome other than `not_a_pass` is refused", () => {
  const underTheMark = fromTable(2, 2);
  assert.equal(underTheMark.survivors.length, 1);
  assert.equal(underTheMark.verdict.verdict, "needs_review");
  for (const outcome of ["needs_review", "incomplete"]) {
    assert.equal(structuredViolation({ ...underTheMark, outcome }), "text confirmed under a redaction mark is not a pass", outcome);
  }
});

test("the last line refuses nothing that stands: a clean Safe to Send and a Needs Review with findings both return null", () => {
  const pass = fromTable(0, 0);
  assert.equal(pass.outcome, "safe_to_send");
  assert.equal(structuredViolation(pass), null);
  const review = fromTable(1, 1);
  assert.equal(review.outcome, "needs_review");
  assert.equal(review.totalFindings, 2);
  assert.equal(structuredViolation(review), null);
});

test("a copied field is copied as sent: an unmasked preview and a line carrying a name reach the structured result unchanged", () => {
  // Masking belongs to the ENGINE (the wasm's `mask_preview`), not to this server. The full server's structured result keeps an unmasked
  // preview and an engine line raw as well (src/index.ts `toOutputRegion`, `buildCheckResult`); only the TEXT sanitises them (`textRegions`,
  // `engineLine`). The extension does what the plugin does. Issue #2058 is where those raw values are questioned: this test pins today's
  // behaviour on both, so a change to either shows up here. No real wasm reply looks like this one.
  const sc = scan({
    clean: false, count: 1, total_findings: 1,
    regions: [{ ...leak, preview: "jane@example.com" }],
  });
  const ck = {
    verdict: "needs_review", blocking: false, report: null, reason_code: null,
    result: result("needs_review", {
      summary: "No problems found, but 1 item needs a person to look at it before this file is sent. 1 page checked.",
      review: [{ text: "Page 1 names the sender as Madeup Person.", pages: [1] }],
    }),
  };
  const p = pipeline(sc, ck);
  assert.ok(p, "the replies pass the bundle's strict parsers");
  const s = structuredCheck(p);
  assert.deepEqual(s.regions, [{ page: 0, x: 171.364, y: 676.4, width: 121.548, height: 14.4, kind: "email", preview: "jane@example.com" }]);
  assert.deepEqual(s.verdict.result.review, [{ text: "Page 1 names the sender as Madeup Person.", pages: [1] }]);
});

test("the result parses with the full server's own checkRedactionOutputSchema (when the build is present), and that schema is not vacuous", async (t) => {
  const built = path.join(__dirname, "..", "..", "dist", "index.js");
  if (!existsSync(built)) return t.skip("no dist/index.js (run tsc): the full server's schema could not be applied");
  const { checkRedactionOutputSchema } = await import(pathToFileURL(built).href);
  const table = rows();
  for (const { name, s } of table) {
    const parsed = checkRedactionOutputSchema.safeParse(s);
    assert.ok(parsed.success, `${name}: ${parsed.success ? "" : JSON.stringify(parsed.error.issues)}\n${JSON.stringify(s)}`);
  }
  assert.equal(table.length, SCANS.length * CHECKS.length);
  // Negative controls: the same schema refuses an engine-only field, and refuses Safe to Send beside a finding.
  const withResult = table.find((row) => row.s.verdict.result !== null);
  const withFindings = table.find((row) => row.s.totalFindings > 0);
  assert.ok(withResult && withFindings, "the table holds a result with lines and one with findings");
  const forged = { ...withResult.s, verdict: { ...withResult.s.verdict, result: { ...withResult.s.verdict.result, canWrite: false } } };
  assert.equal(checkRedactionOutputSchema.safeParse(forged).success, false, "the schema refuses an engine-only field");
  const beside = { ...withFindings.s, verdict: { ...withFindings.s.verdict, verdict: "safe_to_send" } };
  assert.equal(checkRedactionOutputSchema.safeParse(beside).success, false, "the schema refuses Safe to Send beside a finding");
});

// ---- the real bundle server: the full structured result beside the unchanged text -----------------------------------------------------------------

const OMITLY_MCP = path.join(__dirname, "..", "..");
const NODE_MODULES = path.join(OMITLY_MCP, "node_modules");
const WASM_DIR = path.join(OMITLY_MCP, "wasm");
const FIXTURES = path.join(OMITLY_MCP, "..", "tests", "fixtures");

const NO_FIXTURES = "no tests/fixtures next to this package";

/** What the real-server test needs, as the reason it cannot run: the first missing thing, or false. */
const MISSING = !existsSync(NODE_MODULES)
  ? "no node_modules (run npm ci)"
  : !existsSync(path.join(WASM_DIR, "leakcheck_wasm.js"))
    ? "no wasm (run `npm run build:wasm`)"
    : !existsSync(FIXTURES)
      ? NO_FIXTURES
      : false;
// No fixtures is the public mirror's normal state, so it skips there as every fixture-reading test does. The other two are a build that
// did not happen: under CI the test runs and fails on them instead (an oracle that could not run is not a pass), and skips elsewhere.
const SKIP = MISSING === NO_FIXTURES || !process.env.CI ? MISSING : false;

/** A copy of this server directory beside the bundled wasm, started over stdio with `fixtureRel` byte for byte as its document. The wasm
 *  is loaded from ../wasm beside index.js, so a private copy of both is used: it never races another test file's copy. */
async function start(fixtureRel) {
  const { Client } = require("@modelcontextprotocol/client");
  const { StdioClientTransport } = require("@modelcontextprotocol/client/stdio");
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-mcpb-2067-")));
  const app = path.join(root, "app");
  mkdirSync(path.join(app, "server"), { recursive: true });
  for (const f of readdirSync(__dirname)) if (f.endsWith(".js") && !f.endsWith(".test.js")) copyFileSync(path.join(__dirname, f), path.join(app, "server", f));
  copyFileSync(path.join(__dirname, "..", "manifest.json"), path.join(app, "manifest.json"));
  cpSync(WASM_DIR, path.join(app, "wasm"), { recursive: true });
  let nodePath;
  try {
    symlinkSync(NODE_MODULES, path.join(app, "node_modules"));
  } catch {
    nodePath = NODE_MODULES; // no symlink privilege (Windows without it): CommonJS `require` also searches NODE_PATH
  }
  const doc = path.join(root, "doc.pdf");
  copyFileSync(path.join(FIXTURES, fixtureRel), doc);
  const client = new Client({ name: "mcpb-2067", version: "0.0.0" });
  try {
    await client.connect(
      new StdioClientTransport({ command: process.execPath, args: [path.join(app, "server", "index.js")], env: { ...process.env, OMITLY_ALLOWED_DIR: root, ...(nodePath ? { NODE_PATH: nodePath } : {}) }, stderr: "ignore" }),
    );
  } catch (e) {
    rmSync(root, { recursive: true, force: true });
    throw e;
  }
  const remove = () => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  return {
    call: (name) => client.callTool({ name, arguments: { pdfPath: doc } }),
    close: async () => {
      try {
        await client.close();
      } finally {
        remove();
      }
    },
  };
}

const textOf = (res) => (res.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");

test("the real bundle server: check_redaction returns the full structured result beside its text, with masked previews only", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  const built = path.join(OMITLY_MCP, "dist", "index.js");
  const schema = existsSync(built) ? (await import(pathToFileURL(built).href)).checkRedactionOutputSchema : null;

  // A file with nothing sensitive-looking in it: a pass, on every field a reader branches on.
  const clean = await start("clean-text.pdf");
  try {
    const res = await clean.call("check_redaction");
    const text = textOf(res);
    assert.equal(res.isError, false, text);
    const sc = res.structuredContent;
    assert.deepEqual(Object.keys(sc), KEYS, text);
    assert.equal(sc.outcome, "safe_to_send", text);
    assert.equal(sc.scanComplete, true, text);
    assert.equal(sc.clean, true, text);
    assert.equal(sc.totalFindings, 0, text);
    assert.deepEqual(sc.byKind, {}, text);
    assert.deepEqual([sc.regions, sc.survivors, sc.offPage], [[], [], []], text);
    assert.equal(sc.evaluation, true, text);
    assert.equal(sc.verdict.verdict, "safe_to_send", text);
    assert.equal(sc.verdict.blocking, false, text);
    assert.equal(sc.verdict.reason_code, null, text);
    const r = sc.verdict.result;
    assert.equal(r.state, "safe_to_send", text);
    assert.equal(r.pagesTotal, 1, text);
    assert.equal(r.pagesRead, 1, text);
    assert.deepEqual([r.problems, r.review, r.decisions, r.reasons], [[], [], [], []], text);
    assert.ok(r.checked.length > 0 && r.notChecked.length > 0, text);
    assert.equal(r.decisionChannel, "none", text);
    assert.equal(r.sha256.length, 64, text);
    // The structured verdict is the text's: the same page count, and the same lines.
    assert.match(text, /✅ Safe to Send/);
    assert.ok(text.includes(`${r.pagesTotal} page checked.`), text);
    for (const key of ["checked", "notChecked"]) for (const i of r[key]) assert.ok(text.includes(engineLine(i.text)), `${key}: ${i.text}\n${text}`);
    if (schema) assert.ok(schema.safeParse(sc).success, JSON.stringify(sc));
  } finally {
    await clean.close();
  }

  // A file with a made-up email address under a drawn box: text under a mark, so not a pass; the masked previews and nothing raw.
  const covered = await start("covered-text.pdf");
  try {
    const res = await covered.call("check_redaction");
    const text = textOf(res);
    assert.equal(res.isError, false, text);
    const sc = res.structuredContent;
    assert.deepEqual(Object.keys(sc), KEYS, text);
    assert.equal(sc.outcome, "not_a_pass", text);
    assert.equal(sc.scanComplete, true, text);
    assert.equal(sc.clean, false, text);
    assert.equal(sc.totalFindings, 2, text);
    assert.deepEqual(sc.byKind, { email: 2 }, text);
    assert.deepEqual([sc.regions.length, sc.survivors.length, sc.offPage.length], [1, 1, 0], text);
    assert.equal(sc.evaluation, true, text);
    assert.equal(sc.verdict.verdict, "needs_review", text);
    assert.equal(sc.verdict.blocking, true, text);
    assert.equal(sc.verdict.result.state, "needs_review", text);
    assert.equal(sc.verdict.result.pagesTotal, 1, text);
    assert.equal(sc.verdict.result.pagesRead, 1, text);
    const json = JSON.stringify(sc);
    // tests/fixtures/covered-text.pdf holds this address (scripts/pre-send-eval/fixtures.mjs): it must leave neither way.
    for (const raw of ["zz.fake@example.com", "zz.fake", "Fake Person"]) assert.ok(!json.includes(raw), `${raw} reached the structured result:\n${json}`);
    assert.ok(!text.includes("zz.fake"), text);
    for (const rg of [...sc.regions, ...sc.survivors]) {
      assert.deepEqual(Object.keys(rg), REGION_KEYS, text);
      assert.equal(rg.page, 0, text);
      assert.equal(rg.kind, "email", text);
      assert.ok(typeof rg.preview === "string" && rg.preview.includes("•"), `${JSON.stringify(rg)}: the preview is the engine's mask`);
      // ... and it is the same masked preview the text prints.
      assert.ok(text.includes(JSON.stringify(rg.preview)), `${rg.preview}\n${text}`);
    }
    for (const key of ["problems", "review"]) for (const i of sc.verdict.result[key]) assert.ok(text.includes(engineLine(i.text)), `${key}: ${i.text}\n${text}`);
    if (schema) assert.ok(schema.safeParse(sc).success, JSON.stringify(sc));
  } finally {
    await covered.close();
  }
});

/**
 * docs/pass-contract.md v0.2.6 (omitly#2057 step 2, C6b): a page whose images are large, or could not be measured, caps `check_redaction` at
 * `needs_review`; the text says so (W18, W19) and `coverage.pagesWithLargeImages` counts the pages. The bundle and overlay:
 * mcpb/server/pass-contract-v026.test.js.
 *
 *  - T19: the REAL wasm over the committed fixtures (tests/fixtures/large-image-2057, made by testing/make-large-image-fixtures.mjs, the
 *    Appendix A geometry of the design note). Named `known miss: ...` cases assert a pass the rule accepts, so a rule change flips them on purpose.
 *  - T20: scripted native replies (the version-skew cases) and the parser rules: sorted, distinct, inside raster_pages, outside raster_only_pages,
 *    and the line agrees with the key.
 *  - T21: facts about an MCP from before v0.2.6 beside a newer engine, and the card's refusal.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { engineIncompleteDisclosure } from "./coverage-rule.js";
import { BENIGN_DISCLOSURES, LARGE_IMAGES_LINE, passOutcome, isFailure, WHY, type ScanLeg } from "./outcome.js";
import { parseCheckEnvelope, parseScanReply, scanLegOf } from "./replies.js";
import { buildModel, renderCardHtml, type CardContext } from "./result-card.js";
import { pagesPhrase } from "./verdict-rule.js";
import { assertLead, matcherHits, passShapedPaths } from "./testing/matcher.js";
import { PKG, clone, native, rig, skipFixtures, textOf } from "./testing/rig.js";

const FXDIR = path.join(PKG, "tests", "fixtures", "large-image-2057");
const fx = (name: string) => readFileSync(path.join(FXDIR, `${name}.pdf`));
const W18_P1 = WHY.W18("page 1");
const W19_P1 = WHY.W19("page 1");
const CTX: CardContext = { version: "5.6.9", deviceNoun: "Mac", now: new Date(2026, 11, 8, 9, 0, 0), canOpen: true };
const cardOf = (sc: unknown) => renderCardHtml(buildModel({ arguments: { pdfPath: "/x/a.pdf" } }, { structuredContent: sc, isError: false }, CTX));
const lookOf = (sc: unknown) => /data-look="(\w+)"/.exec(cardOf(sc))![1]!;

/** The invariants of every completed `check_redaction`: the §6.3 matcher over the text, the §6.1 walk, the lead, and (2057) the count. */
function conforms(name: string, res: any) {
  assert.equal(res.isError, false, `${name}: a completed check\n${textOf(res)}`);
  const sc = res.structuredContent;
  assert.deepEqual(matcherHits(textOf(res), sc.outcome), [], `${name}: matcher\n${textOf(res)}`);
  assert.deepEqual(passShapedPaths(sc, sc.outcome), [], `${name}: pass-shaped value beside ${sc.outcome}`);
  assertLead(name, textOf(res), sc.outcome);
  const n = sc.coverage.pagesWithLargeImages;
  assert.ok(n === null || (Number.isInteger(n) && n >= 0), `${name}: pagesWithLargeImages is a count or null`);
  if (n > 0) assert.ok(["needs_review", "not_a_pass"].includes(sc.outcome), `${name}: a count above 0 beside ${sc.outcome}`);
}

// ---- T19: the real wasm ---------------------------------------------------------------------------------------------------------------------------

const CAPPED: [string, string][] = [
  ["E-pasted-300x129", "E"], ["F-pasted-200x86", "F"], ["J-screenshot-451x300", "J"], ["M3-strips-3pt-gutter", "M3"], ["M30-strips-30pt-gutter", "M30"],
  ["X10-pair-10pt-gap", "X10"], ["G2-banner-595x100", "G2"], ["G3-banner-595x70", "G3"], ["S1-searchable-scan-3rd-party", "S1"], ["S2-searchable-scan-OmitlyOCR", "S2"],
];
const PASSING: [string, string][] = [
  ["G1-logo-180x60", "G1"], ["H-signature-150x50", "H"], ["N-logo-plus-signature", "N"], ["X13-pair-13pt-gap", "X13"], ["Z-text-only", "Z"],
];
/** Accepted misses (design note §3.4): they pass today, and the test says so, so #2089 or a rule change flips them on purpose. */
const KNOWN_MISSES: [string, string, string][] = [
  ["L-id-120x40", "L", "one identifier in a 120 x 40 pt image: below the line"],
  ["O-shrunk-scan-100x141", "O", "a whole A4 scan drawn 100 x 141 pt: pixel count is #2089"],
  ["R-split-pair-under-guards", "R", "two 451 x 30 strips 70 pt apart: each under the line, 27,060 pt2 in total"],
];

test("T19 [wasm]: a large image, a cluster of images or a searchable scan caps check_redaction at needs_review with W18 on page 1 and pagesWithLargeImages 1", async () => {
  for (const [file, id] of CAPPED) {
    const r = await rig("wasm", null, { bytes: fx(file) });
    try {
      const res = await r.call("check_redaction");
      conforms(id, res);
      const sc = res.structuredContent;
      assert.equal(sc.outcome, "needs_review", `${id}\n${textOf(res)}`);
      assert.ok(textOf(res).includes(W18_P1), `${id}: the text says W18\n${textOf(res)}`);
      assert.equal(sc.coverage.pagesWithLargeImages, 1, id);
      assert.ok(sc.coverage.notScanned.includes(LARGE_IMAGES_LINE), `${id}: the engine's line is in the raw not-scanned lines`);
      assert.equal(sc.scanComplete, true, `${id}: the page's text was read, so the scan is complete`);
      if (id === "S2") assert.ok(textOf(res).includes("Check verdict: Cannot Verify"), "S2 keeps its W4 Cannot Verify line");
      // the card draws it as a review, never a pass
      assert.equal(lookOf(sc), "review", `${id}: card look`);
    } finally {
      await r.close();
    }
  }
});

test("T19 [wasm]: a small image, two small images and text alone stay safe_to_send with pagesWithLargeImages 0", async () => {
  for (const [file, id] of PASSING) {
    const r = await rig("wasm", null, { bytes: fx(file) });
    try {
      const res = await r.call("check_redaction");
      conforms(id, res);
      assert.equal(res.structuredContent.outcome, "safe_to_send", `${id}\n${textOf(res)}`);
      assert.equal(res.structuredContent.coverage.pagesWithLargeImages, 0, id);
      assert.ok(textOf(res).includes("✅ Safe to Send"), id);
    } finally {
      await r.close();
    }
  }
});

for (const [file, id, why] of KNOWN_MISSES) {
  test(`T19 [wasm] known miss: ${id} (${why}) is safe_to_send; #2089 or a rule change flips this on purpose`, async () => {
    const r = await rig("wasm", null, { bytes: fx(file) });
    try {
      const res = await r.call("check_redaction");
      conforms(`known miss ${id}`, res);
      assert.equal(res.structuredContent.outcome, "safe_to_send", `${id}\n${textOf(res)}`);
      assert.equal(res.structuredContent.coverage.pagesWithLargeImages, 0, id);
    } finally {
      await r.close();
    }
  });
}

test("T19 [wasm]: the image-only scan (fixture A) is held by raster_only_pages as before, not counted as a large image", { skip: skipFixtures }, async () => {
  const r = await rig("wasm", "tests/fixtures/au-corpus/05-scanned-raster.pdf");
  try {
    const res = await r.call("check_redaction");
    conforms("A", res);
    assert.equal(res.structuredContent.outcome, "needs_review", "the engine's own check asks for review (contract T14); the scan is incomplete");
    assert.equal(res.structuredContent.scanComplete, false);
    assert.equal(res.structuredContent.coverage.pagesWithLargeImages, 0, "an image-only page is never in large_image_pages");
    assert.ok(!textOf(res).includes(W18_P1), "and W18 does not name it");
  } finally {
    await r.close();
  }
});

test("T19 [wasm]: the verify_redaction re-scan of E is needs_review with W18 (it runs the same pipeline)", async () => {
  const r = await rig("wasm", null, { bytes: fx("E-pasted-300x129") });
  try {
    const res = await r.call("verify_redaction");
    assert.equal(res.isError, false, textOf(res));
    assert.equal(res.structuredContent.outcome, "needs_review");
    assert.ok(textOf(res).includes(W18_P1), textOf(res));
  } finally {
    await r.close();
  }
});

test("T19 [goldens]: the real engines' replies for E (native find and wasm scan, captured) are read and give needs_review through the issuer", () => {
  const E = "omitly-mcp/tests/fixtures/large-image-2057/E-pasted-300x129.pdf";
  const wasmG: any = JSON.parse(readFileSync(path.join(PKG, "src", "testing", "goldens", "wasm.json"), "utf8"));
  const nat = native.find.find((e: any) => e.pdf === E).reply;
  assert.deepEqual(nat.coverage.large_image_pages, [0]);
  assert.ok(nat.coverage.not_scanned.includes(LARGE_IMAGES_LINE));
  const p = parseScanReply(nat, { engine: "native" });
  assert.equal(p.ok, true);
  assert.deepEqual(scanLegOf((p as any).value, "native").largeImagePages, [0]);
  const w = wasmG.scan.find((e: any) => e.pdf === E).reply;
  assert.deepEqual(w.coverage.large_image_pages, [0]);
});

// ---- T20: scripted native replies, and the parser rules -----------------------------------------------------------------------------------------

const CLEAN = "tests/fixtures/clean-text.pdf";
const goldenFind = (rel: string) => clone(native.find.find((e: any) => e.pdf === rel && !e.regions).reply);
const goldenCheck = (rel: string) => clone(native.check.find((e: any) => e.pdf === rel).reply);
const GENERIC = "text drawn as raster images (needs OCR)";
/** The clean-text.pdf scan reply with raster page 1 (not image-only) and the given key/lines. `key: undefined` removes the key (an engine from before the field). */
function find(over: { key?: number[] | undefined; lines?: string[]; raster?: number[]; rasterOnly?: number[]; complete?: boolean } = {}) {
  const f = goldenFind(CLEAN);
  const c = f.coverage;
  c.raster_pages = over.raster ?? [0];
  c.raster_only_pages = over.rasterOnly ?? [];
  if ("key" in over) {
    if (over.key === undefined) delete c.large_image_pages;
    else c.large_image_pages = over.key;
  }
  c.not_scanned = over.lines ?? [GENERIC];
  if (over.complete === false) {
    f.scan_complete = false;
    c.scan_complete = false;
    f.clean = false;
  }
  return f;
}

test("T20 [stub, native]: version skew. A native engine without the key and a page that paints an image: needs_review, W19, pagesWithLargeImages null, never safe_to_send", async () => {
  const r = await rig("stub", CLEAN);
  try {
    r.script({ find: find({ key: undefined }), check: goldenCheck(CLEAN) });
    const res = await r.call("check_redaction");
    conforms("skew", res);
    assert.equal(res.structuredContent.outcome, "needs_review", textOf(res));
    assert.ok(textOf(res).includes(W19_P1), textOf(res));
    assert.ok(!textOf(res).includes(W18_P1), "the fallback is not worded as a large image");
    assert.equal(res.structuredContent.coverage.pagesWithLargeImages, null);
    assert.equal(res.structuredContent.scanComplete, true);
    // the same on the re-scan
    const v = await r.call("verify_redaction");
    assert.equal(v.structuredContent.outcome, "needs_review", textOf(v));
    // an engine without the key and with no raster page has nothing to measure: a pass, count null (the engine did not say)
    r.script({ find: find({ key: undefined, raster: [], lines: [] }), check: goldenCheck(CLEAN) });
    const none = await r.call("check_redaction");
    assert.equal(none.structuredContent.outcome, "safe_to_send", textOf(none));
    assert.equal(none.structuredContent.coverage.pagesWithLargeImages, null);
    // an image-only page (no key either) is held as before, and W19 does not name it
    r.script({
      find: find({ key: undefined, raster: [0], rasterOnly: [0], complete: false, lines: ["1 page(s) are effectively image-only (raster content, fewer than 100 extractable text characters) — this build never OCRs, so any text inside those images was not read"] }),
      check: goldenCheck(CLEAN),
    });
    const only = await r.call("check_redaction");
    assert.equal(only.structuredContent.outcome, "incomplete", textOf(only));
    assert.ok(!textOf(only).includes(W19_P1), textOf(only));
  } finally {
    await r.close();
  }
});

test("T20 [stub, native]: a native engine that sends the key: [] is read as a pass (G1); [0] gives W18", async () => {
  const r = await rig("stub", CLEAN);
  try {
    r.script({ find: find({ key: [] }), check: goldenCheck(CLEAN) });
    const g1 = await r.call("check_redaction");
    conforms("G1", g1);
    assert.equal(g1.structuredContent.outcome, "safe_to_send", textOf(g1));
    assert.equal(g1.structuredContent.coverage.pagesWithLargeImages, 0);
    r.script({ find: find({ key: [0], lines: [GENERIC, LARGE_IMAGES_LINE] }), check: goldenCheck(CLEAN) });
    const e = await r.call("check_redaction");
    conforms("E", e);
    assert.equal(e.structuredContent.outcome, "needs_review", textOf(e));
    assert.ok(textOf(e).includes(W18_P1), textOf(e));
    assert.equal(e.structuredContent.coverage.pagesWithLargeImages, 1);
  } finally {
    await r.close();
  }
});

test("T20: a wasm reply without the key is refused (row 0); a native one without it is read", () => {
  const wasmCov = (extra: Record<string, unknown>) => ({
    ...goldenFind(CLEAN),
    coverage: { ...goldenFind(CLEAN).coverage, ...extra },
  });
  const f = wasmCov({});
  const wasmFull = { ...f, coverage: { ...f.coverage, survivor_pages_failed: [], prior_revisions_failed: [], embedded_streams_failed: 0, acroform_tree_incomplete: false, xmp_stream_unread: false, attachment_content_unread: false, attachment_tree_unread: false } };
  assert.equal(parseScanReply(wasmFull, { engine: "wasm" }).ok, true, "positive control: the key is there");
  const missing = clone(wasmFull);
  delete missing.coverage.large_image_pages;
  const m = parseScanReply(missing, { engine: "wasm" });
  assert.equal(m.ok, false);
  assert.match((m as any).reason, /large_image_pages is missing/);
  assert.equal(parseScanReply(missing, { engine: "native" }).ok, true, "native: only the absence triggers the fallback");
});

/** [label, scan reply that contradicts itself] */
const REFUSED: [string, () => any][] = [
  ["unsorted", () => find({ key: [1, 0], raster: [0, 1], lines: [GENERIC, LARGE_IMAGES_LINE] })],
  ["a duplicate page", () => find({ key: [0, 0], lines: [GENERIC, LARGE_IMAGES_LINE] })],
  ["a page past pages_total", () => find({ key: [1], raster: [0, 1], lines: [GENERIC, LARGE_IMAGES_LINE] })],
  ["a page outside raster_pages", () => find({ key: [0], raster: [], lines: [LARGE_IMAGES_LINE] })],
  ["a page inside raster_only_pages", () => find({ key: [0], rasterOnly: [0], complete: false, lines: [LARGE_IMAGES_LINE] })],
  ["the key without the line", () => find({ key: [0], lines: [GENERIC] })],
  ["the line without the key", () => find({ key: undefined, lines: [GENERIC, LARGE_IMAGES_LINE] })],
  ["the line beside an empty key", () => find({ key: [], lines: [GENERIC, LARGE_IMAGES_LINE] })],
  ["the line twice", () => find({ key: [0], lines: [GENERIC, LARGE_IMAGES_LINE, LARGE_IMAGES_LINE] })],
  ["a key that is not a list", () => ({ ...find({ key: [] }), coverage: { ...find({ key: [] }).coverage, large_image_pages: 1 } })],
];

test("T20 [stub, native]: a scan reply whose key and line, or whose lists, disagree is refused (row 0: isError, no structured result), never passed", async () => {
  const r = await rig("stub", CLEAN);
  try {
    r.script({ find: find({ key: [] }), check: goldenCheck(CLEAN) });
    assert.equal((await r.call("check_redaction")).structuredContent.outcome, "safe_to_send", "positive control");
    for (const [label, mk] of REFUSED) {
      r.script({ find: mk(), check: goldenCheck(CLEAN) });
      for (const tool of ["check_redaction", "verify_redaction", "find_sensitive_regions"]) {
        const res = await r.call(tool);
        assert.equal(res.isError, true, `${label} / ${tool}\n${textOf(res)}`);
        assert.equal(res.structuredContent, undefined, `${label} / ${tool}`);
      }
    }
  } finally {
    await r.close();
  }
});

test("T20 [stub, native]: W18 beside findings, a Needs Review check, survivors and an incomplete scan (a cap never improves an outcome)", async () => {
  const SAMPLE = "tests/fixtures/sample.pdf";
  const r = await rig("stub", SAMPLE);
  try {
    const big = (rel: string, complete = true) => {
      const f = goldenFind(rel);
      f.coverage.raster_pages = [0];
      f.coverage.large_image_pages = [0];
      f.coverage.not_scanned = [GENERIC, LARGE_IMAGES_LINE];
      if (!complete) {
        f.scan_complete = false;
        f.coverage.scan_complete = false;
        f.clean = false;
      }
      return f;
    };
    const why = (res: any) => /NOT A PASS — ([^\n]*)\.\n/.exec(textOf(res))![1]!.split("; ");
    // a Safe-to-Send check beside findings: why W1, W18
    r.script({ find: big(SAMPLE), check: goldenCheck(CLEAN) });
    let res = await r.call("check_redaction");
    assert.equal(res.structuredContent.outcome, "needs_review", textOf(res));
    assert.deepEqual(why(res), [WHY.W1(4), W18_P1]);
    // a Needs Review check: W1, W4, W18
    r.script({ find: big(SAMPLE), check: goldenCheck(SAMPLE) });
    res = await r.call("check_redaction");
    assert.equal(res.structuredContent.outcome, "needs_review", textOf(res));
    assert.deepEqual(why(res), [WHY.W1(4), WHY.W4("Needs Review"), W18_P1]);
  } finally {
    await r.close();
  }
  const COVERED = "tests/fixtures/covered-text.pdf";
  const r2 = await rig("stub", COVERED);
  try {
    const f = goldenFind(COVERED);
    f.coverage.raster_pages = [0];
    f.coverage.large_image_pages = [0];
    f.coverage.not_scanned = [...f.coverage.not_scanned, GENERIC, LARGE_IMAGES_LINE];
    r2.script({ find: f, check: goldenCheck(COVERED) });
    const res = await r2.call("check_redaction");
    assert.equal(res.structuredContent.outcome, "not_a_pass", "survivors stay not_a_pass");
    assert.ok(textOf(res).includes(W18_P1));
  } finally {
    await r2.close();
  }
  const r3 = await rig("stub", CLEAN);
  try {
    r3.script({ find: find({ key: [0], lines: [GENERIC, LARGE_IMAGES_LINE], complete: false }), check: goldenCheck(CLEAN) });
    const res = await r3.call("check_redaction");
    conforms("incomplete + large", res);
    assert.equal(res.structuredContent.outcome, "needs_review", "a cap never improves: needs_review is worse than incomplete");
    assert.ok(textOf(res).includes(WHY.W3) && textOf(res).includes(W18_P1), textOf(res));
  } finally {
    await r3.close();
  }
});

test("T20: W18 and W19 take an already formatted page phrase, in order, and the matcher's probes read them", () => {
  assert.equal(WHY.W18(pagesPhrase([1, 3])), "images on pages 1 and 3 are large or could not be measured, so their content was not checked (this check does no OCR)");
  assert.equal(WHY.W19(pagesPhrase([2])), "an image on page 2 could not be measured by this version of the Omitly app, so its content was not checked: update the app");
  assert.equal(pagesPhrase([5, 1, 3, 3]), "pages 1, 3 and 5");
});

// ---- T21: an MCP from before v0.2.6, and the card ---------------------------------------------------------------------------------------------

test("T21: facts about v0.2.5 beside a newer engine: the new line is not the sole benign entry and denies no completion, so the old C5 gives incomplete", () => {
  const V025_BENIGN = [GENERIC];
  assert.ok(!V025_BENIGN.includes(LARGE_IMAGES_LINE), "v0.2.5 did not list it, so its C5 denies a pass");
  assert.equal(engineIncompleteDisclosure([LARGE_IMAGES_LINE]), null, "it is not a Set 1 line: a complete scan beside it is not a contradiction (not row 0)");
  assert.deepEqual([...BENIGN_DISCLOSURES], [GENERIC, LARGE_IMAGES_LINE], "v0.2.6 lists both, benign for C5 only because C6b caps");
  // v0.2.6 itself: the line beside an empty key is never reached from a reply (the parser refuses it); the issuer still caps a leg that names the page
  const leg: ScanLeg = {
    engine: "wasm", total: 0, survivors: 0, topComplete: true, covComplete: true, notScanned: [LARGE_IMAGES_LINE], pagesFailed: 0, listsNonEmpty: false,
    embeddedStreamsFailed: 0, largeImagePages: [0], unmeasuredPages: [], flagsSet: false,
  };
  const check: any = { verdict: "safe_to_send", blocking: false, reasonCode: null, result: { state: "safe_to_send", blocking: false, summary: "x", checked: [{ text: "x" }], notChecked: [], problems: [], review: [], information: [], decisions: [], reasons: [], sha256: "a".repeat(64), pagesTotal: 1, pagesRead: 1 } };
  const out: any = passOutcome({ check, scan: leg, snapshotSha256: "a".repeat(64) });
  assert.equal(isFailure(out), false);
  assert.equal(out.outcome, "needs_review");
  assert.deepEqual([...out.why], [W18_P1]);
  const clear: any = passOutcome({ check, scan: { ...leg, largeImagePages: [], notScanned: [] }, snapshotSha256: "a".repeat(64) });
  assert.equal(clear.outcome, "safe_to_send", "positive control: the same leg with no large image is a pass");
});

test("T21: the card refuses pages with large images beside safe_to_send or incomplete, and draws needs_review", async () => {
  // the real E result from the bundled wasm is the base: a completed needs_review with a count of 1
  const r = await rig("wasm", null, { bytes: fx("E-pasted-300x129") });
  let real: any;
  try {
    real = (await r.call("check_redaction")).structuredContent;
  } finally {
    await r.close();
  }
  assert.equal(real.outcome, "needs_review");
  assert.equal(real.coverage.pagesWithLargeImages, 1);
  assert.equal(parseCheckEnvelope(real).ok, true, "needs_review beside a count of 1 is read");
  assert.equal(lookOf(real), "review", "and drawn");
  const incomplete = { ...clone(real), outcome: "incomplete" };
  const inc = parseCheckEnvelope(incomplete);
  assert.equal(inc.ok, false);
  assert.match((inc as any).reason, /large images/);
  assert.equal(lookOf(incomplete), "error");
  // a pass: the engine's real clean-text Safe to Send with a count forged onto it
  const clean = clone(real);
  const covered = goldenCheck(CLEAN).check;
  clean.verdict = { verdict: "safe_to_send", blocking: false, reason_code: null, result: (({ canWrite: _w, producer: _p, ...x }: any) => ({ ...x, decisionChannel: "none" }))({ ...covered.result, information: [] }) };
  clean.outcome = "safe_to_send";
  clean.coverage.pagesWithLargeImages = 0;
  clean.coverage.notScanned = [];
  assert.equal(parseCheckEnvelope(clean).ok, true, `positive control: a clean pass with a count of 0 is read\n${(parseCheckEnvelope(clean) as any).reason}`);
  clean.coverage.pagesWithLargeImages = 1;
  const forged = parseCheckEnvelope(clean);
  assert.equal(forged.ok, false);
  assert.match((forged as any).reason, /large images/);
  assert.equal(lookOf(clean), "error");
  // null (the W19 fallback) and an absent key (an older server) are read; anything else is not a count
  for (const ok of [null, undefined]) {
    const e = clone(real);
    e.outcome = "needs_review";
    if (ok === undefined) delete e.coverage.pagesWithLargeImages;
    else e.coverage.pagesWithLargeImages = ok;
    assert.equal(parseCheckEnvelope(e).ok, true, String(ok));
  }
  for (const bad of [-1, 1.5, "1", true, {}]) {
    const e = clone(real);
    e.coverage.pagesWithLargeImages = bad;
    assert.equal(parseCheckEnvelope(e).ok, false, JSON.stringify(bad));
  }
});

test("T21: the tool's own output schema refuses a count above 0 beside incomplete (a pass beside a count is refused with it), and reads needs_review, not_a_pass, 0 and null", async () => {
  const { checkRedactionOutputSchema } = await import("./index.js");
  const r = await rig("wasm", null, { bytes: fx("E-pasted-300x129") });
  let real: any;
  try {
    real = (await r.call("check_redaction")).structuredContent;
  } finally {
    await r.close();
  }
  assert.equal(checkRedactionOutputSchema.safeParse(real).success, true, "positive control: the real E result");
  for (const outcome of ["incomplete"]) {
    const bad = checkRedactionOutputSchema.safeParse({ ...clone(real), outcome });
    assert.equal(bad.success, false, outcome);
  }
  assert.equal(checkRedactionOutputSchema.safeParse({ ...clone(real), outcome: "not_a_pass" }).success, true, "not_a_pass beside a count is not refused here");
  for (const n of [0, null]) {
    const v = clone(real);
    v.coverage.pagesWithLargeImages = n;
    assert.equal(checkRedactionOutputSchema.safeParse({ ...v, outcome: "incomplete" }).success, true, `a count of ${n} beside incomplete`);
  }
  const missing = clone(real);
  delete missing.coverage.pagesWithLargeImages;
  assert.equal(checkRedactionOutputSchema.safeParse(missing).success, false, "the key is required on the server's own result");
});

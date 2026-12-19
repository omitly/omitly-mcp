/**
 * docs/pass-contract.md v0.2.6 (omitly#2057 step 2, C6b) over the MCPB bundle AND the public mirror's overlay copy of its server (the same
 * assembly as pass-contract-v02.test.js): T19 with the real bundled wasm over the committed fixtures
 * (../../tests/fixtures/large-image-2057, made by ../../src/testing/make-large-image-fixtures.mjs), and T20 over the bundle's own parser,
 * scan leg and issuer with scripted replies (the bundle has no native engine, so a native reply without the key is a unit case here).
 * The full server's counterpart: ../../src/pass-contract-v026.test.ts.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { cpSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, symlinkSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { parseScanReply, scanLegOf } = require("./replies.js");
const { passOutcome, WHY, BENIGN_DISCLOSURES } = require("./outcome.js");
const { structuredViolation, pagesPhrase } = require("./verdict.js");

const OMITLY_MCP = path.join(__dirname, "..", "..");
const NODE_MODULES = path.join(OMITLY_MCP, "node_modules");
const WASM = path.join(OMITLY_MCP, "wasm");
const OVERLAY_INDEX = path.join(OMITLY_MCP, "mirror-overlay", "mcpb", "server", "index.js");
const FXDIR = path.join(OMITLY_MCP, "tests", "fixtures", "large-image-2057");
const skip = !existsSync(NODE_MODULES) ? "no node_modules (run npm ci)" : !existsSync(path.join(WASM, "leakcheck_wasm.js")) ? "no wasm (run `npm run build:wasm`)" : !existsSync(FXDIR) ? "no large-image fixtures" : false;
const LARGE = "large images were not checked (no OCR)";
const GENERIC = "text drawn as raster images (needs OCR)";
const W18_P1 = WHY.W18("page 1");

let matcher;
const loadMatcher = async () => {
  if (matcher) return matcher;
  const built = path.join(OMITLY_MCP, "dist", "testing", "matcher.js");
  assert.ok(existsSync(built), "no dist/testing/matcher.js: run `npx tsc` (npm test builds it first)");
  matcher = await import(require("node:url").pathToFileURL(built).href);
  return matcher;
};

/** The bundle server (`bundle`) or the mirror's (`overlay`) over stdio, asked about one fixture copied byte for byte. */
async function start(variant, fixtureFile) {
  const { Client } = require("@modelcontextprotocol/client");
  const { StdioClientTransport } = require("@modelcontextprotocol/client/stdio");
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), `omitly-mcpb-v026-${variant}-`)));
  const app = path.join(root, "app");
  mkdirSync(path.join(app, "server"), { recursive: true });
  for (const f of readdirSync(__dirname)) if (f.endsWith(".js") && !f.endsWith(".test.js")) copyFileSync(path.join(__dirname, f), path.join(app, "server", f));
  if (variant === "overlay") copyFileSync(OVERLAY_INDEX, path.join(app, "server", "index.js"));
  copyFileSync(path.join(__dirname, "..", "manifest.json"), path.join(app, "manifest.json"));
  cpSync(WASM, path.join(app, "wasm"), { recursive: true });
  symlinkSync(NODE_MODULES, path.join(app, "node_modules"));
  const doc = path.join(root, "doc.pdf");
  copyFileSync(path.join(FXDIR, `${fixtureFile}.pdf`), doc);
  const client = new Client({ name: "mcpb-v026", version: "0.0.0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [path.join(app, "server", "index.js")], env: { ...process.env, OMITLY_ALLOWED_DIR: root }, stderr: "ignore" }));
  return {
    call: async (name, args = {}) => {
      const res = await client.callTool({ name, arguments: { pdfPath: doc, ...args } });
      return { res, text: res.content.map((c) => c.text).join("\n") };
    },
    close: () => client.close(),
  };
}

const CAPPED = [["E-pasted-300x129", "E"], ["F-pasted-200x86", "F"], ["J-screenshot-451x300", "J"], ["M3-strips-3pt-gutter", "M3"], ["M30-strips-30pt-gutter", "M30"], ["X10-pair-10pt-gap", "X10"], ["G2-banner-595x100", "G2"], ["G3-banner-595x70", "G3"], ["S1-searchable-scan-3rd-party", "S1"], ["S2-searchable-scan-OmitlyOCR", "S2"]];
const PASSING = [["G1-logo-180x60", "G1"], ["H-signature-150x50", "H"], ["N-logo-plus-signature", "N"], ["X13-pair-13pt-gap", "X13"], ["Z-text-only", "Z"]];
const KNOWN_MISSES = [["L-id-120x40", "L"], ["O-shrunk-scan-100x141", "O"], ["R-split-pair-under-guards", "R"]];

for (const variant of ["bundle", "overlay"]) {
  test(`T19 [${variant}]: a large image, a cluster of images or a searchable scan is needs_review with W18 on page 1, pagesWithLargeImages 1 and a complete scan`, { skip }, async () => {
    const { matcherHits, passShapedPaths } = await loadMatcher();
    for (const [file, id] of CAPPED) {
      const s = await start(variant, file);
      try {
        for (const tool of ["check_redaction", "verify_redaction"]) {
          const { res, text } = await s.call(tool);
          const name = `${variant} ${id} ${tool}`;
          assert.equal(res.isError, false, `${name}\n${text}`);
          assert.equal(res.structuredContent.outcome, "needs_review", `${name}\n${text}`);
          assert.ok(text.includes(W18_P1), `${name}: W18\n${text}`);
          assert.deepEqual(matcherHits(text, "needs_review"), [], `${name}: matcher\n${text}`);
          assert.deepEqual(passShapedPaths(res.structuredContent, "needs_review"), [], name);
          assert.ok(text.startsWith("⚠️ NOT A PASS — "), name);
          if (tool === "check_redaction") {
            assert.equal(res.structuredContent.coverage.pagesWithLargeImages, 1, name);
            assert.equal(res.structuredContent.scanComplete, true, name);
            assert.ok(res.structuredContent.coverage.notScanned.includes("large images (not checked)"), `${name}: the fixed label of the engine's line`);
            assert.ok(!JSON.stringify(res.structuredContent.coverage.notScanned).includes(LARGE), `${name}: the extension keeps labels, never the engine's line`);
          }
          if (id === "S2" && tool === "check_redaction") assert.ok(text.includes("Check verdict: Cannot Verify"), "S2 keeps its W4 line");
        }
      } finally {
        await s.close();
      }
    }
  });

  test(`T19 [${variant}]: a small image, two small images and text alone stay safe_to_send with pagesWithLargeImages 0; the accepted misses (L, O, R) are known misses`, { skip }, async () => {
    for (const [file, id, miss] of [...PASSING.map((p) => [...p, false]), ...KNOWN_MISSES.map((p) => [...p, true])]) {
      const s = await start(variant, file);
      try {
        const { res, text } = await s.call("check_redaction");
        const name = `${variant} ${miss ? "known miss " : ""}${id}`;
        assert.equal(res.isError, false, `${name}\n${text}`);
        assert.equal(res.structuredContent.outcome, "safe_to_send", `${name}\n${text}`);
        assert.equal(res.structuredContent.coverage.pagesWithLargeImages, 0, name);
        assert.ok(text.includes("✅ Safe to Send"), name);
      } finally {
        await s.close();
      }
    }
  });
}

// ---- T20 over the bundle's own parser, leg and issuer ------------------------------------------------------------------------------------------

const cov = (over = {}) => ({ pages_total: 1, pages_scanned: 1, pages_failed: [], not_scanned: [], scan_complete: true, raster_pages: [0], raster_only_pages: [], ...over });
const reply = (c, over = {}) => ({ ok: true, scan_complete: c.scan_complete, clean: c.scan_complete !== false, count: 0, total_findings: 0, regions: [], survivors: [], off_page: [], coverage: c, ...over });
const SNAP = "a".repeat(64);
const safe = { verdict: "safe_to_send", blocking: false, reasonCode: null, result: { state: "safe_to_send", blocking: false, summary: "x", checked: [{ text: "x" }], notChecked: [], problems: [], review: [], information: [], decisions: [], reasons: [], sha256: SNAP, pagesTotal: 1, pagesRead: 1 } };
const outcomeOf = (c, engine = "native") => {
  const p = parseScanReply(reply(c));
  assert.equal(p.ok, true, p.reason);
  return passOutcome({ check: safe, scan: scanLegOf(p.value, engine), snapshotSha256: SNAP });
};

test("T20 [bundle]: an engine without the key and a raster page gives needs_review with W19; with no raster page it passes; with the key [] it passes", () => {
  const skew = outcomeOf(cov({ not_scanned: [GENERIC] }));
  assert.equal(skew.outcome, "needs_review");
  assert.deepEqual([...skew.why], [WHY.W19("page 1")]);
  assert.equal(outcomeOf(cov({ raster_pages: [] })).outcome, "safe_to_send");
  assert.equal(outcomeOf(cov({ large_image_pages: [], not_scanned: [GENERIC] })).outcome, "safe_to_send");
  const big = outcomeOf(cov({ large_image_pages: [0], not_scanned: [GENERIC, LARGE] }));
  assert.equal(big.outcome, "needs_review");
  assert.deepEqual([...big.why], [W18_P1]);
  // an image-only page is not W19's
  const only = outcomeOf(cov({ raster_only_pages: [0], scan_complete: false, not_scanned: ["1 page(s) are effectively image-only (x)"] }));
  assert.equal(only.outcome, "incomplete");
  assert.ok(![...only.why].includes(WHY.W19("page 1")));
  // two raster pages: W19 names both, sorted
  const two = outcomeOf(cov({ pages_total: 3, pages_scanned: 3, raster_pages: [2, 0] }));
  assert.deepEqual([...two.why], [WHY.W19("pages 1 and 3")]);
});

test("T20 [bundle]: W18 beside findings and an incomplete scan; a cap never improves an outcome", () => {
  const p = parseScanReply(reply(cov({ large_image_pages: [0], not_scanned: [GENERIC, LARGE], scan_complete: false })));
  assert.equal(p.ok, true, p.reason);
  const out = passOutcome({ check: safe, scan: scanLegOf(p.value, "wasm"), snapshotSha256: SNAP, caps: [{ at: "not_a_pass", why: "x" }] });
  assert.equal(out.outcome, "not_a_pass");
  const noCap = passOutcome({ check: safe, scan: scanLegOf(p.value, "wasm"), snapshotSha256: SNAP });
  assert.equal(noCap.outcome, "needs_review");
  assert.deepEqual([...noCap.why], [W18_P1, WHY.W3], "W18 sits before W3 (design note 5.4)");
});

test("T20 [bundle]: every reply whose key and line, or whose lists, disagree is refused", () => {
  const refused = [
    cov({ pages_total: 2, pages_scanned: 2, raster_pages: [0, 1], large_image_pages: [1, 0], not_scanned: [GENERIC, LARGE] }),
    cov({ large_image_pages: [0, 0], not_scanned: [GENERIC, LARGE] }),
    cov({ large_image_pages: [1], raster_pages: [0, 1], not_scanned: [GENERIC, LARGE] }),
    cov({ large_image_pages: [0], raster_pages: [], not_scanned: [LARGE] }),
    cov({ large_image_pages: [0], raster_only_pages: [0], scan_complete: false, not_scanned: [LARGE] }),
    cov({ large_image_pages: [0], not_scanned: [GENERIC] }),
    cov({ not_scanned: [GENERIC, LARGE] }),
    cov({ large_image_pages: [], not_scanned: [GENERIC, LARGE] }),
    cov({ large_image_pages: [0], not_scanned: [GENERIC, LARGE, LARGE] }),
  ];
  for (const c of refused) assert.equal(parseScanReply(reply(c)).ok, false, JSON.stringify(c));
  assert.equal(parseScanReply(reply(cov({ large_image_pages: [0], not_scanned: [GENERIC, LARGE] }))).ok, true, "positive control");
});

test("T20/T21 [bundle]: the benign list holds exactly the two lines, W18/W19 and the structured refusal", () => {
  assert.deepEqual([...BENIGN_DISCLOSURES], [GENERIC, LARGE]);
  assert.equal(pagesPhrase([3, 1]), "pages 1 and 3");
  const base = { scanComplete: true, clean: true, totalFindings: 0, regions: [], survivors: [], offPage: [], verdict: { verdict: "needs_review" }, coverage: { pagesWithLargeImages: 1 } };
  assert.equal(structuredViolation({ ...base, outcome: "needs_review" }), null);
  assert.equal(structuredViolation({ ...base, outcome: "not_a_pass" }), null);
  assert.match(structuredViolation({ ...base, outcome: "incomplete" }), /large images/);
  assert.match(structuredViolation({ ...base, verdict: { verdict: "safe_to_send" }, outcome: "safe_to_send" }) ?? "", /./, "a pass beside a count is refused");
  assert.equal(structuredViolation({ ...base, coverage: { pagesWithLargeImages: 0 }, outcome: "needs_review" }), null);
  assert.equal(structuredViolation({ ...base, coverage: { pagesWithLargeImages: null }, outcome: "needs_review" }), null);
});

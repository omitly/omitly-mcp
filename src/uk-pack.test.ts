/**
 * omitly#2031 (MCP MR): the UK identifier pack reaches the MCP surface.
 *
 * The engine pack itself lives in crates/redaction-core/pii-patterns.json (kinds
 * `nino`/`nhs`/`utr`/`sortcode`, region "uk"); this file checks what the engine
 * cannot hold honest by itself:
 *
 * 1. the REGISTERED input schemas: `redact_by_entity`'s `kinds` enum accepts
 *    nino/nhs/utr/sortcode and both scan tools' `regions` enum accepts "uk" —
 *    asserted on the JSON schema tools/list actually returns (the wire shape
 *    every MCP client reads), so a list edited in one place and not the other
 *    fails here;
 * 2. the free tier (bundled wasm, no native engine) really reports the UK kinds:
 *    find_sensitive_regions over tests/fixtures/uk-corpus/02-clinical-letter.pdf
 *    must produce the SAME per-kind `regions` counts crates/omitly-cli/tests/
 *    uk_corpus.rs asserts for that fixture (nhs 8, phone 9 — read from that
 *    file, never edited to match a bad wasm result). The wasm scan is the same
 *    Rust detector (redaction-core::detect) as the native `find` the corpus gate
 *    drives, so the counts must agree.
 * 3. the default MASKED extraction stays leak-free (MR !2047 review fix):
 *    extract_pdf_text over tests/fixtures/uk-corpus/01-payroll-tax-letter.pdf
 *    with `pdfPath` only (its default is masked) must still name nino/utr/
 *    sortcode/account in `pages[].spans[].kind` yet carry NONE of the fixture's seven raw
 *    values (six UK values and the labelled bank account number, omitly#2034) anywhere in its reply — and a `masked: false` control in the same
 *    test must carry EVERY one of them, proving the leak assertion is not
 *    vacuous.
 *
 * (The result card's UK nouns are checked in visible-sensitive.test.ts, beside
 * the existing sensitiveRows tests.)
 *
 * Every value in the corpus is made up (scripts/gen-uk-corpus.mjs plants FAKE
 * DATA ONLY: NHS numbers in the 999 test range, Ofcom drama-range phones).
 *
 * index.ts resolves ENGINE_BIN / ROOT from process.env ONCE at module load
 * (leak-canary.test.ts and routing.test.ts rely on the same), so the wasm
 * scenario imports a FRESH module instance per test with the engine env cleared.
 */
import assert from "node:assert/strict";
import { existsSync, copyFileSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// Resolved from candidates LAZILY, inside the tests that need them (omitly#2062):
// the public mirror does not carry the monorepo's tests/fixtures/, and a resolution
// at module load threw there, killing the whole FILE before node --test's skip
// pattern could act. A missing fixture still fails the calling TEST — never a skip.
// Both-layouts candidates because this package is developed inside the Cargo
// workspace (fixture at the workspace root) and published standalone (fixture at
// its own root) — the same both-layouts rule routing.test.ts applies to sample.pdf.
const FIXTURE_CANDIDATES = [
  path.join(HERE, "..", "tests", "fixtures", "uk-corpus", "02-clinical-letter.pdf"), // standalone repo
  path.join(HERE, "..", "..", "tests", "fixtures", "uk-corpus", "02-clinical-letter.pdf"), // workspace root
];
function clinicalLetterPdf(): string {
  return (
    FIXTURE_CANDIDATES.find((p) => existsSync(p)) ??
    (() => {
      throw new Error(`02-clinical-letter.pdf fixture not found. Looked in:\n  ${FIXTURE_CANDIDATES.join("\n  ")}`);
    })()
  );
}

// Second corpus fixture, resolved the same both-layouts way: the payroll/tax
// letter carries the UK kinds masking must hide (nino/utr/sortcode).
const FIXTURE_PAYROLL_CANDIDATES = [
  path.join(HERE, "..", "tests", "fixtures", "uk-corpus", "01-payroll-tax-letter.pdf"), // standalone repo
  path.join(HERE, "..", "..", "tests", "fixtures", "uk-corpus", "01-payroll-tax-letter.pdf"), // workspace root
];
function payrollLetterPdf(): string {
  return (
    FIXTURE_PAYROLL_CANDIDATES.find((p) => existsSync(p)) ??
    (() => {
      throw new Error(`01-payroll-tax-letter.pdf fixture not found. Looked in:\n  ${FIXTURE_PAYROLL_CANDIDATES.join("\n  ")}`);
    })()
  );
}

const ENV_KEYS = [
  "OMITLY_ALLOWED_DIR",
  "OMITLY_REDACT_BIN",
  "OMITLY_PDF_BIN",
  "OMITLY_ENGINE_DIR",
  "OMITLY_STATE_DIR",
] as const;

let importCounter = 0;
/** Fresh index.js instance against exactly `env`: every other env var it reads at
 *  load time is cleared first, so an ambient OMITLY_REDACT_BIN can never turn the
 *  wasm scenario below into a native one (the routing.test.ts posture). */
async function importFresh<T>(env: Partial<Record<(typeof ENV_KEYS)[number], string>>, fn: (call: (name: string, args: Record<string, unknown>) => Promise<any>, client: Client) => Promise<T>): Promise<T> {
  for (const key of ENV_KEYS) delete process.env[key];
  for (const [k, v] of Object.entries(env)) process.env[k] = v;
  importCounter += 1;
  const mod = (await import(`./index.js?uk-pack=${importCounter}`)) as typeof import("./index.js");
  const server = mod.createServer();
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "uk-pack-test", version: "0.0.0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  try {
    return await fn(async (name, args) => client.callTool({ name, arguments: args }), client);
  } finally {
    await client.close();
    await server.close();
  }
}

/** realpath because macOS's $TMPDIR sits under /var → /private/var and the server
 *  compares realpaths (routing.test.ts freshRoot). */
function freshRoot(prefix: string): string {
  return realpathSync(mkdtempSync(path.join(tmpdir(), prefix)));
}

// ---------------------------------------------------------------------------
// 1. the registered input schemas know the UK pack
// ---------------------------------------------------------------------------

test("the registered input schemas accept the UK kinds and regions: [\"uk\"]", async () => {
  await importFresh({ OMITLY_STATE_DIR: path.join(freshRoot("omitly-uk-schema-"), "state") }, async (_call, client) => {
    const tools = (await client.listTools()).tools;
    const schemaOf = (name: string): any => {
      const t = tools.find((x) => x.name === name);
      assert.ok(t, `${name} is registered`);
      // The wire shape is plain JSON schema; clone it so assertions read the
      // returned object, not the SDK's live structures.
      return JSON.parse(JSON.stringify(t.inputSchema));
    };
    const findSchema = schemaOf("find_sensitive_regions");
    const entitySchema = schemaOf("redact_by_entity");

    // The enum arrays, exactly: `items` of an optional array-of-enum property.
    // (Same shape the SDK emits for every other enum property this server
    // registers; a shape change here fails loudly with the JSON below.)
    const enumOf = (schema: any, tool: string, prop: string): string[] => {
      const items = schema?.properties?.[prop]?.items;
      assert.ok(Array.isArray(items?.enum), `${tool}.${prop} is not an array-of-enum on the wire: ${JSON.stringify(schema?.properties?.[prop])}`);
      return items.enum;
    };

    // redact_by_entity.kinds: the UK kinds appended after the Australian bsb.
    const kinds = enumOf(entitySchema, "redact_by_entity", "kinds");
    assert.deepEqual(kinds, [
      "email",
      "ssn",
      "phone",
      "card",
      "tfn",
      "abn",
      "acn",
      "medicare",
      "crn",
      "ihi",
      "bsb",
      "nino",
      "nhs",
      "utr",
      "sortcode",
      "account",
    ]);
    // ... so a kinds:["nino","nhs","utr","sortcode"] request is inside the schema, and so is
    // the generic-region bank account number (omitly#2034), appended last.
    assert.ok(kinds.includes("nino") && kinds.includes("nhs") && kinds.includes("utr") && kinds.includes("sortcode"));
    assert.ok(kinds.includes("account"));

    // Both scan/redact tools' regions enum accepts "uk", last (generic/us/au/uk).
    assert.deepEqual(enumOf(findSchema, "find_sensitive_regions", "regions"), ["generic", "us", "au", "uk"]);
    assert.deepEqual(enumOf(entitySchema, "redact_by_entity", "regions"), ["generic", "us", "au", "uk"]);
  });
});

// ---------------------------------------------------------------------------
// 2. the free tier (bundled wasm) reports the UK kinds, with the corpus gate's counts
// ---------------------------------------------------------------------------

/** Per-kind counts of one scan's `regions`, exactly what uk_corpus.rs's
 *  kind_counts(find, "regions") computes for the same fixture. */
function kindCounts(regions: { kind: string }[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of regions) out[r.kind] = (out[r.kind] ?? 0) + 1;
  return out;
}

test("[wasm] find_sensitive_regions reports the UK kinds on the clinical-letter corpus fixture, with the counts uk_corpus.rs asserts", async () => {
  // The uk_corpus.rs table, fixture 02-clinical-letter.pdf, `regions` (read from
  // crates/omitly-cli/tests/uk_corpus.rs, not invented): 8 NHS numbers and 9
  // phones — the hyphenated NHS number is deliberately BOTH (design note 3.2).
  // No survivors and no off_page entries are asserted for this fixture there,
  // so the regions list is the whole finding set. find_sensitive_regions' own
  // output has no byKind tally (that field belongs to check_redaction), so the
  // per-kind counts are read off its `regions` list — the same list
  // uk_corpus.rs's kind_counts() counts.
  const CLI_REGION_COUNTS = { nhs: 8, phone: 9 };
  const root = freshRoot("omitly-uk-wasm-");
  const doc = path.join(root, "clinical-letter.pdf");
  copyFileSync(clinicalLetterPdf(), doc);
  await importFresh({ OMITLY_ALLOWED_DIR: root, OMITLY_STATE_DIR: path.join(root, "state") }, async (call) => {
    const res: any = await call("find_sensitive_regions", { pdfPath: doc });
    assert.ok(!res.isError, `scan failed: ${JSON.stringify(res.content)}`);
    const sc = res.structuredContent;
    // The corpus gate asserts scan_complete true for this fixture (require_complete);
    // the counts mean something only when the whole file was read.
    assert.equal(sc.scanComplete, true);
    assert.equal(sc.evaluation, true, "this is the free (wasm) tier result");
    assert.deepEqual(kindCounts(sc.regions), CLI_REGION_COUNTS);
    // And nothing else: no AU/US kind and no UK kind the CLI does not report.
    assert.deepEqual(
      [...new Set(sc.regions.map((r: any) => r.kind))].sort(),
      ["nhs", "phone"],
      "only UK kinds (nhs, phone — phone is the shared kind) on this fixture",
    );
  });
});

// ---------------------------------------------------------------------------
// 3. the default masked extraction carries no raw UK value (and a masked:false
//    control proves the assertion could actually see a leak)
// ---------------------------------------------------------------------------

test("[wasm] extract_pdf_text's default masking hides every raw UK value on the payroll-letter fixture, while masked:false shows all of them", async () => {
  // The seven raw values planted in tests/fixtures/uk-corpus/01-payroll-tax-letter.pdf,
  // read from that fixture's manifest.json entry (not invented): 3 NINOs
  // (labelled spaced, labelled lower-case, compact), 2 UTRs (5+5 spaced,
  // compact), 1 sort code and 1 labelled bank account number (omitly#2034) — the
  // same fixture uk_corpus.rs counts nino 3 / utr 2 / sortcode 1 / account 1 /
  // phone 3 on. The first half fails if default
  // masking ever lets one of them through; the second half fails if the values
  // were never there to leak, so the pair cannot pass vacuously.
  const RAW_VALUES = [
    "HN 74 33 40 A", // nino, spaced
    "wp 40 50 39 d", // nino, entered in lower case
    "TY629470D", // nino, compact
    "99435 95683", // utr, 5+5
    "4803178534", // utr, compact
    "92-54-49", // sort code
    "43027586", // bank account number (printed as "account number 43027586")
  ];
  const root = freshRoot("omitly-uk-mask-");
  const doc = path.join(root, "payroll-tax-letter.pdf");
  copyFileSync(payrollLetterPdf(), doc);
  await importFresh({ OMITLY_ALLOWED_DIR: root, OMITLY_STATE_DIR: path.join(root, "state") }, async (call) => {
    // The default call — `pdfPath` only, so masking is whatever the tool
    // itself defaults to (it must be masked).
    const masked: any = await call("extract_pdf_text", { pdfPath: doc });
    assert.ok(!masked.isError, `masked extraction failed: ${JSON.stringify(masked.content)}`);
    const sc = masked.structuredContent;
    assert.equal(sc.masked, true, "the default call ran masked");
    // The caller can still reason about WHERE things were found: collect the
    // kind of every span on every page.
    const kinds = new Set<string>();
    for (const page of sc.pages) for (const span of page.spans) kinds.add(span.kind);
    for (const kind of ["nino", "utr", "sortcode", "account"]) {
      assert.ok(kinds.has(kind), `masked spans include ${kind} (got: ${[...kinds].sort().join(", ")})`);
    }
    // ...and no raw value survives anywhere in the reply (page text, spans,
    // content array — the whole serialised result).
    const maskedJson = JSON.stringify(masked);
    for (const raw of RAW_VALUES) {
      assert.ok(!maskedJson.includes(raw), `default masking leaks ${JSON.stringify(raw)}`);
    }

    // Control: the explicit, documented opt-in must see EVERY one of those seven
    // values in the same file — otherwise the leak assertion above could pass
    // with nothing there to hide.
    const rawResult: any = await call("extract_pdf_text", { pdfPath: doc, masked: false });
    assert.ok(!rawResult.isError, `raw extraction failed: ${JSON.stringify(rawResult.content)}`);
    assert.equal(rawResult.structuredContent.masked, false, "the control ran unmasked");
    const rawJson = JSON.stringify(rawResult);
    for (const value of RAW_VALUES) {
      assert.ok(rawJson.includes(value), `masked:false control is missing ${JSON.stringify(value)}`);
    }
  });
});

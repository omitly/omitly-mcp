/**
 * Leak-canary test (#540): drives 10 of the server's 11 tools (all but
 * `check_license`, which reads no document and takes no arguments) against a
 * document containing distinctive canary values through an in-memory MCP
 * client, and asserts for
 * each response that (a) it validates against the tool's declared
 * `outputSchema`, and (b) the FULL response — `content[].text` AND
 * `structuredContent` — never contains a canary substring verbatim.
 *
 * Uses `fake-engine.mjs` (see that file's doc comment) as a stand-in for the
 * native `omitly-redact`/`omitly-pdf` binaries so this runs without a Rust
 * toolchain; the real engine's own correctness is covered by
 * `crates/redaction-core`'s Rust tests. This test is about the MCP layer:
 * schemas as a contract, and masking enforced at the boundary, not just
 * documented.
 *
 * Design note (see #540): the canary used for the LEAK assertion must be a
 * string the caller did not itself supply as input, or `locate_text` (whose
 * `texts` argument comes from the caller) would trivially and legitimately
 * echo it back. `SENTINEL` is a document-only marker never passed as a tool
 * argument; `EMAIL`/`SSN`/`PHONE` are excluded from the assertion only for
 * the one `locate_text` call that searches for them.
 */
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FAKE_ENGINE = path.join(HERE, "..", "src", "testing", "fake-engine.mjs");

const CANARY_EMAIL = "shepherd.canary@leak-test.example";
const CANARY_SSN = "078-05-1120";
const CANARY_PHONE = "202-555-0199";
// A plain, non-PII marker. Never detected as a "kind" by the fake engine and
// never passed as a tool argument — its only job is to prove no code path
// dumps the raw document text wholesale.
const SENTINEL = "OMITLY-540-SENTINEL-4f8b9c";

const ALL_CANARIES = [CANARY_EMAIL, CANARY_SSN, CANARY_PHONE, SENTINEL];

function assertNoLeak(label: string, response: unknown, excluded: string[] = []) {
  const text = JSON.stringify(response);
  for (const canary of ALL_CANARIES) {
    if (excluded.includes(canary)) continue;
    assert.ok(
      !text.includes(canary),
      `${label}: response leaked canary "${canary}"\n${text.slice(0, 3000)}`,
    );
  }
}

// --- Fixture setup: env vars must be in place BEFORE index.ts is imported,
// since ENGINE_BIN/PDF_BIN/ROOT are resolved at module load. ---
const root = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-mcp-canary-")));
process.env.OMITLY_ALLOWED_DIR = root;
// omitly#1642: the server writes client heartbeats (and, with a desktop
// present, proposals) under the state dir — keep a test away from ~/.omitly.
process.env.OMITLY_STATE_DIR = path.join(root, "state");
process.env.OMITLY_REDACT_BIN = FAKE_ENGINE;
process.env.OMITLY_PDF_BIN = FAKE_ENGINE;
process.env.FAKE_ENGINE_CANARY_EMAIL = CANARY_EMAIL;
process.env.FAKE_ENGINE_CANARY_SSN = CANARY_SSN;
process.env.FAKE_ENGINE_CANARY_PHONE = CANARY_PHONE;
process.env.FAKE_ENGINE_SENTINEL = SENTINEL;

const docPath = path.join(root, "canary.pdf");
writeFileSync(
  docPath,
  [
    "%PDF-1.4 (fixture — not a real PDF, the fake engine reads this as text)",
    `Contact: ${CANARY_EMAIL}`,
    `SSN: ${CANARY_SSN}`,
    `Phone: ${CANARY_PHONE}`,
    `Marker: ${SENTINEL}`,
  ].join("\n"),
);

const {
  createServer,
  findSensitiveRegionsOutputSchema,
  locateTextOutputSchema,
  extractPdfTextOutputSchema,
  redactByEntityDoneSchema,
  redactPdfDoneSchema,
  verifyRedactionOutputSchema,
  verifySealOutputSchema,
  createPdfOutputSchema,
  checkRedactionOutputSchema,
} = await import("./index.js");
const { Client } = await import("@modelcontextprotocol/client");
const { InMemoryTransport } = await import("@modelcontextprotocol/server");

async function withClient<T>(fn: (client: InstanceType<typeof Client>) => Promise<T>): Promise<T> {
  const server = createServer();
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "leak-canary-test", version: "0.0.0" });
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  try {
    return await fn(client);
  } finally {
    await client.close();
    await server.close();
  }
}

test("find_sensitive_regions: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "find_sensitive_regions",
      arguments: { pdfPath: docPath },
    });
    assert.ok(!res.isError);
    assert.equal(findSensitiveRegionsOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.count, 3); // email, ssn, phone — not the sentinel
    assertNoLeak("find_sensitive_regions", res);
  });
});

test("locate_text: validates outputSchema and leaks nothing outside its own input", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "locate_text",
      arguments: { pdfPath: docPath, texts: [CANARY_EMAIL, CANARY_SSN] },
    });
    assert.ok(!res.isError);
    assert.equal(locateTextOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.count, 2);
    // Excluded: the caller supplied these as search input. Everything else
    // (phone, sentinel) must still never appear.
    assertNoLeak("locate_text", res, [CANARY_EMAIL, CANARY_SSN]);
  });
});

test("extract_pdf_text: default (masked) — PII is masked; ordinary non-PII text is NOT a leak", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "extract_pdf_text",
      arguments: { pdfPath: docPath },
    });
    assert.ok(!res.isError);
    assert.equal(extractPdfTextOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.masked, true);
    assert.equal(res.structuredContent.pages.length, 1);
    // 3 spans found (email, ssn, phone) — the sentinel is not PII.
    assert.equal(res.structuredContent.pages[0].spans.length, 3);
    // Unlike find_sensitive_regions/locate_text (which only ever return small
    // matched fragments), this tool's whole CONTRACT is to return full page
    // text — so the non-PII sentinel legitimately appears verbatim in both
    // modes; that is not a leak, it is the feature. The genuine leak check is
    // narrower: the three PII values must be masked, never raw, in this
    // (default) mode.
    assertNoLeak("extract_pdf_text (masked)", res, [SENTINEL]);
  });
});

test("extract_pdf_text: masked:false is the documented raw opt-in — it DOES contain the raw PII values", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "extract_pdf_text",
      arguments: { pdfPath: docPath, masked: false },
    });
    assert.ok(!res.isError);
    assert.equal(extractPdfTextOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.masked, false);
    const text = res.structuredContent.pages[0].text;
    // The whole point of the explicit opt-in: raw values DO appear here.
    assert.ok(text.includes(CANARY_EMAIL), "raw opt-out must return the exact raw email");
    assert.ok(text.includes(CANARY_SSN), "raw opt-out must return the exact raw ssn");
    // Spans are still reported, and still point at the right characters —
    // offset-preservation even in raw mode.
    const emailSpan = res.structuredContent.pages[0].spans.find((s: any) => s.kind === "email");
    assert.ok(emailSpan, "email span must still be reported in raw mode");
    assert.equal(text.slice(emailSpan.start, emailSpan.end), CANARY_EMAIL);
  });
});

test("redact_by_entity: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const outputPath = path.join(root, "redact-by-entity-out.pdf");
    const res: any = await client.callTool({
      name: "redact_by_entity",
      arguments: { pdfPath: docPath, outputPath },
    });
    assert.ok(!res.isError);
    assert.equal(redactByEntityDoneSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.redactedCount, 3);
    // Contract §3.6/§6.1: the engine's record is `engineAudit`, never a verdict; the outcome is capped at needs_review (W11).
    assert.equal(res.structuredContent.verdict, undefined);
    assert.equal(res.structuredContent.outcome, "needs_review");
    assert.equal(res.structuredContent.engineAudit.verdict, "pass");
    assertNoLeak("redact_by_entity", res);
  });
});

test("redact_pdf: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const outputPath = path.join(root, "redact-pdf-out.pdf");
    const res: any = await client.callTool({
      name: "redact_pdf",
      arguments: {
        pdfPath: docPath,
        outputPath,
        regions: [{ page: 0, x: 10, y: 700, width: 200, height: 12, reason: "PII: email" }],
      },
    });
    assert.ok(!res.isError);
    assert.equal(redactPdfDoneSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.regionCount, 1);
    // omitly#1104: the engine's v2 verdict reaches the typed output and text.
    assert.equal(res.structuredContent.engineAudit.auditSchema, "omitly.audit/v2");
    assert.equal(res.structuredContent.engineAudit.userVerdict, "safe_to_send");
    assert.equal(res.structuredContent.engineAudit.blocking, false);
    assert.equal(res.structuredContent.outcome, "needs_review", "a redaction record is not a check of the document (W11)");
    assert.ok(res.content[0].text.includes("The engine's record of this redaction: no failed region."), res.content[0].text);
    assert.ok(!res.content[0].text.includes("Safe to Send"), res.content[0].text);
    assertNoLeak("redact_pdf", res);
  });
});

test("verify_redaction (sidecar path): validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const outputPath = path.join(root, "verify-sidecar-out.pdf");
    await client.callTool({
      name: "redact_by_entity",
      arguments: { pdfPath: docPath, outputPath },
    });
    const res: any = await client.callTool({
      name: "verify_redaction",
      arguments: { pdfPath: outputPath },
    });
    assert.equal(verifyRedactionOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.mode, "sidecar");
    assert.equal(res.structuredContent.clean, true);
    assertNoLeak("verify_redaction (sidecar)", res);
  });
});

test("verify_redaction (rescan path, no sidecar): validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    // No sidecar exists for docPath itself, so this exercises the "find"
    // rescan fallback branch — which finds the still-present canaries and
    // must report unclean without leaking them.
    const res: any = await client.callTool({
      name: "verify_redaction",
      arguments: { pdfPath: docPath },
    });
    // Contract §3.3: the re-scan is a completed check (isError false) with a needs_review outcome for the findings.
    assert.equal(res.isError, false);
    assert.equal(verifyRedactionOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.mode, "rescan");
    assert.equal(res.structuredContent.clean, false);
    assert.equal(res.structuredContent.outcome, "needs_review");
    assertNoLeak("verify_redaction (rescan)", res);
  });
});

test("verify_seal: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "verify_seal",
      arguments: { pdfPath: docPath },
    });
    // Unlike the other tools' plain-pass branches, verify_seal always sets
    // `isError` explicitly (mirrors verify_redaction's sidecar branch) —
    // `false` here, not absent — so this checks the verdict instead.
    assert.equal(res.isError, false);
    assert.equal(verifySealOutputSchema.safeParse(res.structuredContent).success, true);
    // Contract §3.5: a seal is integrity only; the outcome is never safe_to_send. The file's own report's word is attributed.
    assert.equal(res.structuredContent.outcome, "incomplete");
    // omitly#1821 part C: the engine's one answer for the older seal format: its own state, no validity, the owner's words.
    assert.equal(res.structuredContent.embeddedReport.verifierVerdict, "seal_older_format");
    assert.equal(res.structuredContent.embeddedReport.sealValid, null);
    assert.equal(res.structuredContent.seal.state, "older_format");
    assert.match(res.content[0].text, /Older seal format this version no longer checks/);
    assertNoLeak("verify_seal", res);
  });
});

test("verify_document: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "verify_document",
      arguments: { pdfPath: docPath },
    });
    // Same shared engine call as verify_seal (omitly#113) — same isError
    // discipline: `false` explicitly, not absent.
    assert.equal(res.isError, false);
    assert.equal(verifySealOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.outcome, "incomplete");
    assert.equal(res.structuredContent.embeddedReport.verifierVerdict, "seal_older_format");
    assert.equal(res.structuredContent.embeddedReport.sealValid, null);
    assert.equal(res.structuredContent.seal.state, "older_format");
    assert.match(res.content[0].text, /Older seal format this version no longer checks/);
    assertNoLeak("verify_document", res);
  });
});

test("create_pdf: validates outputSchema and leaks nothing", async () => {
  await withClient(async (client) => {
    const outputPath = path.join(root, "created.pdf");
    const res: any = await client.callTool({
      name: "create_pdf",
      arguments: { outputPath, source: "# Hello\n\nNo PII here." },
    });
    assert.ok(!res.isError);
    assert.equal(createPdfOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.output, outputPath);
    assertNoLeak("create_pdf", res);
  });
});

test("check_redaction: validates outputSchema and leaks nothing (dirty doc)", async () => {
  await withClient(async (client) => {
    const res: any = await client.callTool({
      name: "check_redaction",
      arguments: { pdfPath: docPath },
    });
    // omitly#1857: a completed check with findings is a result, not a tool failure.
    assert.equal(res.isError, false);
    assert.equal(checkRedactionOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.clean, false);
    assert.equal(res.structuredContent.totalFindings, 3);
    assertNoLeak("check_redaction (dirty)", res);
  });
});

test("check_redaction: validates outputSchema and leaks nothing (clean doc)", async () => {
  await withClient(async (client) => {
    const cleanPath = path.join(root, "clean.pdf");
    writeFileSync(cleanPath, "%PDF-1.4\nNothing sensitive in here.");
    const res: any = await client.callTool({
      name: "check_redaction",
      arguments: { pdfPath: cleanPath },
    });
    assert.equal(res.isError, false, "omitly#1857: a completed check says so explicitly");
    assert.equal(checkRedactionOutputSchema.safeParse(res.structuredContent).success, true);
    assert.equal(res.structuredContent.clean, true);
    assertNoLeak("check_redaction (clean)", res);
  });
});

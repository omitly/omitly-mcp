/**
 * omitly#2067: the Desktop extension's `check_redaction` returns this server's structured result.
 *
 * The extension is `mcpb/server/index.js` — the MCPB bundle, a deliberately separate, smaller CommonJS server. Until omitly#2067 its
 * `check_redaction` returned `structuredContent: { outcome }` alone, where this server returns the whole `checkRedactionOutputSchema`
 * (`scanComplete`, `clean`, `totalFindings`, `byKind`, `regions`, `survivors`, `offPage`, `coverage`, `verdict`, `outcome`,
 * `evaluation`). The plugin's pre-send skill reads those fields and reads a missing one as "not checked", so on the Desktop every check
 * read "not checked". This is the real oracle for the fix: BOTH real servers are started over stdio — this server's built bin
 * (`dist/index.js`) and the extension (`mcpb/server/index.js`) — each on the bundled wasm (the free tier: no native engine is
 * configured), each asked about a byte-for-byte copy of the same fixtures, and their answers are compared field by field.
 *
 * EQUAL on both: `isError`, `outcome`, `scanComplete`, `clean`, `totalFindings`, `byKind`, the verdict (its word, blocking, reason code,
 * page counts and every line — apart from `checkedAt`, the time of the check), and each region's and survivor's page, kind and masked
 * preview. The extension's result must also parse with this server's own exported schema.
 *
 * DIFFERENT on purpose (omitly#2067; issue #2058 questions this server's raw values): the extension carries no file-derived string that
 * its own text withholds. `offPage[].source` is the finding's CATEGORY there, not this server's raw `attachment:{name}` /
 * `metadata:{key}`; and `coverage.notScanned` holds the fixed label of each of this server's raw lines (they can carry an attachment's
 * name, a font's name or an error). Both are asserted against this server's own values, so the two cannot drift apart silently.
 *
 * omitly#2069: the same comparison for `verify_redaction`. The extension has no native engine and no sidecar, so its result is always the
 * re-scan (`mode: "rescan"`), the mode this server itself takes here (the fixtures have no sidecar beside them): `isError`, `outcome`,
 * `mode`, `scanComplete`, `clean`, `totalFindings`, each finding's `where`, `page`, `kind` and masked preview in order, and the verdict
 * apart from `checkedAt` — with the extension's off-page `source` again the category of this server's raw source. The extension's result
 * must parse with this server's own exported `verifyRedactionOutputSchema`.
 *
 * The extension server loads its detector from `mcpb/wasm`, which `mcpb:prep` copies from `../wasm` (`npm run build:wasm` builds it). A
 * `before` hook runs that copy when it is missing. If the extension server still cannot run, the test FAILS under CI (an oracle that
 * could not run is not a pass: CLAUDE.md invariant #3) and is skipped, printing its reason, anywhere else.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { after, before, test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { checkRedactionOutputSchema, verifyRedactionOutputSchema } from "./index.js";
import { disclosureLabel } from "./coverage-rule.js";
import { PKG, WORKSPACE, skipFixtures, textOf } from "./testing/rig.js";

/** `dist/`: this file is compiled next to the bin it starts. */
const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, "index.js");
const EXTENSION = path.join(PKG, "mcpb", "server", "index.js");
const COPY_WASM = path.join(PKG, "mcpb", "scripts", "copy-wasm.mjs");
const EXTENSION_WASM = path.join(PKG, "mcpb", "wasm", "leakcheck_wasm.js");

/** The made-up address under the drawn box in tests/fixtures/covered-text.pdf (scripts/pre-send-eval/fixtures.mjs). */
const RAW_ADDRESS = "zz.fake@example.com";

/**
 * [fixture under tests/fixtures, the outcome both servers give it]. The first five are the pre-send harness's fixtures
 * (scripts/pre-send-eval/fixtures.mjs): a finding under a box, a clean file, invisible text, an encrypted file and a scanned page. The
 * last two are here because none of those five has an off-page finding: they are what makes the `offPage` comparison real. Each outcome
 * is already pinned on each server — `pass-contract-v02.test.ts` (this server, on its wasm) and `mcpb/server/pass-contract-v02.test.js`
 * (the extension) — and is asserted here too, so the comparison cannot pass on two servers that both fail.
 */
const FIXTURES: readonly [string, string][] = [
  ["tests/fixtures/covered-text.pdf", "not_a_pass"],
  ["tests/fixtures/clean-text.pdf", "safe_to_send"],
  ["tests/fixtures/invisible-text.pdf", "needs_review"],
  ["tests/fixtures/encrypted-aes256-survivor.pdf", "incomplete"],
  ["tests/fixtures/au-corpus/05-scanned-raster.pdf", "needs_review"],
  ["tests/fixtures/au-corpus/07-incremental-update-prior-revision.pdf", "needs_review"],
  ["tests/fixtures/au-corpus/08-acroform-fields.pdf", "needs_review"],
  // omitly#2057 (contract C6b): a large pasted image beside text is needs_review with a count of 1; a letterhead-logo-sized image passes with 0.
  ["omitly-mcp/tests/fixtures/large-image-2057/E-pasted-300x129.pdf", "needs_review"],
  ["omitly-mcp/tests/fixtures/large-image-2057/G1-logo-180x60.pdf", "safe_to_send"],
];

/** An off-page source's category (contract §6.4, errata G5): the part before the first ":", from the closed set; anything else is `other`. */
const CATEGORY: Readonly<Record<string, string>> = {
  "prior-revision": "revision",
  "form-field": "form",
  "form-xobject": "form-xobject",
  annotation: "annotation",
  metadata: "metadata",
  attachment: "attachment",
};
const categoryOf = (source: string): string => {
  const head = source.split(":")[0]!;
  return Object.prototype.hasOwnProperty.call(CATEGORY, head) ? CATEGORY[head]! : "other";
};

/** A verdict without `checkedAt`: the time of the check is the one thing two servers cannot share. */
function withoutTime(verdict: any): any {
  const copy = JSON.parse(JSON.stringify(verdict));
  if (copy.result) delete copy.result.checkedAt;
  return copy;
}

/** An oracle that could not run is not a pass (CLAUDE.md invariant #3): under CI it fails; anywhere else it skips, printing why. */
function cannotRun(t: TestContext, reason: string): void {
  const message = `the parity oracle could not run: ${reason}`;
  if (process.env.CI) assert.fail(message);
  t.skip(message);
}

const ENGINE_SETTINGS = new Set(["OMITLY_REDACT_BIN", "OMITLY_PDF_BIN", "OMITLY_ENGINE_DIR"]);

/**
 * The environment both servers get: this process's, without any native-engine setting. The parity is the free tier, wasm against wasm —
 * a configured engine would answer for this server and drop its `evaluation` — so none may leak in from the shell.
 */
function childEnv(root: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && !ENGINE_SETTINGS.has(key)) env[key] = value;
  }
  // The fixtures folder is the allowed dir, and every file a server writes stays inside it: the real state dir is never touched.
  return {
    ...env,
    OMITLY_ALLOWED_DIR: root,
    OMITLY_STATE_DIR: path.join(root, "state"),
    OMITLY_DATA_DIR: path.join(root, "data"),
    HOME: root,
    USERPROFILE: root,
  };
}

interface Server {
  /** One document-tool call: every tool here takes the file as its only argument. */
  call(tool: string, pdfPath: string): Promise<any>;
  close(): Promise<void>;
}

/** One real server over stdio: `node <entry>`, asked nothing until `call`. */
async function start(entry: string, env: Record<string, string>): Promise<Server> {
  const transport = new StdioClientTransport({ command: process.execPath, args: [entry], env, stderr: "pipe" });
  // Piped and read: a server that cannot start says why in the failure (below), and can never block on a pipe nobody drains.
  let stderr = "";
  transport.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  const client = new Client({ name: "extension-structured-parity", version: "0" });
  try {
    await client.connect(transport);
  } catch (error) {
    await client.close().catch(() => {});
    const why = error instanceof Error ? error.message : String(error);
    throw new Error(`${why}\n--- ${path.relative(PKG, entry)} stderr ---\n${stderr.trim()}`);
  }
  return {
    call: (tool, pdfPath) => client.callTool({ name: tool, arguments: { pdfPath } }),
    close: async () => {
      await client.close();
    },
  };
}

let copiedWasm = false;

before(() => {
  if (skipFixtures || existsSync(EXTENSION_WASM)) return;
  try {
    execFileSync(process.execPath, [COPY_WASM], { stdio: "pipe" });
  } catch {
    // Reported by the test: without the wasm the extension server has no detector.
  }
  copiedWasm = existsSync(EXTENSION_WASM);
});

after(() => {
  // Only what this run copied: `mcpb:prep` may have put its own copy there.
  if (copiedWasm) rmSync(path.dirname(EXTENSION_WASM), { recursive: true, force: true });
});

test(
  "check_redaction and verify_redaction's structured results are the same from the Desktop extension as from this server",
  { skip: skipFixtures, timeout: 180_000 },
  async (t) => {
    if (!existsSync(EXTENSION_WASM)) {
      cannotRun(
        t,
        `the extension server has no detector: ${EXTENSION_WASM} is missing and ${COPY_WASM} could not copy it there ` +
          "(run `npm run build:wasm` in omitly-mcp first)",
      );
      return;
    }
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-extension-parity-")));
    const remove = () => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    const env = childEnv(root);

    // The extension first: if it cannot start there is nothing else to close. This server's own bin failing to start is never a skip.
    const started: Server | Error = await start(EXTENSION, env).catch((error: unknown) =>
      error instanceof Error ? error : new Error(String(error)),
    );
    if (started instanceof Error) {
      remove();
      cannotRun(t, `the extension server (mcpb/server/index.js) did not start: ${started.message}`);
      return;
    }
    const extension = started;
    const plugin = await start(BIN, env).catch(async (error: unknown) => {
      await extension.close();
      remove();
      throw error;
    });

    try {
      const docs = FIXTURES.map(([rel, want]) => {
        const doc = path.join(root, path.basename(rel));
        copyFileSync(path.join(WORKSPACE, rel), doc);
        return { rel, want, doc };
      });
      const seen = { pass: false, findings: false, incomplete: false, offPage: false, verifyPass: false, verifyFindings: false, verifyOffPage: false };
      for (const { rel, want, doc } of docs) {
        const fromPlugin: any = await plugin.call("check_redaction", doc);
        const fromExtension: any = await extension.call("check_redaction", doc);
        const p = fromPlugin.structuredContent;
        const e = fromExtension.structuredContent;

        // `isError` agrees, and neither is an error: every fixture here is a COMPLETED check on both servers (row 0 is text only).
        assert.equal(fromPlugin.isError, false, `${rel}: this server's check did not complete\n${textOf(fromPlugin)}`);
        assert.equal(
          fromExtension.isError,
          fromPlugin.isError,
          `${rel}: isError differs (this server ${fromPlugin.isError}, the extension ${fromExtension.isError})\n${textOf(fromExtension)}`,
        );
        assert.ok(p && e, `${rel}: a completed check carries a structured result on both servers`);

        // The extension's result IS this server's schema: the same keys and types, strict, and the same refinements.
        const parsed = checkRedactionOutputSchema.safeParse(e);
        assert.ok(
          parsed.success,
          `${rel}: the extension's structuredContent does not parse with checkRedactionOutputSchema\n` +
            `${parsed.success ? "" : JSON.stringify(parsed.error.issues, null, 2)}\n${JSON.stringify(e, null, 2)}`,
        );

        // What the skill reads is the same on both.
        for (const key of ["outcome", "scanComplete", "clean", "totalFindings", "byKind"] as const) {
          assert.deepEqual(e[key], p[key], `${rel}: ${key} differs`);
        }
        assert.equal(p.outcome, want, `${rel}: the outcome this server gives the fixture`);
        assert.equal(e.evaluation, true, `${rel}: the extension is the free tier`);
        assert.equal(p.evaluation, true, `${rel}: this server ran on its bundled wasm, not on a native engine`);
        assert.equal(e.verdict.verdict, p.verdict.verdict, `${rel}: verdict.verdict differs`);
        assert.equal(e.verdict.blocking, p.verdict.blocking, `${rel}: verdict.blocking differs`);
        assert.equal(e.verdict.reason_code, p.verdict.reason_code, `${rel}: verdict.reason_code differs`);
        assert.equal(e.verdict.result === null, p.verdict.result === null, `${rel}: one server has a verdict result and the other does not`);
        for (const key of ["pagesTotal", "pagesRead"] as const) {
          assert.deepEqual(e.verdict.result?.[key], p.verdict.result?.[key], `${rel}: verdict.result.${key} differs`);
        }
        // The `review` and `reasons` lines, and every other section the engine wrote ...
        for (const key of ["review", "reasons", "checked", "notChecked", "problems", "information", "decisions"] as const) {
          assert.deepEqual(e.verdict.result?.[key], p.verdict.result?.[key], `${rel}: the verdict.result.${key} lines differ`);
        }
        // ... so the whole verdict is the same, apart from the time of the check.
        assert.deepEqual(withoutTime(e.verdict), withoutTime(p.verdict), `${rel}: the verdict differs`);
        const listed = (r: any) => ({ page: r.page, kind: r.kind, preview: r.preview });
        assert.deepEqual(e.regions.map(listed), p.regions.map(listed), `${rel}: the regions differ (page, kind, masked preview)`);
        assert.deepEqual(e.survivors.map(listed), p.survivors.map(listed), `${rel}: the survivors differ (page, kind, masked preview)`);

        // What differs on purpose. An off-page finding's source is its category on the extension, where this server keeps the raw value.
        assert.deepEqual(
          e.offPage.map((f: any) => ({ kind: f.kind, preview: f.preview })),
          p.offPage.map((f: any) => ({ kind: f.kind, preview: f.preview })),
          `${rel}: the offPage kinds and masked previews differ`,
        );
        assert.deepEqual(
          e.offPage.map((f: any) => f.source),
          p.offPage.map((f: any) => categoryOf(f.source)),
          `${rel}: offPage[].source is not the category of this server's raw source`,
        );
        for (const key of [
          "pagesScanned",
          "pagesTotal",
          "priorRevisionsScanned",
          "metadataScanned",
          "acroformScanned",
          "attachmentsScanned",
          "formXobjectsScanned",
          "annotationAppearancesScanned",
          "pagesFailedCount",
          "pagesWithLargeImages",
        ] as const) {
          assert.deepEqual(e.coverage[key], p.coverage[key], `${rel}: coverage.${key} differs`);
        }
        assert.equal(p.coverage.pagesWithLargeImages, rel.includes("E-pasted") ? 1 : 0, `${rel}: the number of pages with large images`);
        // And `coverage.notScanned` is the fixed label of each of this server's raw lines — the very list the extension's text prints.
        const raw: string[] = [...p.coverage.notScanned];
        const failedPages = `${p.coverage.pagesFailedCount} page(s) that could not be parsed`;
        if (p.coverage.pagesFailedCount > 0) assert.equal(raw.pop(), failedPages, `${rel}: this server appends its failed-pages line last`);
        const labels = [...new Set(raw.map((line) => disclosureLabel(line)))];
        if (p.coverage.pagesFailedCount > 0) labels.push(failedPages);
        assert.deepEqual(e.coverage.notScanned, labels, `${rel}: coverage.notScanned is not the text's label for each of this server's lines`);
        const text = textOf(fromExtension);
        if (labels.length > 0) {
          assert.ok(
            text.includes(`  Not scanned: ${labels.join(", ")}\n`),
            `${rel}: the extension's text and structured result do not name the same not-scanned labels\n${text}`,
          );
        }

        // Masked previews only: the address under the box leaves neither server.
        if (rel.endsWith("covered-text.pdf")) {
          for (const [server, sc] of [["this server", p], ["the extension", e]] as const) {
            assert.ok(!JSON.stringify(sc).includes(RAW_ADDRESS), `${rel}: the raw address reached ${server}'s structured result`);
            for (const r of [...sc.regions, ...sc.survivors, ...sc.offPage]) {
              assert.ok(typeof r.preview === "string" && r.preview.includes("•"), `${rel}: a preview from ${server} is not masked`);
            }
          }
        }

        // ---- omitly#2069: the same comparison for `verify_redaction`. The extension has no native engine and no sidecar, so it is
        // always the re-scan; this server is the re-scan here too (the fixtures are copied in without any sidecar beside them).
        const fromPluginVerify: any = await plugin.call("verify_redaction", doc);
        const fromExtensionVerify: any = await extension.call("verify_redaction", doc);
        const pv = fromPluginVerify.structuredContent;
        const ev = fromExtensionVerify.structuredContent;
        assert.equal(fromPluginVerify.isError, false, `${rel}: this server's verify did not complete\n${textOf(fromPluginVerify)}`);
        assert.equal(
          fromExtensionVerify.isError,
          fromPluginVerify.isError,
          `${rel}: verify isError differs (this server ${fromPluginVerify.isError}, the extension ${fromExtensionVerify.isError})\n${textOf(fromExtensionVerify)}`,
        );
        assert.ok(pv && ev, `${rel}: a completed verify carries a structured result on both servers`);

        // The extension's result IS this server's schema: the same keys and types, strict, and the same refinements.
        const parsedVerify = verifyRedactionOutputSchema.safeParse(ev);
        assert.ok(
          parsedVerify.success,
          `${rel}: the extension's verify structuredContent does not parse with verifyRedactionOutputSchema\n` +
            `${parsedVerify.success ? "" : JSON.stringify(parsedVerify.error.issues, null, 2)}\n${JSON.stringify(ev, null, 2)}`,
        );

        // `mode` is "rescan" on both: the extension never has a sidecar, and none of these fixtures carries one.
        assert.equal(pv.mode, "rescan", `${rel}: this server's verify is the re-scan here (no sidecar beside the fixture)`);
        assert.equal(ev.mode, "rescan", `${rel}: the extension's verify is always the re-scan`);
        for (const key of ["outcome", "mode", "scanComplete", "clean", "totalFindings"] as const) {
          assert.deepEqual(ev[key], pv[key], `${rel}: verify ${key} differs`);
        }
        assert.deepEqual(withoutTime(ev.verdict), withoutTime(pv.verdict), `${rel}: the verify verdict differs`);
        // Each finding, in the scan's own order: the list it came from (`where`), and its page, kind and masked preview.
        const findingShape = (f: any) => ({ where: f.where, page: f.page, kind: f.kind, preview: f.preview });
        assert.deepEqual(
          ev.findings.map(findingShape),
          pv.findings.map(findingShape),
          `${rel}: the verify findings differ (where, page, kind, masked preview)`,
        );
        // The one difference on purpose: the extension's off-page `source` is the category of this server's raw source.
        const offPageOf = (findings: any[]) => findings.filter((f: any) => f.where === "offPage");
        assert.deepEqual(
          offPageOf(ev.findings).map((f: any) => f.source),
          offPageOf(pv.findings).map((f: any) => categoryOf(f.source)),
          `${rel}: verify offPage[].source is not the category of this server's raw source`,
        );
        // Masked previews only: the address under the box leaves neither server's verify result either.
        if (rel.endsWith("covered-text.pdf")) {
          for (const [server, sc] of [["this server", pv], ["the extension", ev]] as const) {
            assert.ok(!JSON.stringify(sc).includes(RAW_ADDRESS), `${rel}: the raw address reached ${server}'s verify result`);
          }
          for (const f of ev.findings) {
            assert.ok(typeof f.preview === "string" && f.preview.includes("•"), `${rel}: a verify preview from the extension is not masked`);
          }
        }

        if (e.outcome === "safe_to_send") seen.pass = true;
        if (e.totalFindings > 0) seen.findings = true;
        if (!e.scanComplete) seen.incomplete = true;
        if (e.offPage.length > 0) seen.offPage = true;
        if (ev.outcome === "safe_to_send") seen.verifyPass = true;
        if (ev.totalFindings > 0) seen.verifyFindings = true;
        if (offPageOf(ev.findings).length > 0) seen.verifyOffPage = true;
        console.log(
          `[extension-structured-parity] ${rel}: check outcome=${e.outcome} totalFindings=${e.totalFindings} offPage=${e.offPage.length} ` +
            `pagesRead=${e.verdict.result?.pagesRead}/${e.verdict.result?.pagesTotal} | verify outcome=${ev.outcome} mode=${ev.mode} ` +
            `scanComplete=${ev.scanComplete} totalFindings=${ev.totalFindings} findings=${ev.findings.length}`,
        );
      }
      // The comparison above is not vacuous: the fixtures hold a pass, a result with findings, an incomplete scan and an off-page finding
      // — on check_redaction and on verify_redaction alike.
      assert.ok(seen.pass && seen.findings && seen.incomplete && seen.offPage, JSON.stringify(seen));
      assert.ok(seen.verifyPass && seen.verifyFindings && seen.verifyOffPage, `verify_redaction: ${JSON.stringify(seen)}`);
    } finally {
      await extension.close();
      await plugin.close();
      remove();
    }
  },
);

/**
 * omitly#2075 row 14: a path typed with `~` reaches the same checked file, on both real servers.
 *
 * Both are started over stdio with the allowed folder `<home>/Documents` and the temporary home set through `HOME` AND
 * `USERPROFILE` (Windows reads the second). `check_redaction` is asked once with `~/Documents/<fixture>` and once with
 * the full path. The `~` call must have SUCCEEDED (a completed check on a known fixture) before the two answers are
 * compared, so two identical errors cannot pass. The unit tests prove the helper; this proves the shipped servers call it.
 */
test(
  "2075: a ~ path gives the same checked result as the full path, on the extension and on this server",
  { skip: skipFixtures, timeout: 180_000 },
  async (t) => {
    if (!existsSync(EXTENSION_WASM)) {
      cannotRun(t, `the extension server has no detector: ${EXTENSION_WASM} is missing and ${COPY_WASM} could not copy it there`);
      return;
    }
    const home = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-tilde-home-")));
    const root = path.join(home, "Documents");
    mkdirSync(root);
    const fixture = "tests/fixtures/clean-text.pdf";
    const name = path.basename(fixture);
    copyFileSync(path.join(WORKSPACE, fixture), path.join(root, name));
    const env: Record<string, string> = {
      ...childEnv(root),
      OMITLY_STATE_DIR: path.join(home, "state"),
      OMITLY_DATA_DIR: path.join(home, "data"),
      HOME: home,
      USERPROFILE: home,
    };
    const remove = () => rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

    const started: Server | Error = await start(EXTENSION, env).catch((error: unknown) =>
      error instanceof Error ? error : new Error(String(error)),
    );
    if (started instanceof Error) {
      remove();
      cannotRun(t, `the extension server (mcpb/server/index.js) did not start: ${started.message}`);
      return;
    }
    const extension = started;
    const plugin = await start(BIN, env).catch(async (error: unknown) => {
      await extension.close();
      remove();
      throw error;
    });
    // A home that does not exist, for the refusal that must reach the caller unchanged (D3).
    const brokenEnv = { ...env, HOME: path.join(home, "no-such-home"), USERPROFILE: path.join(home, "no-such-home") };
    const brokenExtension = await start(EXTENSION, brokenEnv).catch(() => undefined);
    const brokenPlugin = await start(BIN, brokenEnv).catch(() => undefined);

    try {
      const typed = `~/Documents/${name}`;
      const full = path.join(root, name);
      for (const [label, server] of [["the extension", extension], ["this server", plugin]] as const) {
        const viaTilde: any = await server.call("check_redaction", typed);
        const viaFull: any = await server.call("check_redaction", full);
        // The ~ call succeeded: a completed check of the known fixture, not an error.
        assert.equal(viaTilde.isError, false, `${label}: the ~ call failed\n${textOf(viaTilde)}`);
        assert.ok(viaTilde.structuredContent, `${label}: the ~ call carries a structured result`);
        assert.equal(viaTilde.structuredContent.outcome, "safe_to_send", `${label}: the ~ call's outcome\n${textOf(viaTilde)}`);
        assert.equal(viaFull.isError, false, `${label}: the full-path call failed\n${textOf(viaFull)}`);
        assert.equal(viaFull.structuredContent.outcome, "safe_to_send", `${label}: the full-path call's outcome`);
        assert.deepEqual(
          { ...viaTilde.structuredContent, verdict: withoutTime(viaTilde.structuredContent.verdict) },
          { ...viaFull.structuredContent, verdict: withoutTime(viaFull.structuredContent.verdict) },
          `${label}: the ~ result differs from the full-path result`,
        );
      }
      // A file the home folder does not hold is "not found" quoting the typed path, on both.
      for (const [label, server] of [["the extension", extension], ["this server", plugin]] as const) {
        const missing: any = await server.call("check_redaction", "~/Documents/absent.pdf");
        assert.equal(missing.isError, true, label);
        assert.ok(textOf(missing).includes("input file not found: ~/Documents/absent.pdf"), `${label}: ${textOf(missing)}`);
      }
      // D3: a home that cannot be determined is refused with its own message, which reaches the caller whole.
      assert.ok(brokenExtension && brokenPlugin, "the servers with an unusable home started");
      // (Not the fixture's name: both servers mask a word like "clean" in any text they print, which is existing behaviour.)
      const d3 = `cannot expand "~" in "~/Documents/a.pdf": the home folder could not be determined. Give the full path.`;
      for (const [label, server] of [["the extension", brokenExtension], ["this server", brokenPlugin]] as const) {
        const refused: any = await server.call("check_redaction", "~/Documents/a.pdf");
        assert.equal(refused.isError, true, label);
        assert.ok(textOf(refused).includes(d3), `${label}: ${textOf(refused)}`);
      }
    } finally {
      await extension.close();
      await plugin.close();
      await brokenExtension?.close();
      await brokenPlugin?.close();
      remove();
    }
  },
);

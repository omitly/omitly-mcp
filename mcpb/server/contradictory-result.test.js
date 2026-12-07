/**
 * omitly#2078: the last line of both check tools in the MCPB bundle's server — `if (structuredViolation(structured)) return
 * { content: [{ type: "text", text: CONTRADICTORY_RESULT }], isError: true }` in index.js — had no test driving either handler
 * into it, so deleting either line failed nothing. This file starts the real bundle server twice over the same clean fixture:
 * once with the COPIED verdict.js's `structuredViolation` export replaced (by an appended line that runs when index.js first
 * requires verdict.js, before index.js destructures it) by a stub that always reports a violation, so BOTH handlers take the
 * refusal branch; once unmodified, as the control proving the stub, not the fixture, is what trips it. Run by
 * `node --test mcpb/server/*.test.js`.
 *
 * The harness below (the MISSING/SKIP constants and `start`) is copied from structured-check.test.js rather than imported
 * from it — a .test.js file is not importable, and adding a new non-test .js to this directory would put it in the app —
 * with one extra option: `forceViolation` appends the stub line to the copied verdict.js, never the real one.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { CONTRADICTORY_RESULT } = require("./verdict.js");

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
 *  is loaded from ../wasm beside index.js, so a private copy of both is used: it never races another test file's copy. With
 *  `forceViolation`, the COPIED verdict.js gains a last line replacing its `structuredViolation` export with one that always reports a
 *  violation — that line runs when index.js first requires verdict.js, before index.js destructures the export, so both check tools
 *  return the CONTRADICTORY_RESULT refusal no matter what the document is. */
async function start(fixtureRel, forceViolation) {
  const { Client } = require("@modelcontextprotocol/client");
  const { StdioClientTransport } = require("@modelcontextprotocol/client/stdio");
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-mcpb-2078-")));
  const app = path.join(root, "app");
  mkdirSync(path.join(app, "server"), { recursive: true });
  for (const f of readdirSync(__dirname)) if (f.endsWith(".js") && !f.endsWith(".test.js")) copyFileSync(path.join(__dirname, f), path.join(app, "server", f));
  copyFileSync(path.join(__dirname, "..", "manifest.json"), path.join(app, "manifest.json"));
  cpSync(WASM_DIR, path.join(app, "wasm"), { recursive: true });
  if (forceViolation) appendFileSync(path.join(app, "server", "verdict.js"), `\nmodule.exports.structuredViolation = () => "forced by contradictory-result.test.js";\n`);
  let nodePath;
  try {
    symlinkSync(NODE_MODULES, path.join(app, "node_modules"));
  } catch {
    nodePath = NODE_MODULES; // no symlink privilege (Windows without it): CommonJS `require` also searches NODE_PATH
  }
  const doc = path.join(root, "doc.pdf");
  copyFileSync(path.join(FIXTURES, fixtureRel), doc);
  const client = new Client({ name: "mcpb-2078", version: "0.0.0" });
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

test("2078: with the forced violation, verify_redaction then check_redaction each return the one fixed refusal and no structured result", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  const forced = await start("clean-text.pdf", true);
  try {
    for (const name of ["verify_redaction", "check_redaction"]) {
      const res = await forced.call(name);
      const text = textOf(res);
      assert.equal(res.isError, true, `${name}: ${text}`);
      assert.equal(text, CONTRADICTORY_RESULT, `${name}: the text is exactly CONTRADICTORY_RESULT: ${text}`);
      assert.equal(res.structuredContent, undefined, `${name}: the refusal is text only`);
    }
  } finally {
    await forced.close();
  }
});

test("2078: control — the same clean file passes both tools, so the forced stub, not the fixture, is what trips the refusal", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  const clean = await start("clean-text.pdf", false);
  try {
    for (const name of ["verify_redaction", "check_redaction"]) {
      const res = await clean.call(name);
      const text = textOf(res);
      assert.equal(res.isError, false, `${name}: ${text}`);
      assert.equal(res.structuredContent.outcome, "safe_to_send", `${name}: ${text}`);
    }
  } finally {
    await clean.close();
  }
});

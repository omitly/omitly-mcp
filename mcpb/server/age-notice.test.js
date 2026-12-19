/**
 * omitly#2083: tests for the MCPB bundle's age notice — age-notice.js (the pure pieces), the
 * real bundle server appending the notice as the last content item of every tool result once
 * the stamped build date is old enough, and the bundle's no-network posture (the reason the
 * notice exists at all: the extension never updates itself, so it may only SAY how old it is).
 *
 * The real-server harness below (the MISSING/SKIP constants and `start`) is copied from
 * structured-check.test.js rather than imported from it — a .test.js file is not importable, and
 * adding a new non-test .js to this directory would put it in the app — with two extra options:
 * `builtAt` stamps a build-info.json into the COPIED server/ (never the source tree) — a
 * YYYY-MM-DD string is stamped as `{"builtAt":"<s>"}`, an object `{ body }` writes that body
 * verbatim (a corrupt stamp), and `undefined` writes no file at all — and `callAt` calls a tool
 * with an explicit path (for the outside-the-allowed-folder error result).
 * Run by `node --test mcpb/server/*.test.js`.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { AGE_NOTICE_DAYS, ageNotice, formatBuildDate, readBuildInfo } = require("./age-notice.js");

const DAY = 86400000;
const BUILD = "2026-12-07";
const BUILD_MS = Date.UTC(2026, 11, 7);
/** The owner-approved wording, verbatim, for 5.6.9 built 2026-12-07. */
const NOTICE_569 =
  "This Omitly extension is version 5.6.9, built 7 Dec 2026. It does not update itself, and a newer version may be out: https://omitly.app/mcp/?via=mcp";

test("29 days after the build is too new, exactly 30 days and 400 days carry the notice", () => {
  assert.equal(AGE_NOTICE_DAYS, 30);
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS + 29 * DAY), null, "29 days: null");
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS + 400 * DAY), NOTICE_569, "400 days: the line");
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS + 30 * DAY), NOTICE_569, "exactly 30 days: the line");
  // The age is WHOLE days (Math.floor): 29 days and 12 hours is still 29.
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS + 29 * DAY + 12 * 3600000), null, "29.5 days: null");
  // A clock earlier than the build date is a negative age, so null; so is the build instant itself.
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS - DAY), null, "one day before: null");
  assert.equal(ageNotice("5.6.9", BUILD, BUILD_MS), null, "the build instant: null");
});

test("the exact line for version 5.6.9 built 2026-12-07, at exactly 30 days later (2027-01-06)", () => {
  assert.equal(ageNotice("5.6.9", "2026-12-07", Date.UTC(2027, 0, 6)), NOTICE_569);
});

test("ageNotice is null for a builtAt that is null or not a real calendar date", () => {
  const now = Date.now();
  for (const bad of [null, undefined, "", "2026-13-01", "2026-02-30", "7 Dec 2026", "2026-12-7", "20261207", 42]) {
    assert.equal(ageNotice("5.6.9", bad, now), null, `builtAt ${JSON.stringify(bad)}: null`);
  }
});

test("formatBuildDate: no leading zero on the day, fixed English months", () => {
  assert.equal(formatBuildDate("2026-01-01"), "1 Jan 2026");
  assert.equal(formatBuildDate("2027-12-31"), "31 Dec 2027");
  assert.equal(formatBuildDate("2026-12-07"), "7 Dec 2026");
});

test("readBuildInfo: the stamped date, and null without throwing for every unusable file", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-age-notice-"));
  try {
    // No file at all.
    assert.equal(readBuildInfo(dir), null);
    // Invalid JSON.
    writeFileSync(path.join(dir, "build-info.json"), '{"builtAt":"2026-12-07"');
    assert.equal(readBuildInfo(dir), null);
    // A JSON array.
    writeFileSync(path.join(dir, "build-info.json"), '[{"builtAt":"2026-12-07"}]');
    assert.equal(readBuildInfo(dir), null);
    // JSON null (typeof null is "object").
    writeFileSync(path.join(dir, "build-info.json"), "null");
    assert.equal(readBuildInfo(dir), null);
    // An object without builtAt.
    writeFileSync(path.join(dir, "build-info.json"), '{"when":"2026-12-07"}');
    assert.equal(readBuildInfo(dir), null);
    // builtAt values that are not real calendar dates in YYYY-MM-DD form.
    for (const body of ['{"builtAt":"2026-13-01"}', '{"builtAt":"2026-02-30"}', '{"builtAt":"7 Dec 2026"}', '{"builtAt":42}', '{"builtAt":null}']) {
      writeFileSync(path.join(dir, "build-info.json"), body);
      assert.equal(readBuildInfo(dir), null, body);
    }
    // The exact bytes the stamp script writes.
    writeFileSync(path.join(dir, "build-info.json"), '{"builtAt":"2026-12-07"}\n');
    assert.equal(readBuildInfo(dir), "2026-12-07");
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

// ---- the real bundle server: the notice as the last content item of every result ---------------------------------------------------------------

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

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** The expected notice, built in the test from its own month table and the COPIED manifest's version — not read out of
 *  the module under test, so an age-notice.js regression cannot make the expectation drift with it. */
const expectedNotice = (version, builtAt) =>
  `This Omitly extension is version ${version}, built ${Number(builtAt.slice(8, 10))} ` +
  `${MONTHS[Number(builtAt.slice(5, 7)) - 1]} ${builtAt.slice(0, 4)}. It does not update itself, ` +
  `and a newer version may be out: https://omitly.app/mcp/?via=mcp`;
/** A UTC date `days` before now (or of now itself, for days = 0), as the stamp writes it. */
const isoDaysAgo = (days) => new Date(Date.now() - days * DAY).toISOString().slice(0, 10);

/** A copy of this server directory beside the bundled wasm, stamped with `builtAt` in the copied server/build-info.json
 *  (the source tree's is never touched; a string stamps `{"builtAt":"<s>"}`, an object `{ body }` writes that raw body,
 *  `undefined` writes none), started over stdio with `fixtureRel` byte for byte as its document. The wasm is
 *  loaded from ../wasm beside index.js, so a private copy of both is used: it never races another test file's copy. */
async function start(fixtureRel, builtAt) {
  const { Client } = require("@modelcontextprotocol/client");
  const { StdioClientTransport } = require("@modelcontextprotocol/client/stdio");
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-mcpb-2083-")));
  const app = path.join(root, "app");
  mkdirSync(path.join(app, "server"), { recursive: true });
  for (const f of readdirSync(__dirname)) if (f.endsWith(".js") && !f.endsWith(".test.js")) copyFileSync(path.join(__dirname, f), path.join(app, "server", f));
  copyFileSync(path.join(__dirname, "..", "manifest.json"), path.join(app, "manifest.json"));
  cpSync(WASM_DIR, path.join(app, "wasm"), { recursive: true });
  if (builtAt !== undefined) {
    writeFileSync(path.join(app, "server", "build-info.json"), typeof builtAt === "string" ? `{"builtAt":"${builtAt}"}\n` : builtAt.body);
  }
  const version = JSON.parse(readFileSync(path.join(app, "manifest.json"), "utf8")).version;
  let nodePath;
  try {
    symlinkSync(NODE_MODULES, path.join(app, "node_modules"));
  } catch {
    nodePath = NODE_MODULES; // no symlink privilege (Windows without it): CommonJS `require` also searches NODE_PATH
  }
  const doc = path.join(root, "doc.pdf");
  copyFileSync(path.join(FIXTURES, fixtureRel), doc);
  const client = new Client({ name: "mcpb-2083", version: "0.0.0" });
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
    version,
    call: (name) => client.callTool({ name, arguments: { pdfPath: doc } }),
    callAt: (name, pdfPath) => client.callTool({ name, arguments: { pdfPath } }),
    close: async () => {
      try {
        await client.close();
      } finally {
        remove();
      }
    },
  };
}

/** The two runs are separate processes, and the wasm stamps the time it checked a file into
 *  `verdict.result.checkedAt`; that one field differs between any two runs. It is pinned to a
 *  fixed value before the deep comparison (after asserting it is there to pin), so every OTHER
 *  field of the structured result must be deep-equal between the old and the fresh build. */
const pinCheckedAt = (sc) => {
  const copy = structuredClone(sc);
  if (copy && copy.verdict && copy.verdict.result && copy.verdict.result.checkedAt !== undefined) {
    assert.equal(typeof copy.verdict.result.checkedAt, "string", "checkedAt to pin");
    copy.verdict.result.checkedAt = "<checkedAt>";
  }
  return copy;
};

test("2083 real server: a 400-day-old build's results end with the notice item, a build stamped today's do not, and everything else is identical", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  const builtAt = isoDaysAgo(400);
  const freshAt = isoDaysAgo(0);
  // Declared first, started INSIDE the try: if a later start fails, the finally still
  // closes whichever servers did start (a child process left running would outlive the
  // failed test), and never throws on one that was never started.
  let old;
  let fresh;
  try {
    old = await start("clean-text.pdf", builtAt);
    fresh = await start("clean-text.pdf", freshAt);
    const notice = expectedNotice(old.version, builtAt);
    for (const name of ["check_redaction", "find_sensitive_regions"]) {
      const oldRes = await old.call(name);
      const freshRes = await fresh.call(name);
      // The notice is the new LAST content item, exact text, nothing else appended.
      assert.equal(oldRes.content.length, freshRes.content.length + 1, `${name}`);
      assert.deepEqual(oldRes.content.at(-1), { type: "text", text: notice }, `${name}`);
      // ... so every other content item is identical, which also proves the fresh build has no notice item.
      assert.deepEqual(oldRes.content.slice(0, -1), freshRes.content, `${name}`);
      assert.ok(!JSON.stringify(freshRes.content).includes("It does not update itself"), `${name}: no notice in the fresh build`);
      // isError and structuredContent are the same both ways (checkedAt pinned, see above).
      assert.equal(freshRes.isError, oldRes.isError, `${name}: isError unchanged`);
      assert.deepEqual(pinCheckedAt(oldRes.structuredContent), pinCheckedAt(freshRes.structuredContent), `${name}: structuredContent unchanged`);
    }
    // An ERROR result carries the notice too: a path outside the allowed folder is refused,
    // and even that refusal ends with the line on an old build. The path is a fixed name under
    // tmpdir, never inside a run's mkdtemp'd root, so it is refused before any read.
    const errRes = await old.callAt("check_redaction", path.join(tmpdir(), "omitly-mcpb-2083-outside-the-allowed-folder", "x.pdf"));
    assert.equal(errRes.isError, true, JSON.stringify(errRes.content));
    assert.deepEqual(errRes.content.at(-1), { type: "text", text: notice }, "the error result ends with the notice");
  } finally {
    for (const s of [old, fresh]) if (s) await s.close();
  }
});

test("2083 real server: a build stamped exactly 30 days ago carries the notice — the boundary this file pins", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  const builtAt = isoDaysAgo(30);
  const srv = await start("clean-text.pdf", builtAt);
  try {
    const res = await srv.call("check_redaction");
    assert.deepEqual(res.content.at(-1), { type: "text", text: expectedNotice(srv.version, builtAt) });
  } finally {
    await srv.close();
  }
});

test("2083 real server: a MISSING or a CORRUPT build-info.json gives no notice and a result identical to a fresh build", { skip: SKIP }, async () => {
  assert.ok(!MISSING, MISSING);
  // Declared first, started INSIDE the try, closed in the finally only if started —
  // same shape as the first real-server test above.
  let unstamped;
  let corrupt;
  let fresh;
  try {
    unstamped = await start("clean-text.pdf", undefined); // no build-info.json in the copied server/
    corrupt = await start("clean-text.pdf", { body: "not json" }); // a stamp that does not parse
    fresh = await start("clean-text.pdf", isoDaysAgo(0));
    for (const srv of [unstamped, corrupt]) {
      for (const name of ["check_redaction", "find_sensitive_regions"]) {
        const res = await srv.call(name);
        const freshRes = await fresh.call(name);
        // Identical to the fresh-build run: same isError, same content (so NO extra notice
        // item), and the same structuredContent apart from the one timestamp field the
        // wasm stamps per run (pinned above, as in the first test).
        assert.equal(res.isError, freshRes.isError, `${name}: isError unchanged`);
        assert.deepEqual(res.content, freshRes.content, `${name}: content identical to the fresh build`);
        assert.ok(!JSON.stringify(res.content).includes("It does not update itself"), `${name}: no notice item`);
        assert.deepEqual(pinCheckedAt(res.structuredContent), pinCheckedAt(freshRes.structuredContent), `${name}: structuredContent unchanged (checkedAt pinned)`);
      }
    }
  } finally {
    for (const s of [unstamped, corrupt, fresh]) if (s) await s.close();
  }
});

// ---- no network --------------------------------------------------------------------------------------------------------------------------------

test("2083 no network: no server file requires a network module or calls fetch — and the matcher itself is not vacuous", () => {
  // The extension promises no network calls (its whole reason to exist); age-notice.js reads the
  // stamped date and Date.now() and nothing else. The banned require list: http, https, http2,
  // net, tls, dns, dgram, undici — with or without the node: prefix — plus any `fetch(` call.
  const BANNED = ["http", "https", "http2", "net", "tls", "dns", "dgram", "undici"];
  const netRequire = new RegExp(`require\\(\\s*(['"])((?:node:)?(?:${BANNED.join("|")}))\\1\\s*\\)`);
  const hits = (source) => netRequire.test(source) || source.includes("fetch(");
  // The matcher DOES flag what it exists to flag (both matchers, with and without the prefix):
  assert.equal(hits('const https = require("node:https");'), true, "flags require(\"node:https\")");
  assert.equal(hits("const h = require('https');"), true, "flags require('https')");
  assert.equal(hits("const s = require('node:net');"), true, "flags require('node:net')");
  assert.equal(hits("await fetch(url);"), true, "flags fetch(");
  // ... and does NOT flag ordinary offline requires (else the scan below passes on anything):
  assert.equal(hits('const fs = require("node:fs");'), false, "does not flag node:fs");
  assert.equal(hits('const p = require("./paths.js");'), false, "does not flag a relative require");
  assert.equal(hits("const x = 1;"), false, "does not flag ordinary code");
  // Every non-test .js file in this directory — the shipped program — is scanned:
  const files = readdirSync(__dirname).filter((f) => f.endsWith(".js") && !f.endsWith(".test.js"));
  for (const must of ["index.js", "age-notice.js", "paths.js", "replies.js", "usage.js", "outcome.js", "verdict.js"]) {
    assert.ok(files.includes(must), `${must} must be among the scanned files (got: ${files.join(", ")})`);
  }
  for (const f of files) {
    const source = readFileSync(path.join(__dirname, f), "utf8");
    assert.equal(hits(source), false, `${f} must not reach the network`);
  }
});

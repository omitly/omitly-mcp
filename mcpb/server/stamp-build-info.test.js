/**
 * omitly#2083: tests for ../scripts/stamp-build-info.mjs, spawned for real (process.execPath,
 * no shell) with `--out` pointed into a fresh temp directory, so a test never writes the source
 * tree's server/build-info.json — that file is produced by `npm run mcpb:prep` at pack time.
 * Also covered: OMITLY_BUILD_DATE set but empty (the git fallback still runs), a start from
 * outside any repository (the script runs git with its own directory as cwd, so it still reads
 * this repo's HEAD), and unknown arguments refused without writing anything.
 * Run by `node --test mcpb/server/*.test.js`.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");

const SCRIPT = path.join(__dirname, "..", "scripts", "stamp-build-info.mjs");

/** Stamp into a fresh temp dir. OMITLY_BUILD_DATE is REMOVED from the environment unless
 *  `buildDate` is given (the empty string counts as given: set-but-empty must fall back to
 *  git), so the git-HEAD path is exercised exactly as a release pack sees it. `argv(out)`
 *  replaces the default `["--out", out]` arguments (the unknown-argument refusals); `cwd`
 *  runs the script from somewhere else (os.tmpdir(): outside any repo, yet git must still
 *  read THIS repo's HEAD — the script owns its own cwd). */
function runStamp({ buildDate, argv, cwd } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-stamp-2083-"));
  const out = path.join(dir, "build-info.json");
  const env = { ...process.env };
  delete env.OMITLY_BUILD_DATE;
  if (buildDate !== undefined) env.OMITLY_BUILD_DATE = buildDate;
  const res = spawnSync(process.execPath, argv ? argv(out) : [SCRIPT, "--out", out], { env, encoding: "utf8", ...(cwd ? { cwd } : {}) });
  return {
    res,
    out,
    cleanup: () => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
  };
}

/** The UTC date of the HEAD commit, computed here the same way the script computes it. */
const headDate = () =>
  new Date(Number(execFileSync("git", ["show", "-s", "--format=%ct", "HEAD"], { encoding: "utf8" }).trim()) * 1000)
    .toISOString()
    .slice(0, 10);

test("OMITLY_BUILD_DATE set to a real calendar date stamps exactly that, exits 0, prints one line", () => {
  const { res, out, cleanup } = runStamp({ buildDate: "2026-12-07" });
  try {
    assert.equal(res.status, 0, res.stderr);
    // Exactly `{"builtAt":"2026-12-07"}` plus a trailing newline.
    assert.equal(readFileSync(out, "utf8"), '{"builtAt":"2026-12-07"}\n');
    assert.equal(res.stdout, `[mcpb] build date 2026-12-07 -> ${out}\n`);
  } finally {
    cleanup();
  }
});

test("an impossible or malformed OMITLY_BUILD_DATE is refused: non-zero exit, no file written, the bad value named", () => {
  for (const bad of ["2026-02-30", "7-12-2026"]) {
    const { res, out, cleanup } = runStamp({ buildDate: bad });
    try {
      assert.notEqual(res.status, 0, `${bad}: must exit non-zero (stdout: ${res.stdout})`);
      assert.equal(existsSync(out), false, `${bad}: must write no file`);
      assert.ok(res.stderr.includes(bad), `${bad}: the refusal must name the bad value (stderr: ${res.stderr})`);
    } finally {
      cleanup();
    }
  }
});

test("OMITLY_BUILD_DATE removed: the UTC date of the HEAD commit (computed here the same way the script computes it)", () => {
  const expected = headDate();
  const { res, out, cleanup } = runStamp();
  try {
    assert.equal(res.status, 0, res.stderr);
    assert.equal(readFileSync(out, "utf8"), `{"builtAt":"${expected}"}\n`);
    assert.equal(res.stdout, `[mcpb] build date ${expected} -> ${out}\n`);
  } finally {
    cleanup();
  }
});

test("OMITLY_BUILD_DATE set but EMPTY falls back to git too: the HEAD commit's UTC date", () => {
  const expected = headDate();
  const { res, out, cleanup } = runStamp({ buildDate: "" });
  try {
    assert.equal(res.status, 0, res.stderr);
    assert.equal(readFileSync(out, "utf8"), `{"builtAt":"${expected}"}\n`);
    assert.equal(res.stdout, `[mcpb] build date ${expected} -> ${out}\n`);
  } finally {
    cleanup();
  }
});

test("started from OUTSIDE any repo (cwd = os.tmpdir(), OMITLY_BUILD_DATE removed): still this repo's HEAD commit date, exit 0", () => {
  const expected = headDate();
  const { res, out, cleanup } = runStamp({ cwd: tmpdir() });
  try {
    // The script runs git with its OWN directory as cwd, so a caller's cwd outside
    // every repository cannot make the stamp fail or fall back to something else.
    assert.equal(res.status, 0, res.stderr);
    assert.equal(readFileSync(out, "utf8"), `{"builtAt":"${expected}"}\n`);
    assert.equal(res.stdout, `[mcpb] build date ${expected} -> ${out}\n`);
  } finally {
    cleanup();
  }
});

test("unknown arguments are refused: --out=<path>, --bogus and --out given twice each exit non-zero and write no file", () => {
  const refusals = [
    { argv: (out) => [SCRIPT, `--out=${out}`], named: (out) => `--out=${out}` },
    { argv: () => [SCRIPT, "--bogus"], named: () => "--bogus" },
    { argv: (out) => [SCRIPT, "--out", out, "--out", out], named: () => '"--out"' },
  ];
  for (const { argv, named } of refusals) {
    const { res, out, cleanup } = runStamp({ argv });
    try {
      assert.notEqual(res.status, 0, `must exit non-zero (stdout: ${res.stdout})`);
      assert.equal(existsSync(out), false, "must write no file");
      // The one error line names the offending argument.
      assert.ok(res.stderr.includes(named(out)), `stderr must name the argument (stderr: ${res.stderr})`);
    } finally {
      cleanup();
    }
  }
});

test('a second argument that is itself a flag or empty is refused: --out --out, --out --help and --out "" each exit non-zero and write NOTHING anywhere', () => {
  // The shape check used to accept any two arguments led by --out, so these reached
  // path.resolve() and wrote a file literally named --out/--help (or, for the empty
  // path, build-info.json) into the CALLER's directory. Each is now refused: exit
  // non-zero, no file at the requested --out, and nothing at all in either the output
  // temp directory or the directory the script was started from.
  for (const second of ["--out", "--help", ""]) {
    const shown = JSON.stringify(second);
    // A fresh spawn cwd (not the test process's own), so anything the script writes
    // there is caught and removed with the iteration.
    const cwd = mkdtempSync(path.join(tmpdir(), "omitly-stamp-2083-cwd-"));
    const { res, out, cleanup } = runStamp({ argv: () => [SCRIPT, "--out", second], cwd });
    try {
      assert.notEqual(res.status, 0, `${shown}: must exit non-zero (stdout: ${res.stdout})`);
      assert.equal(existsSync(out), false, `${shown}: must write no file at the requested --out`);
      assert.deepEqual(readdirSync(path.dirname(out)), [], `${shown}: the output temp directory must stay empty`);
      assert.deepEqual(readdirSync(cwd), [], `${shown}: the spawn cwd must stay empty`);
      // The one error line names the SECOND argument ("--out", "--help" or the empty string).
      assert.ok(res.stderr.includes(`"${second}"`), `${shown}: stderr must name the second argument (stderr: ${res.stderr})`);
    } finally {
      cleanup();
      rmSync(cwd, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
});

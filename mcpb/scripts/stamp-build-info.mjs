#!/usr/bin/env node
/**
 * omitly#2083: stamps the MCPB bundle with its build date, `server/build-info.json`
 * (`{"builtAt":"YYYY-MM-DD"}` plus a trailing newline), so the shipped extension can
 * tell the user how old it is. The bundle is installed from a file and Claude Desktop
 * never updates it, and the extension makes no network calls, so it cannot check for
 * a newer version — the stamped date read back by server/age-notice.js is the honest
 * substitute: tell the person how old the build is instead.
 *
 * The date comes from OMITLY_BUILD_DATE (set by a reproducible build; it must be a
 * REAL calendar date in YYYY-MM-DD form) or, unset or empty, from the UTC date of the
 * HEAD commit (`git show -s --format=%ct HEAD`). Never from the current clock: a pack
 * made years later must not look fresh. Run by `npm run mcpb:prep`
 * (omitly-mcp/package.json). The JSON is shipped in the bundle; this script itself is
 * not (`.mcpbignore` excludes `scripts/`), and the JSON is gitignored.
 */
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));

/** A real calendar date in YYYY-MM-DD form: the right shape AND a round trip through
 *  Date.UTC that yields the same string — `2026-02-30` rolls over to `2026-03-02` and
 *  is refused. server/age-notice.js applies the very same test to what it reads back. */
function realCalendarDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [y, m, d] = value.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toISOString().slice(0, 10) === value;
}

/** `--out <path>` (optional; default ../server/build-info.json relative to this
 *  script, so tests can stamp a temp directory instead of the source tree). It is the
 *  ONLY accepted argument: none at all, or exactly one `--out <path>` where <path> is a
 *  non-empty string that does not start with `-`. Anything else — `--out=x`, a misspelled
 *  flag, a stray word, a bare `--out`, `--out` given twice, a second flag where the path
 *  belongs (`--out --out`, `--out --help`), or an empty path (`--out ""`) — is refused with
 *  one error line naming the offending argument, before anything is written. */
let out = path.join(here, "..", "server", "build-info.json");
const argv = process.argv.slice(2);
const outPathUsable = (p) => p !== "" && !p.startsWith("-");
if (argv.length !== 0 && !(argv.length === 2 && argv[0] === "--out" && outPathUsable(argv[1]))) {
  // Name the argument that breaks the accepted shape: the first token when it is not
  // the leading `--out` (`--out=x`, `--oot x`, a stray word); the SECOND argument when
  // `--out` leads but what follows it is not a usable path (`--out --out`, `--out --help`,
  // `--out ""`); `--out` itself when it is bare or repeated after a path; else whatever
  // follows `--out <path>`.
  const offender =
    argv[0] !== "--out" ? argv[0]
      : argv.length === 2 ? argv[1]
        : argv.length === 1 || argv.slice(1).includes("--out") ? "--out"
          : argv[2];
  console.error(`[mcpb] unknown argument "${offender}" — usage: node stamp-build-info.mjs [--out <path>]`);
  process.exit(1);
}
if (argv.length === 2) out = path.resolve(argv[1]);

const fromEnv = process.env.OMITLY_BUILD_DATE;
let builtAt;
if (fromEnv !== undefined && fromEnv !== "") {
  if (!realCalendarDate(fromEnv)) {
    console.error(
      `[mcpb] OMITLY_BUILD_DATE="${fromEnv}" is not a real calendar date in YYYY-MM-DD form ` +
        `(e.g. 2026-02-30 is not a day). Refusing to stamp.`,
    );
    process.exit(1);
  }
  builtAt = fromEnv;
} else {
  let commitTime;
  try {
    // No shell: execFileSync runs git directly (argv array). cwd: this script's own
    // directory, so it reads THIS repo's HEAD whatever directory the script is started
    // from (a caller's cwd may be outside any repository at all).
    commitTime = execFileSync("git", ["show", "-s", "--format=%ct", "HEAD"], { encoding: "utf8", cwd: here }).trim();
  } catch (e) {
    console.error(`[mcpb] could not read the HEAD commit time with git: ${e && e.message}. Refusing to stamp.`);
    process.exit(1);
  }
  const seconds = Number(commitTime);
  if (!Number.isInteger(seconds) || seconds <= 0) {
    console.error(
      `[mcpb] git show -s --format=%ct HEAD did not give a positive Unix timestamp: "${commitTime}". ` +
        `Refusing to stamp — never falling back to the current clock.`,
    );
    process.exit(1);
  }
  builtAt = new Date(seconds * 1000).toISOString().slice(0, 10);
}

writeFileSync(out, `{"builtAt":"${builtAt}"}\n`);
console.log(`[mcpb] build date ${builtAt} -> ${out}`);

/**
 * omitly#2083: the age notice for the MCPB bundle. The extension is installed from a
 * .mcpb file and Claude Desktop never updates it, and this server makes no network
 * calls, so it cannot check for a newer version. Once the build is AGE_NOTICE_DAYS
 * old, every tool result (success and error alike) therefore carries one line saying
 * how old the build is and pointing at the current download — see index.js's
 * `withAgeNotice`.
 *
 * The build date is stamped at pack time into `build-info.json` beside this file by
 * ../scripts/stamp-build-info.mjs (which applies the same real-calendar-date check
 * this module applies reading it back). A missing or corrupt stamp — the source tree,
 * an old install — means "no notice", never a failed tool call: nothing here throws.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

/** Whole days between the build date and now before a result carries the notice. */
const AGE_NOTICE_DAYS = 30;

/** Fixed English month names — never toLocaleDateString, so the notice is the same
 *  string on every machine and in every locale. */
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** A real calendar date in YYYY-MM-DD form: the right shape AND a round trip through
 *  Date.UTC that yields the same string — `2026-02-30` rolls over to `2026-03-02`
 *  and `2026-13-01` is not a month. The same check the stamp script applies. */
function isRealCalendarDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [y, m, d] = value.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toISOString().slice(0, 10) === value;
}

/** The stamped build date beside the server (`dir/build-info.json`), or null for
 *  anything unusable: no file, invalid JSON, not an object, or a `builtAt` that is
 *  not a real calendar date in YYYY-MM-DD form. Never throws. */
function readBuildInfo(dir) {
  try {
    const info = JSON.parse(fs.readFileSync(path.join(dir, "build-info.json"), "utf8"));
    if (info === null || typeof info !== "object" || Array.isArray(info)) return null;
    return isRealCalendarDate(info.builtAt) ? info.builtAt : null;
  } catch {
    return null;
  }
}

/** `2026-12-07` -> `7 Dec 2026`: day without a leading zero, fixed English month.
 *  null for input that is not a real calendar date (ageNotice validates first, so
 *  this never happens on its own path). */
function formatBuildDate(builtAt) {
  if (!isRealCalendarDate(builtAt)) return null;
  const [y, m, d] = builtAt.split("-").map(Number);
  return `${d} ${MONTHS[m - 1]} ${y}`;
}

/** The one-line age notice, or null: no usable `builtAt`, or the whole days between
 *  UTC midnight of the build date and `nowMs` fewer than AGE_NOTICE_DAYS (a clock
 *  earlier than the build date gives a negative number, so also null). The wording is
 *  owner-approved — do not change a character. One line, no trailing newline. */
function ageNotice(version, builtAt, nowMs) {
  if (!isRealCalendarDate(builtAt)) return null;
  const [y, m, d] = builtAt.split("-").map(Number);
  const buildMs = Date.UTC(y, m - 1, d);
  if (Math.floor((nowMs - buildMs) / 86400000) < AGE_NOTICE_DAYS) return null;
  return (
    `This Omitly extension is version ${version}, built ${formatBuildDate(builtAt)}. ` +
    `It does not update itself, and a newer version may be out: https://omitly.app/mcp/?via=mcp`
  );
}

module.exports = { AGE_NOTICE_DAYS, readBuildInfo, formatBuildDate, ageNotice };

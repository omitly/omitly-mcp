/**
 * omitly#2047: the plugin's `omitly-pre-send` skill decides whether a file was checked, read
 * in part, or not checked at all, from fields of `check_redaction`'s result (its step 5 reads
 * `isError`, `outcome`, `scanComplete`, `verdict.result.pagesTotal`/`pagesRead`, the
 * "image only" `review` lines, a `reasons` line naming the password, `problems` page lists,
 * the 0-based region `page` and a pass's non-empty `notChecked` list). This file pins those signals on REAL results, so a server
 * change that would make the skill misreport a file fails here rather than at send time.
 * It runs in `wasm` mode only (no native engine needed) and skips, with `skipFixtures`'
 * reason, where `tests/fixtures` is absent: the public mirror carries no fixtures.
 */
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import * as path from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import { PDFDocument } from "pdf-lib";
import { WORKSPACE, rig, skipFixtures, textOf } from "./testing/rig.js";

const SCANNED = "tests/fixtures/au-corpus/05-scanned-raster.pdf";

/** The union of the page numbers on every `verdict.result.review` line whose text says the page is an image only: what the skill reads to spot a wholly scanned file. */
function imageOnlyPages(result: any): Set<number> {
  const pages = new Set<number>();
  for (const line of result?.structuredContent?.verdict?.result?.review ?? []) {
    if (typeof line?.text === "string" && line.text.includes("image only")) {
      for (const page of line.pages ?? []) pages.add(page);
    }
  }
  return pages;
}

/** The part of the result the skill's step 5 reads, for a failure message. */
function show(result: any): string {
  const sc = result?.structuredContent ?? {};
  const r = sc.verdict?.result ?? {};
  return JSON.stringify(
    {
      isError: result.isError,
      outcome: sc.outcome,
      scanComplete: sc.scanComplete,
      totalFindings: sc.totalFindings,
      pagesRead: r.pagesRead,
      pagesTotal: r.pagesTotal,
      regions: sc.regions,
      survivors: sc.survivors,
      review: r.review,
      reasons: r.reasons,
      problems: r.problems,
    },
    null,
    2,
  );
}

/** Print, before the assertions, what the skill would read: the outcome, the scan facts and the review lines. */
function report(label: string, result: any): void {
  const sc = result?.structuredContent ?? {};
  const r = sc.verdict?.result ?? {};
  console.log(`[pre-send-signals] ${label}: isError=${result.isError} outcome=${sc.outcome} scanComplete=${sc.scanComplete} pagesRead=${r.pagesRead}/${r.pagesTotal}`);
  for (const line of r.review ?? []) console.log(`[pre-send-signals]   review: ${JSON.stringify(line)}`);
}

test("pre-send signals [wasm]: a wholly scanned file is scanComplete=false and its image-only review lines cover every page", { skip: skipFixtures }, async () => {
  const r = await rig("wasm", SCANNED);
  try {
    const res = await r.call("check_redaction");
    report(SCANNED, res);
    assert.ok(!res.isError, `${SCANNED}: isError truthy\n${show(res)}\n${textOf(res)}`);
    assert.equal(res.structuredContent.scanComplete, false, `${SCANNED}: scanComplete must be false, or the skill would class a wholly scanned file as read\n${show(res)}`);
    const total = res.structuredContent.verdict?.result?.pagesTotal;
    assert.ok(total >= 1, `${SCANNED}: pagesTotal ${total} is below 1\n${show(res)}`);
    const covered = [...imageOnlyPages(res)].sort((a, b) => a - b);
    assert.deepEqual(
      covered,
      Array.from({ length: total }, (_, i) => i + 1),
      `${SCANNED}: the image-only review pages must list every page 1..${total} — that coverage is the skill's "wholly scanned, not checked" rule\n${show(res)}`,
    );
  } finally {
    await r.close();
  }
});

test("pre-send signals [wasm]: a two-page wholly scanned file reports both pages image only", { skip: skipFixtures }, async () => {
  const src = await PDFDocument.load(readFileSync(path.join(WORKSPACE, SCANNED)));
  const two = await PDFDocument.create();
  for (const page of await two.copyPages(src, [0, 0])) two.addPage(page);
  const bytes = Buffer.from(await two.save());
  const r = await rig("wasm", null, { bytes });
  try {
    const res = await r.call("check_redaction");
    report("two-page scanned copy of 05-scanned-raster.pdf", res);
    assert.equal(res.structuredContent.scanComplete, false, `the two-page scanned copy: scanComplete must be false\n${show(res)}`);
    assert.equal(res.structuredContent.verdict?.result?.pagesTotal, 2, `the two-page scanned copy: pagesTotal must be 2\n${show(res)}`);
    assert.deepEqual(
      [...imageOnlyPages(res)].sort((a, b) => a - b),
      [1, 2],
      `the two-page scanned copy: the image-only review pages must be exactly 1 and 2, or the skill's wholly-scanned rule misses a page\n${show(res)}`,
    );
  } finally {
    await r.close();
  }
});

test("pre-send signals [wasm]: an encrypted file has pagesTotal=0 and a reasons line naming the password", { skip: skipFixtures }, async () => {
  const r = await rig("wasm", "tests/fixtures/encrypted-aes256-survivor.pdf");
  try {
    const res = await r.call("check_redaction");
    report("encrypted-aes256-survivor.pdf", res);
    assert.ok(!res.isError, `encrypted-aes256-survivor.pdf: isError truthy\n${show(res)}\n${textOf(res)}`);
    assert.equal(res.structuredContent.verdict?.result?.pagesTotal, 0, `encrypted-aes256-survivor.pdf: pagesTotal must be 0 (nothing was read)\n${show(res)}`);
    const reasons: string[] = (res.structuredContent.verdict?.result?.reasons ?? []).map((l: any) => l.text);
    assert.ok(
      reasons.some((t) => /password/i.test(t)),
      `encrypted-aes256-survivor.pdf: a reasons line must name the password, which the skill quotes to say why the file was not checked\n${show(res)}`,
    );
  } finally {
    await r.close();
  }
});

test("pre-send signals [wasm]: a path outside the allowed folder is an isError result", { skip: skipFixtures }, async () => {
  // A REAL PDF in a folder the rig never allowed. The previous version passed
  // /etc/hosts, which is not a PDF anywhere and is refused before any read, so it
  // never proved that a checkable file outside OMITLY_ALLOWED_DIR comes back as
  // the folder-confinement refusal the skill quotes (omitly#2047). mkdtempSync
  // gives a fresh directory of our own, outside the rig's temp root; it is
  // removed in `finally`.
  const outsideDir = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-2047-outside-")));
  copyFileSync(path.join(WORKSPACE, "tests/fixtures/clean-text.pdf"), path.join(outsideDir, "clean-text.pdf"));
  const outside = path.join(outsideDir, "clean-text.pdf");
  const r = await rig("wasm", null);
  try {
    const res = await r.call("check_redaction", { pdfPath: outside });
    console.log(`[pre-send-signals] outside path (${outside}): isError=${res.isError}`);
    assert.equal(
      res.isError,
      true,
      `a path outside OMITLY_ALLOWED_DIR must return isError true — the skill classes it "not checked", never a completed check\n${show(res)}\n${textOf(res)}`,
    );
    // And it must be THAT refusal: the stable part of paths.ts' "input path … is
    // outside the allowed directory …" error, not some other failure such as
    // not-found, or the skill would quote the wrong reason (omitly#2047).
    assert.match(
      textOf(res),
      /is outside the allowed directory/,
      `the outside-folder result must carry paths.ts' confinement refusal, not another error\n${textOf(res)}`,
    );
  } finally {
    // The rig is closed BEFORE the temp folder is removed: on Windows a file
    // with an open handle cannot be unlinked, and a throwing rmSync would
    // also skip the close (omitly#2047).
    await r.close();
    rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("pre-send signals [wasm]: invisible text is needs_review with zero findings and a review line", { skip: skipFixtures }, async () => {
  const r = await rig("wasm", "tests/fixtures/invisible-text.pdf");
  try {
    const res = await r.call("check_redaction");
    report("invisible-text.pdf", res);
    assert.equal(res.structuredContent.outcome, "needs_review", `invisible-text.pdf: outcome must be needs_review\n${show(res)}`);
    assert.equal(res.structuredContent.scanComplete, true, `invisible-text.pdf: scanComplete must be true\n${show(res)}`);
    assert.equal(res.structuredContent.totalFindings, 0, `invisible-text.pdf: totalFindings must be 0\n${show(res)}`);
    assert.ok(
      (res.structuredContent.verdict?.result?.review ?? []).length > 0,
      `invisible-text.pdf: verdict.result.review must be non-empty\n${show(res)}`,
    );
    // This result is why the skill keys "no finding" on `outcome` safe_to_send, never on the
    // finding count: a file can need a person to look at it without a single listed finding.
  } finally {
    await r.close();
  }
});

test("pre-send signals [wasm]: a covered region is not_a_pass, with 0-based region pages and 1-based problem page lists", { skip: skipFixtures }, async () => {
  const r = await rig("wasm", "tests/fixtures/covered-text.pdf");
  try {
    const res = await r.call("check_redaction");
    report("covered-text.pdf", res);
    assert.equal(res.structuredContent.outcome, "not_a_pass", `covered-text.pdf: outcome must be not_a_pass\n${show(res)}`);
    const zeroBased = [...(res.structuredContent.regions ?? []), ...(res.structuredContent.survivors ?? [])].some((rg: any) => rg.page === 0);
    assert.ok(
      zeroBased,
      `covered-text.pdf: at least one region or survivor must carry the 0-based page 0 (the skill adds 1 before it reports a region's page)\n${show(res)}`,
    );
    assert.ok(
      (res.structuredContent.verdict?.result?.problems ?? []).some((p: any) => (p.pages ?? []).includes(1)),
      `covered-text.pdf: a verdict.result.problems line must list the 1-based page 1 (the skill reports these lists as they are)\n${show(res)}`,
    );
  } finally {
    await r.close();
  }
});

test("pre-send signals [wasm]: the invariant — outcome safe_to_send only where scanComplete is true", { skip: skipFixtures }, async () => {
  const FIXTURES = [
    SCANNED,
    "tests/fixtures/encrypted-aes256-survivor.pdf",
    "tests/fixtures/invisible-text.pdf",
    "tests/fixtures/covered-text.pdf",
    "tests/fixtures/clean-text.pdf",
  ];
  const outcomes = new Map<string, string>();
  let cleanTextResult: any = null;
  for (const rel of FIXTURES) {
    const r = await rig("wasm", rel);
    try {
      const res = await r.call("check_redaction");
      report(rel, res);
      const sc = res.structuredContent;
      outcomes.set(rel, sc?.outcome);
      if (rel === "tests/fixtures/clean-text.pdf") cleanTextResult = res;
      if (sc?.outcome === "safe_to_send") {
        assert.equal(
          sc.scanComplete,
          true,
          `${rel}: outcome safe_to_send with scanComplete=false breaks the outcome.ts invariant — the pre-send skill would read an unread page as checked\n${show(res)}`,
        );
      }
    } finally {
      await r.close();
    }
  }
  assert.equal(
    outcomes.get("tests/fixtures/clean-text.pdf"),
    "safe_to_send",
    "the invariant is not vacuous: clean-text.pdf must reach safe_to_send on this engine (see the logged results above)",
  );
  // The skill's no-finding wording ends by giving what the check did not check (design
  // note §5: "then give what it did not check"), so a pass must carry a non-empty
  // notChecked list to give; an empty or wrongly typed one would leave that required
  // sentence pointing at nothing on a clean file (omitly#2047).
  const notChecked = cleanTextResult?.structuredContent?.verdict?.result?.notChecked;
  assert.ok(
    Array.isArray(notChecked) && notChecked.length > 0,
    `clean-text.pdf: a safe_to_send result must carry a non-empty verdict.result.notChecked array — the skill's no-finding wording reports it\n${show(cleanTextResult)}`,
  );
});

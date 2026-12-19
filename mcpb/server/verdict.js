/**
 * omitly#1864: the one rule that keeps findings, an unread file and a Safe to Send verdict apart, for
 * the MCPB bundle's `check_redaction`. A CommonJS port of `applyScanToVerdict` in
 * ../../src/verdict-rule.ts (the full server and the result card use that one); `verdict.test.js`
 * compares the two over every combination when the build is present, and the fixed lines with the
 * TypeScript source.
 *
 * A Safe to Send verdict is kept only when the scan listed nothing AND is known to have read the
 * whole file. Findings -> Needs Review (not blocking); unread or unknown coverage -> Cannot Verify;
 * any other verdict is returned as the engine sent it. An embedded report's own positive verdict
 * ("Safe to Send", "all redactions verified") is reworded beside a verdict that is not Safe to Send.
 *
 * omitly#2067: the structured result of a completed check (`structuredCheck`, at the end of this
 * file) is built here too, beside the safe-copy helpers it shares with the text — and since
 * omitly#2069 so is verify_redaction's re-scan result (`structuredVerify`), which reads the same
 * pipeline's facts and shares `structuredViolation`, the self-contradiction guard, with the check.
 * They live in this module rather than a new one on purpose: the public mirror's server is
 * assembled from the files git tracks (scripts/mirror-overlay.test.mjs walks what index.js
 * requires), so a new file would not be there until it is committed.
 */
"use strict";

const { parseScanReply, unusableReplyMessage, disclosureLabel } = require("./replies.js");

const VISIBLE_TEXT_INFO_PREFIX = "Sensitive-looking text is visible";
const VISIBLE_SENSITIVE_SUMMARY = "Sensitive-looking text is visible in this file. Review it before sending.";
const INCOMPLETE_SUMMARY = "Part of this file could not be read, so Omitly cannot say whether it is ready to send.";
const NOT_READ_LINE = "The pattern scan could not read all of this file, so nothing here covers the part it could not read.";
const UNDER_MARK_SUMMARY = "This file should not be sent. Text is still present under a redaction mark.";
const underMarkLine = (n) => `Text is still present under a redaction mark (${n} ${n === 1 ? "item" : "items"}).`;
const visibleReviewLine = (found) => `Sensitive-looking text is visible (${found} ${found === 1 ? "item" : "items"}).`;

const SEALED_REPORT_PREFIX = "This file carries an Omitly report (omitly-audit.json) sealed with key ";
const LABEL = { safe_to_send: "Safe to Send", needs_review: "Needs Review", cannot_verify: "Cannot Verify" };
const SECTIONS = ["checked", "notChecked", "problems", "review", "information", "decisions", "reasons"];

function embeddedReportLine(text, verdict, blocking) {
  const own = verdict === "needs_review" && blocking ? "Needs Review — problems found" : LABEL[verdict];
  const m = /^[0-9A-Fa-f:]{1,200}(?=[.\s]|$)/.exec(text.slice(SEALED_REPORT_PREFIX.length));
  const key = m ? `sealed with key ${m[0]}` : "sealed with a key this engine does not report";
  return (
    `A report embedded in this file (${key}) is not evidence for this check. This check's own result is ${own}. ` +
    `A seal shows the file is unchanged since it was sealed, not that the report is right.`
  );
}

const list = (a) => (Array.isArray(a) ? a : []);

function applyScanToVerdict(v, facts) {
  if (!v) return v;
  const incomplete = facts.complete !== true;
  let out = v;
  const survivors = facts.survivors || 0;
  if (survivors > 0 && v.result && !(v.verdict === "needs_review" && v.blocking)) {
    // Text confirmed under a redaction mark is a failed redaction whatever the engine said (see applyScanToVerdict in ../../src/verdict-rule.ts).
    const r = v.result || null;
    out = {
      ...v,
      verdict: "needs_review",
      blocking: true,
      reason_code: null, // legal only with Cannot Verify; the refusal's line moves to notChecked (src/verdict-rule.ts)
      result: r && {
        ...r,
        state: "needs_review",
        blocking: true,
        summary: UNDER_MARK_SUMMARY,
        problems: [...list(r.problems), { text: underMarkLine(survivors) }],
        notChecked: [...list(r.notChecked), ...list(r.reasons).filter((x) => !list(r.notChecked).some((n) => n && x && n.text === x.text))],
        information: list(r.information).filter((i) => !(i && typeof i.text === "string" && i.text.startsWith(VISIBLE_TEXT_INFO_PREFIX))),
      },
    };
  } else if (v.verdict === "safe_to_send" && (facts.found > 0 || incomplete)) {
    const r = v.result || null;
    if (facts.found > 0) {
      out = {
        ...v,
        verdict: "needs_review",
        blocking: false,
        result: r && {
          ...r,
          state: "needs_review",
          blocking: false,
          summary: VISIBLE_SENSITIVE_SUMMARY,
          review: [...list(r.review), { text: visibleReviewLine(facts.found) }],
          information: list(r.information).filter((i) => !(i && typeof i.text === "string" && i.text.startsWith(VISIBLE_TEXT_INFO_PREFIX))),
        },
      };
    } else {
      out = {
        ...v,
        verdict: "cannot_verify",
        blocking: false,
        result: r && { ...r, state: "cannot_verify", blocking: false, summary: INCOMPLETE_SUMMARY, reasons: [...list(r.reasons), { text: NOT_READ_LINE }] },
      };
    }
  }
  let result = out.result;
  if (!result) return out;
  if (incomplete && !list(result.notChecked).some((i) => i && i.text === NOT_READ_LINE)) {
    result = { ...result, notChecked: [...list(result.notChecked), { text: NOT_READ_LINE }] };
  }
  if (out.verdict !== "safe_to_send") result = rewordEmbedded(result, out.verdict, out.blocking);
  return result === out.result ? out : { ...out, result };
}

/** Every line that starts with the sealed-report prefix is replaced by `embeddedReportLine` (rewordEmbedded in ../../src/verdict-rule.ts). */
function rewordEmbedded(result, verdict, blocking) {
  let out = result;
  for (const key of SECTIONS) {
    let changed = false;
    const items = list(out[key]).map((i) => {
      if (!i || typeof i.text !== "string" || !i.text.startsWith(SEALED_REPORT_PREFIX)) return i;
      changed = true;
      return { ...i, text: embeddedReportLine(i.text, verdict, blocking) };
    });
    if (changed) out = { ...out, [key]: items };
  }
  return out;
}

/** The fixed summary of a reconciled verdict (SUMMARY in ../../src/verdict-rule.ts). */
const SUMMARY = { needs_review: "This file needs review before it is sent.", incomplete: "Omitly could not confirm every part of this file.", not_a_pass: UNDER_MARK_SUMMARY };

/** Contract §7.1 (`reconcileVerdict` in ../../src/verdict-rule.ts): a verdict still saying Safe to Send beside a non-pass outcome takes the state the outcome names. */
const SAYS_SAFE = /safe[\s_-]*to[\s_-]*send/i;
function reconcileVerdict(v, issued) {
  if (!v || issued.outcome === "safe_to_send") return v;
  if (v.verdict !== "safe_to_send") {
    // CONTRACT-QUESTION: see reconcileVerdict in ../../src/verdict-rule.ts (the engine's cannot_verify summary says "safe to send").
    if (v.result && SAYS_SAFE.test(v.result.summary)) {
      const summary = v.verdict === "cannot_verify" ? SUMMARY.incomplete : v.blocking ? SUMMARY.not_a_pass : SUMMARY.needs_review;
      return { ...v, result: { ...v.result, summary } };
    }
    return v;
  }
  const r = v.result || null;
  const lines = issued.why.map((text) => ({ text }));
  const done = (verdict, blocking, result) => ({ ...v, verdict, blocking, result: result && rewordEmbedded(result, verdict, blocking) });
  if (issued.outcome === "needs_review") return done("needs_review", false, r && { ...r, state: "needs_review", blocking: false, summary: SUMMARY.needs_review, review: [...list(r.review), ...lines] });
  if (issued.outcome === "not_a_pass") return done("needs_review", true, r && { ...r, state: "needs_review", blocking: true, summary: SUMMARY.not_a_pass, problems: [...list(r.problems), ...lines] });
  return done("cannot_verify", false, r && { ...r, state: "cannot_verify", blocking: false, summary: SUMMARY.incomplete, reasons: [...list(r.reasons), ...lines] });
}

/** v0.2.5 (errata 1): the server's own fixed pass summary (`passSummary` in ../../src/verdict-rule.ts): the constant sentence plus the typed page
 *  count, only for an ISSUED `safe_to_send` over a verdict that satisfies the whole pass contract; otherwise null (the caller prints what it printed before). */
const PASS_SUMMARY_LEAD = "Every mandatory check that applies to this file passed.";
function passSummary(v, issuedOutcome) {
  if (issuedOutcome !== "safe_to_send") return null;
  if (!v || v.verdict !== "safe_to_send" || v.blocking !== false) return null;
  if (v.reason_code !== null && v.reason_code !== undefined) return null;
  const r = v.result;
  if (r === null || typeof r !== "object") return null;
  if (r.state !== "safe_to_send" || r.blocking !== false) return null;
  const empty = (a) => Array.isArray(a) && a.length === 0;
  if (!empty(r.problems) || !empty(r.review) || !empty(r.decisions) || !empty(r.reasons)) return null;
  if (!Array.isArray(r.checked) || r.checked.length === 0) return null;
  const n = r.pagesTotal;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 1000000 || r.pagesRead !== n) return null;
  return `${PASS_SUMMARY_LEAD} ${n} ${n === 1 ? "page" : "pages"} checked.`;
}

/** The two legs of a check agree (`legsDisagree` in ../../src/verdict-rule.ts): a check that lists visible values beside
 *  a scan that found none is no verdict. Returns the reason, or null. Run on the engine's verdict before it is reconciled. */
function legsDisagree(result, facts) {
  if (!result || facts.found > 0) return null;
  const lists = list(result.information).some((i) => i && typeof i.text === "string" && i.text.startsWith(VISIBLE_TEXT_INFO_PREFIX));
  return lists ? "the scan and the check disagree: the check lists visible sensitive-looking text and the scan found none" : null;
}

/** "page 1", "pages 1 and 2", "pages 1, 2 and 5", "12 pages" (more than ten are counted). 1-based page numbers (`pagesPhrase` in ../../src/verdict-rule.ts, omitly#2057). */
function pagesPhrase(pages) {
  const p = [...new Set(pages)].sort((a, b) => a - b);
  if (p.length === 0) return "";
  if (p.length === 1) return `page ${p[0]}`;
  if (p.length > 10) return `${p.length} pages`;
  return `pages ${p.slice(0, -1).join(", ")} and ${p[p.length - 1]}`;
}

/** The first line of a text that is not a pass (`notAPassLead` in ../../src/verdict-rule.ts). */
const notAPassLead = (why) => (why.length ? `⚠️ NOT A PASS — ${why.join("; ")}.\n\n` : "");

/** What the scan found and whether it read everything, from the scan's own reply, read only through the
 *  strict parser (replies.js); `error` text when the reply is malformed or contradicts itself. */
function scanFactsOfReply(res) {
  const parsed = parseScanReply(res, { engine: "wasm" });
  if (!parsed.ok) return { error: `Audit failed: ${unusableReplyMessage("scan", parsed.reason)}` };
  // Contract C4: complete only when BOTH flags are present and true; either absent is "not reported" (null), either false is false.
  const { topComplete, covComplete } = parsed.value;
  const complete = topComplete === true && covComplete === true;
  return { found: parsed.value.total, complete, scanComplete: complete ? true : topComplete === false || covComplete === false ? false : null, survivors: parsed.value.survivors.length };
}

// v0.2.1 (errata 4): see safeText / textRegions in ../../src/verdict-rule.ts.
const PASS_GLYPHS = /[\u2705\u2713\u2714\u2611\u{1F7E2}]/gu;
const PASS_PHRASES = /safe[\s_-]*to[\s_-]*send|no recoverable pii|verification:\s*pass|intact|\bclean\b|\bverified\b|\bpassed\b/giu;
// v0.2.4 (errata 1): see foldText in ../../src/verdict-rule.ts.
function foldText(s) {
  return String(s).normalize("NFKC").replace(/\p{Cf}/gu, "").replace(/\s+/g, " ");
}
function safeText(s) {
  return foldText(s).replace(PASS_GLYPHS, "•").replace(PASS_PHRASES, "•");
}
function textRegion(r) {
  const o = r && typeof r === "object" ? r : {};
  const out = {};
  if (typeof o.page === "number" && Number.isFinite(o.page)) out.page = o.page;
  if (o.kind !== undefined) out.kind = safeText(o.kind);
  if (o.preview !== undefined) out.preview = safeText(o.preview);
  for (const k of ["x", "y", "width", "height"]) if (typeof o[k] === "number" && Number.isFinite(o[k])) out[k] = o[k];
  if (typeof o.under_redaction === "boolean") out.under_redaction = o.under_redaction;
  return out;
}
const textRegions = (list) => list.map(textRegion);
function textOffPage(f, sourceCategory) {
  const o = f && typeof f === "object" ? f : {};
  return { category: sourceCategory(o.source), kind: safeText(o.kind), preview: safeText(o.preview) };
}
// The closed list of engine copy lines shown as written (ENGINE_COPY_NEGATIONS in ../../src/verdict-rule.ts); everything else is sanitised.
const ENGINE_COPY_NEGATIONS = [{ sentence: "a font's character encoding could not be verified, so some text may not have been read correctly." }];
function engineLine(s) {
  const t = foldText(s);
  return ENGINE_COPY_NEGATIONS.some((e) => t.toLowerCase() === e.sentence) ? t : safeText(t);
}

// ---------------------------------------------------------------------------------------------------
// omitly#2067: the structured result of a completed check — the full server's `checkRedactionOutputSchema` shape
// ---------------------------------------------------------------------------------------------------

/** Contract §6.4: an off-page finding's source is shown as its category, never the raw value. */
const sourceCategory = (source) => {
  // errata G5 (src/index.ts `sourceCategory`): the engine's real sources, by their prefix before ":".
  const head = typeof source === "string" ? source.split(":")[0] : "";
  const map = { "prior-revision": "revision", "form-field": "form", "form-xobject": "form-xobject", annotation: "annotation", metadata: "metadata", attachment: "attachment" };
  return Object.prototype.hasOwnProperty.call(map, head) ? map[head] : "other";
};

/** The closed set `decisionChannel` may hold (`DECISION_CHANNELS` in src/seal.ts). */
const DECISION_CHANNELS = ["human-desktop", "mcp-agent", "cli", "none"];

/** One check line in the output form (`checkItemSchema` in src/index.ts): its text, and its page list only when it has one. */
function outputItem(i) {
  const out = { text: i.text };
  if (Array.isArray(i.pages)) out.pages = [...i.pages];
  return out;
}

/** A region or a survivor in the output form (`toOutputRegion` in src/index.ts): the seven known fields and no other. `preview` is the
 *  engine's MASKED preview as the engine sent it (the full server's structured result keeps it raw; the text's `textRegion` sanitises it). */
function outputRegion(r) {
  return { page: r.page, x: r.x, y: r.y, width: r.width, height: r.height, kind: r.kind, preview: r.preview };
}

/** The check verdict in the output form of the full server (`toOutputVerdict` in src/index.ts, `checkVerdictOutputSchema`): the known
 *  fields only — the engine's `report`, `canWrite` and `producer` never leave — with the lines as the engine wrote them (the text's
 *  `engineLine` sanitises them; `structuredContent` keeps them raw, as the full server's does). `decisionChannel` is read from its closed
 *  set; anything else reads as "none sent" (null), as an older engine's reply does. */
function outputVerdict(v) {
  const r = v.result && typeof v.result === "object" ? v.result : null;
  return {
    verdict: v.verdict,
    blocking: v.blocking,
    result: r && {
      state: r.state,
      blocking: r.blocking,
      summary: r.summary,
      pagesTotal: r.pagesTotal,
      pagesRead: r.pagesRead,
      checked: list(r.checked).map(outputItem),
      notChecked: list(r.notChecked).map(outputItem),
      problems: list(r.problems).map(outputItem),
      review: list(r.review).map(outputItem),
      information: list(r.information).map(outputItem),
      decisions: list(r.decisions).map(outputItem),
      reasons: list(r.reasons).map(outputItem),
      checkedAt: r.checkedAt,
      omitlyVersion: r.omitlyVersion,
      sha256: r.sha256,
      sizeBytes: r.sizeBytes,
      decisionChannel: DECISION_CHANNELS.includes(r.decisionChannel) ? r.decisionChannel : null,
    },
    reason_code: v.reason_code ?? null,
  };
}

/**
 * omitly#2067: the structured result of a COMPLETED check, for `check_redaction` — the keys, types and meanings of the full server's
 * `checkRedactionOutputSchema` (src/index.ts `buildCheckResult`), built from what the check pipeline (index.js `runCheckPipeline`) already
 * computed. Output only: it decides nothing — `outcome` is the issuer's value as it stands, `scanComplete` is the scan's own fact, and
 * `verdict` is the verdict the text prints. Every field is copied by allowlist; an engine reply is never spread.
 *
 * Two fields carry LESS than the full server's result does, and on purpose. This bundle's text never prints a file-derived string, and its
 * structured result does not either (issue #2058 questions the full server's raw values):
 *  - `offPage[].source` is the finding's CATEGORY (the part of the source before ":"), the value the text shows — never the raw
 *    `attachment:{name}` / `metadata:{key}`.
 *  - `coverage.notScanned` holds the fixed label of each not-scanned line (replies.js `disclosureLabel`), the very list the text prints —
 *    never the engine's own line, which can carry an attachment's name, a font's name or an error.
 * `regions`, `survivors` and `offPage` keep the engine's MASKED previews as sent (the full server's structured result does the same), and the
 * verdict's lines are the engine's own copy, as the full server's structured result keeps it (the text sanitises both).
 *
 * The bundle does not run the plugin's strict `checkResultEngineSchema` over the verdict (line length, control characters, formats), because
 * the real wasm does not send such replies. An unknown `decisionChannel` reads as null here, where the plugin would refuse the result.
 */
function structuredCheck(p) {
  const { res, issued, verdict, complete } = p;
  const regions = list(res.regions);
  const survivors = list(res.survivors);
  const offPage = list(res.off_page);
  const cov = res.coverage || {};
  const total = res.total_findings;
  const pagesFailed = list(cov.pages_failed);
  const byKind = new Map();
  for (const r of [...regions, ...survivors, ...offPage]) byKind.set(r.kind, (byKind.get(r.kind) ?? 0) + 1);
  return {
    scanComplete: complete,
    clean: total === 0,
    totalFindings: total,
    byKind: Object.fromEntries(byKind),
    regions: regions.map(outputRegion),
    survivors: survivors.map(outputRegion),
    offPage: offPage.map((f) => ({ source: sourceCategory(f.source), kind: f.kind, preview: f.preview })),
    coverage: {
      pagesScanned: typeof cov.pages_scanned === "number" ? cov.pages_scanned : null,
      pagesTotal: typeof cov.pages_total === "number" ? cov.pages_total : null,
      notScanned: [...new Set([...list(cov.not_scanned).map(disclosureLabel), ...(pagesFailed.length ? [`${pagesFailed.length} page(s) that could not be parsed`] : [])])],
      priorRevisionsScanned: !!cov.prior_revisions_scanned,
      metadataScanned: !!cov.metadata_scanned,
      acroformScanned: !!cov.acroform_scanned,
      attachmentsScanned: !!cov.attachments_scanned,
      formXobjectsScanned: cov.form_xobjects_scanned ?? 0,
      annotationAppearancesScanned: cov.annotation_appearances_scanned ?? 0,
      pagesFailedCount: pagesFailed.length,
      // omitly#2057 (contract C6b, §6.1): the number of pages whose images were not checked. The wasm always sends the key and the parser
      // (replies.js `parseScanReply`, engine "wasm") has already required and validated it, so `null` here is only a reply that never parsed.
      pagesWithLargeImages: Array.isArray(cov.large_image_pages) ? cov.large_image_pages.length : null,
    },
    verdict: outputVerdict(verdict),
    outcome: issued.outcome,
    // The free-tier mark: this bundle has no native engine, so the full server's pipeline (`!ENGINE_BIN` there) sets it on every result too.
    evaluation: true,
  };
}

/**
 * omitly#2069: the structured result of a COMPLETED re-scan, for `verify_redaction` — the keys, types and meanings of the full server's
 * `verifyRedactionOutputSchema` (src/index.ts) in its re-scan mode (the plugin's `mode: "rescan"` arm, `scanFindings` there), built from
 * what the check pipeline (index.js `runCheckPipeline`) already computed. This bundle has no native engine and no sidecar, so it is always
 * the re-scan: `mode` is "rescan" and there is no `sidecar` field. `findings` is everything `totalFindings` counts — every region, survivor
 * and off-page finding, each tagged with the list it came from (`where`). One field carries LESS than the full server's result does, on
 * purpose and as on `structuredCheck` (issue #2058): an off-page finding's `source` is its CATEGORY (`sourceCategory`), the value the text
 * shows — never the raw `attachment:{name}` / `metadata:{key}`. Previews stay the engine's MASKED previews as sent, and `verdict` is the
 * same `outputVerdict(verdict)` value `structuredCheck` builds. Output only: it decides nothing — `outcome` is the issuer's value as it
 * stands, `scanComplete` and `clean`/`totalFindings` are the scan's own facts. Every field is copied by allowlist; an engine reply is never spread.
 */
function structuredVerify(p) {
  const { res, issued, verdict, complete } = p;
  const region = (where) => (r) => ({ where, page: r.page, kind: r.kind, preview: r.preview });
  const offPage = (f) => ({ where: "offPage", source: sourceCategory(f.source), kind: f.kind, preview: f.preview });
  return {
    outcome: issued.outcome,
    mode: "rescan",
    scanComplete: complete,
    clean: res.total_findings === 0,
    totalFindings: res.total_findings,
    findings: [
      ...list(res.regions).map(region("regions")),
      ...list(res.survivors).map(region("survivors")),
      ...list(res.off_page).map(offPage),
    ],
    verdict: outputVerdict(verdict),
  };
}

/**
 * The plugin's last line for that result (`superRefine` on `checkRedactionOutputSchema` in src/index.ts), as one pure rule over the structured
 * result: the reason it is refused, or null when it stands. `check_redaction` — and, since omitly#2069, `verify_redaction` for its re-scan
 * result — returns the refusal instead of a result that contradicts itself, so no path can hand out a pass together with what denies it:
 *  (a) Safe to Send in `verdict.verdict` beside anything that denies a pass: `!clean`, a finding counted, a finding listed (a region, a
 *      survivor, an off-page finding), or a scan that did not read everything;
 *  (b) `outcome` and `verdict.verdict` disagreeing about whether this is a pass;
 *  (c) survivors (text confirmed under a redaction mark) beside an outcome other than `not_a_pass`.
 * It reads BOTH structured shapes: the check result's three lists (`regions`, `survivors`, `offPage`) and the verify result's one `findings`
 * list, each entry tagged `where` — the same facts either way, so the rule is one rule for both tools, and it is not weakened for either.
 * The plugin's other check there, `parseCheckVerdict` over the verdict, is not repeated here: the bundle has already run its own
 * (replies.js) on the engine's reply in index.js `runWasmCheck`, and a reply that failed it never reached the pipeline.
 */
function structuredViolation(s) {
  // The verify shape's `findings`, when present, IS the three lists; otherwise the check shape's own lists.
  const findings = Array.isArray(s.findings) ? s.findings : null;
  const survivors = findings ? findings.filter((f) => f && f.where === "survivors") : list(s.survivors);
  const listed = findings ? findings.length : list(s.regions).length + survivors.length + list(s.offPage).length;
  const saysPass = s.verdict.verdict === "safe_to_send";
  if ((!s.clean || s.totalFindings > 0 || listed > 0 || !s.scanComplete) && saysPass) {
    return "a result with findings, or from a scan that did not read everything, cannot carry Safe to Send";
  }
  if ((s.outcome === "safe_to_send") !== saysPass) return "outcome and verdict.verdict disagree about a pass";
  if (survivors.length > 0 && s.outcome !== "not_a_pass") return "text confirmed under a redaction mark is not a pass";
  // omitly#2057 (contract C6b, §6.1): pages with large images are never a pass or an incomplete (the plugin's `superRefine` says the same).
  const large = s.coverage && s.coverage.pagesWithLargeImages;
  if (typeof large === "number" && large > 0 && (s.outcome === "safe_to_send" || s.outcome === "incomplete")) {
    return "pages with large images are never a pass or an incomplete";
  }
  return null;
}

/** The fixed refusal `check_redaction` returns for a result `structuredViolation` refuses: neither the reason nor any engine string is put
 *  into a text. */
const CONTRADICTORY_RESULT = "Omitly could not check this file: its result contradicted itself, so it is not a pass. Run the check again.";

module.exports = {
  safeText,
  foldText,
  textRegion,
  textRegions,
  textOffPage,
  engineLine,
  ENGINE_COPY_NEGATIONS,
  sourceCategory,
  structuredCheck,
  structuredVerify,
  structuredViolation,
  CONTRADICTORY_RESULT,
  applyScanToVerdict,
  legsDisagree,
  reconcileVerdict,
  rewordEmbedded,
  SUMMARY,
  passSummary,
  PASS_SUMMARY_LEAD,
  notAPassLead,
  pagesPhrase,
  scanFactsOfReply,
  UNDER_MARK_SUMMARY,
  underMarkLine,
  VISIBLE_SENSITIVE_SUMMARY,
  VISIBLE_TEXT_INFO_PREFIX,
  INCOMPLETE_SUMMARY,
  NOT_READ_LINE,
};

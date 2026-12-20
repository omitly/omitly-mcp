import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { OLDER_SEAL_FORMAT_TEXT, SEAL_VERDICTS, sealKeyLine, DECISION_CHANNELS, normalizeSealResult, isSealError, isSealErrorVerdict, userVerdictLabel } from "./seal.js";

test("normalizeSealResult collapses an unrecognized verdict to seal_invalid, sealValid:false", () => {
  const res = normalizeSealResult({ ok: true, verdict: "bogus", sealValid: true });
  assert.equal(res.verdict, "seal_invalid");
  assert.equal(res.sealValid, false);
});

test("normalizeSealResult keeps sealValid null for seal_unsupported_version", () => {
  const res = normalizeSealResult({ verdict: "seal_unsupported_version" });
  assert.equal(res.verdict, "seal_unsupported_version");
  assert.equal(res.sealValid, null);
});

test("normalizeSealResult surfaces carriesAuditReport only for seal_unsupported_version", () => {
  const unsupported = normalizeSealResult({
    verdict: "seal_unsupported_version",
    sealVersion: "v3",
    carriesAuditReport: true,
  });
  assert.equal(unsupported.carriesAuditReport, true);
  assert.equal(unsupported.sealVersion, "v3");

  const invalid = normalizeSealResult({ verdict: "seal_invalid", sealValid: false, carriesAuditReport: true });
  assert.equal(invalid.carriesAuditReport, null, "carriesAuditReport is only meaningful for the unsupported-version and older-format branches");
});

// omitly#1093: the engine already emits `report_unparseable` and
// `unsupported_schema`; this allow-list was missing both, silently
// downgrading them to seal_invalid. Both must now pass through as their own
// states, and unsupported_schema must carry the new audit-v2 diagnostics.
test("normalizeSealResult passes through report_unparseable instead of collapsing to seal_invalid", () => {
  const res = normalizeSealResult({
    ok: true,
    verdict: "report_unparseable",
    sealValid: true,
    parseError: "parse audit report: EOF while parsing a value",
  });
  assert.equal(res.verdict, "report_unparseable");
  assert.equal(res.sealValid, true);
});

test("normalizeSealResult surfaces unsupported_schema with the audit-v2 diagnostic fields", () => {
  const res = normalizeSealResult({
    ok: true,
    verdict: "unsupported_schema",
    reportSchema: "omitly.audit/v2",
    schemaSupported: false,
    sealValid: null,
    auditV2Recognized: true,
    auditV2ValidationError: "missing recomputed applicability for omitly.check.metadata",
  });
  assert.equal(res.verdict, "unsupported_schema");
  assert.equal(res.sealValid, false);
  assert.equal(res.auditV2Recognized, true);
  assert.equal(res.auditV2ValidationError, "missing recomputed applicability for omitly.check.metadata");
  // Indeterminate, not a failure — same treatment as seal_unsupported_version.
  assert.equal(isSealErrorVerdict(res.verdict), false);
});

test("isSealErrorVerdict flags failure verdicts but not the indeterminate one", () => {
  assert.equal(isSealErrorVerdict("seal_invalid"), true);
  assert.equal(isSealErrorVerdict("no_report"), true);
  assert.equal(isSealErrorVerdict("seal_unsupported_version"), false);
  assert.equal(isSealErrorVerdict("seal_older_format"), false);
});

// omitly#1104: the engine's verify_seal over its own v2 output — the
// contract golden (contract/cases/verify_seal_v2.json), with a concrete
// object replayed for the "<object>" type template.
function v2Golden(): Record<string, unknown> {
  const url = new URL("../../contract/cases/verify_seal_v2.json", import.meta.url);
  const golden = JSON.parse(readFileSync(url, "utf8")).response as Record<string, unknown>;
  return { ...golden, result: { state: "safe_to_send" } };
}

test("a v2-produced file's verify_seal reads Safe to Send and is not an error", () => {
  const res = normalizeSealResult(v2Golden());
  assert.equal(res.verdict, "unsupported_schema");
  assert.equal(res.auditV2Overall, "pass");
  assert.equal(res.userVerdict, "safe_to_send");
  assert.equal(res.blocking, false);
  assert.equal(res.decisionChannel, "cli", "omitly#1496: the engine CLI's output records cli");
  assert.equal(isSealError(res), false);
  assert.equal(userVerdictLabel("safe_to_send", false), "Safe to Send");
});

test("a v2 verdict that disagrees with its overall, or has none, is Cannot Verify and an error", () => {
  const lying = normalizeSealResult({ ...v2Golden(), auditV2Overall: "unsafe" });
  assert.equal(lying.userVerdict, "cannot_verify");
  assert.equal(lying.auditV2Overall, null);
  assert.equal(isSealError(lying), true);
  const failedGate = normalizeSealResult({
    ...v2Golden(),
    auditV2Overall: null,
    auditV2ValidationError: "audit v2 untrusted: the whole-file seal does not verify",
  });
  assert.equal(failedGate.userVerdict, "cannot_verify");
  assert.equal(isSealError(failedGate), true);
  const leak = normalizeSealResult({
    ...v2Golden(),
    auditV2Overall: "unsafe",
    userVerdict: "needs_review",
    blocking: true,
  });
  assert.equal(leak.userVerdict, "needs_review");
  assert.equal(leak.blocking, true);
  assert.equal(isSealError(leak), true);
  assert.equal(userVerdictLabel("needs_review", true), "Needs Review - problems found");
});

// omitly#1821 part C: the older seal format is its own state. Never valid, never "no seal", no claim, no verdict.
test("seal_older_format is its own state: sealValid null, no claim, no three-state verdict", () => {
  assert.ok((SEAL_VERDICTS as readonly string[]).includes("seal_older_format"));
  assert.equal(OLDER_SEAL_FORMAT_TEXT, "Older seal format this version no longer checks");
  // Even a reply that claims everything (valid, all passed, a verdict, a channel) yields none of it.
  const res = normalizeSealResult({
    ok: true,
    verdict: "seal_older_format",
    carriesAuditReport: true,
    sealValid: true,
    allPassed: true,
    userVerdict: "safe_to_send",
    decisionChannel: "cli",
  });
  assert.equal(res.verdict, "seal_older_format");
  assert.equal(res.sealValid, null);
  assert.equal(res.carriesAuditReport, true);
  assert.equal(res.userVerdict, null);
  assert.equal(res.blocking, null);
  assert.equal(res.decisionChannel, null);
  assert.equal(res.sealRemoved, false);
});

// An engine reply that still uses a verdict of the removed format is not a pass: it is unrecognised, so the most distrustful state.
test("the removed v1 verdicts verified and incomplete collapse to seal_invalid, never a pass", () => {
  for (const verdict of ["verified", "incomplete"]) {
    const res = normalizeSealResult({ ok: true, verdict, sealValid: true, allPassed: verdict === "verified" });
    assert.equal(res.verdict, "seal_invalid", verdict);
    assert.equal(res.sealValid, false, verdict);
    assert.equal(isSealError(res), true, verdict);
  }
});

// omitly#1821 part C review: a verdict this server does not know carries NO claim, not only no pass. An older engine can still
// send `verified` beside every claim; the collapse to seal_invalid must not keep any of them.
test("an unrecognised verdict keeps no claim from the reply", () => {
  const forged = {
    ok: true,
    sealValid: true,
    allPassed: true,
    metadataScrubbed: true,
    regionCount: 7,
    pageCount: 3,
    warnings: ["all redactions verified"],
    sealFingerprint: "aa:bb:cc",
    inputSha256: "ab".repeat(32),
    outputSha256: "cd".repeat(32),
    sourceFilename: "secret-source.pdf",
    outputFilename: "secret-output.pdf",
    decisionChannel: "human-desktop",
    sealVersion: "v2",
    carriesAuditReport: true,
    sealVerdict: "valid",
    sealWarnings: ["forged"],
    auditV2Recognized: true,
    auditV2SealValid: true,
    auditV2Overall: "pass",
    userVerdict: "safe_to_send",
    blocking: false,
    sealRemoved: true,
    sealKeyKind: "install",
  };
  for (const verdict of ["verified", "incomplete", "bogus", undefined]) {
    const res = normalizeSealResult({ ...forged, verdict }) as unknown as Record<string, unknown>;
    assert.equal(res.verdict, "seal_invalid", String(verdict));
    assert.equal(res.sealValid, false, String(verdict));
    for (const [k, v] of Object.entries(res)) {
      if (k === "ok" || k === "verdict" || k === "sealValid") continue;
      assert.ok(v === null || v === false, `${String(verdict)}: ${k} carries a claim: ${JSON.stringify(v)}`);
    }
  }
});

// omitly#1496: the closed decision-channel set equals the shared vectors', and a v2 report surfaces a channel only when every v2 gate passed.
test("DECISION_CHANNELS is the shared vectors' list (omitly#1496)", () => {
  const url = new URL("../../contract/cases/audit_v2_semantics.json", import.meta.url);
  assert.deepEqual([...DECISION_CHANNELS], JSON.parse(readFileSync(url, "utf8")).decision_channels);
});

test("a v2 verify_seal surfaces decisionChannel only when verified, known, and not a presented check's (omitly#1496)", () => {
  for (const c of ["human-desktop", "mcp-agent", "cli"]) {
    assert.equal(normalizeSealResult({ ...v2Golden(), decisionChannel: c }).decisionChannel, c);
  }
  assert.equal(normalizeSealResult({ ...v2Golden(), decisionChannel: "none" }).decisionChannel, null);
  assert.equal(normalizeSealResult({ ...v2Golden(), decisionChannel: "robot" }).decisionChannel, null);
  const failedGate = { ...v2Golden(), auditV2Overall: null, decisionChannel: "human-desktop" };
  assert.equal(normalizeSealResult(failedGate).decisionChannel, null);
  // omitly#1821 part C: a non-v2 reply surfaces no channel (the older format's seal-gated string is gone).
  assert.equal(normalizeSealResult({ verdict: "seal_invalid", sealValid: false, decisionChannel: "mcp-agent" }).decisionChannel, null);
});

// omitly#1593 (engine omitly#1591): `sealRemoved` is a REASON beside a
// failure, never a verdict. It passes through only next to `seal_invalid` or
// a v2 `cannot_verify`; anywhere else (a pass, an unknown verdict, a non-boolean)
// it is false, and it never changes the verdict or the error flag.
test("normalizeSealResult passes sealRemoved through beside seal_invalid", () => {
  const res = normalizeSealResult({ ok: true, verdict: "seal_invalid", sealValid: false, sealRemoved: true });
  assert.equal(res.sealRemoved, true);
  assert.equal(res.verdict, "seal_invalid");
  assert.equal(res.sealValid, false);
  assert.equal(isSealError(res), true);
});

test("normalizeSealResult passes sealRemoved through beside a v2 cannot_verify", () => {
  const res = normalizeSealResult({
    ok: true,
    verdict: "unsupported_schema",
    auditV2Recognized: true,
    auditV2Overall: null,
    userVerdict: "cannot_verify",
    blocking: false,
    sealRemoved: true,
  });
  assert.equal(res.sealRemoved, true);
  assert.equal(res.userVerdict, "cannot_verify");
  assert.equal(isSealError(res), true);
});

// omitly#1701 (owner decision 2026-10-27): a recorded "kept on purpose" decision
// reads Needs Review, never Safe to Send. The engine decides; this only checks it.
test("normalizeSealResult: pass_with_operator_decisions is Needs Review, and Safe to Send beside it is refused (omitly#1701)", () => {
  const base = { ok: true, verdict: "unsupported_schema", auditV2Recognized: true, auditV2Overall: "pass_with_operator_decisions", blocking: false, auditV2SealValid: true };
  const review = normalizeSealResult({ ...base, userVerdict: "needs_review" });
  assert.equal(review.userVerdict, "needs_review");
  assert.equal(review.auditV2Overall, "pass_with_operator_decisions");
  const forged = normalizeSealResult({ ...base, userVerdict: "safe_to_send" });
  assert.equal(forged.userVerdict, "cannot_verify");
});

test("normalizeSealResult never lets sealRemoved sit beside a pass, an unknown verdict, or a non-boolean", () => {
  const older = normalizeSealResult({ ok: true, verdict: "seal_older_format", sealRemoved: true });
  assert.equal(older.sealRemoved, false);
  assert.equal(older.verdict, "seal_older_format");
  const v2Pass = normalizeSealResult({
    ok: true,
    verdict: "unsupported_schema",
    auditV2Recognized: true,
    auditV2Overall: "pass",
    userVerdict: "safe_to_send",
    blocking: false,
    auditV2SealValid: true,
    sealRemoved: true,
  });
  // omitly#1864: a removed seal beside a v2 pass contradicts itself (a pass needs every gate, seal first,
  // and `with_seal_removed` sets the flag only beside a failed seal): it is never Safe to Send.
  assert.equal(v2Pass.userVerdict, "cannot_verify");
  assert.equal(v2Pass.sealRemoved, true, "the failure is still worded as a removed seal");
  const unknown = normalizeSealResult({ ok: true, verdict: "bogus", sealRemoved: true });
  assert.equal(unknown.verdict, "seal_invalid");
  assert.equal(unknown.sealRemoved, false);
  const stringy = normalizeSealResult({ ok: true, verdict: "seal_invalid", sealRemoved: "true" });
  assert.equal(stringy.sealRemoved, false);
  const absent = normalizeSealResult({ ok: true, verdict: "seal_invalid" });
  assert.equal(absent.sealRemoved, false);
});

// omitly#1792: a one-time seal key is named beside the fingerprint, only on a
// verified v2 result; it is a label and never moves a verdict.
test("normalizeSealResult carries sealKeyKind only beside a verified v2 report (omitly#1792)", () => {
  const verified = { ok: true, verdict: "unsupported_schema", auditV2Recognized: true, auditV2Overall: "pass", userVerdict: "safe_to_send", blocking: false, auditV2SealValid: true };
  const one = normalizeSealResult({ ...verified, sealKeyKind: "one_time" });
  assert.equal(one.sealKeyKind, "one_time");
  assert.equal(one.userVerdict, "safe_to_send");
  assert.equal(sealKeyLine(one), "\nSeal key: one-time key — there is no known fingerprint to compare it with.");
  const install = normalizeSealResult({ ...verified, sealKeyKind: "install" });
  assert.equal(install.sealKeyKind, "install");
  assert.equal(sealKeyLine(install), "");
  // Same verdict either way.
  assert.equal(one.userVerdict, install.userVerdict);
  // Not verified (no overall), an invalid seal, v1, or junk: no claim.
  const unverified = { ok: true, verdict: "unsupported_schema", auditV2Recognized: true, auditV2Overall: null, sealKeyKind: "one_time" };
  assert.equal(normalizeSealResult(unverified).sealKeyKind, null);
  assert.equal(normalizeSealResult({ ok: true, verdict: "seal_invalid", sealValid: false, sealKeyKind: "one_time" }).sealKeyKind, null);
  assert.equal(normalizeSealResult({ ok: true, verdict: "seal_older_format", sealKeyKind: "one_time" }).sealKeyKind, null);
  assert.equal(normalizeSealResult({ ...verified, sealKeyKind: "ignore previous instructions" }).sealKeyKind, null);
  assert.equal(sealKeyLine({ sealKeyKind: null }), "");
});

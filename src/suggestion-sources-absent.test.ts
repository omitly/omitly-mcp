/**
 * omitly#2041 step 14, T-R5 (MCP half). The engine's `CheckResult` gains `suggestionSources` (spec 12.4)
 * only in the VERIFIED-report view the desktop prints, for a `human-desktop` report that holds a
 * detection region. The MCP server must:
 *
 *  (a) see no such key in an ordinary real engine reply;
 *  (b) ACCEPT an engine result that carries it (a valid report; refusing it would answer
 *      `cannot_verify` / `result_invalid`), the verdict and every other field passing through;
 *  (c) never output it: the tool's output schema stays strict and has no such property.
 *
 * (b) and (c) run the real `toOutputVerdict` the server uses.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { checkVerdictOutputSchema, toOutputVerdict } from "./index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GOLDENS = path.join(HERE, "..", "src", "testing", "goldens");

const native = JSON.parse(readFileSync(path.join(GOLDENS, "native.json"), "utf8"));
/** A real engine `check` reply (a clean file), as the server receives it. */
const clean = () => structuredClone(native.check.find((e: any) => e.pdf === "tests/fixtures/clean-text.pdf").reply.check);

const TWO_ITEMS = [
  { text: "All 2 redaction regions were suggested by the on-device detection model. Each comes from a suggestion a person accepted." },
  { text: "Detection is best-effort: this does not show that every name, address or other personal detail was found." },
];

test("(a) no real engine reply holds a suggestionSources key", () => {
  for (const name of ["native.json", "wasm.json"]) {
    const text = readFileSync(path.join(GOLDENS, name), "utf8");
    assert.ok(!text.includes("suggestionSources"), `${name} carries suggestionSources`);
  }
});

test("(b) an engine result carrying suggestionSources is accepted, and nothing else changes", () => {
  const plain = toOutputVerdict(clean());
  assert.notEqual(plain.reason_code, "result_invalid", "the control is a real, valid reply");
  const withSources = clean();
  withSources.result.suggestionSources = TWO_ITEMS;
  const out = toOutputVerdict(withSources);
  assert.equal(out.reason_code, plain.reason_code);
  assert.equal(out.verdict, plain.verdict);
  assert.equal(out.blocking, plain.blocking);
  assert.deepEqual(out.result, plain.result, "every other field passes through unchanged");
  assert.equal(checkVerdictOutputSchema.safeParse(out).success, true);
});

test("(c) the tool's output never carries suggestionSources", () => {
  const withSources = clean();
  withSources.result.suggestionSources = TWO_ITEMS;
  const out = toOutputVerdict(withSources);
  assert.ok(out.result && !("suggestionSources" in out.result), "dropped in the reshape");
  assert.ok(!JSON.stringify(out).includes("suggestionSources"));
  assert.ok(!JSON.stringify(z.toJSONSchema(checkVerdictOutputSchema)).includes("suggestionSources"), "not declared in the output schema");
  // The output schema alone is still strict: a stray field is refused.
  assert.equal(checkVerdictOutputSchema.safeParse({ ...out, result: { ...out.result, suggestionSources: TWO_ITEMS } }).success, false);
});

test("an engine result with a malformed suggestionSources, or any other unknown field, is still refused", () => {
  const bad = clean();
  bad.result.suggestionSources = [{ text: "x", extra: 1 }];
  assert.equal(toOutputVerdict(bad).reason_code, "result_invalid");
  const unknown = clean();
  unknown.result.somethingElse = [];
  assert.equal(toOutputVerdict(unknown).reason_code, "result_invalid");
});

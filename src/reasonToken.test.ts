/**
 * omitly#2041 step 13 (spec 10.3; T-P1): the TypeScript reason-token parser agrees with the Rust one
 * on every vector of `contract/reason-token-vectors.json` (the Rust unit test
 * `reason_code::tests::the_shared_vectors_hold` reads the same file).
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { claimsModelProvenance, modelReasonRefusal, provenanceToken } from "./reasonToken.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(here, "..", "..", "contract", "reason-token-vectors.json");

type Vector = { name: string; input: string; token: string; refused: boolean };

test("the shared reason-token vectors hold (T-P1, TypeScript side)", (t) => {
  // The public mirror holds omitly-mcp alone: there the contract file does not exist.
  if (!existsSync(file)) return t.skip("contract/reason-token-vectors.json is not in this checkout");
  const vectors: Vector[] = JSON.parse(readFileSync(file, "utf8")).vectors;
  assert.ok(vectors.length >= 50, "the vector file lost its cases");
  let refused = 0;
  for (const v of vectors) {
    assert.equal(provenanceToken(v.input), v.token, `${v.name}: token of ${JSON.stringify(v.input)}`);
    assert.equal(claimsModelProvenance(v.input), v.refused, `${v.name}: refusal of ${JSON.stringify(v.input)}`);
    if (v.refused) refused += 1;
  }
  // Both outcomes are present, so a predicate stuck on one answer cannot pass.
  assert.ok(refused > 10 && refused < vectors.length - 10);
});

test("the refusal text is the engine contract's, word for word", (t) => {
  const golden = path.join(here, "..", "..", "contract", "cases", "error-redact-model-reason.json");
  if (!existsSync(golden)) return t.skip("contract case is not in this checkout");
  assert.equal(JSON.parse(readFileSync(golden, "utf8")).response.error, modelReasonRefusal(1));
});

/**
 * omitly#2041 step 13 (spec 10.3): the TypeScript twin of `omitly_seal::reason_code`
 * (`crates/omitly-seal/src/reason_code.rs`), plus the refusal the MCP server applies to a region
 * `reason` that claims a model's provenance.
 *
 * A reason is `<PROVENANCE>[|<USER_CODE>][=><SUBSTITUTION>]`. The provenance half is a region's
 * token. `MODEL_LOCAL` and `TEXT_MATCH` are written only by the desktop's gated path (the webview
 * survivor gate and the Rust `model_terms` gate), so a caller of this server may not write them,
 * nor a spelling the desktop's own gate would refuse (a loose spelling, a model label).
 *
 * Both parsers run `contract/reason-token-vectors.json` (`reasonToken.test.ts`, and the Rust unit
 * test in `reason_code.rs`); a behaviour change on one side fails the other. Pure: no I/O.
 */

/** Rust's `char::is_whitespace` (Unicode White_Space), which Rust's `str::trim` removes. Not JS's
 *  `trim()`: that also removes U+FEFF and keeps U+0085, so the two sides would disagree on a reason. */
export const WHITE_SPACE = /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

/** Rust's `to_ascii_uppercase`: not `toUpperCase()`, which maps `ı` to `I` and `ſ` to `S`. */
const asciiUpper = (s: string): string => s.replace(/[a-z]/g, (c) => c.toUpperCase());

/** The reserved token of a region found by searching the document text for an accepted model term. */
export const TEXT_MATCH_TOKEN = "TEXT_MATCH";

/** Every provenance token that begins with this is reserved for regions of model provenance. */
export const MODEL_TOKEN_PREFIX = "MODEL_";

/** The upper-cased names of the model's labels (spec 10.4 G-3). */
export const MODEL_LABEL_TOKENS: readonly string[] = [
  "ACCOUNT_NUMBER",
  "PRIVATE_ADDRESS",
  "PRIVATE_DATE",
  "PRIVATE_EMAIL",
  "PRIVATE_PERSON",
  "PRIVATE_PHONE",
  "PRIVATE_URL",
  "SECRET",
];

/** The provenance half of a composed reason code: the text before the first `=>`, then before the
 *  first `|`. Never trims or changes case. */
export function provenanceToken(reasonCode: string): string {
  return reasonCode.split("=>")[0]!.split("|")[0]!;
}

/** Whether `token` is exactly a reserved model provenance token: it begins `MODEL_` or equals `TEXT_MATCH`. */
export function isModelProvenanceToken(token: string): boolean {
  return token.startsWith(MODEL_TOKEN_PREFIX) || token === TEXT_MATCH_TOKEN;
}

/** Whether `token` is a model provenance token once case and surrounding white space are ignored. */
export function isModelProvenanceTokenLoose(token: string): boolean {
  return isModelProvenanceToken(asciiUpper(token.replace(WHITE_SPACE, "")));
}

/** Whether `token` equals an upper-cased model label, ignoring case and surrounding white space. */
export function isModelLabelToken(token: string): boolean {
  return MODEL_LABEL_TOKENS.includes(asciiUpper(token.replace(WHITE_SPACE, "")));
}

/** Whether a provenance token claims a model's provenance, in any spelling the desktop's gate
 *  refuses (`model_terms_of` in `src-tauri/src/pending_delivery.rs`): `claims_model_provenance`
 *  in the Rust crate. */
export function claimsModelProvenanceToken(token: string): boolean {
  return isModelProvenanceTokenLoose(token) || isModelLabelToken(token);
}

/** Whether a caller-supplied region `reason` claims a model's provenance: the refusal predicate. */
export function claimsModelProvenance(reason: string): boolean {
  return claimsModelProvenanceToken(provenanceToken(reason));
}

/** The refusal for region `n` (0-based, like `page`), word for word the engine CLI's
 *  (`model_reason_refusal`; `contract/cases/error-redact-model-reason.json`). */
export function modelReasonRefusal(n: number): string {
  return (
    `The reason for region ${n} claims a model's provenance (a word beginning MODEL_, TEXT_MATCH, ` +
    `or the name of a model label such as PRIVATE_PERSON). Omitly reserves these for regions its ` +
    `own on-device detection found. Use a descriptive reason such as 'PII: SSN'. ` +
    `Nothing was redacted.`
  );
}

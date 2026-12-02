/**
 * omitly#2038 (MR 2): serve the shipped skill through Skills over MCP (SEP-2640).
 *
 * `skill/SKILL.md` is already offered as the `omitly-redaction` prompt
 * (`skill-prompt.ts`). A client that supports MCP Skills expects it as a skill
 * instead: a `skill://` resource plus `skills/list` and `skills/get`. The SDK's
 * Skills extension serves all three from one catalog, so this builds that
 * catalog from the SAME shipped file. Nothing is copied into code, and the
 * prompt stays as the fallback for clients without Skills.
 *
 * Fail-soft exactly like the prompt: the catalog is a convenience, so a file
 * that is missing, not valid UTF-8, or refused by the SDK gives `undefined`
 * with ONE stderr line, and never throws. `createServer()` then registers no
 * skills, and the tools are unaffected. The SDK's Skills module is imported
 * dynamically, guarded in its own step beside the file's: if a later SDK moves
 * the export, that is one more such line, and one that blames the SDK rather
 * than the file, where a static import would stop the whole process at load,
 * the tools with it (omitly#2051).
 */
import { readFileSync } from "node:fs";
import type { SkillCatalog } from "@modelcontextprotocol/server/ext/skills";
import { SKILL_PROMPT_NAME, SKILL_URL } from "./skill-prompt.js";

/** The skill's file inside the catalog. Its folder is the skill's frontmatter
 *  `name`, because the SDK requires a skill's name to match its folder. The
 *  prompt name is read from that same frontmatter (`skill-prompt.test.ts`). */
const SKILL_FILE = `${SKILL_PROMPT_NAME}/SKILL.md`;

/** `error`'s message on one line. An `fs` error already is one; the SDK's
 *  `SkillCatalogError` lists each problem on a line of its own. Shared with
 *  `createServer()`, so every "skills not served" line is one line. */
export function oneLine(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).replace(/\s+/g, " ").trim();
}

/**
 * Read the shipped skill into the catalog `createServer({ skills })` serves at
 * `skill://omitly-redaction/SKILL.md`. `url` and `importSkills` are injectable
 * for tests. Undefined when the skill cannot be served, or the SDK's Skills
 * module cannot be loaded; never throws.
 */
export async function loadSkillCatalog(
  url: URL = SKILL_URL,
  importSkills: () => Promise<typeof import("@modelcontextprotocol/server/ext/skills")> = () =>
    import("@modelcontextprotocol/server/ext/skills"),
): Promise<SkillCatalog | undefined> {
  // Step 1, its own guard: importing the SDK's Skills module, through the injectable `importSkills`.
  // The literal dynamic import is that parameter's default, HERE, never a static import at the top of
  // this file. The `import type` above is erased when this is compiled; in the server's own code this
  // is the only place the SDK's Skills module is required at run time (the tests import it statically
  // on purpose: there a moved export must fail loudly). A static import of an export the SDK has
  // moved would fail the whole module at load, `index.ts` with it; here it is one more "skills not
  // served" line — one that must NOT blame the file, which has not even been read yet (omitly#2051;
  // the injection itself is omitly#2052).
  let sdk: typeof import("@modelcontextprotocol/server/ext/skills") | undefined;
  try {
    sdk = await importSkills();
  } catch (error) {
    console.error(`[omitly-mcp] skills not served: the SDK's Skills module could not be loaded: ${oneLine(error)}`);
  }
  if (sdk === undefined) return undefined;
  // Step 2, its own guard: the file read and the SDK's load of it. These failures ARE about the file,
  // so they keep the wording that names it.
  const skip = (reason: unknown): undefined => {
    console.error(`[omitly-mcp] skills not served: ${url.pathname} could not be loaded: ${oneLine(reason)}`);
    return undefined;
  };
  try {
    // Decoded strictly, with a BOM kept, so what clients read is this file byte
    // for byte. A lossy read would hand the SDK a file that was never written:
    // U+FFFD wherever the bytes were not valid UTF-8.
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(url));
    // `strict: true` is what makes a refused skill an error. Without it the SDK
    // only warns and resolves with an EMPTY catalog, which would then declare
    // the Skills extension to clients with nothing behind it.
    const catalog = await sdk.SkillCatalog.load(sdk.memorySkillFiles({ [SKILL_FILE]: text }), { strict: true });
    // A refusal could also arrive as a catalog with nothing in it.
    return catalog.entries.length > 0 ? catalog : skip("the SDK built no skills from it");
  } catch (error) {
    return skip(error);
  }
}

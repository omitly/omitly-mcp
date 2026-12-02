/**
 * omitly#633: package.json's declared `engines.node` floor must never claim
 * support for a node version older than what a LOCKED transitive dependency
 * actually requires. This drifted silently once — `@modelcontextprotocol/sdk` (v1; now `@modelcontextprotocol/server`)
 * pulled in `@hono/node-server` 2.x (node >=20) while `engines.node` still
 * said `>=18` — because nothing compared the two. This test reads both real
 * files (package.json and package-lock.json) and does that comparison, so a
 * future SDK bump that raises a transitive floor again fails loudly here
 * instead of only surfacing as an EBADENGINE warning for a real node-18 user.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const PKG_ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

function readJson(relPath: string): any {
  return JSON.parse(readFileSync(path.join(PKG_ROOT, relPath), "utf8"));
}

/** Parse a plain `">=N"` engines string into N. Anything else is a shape this
 * check doesn't understand — fail loudly rather than silently pass. */
function minNodeMajor(spec: string): number {
  const m = /^>=\s*(\d+)/.exec(spec.trim());
  if (!m) throw new Error(`engines.node spec "${spec}" is not a plain ">=N" — update this check`);
  return Number(m[1]);
}

test("declared engines.node is not older than any locked runtime dependency's own plain \">=N\" floor", () => {
  const pkg = readJson("package.json");
  const lock = readJson("package-lock.json");

  const declared = minNodeMajor(pkg.engines.node);

  // omitly#2038: this used to look at the one transitive dependency that had drifted (`@hono/node-server`, which the
  // v1 SDK pulled in). SDK v2 has no such dependency, which made that check pass vacuously, so it now covers every
  // locked runtime package (`dev` ones are not installed by a user) whose floor is a plain ">=N".
  const checked: string[] = [];
  for (const [name, entry] of Object.entries<any>(lock.packages ?? {})) {
    if (!name || entry.dev || entry.optional || !entry.engines?.node) continue;
    if (!/^>=\s*\d+/.test(String(entry.engines.node).trim())) continue;
    checked.push(name);
    const floor = minNodeMajor(entry.engines.node);
    assert.ok(
      declared >= floor,
      `package.json declares engines.node ">=${declared}" but the locked ${name}@${entry.version} ` +
        `requires node >=${floor} — a node ${declared} user would hit EBADENGINE on install. Bump engines.node.`,
    );
  }
  // The guard must actually look at the SDK, or it has gone vacuous again.
  assert.ok(checked.includes("node_modules/@modelcontextprotocol/server"), "the SDK's own floor was not compared");
});

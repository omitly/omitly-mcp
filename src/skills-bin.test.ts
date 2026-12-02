/**
 * omitly#2038 (MR 2): the shipped BIN serves the skill, in both protocol eras.
 *
 * `skills-ext.test.ts` hands `skills` to `createServer()` itself, over an in-memory pair, so
 * nothing there fails if the bin's main block (the end of `src/index.ts`) stops passing
 * `{ skills }` to `serveStdio`, and `server/discover` is never sent there. So this runs the
 * BUILT `dist/index.js` as a real child process, through the SDK's own client, once per
 * negotiation: the 2025-era `initialize` handshake a client gets by default, and the modern era
 * twice, negotiated (`'auto'`) and pinned. Each must settle on its protocol version with the
 * shipped `skill/SKILL.md` listed, and served byte for byte and verified against its listing.
 *
 * omitly#1910: the bin writes per-user state on connect (`clients/<name>-<pid>.json`, under the
 * state dir), so every spawn gets `OMITLY_ALLOWED_DIR`, `OMITLY_STATE_DIR` and `HOME` pointed into
 * a temp dir of its own, removed afterwards; the real `~/.omitly` is never touched (as in
 * `bin-entry.test.ts`). In `'auto'` and pinned modes the SDK first probes `server/discover` on a
 * short-lived sibling process it spawns from the same parameters, so the bin starts twice there.
 * The sibling inherits that environment.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client, type ClientOptions } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { SkillsClient } from "@modelcontextprotocol/client/ext/skills";

/** The built bin. This test is compiled next to it, in `dist/`. */
const BIN = fileURLToPath(new URL("./index.js", import.meta.url));

/** The oracle: the shipped file, beside `dist/`. */
const SKILL_FILE = new URL("../skill/SKILL.md", import.meta.url);

/** Where the bin must serve it. Written out, not imported: a wrong constant must fail here. */
const SKILL_URI = "skill://omitly-redaction/SKILL.md";

/**
 * Start the built bin behind a real SDK client constructed with `options`, and require it to
 * settle on protocol `version` and to serve the shipped skill there. `undefined` is a client
 * built with no options at all: the SDK's default negotiation.
 */
async function servesTheSkill(options: ClientOptions | undefined, version: string): Promise<void> {
  const dir = mkdtempSync(path.join(tmpdir(), "omitly-skills-bin-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [BIN],
    env: { ...process.env, OMITLY_ALLOWED_DIR: dir, OMITLY_STATE_DIR: dir, HOME: dir },
    stderr: "pipe",
  });
  // Piped and read: the bin's stderr reaches a failing assertion (below) rather than the test
  // runner's output, and the bin can never block on a pipe nobody drains.
  let stderr = "";
  transport.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  const client = new Client({ name: "skills-bin-test", version: "0" }, options);
  try {
    await client.connect(transport);
    assert.equal(client.getNegotiatedProtocolVersion(), version, "the negotiated protocol version");

    const host = new SkillsClient(client);
    assert.equal(host.supported, true, "the bin must declare the Skills extension");
    const { skills } = await host.list();
    assert.deepEqual(skills.map((s) => s.uri), [SKILL_URI]);
    // The SDK's host side reads the file again and checks its size and digest against the listed
    // entry, which is what a Skills client does before it loads a skill.
    const file = await host.read((await host.get(SKILL_URI)).skill);
    assert.equal(file.verified, true);
    assert.ok(
      Buffer.from(file.bytes).equals(readFileSync(SKILL_FILE)),
      "the bytes the bin served are skill/SKILL.md, byte for byte",
    );
  } catch (error) {
    // Why the bin served no skill ("skills not served: ...") is on its stderr: keep that with the failure.
    if (error instanceof Error && stderr.trim()) {
      error.message += `\n--- bin stderr ---\n${stderr.trim()}`;
    }
    throw error;
  } finally {
    await client.close();
    // A locked temp file on Windows (a still-open handle, an antivirus scan) must not fail the whole
    // test over cleanup: retry a little, then give up quietly — the temp dir is scratch space
    // (omitly#2052).
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Ignored on purpose: cleanup is best effort.
    }
  }
}

test("default negotiation (no versionNegotiation option): the built bin serves the skill over 2025-11-25", async () => {
  await servesTheSkill(undefined, "2025-11-25");
});

test("versionNegotiation { mode: 'auto' }: the built bin serves the skill over 2026-07-28", async () => {
  await servesTheSkill({ versionNegotiation: { mode: "auto" } }, "2026-07-28");
});

test(
  "versionNegotiation { mode: { pin: '2026-07-28' } }: the built bin serves the skill over 2026-07-28",
  async () => {
    await servesTheSkill({ versionNegotiation: { mode: { pin: "2026-07-28" } } }, "2026-07-28");
  },
);

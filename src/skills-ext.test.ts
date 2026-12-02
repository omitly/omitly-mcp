/**
 * omitly#2038 (MR 2): the shipped skill is also served through Skills over MCP (SEP-2640).
 *
 * Driven through the REAL `createServer()` over an in-memory pair to a real `Client`, using
 * the SDK's own host-side helper (`SkillsClient`), so the tests prove the wiring with nothing
 * mocked. The oracle is the shipped file itself: what is served must be `skill/SKILL.md`.
 */
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { z } from "zod";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { SKILLS_GET_METHOD, SKILLS_LIST_METHOD, type SkillCatalog } from "@modelcontextprotocol/server/ext/skills";
import { Client, ProtocolError, ProtocolErrorCode } from "@modelcontextprotocol/client";
import { SkillsClient } from "@modelcontextprotocol/client/ext/skills";
import { SKILL_PROMPT_NAME, SKILL_URL, parseSkill } from "./skill-prompt.js";
import { loadSkillCatalog } from "./skills-ext.js";

type ServerOptions = Parameters<typeof import("./index.js").createServer>[0];

/** Where the skill is served. Written out, not imported: a wrong constant must fail here. */
const SKILL_URI = "skill://omitly-redaction/SKILL.md";

/** Every dir `tmp()` made, for the `after` hook to remove once the file's tests are done. */
const tempDirs: string[] = [];
const tmp = (): string => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-skills-ext-")));
  tempDirs.push(dir);
  return dir;
};

/** `value` as a client receives it over the wire: plain JSON, no `undefined`, no prototypes. */
const asJson = (value: unknown): unknown => JSON.parse(JSON.stringify(value));

/** True for the error a server answers when it has no handler for a method. */
const isMethodNotFound = (error: unknown): boolean =>
  error instanceof ProtocolError && error.code === ProtocolErrorCode.MethodNotFound;

/** What `fn` wrote to stderr through `console.error` / `console.warn`, one entry per call. */
async function stderrLines<T>(fn: () => Promise<T>): Promise<{ result: T; lines: string[] }> {
  const lines: string[] = [];
  const { error, warn } = console;
  const record = (...args: unknown[]): void => {
    lines.push(args.map((a) => String(a)).join(" "));
  };
  console.error = record;
  console.warn = record;
  try {
    return { result: await fn(), lines };
  } finally {
    console.error = error;
    console.warn = warn;
  }
}

/** A catalog built from the shipped file, having written nothing to stderr. */
async function shippedCatalog(): Promise<SkillCatalog> {
  const { result, lines } = await stderrLines(() => loadSkillCatalog());
  assert.deepEqual(lines, [], "loading the shipped skill writes nothing to stderr");
  assert.ok(result, "the shipped skill/SKILL.md must load into a catalog");
  return result;
}

/** A real `createServer(options)` over an in-memory pair to a real `Client`, closed afterwards. */
async function withServer<T>(options: ServerOptions, fn: (client: Client) => Promise<T>): Promise<T> {
  // The server writes a client heartbeat on initialize (clients/<name>-<pid>.json):
  // keep it out of the real ~/.omitly.
  process.env.OMITLY_STATE_DIR = tmp();
  const { createServer } = await import("./index.js");
  const [a, b] = InMemoryTransport.createLinkedPair();
  const server = createServer(options);
  const client = new Client({ name: "skills-ext-test", version: "0" });
  try {
    await Promise.all([server.connect(a), client.connect(b)]);
    return await fn(client);
  } finally {
    await client.close();
    await server.close();
  }
}

before(() => {
  // `index.js` fixes the allowed root when it is first imported: a scratch dir, not the launch dir.
  process.env.OMITLY_ALLOWED_DIR = tmp();
});

/** The one comment the shipped SKILL.md may hold, copied character for character from its line 55.
 *  This comment is served verbatim to customers' models (omitly#2053), so any change to it must be
 *  deliberate: update it here only alongside a review of the new wording. */
const EXPECTED_MARKER =
  "<!-- claims-lint:allow-next-line -- this line NAMES the banned phrases in order to forbid them (omitly#227); it is the guard-rail itself, not a claim -->";

test("the shipped SKILL.md holds exactly one HTML comment, the claims-lint marker", () => {
  const comments = readFileSync(SKILL_URL, "utf8").match(/<!--[\s\S]*?-->/g) ?? [];
  const why =
    "skill/SKILL.md is served verbatim to Skills over MCP hosts and by the Claude Code plugin, so a " +
    "maintainer note in it reaches customers' models (omitly#2050); keep notes out of it; the only " +
    "comment allowed is the claims-lint marker";
  assert.equal(comments.length, 1, `${why}\nfound ${comments.length}:\n${comments.join("\n---\n")}`);
  assert.match(comments[0] ?? "", /claims-lint:allow-next-line/, why);
  assert.equal(
    comments[0],
    EXPECTED_MARKER,
    "this comment is served verbatim to customers' models (omitly#2053), so any change to it must be " +
      "deliberate: update EXPECTED_MARKER here only alongside a review of the new wording",
  );
});

after(() => {
  // A locked temp file on Windows (a still-open handle, an antivirus scan) must not fail the whole
  // test file over cleanup: retry a little, then give up quietly — the temp dir is scratch space.
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Ignored on purpose: cleanup is best effort.
    }
  }
});

test("listed: a server built with the catalog lists exactly one skill, the shipped one", async () => {
  const skills = await shippedCatalog();
  await withServer({ skills }, async (client) => {
    const shipped = parseSkill(readFileSync(SKILL_URL, "utf8"));
    assert.ok(shipped, "skill/SKILL.md must parse");
    assert.equal(shipped.name, SKILL_PROMPT_NAME, "the skill is served under its frontmatter name");

    const host = new SkillsClient(client);
    assert.equal(host.supported, true, "the server must declare the Skills extension");
    const { skills: listed, invalid } = await host.list();
    assert.deepEqual(invalid, [], "the SDK's own host side must accept the entry");
    assert.deepEqual(listed.map((s) => s.uri), [SKILL_URI]);
    const [skill] = listed;
    assert.equal(skill.frontmatter.name, shipped.name);
    assert.equal(skill.frontmatter.description, shipped.description);
    // `skills/get` answers with the same entry.
    assert.deepEqual((await host.get(SKILL_URI)).skill, skill);
  });
});

test("read: the skill's URI returns SKILL.md byte for byte", async () => {
  const skills = await shippedCatalog();
  await withServer({ skills }, async (client) => {
    const disk = readFileSync(SKILL_URL);
    const { contents } = await client.readResource({ uri: SKILL_URI });
    assert.equal(contents.length, 1);
    const [content] = contents;
    assert.ok("text" in content, "SKILL.md must be served as text, not as a blob");
    assert.equal(content.uri, SKILL_URI);
    assert.equal(content.mimeType, "text/markdown");
    assert.ok(
      Buffer.from(content.text, "utf8").equals(disk),
      "the served text must equal skill/SKILL.md on disk",
    );

    // The SDK's host helper reads it again and checks size and digest against the listed entry,
    // which is what a Skills client does before it loads a skill.
    const host = new SkillsClient(client);
    const file = await host.read((await host.get(SKILL_URI)).skill);
    assert.equal(file.verified, true);
    assert.ok(Buffer.from(file.bytes).equals(disk), "the bytes the host verified are the file's");
    assert.equal(file.text, content.text);
  });
});

test("fallback: the same server still lists and serves the omitly-redaction prompt", async () => {
  await withServer({ skills: await shippedCatalog() }, async (client) => {
    const { prompts } = await client.listPrompts();
    assert.ok(
      prompts.some((p) => p.name === SKILL_PROMPT_NAME),
      `prompt not listed: ${prompts.map((p) => p.name).join(", ")}`,
    );
    const bare = await client.getPrompt({ name: SKILL_PROMPT_NAME, arguments: {} });
    assert.equal(bare.messages[0]?.role, "user");
  });
});

test("absent: a server built without a catalog serves no skills methods, and the tools still list", async () => {
  await withServer(undefined, async (plain) => {
    assert.equal(new SkillsClient(plain).supported, false, "no Skills extension is declared");
    // Sent raw: for a server without the extension the SDK's helper only answers an empty list,
    // which would not show that the methods are absent.
    const whatever = z.looseObject({});
    await assert.rejects(plain.request({ method: SKILLS_LIST_METHOD, params: {} }, whatever), isMethodNotFound);
    await assert.rejects(
      plain.request({ method: SKILLS_GET_METHOD, params: { uri: SKILL_URI } }, whatever),
      isMethodNotFound,
    );
    const tools = await plain.listTools();
    const names = tools.tools.map((t) => t.name).sort();
    assert.ok(names.includes("find_sensitive_regions"), `the tools still list: ${names.join(", ")}`);
    const prompts = await plain.listPrompts();

    // Attaching the catalog changes no tool and no prompt: the WHOLE answers, as a client receives
    // them, not only the names (an input schema, a description or an annotation could differ).
    await withServer({ skills: await shippedCatalog() }, async (skilled) => {
      assert.deepEqual(asJson(await skilled.listTools()), asJson(tools));
      assert.deepEqual(asJson(await skilled.listPrompts()), asJson(prompts));
    });
  });
});

test("one loaded catalog serves every server built from it, as serveStdio builds more than one", async () => {
  const skills = await shippedCatalog();
  // `serveStdio` calls its factory per connection, and once more for a `server/discover` probe
  // instance it then discards: the bin's one catalog must attach to each server.
  await withServer({ skills }, (first) =>
    withServer({ skills }, async (second) => {
      for (const client of [first, second]) {
        const { skills: listed } = await new SkillsClient(client).list();
        assert.deepEqual(listed.map((s) => s.uri), [SKILL_URI]);
      }
    }),
  );
});

test("fail-soft: a catalog whose attach throws is skipped with one stderr line, and the tools and the prompt still serve", async () => {
  // `attach` is `@experimental` in the SDK ("may change in a minor release"), and the bin runs it in
  // the factory `serveStdio` calls for every server it builds. Unguarded, the throw would answer every
  // request `-32603`: all the tools lost for the sake of one skill.
  const throwing = { attach() { throw new Error("x"); } } as unknown as SkillCatalog;
  await withServer(undefined, async (plain) => {
    const names = (await plain.listTools()).tools.map((t) => t.name).sort();
    const { lines } = await stderrLines(() =>
      withServer({ skills: throwing }, async (client) => {
        // No Skills extension is declared: this is the plain server, with nothing half-attached.
        assert.equal(new SkillsClient(client).supported, false, "a catalog that failed to attach declares nothing");
        assert.deepEqual(
          (await client.listTools()).tools.map((t) => t.name).sort(),
          names,
          "the same tools as the plain server",
        );
        const { prompts } = await client.listPrompts();
        assert.ok(
          prompts.some((p) => p.name === SKILL_PROMPT_NAME),
          `prompt not listed: ${prompts.map((p) => p.name).join(", ")}`,
        );
      }),
    );
    assert.equal(lines.length, 1, lines.join("\n"));
    assert.match(
      lines[0],
      /^\[omitly-mcp\] skills catalog could not be attached; skills may be served only in part, or not at all: x$/,
      "not 'skills not served': a throw after a partial registration may leave skills served",
    );
  });
});

test("fail-soft: a catalog whose attach returns a rejected promise logs one attach-failure line, and the server still serves", async () => {
  // `attach` is synchronous in SDK 2.4.0 but `@experimental` ("how an extension is wired to a server
  // may change in a minor release"): a later SDK may hand back a promise. A rejection must be caught
  // where `attach` is called — an unhandled rejection kills the process, the tools with it
  // (omitly#2051) — with the same wording as the synchronous throw.
  const rejecting = { attach: () => Promise.reject(new Error("boom")) } as unknown as SkillCatalog;
  await withServer(undefined, async (plain) => {
    const names = (await plain.listTools()).tools.map((t) => t.name).sort();
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    const { lines } = await stderrLines(async () => {
      try {
        await withServer({ skills: rejecting }, async (client) => {
          // No Skills extension is declared: this is the plain server, with nothing half-attached.
          assert.equal(new SkillsClient(client).supported, false, "a catalog that failed to attach declares nothing");
          assert.deepEqual(
            (await client.listTools()).tools.map((t) => t.name).sort(),
            names,
            "the same tools as the plain server",
          );
          const { prompts } = await client.listPrompts();
          assert.ok(
            prompts.some((p) => p.name === SKILL_PROMPT_NAME),
            `prompt not listed: ${prompts.map((p) => p.name).join(", ")}`,
          );
        });
        // The rejection handler runs on a later turn of the event loop: let it run before the stderr
        // below is read, or the line may not be captured yet.
        await new Promise((resolve) => setImmediate(resolve));
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }
    });
    assert.deepEqual(unhandled, [], "the rejected attach must never become an unhandled rejection");
    assert.equal(lines.length, 1, lines.join("\n"));
    assert.match(
      lines[0],
      /^\[omitly-mcp\] skills catalog could not be attached; skills may be served only in part, or not at all: boom$/,
    );
  });
});

test("fail-soft: a catalog whose attach returns null is a no-op: no stderr line, and the server still serves", async () => {
  // A later SDK may hand back `null` from a no-op `attach`. Probed with `!== undefined`, that `null`
  // reaches the `.then` check, and reading a property of `null` throws — reported, wrongly, as an
  // attach failure on stderr, against an attach that did nothing wrong (omitly#2053).
  const nullAttach = { attach: () => null } as unknown as SkillCatalog;
  await withServer(undefined, async (plain) => {
    const names = (await plain.listTools()).tools.map((t) => t.name).sort();
    const { lines } = await stderrLines(() =>
      withServer({ skills: nullAttach }, async (client) => {
        // No Skills extension is declared: this is the plain server, with nothing half-attached.
        assert.equal(new SkillsClient(client).supported, false, "a null attach declares nothing");
        assert.deepEqual(
          (await client.listTools()).tools.map((t) => t.name).sort(),
          names,
          "the same tools as the plain server",
        );
        const { prompts } = await client.listPrompts();
        assert.ok(
          prompts.some((p) => p.name === SKILL_PROMPT_NAME),
          `prompt not listed: ${prompts.map((p) => p.name).join(", ")}`,
        );
      }),
    );
    assert.deepEqual(lines, [], "an attach that returned null must write nothing to stderr at all");
  });
});

test("fail-soft: a missing skill file gives no catalog, one stderr line and no throw", async () => {
  const url = pathToFileURL(path.join(tmp(), "nope", "SKILL.md"));
  const { result, lines } = await stderrLines(() => loadSkillCatalog(url));
  assert.equal(result, undefined);
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.match(lines[0], /^\[omitly-mcp\] skills not served: .*nope\/SKILL\.md could not be loaded: ENOENT/);
});

test("fail-soft: a skill the SDK refuses gives no catalog and one stderr line, never an empty catalog", async () => {
  // Files the SDK will not serve as a skill. Only OUR prefix of the line is matched: the reason
  // after it is the SDK's own wording, which a minor release of the SDK may reword.
  const refused: [label: string, text: string][] = [
    [
      "a name that does not match its folder",
      '---\nname: some-other-name\ndescription: Not the shipped skill.\n---\n\nBody.\n',
    ],
    ["no frontmatter", "# Just a heading\n"],
  ];
  for (const [label, text] of refused) {
    const file = path.join(tmp(), "SKILL.md");
    writeFileSync(file, text);
    const { result, lines } = await stderrLines(() => loadSkillCatalog(pathToFileURL(file)));
    assert.equal(result, undefined, label);
    assert.equal(lines.length, 1, `${label}: ${lines.join("\n")}`);
    assert.match(lines[0], /^\[omitly-mcp\] skills not served: /, label);
  }
});

test("fail-soft: a skill file that is not valid UTF-8 gives no catalog and one stderr line, never a lossy read", async () => {
  // Valid frontmatter, then three bytes that are not valid UTF-8. The control comes first: without
  // those bytes this file is a skill the SDK serves. Read lossily (`readFileSync(url, "utf8")`) they
  // become U+FFFD, the SDK is handed a STRING, re-encodes it and serves a file that was never
  // written: every other test in this file would still pass with that read.
  const file = path.join(tmp(), "SKILL.md");
  const valid = `---\nname: ${SKILL_PROMPT_NAME}\ndescription: Not the shipped skill.\n---\n\nBody.\n`;
  writeFileSync(file, valid);
  const control = await stderrLines(() => loadSkillCatalog(pathToFileURL(file)));
  assert.deepEqual(control.lines, [], "the same file without those bytes loads, and says nothing");
  assert.equal(control.result?.entries.length, 1, "the same file without those bytes is served");

  writeFileSync(file, Buffer.concat([Buffer.from(valid), Buffer.from([0xff, 0xfe, 0xfd])]));
  const { result, lines } = await stderrLines(() => loadSkillCatalog(pathToFileURL(file)));
  assert.equal(result, undefined);
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.match(lines[0], /^\[omitly-mcp\] skills not served: /);
});

test("fail-soft: an SDK whose Skills module cannot be imported gives no catalog, one stderr line and no throw", async () => {
  // The import is injected already failing, so the test stages no broken install of the SDK
  // (omitly#2052). The line must name the SDK, not the file: at this step SKILL.md has not even been
  // read (omitly#2051).
  const { result, lines } = await stderrLines(() =>
    loadSkillCatalog(SKILL_URL, () => Promise.reject(new Error("moved"))),
  );
  assert.equal(result, undefined);
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.match(
    lines[0],
    /^\[omitly-mcp\] skills not served: the SDK's Skills module could not be loaded: moved$/,
  );
  assert.ok(!lines[0].includes("SKILL.md"), "the line must not blame the file, which was never read");
});

test("fail-soft: the bin's catalog load swallows a rejected loader with one stderr line, and never rejects", async () => {
  const { loadSkillsForBin } = await import("./index.js");
  const { result, lines } = await stderrLines(() => loadSkillsForBin(() => Promise.reject(new Error("late"))));
  assert.equal(result, undefined);
  assert.equal(lines.length, 1, lines.join("\n"));
  assert.match(lines[0], /^\[omitly-mcp\] skills not served: late$/);
});

test("the bin's catalog load defaults to the real loadSkillCatalog", async () => {
  const { loadSkillsForBin } = await import("./index.js");
  const { result, lines } = await stderrLines(() => loadSkillsForBin());
  assert.equal(result?.entries.length, 1, "the shipped skill loads through the bin's default load");
  assert.deepEqual(lines, [], "loading the shipped skill through the bin's default writes nothing to stderr");
});

test("the SDK's Skills module is imported dynamically, never statically", async () => {
  // A static import would crash the whole bin at load if the SDK moved the export (omitly#2051): the
  // tools would be lost for the sake of one skill, before any guard could run. The tests here execute
  // from `dist/`, so reading beside `import.meta.url` reads the BUILT files — the ones the bin runs.
  const sources = ["./index.js", "./skills-ext.js"].map((name) => ({
    name,
    text: readFileSync(new URL(name, import.meta.url), "utf8"),
  }));
  for (const { name, text } of sources) {
    assert.doesNotMatch(text, /from ["']@modelcontextprotocol\/server\/ext\/skills["']/, name);
    assert.doesNotMatch(text, /import ["']@modelcontextprotocol\/server\/ext\/skills["']/, name);
  }
  // Non-vacuous guard: the dynamic import must still be there, or the checks above prove nothing.
  assert.match(
    sources.find((s) => s.name === "./skills-ext.js")?.text ?? "",
    /import\(["']@modelcontextprotocol\/server\/ext\/skills["']\)/,
  );
});

test("the bin's main block loads its catalog through loadSkillsForBin, never loadSkillCatalog directly", () => {
  // omitly#2052: the bin must serve without skills on a rejected load, never exit 1. The helper's
  // catch is tested directly above; this pins that the bin's main block actually uses it — a direct
  // `loadSkillCatalog()` there has no catch, so a rejected load would reach the IIFE's last-resort
  // catch and exit the bin with status 1. The tests here execute from `dist/`, so reading beside
  // `import.meta.url` reads the BUILT bin.
  const text = readFileSync(new URL("./index.js", import.meta.url), "utf8");
  const start = text.lastIndexOf("if (computeIsMainModule())");
  assert.notEqual(start, -1, "the bin's main block must exist in the built index.js");
  const mainBlock = text.slice(start);
  assert.match(mainBlock, /await loadSkillsForBin\(\)/, "the main block loads the catalog via the helper");
  assert.doesNotMatch(mainBlock, /loadSkillCatalog\(/, "the main block must not bypass the helper's catch");
});

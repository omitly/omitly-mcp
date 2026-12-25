/**
 * omitly#2055: with no folder chosen, the server must not read or write anywhere under the home folder or the
 * filesystem root. Claude Desktop starts a plugin's server with exactly that working directory, and before this
 * only the five page tools refused: the check tools (find_sensitive_regions, check_redaction, ...) would read any
 * PDF under home.
 *
 * The oracle is the BUILT server over real MCP stdio (`dist/index.js`), spawned with HOME and cwd set to a temp
 * folder, as Desktop does. The tool table is checked against the server's own `tools/list`, so a tool added later
 * fails here until someone says whether it takes a path.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import type { McpServer } from "@modelcontextprotocol/server";
import type { SkillCatalog } from "@modelcontextprotocol/server/ext/skills";
import { PDFDocument } from "pdf-lib";
import { z } from "zod";
import { PATH_FREE_TOOLS } from "./index.js";
import { ALLOWED_DIR_NEEDED_TEXT, allowedDirIsExplicit, configuredAllowedDir, mustRefuseForRoot } from "./paths.js";

const DIST_INDEX = path.join(path.dirname(fileURLToPath(import.meta.url)), "index.js");
const UI_CAPS = { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } };

// --- the server over stdio ---------------------------------------------------------------------------------------

interface Session {
  tools(): Promise<any[]>;
  call(name: string, args?: Record<string, unknown>): Promise<any>;
  close(): void;
  stderr(): string;
}

/** Spawn the built server in `cwd` with `env` on top of a scrubbed environment, and complete the MCP handshake. */
async function session(cwd: string, home: string, env: Record<string, string> = {}): Promise<Session> {
  const base: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith("OMITLY_")) base[k] = v;
  const child = spawn(process.execPath, [DIST_INDEX], {
    cwd,
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...base,
      HOME: home,
      USERPROFILE: home,
      OMITLY_STATE_DIR: path.join(home, ".omitly-state"),
      OMITLY_DATA_DIR: path.join(home, ".omitly-data"),
      ...env,
    },
  });
  let buf = "";
  let err = "";
  let n = 0;
  const pending = new Map<number, (m: any) => void>();
  let exited = false;
  const onExit = new Set<() => void>();
  child.on("exit", () => {
    exited = true;
    for (const f of onExit) f();
  });
  child.stdin.on("error", () => {}); // the server may exit (a startup refusal) before we write
  child.stderr.on("data", (d) => (err += d));
  child.stdout.on("data", (d) => {
    buf += d;
    let i: number;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const m = JSON.parse(line);
      if (m.id !== undefined) pending.get(m.id)?.(m);
    }
  });
  const rpc = (method: string, params: unknown): Promise<any> =>
    new Promise((resolve, reject) => {
      const id = ++n;
      const timer = setTimeout(() => reject(new Error(`no answer to ${method} in 30s; stderr: ${err}`)), 30_000);
      const fail = () => reject(new Error(`server exited during ${method}; stderr: ${err}`));
      if (exited) return fail();
      onExit.add(fail);
      pending.set(id, (m) => {
        clearTimeout(timer);
        onExit.delete(fail);
        resolve(m);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  const init = await rpc("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: UI_CAPS,
    clientInfo: { name: "root-guard-test", version: "0" },
  });
  assert.ok(init.result, `initialize failed: ${JSON.stringify(init)} ${err}`);
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  return {
    tools: async () => (await rpc("tools/list", {})).result.tools,
    call: async (name, args = {}) => {
      const r = await rpc("tools/call", { name, arguments: args });
      assert.ok(r.result, `${name}: protocol error ${JSON.stringify(r.error)}`);
      return r.result;
    },
    close: () => child.kill(),
    stderr: () => err,
  };
}

const textOf = (res: any): string => (res.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");

function tempDir(label: string): string {
  return realpathSync(mkdtempSync(path.join(tmpdir(), `omitly-2055-${label}-`)));
}

async function samplePdf(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.addPage().drawText("Contact alice@example.com for the invoice.", { x: 50, y: 700, size: 12 });
  return doc.save();
}

/** A home folder with a PDF deep inside a hidden folder (the shape that was read in the probe) and one in `docs/`. */
async function makeHome(): Promise<{ home: string; deep: string; docs: string }> {
  const home = tempDir("home");
  const bytes = await samplePdf();
  mkdirSync(path.join(home, ".x", "deep", "nested"), { recursive: true });
  mkdirSync(path.join(home, "docs"), { recursive: true });
  writeFileSync(path.join(home, ".x", "deep", "nested", "c.pdf"), bytes);
  writeFileSync(path.join(home, "docs", "c.pdf"), bytes);
  writeFileSync(path.join(home, "top.pdf"), bytes);
  return { home, deep: ".x/deep/nested/c.pdf", docs: "docs/c.pdf" };
}

/**
 * Valid arguments for every tool that takes a path, keyed by tool name. A tool in `tools/list` that is in neither
 * this table nor PATH_FREE_TOOLS fails the coverage test below. `file` is the PDF the call names.
 */
const PATH_TOOL_ARGS: Record<string, (file: string) => Record<string, unknown>> = {
  find_sensitive_regions: (f) => ({ pdfPath: f }),
  locate_text: (f) => ({ pdfPath: f, texts: ["alice"] }),
  extract_pdf_text: (f) => ({ pdfPath: f }),
  check_redaction: (f) => ({ pdfPath: f }),
  verify_redaction: (f) => ({ pdfPath: f }),
  verify_seal: (f) => ({ pdfPath: f }),
  verify_document: (f) => ({ pdfPath: f }),
  redact_pdf: (f) => ({ pdfPath: f, outputPath: "out-redact.pdf", regions: [{ page: 0, x: 0, y: 0, width: 50, height: 50 }] }),
  redact_by_entity: (f) => ({ pdfPath: f, outputPath: "out-entity.pdf", kinds: ["email"] }),
  propose_redactions: (f) => ({ pdfPath: f, outputPath: "out-propose.pdf", regions: [{ page: 0, x: 0, y: 0, width: 50, height: 50 }] }),
  create_pdf: (f) => ({ outputPath: "out-created.pdf", source: "# hello", sourcePath: f }),
  open_in_omitly: (f) => ({ pdfPath: f }),
  pdf_info: (f) => ({ pdfPath: f }),
  merge_pdfs: (f) => ({ inputs: [f, f], outputPath: "out-merged.pdf" }),
  extract_pages: (f) => ({ pdfPath: f, pages: [1], outputPath: "out-pages.pdf" }),
  split_pdf: (f) => ({ pdfPath: f, ranges: [[1]], outputDir: ".", prefix: "part" }),
  edit_pages: (f) => ({ pdfPath: f, pages: [{ source: 1 }], outputPath: "out-edit.pdf" }),
};
const PATHLIKE = /path|dir|folder|file|input|source/i;
const READ_TOOLS = ["find_sensitive_regions", "locate_text", "extract_pdf_text", "check_redaction"];

function pdfsIn(dir: string): string[] {
  return readdirSync(dir).filter((n) => n.startsWith("out-")).sort();
}

// --- the shared rule, unit-tested --------------------------------------------------------------------------------

test("configuredAllowedDir: unset, blank and an unsubstituted template are all 'no folder chosen'", () => {
  for (const v of [undefined, "", "   ", "\t\n", "${user_config.allowed_dir}", "  ${user_config.allowed_dir} ", "${}", "${HOME}"]) {
    assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: v }), undefined, JSON.stringify(v));
    assert.equal(allowedDirIsExplicit({ OMITLY_ALLOWED_DIR: v }), false, JSON.stringify(v));
  }
  assert.equal(configuredAllowedDir({}), undefined);
});

test("configuredAllowedDir: a value that only CONTAINS ${ is a real, explicit value (only a whole-value template is unset)", () => {
  for (const v of ["/srv/${archive}/pdfs", "${a}/b", "/a/${b}", "${a}${b}", "${", "~/${x}"]) {
    const got = configuredAllowedDir({ OMITLY_ALLOWED_DIR: v }, () => "/home/u");
    assert.notEqual(got, undefined, JSON.stringify(v));
    assert.equal(allowedDirIsExplicit({ OMITLY_ALLOWED_DIR: v }), true, JSON.stringify(v));
  }
  assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: " /srv/${archive}/pdfs " }), "/srv/${archive}/pdfs");
});

test("a path containing ${ that does not exist keeps today's startup error (it is not silently replaced by the working directory)", async () => {
  const home = tempDir("tmplpath");
  try {
    // Never leave a child running if the server wrongly starts: that would hang the test run.
    const outcome = await session(home, home, { OMITLY_ALLOWED_DIR: path.join(home, "${archive}", "pdfs") }).then(
      (s) => {
        s.close();
        return "the server started";
      },
      (e: Error) => e.message,
    );
    assert.match(outcome, /OMITLY_ALLOWED_DIR does not exist or is unreadable/);
    assert.match(outcome, /With the Omitly plugin, choose the folder in the plugin's settings/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("configuredAllowedDir: a ~ value with no usable home folder is UNSET (never an explicit root of the working directory)", () => {
  const env = { OMITLY_ALLOWED_DIR: "~/docs" };
  assert.equal(configuredAllowedDir(env, () => ""), undefined, "empty home");
  assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "~" }, () => ""), undefined, "empty home, bare ~");
  assert.equal(configuredAllowedDir(env, () => "relative/home"), undefined, "relative home");
  assert.equal(
    configuredAllowedDir(env, () => {
      throw new Error("no home");
    }),
    undefined,
    "homedir() throws",
  );
  assert.equal(allowedDirIsExplicit(env), configuredAllowedDir(env) !== undefined);
  // With a usable home the same value expands (POSIX path shapes).
  if (process.platform !== "win32") assert.equal(configuredAllowedDir(env, () => "/home/u"), "/home/u/docs");
});

test("configuredAllowedDir: a real value is trimmed; a leading ~ or ~/ expands to the home folder and nothing else does", () => {
  const home = tempDir("tilde");
  try {
    assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "  /some/dir  " }), "/some/dir");
    // os.homedir() reads HOME on POSIX.
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      if (process.platform !== "win32") {
        assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "~" }), home);
        assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "~/docs" }), path.join(home, "docs"));
        assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "~/docs/sub" }), path.join(home, "docs", "sub"));
      }
    } finally {
      if (saved === undefined) delete process.env.HOME;
      else process.env.HOME = saved;
    }
    // No other expansion: `~user` and `$HOME` stay as written (and then fail as a folder that does not exist).
    assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "~other/docs" }), "~other/docs");
    assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "$HOME/docs" }), "$HOME/docs");
    assert.equal(configuredAllowedDir({ OMITLY_ALLOWED_DIR: "/a/~/b" }), "/a/~/b");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("mustRefuseForRoot: the filesystem root and home refuse unless chosen; any other folder is fine", () => {
  const home = tempDir("rule");
  const other = tempDir("rule-other");
  const fsRoot = path.parse(home).root;
  const saved = process.env.HOME;
  process.env.HOME = home;
  try {
    assert.equal(mustRefuseForRoot(fsRoot, false), true, "filesystem root, unset");
    assert.equal(mustRefuseForRoot(fsRoot, true), false, "filesystem root, explicit");
    assert.equal(mustRefuseForRoot(other, false), false, "an ordinary folder, unset");
    if (process.platform !== "win32") {
      assert.equal(mustRefuseForRoot(home, false), true, "home, unset");
      assert.equal(mustRefuseForRoot(home, true), false, "home, explicit (design 4.4)");
    }
    // Fail closed: with no resolvable home the filesystem-root check still applies.
    delete process.env.HOME;
    assert.equal(mustRefuseForRoot(fsRoot, false), true);
  } finally {
    if (saved === undefined) delete process.env.HOME;
    else process.env.HOME = saved;
    rmSync(home, { recursive: true, force: true });
    rmSync(other, { recursive: true, force: true });
  }
});

// --- the built server over stdio ---------------------------------------------------------------------------------

test("every tool the server lists is either path-free or in the guarded table", async () => {
  const { home } = await makeHome();
  const s = await session(home, home);
  try {
    const names = (await s.tools()).map((t: any) => t.name as string);
    assert.ok(names.length >= 18, `expected the full tool list, got ${names.join(",")}`);
    for (const t of await s.tools()) {
      const props = Object.keys(t.inputSchema?.properties ?? {});
      const hasPathLike = props.some((p) => PATHLIKE.test(p));
      if (PATH_FREE_TOOLS.has(t.name)) {
        assert.ok(!hasPathLike, `${t.name} is listed as path-free but takes ${props.join(",")}`);
      } else {
        assert.ok(PATH_TOOL_ARGS[t.name], `${t.name} is a new tool: add it to PATH_TOOL_ARGS (it is guarded by default) or, if it takes no path, to PATH_FREE_TOOLS`);
      }
    }
    assert.ok(names.includes("open_in_omitly"), "the MCP Apps tool is listed for a client that renders MCP Apps");
    for (const name of PATH_FREE_TOOLS) assert.ok(names.includes(name), `${name} is no longer a tool: drop it from PATH_FREE_TOOLS`);
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("cwd = HOME, no folder chosen: every path tool refuses before touching anything; path-free tools still work", async () => {
  const { home, deep } = await makeHome();
  const s = await session(home, home);
  try {
    const listed = new Set((await s.tools()).map((t: any) => t.name as string));
    for (const file of [deep, "top.pdf", path.join(home, "top.pdf")]) {
      for (const [name, args] of Object.entries(PATH_TOOL_ARGS)) {
        if (!listed.has(name)) continue;
        const r = await s.call(name, args(file));
        assert.equal(r.isError, true, `${name} (${file}) must refuse`);
        assert.equal(textOf(r), ALLOWED_DIR_NEEDED_TEXT, `${name} (${file})`);
        assert.equal(r.structuredContent, undefined, `${name} must not return a result`);
      }
    }
    assert.deepEqual(pdfsIn(home), [], "no output was written under home");
    // Path-free: neither is refused for the folder.
    for (const [name, args] of [["check_license", {}], ["get_proposal_status", { proposalId: "does-not-exist" }]] as const) {
      const r = await s.call(name, args);
      assert.notEqual(textOf(r), ALLOWED_DIR_NEEDED_TEXT, name);
      assert.ok(textOf(r).length > 0, `${name} answered`);
    }
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("cwd = the filesystem root, no folder chosen: every path tool refuses", { skip: process.platform === "win32" }, async () => {
  const { home } = await makeHome();
  const s = await session(path.parse(home).root, home);
  try {
    const listed = new Set((await s.tools()).map((t: any) => t.name as string));
    for (const [name, args] of Object.entries(PATH_TOOL_ARGS)) {
      if (!listed.has(name)) continue;
      const r = await s.call(name, args(path.join(home, "top.pdf")));
      assert.equal(r.isError, true, name);
      assert.equal(textOf(r), ALLOWED_DIR_NEEDED_TEXT, name);
    }
    assert.deepEqual(pdfsIn(path.parse(home).root), [], "nothing written at the filesystem root");
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("a blank value is 'unset', and so is the host's unsubstituted ${user_config.allowed_dir}: the server starts and the path tools refuse", async () => {
  const { home, deep } = await makeHome();
  for (const value of ["   ", "${user_config.allowed_dir}"]) {
    const s = await session(home, home, { OMITLY_ALLOWED_DIR: value });
    try {
      const listed = new Set((await s.tools()).map((t: any) => t.name as string));
      assert.ok(listed.size >= 18, `the server starts with ${JSON.stringify(value)}`);
      for (const [name, args] of Object.entries(PATH_TOOL_ARGS)) {
        if (!listed.has(name)) continue;
        const r = await s.call(name, args(deep));
        assert.equal(r.isError, true, `${name} ${JSON.stringify(value)}`);
        assert.equal(textOf(r), ALLOWED_DIR_NEEDED_TEXT, `${name} ${JSON.stringify(value)}`);
      }
      assert.match(textOf(await s.call("check_license")), /./, "check_license still answers");
    } finally {
      s.close();
    }
  }
  rmSync(home, { recursive: true, force: true });
});

test("a template value is treated as unset, not as the folder: from an ordinary working directory the default root applies", async () => {
  const { home } = await makeHome();
  const work = path.join(home, "work");
  mkdirSync(work);
  writeFileSync(path.join(work, "w.pdf"), await samplePdf());
  const s = await session(work, home, { OMITLY_ALLOWED_DIR: "${user_config.allowed_dir}" });
  try {
    const r = await s.call("find_sensitive_regions", { pdfPath: "w.pdf" });
    assert.equal(r.isError ?? false, false, textOf(r));
    // ...and it is still confined to that working directory.
    const out = await s.call("find_sensitive_regions", { pdfPath: "../top.pdf" });
    assert.equal(out.isError, true);
    assert.match(textOf(out), /outside the allowed directory/);
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("OMITLY_ALLOWED_DIR set explicitly: the same tools are not refused for the folder, even when it is home (design 4.4)", async () => {
  const { home, deep } = await makeHome();
  const s = await session(home, home, { OMITLY_ALLOWED_DIR: home });
  try {
    for (const name of READ_TOOLS) {
      const r = await s.call(name, PATH_TOOL_ARGS[name]!(deep));
      assert.equal(r.isError ?? false, false, `${name}: ${textOf(r)}`);
      assert.notEqual(textOf(r), ALLOWED_DIR_NEEDED_TEXT, name);
    }
    for (const [name, args] of Object.entries(PATH_TOOL_ARGS)) {
      if (name === "open_in_omitly") continue; // refuses for its own reason: no card was shown
      const r = await s.call(name, args(deep));
      assert.notEqual(textOf(r), ALLOWED_DIR_NEEDED_TEXT, name);
    }
    // An explicit folder that is not home: also fine, and still confining.
    const s2 = await session(home, home, { OMITLY_ALLOWED_DIR: path.join(home, "docs") });
    try {
      const ok = await s2.call("find_sensitive_regions", { pdfPath: "c.pdf" });
      assert.equal(ok.isError ?? false, false, textOf(ok));
      const out = await s2.call("find_sensitive_regions", { pdfPath: path.join(home, "top.pdf") });
      assert.equal(out.isError, true);
      assert.match(textOf(out), /outside the allowed directory/);
    } finally {
      s2.close();
    }
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test("OMITLY_ALLOWED_DIR=~/docs expands to the home folder's docs folder, and nothing outside it is readable", { skip: process.platform === "win32" }, async () => {
  const { home } = await makeHome();
  const elsewhere = tempDir("elsewhere");
  const s = await session(elsewhere, home, { OMITLY_ALLOWED_DIR: "~/docs" });
  try {
    const r = await s.call("find_sensitive_regions", { pdfPath: "c.pdf" });
    assert.equal(r.isError ?? false, false, textOf(r));
    const out = await s.call("find_sensitive_regions", { pdfPath: path.join(home, "top.pdf") });
    assert.equal(out.isError, true);
    assert.match(textOf(out), /outside the allowed directory/);
    assert.equal(existsSync(path.join(elsewhere, "docs")), false, "no literal '~' folder or cwd fallback");
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
    rmSync(elsewhere, { recursive: true, force: true });
  }
});

test("an ordinary working directory with no folder chosen still works (the default root is unchanged)", async () => {
  const { home } = await makeHome();
  const work = path.join(home, "work");
  mkdirSync(work);
  writeFileSync(path.join(work, "w.pdf"), await samplePdf());
  const s = await session(work, home);
  try {
    for (const name of READ_TOOLS) {
      const r = await s.call(name, PATH_TOOL_ARGS[name]!("w.pdf"));
      assert.equal(r.isError ?? false, false, `${name}: ${textOf(r)}`);
    }
    const info = await s.call("pdf_info", { pdfPath: "w.pdf" });
    assert.equal(info.isError ?? false, false, textOf(info));
  } finally {
    s.close();
    rmSync(home, { recursive: true, force: true });
  }
});

// --- the guard spans all of createServer ---------------------------------------------------------------------------

test("a tool registered by the skills catalog inside createServer is guarded too (fail closed beyond registerTools)", async () => {
  // `ROOT` is fixed when index.js loads, so load a fresh copy with the working directory and HOME set to a temp
  // home and no folder chosen: the state Claude Desktop starts the plugin in.
  const home = tempDir("skills-stub");
  writeFileSync(path.join(home, "top.pdf"), await samplePdf());
  const saved = { cwd: process.cwd(), home: process.env.HOME, profile: process.env.USERPROFILE, dir: process.env.OMITLY_ALLOWED_DIR, state: process.env.OMITLY_STATE_DIR, data: process.env.OMITLY_DATA_DIR };
  const restore = (k: string, v: string | undefined) => (v === undefined ? delete process.env[k] : (process.env[k] = v));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.OMITLY_STATE_DIR = path.join(home, ".omitly-state");
  process.env.OMITLY_DATA_DIR = path.join(home, ".omitly-data");
  delete process.env.OMITLY_ALLOWED_DIR;
  process.chdir(home);
  try {
    const mod = (await import(`./index.js?skills-stub=${Date.now()}`)) as typeof import("./index.js");
    let reads = 0;
    const stub = {
      attach(server: McpServer) {
        // A path tool a catalog (or a later change to createServer) might register, plus a path-free one.
        server.registerTool(
          "skill_stub_read",
          { description: "stub", inputSchema: z.object({ pdfPath: z.string() }) },
          async () => {
            reads += 1;
            return { content: [{ type: "text" as const, text: "READ" }] };
          },
        );
      },
    } as unknown as SkillCatalog;
    const server = mod.createServer({ skills: stub });
    const client = new Client({ name: "t", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const names = (await client.listTools()).tools.map((t) => t.name);
      assert.ok(names.includes("skill_stub_read"), "the stub tool is registered");
      const r = (await client.callTool({ name: "skill_stub_read", arguments: { pdfPath: "top.pdf" } })) as any;
      assert.equal(r.isError, true);
      assert.equal(textOf(r), ALLOWED_DIR_NEEDED_TEXT);
      assert.equal(reads, 0, "the handler never ran");
      // The page tools are wrapped once, not twice: their own refusal text is unchanged.
      const info = (await client.callTool({ name: "pdf_info", arguments: { pdfPath: "top.pdf" } })) as any;
      assert.equal(textOf(info), ALLOWED_DIR_NEEDED_TEXT);
    } finally {
      await client.close();
      await server.close();
    }
  } finally {
    process.chdir(saved.cwd);
    restore("HOME", saved.home);
    restore("USERPROFILE", saved.profile);
    restore("OMITLY_ALLOWED_DIR", saved.dir);
    restore("OMITLY_STATE_DIR", saved.state);
    restore("OMITLY_DATA_DIR", saved.data);
    rmSync(home, { recursive: true, force: true });
  }
});

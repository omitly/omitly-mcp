/**
 * Confinement + magic-byte tests for the MCPB bundle's server/paths.js
 * (omitly#393 — this file previously had no test coverage at all, unlike its
 * sibling ../../src/paths.test.ts). Hermetic — everything happens under a
 * mkdtemp root. Plain CommonJS + node:test, matching paths.js itself (no
 * build step for this bundle).
 */
"use strict";

const assert = require("node:assert/strict");
const { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } = require("node:fs");
const os = require("node:os");
const { tmpdir } = os;
const path = require("node:path");
const { test } = require("node:test");
const { confineInput, expandHome, homeRelative, isPdfMagic, readConfinedInput } = require("./paths.js");

function makeRoot() {
  // realpath because /tmp is a symlink on macOS — the module compares realpaths.
  return realpathSync(mkdtempSync(path.join(tmpdir(), "omitly-mcpb-paths-")));
}

test("input inside the root resolves; missing input is a clear error", () => {
  const root = makeRoot();
  writeFileSync(path.join(root, "doc.pdf"), "%PDF-1.7\n");
  assert.equal(confineInput(path.join(root, "doc.pdf"), root), path.join(root, "doc.pdf"));
  assert.equal(confineInput("doc.pdf", root), path.join(root, "doc.pdf"));
  assert.throws(() => confineInput(path.join(root, "absent.pdf"), root), /not found/);
});

test("input outside the root is refused", () => {
  const root = makeRoot();
  const outside = makeRoot();
  writeFileSync(path.join(outside, "secret.pdf"), "%PDF-1.7\n");
  assert.throws(() => confineInput(path.join(outside, "secret.pdf"), root), /outside the allowed/);
});

test("a symlink inside the root pointing outside it is refused", () => {
  const root = makeRoot();
  const outside = makeRoot();
  writeFileSync(path.join(outside, "secret.pdf"), "%PDF-1.7\n");
  symlinkSync(path.join(outside, "secret.pdf"), path.join(root, "innocent.pdf"));
  assert.throws(() => confineInput(path.join(root, "innocent.pdf"), root), /outside the allowed/);
});

test("isPdfMagic accepts a real PDF header and rejects non-PDF content", () => {
  assert.equal(isPdfMagic(Buffer.from("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")), true);
  assert.equal(isPdfMagic(Buffer.from("<html><body>not a pdf</body></html>")), false);
  assert.equal(isPdfMagic(Buffer.from("%PD")), false); // shorter than the magic itself
  assert.equal(isPdfMagic(Buffer.alloc(0)), false);
});

test("readConfinedInput refuses a non-PDF file even though it's in-root and under the size cap", () => {
  const root = makeRoot();
  writeFileSync(path.join(root, "not-a-pdf.txt"), "just some text, not a PDF at all");
  assert.throws(
    () => readConfinedInput(path.join(root, "not-a-pdf.txt"), root),
    /does not look like a PDF/,
  );
});

test("readConfinedInput accepts a real PDF header", () => {
  const root = makeRoot();
  writeFileSync(path.join(root, "real.pdf"), "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj");
  const bytes = readConfinedInput(path.join(root, "real.pdf"), root);
  assert.equal(bytes.subarray(0, 5).toString("ascii"), "%PDF-");
});

// ---------------------------------------------------------------------------
// omitly#2075: a leading `~` in a model-supplied path means the home folder.
// Rows refer to the table in docs/design/2075-tilde-in-tool-paths.md section 7. Every test uses real temporary
// folders; the home folder is a temporary one, passed to the code under test by replacing `os.homedir` for the
// duration of the call (the helper's default is read at call time), so no test depends on the machine's real home.
// ---------------------------------------------------------------------------

/** Windows without the symlink privilege cannot create links at all: those tests are skipped there. */
const canSymlink = (() => {
  const d = mkdtempSync(path.join(tmpdir(), "omitly-symlink-probe-"));
  try {
    symlinkSync(d, path.join(d, "l"));
    return true;
  } catch {
    return false;
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
})();

/** Run `body` with `os.homedir` answering `homedir` (a path, or a function). */
function withHome(homedir, body) {
  const original = os.homedir;
  os.homedir = typeof homedir === "function" ? homedir : () => homedir;
  try {
    return body();
  } finally {
    os.homedir = original;
  }
}

/** A real temporary home with a `Documents` folder, which is the allowed root of most rows. */
function makeHome() {
  const home = makeRoot();
  const root = path.join(home, "Documents");
  mkdirSync(root);
  return { home, root };
}

/** The message `fn` throws; fails the test if it does not throw. */
function messageOf(fn) {
  try {
    fn();
  } catch (e) {
    return e.message;
  }
  assert.fail("expected a throw");
}

/** The whole outside-the-folder refusal, as this module words it. */
const outsideMessage = (what, typed, root) =>
  `${what} "${typed}" is outside the allowed directory (${root}). ` +
  `Omitly only reads files in that folder: move the file into it, or change the extension's ` +
  `"Folder Omitly can scan" setting in Claude Desktop.`;

// ---------------------------------------------------------------------------
// omitly#2071: the refusal names the extension's Desktop setting, never the env
// var or an MCP config — the bundle has no MCP config the user edits.
// ---------------------------------------------------------------------------

test("2071: the outside-the-folder refusal names \"Folder Omitly can scan\", never OMITLY_ALLOWED_DIR or an MCP config", () => {
  const root = makeRoot();
  const outside = makeRoot();
  writeFileSync(path.join(outside, "secret.pdf"), "%PDF-1.7\n");
  const message = messageOf(() => confineInput(path.join(outside, "secret.pdf"), root));
  assert.ok(message.includes("outside the allowed directory"), `the first sentence is kept for its readers: ${message}`);
  assert.ok(message.includes('"Folder Omitly can scan"'), `the refusal names the extension setting: ${message}`);
  assert.ok(message.includes("Claude Desktop"), `it says where the setting is: ${message}`);
  assert.ok(!message.includes("OMITLY_ALLOWED_DIR"), `the env var must not reach the user: ${message}`);
  assert.ok(!message.includes("MCP config"), `no MCP config wording: ${message}`);
});

/** D3's whole message. */
const cannotExpand = (typed) =>
  `cannot expand "~" in "${typed}": the home folder could not be determined. Give the full path.`;

test("2075 row 1: ~/Documents/a.pdf is exactly the real path the full path gives", () => {
  const { home, root } = makeHome();
  writeFileSync(path.join(root, "a.pdf"), "%PDF-1.7\n");
  const full = confineInput(path.join(root, "a.pdf"), root);
  const viaHome = withHome(home, () => confineInput("~/Documents/a.pdf", root));
  assert.equal(viaHome, path.join(root, "a.pdf"));
  assert.equal(viaHome, full);
  // A bare `~/` form with a sub-folder works the same way.
  mkdirSync(path.join(root, "sub"));
  writeFileSync(path.join(root, "sub", "c.pdf"), "%PDF-1.7\n");
  assert.equal(withHome(home, () => confineInput("~/Documents/sub/c.pdf", root)), path.join(root, "sub", "c.pdf"));
});

test("2075 row 2: a missing file under ~ says not found, quoting the typed path", () => {
  const { home, root } = makeHome();
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~/Documents/absent.pdf", root)), "input file not found: ~/Documents/absent.pdf");
  });
});

test("2075 row 2b: no literal fallback when the home file is missing, even if the literal one exists (D4)", () => {
  const { home, root } = makeHome();
  mkdirSync(path.join(root, "~", "Documents"), { recursive: true });
  writeFileSync(path.join(root, "~", "Documents", "absent.pdf"), "%PDF-1.7\nliteral\n");
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~/Documents/absent.pdf", root)), "input file not found: ~/Documents/absent.pdf");
    assert.throws(() => readConfinedInput("~/Documents/absent.pdf", root), /^Error: input file not found: ~\/Documents\/absent\.pdf$/);
  });
});

test("2075 row 2c: when both exist, ~ reads the home file, not the literal one (D4)", () => {
  const { home, root } = makeHome();
  writeFileSync(path.join(root, "a.pdf"), "%PDF-1.7\nhome copy\n");
  mkdirSync(path.join(root, "~", "Documents"), { recursive: true });
  writeFileSync(path.join(root, "~", "Documents", "a.pdf"), "%PDF-1.7\nliteral copy\n");
  withHome(home, () => {
    assert.equal(confineInput("~/Documents/a.pdf", root), path.join(home, "Documents", "a.pdf"));
    // The bytes that are read are the home file's.
    assert.equal(readConfinedInput("~/Documents/a.pdf", root).toString("latin1"), "%PDF-1.7\nhome copy\n");
  });
});

test("2075 row 3 and 4: outside the folder is refused with the whole message, existing or not (no oracle)", () => {
  const { home, root } = makeHome();
  mkdirSync(path.join(home, "Downloads"));
  writeFileSync(path.join(home, "Downloads", "b.pdf"), "%PDF-1.7\n");
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~/Downloads/b.pdf", root)), outsideMessage("input path", "~/Downloads/b.pdf", root));
    assert.equal(messageOf(() => confineInput("~/Downloads/absent.pdf", root)), outsideMessage("input path", "~/Downloads/absent.pdf", root));
  });
});

test("2075 row 5 and 6: a literal ~ folder in the root is not read through ~, but is by ./~ (D4)", () => {
  const home = makeRoot(); // unrelated to the root
  const root = makeRoot();
  mkdirSync(path.join(root, "~", "Documents"), { recursive: true });
  writeFileSync(path.join(root, "~", "Documents", "lit.pdf"), "%PDF-1.7\n");
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~/Documents/lit.pdf", root)), outsideMessage("input path", "~/Documents/lit.pdf", root));
    assert.equal(confineInput("./~/Documents/lit.pdf", root), path.join(root, "~", "Documents", "lit.pdf"));
  });
});

test("2075 row 7: a link in the home Documents that points outside the root is refused, quoting the typed path", { skip: !canSymlink }, () => {
  const { home, root } = makeHome();
  const outside = makeRoot();
  writeFileSync(path.join(outside, "secret.pdf"), "%PDF-1.7\n");
  symlinkSync(path.join(outside, "secret.pdf"), path.join(root, "link.pdf"));
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~/Documents/link.pdf", root)), outsideMessage("input path", "~/Documents/link.pdf", root));
  });
});

test("2075 row 8: a home folder that is a symlink resolves to the exact real path (D2)", { skip: !canSymlink }, () => {
  const { home, root } = makeHome();
  writeFileSync(path.join(root, "a.pdf"), "%PDF-1.7\n");
  const linkParent = makeRoot();
  const homeLink = path.join(linkParent, "home-link");
  symlinkSync(home, homeLink);
  withHome(homeLink, () => {
    assert.equal(confineInput("~/Documents/a.pdf", root), path.join(root, "a.pdf"));
  });
  // Without D2 an absolute path typed through the link is refused as outside today; `~` must not inherit that.
  assert.throws(() => confineInput(path.join(homeLink, "Documents", "a.pdf"), root), /outside the allowed/);
});

test("2075 row 9: a home that cannot be determined is refused with D3's message, and the literal entries are never used", () => {
  const { root } = makeHome();
  mkdirSync(path.join(root, "~", "a"), { recursive: true });
  writeFileSync(path.join(root, "~", "a.pdf"), "%PDF-1.7\n");
  const homes = {
    throws: () => {
      throw new Error("no home");
    },
    empty: "",
    relative: "rel/home",
    "a folder that does not exist": path.join(makeRoot(), "no-such-home"),
    "not a string": () => undefined,
  };
  if (canSymlink) {
    const dangling = path.join(makeRoot(), "dangling-home");
    symlinkSync(path.join(makeRoot(), "gone"), dangling);
    homes["a dangling link"] = dangling;
  }
  for (const [name, homedir] of Object.entries(homes)) {
    withHome(homedir, () => {
      assert.equal(messageOf(() => confineInput("~/a.pdf", root)), cannotExpand("~/a.pdf"), name);
      assert.equal(messageOf(() => readConfinedInput("~/a.pdf", root)), cannotExpand("~/a.pdf"), name);
      assert.equal(messageOf(() => confineInput("~", root)), cannotExpand("~"), name);
    });
  }
  // expandHome itself, with the homedir passed as the parameter.
  assert.equal(messageOf(() => expandHome("~/x", () => "")), cannotExpand("~/x"));
});

test("2075 row 10: ~name, a~ and $HOME are not expanded; a backslash name is literal off Windows", () => {
  const { home, root } = makeHome();
  const names = ["~name", "a~", "$HOME"];
  for (const n of names) {
    mkdirSync(path.join(root, n));
    writeFileSync(path.join(root, n, n === "a~" ? "b.pdf" : "a.pdf"), "%PDF-1.7\n");
  }
  let asked = 0;
  withHome(() => {
    asked += 1;
    return home;
  }, () => {
    assert.equal(confineInput("~name/a.pdf", root), path.join(root, "~name", "a.pdf"));
    assert.equal(confineInput("a~/b.pdf", root), path.join(root, "a~", "b.pdf"));
    assert.equal(confineInput("$HOME/a.pdf", root), path.join(root, "$HOME", "a.pdf"));
    assert.equal(messageOf(() => confineInput("~name/absent.pdf", root)), "input file not found: ~name/absent.pdf");
    if (process.platform !== "win32") {
      writeFileSync(path.join(root, "~\\a.pdf"), "%PDF-1.7\n");
      assert.equal(confineInput("~\\a.pdf", root), path.join(root, "~\\a.pdf"));
    }
  });
  assert.equal(asked, 0, "the home folder is not even asked for when the path has no leading ~");
});

test("2075 row 10b: homeRelative reads ~, ~/a and (on win32 only) ~\\a as home-relative", () => {
  for (const platform of ["win32", "darwin", "linux"]) {
    assert.equal(homeRelative("~", platform), "", platform);
    assert.equal(homeRelative("~/a", platform), "/a", platform);
    assert.equal(homeRelative("~name", platform), null, platform);
    assert.equal(homeRelative("~name/a", platform), null, platform);
    assert.equal(homeRelative("a~", platform), null, platform);
    assert.equal(homeRelative("a/~/b", platform), null, platform);
    assert.equal(homeRelative("$HOME/a", platform), null, platform);
    assert.equal(homeRelative("%USERPROFILE%/a", platform), null, platform);
    assert.equal(homeRelative("", platform), null, platform);
  }
  assert.equal(homeRelative("~\\a", "win32"), "\\a");
  assert.equal(homeRelative("~\\a", "darwin"), null);
  assert.equal(homeRelative("~\\a", "linux"), null);
  // expandHome leaves a non-home path exactly as it was, and never asks for the home folder.
  assert.equal(expandHome("~\\a", () => assert.fail("asked for home"), "linux"), "~\\a");
  assert.equal(expandHome("plain/a.pdf", () => assert.fail("asked for home")), "plain/a.pdf");
  // With a real home passed as the parameter, ~ and ~/x join onto its real path.
  const home = makeRoot();
  assert.equal(expandHome("~", () => home), home);
  assert.equal(expandHome("~/x/y.pdf", () => home), path.join(home, "x", "y.pdf"));
});

test("2075 row 11: a bare ~ against each root", () => {
  // (a) the root does not contain home.
  const { home } = makeHome();
  const elsewhere = makeRoot();
  withHome(home, () => {
    assert.equal(messageOf(() => confineInput("~", elsewhere)), outsideMessage("input path", "~", elsewhere));
    // (b) the root IS home: the root itself is never an input.
    assert.equal(messageOf(() => confineInput("~", home)), outsideMessage("input path", "~", home));
  });
  // (c) the root contains home: ~ is a folder inside the root, returned as a full path to it would be today.
  const outer = makeRoot();
  const innerHome = path.join(outer, "users", "a");
  mkdirSync(innerHome, { recursive: true });
  withHome(innerHome, () => {
    assert.equal(confineInput("~", outer), innerHome);
    assert.equal(confineInput(innerHome, outer), innerHome);
    // ...and the tool then fails to read it as a file.
    assert.throws(() => readConfinedInput("~", outer), /EISDIR|illegal operation on a directory/);
  });
});

test("2075 row 12e: the not-a-PDF message quotes the typed path", () => {
  const { home, root } = makeHome();
  writeFileSync(path.join(root, "notes.pdf"), "just text");
  withHome(home, () => {
    assert.equal(
      messageOf(() => readConfinedInput("~/Documents/notes.pdf", root)),
      "file does not look like a PDF (missing %PDF- header): ~/Documents/notes.pdf",
    );
  });
});

/**
 * Filesystem confinement for the MCP surface (threat-model prerequisite).
 *
 * Every path in a tool call comes from the MODEL, so an uncontained server is
 * an arbitrary-read/-write primitive for whatever the model was talked into.
 * All reads and writes are confined to one allowed root:
 *
 *   OMITLY_ALLOWED_DIR  — explicit root (recommended in the MCP config)
 *   otherwise           — the directory the server was started in, but never when that is the
 *                         home folder or the filesystem root: every path tool then refuses
 *                         (`mustRefuseForRoot`, omitly#2055). An explicit value is honoured even if it
 *                         is home. An unsubstituted `${...}` template counts as unset.
 *
 * Checks resolve symlinks (realpath) before comparing, so a link inside the
 * root that points outside it is rejected; an output path that IS a symlink is
 * refused outright (only its parent can be realpath'd, so following it would
 * escape — #661); and outputs must not clobber existing names, dangling
 * symlinks included — the model is told to pick a fresh name instead. These are
 * guardrails against confused-deputy mistakes, not a sandbox for a hostile
 * local user (they own the machine; see docs/THREAT-MODEL.md).
 *
 * A model-supplied path that is exactly `~`, or starts with `~/` (on Windows also `~\`), means the user's
 * home folder (omitly#2075): `expandHome` replaces that leading `~` first in `confineInput`, `confineOutput`
 * and `confineDir`, so the result goes through exactly the checks a full path does. `~name`, `$HOME` and other
 * variables are not expanded. There is no literal fallback: `~/x.pdf` never reads `<root>/~/x.pdf`. If the
 * home folder cannot be determined the call is refused. Messages quote the path as the model typed it.
 * (The OMITLY_ALLOWED_DIR setting has its own, separate rule: `configuredAllowedDir`.)
 */
import { lstatSync, realpathSync, statSync, type Stats } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { messageFor } from "./pdf-edit/refusals.js";

/** Is there a directory ENTRY at `p`? Deliberately `lstat`, not `existsSync`:
 *  `existsSync` follows symlinks, so a DANGLING link (a name that is very much
 *  taken, pointing at a target that does not exist yet) reports as absent.
 *  `lstat` describes the link itself, so an occupied name is seen as occupied
 *  whether or not its target resolves (#661). */
function entryExists(p: string): boolean {
  return lstatSync(p, { throwIfNoEntry: false }) !== undefined;
}

/** Is `p` itself a symlink? `lstat`, so the link is described rather than
 *  followed — true for a dangling link too. */
function isSymlink(p: string): boolean {
  return lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink() === true;
}

/**
 * OMITLY_ALLOWED_DIR as the operator meant it, or undefined when no folder was configured.
 *
 *  - Empty or whitespace-only: unset.
 *  - A value that is, as a whole, one unsubstituted `${...}` template: unset. A host that does not support
 *    the plugin's `userConfig` passes `${user_config.allowed_dir}` through literally; treating it as a
 *    folder name would crash the server at startup, and treating it as "explicit" would switch the
 *    home/root guard off. A path that merely CONTAINS `${` (`/srv/${archive}/pdfs`) is a real value:
 *    it stays explicit and, if it does not exist, fails at startup as any missing folder does.
 *  - A leading `~` or `~/` is expanded to the home folder. Nothing else is: no `$VAR`, no `~user`. If the
 *    home folder cannot be determined (`homedir` throws, or returns an empty or relative path) the value is
 *    unset, never "explicit": joining an empty home would yield `.`, an explicit root of the working
 *    directory that switches the home/root guard off.
 */
export function configuredAllowedDir(
  env: NodeJS.ProcessEnv = process.env,
  homedir: () => string = os.homedir,
): string | undefined {
  const raw = env.OMITLY_ALLOWED_DIR?.trim();
  if (!raw || WHOLE_TEMPLATE.test(raw)) return undefined;
  if (raw === "~" || raw.startsWith("~/") || raw.startsWith("~\\")) {
    let home: string;
    try {
      home = homedir();
    } catch {
      return undefined;
    }
    if (typeof home !== "string" || home === "" || !path.isAbsolute(home)) return undefined;
    return path.join(home, raw.slice(1));
  }
  return raw;
}

/** The whole (trimmed) value is exactly one `${...}` placeholder. */
const WHOLE_TEMPLATE = /^\$\{[^}]*\}$/;

/** Did the operator choose the folder (see `configuredAllowedDir`)? Design 4.4: only then is the home folder allowed as the root. */
export function allowedDirIsExplicit(env: NodeJS.ProcessEnv = process.env): boolean {
  return configuredAllowedDir(env) !== undefined;
}

/** The confinement root, resolved once at startup. */
export function allowedRoot(): string {
  const root = configuredAllowedDir() || process.cwd();
  try {
    return realpathSync(root);
  } catch {
    throw new Error(
      `OMITLY_ALLOWED_DIR does not exist or is unreadable: ${root}. ` +
        `Point it at the directory the agent may read/write PDFs in. ` +
        `With the Omitly plugin, choose the folder in the plugin's settings ` +
        `(in Claude Code: /plugin, then Installed, then Omitly, then Configure options).`,
    );
  }
}

/**
 * The default-root rule (design 4.4), shared by every tool that takes a model-supplied path. When
 * OMITLY_ALLOWED_DIR is unset (or empty after trimming) the root is the working directory; if that is the
 * filesystem root or the user's home, the tools refuse rather than be handed everything. Claude Desktop
 * starts a plugin's server with exactly such a working directory.
 * `home` must already be a real path. `platform` is an argument so the comparison is unit-tested for
 * win32, darwin and linux.
 */
export function rootNeedsExplicitDir(
  root: string,
  explicit: boolean,
  home: string | undefined,
  platform: string = process.platform,
  sameDir: (a: string, b: string) => boolean = statSameDir,
): boolean {
  if (explicit) return false;
  // `home` is undefined when it cannot be determined (no HOME and no passwd entry): then only the
  // filesystem-root check applies.
  const pathLib = platform === "win32" ? path.win32 : path.posix;
  return sameDir(root, pathLib.parse(root).root) || (home !== undefined && sameDir(root, home));
}

/**
 * Are `a` and `b` the same FOLDER? By file identity (device and inode, as bigints, which also works on
 * Windows), not by name: a name comparison is wrong in both directions (`A` and `a` are two folders on a
 * case-sensitive APFS volume, one folder on the default). Only if either path cannot be stat'ed does it fall
 * back to comparing names, folded where the platform's default filesystem ignores case.
 */
export function statSameDir(a: string, b: string, platform: string = process.platform): boolean {
  try {
    const x = statSync(a, { bigint: true });
    const y = statSync(b, { bigint: true });
    if (x.ino !== 0n || y.ino !== 0n) return x.dev === y.dev && x.ino === y.ino;
  } catch {
    /* fall through to names */
  }
  return foldedSameDir(platform)(a, b);
}

/** Name comparison: resolved, no trailing separator, case-folded on Windows and macOS (the default filesystems), exact on Linux. */
export function foldedSameDir(platform: string): (a: string, b: string) => boolean {
  const fold = (p: string) => {
    const resolved = platform === "win32" ? path.win32.resolve(p) : path.posix.resolve(p);
    return platform === "win32" || platform === "darwin" ? resolved.toLowerCase() : resolved;
  };
  return (a, b) => fold(a) === fold(b);
}

/**
 * Must a path tool refuse because no folder was chosen and the default root is the home folder or the
 * filesystem root? Evaluated per call, before any model-supplied path is looked at. Fails closed: if the
 * home folder cannot be resolved the filesystem-root check still applies.
 */
export function mustRefuseForRoot(root: string, explicit: boolean): boolean {
  // An explicit root never needs the home folder, so do not even ask for it.
  let home: string | undefined;
  if (!explicit) {
    try {
      home = os.homedir();
      home = realpathSync(home);
    } catch {
      /* homedir() throws with no HOME and no passwd entry; an unresolvable path is kept as is */
    }
  }
  return rootNeedsExplicitDir(root, explicit, home);
}

/** The one refusal text for "no folder chosen" (also the page tools' `allowed_dir_needed`). */
export const ALLOWED_DIR_NEEDED_TEXT: string = messageFor("allowed_dir_needed");

function within(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  if (rel === "" || path.isAbsolute(rel)) return false;
  // Must check the whole leading segment (".." or "../..."), not just a
  // `startsWith("..")` prefix — that also matches a perfectly legitimate
  // in-root descendant whose name happens to start with two dots, e.g.
  // `<root>/..draft.pdf` (relative "..draft.pdf" starts with ".." but is a
  // single in-root path segment, not an escape).
  return rel !== ".." && !rel.startsWith(".." + path.sep);
}

/** The part of `p` after a leading home marker, or null when `p` has none. */
export function homeRelative(p: string, platform: string = process.platform): string | null {
  if (p === "~") return "";
  if (p.startsWith("~/")) return p.slice(1);
  if (platform === "win32" && p.startsWith("~\\")) return p.slice(1);
  return null;
}

/** `p` with a leading home marker replaced by the user's home folder (resolved through symlinks, like
 *  the allowed root). Throws, and never falls back to the literal reading, when home cannot be determined. */
export function expandHome(
  p: string,
  homedir: () => string = os.homedir,
  platform: string = process.platform,
): string {
  const rest = homeRelative(p, platform);
  if (rest === null) return p;
  let home: string;
  try {
    home = homedir();
    if (typeof home !== "string" || home === "" || !path.isAbsolute(home)) throw new Error("unusable");
    home = realpathSync(home);
  } catch {
    throw new Error(
      `cannot expand "~" in "${p}": the home folder could not be determined. Give the full path.`,
    );
  }
  return path.join(home, rest);
}

function refusal(what: string, p: string, root: string): Error {
  return new Error(
    `${what} "${p}" is outside the allowed directory (${root}). ` +
      `This server only touches files under that directory. ` +
      `To change it with the Omitly plugin, choose the folder in the plugin's settings ` +
      `(in Claude Code: /plugin, then Installed, then Omitly, then Configure options). ` +
      `Otherwise, set OMITLY_ALLOWED_DIR in the MCP config.`,
  );
}

/** Validate a model-supplied INPUT path: must exist inside the root (after
 *  symlink resolution). Returns the resolved real path to hand to the engine. */
export function confineInput(p: string, root: string): string {
  // Check containment on the RAW resolved path first, before ever touching
  // the filesystem via realpathSync — otherwise an existing out-of-root path
  // (e.g. /etc/shadow) reaches realpathSync successfully and gets a distinct
  // "outside the allowed directory" refusal, while a non-existent out-of-root
  // path gets "not found": the difference is a filesystem-existence oracle
  // for arbitrary paths outside the root. Refusing here, before any lookup,
  // means both cases short-circuit identically for anything outside root.
  // omitly#2075: a leading `~` means the home folder; expand it first. `p` stays the typed string for messages.
  const resolved = path.resolve(root, expandHome(p));
  if (!within(root, resolved)) throw refusal("input path", p, root);
  let real: string;
  try {
    real = realpathSync(resolved);
  } catch {
    throw new Error(`input file not found: ${p}`);
  }
  // The raw path was in-root, but it may be a symlink that escapes root —
  // re-check after resolution (this is the confused-deputy case the module
  // doc describes: "a link inside the root that points outside it").
  if (!within(root, real)) throw refusal("input path", p, root);
  return real;
}

/** Validate a model-supplied output FOLDER (omitly#1841 `split_pdf`): an existing
 *  directory that is the allowed root itself or inside it, after symlink
 *  resolution. `confineInput` cannot be used: `within()` treats the root as
 *  outside, so it refuses the root, and its "input file not found" is the wrong
 *  words for a folder. Containment of the RAW path is checked first, before the
 *  filesystem is touched, so a path outside the root gets the same answer whether
 *  or not it exists (no existence oracle). Returns the resolved real path. */
export function confineDir(p: string, root: string): string {
  const resolved = path.resolve(root, expandHome(p));
  if (resolved !== root && !within(root, resolved)) throw refusal("output folder", p, root);
  let real: string;
  try {
    real = realpathSync(resolved);
  } catch {
    throw new Error("That output folder does not exist.");
  }
  // A link inside the root can point outside it.
  if (real !== root && !within(root, real)) throw refusal("output folder", p, root);
  let isDir = false;
  try {
    isDir = statSync(real).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) throw new Error("That output folder does not exist.");
  return real;
}

/** Validate a model-supplied OUTPUT path: its parent must exist inside the
 *  root, and neither the file nor its `.audit.json` sidecar may already exist
 *  (never silently overwrite — ask the model to pick a fresh name). Returns
 *  the resolved path to hand to the engine. */
export function confineOutput(p: string, root: string): string {
  const resolved = path.resolve(root, expandHome(p));
  // Containment of the RAW resolved path first, before the filesystem is touched
  // (as confineInput / confineDir do): otherwise "outside the allowed directory"
  // vs "output directory not found" tells the caller which folders exist anywhere
  // on the machine (#1851). The realpath checks below still catch a link inside
  // the root that points out of it.
  if (!within(root, resolved)) throw refusal("output path", p, root);
  let parent: string;
  try {
    parent = realpathSync(path.dirname(resolved));
  } catch {
    throw new Error(`output directory not found: ${path.dirname(p)}`);
  }
  const real = path.join(parent, path.basename(resolved));
  if (!within(root, real)) throw refusal("output path", p, root);
  // The parent is confirmed in-root, but the FINAL COMPONENT may itself be a
  // symlink that escapes it — and only the parent went through realpathSync.
  // A write through the returned path follows that link, so the escape has to
  // be refused here rather than left to the no-clobber check below: that check
  // used to be `existsSync`, which follows links and therefore reports a
  // DANGLING one as absent, seeing neither the escape nor the taken name. The
  // result was an in-root path that wrote outside the root (#661).
  //
  // Any symlink is refused, not just an escaping one: an output target is
  // supposed to be a fresh name the model picked, resolving a link to decide
  // re-opens the same follow-the-link question one level down, and the model
  // can always pick another name.
  if (isSymlink(real)) {
    throw new Error(
      `refusing to write through a symlink: ${real}. Choose a new output name.`,
    );
  }
  for (const candidate of [real, `${real}.audit.json`]) {
    if (entryExists(candidate)) {
      throw new Error(
        `refusing to overwrite existing file: ${candidate}. Choose a new output name.`,
      );
    }
  }
  return real;
}

/** The `<pdf>.audit.json` sidecar the engine will read for `verify`, as seen
 *  at the moment it was confined (#1563). */
export interface SidecarClaim {
  /** The sidecar path, exactly as the engine will derive and open it. */
  path: string;
  dev: number;
  ino: number;
  size: number;
  mtimeMs: number;
}

function sidecarRefusal(sidecar: string, why: string): Error {
  // Deliberately says nothing about where a link points or whether its target
  // exists: that would turn the refusal into a probe of paths outside the root.
  return new Error(
    `refusing to verify against ${sidecar}: ${why}. The audit sidecar must be the ` +
      `regular file the redaction wrote next to this PDF; remove the link or copy the ` +
      `real sidecar into place.`,
  );
}

function claimOf(sidecar: string, st: Stats): SidecarClaim {
  return { path: sidecar, dev: st.dev, ino: st.ino, size: st.size, mtimeMs: st.mtimeMs };
}

/** Validate the DERIVED `<pdf>.audit.json` sidecar before the engine reads it.
 *
 *  `confineInput` vets the PDF, but the engine builds the sidecar path itself
 *  (`format!("{pdf}.audit.json")`) and reads it with `fs::read`, which follows
 *  symlinks — so a link planted at that name read a file outside the root and
 *  echoed its reason codes (#1563). `confinedPdf` MUST be `confineInput`'s
 *  return value, so the sidecar sits in the same realpath'd in-root directory
 *  and only its final component can differ.
 *
 *  Returns null when there is no entry at all (the caller falls back to the
 *  general re-scan, as before). Returns a claim for a regular file. Refuses
 *  EVERY other entry, not just a link that leaves the root:
 *   - A symlink — outside the root, inside it, or dangling. The engine writes a
 *     sidecar with an atomic rename, so a genuine one is never a link; and
 *     `confineOutput` already refuses a link at this exact name. An in-root link
 *     would point verification at some OTHER document's record while claiming
 *     to check this one. `confineInput` accepts an in-root PDF link because
 *     the PDF is the thing the caller named; the sidecar is a derived record
 *     whose whole meaning is its name. We also cannot hand the engine a
 *     resolved sidecar path (it takes only the PDF), so "resolve it and allow
 *     it" would vet one path and read another.
 *   - A directory, FIFO or device, which can only hang or confuse the read. */
export function confineSidecar(confinedPdf: string, root: string): SidecarClaim | null {
  const sidecar = `${confinedPdf}.audit.json`;
  if (!within(root, sidecar)) throw refusal("audit sidecar", sidecar, root);
  const st = lstatSync(sidecar, { throwIfNoEntry: false });
  if (st === undefined) return null;
  if (st.isSymbolicLink()) throw sidecarRefusal(sidecar, "it is a symbolic link");
  if (!st.isFile()) throw sidecarRefusal(sidecar, "it is not a regular file");
  return claimOf(sidecar, st);
}

/** Re-check the sidecar AFTER the engine has run, before anything it returned
 *  is used. The engine opens the path itself, so between `confineSidecar` and
 *  its read the entry could be swapped for a link. If it was (or is still) not
 *  the same regular file we vetted, the result is discarded unread. This does
 *  not close the window — a swap that is put back before this runs is not seen;
 *  only an `O_NOFOLLOW` open inside the engine does (#1563). */
export function assertSidecarUnchanged(claim: SidecarClaim): void {
  const st = lstatSync(claim.path, { throwIfNoEntry: false });
  if (
    st === undefined ||
    !st.isFile() ||
    st.dev !== claim.dev ||
    st.ino !== claim.ino ||
    st.size !== claim.size ||
    st.mtimeMs !== claim.mtimeMs
  ) {
    throw sidecarRefusal(claim.path, "it changed while the engine was reading it");
  }
}

# Omitly plugin for Claude Code

Free on-device PDF tools for Claude: find sensitive content in a PDF, check whether a
redacted PDF still exposes sensitive text, and merge, split, extract and edit pages. The
PDF is not uploaded; what a tool returns goes to your Claude conversation. Findings come with
masked previews. Text read from a PDF has recognised identifiers masked by default, but other
text, such as a name, comes through as written, and Claude can ask for the text unmasked.

Licence: the Omitly End User Licence Agreement, https://omitly.app/eula. Installing or using this package accepts it.

## What you get

- Two skills. `omitly-redaction`: how Claude checks a PDF for sensitive content that is
  still exposed or recoverable, and how it reports the result.
- `omitly-pre-send`: the last step before a PDF leaves. When you are about to send, serve,
  produce, file or share PDFs, Claude checks each one on this machine, reports what the
  check finds, and stops so you decide. The skill tells Claude to stop and ask before
  anything leaves; it is instructions to Claude, not a block.
- One command, `/omitly:check <path/to/file.pdf>`.
- The local MCP server (`omitly-mcp`, run via `npx`), registered as `omitly`. Besides the
  check tools it has the page tools: `pdf_info`, `merge_pdfs`, `split_pdf`, `extract_pages`
  and `edit_pages`. They write a new file and leave the original as it is.

## Install

Omitly is listed in [Claude's plugin directory](https://claude.ai/customize/plugins/id/33be1010-29b1-4ec7-96bb-ed3cceb1867f%40anthropic-plugin-directory?via=directory). In Claude Desktop or Cowork, open **Plugins** (or **Customize**, then **Plugins**), select Omitly, then **Add**.

In the Claude desktop app's chat and Cowork, the plugin adds the skills but not the
tools. Install Omitly's Desktop extension as well:
https://omitly.app/mcp/?via=mcp#claude-desktop

For Claude Code, run this in a terminal:

```
claude plugin install omitly@anthropic-plugin-directory --config allowed_dir="~/PDFs"
```

Change `~/PDFs` to the folder your PDFs are in, not your home folder. The folder must already exist. Omitly only reads and writes inside it, so until one is set the skills load but the tools do not. To set or change it inside a Claude Code session, run `/plugin configure omitly@anthropic-plugin-directory`.

If you installed `omitly@omitly` before, remove that copy with `claude plugin uninstall omitly@omitly`.

## Try it

Put your PDFs in the folder you chose for Omitly, then ask Claude in your own words. For example:

- **Check a redacted PDF:** "Check redacted-letter.pdf before I send it. Is anything still
  readable under the black boxes?"
- **Find sensitive details:** "Find the sensitive details in statement.pdf and list them by
  page."
- **Put pages together:** "Merge cover.pdf and report.pdf into pack.pdf, then tell me how many
  pages it has."

## What loads where

The skills load everywhere the plugin is installed. The plugin's local MCP server
runs in Claude Code: the terminal, the IDE extensions and the desktop app's Code tab.
It does not run in the desktop app's chat or Cowork, where Omitly's Desktop extension
provides the four check tools, or in claude.ai chat.

## Limits

The `omitly-pre-send` skill was tested on Claude Opus 5.5 in Claude Code. Smaller models such as Haiku do not follow it reliably yet.

The free check has no usage limit; its results carry a sentence saying it removes nothing and is not a removal certificate. Scanned (image-only)
pages are desktop-only: these tools have no OCR path, do not read
them, and never report one as fully scanned (`scanComplete` is false and the
text leads with INCOMPLETE SCAN; `redact` returns `needs_review`/`review_required`) — the
desktop app can OCR them. The check tools check files; they do not remove anything.

Made by Omitly: https://omitly.app

`skills/omitly-redaction/SKILL.md` mirrors `skill/SKILL.md` in the `omitly-mcp` package; `skills/omitly-pre-send/` is in this plugin only.

# Omitly plugin for Claude Code

Free on-device PDF tools for Claude: find sensitive content in a PDF, check whether a
redacted PDF still exposes sensitive text, and merge, split, extract and edit pages. The
PDF is not uploaded; the findings (masked previews, never raw values) go to your Claude
conversation.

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

```
claude plugin marketplace add omitly/omitly-mcp
claude plugin install omitly@omitly
```

Or inside a session: `/plugin marketplace add omitly/omitly-mcp`.

## What loads where

The skills load everywhere the plugin is installed. The local MCP server runs in
Claude Code and Cowork, not in claude.ai chat.

## Limits

The `omitly-pre-send` skill was tested on Claude Opus 5.5 in Claude Code. Smaller models such as Haiku do not follow it reliably yet.

The free check has no usage limit; its results carry a sentence saying it removes nothing and is not a removal certificate. Scanned (image-only)
pages are desktop-only: these tools have no OCR path, do not read
them, and never report one as fully scanned (`scanComplete` is false and the
text leads with INCOMPLETE SCAN; `redact` returns `needs_review`/`review_required`) — the
desktop app can OCR them. The check tools check files; they do not remove anything.

Made by Omitly: https://omitly.app

`skills/omitly-redaction/SKILL.md` mirrors `skill/SKILL.md` in the `omitly-mcp` package; `skills/omitly-pre-send/` is in this plugin only.

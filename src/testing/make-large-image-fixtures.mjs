#!/usr/bin/env node
/**
 * omitly#2057 step 2 (docs/strategy note v0.3 §3.2, §8, Appendix A; contract C6b): generates the large-image fixtures in
 * `omitly-mcp/tests/fixtures/large-image-2057/`. Every file is one A4 page (595 x 842 pt) of ordinary prose (no digits, no identifier;
 * well over the 100 characters that keep a page out of `raster_only_pages`) with image boxes at the Appendix A coordinates. The prose
 * is the same everywhere, so a fixture differs from another only in the geometry of its images. The picture is one 64 x 32 px grey PNG
 * built here with `node:zlib` (no identifier is drawn: the check measures geometry, never pixels); fixture O draws a 1654 x 2339 px
 * grey PNG (an A4 scan at 200 dpi, flat, so it deflates to a few KiB) at 100 x 141 pt, the case issue #2089 is about.
 *
 * Deterministic for a given pdf-lib (fixed dates, no object streams, a fixed producer). Re-running it rewrites the same bytes.
 *
 *   node omitly-mcp/src/testing/make-large-image-fixtures.mjs
 */
import { mkdirSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";
import { PDFDict, PDFDocument, PDFName, PDFOperator, StandardFonts, TextRenderingMode, beginText, endText, setFontAndSize, setTextMatrix, setTextRenderingMode, showText } from "pdf-lib";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "..", "..", "tests", "fixtures", "large-image-2057");
const W = 595;
const H = 842;

// ---- a grey PNG, built by hand (signature, IHDR, one IDAT, IEND; filter 0 on every row) ---------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
function greyPng(width, height, shade) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // colour type: greyscale
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(width, shade)]);
  const raw = Buffer.concat(Array.from({ length: height }, () => row));
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}
const SMALL_PNG = greyPng(64, 32, 0xc8);
const SCAN_PNG = greyPng(1654, 2339, 0xf0);

// ---- the page --------------------------------------------------------------------------------------------------------------------------------

const SENTENCE =
  "This letter sets out the terms of the arrangement between the parties and the schedule that follows. Each clause is to be read with the " +
  "definitions in the annexure and nothing here varies an earlier agreement.";
/** Greedy 95-character lines of the sentence repeated, from the top margin: 16 lines, about 1,500 characters. */
function proseLines(count = 16, width = 95) {
  const words = Array.from({ length: 12 }, () => SENTENCE).join(" ").split(" ");
  const lines = [];
  let cur = "";
  for (const w of words) {
    if ((cur ? cur.length + 1 : 0) + w.length > width) {
      lines.push(cur);
      cur = w;
      if (lines.length === count) break;
    } else cur = cur ? `${cur} ${w}` : w;
  }
  return lines.slice(0, count);
}

/**
 * `images`: [x, y, w, h, which?] in PDF user space (origin at the bottom left), drawn in order. `ocrLayer`: the page text is invisible
 * (`3 Tr`) and drawn after the images, as a searchable scan's is; `"omitly"` wraps it in `/OmitlyOCR <<>> BDC ... EMC` (S2).
 */
async function build({ images = [], big = false, ocrLayer = null }) {
  const doc = await PDFDocument.create({ updateMetadata: false });
  doc.setProducer("omitly-fixture");
  doc.setCreator("omitly-fixture");
  doc.setTitle("Letter");
  doc.setCreationDate(new Date(Date.UTC(2026, 0, 1)));
  doc.setModificationDate(new Date(Date.UTC(2026, 0, 1)));
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const img = images.length ? await doc.embedPng(big ? SCAN_PNG : SMALL_PNG) : null;
  const page = doc.addPage([W, H]);
  for (const [x, y, w, h] of images) page.drawImage(img, { x, y, width: w, height: h });
  const lines = proseLines();
  if (ocrLayer) {
    // Invisible text by hand: `drawText` wraps its text in q ... Q, which would drop the `3 Tr` again.
    page.setFont(font);
    const [, key] = page.getFont();
    if (ocrLayer === "omitly") page.pushOperators(PDFOperator.of("BDC", [PDFName.of("OmitlyOCR"), PDFDict.withContext(doc.context)]));
    page.pushOperators(beginText(), setFontAndSize(key, 10), setTextRenderingMode(TextRenderingMode.Invisible));
    lines.forEach((l, i) => page.pushOperators(setTextMatrix(1, 0, 0, 1, 72, H - 72 - i * 12), showText(font.encodeText(l))));
    page.pushOperators(endText());
    if (ocrLayer === "omitly") page.pushOperators(PDFOperator.of("EMC"));
  } else {
    lines.forEach((l, i) => page.drawText(l, { x: 72, y: H - 72 - i * 12, size: 10, font }));
  }
  return doc.save({ useObjectStreams: false });
}

/** Strips of w x h, `count` of them upward from (x, y) with `gap` pt between them. */
const strips = (x, y, w, h, count, gap) => Array.from({ length: count }, (_, i) => [x, y + i * (h + gap), w, h]);

/** [file, what, options]: the Appendix A coordinates (H = 842). */
export const FIXTURES = [
  ["E-pasted-300x129", { images: [[72, H - 520, 300, 129]] }],
  ["F-pasted-200x86", { images: [[72, H - 520, 200, 86]] }],
  ["G1-logo-180x60", { images: [[72, H - 90, 180, 60]] }],
  ["G2-banner-595x100", { images: [[0, H - 100, 595, 100]] }],
  ["G3-banner-595x70", { images: [[0, H - 70, 595, 70]] }],
  ["H-signature-150x50", { images: [[72, 90, 150, 50]] }],
  ["J-screenshot-451x300", { images: [[72, H - 560, 451, 300]] }],
  ["L-id-120x40", { images: [[72, H - 520, 120, 40]] }],
  ["M3-strips-3pt-gutter", { images: strips(72, 150, 451, 25, 12, 3) }],
  ["M30-strips-30pt-gutter", { images: strips(72, 60, 451, 25, 11, 30) }],
  ["N-logo-plus-signature", { images: [[72, H - 90, 180, 60], [72, 90, 150, 50]] }],
  ["O-shrunk-scan-100x141", { images: [[72, H - 520, 100, 141]], big: true }],
  ["R-split-pair-under-guards", { images: [[72, 300, 451, 30], [72, 400, 451, 30]] }],
  ["S1-searchable-scan-3rd-party", { images: [[0, 0, W, H]], ocrLayer: "plain" }],
  ["S2-searchable-scan-OmitlyOCR", { images: [[0, 0, W, H]], ocrLayer: "omitly" }],
  ["X10-pair-10pt-gap", { images: [[72, 300, 100, 80], [182, 300, 100, 80]] }],
  ["X13-pair-13pt-gap", { images: [[72, 300, 100, 80], [185, 300, 100, 80]] }],
  ["Z-text-only", {}],
];

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  mkdirSync(OUT, { recursive: true });
  for (const [name, opts] of FIXTURES) {
    writeFileSync(path.join(OUT, `${name}.pdf`), await build(opts));
    console.log(`wrote ${path.relative(process.cwd(), path.join(OUT, `${name}.pdf`))}`);
  }
}

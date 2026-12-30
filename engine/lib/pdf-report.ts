/**
 * A small, dependency-free PDF writer for text reports: headings, paragraphs, bullets and fixed-width tables.
 * Only the 14 standard PDF fonts are used, so nothing is embedded and the file opens in any viewer.
 */

export type PdfBlock =
  | { kind: "title"; text: string }
  | { kind: "heading"; text: string }
  | { kind: "text"; text: string }
  | { kind: "bullet"; text: string }
  | { kind: "table"; rows: string[][] }
  | { kind: "space" };

export const PAGE_W = 595;
export const PAGE_H = 842;
const MARGIN = 48;

type Line = { font: "F1" | "F2" | "F3"; size: number; text: string; x: number; gap: number };

export function ascii(text: string) {
  return text
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u20B9/g, "INR ")
    .replace(/[^\x20-\x7E]/g, "?");
}

export function escapePdf(text: string) {
  return ascii(text).replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

/** Greedy wrap by character count. Helvetica averages about half an em per character. */
function wrap(text: string, width: number) {
  const out: string[] = [];
  for (const para of ascii(text).split("\n")) {
    const words = para.split(/\s+/).filter(Boolean);
    let line = "";
    for (const word of words) {
      if (!line) line = word;
      else if ((line + " " + word).length <= width) line += ` ${word}`;
      else {
        out.push(line);
        line = word;
      }
      while (line.length > width) {
        out.push(line.slice(0, width));
        line = line.slice(width);
      }
    }
    out.push(line);
  }
  return out;
}

function tableLines(rows: string[][], maxChars: number) {
  if (!rows.length) return [];
  const cols = Math.max(...rows.map((row) => row.length));
  const widths = Array.from({ length: cols }, (_, i) => Math.max(...rows.map((row) => ascii(row[i] || "").length)));
  // Shrink the widest columns until the row fits the page.
  const total = () => widths.reduce((a, b) => a + b, 0) + (cols - 1) * 2;
  while (total() > maxChars) {
    const widest = widths.indexOf(Math.max(...widths));
    if (widths[widest] <= 6) break;
    widths[widest] -= 1;
  }
  const fit = (value: string, width: number) => {
    const text = ascii(value);
    return text.length > width ? `${text.slice(0, Math.max(1, width - 1))}~` : text.padEnd(width);
  };
  const lines = rows.map((row) => widths.map((width, i) => fit(row[i] || "", width)).join("  ").trimEnd());
  lines.splice(1, 0, widths.map((width) => "-".repeat(width)).join("  "));
  return lines;
}

export function renderPdf(blocks: PdfBlock[], footer = ""): Buffer {
  const lines: Line[] = [];
  const usable = PAGE_W - MARGIN * 2;
  for (const block of blocks) {
    if (block.kind === "title") for (const t of wrap(block.text, 52)) lines.push({ font: "F2", size: 18, text: t, x: MARGIN, gap: 24 });
    else if (block.kind === "heading") {
      lines.push({ font: "F1", size: 6, text: "", x: MARGIN, gap: 8 });
      for (const t of wrap(block.text, 70)) lines.push({ font: "F2", size: 13, text: t, x: MARGIN, gap: 18 });
    } else if (block.kind === "text") for (const t of wrap(block.text, Math.floor(usable / 5.1))) lines.push({ font: "F1", size: 10, text: t, x: MARGIN, gap: 14 });
    else if (block.kind === "bullet") {
      wrap(block.text, Math.floor((usable - 14) / 5.1)).forEach((t, i) =>
        lines.push({ font: "F1", size: 10, text: i === 0 ? `-  ${t}` : `   ${t}`, x: MARGIN + 4, gap: 14 }),
      );
    } else if (block.kind === "table") {
      for (const t of tableLines(block.rows, Math.floor(usable / 4.8))) lines.push({ font: "F3", size: 8, text: t, x: MARGIN, gap: 11 });
      lines.push({ font: "F1", size: 6, text: "", x: MARGIN, gap: 6 });
    } else lines.push({ font: "F1", size: 6, text: "", x: MARGIN, gap: 10 });
  }

  // Paginate.
  const pages: Line[][] = [[]];
  let y = PAGE_H - MARGIN;
  for (const line of lines) {
    if (y - line.gap < MARGIN + 20) {
      pages.push([]);
      y = PAGE_H - MARGIN;
    }
    y -= line.gap;
    pages[pages.length - 1].push({ ...line, gap: y });
  }

  return writePdf(
    pages.map((page, index) => {
      const ops = page.filter((line) => line.text).map((line) => `BT /${line.font} ${line.size} Tf ${line.x} ${line.gap.toFixed(1)} Td (${escapePdf(line.text)}) Tj ET`);
      const foot = `${footer ? `${footer}  |  ` : ""}Page ${index + 1} of ${pages.length}`;
      return [...ops, `BT /F1 8 Tf ${MARGIN} 28 Td (${escapePdf(foot)}) Tj ET`].join("\n");
    }),
  );
}

/** One PDF of pages that are already drawn. F1 is Helvetica, F2 bold, F3 Courier. */
export function writePdf(pages: string[]): Buffer {
  const objects: string[] = [];
  const add = (body: string) => {
    objects.push(body);
    return objects.length;
  };
  const catalog = add("");
  const pagesObj = add("");
  const f1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
  const f2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
  const f3 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");
  const kids: number[] = [];
  for (const stream of pages) {
    const content = add(`<< /Length ${Buffer.byteLength(stream, "latin1")} >>\nstream\n${stream}\nendstream`);
    kids.push(
      add(
        `<< /Type /Page /Parent ${pagesObj} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R /F3 ${f3} 0 R >> >> /Contents ${content} 0 R >>`,
      ),
    );
  }
  objects[catalog - 1] = `<< /Type /Catalog /Pages ${pagesObj} 0 R >>`;
  objects[pagesObj - 1] = `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(" ")}] /Count ${kids.length} >>`;

  let out = "%PDF-1.4\n";
  const offsets: number[] = [];
  objects.forEach((body, i) => {
    offsets.push(Buffer.byteLength(out, "latin1"));
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xref = Buffer.byteLength(out, "latin1");
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets) out += `${String(offset).padStart(10, "0")} 00000 n \n`;
  out += `trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, "latin1");
}

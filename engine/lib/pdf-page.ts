/** Draws a designed PDF page by page: measured text, coloured boxes and blocks that are not torn apart. No dependencies. */
import { PAGE_H, PAGE_W, ascii, escapePdf, writePdf } from "./pdf-report";

export type Rgb = [number, number, number];
export type Style = { size?: number; bold?: boolean; color?: Rgb; lead?: number };
type Op = (y: number) => string;
/** Something with a height that is drawn from its top down. */
export type Piece = { height: number; draw: Op[] };

export const LEFT = 50;
export const WIDTH = PAGE_W - LEFT * 2;
const TOP = PAGE_H - 50;
const BOTTOM = 58;
export const INK: Rgb = [0.1, 0.12, 0.16];
export const QUIET: Rgb = [0.38, 0.41, 0.47];

// Widths of the characters 32 to 126 of Helvetica and Helvetica-Bold, in thousandths of the size.
const PLAIN = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584];
const BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584];

export function textWidth(text: string, size: number, bold = false) {
  const table = bold ? BOLD : PLAIN;
  return ([...ascii(text)].reduce((sum, char) => sum + (table[char.charCodeAt(0) - 32] || 556), 0) * size) / 1000;
}

/** Lines that fit the width. A name longer than a line is cut at the width, never lost. */
export function wrapText(text: string, width: number, size: number, bold = false) {
  const lines: string[] = [];
  let line = "";
  for (let word of ascii(text).split(/\s+/).filter(Boolean)) {
    if (line && textWidth(`${line} ${word}`, size, bold) <= width) {
      line += ` ${word}`;
      continue;
    }
    if (line) lines.push(line);
    while (textWidth(word, size, bold) > width) {
      let end = word.length - 1;
      while (end > 1 && textWidth(word.slice(0, end), size, bold) > width) end -= 1;
      lines.push(word.slice(0, end));
      word = word.slice(end);
    }
    line = word;
  }
  return line ? [...lines, line] : lines;
}

const rgb = (color: Rgb, op: "rg" | "RG") => `${color.map((part) => part.toFixed(3)).join(" ")} ${op}`;

export function box(x: number, down: number, width: number, height: number, fill: Rgb): Op {
  return (y) => `${rgb(fill, "rg")} ${x.toFixed(1)} ${(y - down - height).toFixed(1)} ${width.toFixed(1)} ${height.toFixed(1)} re f`;
}

export function put(text: string, x: number, down: number, style: Style = {}): Op {
  const { size = 10, bold = false, color = INK } = style;
  return (y) => `${rgb(color, "rg")} BT /${bold ? "F2" : "F1"} ${size} Tf ${x.toFixed(1)} ${(y - down).toFixed(1)} Td (${escapePdf(text)}) Tj ET`;
}

export function para(text: string, x: number, width: number, style: Style = {}): Piece {
  const { size = 10, bold = false, lead = size * 1.42 } = style;
  const lines = wrapText(text, width, size, bold);
  return { height: lines.length * lead, draw: lines.map((line, at) => put(line, x, at * lead + size, style)) };
}

export const gap = (height: number): Piece => ({ height, draw: [] });

/** Pieces under each other as one piece. */
export function stack(...pieces: Piece[]): Piece {
  let down = 0;
  const draw: Op[] = [];
  for (const piece of pieces) {
    const at = down;
    draw.push(...piece.draw.map((op): Op => (y) => op(y - at)));
    down += piece.height;
  }
  return { height: down, draw };
}

/** Collects pieces into pages. A piece moves to the next page as a whole. */
export class Pages {
  private pages: string[][] = [[]];
  private y = TOP;

  add(piece: Piece, keepWith = 0) {
    if (this.y - piece.height - keepWith < BOTTOM && this.y < TOP) this.turn();
    this.pages[this.pages.length - 1].push(...piece.draw.map((op) => op(this.y)));
    this.y -= piece.height;
  }

  turn() {
    if (!this.pages[this.pages.length - 1].length) return;
    this.pages.push([]);
    this.y = TOP;
  }

  finish(footer: string): Buffer {
    const pages = this.pages.filter((page) => page.length);
    return writePdf(
      pages.map((page, at) => {
        const number = `Page ${at + 1} of ${pages.length}`;
        return [...page, put(footer, LEFT, 0, { size: 8, color: QUIET })(32), put(number, LEFT + WIDTH - textWidth(number, 8), 0, { size: 8, color: QUIET })(32)].join("\n");
      }),
    );
  }
}

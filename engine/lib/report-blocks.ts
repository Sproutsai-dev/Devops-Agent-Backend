/** A step's result cut into what is prose and what is code, so code is shown exactly as it is and never as text. */
import { languageOf } from "./highlight";

export type ReportBlock =
  | { t: "text"; text: string }
  | { t: "facts"; rows: [string, string][] }
  | { t: "diff"; file: string; text: string }
  | { t: "code"; lang: string; title: string; text: string };

type Step = { tool: string; status?: string; summary?: string; args?: Record<string, string> };

/** Tools whose result is what a server or a command line printed. */
const PRINTS = /^(vm\.(ssh|write_file|cron|certbot|run_script|replay|status)|nginx\.site|az\.(call|cleanup)|aws\.)/;
const drop = (text: string) => text.replace(/<!--report:[a-z_]+ [\s\S]*?-->/g, "").replace(/^PDF report: \S+[ \t]*$/gm, "");

export function reportBlocks(step: Step): ReportBlock[] {
  if (step.tool === "vm.edit_file" && step.summary) {
    const raw = step.summary;
    const at = raw.search(/^@@ line \d+ @@$/m);
    const head = (at < 0 ? raw : raw.slice(0, at)).trim();
    const rows: [string, string][] = [];
    const words = head.split("\n").filter((line) => {
      const fact = line.match(/^(backup|written): (.+)$/);
      if (fact) rows.push([fact[1] === "backup" ? "Backup of the old version" : "Changed file", fact[2]]);
      return !fact;
    });
    return [
      ...(words.length ? [{ t: "text" as const, text: words.join("\n") }] : []),
      ...(rows.length ? [{ t: "facts" as const, rows }] : []),
      ...(at < 0 ? [] : [{ t: "diff" as const, file: step.args?.path || "", text: raw.slice(at) }]),
    ];
  }
  const raw = drop(step.summary || "").replace(/^AZURE_ACCOUNT\n/, "").replace(/\s+$/, "");
  if (!raw) return [];
  const pipeline = step.tool === "jenkins.read_config" && raw.match(/^(Pipeline of .+):\n([\s\S]+)$/);
  if (pipeline) return [{ t: "text", text: `${pipeline[1]}.` }, { t: "code", lang: "groovy", title: "Jenkinsfile", text: pipeline[2] }];
  if (PRINTS.test(step.tool)) {
    const cut = raw.indexOf("\n");
    // One sentence, or an answer that is already written as a document.
    if (cut < 0 || /^(#{1,4} |```)/m.test(raw)) return [{ t: "text", text: raw }];
    let body = raw.slice(cut + 1).replace(/^\n+/, "");
    let first = raw.slice(0, cut).trim();
    const notes: string[] = [];
    body = body.replace(/\n?^(Undo: .+|The script stopped with exit code \d+\.|Live writes are off, so .+)$/gm, (_, note: string) => {
      notes.push(note);
      return "";
    });
    if (!/[.:]$/.test(first)) {
      // The output starts at once, without a sentence of ours before it.
      body = `${first}\n${body}`;
      first = "";
    }
    const script = /^Would run/.test(first);
    return [
      ...(first ? [{ t: "text" as const, text: first }] : []),
      ...(body.trim() ? [{ t: "code" as const, lang: script ? "bash" : languageOf("", body.trim()), title: script ? "Script" : "Output", text: body }] : []),
      ...(notes.length ? [{ t: "text" as const, text: notes.join("\n") }] : []),
    ];
  }
  return [{ t: "text", text: raw }];
}

/** A fenced block. The fence is longer than any row of backticks inside it, so the text cannot end it. */
export function fence(text: string, lang = "") {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((run) => run[0].length));
  const mark = "`".repeat(longest + 1);
  return `${mark}${lang}\n${text}\n${mark}`;
}

/** The same blocks as markdown, for the saved report and its download. */
export function blocksToMarkdown(blocks: ReportBlock[]) {
  return blocks
    .map((block) => {
      if (block.t === "text") return block.text;
      if (block.t === "facts") return block.rows.map(([name, value]) => `- ${name}: \`${value}\``).join("\n");
      if (block.t === "diff") return fence(block.text, "diff");
      return fence(block.text, block.lang || "text");
    })
    .join("\n\n");
}

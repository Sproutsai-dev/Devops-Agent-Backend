/** A small highlighter for code blocks. The pieces put together are always exactly the text that came in. */
export type Token = { text: string; kind: "" | "comment" | "string" | "keyword" | "variable" | "number" };

const SHELL = /\b(?:if|then|else|elif|fi|for|in|do|done|while|until|case|esac|function|return|local|export|exit|continue|break|set|trap|cd|echo|source)\b/;
const PYTHON = /\b(?:def|class|return|if|elif|else|for|in|while|try|except|finally|with|as|import|from|raise|pass|break|continue|not|and|or|is|None|True|False|lambda|yield|async|await)\b/;
const SCRIPT = /\b(?:const|let|var|function|return|if|else|for|while|switch|case|break|continue|new|class|extends|import|export|from|default|async|await|try|catch|finally|throw|typeof|null|undefined|true|false|def|pipeline|agent|stages|stage|steps|environment|post|sh)\b/;
const JSON_WORDS = /\b(?:true|false|null)\b/;
const HASH = /(?<=^|[\s;])#[^\n]*/;
const SLASH = /\/\/[^\n]*|\/\*[\s\S]*?\*\//;
const QUOTED = /"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/;
/** In a shell, a backslash does not escape inside single quotes. */
const SHELL_QUOTED = /"(?:\\[\s\S]|[^"\\])*"|'[^']*'/;

type Rules = { comment?: RegExp; string: RegExp; keyword?: RegExp; variable?: RegExp };
const RULES: Record<string, Rules> = {
  bash: { comment: HASH, string: SHELL_QUOTED, keyword: SHELL, variable: /\$\{[^}\n]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@#?*!$-]/ },
  python: { comment: HASH, string: QUOTED, keyword: PYTHON },
  javascript: { comment: SLASH, string: QUOTED, keyword: SCRIPT },
  json: { string: QUOTED, keyword: JSON_WORDS },
  yaml: { comment: HASH, string: QUOTED, keyword: JSON_WORDS, variable: /^[ \t-]*[A-Za-z0-9_.-]+(?=:)/m },
};
const SAME: Record<string, string> = { sh: "bash", shell: "bash", zsh: "bash", console: "bash", py: "python", js: "javascript", ts: "javascript", typescript: "javascript", tsx: "javascript", groovy: "javascript", jenkinsfile: "javascript", yml: "yaml" };

export function highlight(text: string, lang: string): Token[] {
  const rules = RULES[SAME[lang.toLowerCase()] || lang.toLowerCase()];
  if (!rules || text.length > 100_000) return [{ text, kind: "" }];
  const kinds = (["comment", "string", "variable", "keyword"] as const).filter((kind) => rules[kind]);
  const pattern = new RegExp([...kinds.map((kind) => `(?<${kind}>${rules[kind]!.source})`), "(?<number>\\b\\d+(?:\\.\\d+)*\\b)"].join("|"), "gm");
  const out: Token[] = [];
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    if (!match[0]) continue;
    if (match.index > last) out.push({ text: text.slice(last, match.index), kind: "" });
    out.push({ text: match[0], kind: (Object.entries(match.groups || {}).find(([, value]) => value !== undefined)?.[0] || "") as Token["kind"] });
    last = match.index + match[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), kind: "" });
  return out;
}

/** The language of a file by its name or its first line. */
export function languageOf(path: string, content = "") {
  const end = path.split(".").pop()?.toLowerCase() || "";
  if (/^(sh|bash|zsh)$/.test(end) || /^#!.*\b(ba|z|da)?sh\b/.test(content)) return "bash";
  if (end === "py" || /^#!.*\bpython/.test(content)) return "python";
  if (/^(ya?ml)$/.test(end)) return "yaml";
  if (/^(json|js|ts|tsx|groovy)$/.test(end)) return end;
  if (/^\s*[[{]/.test(content) && isJson(content)) return "json";
  return "";
}

function isJson(text: string) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

export type DiffRow = { mark: " " | "+" | "-" | "@"; text: string; before?: number; after?: number };

/** The rows of a change as diffLines writes it, with the line numbers of the old and the new file. */
export function diffRows(diff: string): DiffRow[] {
  const rows: DiffRow[] = [];
  let before = 0;
  let shift = 0;
  let first = false;
  for (const line of diff.split("\n")) {
    const hunk = line.match(/^@@ line (\d+) @@$/);
    if (hunk) {
      before = Number(hunk[1]);
      first = true;
      rows.push({ mark: "@", text: line });
      continue;
    }
    const mark = line[0] === "+" || line[0] === "-" ? line[0] : " ";
    // A part that starts with a new line names the old line before it.
    if (first && mark === "+") before += 1;
    first = false;
    const text = line.slice(1);
    if (mark === "+") {
      rows.push({ mark, text, after: before + shift });
      shift += 1;
    } else if (mark === "-") {
      rows.push({ mark, text, before });
      before += 1;
      shift -= 1;
    } else {
      rows.push({ mark, text, before, after: before + shift });
      before += 1;
    }
  }
  return rows;
}

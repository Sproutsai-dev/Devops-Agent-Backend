/**
 * Which server commands only read. The backend sets the tier (app/policy/classifier.py); this is the console's own,
 * second check before a command runs without an approval, so it must refuse whatever the backend's rules refuse.
 */

const SSH_READS = new Set(["pgrep", "pidof", "mpstat", "last", "w", "who", "getent", "groups", "which", "file", "readlink", "sha256sum", "md5sum", "findmnt", "ls", "df", "free", "uptime", "ps", "uname", "hostname", "whoami", "id", "date", "cat", "tail", "head", "grep", "journalctl", "du", "ss", "netstat", "lsof", "nproc", "vmstat", "iostat", "stat", "wc", "find", "dig", "nslookup", "lsblk", "nvidia-smi", "top", "dmesg", "egrep", "ping", "host", "lastlog", "lscpu"]);
const SSH_TWO_WORD_READS = /^(docker (ps|logs|stats|inspect|images|top|port|version|info|diff|history|system df|network (ls|inspect)|volume (ls|inspect)|image (ls|inspect|history)|container (ls|inspect)|compose (ps|ls|logs|images))|systemctl (status|is-active|is-enabled|is-failed|list-units|list-unit-files|list-timers|show|cat|--failed)|ip (-\S+ )*(a|addr|address|r|route|link)( show.*| list.*)?$|nginx -t|nginx -T|crontab -l|certbot certificates|ufw status|tailscale (status|ip)|nginx -[vV])\b/;
const SSH_FILTERS = new Set(["grep", "egrep", "head", "tail", "wc", "sort", "uniq", "awk", "cut", "tr", "jq", "column", "xargs"]);

// Files that hold passwords, keys or sign-ins.
const SECRET_PATH =
  /\/proc\/[^/\s]+\/environ|(^|[/,{=])g?shadow-?($|[,}\s])|\/etc\/ssl\/private|\.(key|p12|pfx|jks)$|\/\.(ssh|aws|azure|kube|gnupg)(\/|$)|\/\.docker\/config\.json|\.(pgpass|netrc|my\.cnf|git-credentials)$|\.\w*_history$|\.env\b|id_(rsa|ed25519)|key[^/]*\.json$/i;
const PUBLIC_CERT = /(^|\/)(fullchain|chain|cert|ca|ca-cert|ca-bundle)\d*\.pem$/i;
// A wildcard may not stand where it can spell one of those files.
const SECRET_WILDCARD = /^(\/etc\/[^/]*[*?[][^/]*|\/proc\/[^/]+\/[^/]*[*?[].*|(\/root|~|\/home\/[^/]+)\/([^/]*[*?[][^/]*)?\.[^/]*[*?[].*|(\/root|~|\/home\/[^/]+)\/\.[^/]+\/.*[*?[].*)$/;

/** The parts of a pipe. A | inside quotes, as in grep -E 'error|fail', belongs to the pattern. Null when a quote is left open. */
export function splitPipes(text: string): string[] | null {
  const parts: string[] = [];
  let start = 0;
  let quote = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\" && quote !== "'") i += 1;
    else if (quote) quote = ch === quote ? "" : quote;
    else if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "|") {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  return quote ? null : [...parts, text.slice(start).trim()];
}

/** The words of one command as the shell would see them. */
function wordsOf(part: string) {
  return (part.match(/(?:\\.|"(?:\\.|[^"\\])*"|'[^']*'|[^\s"'\\])+/g) || []).map((word) => word.replace(/\\(.)|"((?:\\.|[^"\\])*)"|'([^']*)'/g, (_all, escaped, double, single) => escaped ?? double ?? single ?? ""));
}

const short = (args: string[], letters: string) => args.some((arg) => new RegExp(`^-[A-Za-z0-9]*[${letters}]`).test(arg));

function touchesSecret(args: string[]) {
  return args.some((arg) => {
    const path = arg.startsWith("-") && arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg;
    if (PUBLIC_CERT.test(path)) return false;
    return SECRET_PATH.test(path) || /\.pem$/i.test(path) || SECRET_WILDCARD.test(path);
  });
}

/** True when a command that looks like a read writes a file, runs a program or changes a setting. */
function changes(words: string[]) {
  const [head, ...args] = words;
  const plain = args.filter((arg) => !arg.startsWith("-"));
  if (head === "sort") return short(args, "o") || args.some((arg) => /^--(output|compress-program)/.test(arg));
  if (head === "uniq") return plain.filter((arg) => !/^\d+$/.test(arg)).length > 1;
  if (head === "awk") return /system\s*\(|getline|\||>|ENVIRON|@load|@include/.test(args.join(" ")) || args.some((arg) => /^(-[fieEl]|--(file|include|exec|load))/.test(arg));
  if (head === "ss") return short(args, "K") || args.includes("--kill");
  if (head === "dmesg") return short(args, "cCDEn") || args.some((arg) => /^--(clear|read-clear|console)/.test(arg));
  if (head === "hostname") return plain.length > 0 || args.some((arg) => /^(-F|--file|-b|--boot)/.test(arg));
  if (head === "date") return args.some((arg) => /^(-s|--set)/.test(arg)) || plain.some((arg) => /^\d+$/.test(arg));
  if (head === "find") return args.some((arg) => /^-(delete|exec|execdir|ok|okdir|fprint\w*|fls)$/.test(arg));
  // Nobody is there to stop a command that never ends.
  if (head === "ping") return !args.includes("-c");
  if (head === "journalctl" && args.some((arg) => /^--(vacuum|rotate|flush)/.test(arg))) return true;
  if (head === "journalctl" || (head === "docker" && /^(compose )?logs /.test(args.join(" ")))) return short(args, "f") || args.includes("--follow");
  if (head === "nvidia-smi") return args.some((arg) => /^(-r|--gpu-reset|-pm|--persistence-mode|-pl|--power-limit|-ac|--applications-clocks|-rac|-c|--compute-mode|-e|--ecc-config|-am|-lgc|-rgc|-lmc|-rmc|-mig|--multi-instance-gpu)(=|$)/.test(arg));
  return false;
}

/** A read-only server command by the console's own allow-list (one command, optionally piped into read filters). */
export function isReadSshCommand(command: string): boolean {
  // "free -m && uptime" is a read when each part of it is.
  if (command.includes("&&")) return command.split("&&").every((part) => isReadSshCommand(part.trim()));
  const text = command.replace(/\s+2>&1(?=\s*(\||$))/g, "").trim().replace(/^sudo\s+(-n\s+)?/, "");
  if (!text || /[;&`<>\n]|\$\(/.test(text)) return false;
  const parts = splitPipes(text);
  if (!parts || parts.some((part) => !part)) return false;
  const stages = parts.map(wordsOf);
  if (stages.slice(1).some((words) => !SSH_FILTERS.has(words[0]))) return false;
  if (stages.some((words) => changes(words) || touchesSecret(words.slice(1)))) return false;
  // Only a grep has a | of its own.
  if (stages.some((words) => words.join(" ").includes("|") && !/^e?grep$/.test(words[0]))) return false;
  // xargs runs a command for each line, so that command must be a read too.
  if (stages.slice(1).some((words) => words[0] === "xargs" && !isReadSshCommand(words.slice(1).filter((word) => !/^(-[a-zA-Z0-9]*|\{\})$/.test(word)).join(" ")))) return false;
  const first = parts[0];
  if (/^curl(\s+(-[sSfIivkL]+|--max-time\s+\d+|-m\s+\d+))*\s+(https?:\/\/)?(localhost|127\.0\.0\.1)(:\d+)?(\/\S*)?$/.test(first)) return true;
  if (/^openssl x509\b/.test(first)) return !stages[0].some((arg) => /^-(out|signkey|key|CAkey|req)$/.test(arg));
  return SSH_TWO_WORD_READS.test(first) || SSH_READS.has(stages[0][0]);
}

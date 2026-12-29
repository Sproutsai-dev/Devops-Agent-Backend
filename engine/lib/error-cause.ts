/** Finds the real error in a container log or a Jenkins console. Pure text work: nothing in a log is ever executed. */

export type RootCause = {
  /** The error line itself, copied from the log. Empty when the log names no error. */
  error: string;
  /** What that error means, in plain words. */
  cause: string;
  fix: string;
  /** The lines around the error, for the report. */
  excerpt: string;
  /** The parts of the log around its errors, for the agent that fixes the code. Dropped once that agent was called. */
  log?: string;
};

export type JenkinsDiagnosis = RootCause & {
  job: string;
  build: number;
  result: string;
  stage: string;
  skipped: string[];
  url: string;
};

/** Known errors, most specific first. The first rule that matches a line explains it. */
const RULES: { match: RegExp; cause: string; fix: string }[] = [
  { match: /no space left on device/i, cause: "The disk is full.", fix: "Free disk space on that machine (old images and logs), then deploy again." },
  { match: /out of memory|oomkilled|heap limit|heap out of memory|cannot allocate memory/i, cause: "The process ran out of memory.", fix: "Raise the container's memory limit or lower what the service loads at start." },
  { match: /manifest (?:for \S+ )?(?:unknown|not found)|manifest unknown|repository \S+ not found|pull access denied/i, cause: "The image or tag is not in the registry, or the registry refused the pull.", fix: "Check that the tag exists in the registry and that the pipeline's registry login works." },
  { match: /unauthorized|authentication required|denied: requested access|permission denied \(publickey\)|host key verification failed/i, cause: "A sign-in was refused.", fix: "Check the credential this pipeline or service uses." },
  { match: /port is already allocated|address already in use|EADDRINUSE/i, cause: "Another process already uses the port.", fix: "Stop what holds the port, or change the published port, then deploy again." },
  { match: /container name \S+ is already in use/i, cause: "An old container with the same name is still there.", fix: "Remove the old container before the new one starts." },
  { match: /cannot connect to the docker daemon|is the docker daemon running/i, cause: "Docker is not running on that machine.", fix: "Start Docker on that machine, then deploy again." },
  { match: /exec format error/i, cause: "The image was built for another processor type.", fix: "Build the image for the server's platform (linux/amd64 or linux/arm64)." },
  { match: /cannot find module|modulenotfounderror|no module named|importerror|cannot import name|classnotfoundexception|noclassdeffounderror/i, cause: "A code module or package is missing from the image.", fix: "Add the missing dependency (or fix the import) and build the image again." },
  { match: /syntaxerror|indentationerror|unexpected token/i, cause: "The code has a syntax error.", fix: "Fix the file and line named in the log, then build again." },
  { match: /(?:missing|required|undefined|not set|must be set).{0,60}(?:env|environment|variable|config)|(?:env|environment variable|config)\S* .{0,60}(?:missing|required|undefined|is not set|not found)|validation errors? for \S*settings/i, cause: "A setting or environment variable the service needs is missing.", fix: "Add the missing value to the service's environment, then deploy again." },
  { match: /\bKeyError: ['"][A-Z][A-Z0-9_]+['"]/, cause: "A setting or environment variable the service needs is missing.", fix: "Add the missing value to the service's environment, then deploy again." },
  { match: /ECONNREFUSED|connection refused|ENOTFOUND|EAI_AGAIN|name or service not known|could not translate host name|getaddrinfo|MongoNetworkError|MongoServerSelectionError|ServerSelectionTimeoutError|could not connect to server|no route to host|ETIMEDOUT|connection timed out|i\/o timeout/i, cause: "A system the service or pipeline depends on could not be reached.", fix: "Check that the named host is up and reachable from that machine, and that its address is right." },
  { match: /authentication failed|access denied for user|password authentication failed|NOAUTH|invalid credentials/i, cause: "A database or service refused the sign-in.", fix: "Check the credential in the service's environment." },
  { match: /relation \S+ does not exist|no such table|unknown column|migration/i, cause: "The database schema does not match the code.", fix: "Run the missing migration, or release a version that matches the schema." },
  { match: /WorkflowScript|groovy\.lang|org\.codehaus\.groovy|MissingPropertyException|NoSuchMethodError: No such DSL method/i, cause: "The Jenkins pipeline script has an error.", fix: "Fix the pipeline script in Jenkins." },
  { match: /can't cd to |\bcd: .*(?:no such file|not a directory|permission denied)/i, cause: "The pipeline's own shell script enters a folder that the Jenkins machine running it does not have, or may not open.", fix: "Correct that folder in the Jenkins job's shell step, or create it on that machine for the Jenkins user." },
  { match: /command not found|executable file not found|no such file or directory|ENOENT/i, cause: "A command or file the step needs is not there.", fix: "Check the path or install the command named in the log." },
  { match: /tests? failed|failing tests|assertionerror/i, cause: "Tests failed.", fix: "Fix the failing tests named in the log." },
];

/** An error line even when no rule explains it: a language exception, npm, docker or a plain ERROR. */
const ERROR_LINE = /\b[A-Za-z_.]*(?:Error|Exception)\b\s*[:(]|\bnpm ERR!|\bpanic:|\bfatal\b|\bFATAL\b|\bCRITICAL\b|\bERROR\b|\berror:|\berror response from daemon|\bfailed\b/i;
/** Lines that only say that something went wrong, or that a clean-up found nothing. Used when nothing better is there. */
const WEAK = /script returned exit code|no such container|^finished: |npm ERR! (?:A complete log|code |errno|path|command)|error: failed to solve$|ELIFECYCLE|exited with code|\berrors?[=: ]+0\b|\b0 (?:errors|failed)\b/i;
/** Jenkins bookkeeping and shell echoes. A command that mentions "error" is not an error. */
const NOISE = /^(?:\[Pipeline\]|\+ |\$ |Finished: |Stage ".*" skipped|Sending interrupt|Post stage|\[WS-CLEANUP\]|\s*at )/;

function clean(raw: string) {
  return raw
    .replace(/\u001b\[[0-9;?]*[A-Za-z]/g, "")
    .split(/\r?\n/)
    .map((line) => line.replace(/^(?:\[?\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?\]?\s+){1,2}/, "").trimEnd())
    .filter((line) => line.trim());
}

function score(line: string) {
  if (NOISE.test(line)) return 0;
  if (WEAK.test(line)) return 1;
  if (RULES.some((rule) => rule.match.test(line))) return ERROR_LINE.test(line) ? 4 : 3;
  return ERROR_LINE.test(line) ? 2 : 0;
}

/**
 * A long log cut down to what matters: the lines around its strongest errors, and its end. A build can print
 * thousands of lines after the one that broke it, so the end alone is not enough.
 */
export function focusLog(raw: string, limit = 14_000) {
  const lines = clean(raw);
  const errors = lines
    .map((line, index) => ({ index, value: score(line) }))
    .filter((item) => item.value > 1)
    .sort((a, b) => b.value - a.value || b.index - a.index);
  const keep = new Set<number>();
  let size = 0;
  const take = (from: number, to: number) => {
    for (let index = Math.max(0, from); index < Math.min(lines.length, to); index += 1) {
      if (keep.has(index)) continue;
      const cost = Math.min(lines[index].length, 500) + 1;
      if (size + cost > limit) return;
      size += cost;
      keep.add(index);
    }
  };
  for (const item of errors.slice(0, 3)) take(item.index - 12, item.index + 13);
  take(lines.length - 25, lines.length);
  for (const item of errors.slice(3, 12)) take(item.index - 4, item.index + 5);
  let last = -1;
  return [...keep]
    .sort((a, b) => a - b)
    .flatMap((index) => {
      const gap = index > last + 1 ? [`(${index - last - 1} lines left out)`] : [];
      last = index;
      return [...gap, lines[index].slice(0, 500)];
    })
    .join("\n");
}

/** The lines written at or after a moment, from a log read with timestamps. A line without one belongs to the line before it. */
export function linesSince(raw: string, at: number) {
  let keep = true;
  return raw
    .split(/\r?\n/)
    .filter((line) => {
      const stamp = Date.parse(line.match(/^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})/)?.[0] || "");
      if (Number.isFinite(stamp)) keep = stamp >= at;
      return keep;
    })
    .join("\n");
}

/** One kind of error in a log: an example line, how often it came, and a key that ignores ids, times and numbers. */
export type ErrorKind = { key: string; line: string; count: number };

export function errorKinds(raw: string): ErrorKind[] {
  const kinds = new Map<string, ErrorKind>();
  for (const raw_line of clean(raw)) {
    const value = score(raw_line);
    if (value !== 2 && value !== 4) continue;
    const line = raw_line.trim().replace(/\s+/g, " ").slice(0, 240);
    const key = line.toLowerCase().replace(/\b[0-9a-f]{8,}(?:-[0-9a-f]{4,})*\b/g, "#").replace(/\d+/g, "#").slice(0, 160);
    const seen = kinds.get(key);
    if (seen) seen.count += 1;
    else kinds.set(key, { key, line, count: 1 });
  }
  return [...kinds.values()].sort((a, b) => b.count - a.count);
}

/** Whether a rule knows this error, and what it means. */
export function explainLine(line: string) {
  const rule = RULES.find((item) => item.match.test(line));
  return rule ? { cause: rule.cause, fix: rule.fix } : { cause: "", fix: "" };
}

/** The strongest error in the log. Between equals the last one wins: it is the one the process stopped on. */
export function findRootCause(raw: string): RootCause {
  const lines = clean(raw);
  let best = -1;
  let top = 0;
  lines.forEach((line, index) => {
    const value = score(line);
    if (value && value >= top) {
      top = value;
      best = index;
    }
  });
  if (best < 0) return { error: "", cause: "", fix: "", excerpt: lines.slice(-6).join("\n").slice(0, 1200) };
  const error = lines[best].trim().replace(/\s+/g, " ").slice(0, 300);
  const excerpt = lines
    .slice(Math.max(0, best - 4), best + 4)
    .filter((line) => !/^\[Pipeline\]/.test(line))
    .join("\n")
    .slice(0, 1500);
  return { error, ...explainLine(error), excerpt };
}

/** Why a Jenkins build failed: the stage that stopped it and the real error inside that stage. */
export function diagnoseJenkins(input: { job: string; build: number; result: string; url?: string; console: string }): JenkinsDiagnosis {
  const text = input.console.replace(/\u001b\[[0-9;?]*[A-Za-z]/g, "");
  const skipped = [...text.matchAll(/Stage "([^"]+)" skipped due to earlier failure/g)].map((item) => item[1]);
  const stages = [...text.matchAll(/\[Pipeline\] \{ \(([^)]+)\)/g)].filter((item) => item[1] !== "Declarative: Post Actions" && !skipped.includes(item[1]));
  const last = stages.at(-1);
  // The error is looked for inside the stage that stopped. The post actions after it (mails, clean-up) come last.
  const from = last?.index ?? 0;
  const post = text.indexOf("(Declarative: Post Actions)", from);
  let found = findRootCause(text.slice(from, post > from ? post : undefined));
  if (!found.error || WEAK.test(found.error)) {
    const whole = findRootCause(text);
    if (whole.error && !WEAK.test(whole.error)) found = whole;
  }
  return { ...found, job: input.job, build: input.build, result: input.result, stage: last?.[1] || "", skipped: [...new Set(skipped)], url: input.url || "" };
}

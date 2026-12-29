/**
 * The full production release runs the team's own two scripts on the release server, in this order:
 *   ~/release/release_branch.sh release/X.YY.ZZ   creates the release branch in the GitHub repositories
 *   ~/release/azure-release.sh  release/X.YY.ZZ   tags the latest images with the release and with GOLD
 * Release numbers and the shell commands are built here. lib/connectors/live.ts opens the connection.
 */
export const RELEASE_MACHINE = "sprouts-test-db";
export const RELEASE_SCRIPTS = ["release_branch.sh", "azure-release.sh"] as const;
export type ReleaseScript = (typeof RELEASE_SCRIPTS)[number];

/** "release-0.01.28" in the registry, "release/0.01.28" as a branch and as the scripts' argument. */
const RELEASE_TAG = /^release[-_]?(\d+)\.(\d+)\.(\d+)$/i;
export const RELEASE_ARGUMENT = /^release\/\d+\.\d+\.\d+$/;

export const releaseOf = (tag: string) => tag.replace(/^release[-_/]?/i, "");
const parts = (release: string) => release.split(".").map(Number);
export function compareReleases(a: string, b: string) {
  const [x, y] = [parts(a), parts(b)];
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
}

/** The newest release tag among the registry's tags, as it is written there. Patch tags (0.01.28.03) are not releases. */
export function newestReleaseTag(tags: string[]) {
  return tags.filter((tag) => RELEASE_TAG.test(tag)).sort((a, b) => compareReleases(releaseOf(b), releaseOf(a)))[0] || "";
}

/** 0.01.28 -> 0.01.29. Empty after 99, where a person has to say how the numbering goes on. */
export function nextRelease(release: string) {
  const [major, minor, last] = release.split(".");
  const next = Number(last) + 1;
  return next > 99 ? "" : `${major}.${minor}.${String(next).padStart(last.length, "0")}`;
}

/** The registry tag of a release, written like the one before it. */
export const tagLike = (previousTag: string, release: string) => previousTag.replace(/\d+\.\d+\.\d+$/, release);

// On the server ------------------------------------------------------------------------------------------------------
// Each script runs detached from the SSH session, so a dropped connection or a console restart cannot cut it in half.
// Its log and exit code stay in ~/.sprouts-ops/releases/<release>/, which is also how a rerun knows what is done.

const HOME = 'R="$HOME/.sprouts-ops/releases"; MARK=sprouts-ops-release; alive() { p=$(cat "$R/pid" 2>/dev/null); [ -n "$p" ] && ps -ww -o args= -p "$p" 2>/dev/null | grep -q "$MARK"; }';

/** Read-only: the two scripts, what earlier releases came to, and whether one is running now. */
export function releaseStateCommand() {
  return `${HOME}; for s in ${RELEASE_SCRIPTS.join(" ")}; do f="$HOME/release/$s"; if [ -f "$f" ]; then echo "OPS_SCRIPT|$s|$(base64 < "$f" | tr -d '\\n')"; else echo "OPS_SCRIPT|$s|"; fi; done; for d in "$R"/*/; do [ -d "$d" ] && echo "OPS_RELEASE|$(basename "$d")|$(cat "$d/release_branch.sh.exit" 2>/dev/null)|$(cat "$d/azure-release.sh.exit" 2>/dev/null)"; done; if alive; then echo "OPS_RUNNING|$(cat "$R/running" 2>/dev/null)"; fi; echo OPS_END`;
}

/** What is wrong with a release script for a release that names its tag, in words for the person. "" when nothing is. */
export function releaseScriptProblem(name: string, content: string) {
  if (!content.trim()) return `~/release/${name} was not found`;
  const code = content.split("\n").filter((line) => !/^\s*#/.test(line)).join("\n");
  const fixed = code.match(/^\s*(?:export\s+)?RELEASE_(?:TAG|BRANCH)=["']?(release[-/]\d[\w.]*)/m)?.[1];
  if (fixed) return `~/release/${name} always uses ${fixed}, which is written in the script, and ignores the tag it is given`;
  // $1 inside a function is the function's own argument, not the script's.
  const outside = code.replace(/^[ \t]*(?:function\s+)?[\w-]+\s*(?:\(\))?\s*\{[^\n]*\n[\s\S]*?^\}/gm, "");
  if (!/\$(?:\{?[1@*]|\{?#(?!\w))|\bgetopts\b/.test(outside)) return `~/release/${name} does not read a release tag from the command line`;
  return "";
}

/** The images azure-release.sh tags: its IMAGES=( ... ) list. */
export function scriptImages(content: string) {
  const list = content.match(/^\s*IMAGES=\(([\s\S]*?)^\s*\)/m)?.[1] || "";
  return [...new Set(list.split("\n").map((line) => line.replace(/#.*/, "").trim().replace(/^["']|["']$/g, "")).filter((name) => /^[\w./-]+$/.test(name)))];
}

export type ReleaseServerState = {
  /** The text of each script. Empty when it is not there. */
  scripts: Record<string, string>;
  /** By release: whether each script finished without an error. */
  releases: Record<string, { branch: boolean; images: boolean }>;
  /** "release_branch.sh release/0.01.29", while it is running. */
  running: string;
};

export function parseReleaseState(output: string): ReleaseServerState | null {
  if (!/^OPS_END$/m.test(output)) return null;
  const state: ReleaseServerState = { scripts: {}, releases: {}, running: "" };
  for (const line of output.split("\n")) {
    const [kind, name, first, second] = line.trim().split("|");
    if (kind === "OPS_SCRIPT") state.scripts[name] = Buffer.from(first || "", "base64").toString("utf8");
    if (kind === "OPS_RELEASE" && /^\d+\.\d+\.\d+$/.test(name)) state.releases[name] = { branch: first === "0", images: second === "0" };
    if (kind === "OPS_RUNNING") state.running = name || "a release script";
  }
  return state;
}

/** Start one script, unless it already finished for this release or a release script is running. Prints OPS_STATE. */
export function startScriptCommand(script: ReleaseScript, argument: string) {
  if (!RELEASE_SCRIPTS.includes(script) || !RELEASE_ARGUMENT.test(argument)) throw new Error("The release script or the release tag was not valid.");
  const inner = 'echo "$1 $2" > "$3/../running"; cd "$HOME/release" && "./$1" "$2" > "$3/$1.log" 2>&1 < /dev/null; echo $? > "$3/$1.exit"';
  return `${HOME}; d="$R/${releaseOf(argument)}"; mkdir -p "$d" || exit 1; if alive; then echo "OPS_STATE|busy|$(cat "$R/running" 2>/dev/null)"; elif [ "$(cat "$d/${script}.exit" 2>/dev/null)" = 0 ]; then echo "OPS_STATE|done"; elif [ ! -x "$HOME/release/${script}" ]; then echo "OPS_STATE|unusable"; else rm -f "$d/${script}.exit"; nohup bash -lc '${inner}' "$MARK" ${script} ${argument} "$d" > /dev/null 2>&1 < /dev/null & echo $! > "$R/pid"; echo "OPS_STATE|started"; fi`;
}

/** How a started script is doing: OPS_STATE, then the end of its log. */
export function pollScriptCommand(script: ReleaseScript, argument: string) {
  return `${HOME}; d="$R/${releaseOf(argument)}"; a=no; alive && a=yes; e=$(cat "$d/${script}.exit" 2>/dev/null); if [ -n "$e" ]; then echo "OPS_STATE|exit|$e"; elif [ $a = yes ]; then echo "OPS_STATE|running"; else echo "OPS_STATE|gone"; fi; tail -c 200000 "$d/${script}.log" 2>/dev/null`;
}

/** The script ended without an error code, but its work was not complete: the next release run has to run it again. */
export function markIncompleteCommand(script: ReleaseScript, argument: string) {
  return `echo 1 > "$HOME/.sprouts-ops/releases/${releaseOf(argument)}/${script}.exit"`;
}

export function parseScriptState(output: string) {
  const state = output.match(/^OPS_STATE\|([a-z]+)(?:\|(.*))?$/m);
  return { state: state?.[1] || "", detail: state?.[2]?.trim() || "", log: output.replace(/^OPS_STATE\|.*$/m, "").trim() };
}

/**
 * Lines that say a script failed although it ended with code 0: a shell script goes on after a failed git command.
 * A branch that already exists is what a rerun finds, so it is not an error.
 */
export function scriptErrors(log: string) {
  return log
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^(fatal|error)\b\s*:|^failed to (clone|checkout|create|push|pull|tag)\b|^remote: (error|permission|repository not found|invalid)|permission denied|: command not found$|\(shadow-safe template\)/i.test(line) && !/already exists/i.test(line));
}

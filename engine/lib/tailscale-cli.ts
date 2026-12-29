import { execFile } from "node:child_process";
import { promisify } from "node:util";

const exec = promisify(execFile);

// A GUI-started Node process often has no /usr/local/bin on PATH, so the usual install places are tried too.
// The Tailscale app's own CLI comes first among the absolute paths: a Homebrew `tailscale` talks to its own
// tailscaled, which can sit "Stopped" while the app on the menu bar is connected.
export const TAILSCALE_BINS = [
  "tailscale",
  "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
  "/usr/local/bin/tailscale",
  "/opt/homebrew/bin/tailscale",
];

export type TailscaleAnswer = { stdout: string; bin: string; backend: string };

let cachedBin: { bin: string; at: number } | null = null;

async function statusFrom(bin: string): Promise<TailscaleAnswer | { missing: true } | { error: string }> {
  try {
    const { stdout } = await exec(bin, ["status", "--json"], { timeout: 8000 });
    return { stdout, bin, backend: backendOf(stdout) };
  } catch (err) {
    const e = err as NodeJS.ErrnoException & { stdout?: string; stderr?: string };
    if (e.code === "ENOENT") return { missing: true };
    // `status` exits non-zero when stopped or signed out but still prints JSON.
    if (e.stdout && e.stdout.trim().startsWith("{")) return { stdout: e.stdout, bin, backend: backendOf(e.stdout) };
    return { error: (e.stderr || e.message || "").trim().split("\n")[0] };
  }
}

function backendOf(stdout: string) {
  try {
    return (JSON.parse(stdout) as { BackendState?: string }).BackendState || "";
  } catch {
    return "";
  }
}

/**
 * `tailscale status --json` from the CLI whose daemon is actually connected. Every install is asked,
 * because a Mac can have two daemons (the app and Homebrew) and only one of them is the tailnet the user sees.
 */
export async function tailscaleStatus(): Promise<TailscaleAnswer | { error: "not_installed" | "error"; message: string }> {
  const answers: TailscaleAnswer[] = [];
  let last = "";
  for (const bin of TAILSCALE_BINS) {
    const answer = await statusFrom(bin);
    if ("missing" in answer) continue;
    if ("error" in answer) {
      last = answer.error;
      continue;
    }
    if (answer.backend === "Running") {
      cachedBin = { bin, at: Date.now() };
      return answer;
    }
    answers.push(answer);
  }
  if (answers.length) {
    cachedBin = { bin: answers[0].bin, at: Date.now() };
    return answers[0];
  }
  return last ? { error: "error", message: last } : { error: "not_installed", message: "" };
}

/** The CLI to run other Tailscale commands with (ping, up, ssh lookups): the one whose daemon is connected. */
export async function tailscaleBin() {
  if (cachedBin && Date.now() - cachedBin.at < 60 * 1000) return cachedBin.bin;
  const answer = await tailscaleStatus();
  return "bin" in answer ? answer.bin : "tailscale";
}

/** Run a Tailscale CLI command with the connected CLI. */
export async function tailscale(args: string[], timeout: number) {
  return exec(await tailscaleBin(), args, { timeout });
}

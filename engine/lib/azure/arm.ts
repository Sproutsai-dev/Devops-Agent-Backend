/**
 * Reads Azure Resource Manager for the cost report. It cannot change Azure: the only calls it makes are GET, and the
 * POST that Cost Management uses for its query endpoint. Any other path is refused before it leaves the console.
 *
 * Several identities may be signed in: the console's app registrations and the Azure CLI account. Each may see things the
 * others cannot. Lists are read with all and joined; a single read moves to the next when one is refused.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { azureLogins } from "./logins";

const execFileAsync = promisify(execFile);
const AZ_BINS = ["az", "/opt/homebrew/bin/az", "/usr/local/bin/az"];
const ARM = "https://management.azure.com";

export type Read<T> = { ok: true; data: T } | { ok: false; status: number; error: string };
export type Identity = { name: string; token: string; app?: string };
export type CostAnswer = { properties?: { columns?: { name: string }[]; rows?: unknown[][]; nextLink?: string | null } };
export type ArmReader = {
  subscription: string;
  identities: string[];
  /** App ids of the app registrations among them. */
  apps: string[];
  /** One object. Azure can answer an identity that may not see something with an empty success; `filled` says what a real answer looks like. */
  get<T>(path: string, filled?: (data: T) => boolean): Promise<Read<T>>;
  /** Every page of a list, joined over the signed-in identities. */
  list<T extends { id?: string }>(path: string): Promise<Read<T[]>>;
  /** Every page of one Cost Management query. */
  cost(body: unknown): Promise<Read<{ columns: string[]; rows: unknown[][] }>>;
};

async function az(args: string[]): Promise<string> {
  for (const bin of AZ_BINS) {
    try {
      const { stdout } = await execFileAsync(bin, args, { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
      return stdout.trim();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      return "";
    }
  }
  return "";
}

/** Runs the work a few at a time, in order of the list. */
export async function pool<T, R>(items: T[], size: number, work: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(size, items.length) }, async () => {
      while (next < items.length) {
        const at = next++;
        out[at] = await work(items[at], at);
      }
    }),
  );
  return out;
}

const sleepFor = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

/** Azure says how long to wait in one of several headers, depending on which limit was hit. */
function waitSeconds(headers: Headers, fallback: number) {
  let wait = 0;
  headers.forEach((value, key) => {
    if (/retry-after$/i.test(key) && Number(value) > 0) wait = Math.max(wait, Number(value));
  });
  return Math.min(wait || fallback, 65);
}

function errorText(status: number, body: string) {
  let message = "";
  try {
    const parsed = JSON.parse(body) as { error?: { code?: string; message?: string }; code?: string; message?: string };
    message = parsed.error?.message || parsed.message || parsed.error?.code || parsed.code || "";
  } catch {
    message = "";
  }
  const short = message.replace(/\s+/g, " ").slice(0, 200);
  if (status === 401 || status === 403) return `Azure refused the read (${status}): the signed-in identity has no access to it`;
  if (status === 429) return "Azure is throttling these reads (429 Too Many Requests)";
  return `Azure answered ${status}${short ? `: ${short}` : ""}`;
}

export function makeReader(input: { identities: Identity[]; subscription: string; fetcher?: typeof fetch; sleep?: (ms: number) => Promise<void> }): ArmReader {
  const { identities, subscription } = input;
  const fetcher = input.fetcher || fetch;
  const sleep = input.sleep || sleepFor;

  const address = (path: string) => {
    const url = new URL(path.startsWith("http") ? path : `${ARM}${path}`);
    // A next-page link comes from the answer. The token only ever goes to Azure Resource Manager.
    if (url.origin !== ARM) throw new Error("A next-page link pointed outside Azure Resource Manager, so it was not followed.");
    return url.toString();
  };

  async function call<T>(identity: Identity, method: "GET" | "POST", path: string, body?: unknown, attempts = 4): Promise<Read<T>> {
    const url = address(path);
    if (method === "POST" && !/\/providers\/microsoft\.costmanagement\/query$/i.test(new URL(url).pathname)) {
      throw new Error("The cost report only reads Azure; this call was refused.");
    }
    let last: Read<T> = { ok: false, status: 0, error: "Azure did not answer" };
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      try {
        const res = await fetcher(url, {
          method,
          headers: { authorization: `Bearer ${identity.token}`, ...(body ? { "content-type": "application/json" } : {}) },
          ...(body ? { body: JSON.stringify(body) } : {}),
          signal: AbortSignal.timeout(60000),
        });
        if (res.ok) return { ok: true, data: (await res.json()) as T };
        last = { ok: false, status: res.status, error: errorText(res.status, await res.text().catch(() => "")) };
        if (res.status !== 429 && res.status < 500) return last;
        if (attempt < attempts - 1) await sleep(waitSeconds(res.headers, 5 * (attempt + 1)) * 1000);
      } catch (err) {
        last = { ok: false, status: 0, error: `Azure did not answer: ${err instanceof Error ? err.message : String(err)}` };
        if (attempt < attempts - 1) await sleep(1000 * (attempt + 1));
      }
    }
    return last;
  }

  const none = { ok: false as const, status: 401, error: "No Azure sign-in is available on the console machine" };

  return {
    subscription,
    identities: identities.map((item) => item.name),
    apps: identities.flatMap((item) => (item.app ? [item.app] : [])),
    async get<T>(path: string, filled?: (data: T) => boolean) {
      let last: Read<T> = none;
      let empty: Read<T> | null = null;
      for (const identity of identities) {
        const read = await call<T>(identity, "GET", path);
        if (read.ok) {
          if (!filled || filled(read.data)) return read;
          empty = empty || read;
          continue;
        }
        // Keep the more telling reason: a refusal by one identity matters less than a real answer from the other.
        if (last === none || !last.ok && [401, 403].includes(last.status)) last = read;
      }
      // An error from the other identity explains more than an empty answer does.
      return last === none && empty ? empty : last;
    },
    async list<T extends { id?: string }>(path: string) {
      const found = new Map<string, T>();
      let good = false;
      let last: Read<T[]> = none;
      for (const identity of identities) {
        let next: string | undefined = path;
        for (let page = 0; next && page < 100; page += 1) {
          const read: Read<{ value?: T[]; nextLink?: string }> = await call(identity, "GET", next);
          if (!read.ok) {
            last = read;
            // Part of a list is not a list: it is only used when another identity read all of it.
            break;
          }
          for (const item of read.data.value || []) {
            const key = String(item.id || JSON.stringify(item)).toLowerCase();
            if (!found.has(key)) found.set(key, item);
          }
          next = read.data.nextLink || undefined;
          if (!next) good = true;
        }
      }
      return good ? { ok: true as const, data: [...found.values()] } : last;
    },
    async cost(body: unknown) {
      let last: Read<{ columns: string[]; rows: unknown[][] }> = none;
      let empty: Read<{ columns: string[]; rows: unknown[][] }> | null = null;
      for (const identity of identities) {
        const rows: unknown[][] = [];
        let columns: string[] = [];
        let next: string | undefined = `/subscriptions/${subscription}/providers/Microsoft.CostManagement/query?api-version=2023-11-01`;
        let failed = false;
        for (let page = 0; next && page < 60; page += 1) {
          const read: Read<CostAnswer> = await call(identity, "POST", next, body, 6);
          if (!read.ok) {
            last = read;
            failed = true;
            break;
          }
          columns = columns.length ? columns : (read.data.properties?.columns || []).map((column) => column.name.toLowerCase());
          rows.push(...(read.data.properties?.rows || []));
          next = read.data.properties?.nextLink || undefined;
        }
        if (failed) continue;
        if (next) {
          last = { ok: false, status: 0, error: "Cost Management returned more pages than the report reads, so its total would be too low" };
          continue;
        }
        if (rows.length) return { ok: true as const, data: { columns, rows } };
        empty = { ok: true as const, data: { columns, rows } };
      }
      return empty || last;
    },
  };
}

/** The reader for this console: its app registrations (environment, then keyfile), then the account signed in to the Azure CLI. */
export async function consoleReader(): Promise<ArmReader> {
  const { envOrVault } = await import("../connectors/live");
  const [logins, cli, named] = await Promise.all([
    azureLogins(),
    az(["account", "get-access-token", "--resource", ARM, "--query", "accessToken", "-o", "tsv"]),
    envOrVault("AZURE_SUBSCRIPTION_ID"),
  ]);
  const subscription = named || (await az(["account", "show", "--query", "id", "-o", "tsv"]));
  const identities: Identity[] = logins.map((login) => ({
    name: login.source === "microsoft" ? "the account connected with Microsoft" : login.source === "keyfile" ? "the app in the server's keyfile" : "the console's service principal",
    token: login.token,
    app: login.app,
  }));
  if (cli) identities.push({ name: "the signed-in Azure CLI account", token: cli });
  return makeReader({ identities, subscription });
}

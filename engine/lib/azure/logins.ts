/**
 * The Azure logins this server may read with: the app registration in the environment, then the one in the server's
 * keyfile when that is another app, then the person who used Connect with Microsoft. An app may be allowed to push images and still see nothing in the subscription, and
 * Azure answers such an app with an empty list, not with an error. So a read uses the login that sees the most.
 *
 * Only reads use this. Steps that change Azure keep the Azure CLI's own sign-in. Secrets and tokens are never logged.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export type AzureLogin = { source: "environment" | "keyfile" | "microsoft"; app: string; token: string };
/** `sees` is how many resources the login can list, up to one page. -1 when Azure refused or did not answer. */
export type AzureReadLogin = AzureLogin & { sees: number };
type AppRegistration = { source: "environment" | "keyfile"; tenant: string; app: string; secret: string };

const ARM = "https://management.azure.com";
const TIMEOUT = 10_000;

async function setting(name: string) {
  const { envOrVault } = await import("../connectors/live");
  return (await envOrVault(name)).trim();
}

async function fromKeyfile(): Promise<AppRegistration | null> {
  const paths = [await setting("AZURE_KEYFILE_PATH"), resolve(process.cwd(), "../keyfile.json")];
  const path = paths.find((item) => item && existsSync(item));
  if (!path) return null;
  try {
    const data = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    const first = (...names: string[]) => names.map((name) => data[name]).find((value): value is string => typeof value === "string" && Boolean(value.trim()))?.trim() || "";
    const app = first("appId", "clientId", "client_id");
    const secret = first("password", "clientSecret", "client_secret");
    const tenant = first("tenant", "tenantId", "tenant_id");
    return app && secret && tenant ? { source: "keyfile", app, secret, tenant } : null;
  } catch {
    return null;
  }
}

async function registrations(): Promise<AppRegistration[]> {
  const [tenant, app, secret, keyfile] = await Promise.all([setting("AZURE_TENANT_ID"), setting("AZURE_CLIENT_ID"), setting("AZURE_CLIENT_SECRET"), fromKeyfile()]);
  const found: AppRegistration[] = tenant && app && secret ? [{ source: "environment", tenant, app, secret }] : [];
  if (keyfile && keyfile.app.toLowerCase() !== found[0]?.app.toLowerCase()) found.push(keyfile);
  return found;
}

async function signIn(entry: AppRegistration): Promise<AzureLogin | null> {
  try {
    const res = await fetch(`https://login.microsoftonline.com/${entry.tenant}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", client_id: entry.app, client_secret: entry.secret, scope: `${ARM}/.default` }),
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!res.ok) return null;
    const token = ((await res.json()) as { access_token?: string }).access_token;
    return token ? { source: entry.source, app: entry.app, token } : null;
  } catch {
    return null;
  }
}

async function person(): Promise<AzureLogin | null> {
  const { connectedToken } = await import("../connections");
  const token = await connectedToken("azure");
  return token ? { source: "microsoft", app: "", token } : null;
}

/** Every login Azure accepts, the environment's first. */
export async function azureLogins(): Promise<AzureLogin[]> {
  const [apps, signedIn] = await Promise.all([registrations().then((found) => Promise.all(found.map(signIn))), person()]);
  return [...apps, signedIn].filter((login): login is AzureLogin => Boolean(login));
}

async function countResources(token: string, subscription: string) {
  try {
    const res = await fetch(`${ARM}/subscriptions/${subscription}/resources?api-version=2021-04-01`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!res.ok) return -1;
    return ((await res.json()) as { value?: unknown[] }).value?.length ?? 0;
  } catch {
    return -1;
  }
}

let chosen: { key: string; at: number; login: AzureReadLogin } | null = null;

/** The login to read Azure with. A login that sees something is kept for ten minutes, one that sees nothing for one. */
export async function azureReadLogin(): Promise<AzureReadLogin | null> {
  const [subscription, entries, signedIn] = await Promise.all([setting("AZURE_SUBSCRIPTION_ID"), registrations(), person()]);
  const key = [subscription, ...entries.map((entry) => `${entry.tenant}/${entry.app}`), signedIn ? "microsoft" : ""].join(" ");
  if (chosen && chosen.key === key && Date.now() - chosen.at < (chosen.login.sees > 0 ? 600_000 : 60_000)) return chosen.login;
  const logins = await azureLogins();
  if (!logins.length) return null;
  const counted = await Promise.all(logins.map(async (login) => ({ ...login, sees: subscription ? await countResources(login.token, subscription) : -1 })));
  // Equal counts keep the environment's login, which comes first.
  const login = counted.reduce((best, item) => (item.sees > best.sees ? item : best));
  chosen = { key, at: Date.now(), login };
  return login;
}

/** What to tell a person when the logins work and Azure shows them nothing. App ids are not secret. */
export function noAccess(apps: string[]) {
  const names = [...new Set(apps.filter(Boolean))];
  const who = names.length ? ` (app ${names.join(" and app ")})` : "";
  return `Azure accepted the sign-in${who} but shows it no resources. It needs the Reader role on the subscription.`;
}

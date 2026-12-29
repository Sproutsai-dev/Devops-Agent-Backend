import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { secretPresent, storeGet, storeUpsert } from "./core.js";

let siblingEnvFile: Record<string, string> | null = null;

/** A URL from the operations agent env when this console did not store its own. Never returns a password. */
function siblingEnv(name: string) {
  if (!siblingEnvFile) {
    siblingEnvFile = {};
    try {
      const text = readFileSync(resolve(process.cwd(), "../.env"), "utf8");
      for (const line of text.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
        const split = trimmed.indexOf("=");
        const key = trimmed.slice(0, split).trim();
        let value = trimmed.slice(split + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
        if (key && value && /URL|HOST/i.test(key)) siblingEnvFile[key] = value;
      }
    } catch {
      // The agent env is optional.
    }
  }
  return siblingEnvFile[name] || "";
}

/** Last four characters only. The rest of a token or subscription id never leaves this process. */
function maskSecret(value: string) {
  const trimmed = value.trim();
  if (!trimmed) return "";
  if (trimmed.length < 8) return "••••••••";
  return `••••••••${trimmed.slice(-4)}`;
}

/** A secret from this console or the operations-agent env file. Callers may only keep the mask. */
function secretFromEnv(name: string) {
  const own = process.env[name]?.trim();
  if (own) return own;
  try {
    const text = readFileSync(resolve(process.cwd(), "../.env"), "utf8");
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
      const split = trimmed.indexOf("=");
      if (trimmed.slice(0, split).trim() !== name) continue;
      let value = trimmed.slice(split + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
      return value.trim();
    }
  } catch {
    // The agent env is optional.
  }
  return "";
}

function connectedUrl(stored: string | undefined, envNames: string[]) {
  if (stored?.trim()) return stored.trim();
  for (const name of envNames) {
    const value = process.env[name]?.trim() || siblingEnv(name);
    if (value) return value;
  }
  return "";
}

export type IntegrationConfig = {
  id: string;
  jenkinsUrl?: string;
  prometheusUrl?: string;
  grafanaMetricsUrl?: string;
  grafanaLogsUrl?: string;
  githubUrl?: string;
  vmHost?: string;
  acrName?: string;
};

const KEYS = [
  "jenkinsUrl",
  "prometheusUrl",
  "grafanaMetricsUrl",
  "grafanaLogsUrl",
  "githubUrl",
  "vmHost",
  "acrName",
] as const;

export async function getIntegrations(): Promise<IntegrationConfig> {
  return ((await storeGet("integrations", "default")) as IntegrationConfig | null) || { id: "default" };
}

/** Stored URL, or the URL already set in the environment. Passwords are not included. */
export async function visibleIntegrations(): Promise<IntegrationConfig> {
  const stored = await getIntegrations();
  return {
    ...stored,
    jenkinsUrl: connectedUrl(stored.jenkinsUrl, ["JENKINS_URL"]),
    prometheusUrl: connectedUrl(stored.prometheusUrl, ["PROMETHEUS_URL"]),
    grafanaMetricsUrl: connectedUrl(stored.grafanaMetricsUrl, ["GRAFANA_METRICS_URL"]),
    grafanaLogsUrl: connectedUrl(stored.grafanaLogsUrl, ["GRAFANA_LOGS_URL"]),
    vmHost: connectedUrl(stored.vmHost, ["VM_TEST_HOST"]),
    acrName: stored.acrName?.trim() || process.env.AZURE_ACR_NAME?.trim() || secretFromEnv("AZURE_ACR_NAME"),
  };
}

export async function saveIntegrations(patch: Partial<IntegrationConfig>) {
  const current = await getIntegrations();
  const next: IntegrationConfig = { ...current, ...patch, id: "default" };
  await storeUpsert("integrations", "default", next);
  return next;
}

/** URL from the database, then env. Tokens stay in env / Key Vault and are never returned. */
export async function integrationUrl(kind: (typeof KEYS)[number], envNames: string[]) {
  const stored = await getIntegrations();
  const fromDb = stored[kind]?.trim();
  if (fromDb) return fromDb.replace(/\/$/, "");
  for (const name of envNames) {
    const v = process.env[name]?.trim();
    if (v) return v.replace(/\/$/, "");
  }
  return "";
}

export function secretSet(envNames: string[]) {
  return envNames.some((n) => Boolean(process.env[n]?.trim()));
}

export async function integrationStatus() {
  const stored = await getIntegrations();
  return {
    jenkins: { url: stored.jenkinsUrl || "", urlSet: Boolean(connectedUrl(stored.jenkinsUrl, ["JENKINS_URL"])), tokenSet: secretSet(["JENKINS_ADMIN_TOKEN"]) },
    prometheus: { url: stored.prometheusUrl || "", urlSet: Boolean(connectedUrl(stored.prometheusUrl, ["PROMETHEUS_URL"])), tokenSet: false },
    grafana: { url: stored.grafanaMetricsUrl || "", urlSet: Boolean(connectedUrl(stored.grafanaMetricsUrl, ["GRAFANA_METRICS_URL"])), tokenSet: secretSet(["GRAFANA_METRICS_PASSWORD"]) },
    grafana_logs: { url: stored.grafanaLogsUrl || "", urlSet: Boolean(connectedUrl(stored.grafanaLogsUrl, ["GRAFANA_LOGS_URL"])), tokenSet: secretSet(["GRAFANA_LOGS_PASSWORD"]) },
    github: await githubStatus(stored.githubUrl),
    azure: await azureStatus(stored.acrName),
  };
}

/** Sources that belong in the header. VM host and Amaara are not part of this count. */
export function countedSource(source: { id?: string; name?: string }) {
  if (source.id === "vm") return false;
  // A provider that is only planned (Google Cloud) is shown in Integrations but not counted as a source.
  if (source.id === "gcp") return false;
  return !/amaara|amara/i.test(source.name || "");
}

/** A source is connected when a live probe said so, or its URL and token are already in the environment. */
export function sourceIsConnected(source: { id?: string; status?: string }) {
  if (source.status === "ok" || source.status === "connected") return true;
  if (source.id === "jenkins") return Boolean(connectedUrl("", ["JENKINS_URL"]) && (secretFromEnv("JENKINS_ADMIN_TOKEN") || secretSet(["JENKINS_ADMIN_TOKEN"])));
  if (source.id === "prometheus") return Boolean(connectedUrl("", ["PROMETHEUS_URL"]));
  if (source.id === "grafana") return Boolean(connectedUrl("", ["GRAFANA_METRICS_URL"]));
  if (source.id === "grafana_logs") return Boolean(connectedUrl("", ["GRAFANA_LOGS_URL"]));
  if (source.id === "github") return Boolean(secretFromEnv("GITHUB_TOKEN"));
  if (source.id === "azure") return Boolean(secretFromEnv("AZURE_SUBSCRIPTION_ID") && (secretFromEnv("AZURE_CLIENT_SECRET") || secretFromEnv("AZURE_OAUTH_TOKEN")));
  return false;
}

/** GitHub token from the environment or Key Vault. The page receives the mask, never the token. */
async function githubStatus(githubUrl?: string) {
  const fromEnv = secretFromEnv("GITHUB_TOKEN");
  const inVault = fromEnv ? false : await secretPresent("GITHUB_TOKEN");
  const tokenMask = maskSecret(fromEnv) || (inVault ? "••••••••" : "");
  return {
    url: githubUrl || "https://api.github.com",
    urlSet: Boolean(githubUrl || tokenMask),
    tokenSet: Boolean(tokenMask),
    tokenMask,
    oauthReady: secretSet(["GITHUB_CLIENT_ID"]) && secretSet(["GITHUB_CLIENT_SECRET"]),
  };
}

/** Service principal, pasted token, and subscription. Masks only. */
async function azureStatus(acrName?: string) {
  const pasted = secretFromEnv("AZURE_OAUTH_TOKEN");
  const principal = secretFromEnv("AZURE_CLIENT_SECRET");
  const subscription = secretFromEnv("AZURE_SUBSCRIPTION_ID");
  const tokenInVault = pasted || principal ? false : (await secretPresent("AZURE_OAUTH_TOKEN")) || (await secretPresent("AZURE_CLIENT_SECRET"));
  const subscriptionInVault = subscription ? false : await secretPresent("AZURE_SUBSCRIPTION_ID");
  const tokenMask = maskSecret(pasted || principal) || (tokenInVault ? "••••••••" : "");
  const subscriptionMask = maskSecret(subscription) || (subscriptionInVault ? "••••••••" : "");
  // A pasted user token and the service principal secret are different. The label says which one is on screen.
  const tokenLabel = pasted ? "Token" : "Service principal";
  return {
    url: acrName || process.env.AZURE_ACR_NAME?.trim() || secretFromEnv("AZURE_ACR_NAME"),
    urlSet: Boolean(acrName?.trim() || process.env.AZURE_ACR_NAME?.trim() || secretFromEnv("AZURE_ACR_NAME")),
    tokenSet: Boolean(tokenMask),
    tokenMask,
    tokenLabel,
    subscriptionSet: Boolean(subscriptionMask),
    subscriptionMask,
    oauthReady: secretSet(["AZURE_TENANT_ID"]) && secretSet(["AZURE_CLIENT_ID"]) && secretSet(["AZURE_CLIENT_SECRET"]),
  };
}

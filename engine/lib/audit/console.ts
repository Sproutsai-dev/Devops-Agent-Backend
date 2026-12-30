/** The audit with this console's own logins. Tests call securityAudit with stand-ins instead. */
import { auditCloud } from "../decide";
import { firingAlerts, runServerScript, runWindowsCommands } from "../connectors/live";
import { fleetInventory } from "../fleet-inventory";
import { visibleIntegrations } from "../integrations";
import { lookupPublic } from "./dns";
import { securityAudit, type AuditOptions } from "./index";

/** example.com of https://ops.example.com, for a console whose DNS is with a provider the agent cannot read. */
function ownDomain(url: string) {
  try {
    const parts = new URL(url).hostname.split(".");
    return parts.length >= 2 && !/^\d+$/.test(parts[parts.length - 1]) ? [parts.slice(-2).join(".")] : [];
  } catch {
    return [];
  }
}

export function consoleAudit(options: AuditOptions) {
  return securityAudit(options, {
    cloud: auditCloud,
    machines: async () => (await fleetInventory(true)).machines,
    // The live view shows that the checks run, not the script or its raw answer.
    run: (machine, script) => runServerScript(machine, script, "", { command: "security checks (read-only)", output: false }),
    runWindows: (machine, commands) => runWindowsCommands(machine, commands, { command: "security checks (read-only)", output: false }),
    resolve: async (host) => (await lookupPublic(host, "A"))?.values || [],
    monitoring: async () => {
      const urls = await visibleIntegrations();
      return { tools: { prometheus: urls.prometheusUrl, grafana: urls.grafanaMetricsUrl, grafanaLogs: urls.grafanaLogsUrl, jenkins: urls.jenkinsUrl }, alerts: firingAlerts };
    },
    domains: () => ownDomain(process.env.APP_PUBLIC_URL || process.env.API_PUBLIC_URL || ""),
  });
}

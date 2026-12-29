const DISPLAY_NAMES: Record<string, string> = {
  "elastic-node-1": "Windows node -1",
  "elastic-node-2": "Windows node -2",
};

/** One menu name per host. App VMs fold into the environment. Database VMs stay separate. */
export function canonicalServerName(name: string) {
  const clean = name.trim().replace(/:\d+$/, "");
  const lower = clean.toLowerCase();
  if (!clean || clean === "All" || clean.startsWith("$") || lower === "prometheus-server") return "";
  // sprouts-test-db-vm and sprouts-prod-db-vm are their own machines.
  if (lower.startsWith("sprouts-test") && lower.includes("db")) return "sprouts-test-db";
  if (lower.startsWith("sprouts-prod") && lower.includes("db")) return "sprouts-prod-db";
  if (lower.startsWith("sprouts-test")) return "sprouts-test";
  if (lower.startsWith("sprouts-prod")) return "sprouts-prod";
  if (lower.startsWith("metantz")) return "metantz";
  return clean;
}

/** Label shown in the menu. The stored value stays the Prometheus instance name. */
export function displayServerName(name: string) {
  const canonical = canonicalServerName(name);
  return DISPLAY_NAMES[canonical] || canonical || name;
}

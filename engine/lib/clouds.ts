/**
 * Cloud providers the console knows about. Each one is a connector (header count, Test connection, Agent map)
 * plus a card in Settings, Integrations. Adding a provider: one entry here, a probe in live.ts, a status route.
 */
export type CloudId = "azure" | "aws" | "gcp";

export type CloudProvider = {
  id: CloudId;
  name: string;
  /** Shown on the connector until the first probe. */
  note: string;
  /** False while the provider is only planned: shown as "not connected", left out of the header count. */
  available: boolean;
  /** How credentials are given to the backend. Never typed into the console. */
  setup: string;
};

export const CLOUD_PROVIDERS: CloudProvider[] = [
  {
    id: "azure",
    name: "Azure",
    note: "ARM + Cost Management via the Key Vault service principal.",
    available: true,
    setup: "AZURE_SUBSCRIPTION_ID with the service principal (AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_CLIENT_SECRET) in the environment or Key Vault, or Connect with Microsoft.",
  },
  {
    id: "aws",
    name: "AWS",
    note: "Every enabled region; global services (IAM, Route 53, CloudFront, Cost Explorer) once.",
    available: true,
    setup:
      "In the backend: AWS_OPS_PROFILE (an AWS CLI profile), Key Vault secrets aws-access-key-id / aws-secret-access-key, AWS_OPS_ACCESS_KEY_ID / AWS_OPS_SECRET_ACCESS_KEY, or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY in its .env. Then restart the backend.",
  },
  {
    id: "gcp",
    name: "Google Cloud",
    note: "Not connected yet. Planned: a service account JSON kept in Key Vault.",
    available: false,
    setup:
      "Planned: a service account with the Viewer role (and narrower write roles where wanted), its JSON key stored in Key Vault as gcp-service-account-json, and GCP_PROJECT_IDS listing the projects to read. Not wired yet.",
  },
];

export function cloudProvider(id: string) {
  return CLOUD_PROVIDERS.find((p) => p.id === id);
}

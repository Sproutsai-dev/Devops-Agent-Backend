/** Copy for notifications, emails, and success or error messages. Callers fill the blanks. Values are never secrets. */

export type MessageTemplate = {
  id: string;
  kind: "notification" | "email" | "result";
  workflow: string;
  title: string;
  body: string;
};

export function fillTemplate(text: string, blanks: Record<string, string>) {
  let next = text;
  for (const [key, value] of Object.entries(blanks)) next = next.replaceAll(`{{${key}}}`, value || "");
  return next;
}

/** In-app notices. The title is the bell line. */
export const NOTICE_TEMPLATES: Record<string, { title: string; summary: string; body: string; href: string }> = {
  source: {
    title: "{{count}} of {{total}} sources are not connected",
    summary: "{{count}} sources need a URL or a token.",
    body: "{{lines}}",
    href: "/settings?tab=integration",
  },
  health: {
    title: "{{service}} is {{status}}",
    summary: "{{service}} failed the health check.",
    body: "{{service}} is {{status}}. Open Service health and start an investigation.",
    href: "/health",
  },
  investigation_done: {
    title: "Investigation finished",
    summary: "The report for {{service}} is ready.",
    body: "The investigation of {{service}} finished and the report is saved. Open the chat to read it.",
    href: "/inbox",
  },
  investigation_failed: {
    title: "Investigation failed",
    summary: "The investigation of {{service}} stopped.",
    body: "The investigation of {{service}} did not finish. Open the chat to see which step stopped.",
    href: "/inbox",
  },
  failure: {
    title: "{{workflow}} failed",
    summary: "{{workflow}} for {{service}} failed.",
    body: "{{workflow}} for {{service}} failed. Open Approvals if a plan is still waiting, or the chat for the step that stopped.",
    href: "/inbox",
  },
  success: {
    title: "{{workflow}} finished",
    summary: "{{workflow}} for {{service}} finished.",
    body: "{{workflow}} for {{service}} finished successfully.",
    href: "/inbox",
  },
  error: {
    title: "A step failed",
    summary: "{{summary}}",
    body: "{{body}}",
    href: "/inbox",
  },
};

/** Approval and incident mail. Approval rows go to admins. Incident rows go to the team (TEAM_ALERT_EMAIL) and the admins. */
export const EMAIL_TEMPLATES: MessageTemplate[] = [
  {
    id: "email-approval",
    kind: "email",
    workflow: "approval",
    title: "Approve {{workflow}} · {{service}}",
    body: "{{related}}\n\nApprove (starts the run): {{link}}\nThis approval can be used once — email or the console, not both.",
  },
  {
    id: "email-user-change",
    kind: "email",
    workflow: "user_change",
    title: "Approve user change · {{email}}",
    body: "What: create or update operator\nName: {{name}}\nEmail: {{email}}\nRole: {{role}}\nRequested by: {{requester}}\nOpen the console Approvals tab to approve once.\n{{console}}",
  },
  {
    id: "email-sources",
    kind: "email",
    workflow: "sources",
    title: "{{count}} of {{total}} sources are not connected",
    body: "{{lines}}\nOpen Settings, Integrations, and choose Test live on a source to check it again.",
  },
  {
    id: "email-health",
    kind: "email",
    workflow: "health",
    title: "{{headline}}",
    body: "{{lines}}\n\nOpen Service health and choose Investigate for the live trace.\nServices whose secrets are not configured stay unmonitored and do not send this mail.",
  },
  {
    id: "email-release-problem",
    kind: "email",
    workflow: "release_problem",
    title: "{{count}} failed in the {{workflow}}",
    body: "{{lines}}\n\n{{running}}\n\nOpen the chat of this release in the console for the full report and the logs.",
  },
];

/** In-app approval copy, one row per workflow. */
export const NOTIFY_TEMPLATES: MessageTemplate[] = [
  {
    id: "tpl-staging",
    kind: "notification",
    workflow: "staging",
    title: "Confirm staging deploy",
    body: "{{requester}} asked to deploy {{service}} to staging.\nJobs: {{jobs}}\nPrompt: {{prompt}}",
  },
  {
    id: "tpl-patch_release",
    kind: "notification",
    workflow: "patch_release",
    title: "Approve patch release",
    body: "{{requester}} asked for a patch release of {{service}}.\nJobs: {{jobs}}\nPrompt: {{prompt}}",
  },
  {
    id: "tpl-investigate",
    kind: "notification",
    workflow: "investigate",
    title: "Investigation started",
    body: "{{requester}} asked why {{service}} is slow.\nPrompt: {{prompt}}",
  },
  {
    id: "tpl-candidate_platform",
    kind: "notification",
    workflow: "candidate_platform",
    title: "Confirm candidate-platform deploy",
    body: "{{requester}} asked to deploy {{service}} to candidate platform.\nJobs: {{jobs}}",
  },
  {
    id: "tpl-single_service_release",
    kind: "notification",
    workflow: "single_service_release",
    title: "Approve GOLD release",
    body: "{{requester}} asked for a GOLD release of {{service}}.\nJobs: {{jobs}}",
  },
  {
    id: "tpl-rollback",
    kind: "notification",
    workflow: "rollback",
    title: "Approve rollback",
    body: "{{requester}} asked to roll back {{service}}.\nJobs: {{jobs}}",
  },
  {
    id: "tpl-cost_report",
    kind: "notification",
    workflow: "cost_report",
    title: "Cost report",
    body: "{{requester}} asked for a cost report.\nPrompt: {{prompt}}",
  },
  {
    id: "tpl-ssh",
    kind: "notification",
    workflow: "ssh",
    title: "Admin approval needed",
    body: "{{requester}} asked to run a write on {{service}}.\nPrompt: {{prompt}}\nNothing runs until an admin approves it.",
  },
  {
    id: "tpl-default",
    kind: "notification",
    workflow: "default",
    title: "Admin approval needed",
    body: "{{requester}} asked to run {{workflow}} on {{service}}.\nJobs: {{jobs}}\nPrompt: {{prompt}}",
  },
];

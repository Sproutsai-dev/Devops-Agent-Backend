/** Values an operator sets once. A patch release uses the branch saved here. */

export type StandardValue = { name: string; value: string };

/**
 * Which image a single-service full release promotes to GOLD.
 * latest: the image the `latest` tag points to (default). The previous GOLD is ignored.
 * newest: the most recently pushed tagged image of the service in the registry.
 * named: only a tag named in the request.
 * Whichever is chosen, its digest is retagged GOLD, pushed, written to the prod pipeline and deployed.
 */
export type ImagePolicy = "newest" | "latest" | "named";

const POLICIES: ImagePolicy[] = ["latest", "newest", "named"];

/** Values saved before this change used gold_at_approval. They now mean the image tagged latest. */
function normalPolicy(value: unknown): ImagePolicy {
  const text = String(value || "");
  if (text === "gold_at_approval" || !text) return "latest";
  return (POLICIES as string[]).includes(text) ? (text as ImagePolicy) : "latest";
}

export type Standards = {
  patchBranch: string;
  extras: StandardValue[];
  imagePolicy: ImagePolicy;
  /** A production change needs a second admin when more than one admin exists. */
  secondAdminForProd: boolean;
};

const EMPTY: Standards = { patchBranch: "", extras: [], imagePolicy: "latest", secondAdminForProd: false };

let current: Standards = { ...EMPTY };

/** The branch a patch release is allowed to use. Empty until Settings has one. */
export function patchReleaseBranch() {
  return current.patchBranch;
}

export function getStandards(): Standards {
  return {
    patchBranch: current.patchBranch,
    extras: current.extras.map((item) => ({ ...item })),
    imagePolicy: normalPolicy(current.imagePolicy),
    secondAdminForProd: Boolean(current.secondAdminForProd),
  };
}

export function imagePolicy(): ImagePolicy {
  return normalPolicy(current.imagePolicy);
}

/**
 * Every value added with "Add a value", read fresh each time a plan is made. Nothing in code lists them.
 * A value whose name matches a parameter of the Jenkins job being built is passed to that build.
 */
export function standardValues(): StandardValue[] {
  return current.extras.map((item) => ({ ...item }));
}

/** Standard values as step args. The "param." prefix keeps them apart from the step's own args. */
export function standardParamArgs(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const item of current.extras) out[`param.${item.name}`] = item.value;
  return out;
}

/** One line for the planner, so Claude reads the saved values instead of a list written in code. */
export function standardsBrief() {
  const lines = [
    current.patchBranch ? `patch release branch = ${current.patchBranch}` : "",
    `single-service release image = ${normalPolicy(current.imagePolicy)}`,
    ...current.extras.map((item) => `${item.name} = ${item.value}`),
  ].filter(Boolean);
  return lines.length ? `Standard values saved by an admin in Settings (use these, do not guess them): ${lines.join("; ")}.` : "";
}

export function secondAdminForProd() {
  return Boolean(current.secondAdminForProd) || /^(1|on|true)$/i.test(process.env.REQUIRE_SECOND_ADMIN_FOR_PROD || "");
}

function cleanBranch(value: string) {
  const text = value.trim();
  if (!text) return "";
  if (!/^[A-Za-z0-9._/-]{1,120}$/.test(text)) return null;
  return text;
}

/** Keep a short list of named values. A bad patch branch is rejected instead of stored. */
export function applyStandards(input: { patchBranch?: unknown; extras?: unknown; imagePolicy?: unknown; secondAdminForProd?: unknown }): { standards: Standards } | { error: string } {
  const branch = cleanBranch(String(input.patchBranch ?? ""));
  if (branch === null) {
    return { error: "The patch release branch can use letters, numbers, dots, slashes, and hyphens." };
  }
  const extras: StandardValue[] = [];
  const rows = Array.isArray(input.extras) ? input.extras : [];
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const name = String((row as { name?: unknown }).name || "").trim().slice(0, 40);
    const value = String((row as { value?: unknown }).value || "").trim().slice(0, 200);
    if (!name || !value) continue;
    if (!/^[A-Za-z0-9 ._-]+$/.test(name)) continue;
    if (extras.some((item) => item.name.toLowerCase() === name.toLowerCase())) continue;
    extras.push({ name, value });
    if (extras.length >= 12) break;
  }
  const asked = String(input.imagePolicy ?? current.imagePolicy ?? "latest");
  if (![...POLICIES, "gold_at_approval"].includes(asked)) return { error: "The image policy must be latest, newest or named." };
  const policy = normalPolicy(asked);
  const second = input.secondAdminForProd === undefined ? Boolean(current.secondAdminForProd) : Boolean(input.secondAdminForProd);
  current = { patchBranch: branch, extras, imagePolicy: policy, secondAdminForProd: second };
  return { standards: getStandards() };
}

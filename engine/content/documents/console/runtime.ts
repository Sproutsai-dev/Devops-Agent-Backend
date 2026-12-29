/** Excerpt: one-shot plan approval. Writes cannot replay from email and console. */
export async function approve(runId: string, principal: { role: string }, planHash: string) {
  if (run.state !== "awaiting_approval") throw new Error("already decided");
  const pending = approvals.find((a) => a.status === "pending" && a.plan_hash === planHash);
  if (!pending) throw new Error("already decided");
  pending.status = "decided";
  run.state = "running";
  await finish(runId);
}

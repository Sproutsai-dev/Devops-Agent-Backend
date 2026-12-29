import { operatorFromSession, readSessionToken } from "./operators";
import type { Principal } from "./engine/runtime";

const NO_STORE = { "cache-control": "private, no-store" };

/**
 * The person behind a request: a signed, unexpired JWT whose session is still open. The role comes from the operator
 * directory, not from the token, so a changed role counts at once. Anything else is a 401; there is no guest.
 */
export async function principalFrom(request: Request): Promise<Principal | Response> {
  let signedIn: Awaited<ReturnType<typeof operatorFromSession>>;
  try {
    signedIn = await operatorFromSession(readSessionToken(request));
  } catch {
    // The database did not answer. That does not sign anyone out.
    return Response.json({ detail: "The sign-in could not be checked. Try again in a moment." }, { status: 503, headers: NO_STORE });
  }
  if (!signedIn) return Response.json({ detail: "Sign in required." }, { status: 401, headers: NO_STORE });
  return {
    userId: signedIn.id,
    role: signedIn.role,
    name: signedIn.name,
    email: signedIn.email,
    // The deployment decides the stage. Signing in with a password is not a preview.
    stage: process.env.OPS_STAGE === "preview" ? "preview" : "production",
  };
}

/** True when principalFrom returned a signed-in operator rather than an HTTP error. */
export function isPrincipal(value: Principal | Response): value is Principal {
  return !(value instanceof Response);
}

/**
 * Refuse state-changing requests that a browser tagged as cross-site.
 * Missing Sec-Fetch-Site is allowed so non-browser clients still work;
 * never compare Origin to Host (proxies rewrite Host).
 */
export function refuseCrossSite(request: Request): Response | null {
  if (request.method === "GET" || request.method === "HEAD" || request.method === "OPTIONS") return null;
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") {
    return Response.json({ detail: "cross-site write refused" }, { status: 403, headers: NO_STORE });
  }
  return null;
}

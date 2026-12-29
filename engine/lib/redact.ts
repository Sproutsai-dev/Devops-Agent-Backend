/** Drop secrets before a command result is stored on a report or shown in the live terminal. */
export function redactSecrets(text: string) {
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "(redacted key)")
    // The whole "Authorization: Bearer x" first, or only the word Bearer would be taken for the secret.
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, "$1 (redacted)")
    .replace(/(password|token|secret|authorization|api[_-]?key|access[_-]?key|account[_-]?key)(["']?\s*[:=]\s*["']?)(?!(?:Bearer|Basic) \(redacted\))[^\s"',]+/gi, "$1$2(redacted)")
    .replace(/(--(?:password|token|secret)[ =])\S+/gi, "$1(redacted)")
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s:@/]+:[^\s@/]+@/gi, "$1(redacted)@")
    .replace(/Bearer\s+\S+/gi, "Bearer (redacted)");
}

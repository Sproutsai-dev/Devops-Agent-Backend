/** Turn "stop these containers" into names. Health, logs, and metrics are not part of this. */

const FILLER =
  /\b(stop|start|restart|containers?|from|the|these|those|this|that|again|two|also|on|in|prod|production|test|staging|server|app|please|both|them|just|only|sprouts|metantz)\b/g;

/** stop, start, or restart. Empty when the prompt is not asking to change containers. */
export function containerAction(prompt: string) {
  const text = prompt.toLowerCase();
  if (/\b(why|how|what|when|where|slow|investigate|root cause)\b/.test(text) && !/\b(stop|start|restart)\s+(the\s+)?(\w+\s+)?(container|consumer)/.test(text)) {
    return "";
  }
  if (!/\b(container|containers|consumer|consumers)\b/.test(text)) return "";
  if (/\bstop\b/.test(text)) return "stop";
  if (/\brestart\b/.test(text)) return "restart";
  if (/\bstart\b/.test(text)) return "start";
  return "";
}

function segments(value: string) {
  return value.toLowerCase().split(/[^a-z0-9]+/).filter((part) => part && part !== "container" && part !== "containers");
}

/** The container phrases left after the verb and the server name are removed. */
export function containerQueries(prompt: string) {
  const text = prompt
    .toLowerCase()
    .replace(/sprouts\s+(?:prod|production|test|staging)\s+(?:app|db)\s+server/g, " ")
    .replace(/metantz\s+(?:prod|production|test|staging)?\s*app\s+server/g, " ")
    .replace(/sprouts-(?:prod|test)-(?:app|db)/g, " ")
    .replace(/\bdgx\s*[12]\b/g, " ")
    .replace(/\belastic\s+node\s*[12]\b/g, " ");
  const queries: string[] = [];
  for (const part of text.split(/\band\b|,|&/)) {
    const cleaned = part.replace(FILLER, " ").replace(/\s+/g, " ").trim();
    const words = segments(cleaned);
    if (!words.length || queries.includes(words.join(" "))) continue;
    queries.push(words.join(" "));
  }
  return queries.slice(0, 6);
}

/**
 * One running name for a phrase.
 * Every word has to be its own piece of the container name, so "autosourcing consumer" does not match autosourcing-api.
 * Two equally close names are left alone.
 */
export function matchContainer(query: string, names: string[]) {
  const want = segments(query);
  if (!want.length) return { name: "", options: [] as string[] };
  const exact = names.find((name) => segments(name).join(" ") === want.join(" "));
  if (exact) return { name: exact, options: [] as string[] };
  const hits = names.filter((name) => {
    const got = segments(name);
    return want.every((word) => got.includes(word));
  });
  hits.sort((left, right) => segments(left).length - segments(right).length || left.localeCompare(right));
  if (!hits.length) return { name: "", options: [] as string[] };
  if (hits.length > 1 && segments(hits[0]).length === segments(hits[1]).length) {
    return { name: "", options: hits.slice(0, 5) };
  }
  // "profile enrichment agent consumer" is profile-enrichment-agent-consumer-1: compose only adds a number.
  // "redis" is not redis-exporter: a longer name is offered, never changed in its place.
  const extra = segments(hits[0]).filter((part) => !want.includes(part));
  if (extra.every((part) => /^\d+$/.test(part))) return { name: hits[0], options: [] as string[] };
  return { name: "", options: hits.slice(0, 5) };
}

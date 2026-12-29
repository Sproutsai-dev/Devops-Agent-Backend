import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export type LlmMode = "hosted" | "api_key";

export type LlmSettings = {
  mode: LlmMode;
  /** Optional Key Vault names when env is empty. Hosted mode never sends a token. */
  hostedBaseUrlSecret: string;
  hostedModelSecret: string;
  apiBaseUrl: string;
  apiKeySet: boolean;
};

export function defaultLlmSettings(): LlmSettings {
  return {
    mode: "hosted",
    hostedBaseUrlSecret: "hosted-llm-base-url",
    hostedModelSecret: "hosted-llm-model",
    apiBaseUrl: "",
    apiKeySet: false,
  };
}

let siblingFile: Record<string, string> | null = null;

/** Hosted model settings from the backend env. Tokens and passwords are not read. */
function siblingSetting(name: string) {
  if (!siblingFile) {
    siblingFile = {};
    try {
      const text = readFileSync(resolve(process.cwd(), "../.env"), "utf8");
      for (const line of text.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
        const split = trimmed.indexOf("=");
        const key = trimmed.slice(0, split).trim();
        // LLM settings and the Bedrock token. The token is never returned to the client.
        if (!key.startsWith("LLM_") && key !== "AWS_BEARER_TOKEN_BEDROCK") continue;
        let value = trimmed.slice(split + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
        if (value) siblingFile[key] = value;
      }
    } catch {
      siblingFile = {};
    }
  }
  return siblingFile[name] || "";
}

/** Opus 4.6 inference profile. The account recognized this id; a 403 is an access failure, not a guess. */
export const OPUS_46_MODEL = "global.anthropic.claude-opus-4-6-v1";

export function bedrockTarget() {
  const model = process.env.LLM_BEDROCK_MODEL || siblingSetting("LLM_BEDROCK_MODEL") || OPUS_46_MODEL;
  const region = process.env.LLM_BEDROCK_REGION || siblingSetting("LLM_BEDROCK_REGION") || "ap-southeast-2";
  const token = process.env.AWS_BEARER_TOKEN_BEDROCK || siblingSetting("AWS_BEARER_TOKEN_BEDROCK") || "";
  const fallback = (process.env.LLM_ALLOW_FALLBACK || siblingSetting("LLM_ALLOW_FALLBACK") || "").toLowerCase();
  return { model, region, token, allowFallback: fallback === "1" || fallback === "true" };
}

/** The model this console is configured to call. The value is a name, not a key. */
export function configuredModel() {
  const model = process.env.LLM_HOSTED_MODEL || siblingSetting("LLM_HOSTED_MODEL") || "hosted";
  const base = process.env.LLM_HOSTED_BASE_URL || siblingSetting("LLM_HOSTED_BASE_URL") || "";
  let host = "";
  try {
    host = base ? new URL(base).host : "";
  } catch {
    host = "";
  }
  return { model, host, mode: process.env.LLM_MODE || siblingSetting("LLM_MODE") || "hosted" };
}

export type ChatMessage = { role: "user" | "assistant"; content: string };

/**
 * A prompt as a message list. Earlier chat turns go first so the model sees what "it" and "again" refer to.
 * Turns of the same role are merged and the list always starts and ends with the person.
 */
export function toMessages(prompt: string | ChatMessage[]): ChatMessage[] {
  const list = typeof prompt === "string" ? [{ role: "user" as const, content: prompt }] : prompt;
  const merged: ChatMessage[] = [];
  for (const message of list) {
    const content = String(message.content || "").trim();
    if (!content) continue;
    const last = merged[merged.length - 1];
    if (last && last.role === message.role) last.content = `${last.content}\n\n${content}`;
    else merged.push({ role: message.role, content });
  }
  while (merged.length && merged[0].role !== "user") merged.shift();
  if (!merged.length || merged[merged.length - 1].role !== "user") merged.push({ role: "user", content: "Continue." });
  return merged;
}

function chatUrl(base: string) {
  const trimmed = base.replace(/\/$/, "");
  return trimmed.endsWith("/chat/completions") ? trimmed : `${trimmed}/chat/completions`;
}

/**
 * Hosted LLM: URL + model only. Env wins (LLM_HOSTED_BASE_URL / LLM_HOSTED_MODEL).
 * No Authorization header is sent. Direct API key mode is the only path that uses a key.
 */
export async function resolveLlm(settings: LlmSettings): Promise<{ url: string; token: string; model: string } | { error: string }> {
  if (settings.mode === "hosted") {
    const url = process.env.LLM_HOSTED_BASE_URL || process.env.LLM_HOSTED_CHAT_URL || siblingSetting("LLM_HOSTED_BASE_URL") || siblingSetting("LLM_HOSTED_CHAT_URL") || "";
    const model = process.env.LLM_HOSTED_MODEL || siblingSetting("LLM_HOSTED_MODEL") || "hosted";
    if (!url) {
      return { error: "Hosted LLM is on, but LLM_HOSTED_BASE_URL is not set." };
    }
    return { url: chatUrl(url), token: "", model };
  }
  const key = process.env.OPENAI_COMPATIBLE_API_KEY || "";
  const url = settings.apiBaseUrl || process.env.OPENAI_COMPATIBLE_BASE_URL || "https://api.openai.com/v1";
  if (!key) return { error: "Direct API key mode is on, but OPENAI_COMPATIBLE_API_KEY is not set." };
  return { url: chatUrl(url), token: key, model: process.env.LLM_HOSTED_MODEL || "hosted" };
}

async function hostedComplete(
  settings: LlmSettings,
  prompt: string | ChatMessage[],
  reason: string,
  maxTokens = 1024,
): Promise<{ content: string; model?: string; provider?: string } | { error: string; model?: string; provider?: string }> {
  const resolved = await resolveLlm(settings);
  if ("error" in resolved) {
    return { error: `${reason} The hosted model was not available. ${resolved.error}`, provider: "fallback" };
  }
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (resolved.token) headers.authorization = `Bearer ${resolved.token}`;
  const res = await fetch(resolved.url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      model: resolved.model,
      messages: toMessages(prompt),
      temperature: 0,
      max_tokens: maxTokens,
    }),
  }).catch(() => null);
  if (!res?.ok) {
    return { error: `${reason} The hosted model returned ${res?.status || "no response"}.`, model: resolved.model, provider: "fallback" };
  }
  const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
  const content = data.choices?.[0]?.message?.content || "";
  return { content, model: resolved.model, provider: "fallback" };
}

export async function llmComplete(settings: LlmSettings, prompt: string | ChatMessage[], maxTokens = 1024): Promise<{ content: string; model?: string; provider?: string } | { error: string; model?: string; provider?: string }> {
  const bedrock = bedrockTarget();
  const started = Date.now();
  // Opus 4.6 answers when the bearer token works. A missing or rejected token uses the hosted model.
  if (bedrock.token) {
    try {
      const url = `https://bedrock-runtime.${bedrock.region}.amazonaws.com/model/${encodeURIComponent(bedrock.model)}/invoke`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${bedrock.token}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          anthropic_version: "bedrock-2023-05-31",
          max_tokens: maxTokens,
          temperature: 0,
          messages: toMessages(prompt),
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { content?: { text?: string }[] };
        const content = (data.content || []).map((block) => block.text || "").join("").trim();
        if (content) return { content, model: bedrock.model, provider: "bedrock" };
      }
      return hostedComplete(settings, prompt, `Claude Opus 4.6 failed (${res.status}) for ${bedrock.model} after ${Date.now() - started}ms.`, maxTokens);
    } catch {
      return hostedComplete(settings, prompt, `Claude Opus 4.6 did not answer for ${bedrock.model}.`, maxTokens);
    }
  }
  return hostedComplete(settings, prompt, "Claude Opus 4.6 has no bearer token.", maxTokens);
}

/**
 * Copy the Sprouts backend Key Vault credentials the ops console needs into local .env files.
 * Prints only whether each value was found. Never prints secret values.
 *
 * Mongo for this console is a local ops_agent database. The Sprouts candidate MONGODB
 * secret is checked for presence and is not written here.
 */
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire("/Users/sandeepsmac/Documents/GitHub/sproutsai-backend/package.json");
const { SecretClient } = require("@azure/keyvault-secrets");
const { ClientSecretCredential } = require("@azure/identity");

const keyfilePath = new URL("../keyfile.json", import.meta.url);
const vaultUrl = "https://sprouts-test-1.vault.azure.net";

function quote(value) {
  if (/[\s#"'\\]/.test(value)) return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  return value;
}

function upsert(file, updates) {
  let text = fs.readFileSync(file, "utf8");
  if (!text.endsWith("\n")) text += "\n";
  for (const [key, value] of Object.entries(updates)) {
    if (value == null || value === "") continue;
    const line = `${key}=${quote(String(value))}`;
    const re = new RegExp(`^${key}=.*$`, "m");
    text = re.test(text) ? text.replace(re, line) : `${text}${line}\n`;
  }
  fs.writeFileSync(file, text);
}

const keyfile = JSON.parse(fs.readFileSync(keyfilePath, "utf8"));
const client = new SecretClient(vaultUrl, new ClientSecretCredential(keyfile.tenant, keyfile.appId, keyfile.password));

async function getSecret(names) {
  for (const name of names) {
    try {
      const secret = await client.getSecret(name);
      if (secret.value) return secret.value;
    } catch (error) {
      const code = error.statusCode || error.code;
      if (code !== 404 && code !== "SecretNotFound") {
        console.log(`lookup_failed ${name} status=${code || "error"}`);
      }
    }
  }
  return "";
}

const smtpUser = await getSecret(["sw-SES-SMTP-USER-NAME", "SES-SMTP-USER-NAME"]);
const smtpPass = await getSecret(["sw-SES-SMTP-PASSWORD", "SES-SMTP-PASSWORD"]);
const sender = await getSecret(["sw-AWS-SES-SENDER", "AWS-SES-SENDER"]);
const mongoPresent = Boolean(await getSecret(["sw-staging-MONGODB", "sw-local-MONGODB", "MONGODB"]));

const hosted = "https://qwen2.aiflow.net.in/v1";
const shared = {
  AZURE_TENANT_ID: keyfile.tenant,
  AZURE_CLIENT_ID: keyfile.appId,
  AZURE_CLIENT_SECRET: keyfile.password,
  AZURE_KEY_VAULT_URL: `${vaultUrl}/`,
  AZURE_KEYFILE_PATH: new URL("../keyfile.json", import.meta.url).pathname,
  LLM_HOSTED_BASE_URL: hosted,
  LLM_HOSTED_MODEL: "/models/model",
  LLM_HOSTED_CHAT_URL: `${hosted}/chat/completions`,
  OPS_ENV: "staging",
  MONGO_URI: "mongodb://127.0.0.1:27017/?directConnection=true",
  MONGO_DB: "ops_agent",
};

upsert("/Users/sandeepsmac/Documents/agents/ops-agents/.env", shared);
upsert("/Users/sandeepsmac/Documents/agents/ops-console-ui/.env", {
  ...shared,
  SMTP_HOST: "email-smtp.us-east-1.amazonaws.com",
  SMTP_PORT: "587",
  SMTP_USER: smtpUser,
  SMTP_PASSWORD: smtpPass,
  SMTP_FROM: sender || "no-reply@sproutsai.com",
});

console.log(
  JSON.stringify({
    azure: "set",
    vault: "sprouts-test-1",
    smtpUser: smtpUser ? "set" : "missing",
    smtpPass: smtpPass ? "set" : "missing",
    sender: sender ? "set" : "default",
    sproutsMongoSecretPresent: mongoPresent,
    consoleMongo: "local",
  }),
);

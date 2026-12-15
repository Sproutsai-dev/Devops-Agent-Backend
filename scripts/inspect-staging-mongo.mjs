/**
 * Read the staging MongoDB schema from Key Vault.
 * Prints database name, collections, counts, indexes, and field names.
 * Never prints the connection string or document values.
 */
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire("/Users/sandeepsmac/Documents/GitHub/sproutsai-backend/package.json");
const { SecretClient } = require("@azure/keyvault-secrets");
const { ClientSecretCredential } = require("@azure/identity");
const { MongoClient } = require("/Users/sandeepsmac/Documents/agents/ops-console-ui/node_modules/mongodb");

const keyfile = JSON.parse(fs.readFileSync(new URL("../keyfile.json", import.meta.url), "utf8"));
const vaultUrl = "https://sprouts-test-1.vault.azure.net";
const client = new SecretClient(vaultUrl, new ClientSecretCredential(keyfile.tenant, keyfile.appId, keyfile.password));

function redact(text) {
  return String(text).replace(/mongodb(\+srv)?:\/\/\S+/gi, "mongodb://(redacted)");
}

async function getSecret(names) {
  for (const name of names) {
    try {
      const secret = await client.getSecret(name);
      if (secret.value) return { name, value: secret.value };
    } catch (error) {
      const code = error.statusCode || error.code;
      if (code !== 404 && code !== "SecretNotFound") {
        console.log(`lookup_failed ${name} status=${code || "error"}`);
      }
    }
  }
  return null;
}

function fieldPaths(value, prefix = "", depth = 0) {
  if (!value || typeof value !== "object" || value instanceof Date || depth > 2) return [];
  const paths = [];
  for (const key of Object.keys(value)) {
    if (key === "_id") continue;
    const path = prefix ? `${prefix}.${key}` : key;
    paths.push(path);
    const child = value[key];
    if (child && typeof child === "object" && !Array.isArray(child) && !(child instanceof Date)) {
      paths.push(...fieldPaths(child, path, depth + 1));
    }
  }
  return paths;
}

const found = await getSecret(["sw-staging-MONGODB", "sw-local-MONGODB", "MONGODB"]);
if (!found) {
  console.log(JSON.stringify({ vault: "sprouts-test-1", env: "staging", mongodb: "missing" }));
  process.exit(1);
}

const mongo = new MongoClient(found.value, { serverSelectionTimeoutMS: 8000, connectTimeoutMS: 8000 });
try {
  await mongo.connect();
  // The staging login cannot read the cluster config database, so only the database named in the secret is described.
  const databaseNames = [mongo.db().databaseName];

  const databases = [];
  for (const name of databaseNames) {
    const db = mongo.db(name);
    const collections = await db.listCollections().toArray();
    const described = [];
    for (const collection of collections.slice(0, 40)) {
      const handle = db.collection(collection.name);
      const count = await handle.estimatedDocumentCount().catch(() => null);
      const sample = await handle.findOne({});
      const indexes = await handle.indexes().catch(() => []);
      described.push({
        name: collection.name,
        count,
        fields: fieldPaths(sample).slice(0, 40),
        indexes: indexes.map((index) => index.name),
      });
    }
    databases.push({
      name,
      collections: collections.length,
      shown: described,
    });
  }

  console.log(JSON.stringify({ vault: "sprouts-test-1", env: "staging", secret: found.name, databases }, null, 2));
} catch (error) {
  console.log(JSON.stringify({ vault: "sprouts-test-1", env: "staging", secret: found.name, error: redact(error.message || error) }));
  process.exit(1);
} finally {
  await mongo.close().catch(() => undefined);
}

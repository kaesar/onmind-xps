// Azure Key Vault Secrets facade (REST subset compatible with SecretClient).
// Reuses the existing XPS store, encryption envelopes and version ids.
//
// Mapping:
//   Key Vault secret name -> XPS secret name (^[A-Za-z0-9-]{1,127}$ only)
//   Key Vault version      -> XPS versionId (UUID v4)
//   value                  -> decrypted secretString, or base64 for binary secrets
//   tags/description/kv    -> secret-level metadata in the store entry
// No soft-delete/recover/purge in this MVP; DELETE removes the entry.

import { Hono } from "hono";
import { seal, open } from "../crypto.js";
import { nowIso, newVersionId, encodeToken, decodeToken } from "../ids.js";
import { validateTags } from "../validate.js";
import { createAzureAuth } from "./auth.js";

const KV_NAME_RE = /^[A-Za-z0-9-]{1,127}$/;
const DEFAULT_MAXRESULTS = 25;
const MAX_MAXRESULTS = 100;

function httpError(status, code, message) {
  const e = new Error(message);
  e.status = status;
  e.kvCode = code;
  return e;
}

function kvError(c, status, code, message) {
  return c.json({ error: { code, message } }, status);
}

function validateKvName(name) {
  const v = String(name || "");
  if (!KV_NAME_RE.test(v)) {
    throw httpError(
      400,
      "BadParameter",
      "The secret name is invalid (use 1-127 alphanumeric characters or dashes)."
    );
  }
  return v;
}

async function readJsonBody(c) {
  let body;
  try {
    body = await c.req.json();
  } catch {
    throw httpError(400, "BadParameter", "Request body must be valid JSON.");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw httpError(400, "BadParameter", "Request body must be a JSON object.");
  }
  return body;
}

function validateOptionalString(body, field) {
  if (body[field] !== undefined && body[field] !== null && typeof body[field] !== "string") {
    throw httpError(400, "BadParameter", `${field} must be a string.`);
  }
}

function parseTags(tags) {
  try {
    return validateTags(tags);
  } catch (e) {
    throw httpError(400, "BadParameter", e.message || "Invalid tags.");
  }
}

function parseEpoch(value, field) {
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw httpError(400, "BadParameter", `attributes.${field} must be epoch seconds.`);
  }
  return value;
}

function parseAttributes(attributes) {
  if (attributes === undefined || attributes === null) return undefined;
  if (typeof attributes !== "object" || Array.isArray(attributes)) {
    throw httpError(400, "BadParameter", "attributes must be an object.");
  }
  const out = {};
  if (Object.prototype.hasOwnProperty.call(attributes, "enabled")) {
    if (typeof attributes.enabled !== "boolean") {
      throw httpError(400, "BadParameter", "attributes.enabled must be a boolean.");
    }
    out.enabled = attributes.enabled;
  }
  if (Object.prototype.hasOwnProperty.call(attributes, "nbf") && attributes.nbf !== undefined) {
    out.nbf = parseEpoch(attributes.nbf, "nbf");
  }
  if (Object.prototype.hasOwnProperty.call(attributes, "exp") && attributes.exp !== undefined) {
    out.exp = parseEpoch(attributes.exp, "exp");
  }
  return out;
}

function kvMeta(secret) {
  const kv = secret && secret.kv;
  return kv && typeof kv === "object" && !Array.isArray(kv) ? kv : {};
}

function applyMetadata(prevKv, body, attrs) {
  const kv = { ...prevKv };
  if (body.contentType !== undefined) {
    if (body.contentType === null) delete kv.contentType;
    else kv.contentType = body.contentType;
  }
  if (attrs) {
    if (attrs.enabled !== undefined) kv.enabled = attrs.enabled;
    if (attrs.nbf !== undefined) {
      if (attrs.nbf === null) delete kv.nbf;
      else kv.nbf = attrs.nbf;
    }
    if (attrs.exp !== undefined) {
      if (attrs.exp === null) delete kv.exp;
      else kv.exp = attrs.exp;
    }
  }
  return kv;
}

function isReadable(secret, nowSec = Math.floor(Date.now() / 1000)) {
  const kv = kvMeta(secret);
  if (kv.enabled === false) return false;
  if (kv.nbf != null && kv.nbf > nowSec) return false;
  if (kv.exp != null && kv.exp <= nowSec) return false;
  return true;
}

function isoToEpochSec(iso, fallback) {
  const ms = Date.parse(String(iso || ""));
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : fallback;
}

function attributesFor(secret, version) {
  const kv = kvMeta(secret);
  const fallback = Math.floor(Date.now() / 1000);
  const created = isoToEpochSec(version?.createdAt || secret.updatedAt, fallback);
  const updated = isoToEpochSec(secret.updatedAt || version?.createdAt, created);
  const attrs = {
    enabled: kv.enabled !== false,
    created,
    updated,
    recoveryLevel: "Purgeable",
  };
  if (kv.nbf != null) attrs.nbf = kv.nbf;
  if (kv.exp != null) attrs.exp = kv.exp;
  return attrs;
}

function normalizeVaultUrl(env) {
  const raw = String(env.XPS_AZURE_VAULT_URL || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("xps: invalid XPS_AZURE_VAULT_URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("xps: invalid XPS_AZURE_VAULT_URL (use http:// or https://)");
  }
  if (u.username || u.password || u.search || u.hash || (u.pathname && u.pathname !== "/")) {
    throw new Error("xps: XPS_AZURE_VAULT_URL must be an origin (no path/query/credentials)");
  }
  return u.origin;
}

function requestVaultUrl(c, configured) {
  if (configured) return configured;
  const u = new URL(c.req.url);
  const proto = (c.req.header("x-forwarded-proto") || "").split(",")[0].trim();
  const host = (c.req.header("x-forwarded-host") || "").split(",")[0].trim() || c.req.header("host");
  if ((proto === "http" || proto === "https") && host) return `${proto}://${host}`;
  return u.origin;
}

function secretId(vaultUrl, name, versionId) {
  const base = `${vaultUrl}/secrets/${encodeURIComponent(name)}`;
  return versionId ? `${base}/${encodeURIComponent(versionId)}` : base;
}

async function decryptValue(version, env) {
  const bytes = await open(version.value, env);
  if (version.binary) return Buffer.from(bytes).toString("base64");
  return new TextDecoder().decode(bytes);
}

async function buildBundle(env, vaultUrl, secret, versionId, { includeValue = true, value } = {}) {
  const version = secret.versions?.[versionId];
  if (!version) return null;
  const kv = kvMeta(secret);
  const out = {
    id: secretId(vaultUrl, secret.name, versionId),
    attributes: attributesFor(secret, version),
    tags: secret.tags || {},
    description: secret.description || "",
  };
  if (includeValue) {
    out.value = value !== undefined ? value : await decryptValue(version, env);
  }
  if (kv.contentType !== undefined) out.contentType = kv.contentType;
  return out;
}

function listItem(vaultUrl, secret, versionId, { withVersion }) {
  const version = secret.versions?.[versionId];
  const kv = kvMeta(secret);
  const out = {
    id: secretId(vaultUrl, secret.name, withVersion ? versionId : undefined),
    attributes: attributesFor(secret, version),
    tags: secret.tags || {},
    description: secret.description || "",
  };
  if (kv.contentType !== undefined) out.contentType = kv.contentType;
  return out;
}

function resolveVersion(secret, requested) {
  const id = requested || secret.currentVersion;
  if (!id || !Object.prototype.hasOwnProperty.call(secret.versions || {}, id)) return null;
  return id;
}

function parseMaxResults(c) {
  const raw = c.req.query("maxresults");
  if (raw === undefined || raw === "") return DEFAULT_MAXRESULTS;
  if (!/^\d+$/.test(raw)) throw httpError(400, "BadParameter", "maxresults must be a positive integer.");
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw httpError(400, "BadParameter", "maxresults must be a positive integer.");
  }
  return Math.min(n, MAX_MAXRESULTS);
}

function parseSkipOffset(raw, kind) {
  if (!raw) return 0;
  const token = decodeToken(raw);
  if (!token || token.kind !== kind || !Number.isInteger(token.o) || token.o < 0) {
    throw httpError(400, "BadParameter", "Invalid $skiptoken.");
  }
  return token.o;
}

function nextLink(c, configuredVaultUrl, pathname, maxresults, token) {
  const base = requestVaultUrl(c, configuredVaultUrl);
  const params = new URLSearchParams();
  const apiVersion = c.req.query("api-version");
  if (apiVersion) params.set("api-version", apiVersion);
  params.set("maxresults", String(maxresults));
  params.set("$skiptoken", token);
  return `${base}${pathname}?${params.toString()}`;
}

async function collectAllSecrets(store) {
  const all = [];
  const seen = new Map();
  let token = "";
  for (let i = 0; i < 10000; i++) {
    const page = await store.listSecrets(100, token);
    for (const item of page.items || []) {
      if (item?.name) seen.set(item.name, item);
    }
    if (!page.nextToken) break;
    token = page.nextToken;
  }
  for (const item of seen.values()) all.push(item);
  all.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return all;
}

export function createKeyVaultApp(env = process.env, storage = null) {
  if (!storage) throw new Error("xps: createKeyVaultApp requires a store");
  const store = storage;
  const auth = createAzureAuth(env);
  const configuredVaultUrl = normalizeVaultUrl(env);
  const app = new Hono({ strict: false });

  app.use("*", auth.middleware);

  app.onError((err, c) => {
    if (err && err.status && err.kvCode) {
      return kvError(c, err.status, err.kvCode, err.message);
    }
    console.error("[xps:azure-kv] unhandled:", err);
    return kvError(c, 500, "InternalServerError", "The server encountered an internal error.");
  });

  // ---- List secrets (metadata only) ----
  app.get("/secrets", async (c) => {
    const maxresults = parseMaxResults(c);
    const offset = parseSkipOffset(c.req.query("$skiptoken"), "secrets");
    const all = (await collectAllSecrets(store)).filter(
      (s) => typeof s.name === "string" && KV_NAME_RE.test(s.name) && resolveVersion(s, null)
    );
    const slice = all.slice(offset, offset + maxresults);
    const newOffset = offset + slice.length;
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    const value = slice.map((s) => listItem(vaultUrl, s, s.currentVersion, { withVersion: false }));
    const token = newOffset < all.length ? encodeToken({ kind: "secrets", o: newOffset }) : null;
    return c.json({
      value,
      ...(token ? { nextLink: nextLink(c, configuredVaultUrl, "/secrets", maxresults, token) } : {}),
    });
  });

  // ---- List versions of a secret (metadata only) ----
  app.get("/secrets/:name/versions", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const maxresults = parseMaxResults(c);
    const offset = parseSkipOffset(c.req.query("$skiptoken"), "versions");
    const secret = await store.getSecret(name);
    if (!secret) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");

    const versions = Object.entries(secret.versions || {})
      .map(([versionId, v]) => ({ versionId, v }))
      .sort((a, b) => {
        const ta = Date.parse(a.v?.createdAt || "") || 0;
        const tb = Date.parse(b.v?.createdAt || "") || 0;
        if (ta !== tb) return ta - tb;
        return a.versionId < b.versionId ? -1 : a.versionId > b.versionId ? 1 : 0;
      });
    const slice = versions.slice(offset, offset + maxresults);
    const newOffset = offset + slice.length;
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    const value = slice.map(({ versionId }) =>
      listItem(vaultUrl, secret, versionId, { withVersion: true })
    );
    const token = newOffset < versions.length ? encodeToken({ kind: "versions", o: newOffset }) : null;
    return c.json({
      value,
      ...(token
        ? {
            nextLink: nextLink(
              c,
              configuredVaultUrl,
              `/secrets/${encodeURIComponent(name)}/versions`,
              maxresults,
              token
            ),
          }
        : {}),
    });
  });

  // ---- Get secret (current or specific version) ----
  app.get("/secrets/:name/:version", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const secret = await store.getSecret(name);
    if (!secret) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    const versionId = resolveVersion(secret, c.req.param("version"));
    if (!versionId) throw httpError(404, "SecretNotFound", "The specified secret version does not exist.");
    if (!isReadable(secret)) {
      throw httpError(403, "Forbidden", "The secret is disabled or not valid at this time.");
    }
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    return c.json(await buildBundle(env, vaultUrl, secret, versionId, { includeValue: true }));
  });

  app.get("/secrets/:name", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const secret = await store.getSecret(name);
    if (!secret) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    const versionId = resolveVersion(secret, null);
    if (!versionId) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    if (!isReadable(secret)) {
      throw httpError(403, "Forbidden", "The secret is disabled or not valid at this time.");
    }
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    return c.json(await buildBundle(env, vaultUrl, secret, versionId, { includeValue: true }));
  });

  // ---- Set secret (create or rotate) ----
  app.put("/secrets/:name", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const body = await readJsonBody(c);
    if (typeof body.value !== "string") {
      throw httpError(400, "BadParameter", "Missing secret value (string).");
    }
    validateOptionalString(body, "contentType");
    validateOptionalString(body, "description");
    const attrs = parseAttributes(body.attributes);
    const nextTags = body.tags !== undefined ? parseTags(body.tags) : undefined;

    const existing = await store.getSecret(name);
    const versionId = newVersionId();
    const createdAt = nowIso();
    const envelope = await seal(body.value, env);
    const kv = applyMetadata(existing ? kvMeta(existing) : {}, body, attrs);
    const description = body.description !== undefined ? body.description : existing?.description || "";
    const tags = nextTags !== undefined ? nextTags : existing?.tags || {};

    let saved;
    if (!existing) {
      saved = await store.createSecret({
        name,
        description,
        versions: {
          [versionId]: { value: envelope, stages: ["AWSCURRENT"], createdAt, binary: false },
        },
        currentVersion: versionId,
        tags,
        kv,
      });
    } else {
      const versions = { ...existing.versions };
      if (versions[existing.currentVersion]) {
        versions[existing.currentVersion] = {
          ...versions[existing.currentVersion],
          stages: ["AWSPREVIOUS"],
        };
      }
      versions[versionId] = { value: envelope, stages: ["AWSCURRENT"], createdAt, binary: false };
      saved = await store.putSecret({
        ...existing,
        description,
        versions,
        currentVersion: versionId,
        tags,
        kv,
      });
    }
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    return c.json(
      await buildBundle(env, vaultUrl, saved, versionId, { includeValue: true, value: body.value })
    );
  });

  // ---- Update secret metadata (tags / contentType / attributes) ----
  app.patch("/secrets/:name/:version", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const body = await readJsonBody(c);
    validateOptionalString(body, "contentType");
    validateOptionalString(body, "description");
    const attrs = parseAttributes(body.attributes);
    const nextTags = body.tags !== undefined ? parseTags(body.tags) : undefined;

    const secret = await store.getSecret(name);
    if (!secret) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    const versionId = resolveVersion(secret, c.req.param("version"));
    if (!versionId) throw httpError(404, "SecretNotFound", "The specified secret version does not exist.");

    const updated = {
      ...secret,
      kv: applyMetadata(kvMeta(secret), body, attrs),
      ...(nextTags !== undefined ? { tags: nextTags } : {}),
      ...(body.description !== undefined ? { description: body.description } : {}),
    };
    const saved = await store.putSecret(updated);
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    return c.json(
      await buildBundle(env, vaultUrl, saved, versionId, {
        includeValue: isReadable(saved),
      })
    );
  });

  // ---- Delete secret (hard delete in MVP; no recoveryId) ----
  app.delete("/secrets/:name", async (c) => {
    const name = validateKvName(c.req.param("name"));
    const secret = await store.getSecret(name);
    if (!secret) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    const versionId = resolveVersion(secret, null);
    if (!versionId) throw httpError(404, "SecretNotFound", "The specified secret does not exist.");
    await store.deleteSecret(name);
    const vaultUrl = requestVaultUrl(c, configuredVaultUrl);
    return c.json(await buildBundle(env, vaultUrl, secret, versionId, { includeValue: false }));
  });

  app.notFound((c) =>
    kvError(c, 404, "NotFound", "The requested resource was not found.")
  );

  return app;
}

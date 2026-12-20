// Azure App Configuration facade (REST subset compatible with
// `@azure/app-configuration`). Reuses the existing XPS store, encryption
// envelopes and version ids.
//
// Mapping:
//   key                 -> XPS secret name (App Configuration key grammar)
//   value               -> decrypted secretString, or base64 for binary secrets
//   revision            -> XPS versionId (UUID v4), current version = setting
//   tags/description    -> secret-level metadata in the store entry
//   content_type/locked -> secret.ac { contentType, locked }
//
// Labels are not supported in this MVP: only unlabeled settings exist
// (omitted/empty label or "\0"). Locks, revisions, keys and empty labels
// listings are supported; snapshots/time-travel/RBAC are out of scope.

import { Hono } from "hono";
import { createHash } from "node:crypto";
import { seal, open } from "../crypto.js";
import { nowIso, newVersionId, encodeToken, decodeToken } from "../ids.js";
import { validateTags } from "../validate.js";
import { createAzureAuth } from "./auth.js";

const PAGE_SIZE = 100;
const MAX_KEY_VALUE_BYTES = 10 * 1024;
const MAX_FILTER_ALTERNATIVES = 5;
const MAX_TAG_FILTERS = 5;

const AUTH_OPTS = {
  audienceEnv: "XPS_AZURE_APPCONFIG_AUDIENCE",
  defaultAudience: "https://appconfig.azure.com",
};

const ERROR_BASE = "https://azconfig.io/errors/";
const PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8";
const KV_CONTENT_TYPE = "application/vnd.microsoft.appconfig.kv+json; charset=utf-8";
const KVSET_CONTENT_TYPE = "application/vnd.microsoft.appconfig.kvset+json; charset=utf-8";
const KEYSET_CONTENT_TYPE = "application/vnd.microsoft.appconfig.keyset+json; charset=utf-8";
const LABELSET_CONTENT_TYPE = "application/vnd.microsoft.appconfig.labelset+json; charset=utf-8";

const SETTING_FIELDS = new Set([
  "key",
  "label",
  "content_type",
  "value",
  "last_modified",
  "tags",
  "description",
  "locked",
  "etag",
]);
const KEY_FIELDS = new Set(["name"]);
const LABEL_FIELDS = new Set(["name"]);

function httpError(status, type, title, detail, name) {
  const e = new Error(detail || title);
  e.status = status;
  e.acError = {
    type: `${ERROR_BASE}${type}`,
    title,
    ...(name !== undefined ? { name } : {}),
    detail,
    status,
  };
  return e;
}

function invalidArgument(name, detail, title) {
  return httpError(
    400,
    "invalid-argument",
    title || `Invalid request parameter '${name}'`,
    detail,
    name
  );
}

function preconditionFailed() {
  return httpError(
    412,
    "precondition-failed",
    "Precondition failed",
    "The condition specified using HTTP conditional header(s) is not met."
  );
}

function keyLocked(key) {
  return httpError(
    409,
    "key-locked",
    `Modifying key '${key}' is not allowed`,
    "The key is read-only. To allow modification unlock it first.",
    key
  );
}

function notFound(name) {
  return httpError(
    404,
    "not-found",
    "Resource not found",
    "The requested resource was not found.",
    name
  );
}

function xMsDate() {
  return new Date().toUTCString();
}

function problemResponse(c, status, type, title, detail, name, headers = {}) {
  const body = {
    type: `${ERROR_BASE}${type}`,
    title,
    ...(name !== undefined ? { name } : {}),
    detail,
    status,
  };
  return c.body(c.req.method === "HEAD" ? null : JSON.stringify(body), status, {
    "content-type": PROBLEM_CONTENT_TYPE,
    "x-ms-date": xMsDate(),
    ...headers,
  });
}

function appConfigUnauthorized(c, challenge, message) {
  return problemResponse(
    c,
    401,
    "unauthorized",
    "Unauthorized",
    message,
    undefined,
    { "www-authenticate": challenge }
  );
}

function jsonResponse(c, status, body, contentType, headers = {}) {
  if (c.req.method === "HEAD") {
    return c.body(null, status, {
      "content-type": contentType,
      "x-ms-date": xMsDate(),
      ...headers,
    });
  }
  return c.body(JSON.stringify(body), status, {
    "content-type": contentType,
    "x-ms-date": xMsDate(),
    ...headers,
  });
}

function emptyResponse(c, status, headers = {}) {
  return c.body(null, status, {
    "x-ms-date": xMsDate(),
    ...headers,
  });
}

function normalizeAppConfigUrl(env) {
  const raw = String(env.XPS_AZURE_APPCONFIG_URL || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("xps: invalid XPS_AZURE_APPCONFIG_URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("xps: invalid XPS_AZURE_APPCONFIG_URL (use http:// or https://)");
  }
  if (u.username || u.password || u.search || u.hash || (u.pathname && u.pathname !== "/")) {
    throw new Error("xps: XPS_AZURE_APPCONFIG_URL must be an origin (no path/query/credentials)");
  }
  return u.origin;
}

function requestBaseUrl(c, configured) {
  if (configured) return configured;
  const u = new URL(c.req.url);
  const proto = (c.req.header("x-forwarded-proto") || "").split(",")[0].trim();
  const host = (c.req.header("x-forwarded-host") || "").split(",")[0].trim() || c.req.header("host");
  if ((proto === "http" || proto === "https") && host) return `${proto}://${host}`;
  return u.origin;
}

function decodePathValue(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw invalidArgument("key", "Invalid URL encoding in key.");
  }
}

function isValidKeyName(key) {
  return (
    typeof key === "string" &&
    key.length > 0 &&
    key !== "." &&
    key !== ".." &&
    !key.includes("%")
  );
}

function validateKey(key) {
  if (!isValidKeyName(key)) {
    throw invalidArgument(
      "key",
      "The key is invalid (must be non-empty, not '.' or '..', and must not contain '%')."
    );
  }
  return key;
}

function isUnlabeled(raw) {
  return raw === undefined || raw === "" || raw === "\0";
}

function acMeta(secret) {
  const ac = secret && secret.ac;
  return ac && typeof ac === "object" && !Array.isArray(ac) ? ac : {};
}

function secretTags(secret) {
  const tags = secret && secret.tags;
  return tags && typeof tags === "object" && !Array.isArray(tags) ? tags : {};
}

function secretDescription(secret) {
  return secret && typeof secret.description === "string" ? secret.description : "";
}

function isLocked(secret) {
  return acMeta(secret).locked === true;
}

function resolveVersion(secret, requested) {
  const id = requested || secret?.currentVersion;
  if (!id || !Object.prototype.hasOwnProperty.call(secret.versions || {}, id)) return null;
  return id;
}

async function decryptValue(version, env) {
  const bytes = await open(version.value, env);
  if (version.binary) return Buffer.from(bytes).toString("base64");
  return new TextDecoder().decode(bytes);
}

function isoToHeaderDate(iso) {
  const ms = Date.parse(String(iso || ""));
  return new Date(Number.isFinite(ms) ? ms : 0).toUTCString();
}

async function buildSetting(secret, versionId, env, { revision = false, value } = {}) {
  const version = secret.versions?.[versionId];
  if (!version) return null;
  const ac = acMeta(secret);
  const plain = value !== undefined ? value : await decryptValue(version, env);
  const lastModified = revision
    ? version.createdAt || secret.updatedAt
    : secret.updatedAt || version.createdAt;
  const out = {
    etag: versionId,
    key: secret.name,
    value: plain,
    last_modified: lastModified,
    locked: ac.locked === true,
    tags: { ...secretTags(secret) },
  };
  if (typeof ac.contentType === "string" && ac.contentType !== "") {
    out.content_type = ac.contentType;
  }
  const description = secretDescription(secret);
  if (description !== "") out.description = description;
  return out;
}

function escapeRegexChar(ch) {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseFilter(raw, name) {
  if (raw === undefined) return null;
  const alternatives = [];
  let current = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "\\") {
      if (i + 1 >= raw.length) {
        throw invalidArgument(name, `${name}(${i + 1}): Invalid escape character.`);
      }
      current += escapeRegexChar(raw[++i]);
    } else if (ch === "*") {
      current += ".*";
    } else if (ch === ",") {
      alternatives.push(current);
      current = "";
      if (alternatives.length > MAX_FILTER_ALTERNATIVES) {
        throw invalidArgument(name, `${name}: Too many filter alternatives (max 5).`);
      }
    } else {
      current += escapeRegexChar(ch);
    }
  }
  alternatives.push(current);
  if (alternatives.length > MAX_FILTER_ALTERNATIVES) {
    throw invalidArgument(name, `${name}: Too many filter alternatives (max 5).`);
  }
  return alternatives.map((src) => new RegExp(`^(?:${src})$`, "su"));
}

function matchesFilter(patterns, value) {
  if (!patterns) return true;
  return patterns.some((re) => re.test(value));
}

function parseLabelFilter(raw) {
  if (raw === undefined || raw === "" || raw === "*" || raw === "\0") return null;
  return parseFilter(raw, "label");
}

function parseTagFilters(c) {
  const rawFilters = c.req.queries("tags") || [];
  const filters = [];
  for (const raw of rawFilters) {
    if (raw === "") continue;
    const eq = raw.indexOf("=");
    if (eq <= 0) throw invalidArgument("tags", "tags: Invalid tag filter.");
    filters.push([raw.slice(0, eq), raw.slice(eq + 1)]);
    if (filters.length > MAX_TAG_FILTERS) {
      throw invalidArgument("tags", "tags: Too many tag filters (max 5).");
    }
  }
  return filters;
}

function matchesTags(tags, filters) {
  if (!filters.length) return true;
  return filters.every(
    ([name, value]) =>
      Object.prototype.hasOwnProperty.call(tags, name) && tags[name] === value
  );
}

function queryAllCI(c, name) {
  const target = name.toLowerCase();
  const out = [];
  for (const [key, value] of new URL(c.req.url).searchParams) {
    if (key.toLowerCase() === target) out.push(value);
  }
  return out;
}

function queryFirstCI(c, name) {
  const values = queryAllCI(c, name);
  return values.length ? values[0] : undefined;
}

function parseSelect(c, allowed, parameter = "$select") {
  const raw = queryAllCI(c, parameter);
  if (!raw.length) return null;
  const fields = [];
  for (const item of raw) {
    for (const piece of String(item).split(",")) {
      const field = piece.trim();
      if (!field) continue;
      if (!allowed.has(field)) {
        throw invalidArgument(parameter, `${parameter}: Unknown field '${field}'.`);
      }
      fields.push(field);
    }
  }
  return fields.length ? new Set(fields) : null;
}

function projectSetting(setting, select) {
  if (!select) return setting;
  const out = {};
  for (const field of select) {
    if (field === "label") {
      out.label = null;
    } else if (Object.prototype.hasOwnProperty.call(setting, field)) {
      out[field] = setting[field];
    }
  }
  return out;
}

function projectKey(item, select) {
  if (!select) return item;
  const out = {};
  if (select.has("name")) out.name = item.name;
  return out;
}

function parseAfter(c, kind) {
  const raw = queryFirstCI(c, "after");
  if (raw === undefined || raw === "") return 0;
  const token = decodeToken(raw);
  if (!token || token.kind !== kind || !Number.isInteger(token.o) || token.o < 0) {
    throw invalidArgument("After", "Invalid after token.");
  }
  return token.o;
}

function buildNextLink(c, configuredUrl, kind, offset) {
  const token = encodeToken({ kind, o: offset });
  const current = new URL(c.req.url);
  const params = current.searchParams;
  for (const key of [...params.keys()]) {
    if (key.toLowerCase() === "after") params.delete(key);
  }
  params.set("after", token);
  return `${requestBaseUrl(c, configuredUrl)}${current.pathname}?${params.toString()}`;
}

function pageEtag(items, nextLink) {
  return createHash("sha256")
    .update(JSON.stringify({ items, nextLink: nextLink || null }))
    .digest("hex");
}

function parseEtags(raw) {
  if (raw === undefined) return null;
  const parts = [];
  for (const piece of String(raw).split(",")) {
    let value = piece.trim();
    if (!value) continue;
    if (value === "*") {
      parts.push("*");
      continue;
    }
    value = value.replace(/^W\//i, "").trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    parts.push(value);
  }
  return parts;
}

function etagMatches(header, etag) {
  return !!header && (header.includes("*") || header.includes(etag));
}

function checkReadConditions(c, etag) {
  const ifMatch = parseEtags(c.req.header("if-match"));
  if (ifMatch && !etagMatches(ifMatch, etag)) throw preconditionFailed();
  const ifNoneMatch = parseEtags(c.req.header("if-none-match"));
  return !(ifNoneMatch && etagMatches(ifNoneMatch, etag));
}

function checkWriteConditions(c, currentEtag) {
  const ifMatch = parseEtags(c.req.header("if-match"));
  if (ifMatch && (currentEtag === null || !etagMatches(ifMatch, currentEtag))) {
    throw preconditionFailed();
  }
  const ifNoneMatch = parseEtags(c.req.header("if-none-match"));
  if (ifNoneMatch && currentEtag !== null && etagMatches(ifNoneMatch, currentEtag)) {
    throw preconditionFailed();
  }
}

function checkListConditions(c, etag) {
  const ifMatch = parseEtags(c.req.header("if-match"));
  if (ifMatch && !etagMatches(ifMatch, etag)) throw preconditionFailed();
  const ifNoneMatch = parseEtags(c.req.header("if-none-match"));
  return !(ifNoneMatch && etagMatches(ifNoneMatch, etag));
}

function settingHeaders(setting) {
  return {
    etag: `"${setting.etag}"`,
    "last-modified": isoToHeaderDate(setting.last_modified),
  };
}

function listHeaders(etag, nextLink) {
  const headers = { etag: `"${etag}"` };
  if (nextLink) headers.link = `<${nextLink}>; rel="next"`;
  return headers;
}

async function readJsonObject(c) {
  let body;
  try {
    body = await c.req.json();
  } catch {
    throw invalidArgument("body", "Request body must be valid JSON.");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw invalidArgument("body", "Request body must be a JSON object.");
  }
  return body;
}

function parsePutBody(body) {
  const value = body.value === undefined || body.value === null ? "" : body.value;
  if (typeof value !== "string") {
    throw invalidArgument("value", "value must be a string.");
  }
  if (body.label !== undefined && body.label !== null && body.label !== "") {
    if (typeof body.label !== "string" || !isUnlabeled(body.label)) {
      throw invalidArgument(
        "label",
        "Labels are not supported by this XPS MVP; write unlabeled settings only."
      );
    }
  }

  let contentType;
  if (
    body.content_type !== undefined &&
    body.content_type !== null &&
    body.content_type !== ""
  ) {
    if (typeof body.content_type !== "string") {
      throw invalidArgument("content_type", "content_type must be a string.");
    }
    contentType = body.content_type;
  }

  let description = "";
  if (body.description !== undefined && body.description !== null) {
    if (typeof body.description !== "string") {
      throw invalidArgument("description", "description must be a string.");
    }
    description = body.description;
  }

  let tags = {};
  if (body.tags !== undefined && body.tags !== null) {
    try {
      tags = { ...validateTags(body.tags) };
    } catch (e) {
      throw invalidArgument("tags", e.message || "Invalid tags.");
    }
  }

  return { value, contentType, description, tags };
}

function keyValueSize(key, { value, contentType, description, tags }) {
  let total = Buffer.byteLength(key, "utf8");
  total += Buffer.byteLength(value || "", "utf8");
  total += Buffer.byteLength(contentType || "", "utf8");
  total += Buffer.byteLength(description || "", "utf8");
  for (const [k, v] of Object.entries(tags || {})) {
    total += Buffer.byteLength(k, "utf8") + Buffer.byteLength(v, "utf8");
  }
  return total;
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

function methodNotAllowed(c) {
  return problemResponse(
    c,
    405,
    "method-not-allowed",
    "Method not allowed",
    `Method ${c.req.method} is not allowed for this resource.`
  );
}

export function createAppConfigurationApp(env = process.env, storage = null) {
  if (!storage) throw new Error("xps: createAppConfigurationApp requires a store");
  const store = storage;
  const auth = createAzureAuth(env, { ...AUTH_OPTS, unauthorized: appConfigUnauthorized });
  const configuredUrl = normalizeAppConfigUrl(env);
  const app = new Hono({ strict: false });

  app.use("*", auth.middleware);
  app.use("*", async (c, next) => {
    const apiVersion = c.req.query("api-version");
    if (apiVersion === undefined || String(apiVersion).trim() === "") {
      return problemResponse(
        c,
        400,
        "invalid-argument",
        "API version is not specified",
        "An API version is required, but was not specified.",
        "api-version"
      );
    }
    await next();
  });

  app.onError((err, c) => {
    if (err && err.acError) {
      const e = err.acError;
      return problemResponse(c, e.status, e.type.slice(ERROR_BASE.length), e.title, e.detail, e.name);
    }
    console.error("[xps:azure-ac] unhandled:", err);
    return problemResponse(
      c,
      500,
      "internal-server-error",
      "Internal server error",
      "The server encountered an internal error."
    );
  });

  async function listKeyValues(c) {
    const keyPatterns = parseFilter(c.req.query("key"), "key");
    const labelPatterns = parseLabelFilter(c.req.query("label"));
    const tagFilters = parseTagFilters(c);
    const select = parseSelect(c, SETTING_FIELDS);
    const offset = parseAfter(c, "kv");

    const secrets = (await collectAllSecrets(store)).filter(
      (s) => isValidKeyName(s.name) && resolveVersion(s, null)
    );
    const filtered = secrets.filter(
      (s) =>
        matchesFilter(keyPatterns, s.name) &&
        matchesFilter(labelPatterns, "\0") &&
        matchesTags(secretTags(s), tagFilters)
    );

    const slice = filtered.slice(offset, offset + PAGE_SIZE);
    const nextOffset = offset + slice.length;
    const nextLink =
      nextOffset < filtered.length
        ? buildNextLink(c, configuredUrl, "kv", nextOffset)
        : null;
    const items = [];
    for (const secret of slice) {
      const versionId = resolveVersion(secret, null);
      const built = await buildSetting(secret, versionId, env);
      if (built) items.push(projectSetting(built, select));
    }
    const etag = pageEtag(items, nextLink);
    const headers = listHeaders(etag, nextLink);
    if (!checkListConditions(c, etag)) {
      return emptyResponse(c, 304, headers);
    }
    const body = { items, etag, ...(nextLink ? { "@nextLink": nextLink } : {}) };
    return jsonResponse(c, 200, body, KVSET_CONTENT_TYPE, headers);
  }

  async function listRevisions(c) {
    const keyPatterns = parseFilter(c.req.query("key"), "key");
    const labelPatterns = parseLabelFilter(c.req.query("label"));
    const tagFilters = parseTagFilters(c);
    const select = parseSelect(c, SETTING_FIELDS);
    const offset = parseAfter(c, "revisions");

    const secrets = (await collectAllSecrets(store)).filter((s) => isValidKeyName(s.name));
    const entries = [];
    for (const secret of secrets) {
      if (!matchesFilter(keyPatterns, secret.name)) continue;
      if (!matchesFilter(labelPatterns, "\0")) continue;
      if (!matchesTags(secretTags(secret), tagFilters)) continue;
      for (const [versionId, version] of Object.entries(secret.versions || {})) {
        entries.push({ secret, versionId, version });
      }
    }
    entries.sort((a, b) => {
      const ta = Date.parse(a.version?.createdAt || "") || 0;
      const tb = Date.parse(b.version?.createdAt || "") || 0;
      if (ta !== tb) return tb - ta;
      if (a.secret.name !== b.secret.name) return a.secret.name < b.secret.name ? -1 : 1;
      return a.versionId < b.versionId ? -1 : a.versionId > b.versionId ? 1 : 0;
    });

    const slice = entries.slice(offset, offset + PAGE_SIZE);
    const nextOffset = offset + slice.length;
    const nextLink =
      nextOffset < entries.length
        ? buildNextLink(c, configuredUrl, "revisions", nextOffset)
        : null;
    const items = [];
    for (const entry of slice) {
      const built = await buildSetting(entry.secret, entry.versionId, env, { revision: true });
      if (built) items.push(projectSetting(built, select));
    }
    const etag = pageEtag(items, nextLink);
    const headers = listHeaders(etag, nextLink);
    if (!checkListConditions(c, etag)) {
      return emptyResponse(c, 304, headers);
    }
    const body = { items, etag, ...(nextLink ? { "@nextLink": nextLink } : {}) };
    return jsonResponse(c, 200, body, KVSET_CONTENT_TYPE, headers);
  }

  async function listKeys(c) {
    const namePatterns = parseFilter(c.req.query("name"), "name");
    const select = parseSelect(c, KEY_FIELDS);
    const offset = parseAfter(c, "keys");
    const secrets = (await collectAllSecrets(store)).filter(
      (s) => isValidKeyName(s.name) && Object.keys(s.versions || {}).length > 0
    );
    const names = secrets
      .map((s) => s.name)
      .filter((name) => matchesFilter(namePatterns, name))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const slice = names.slice(offset, offset + PAGE_SIZE);
    const nextOffset = offset + slice.length;
    const nextLink =
      nextOffset < names.length ? buildNextLink(c, configuredUrl, "keys", nextOffset) : null;
    const items = slice.map((name) => projectKey({ name }, select));
    const headers = nextLink ? { link: `<${nextLink}>; rel="next"` } : {};
    const body = { items, ...(nextLink ? { "@nextLink": nextLink } : {}) };
    return jsonResponse(c, 200, body, KEYSET_CONTENT_TYPE, headers);
  }

  async function listLabels(c) {
    parseFilter(c.req.query("name"), "name");
    parseSelect(c, LABEL_FIELDS);
    parseAfter(c, "labels");
    const body = { items: [] };
    return jsonResponse(c, 200, body, LABELSET_CONTENT_TYPE);
  }

  async function getKeyValue(c, key) {
    const label = c.req.query("label");
    if (!isUnlabeled(label)) throw notFound(key);
    const secret = await store.getSecret(key);
    const versionId = secret ? resolveVersion(secret, null) : null;
    if (!secret || !versionId) throw notFound(key);
    const select = parseSelect(c, SETTING_FIELDS);
    const full = await buildSetting(secret, versionId, env);
    const headers = {
      etag: `"${versionId}"`,
      "last-modified": isoToHeaderDate(full.last_modified),
    };
    if (!checkReadConditions(c, versionId)) {
      return emptyResponse(c, 304, headers);
    }
    return jsonResponse(c, 200, projectSetting(full, select), KV_CONTENT_TYPE, headers);
  }

  async function putKeyValue(c, key) {
    const label = c.req.query("label");
    if (!isUnlabeled(label)) {
      throw invalidArgument(
        "label",
        "Labels are not supported by this XPS MVP; write unlabeled settings only."
      );
    }
    const body = await readJsonObject(c);
    const parsed = parsePutBody(body);
    if (keyValueSize(key, parsed) > MAX_KEY_VALUE_BYTES) {
      throw invalidArgument("key", "The key-value size exceeds the 10 KB limit.");
    }

    const existing = await store.getSecret(key);
    const currentEtag = existing ? resolveVersion(existing, null) : null;
    checkWriteConditions(c, currentEtag);
    if (existing && isLocked(existing)) throw keyLocked(key);

    const versionId = newVersionId();
    const createdAt = nowIso();
    const envelope = await seal(parsed.value, env);
    const prevAc = existing ? acMeta(existing) : {};
    const ac = { ...prevAc, locked: prevAc.locked === true };
    if (parsed.contentType !== undefined) ac.contentType = parsed.contentType;
    else delete ac.contentType;

    let saved;
    if (!existing) {
      saved = await store.createSecret({
        name: key,
        description: parsed.description,
        versions: {
          [versionId]: {
            value: envelope,
            stages: ["AWSCURRENT"],
            createdAt,
            binary: false,
          },
        },
        currentVersion: versionId,
        tags: parsed.tags,
        ac,
      });
    } else {
      const versions = { ...existing.versions };
      if (versions[existing.currentVersion]) {
        versions[existing.currentVersion] = {
          ...versions[existing.currentVersion],
          stages: ["AWSPREVIOUS"],
        };
      }
      versions[versionId] = {
        value: envelope,
        stages: ["AWSCURRENT"],
        createdAt,
        binary: false,
      };
      saved = await store.putSecret({
        ...existing,
        description: parsed.description,
        versions,
        currentVersion: versionId,
        tags: parsed.tags,
        ac,
      });
    }

    const setting = await buildSetting(saved, versionId, env, { value: parsed.value });
    return jsonResponse(c, 200, setting, KV_CONTENT_TYPE, settingHeaders(setting));
  }

  async function deleteKeyValue(c, key) {
    const label = c.req.query("label");
    if (!isUnlabeled(label)) return emptyResponse(c, 204);

    const existing = await store.getSecret(key);
    const currentEtag = existing ? resolveVersion(existing, null) : null;
    checkWriteConditions(c, currentEtag);
    if (!existing || !currentEtag) return emptyResponse(c, 204);
    if (isLocked(existing)) throw keyLocked(key);

    const setting = await buildSetting(existing, currentEtag, env);
    await store.deleteSecret(key);
    return jsonResponse(c, 200, setting, KV_CONTENT_TYPE, settingHeaders(setting));
  }

  async function setLock(c, key, locked) {
    const label = c.req.query("label");
    if (!isUnlabeled(label)) throw notFound(key);
    const existing = await store.getSecret(key);
    const currentEtag = existing ? resolveVersion(existing, null) : null;
    if (!existing || !currentEtag) throw notFound(key);
    checkWriteConditions(c, currentEtag);
    const saved = await store.putSecret({
      ...existing,
      ac: { ...acMeta(existing), locked },
    });
    const setting = await buildSetting(saved, currentEtag, env);
    return jsonResponse(c, 200, setting, KV_CONTENT_TYPE, settingHeaders(setting));
  }

  async function dispatch(c) {
    const method = c.req.method.toUpperCase();
    const pathname = new URL(c.req.url).pathname;
    const readMethod = method === "GET" || method === "HEAD";

    if (pathname === "/kv") {
      if (readMethod) return listKeyValues(c);
      return methodNotAllowed(c);
    }
    // Bun/WHATWG URL normalization collapses `/kv/.` and `/kv/%2E` to
    // `/kv/`, and `/kv/..` or `/kv/%2E%2E` to `/`. Both represent invalid
    // empty/dot keys rather than the collection or an unknown route.
    if (pathname === "/kv/" || pathname === "/") {
      throw invalidArgument(
        "key",
        "The key is invalid (must be non-empty, not '.' or '..', and must not contain '%')."
      );
    }

    if (pathname.startsWith("/kv/")) {
      const key = validateKey(decodePathValue(pathname.slice("/kv/".length)));
      if (readMethod) return getKeyValue(c, key);
      if (method === "PUT") return putKeyValue(c, key);
      if (method === "DELETE") return deleteKeyValue(c, key);
      return methodNotAllowed(c);
    }

    if (pathname === "/revisions" || pathname === "/revisions/") {
      if (readMethod) return listRevisions(c);
      return methodNotAllowed(c);
    }

    if (pathname === "/keys" || pathname === "/keys/") {
      if (readMethod) return listKeys(c);
      return methodNotAllowed(c);
    }

    if (pathname === "/labels" || pathname === "/labels/") {
      if (readMethod) return listLabels(c);
      return methodNotAllowed(c);
    }

    if (pathname.startsWith("/locks/")) {
      const key = validateKey(decodePathValue(pathname.slice("/locks/".length)));
      if (method === "PUT") return setLock(c, key, true);
      if (method === "DELETE") return setLock(c, key, false);
      return methodNotAllowed(c);
    }

    throw notFound();
  }

  app.all("*", dispatch);

  app.notFound((c) =>
    problemResponse(
      c,
      404,
      "not-found",
      "Resource not found",
      "The requested resource was not found."
    )
  );

  return app;
}

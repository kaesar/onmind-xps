// Azure Key Vault facade auth: accepts RS256 access tokens issued by XID
// (JWKS `${XID_URL}/${tenant}/discovery/v2.0/keys`), or any Bearer token in
// explicit/local dev mode (`XPS_AZURE_AUTH=none`).
//
// Key Vault clients always probe first without Authorization and expect a
// 401 challenge. Even in `none` mode we must preserve that challenge.

const JWKS_TTL_MS = 5 * 60 * 1000;
const JWKS_MIN_REFRESH_MS = 5000;

function normalizeOrigin(raw, name) {
  const trimmed = String(raw || "").trim().replace(/\/+$/, "");
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error(`xps: invalid ${name}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`xps: invalid ${name} (use http:// or https://)`);
  }
  if (
    u.username ||
    u.password ||
    u.search ||
    u.hash ||
    (u.pathname && u.pathname !== "/")
  ) {
    throw new Error(`xps: invalid ${name} (must be an origin without path/query/credentials)`);
  }
  return u.origin;
}

export function resolveAzureAuthConfig(env = process.env, opts = {}) {
  const audienceEnv = opts.audienceEnv || "XPS_AZURE_AUDIENCE";
  const defaultAudience = opts.defaultAudience || "https://vault.azure.net";
  const isProd = (env.XPS_ENV || "dev") === "production";
  const rawMode = String(env.XPS_AZURE_AUTH || "").trim().toLowerCase();
  const rawXidUrl = String(env.XPS_AZURE_XID_URL || "").trim();

  let mode = rawMode;
  if (!mode) {
    if (rawXidUrl) mode = "xid";
    else if (isProd) {
      throw new Error("xps: XPS_AZURE_AUTH=xid and XPS_AZURE_XID_URL are required in production");
    } else mode = "none";
  }
  if (mode !== "xid" && mode !== "none") {
    throw new Error(`xps: invalid XPS_AZURE_AUTH=${JSON.stringify(env.XPS_AZURE_AUTH)} (use "xid" or "none")`);
  }
  if (isProd && mode === "none") {
    throw new Error("xps: XPS_AZURE_AUTH=none is not allowed in production");
  }

  let xidUrl = rawXidUrl ? normalizeOrigin(rawXidUrl, "XPS_AZURE_XID_URL") : "";
  if (mode === "xid") {
    if (!xidUrl) throw new Error("xps: XPS_AZURE_XID_URL is required when XPS_AZURE_AUTH=xid");
  } else if (!xidUrl) {
    // Only used to form the challenge `authorization` URL for dev clients.
    xidUrl = "http://localhost:8787";
  }

  const tenant = String(env.XPS_AZURE_TENANT || "xid").trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(tenant)) {
    throw new Error("xps: invalid XPS_AZURE_TENANT");
  }

  const rawAudience = String(env[audienceEnv] || defaultAudience).trim();
  if (!rawAudience) throw new Error(`xps: ${audienceEnv} must not be empty`);
  const audience = normalizeOrigin(rawAudience, audienceEnv);

  const issuer = `${xidUrl}/${tenant}`;
  return {
    mode,
    isProd,
    xidUrl,
    tenant,
    audience,
    issuer,
    jwksUrl: `${issuer}/discovery/v2.0/keys`,
    challengeAuthorization: issuer,
  };
}

function defaultUnauthorized(c, challenge, message) {
  c.header("WWW-Authenticate", challenge);
  return c.json({ error: { code: "Unauthorized", message } }, 401);
}

function selectKey(keys, kid) {
  if (kid) return keys.find((k) => k.kid === kid) || null;
  return keys.length === 1 ? keys[0] : null;
}

export function createAzureAuth(env = process.env, opts = {}) {
  const { unauthorized: unauthorizedHook, ...configOpts } = opts;
  const config = resolveAzureAuthConfig(env, configOpts);
  const challenge = `Bearer authorization="${config.challengeAuthorization}", resource="${config.audience}"`;
  const unauthorized = typeof unauthorizedHook === "function" ? unauthorizedHook : defaultUnauthorized;

  if (config.mode === "none") {
    console.warn("[xps:azure] XPS_AZURE_AUTH=none — accepting any Bearer token in dev (do not use in production)");
  }

  let cache = null; // { keys: [{ kid, key }], fetchedAt }
  let inflight = null;
  let lastForcedRefresh = 0;

  async function fetchJwks() {
    const res = await fetch(config.jwksUrl, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`JWKS HTTP ${res.status}`);
    const body = await res.json();
    if (!body || !Array.isArray(body.keys)) throw new Error("Invalid JWKS document");
    const keys = [];
    for (const jwk of body.keys) {
      if (!jwk || jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") continue;
      if (jwk.alg && jwk.alg !== "RS256") continue;
      if (jwk.use && jwk.use !== "sig") continue;
      try {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"]
        );
        keys.push({ kid: typeof jwk.kid === "string" ? jwk.kid : "", key });
      } catch {
        // Ignore individual unusable keys; another key may still verify.
      }
    }
    if (!keys.length) throw new Error("JWKS has no usable RS256 keys");
    return keys;
  }

  async function getKeys({ force = false } = {}) {
    const now = Date.now();
    if (!force && cache && now - cache.fetchedAt < JWKS_TTL_MS) return cache.keys;
    if (force && cache && now - lastForcedRefresh < JWKS_MIN_REFRESH_MS) return cache.keys;
    if (inflight) return inflight;
    if (force) lastForcedRefresh = now;
    inflight = fetchJwks()
      .then((keys) => {
        cache = { keys, fetchedAt: Date.now() };
        return keys;
      })
      .finally(() => {
        inflight = null;
      });
    return inflight;
  }

  async function verifyToken(token) {
    const parts = String(token || "").split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;

    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
      payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    } catch {
      return null;
    }
    if (!header || header.alg !== "RS256") return null;
    if (!payload || typeof payload !== "object") return null;

    const now = Date.now() / 1000;
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= now) return null;
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || payload.nbf > now) return null;
    }
    if (payload.iss !== config.issuer) return null;
    const aud = payload.aud;
    if (Array.isArray(aud)) {
      if (!aud.includes(config.audience)) return null;
    } else if (aud !== config.audience) return null;
    if (payload.token_use !== undefined && payload.token_use !== "access") return null;

    const kid = typeof header.kid === "string" ? header.kid : "";
    let keys;
    try {
      keys = await getKeys();
    } catch {
      return null;
    }
    let candidate = selectKey(keys, kid);
    if (!candidate) {
      try {
        keys = await getKeys({ force: true });
      } catch {
        return null;
      }
      candidate = selectKey(keys, kid);
      if (!candidate) return null;
    }

    try {
      const ok = await crypto.subtle.verify(
        { name: "RSASSA-PKCS1-v1_5" },
        candidate.key,
        Buffer.from(parts[2], "base64url"),
        Buffer.from(`${parts[0]}.${parts[1]}`, "utf8")
      );
      return ok ? payload : null;
    } catch {
      return null;
    }
  }

  async function middleware(c, next) {
    const raw = (c.req.header("authorization") || "").trim();
    const m = /^Bearer\s+(.+)$/i.exec(raw);
    const token = m ? m[1].trim() : "";
    if (!token) return unauthorized(c, challenge, "Missing bearer access token.");

    if (config.mode === "xid") {
      const payload = await verifyToken(token);
      if (!payload) return unauthorized(c, challenge, "Invalid or expired access token.");
      c.set("azureAuth", payload);
    } else {
      c.set("azureAuth", { mode: "none" });
    }
    await next();
  }

  return { config, challenge, middleware, verifyToken };
}

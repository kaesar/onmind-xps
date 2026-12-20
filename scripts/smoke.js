import { mkdtemp, rm, readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "../src/app.js";
import { storageFromEnv } from "../src/store.js";
import { getKey } from "../src/crypto.js";
import { createKeyVaultApp } from "../src/azure/keyvault.js";
import { createAppConfigurationApp } from "../src/azure/appconfig.js";
import { resolveAzureAuthConfig } from "../src/azure/auth.js";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let pass = 0;
let fail = 0;
function check(name, cond, extra = "") {
  if (cond) {
    pass++;
    console.log(`ok - ${name}`);
  } else {
    fail++;
    console.log(`FAIL - ${name} ${extra}`);
  }
}

const dir = await mkdtemp(join(tmpdir(), "xps-smoke-"));
const jsonPath = join(dir, "xsetup.json");
const store = storageFromEnv({ XPS_STORAGE: "json", XPS_JSON_PATH: jsonPath });
const app = createApp({ XPS_ENV: "dev", XPS_ENCRYPTION_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" }, store);
const req = (path, init) => app.request(path, init);
const J = (r) => r.json();

// 1 health
{
  const r = await req("/health");
  const j = await J(r);
  check("health 200 + storage json", r.status === 200 && j.ok && j.storage === "json", JSON.stringify(j));
}

// 2 parameters CRUD
{
  const put1 = await req("/parameters/%2Fapp%2Fdb%2Fhost", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "db.local", type: "String" }),
  });
  const j1 = await J(put1);
  check("PUT param v1", put1.status === 200 && j1.version === 1 && j1.value === "db.local", JSON.stringify(j1));

  const get1 = await req("/parameters/%2Fapp%2Fdb%2Fhost");
  const gj1 = await J(get1);
  check("GET param returns value", get1.status === 200 && gj1.value === "db.local", JSON.stringify(gj1));

  const put2 = await req("/parameters/%2Fapp%2Fdb%2Fhost", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "db.v2", type: "String" }),
  });
  const j2 = await J(put2);
  check("PUT param bumps to v2", put2.status === 200 && j2.version === 2, JSON.stringify(j2));

  await req("/parameters/%2Fapp%2Fother", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "x" }),
  });
  const list = await req("/parameters?path=/app/db");
  const lj = await J(list);
  check("GET /parameters?path filters", list.status === 200 && lj.count === 1, JSON.stringify(lj));

  const del = await req("/parameters/%2Fapp%2Fdb%2Fhost", { method: "DELETE" });
  check("DELETE param 204", del.status === 204);
  const gone = await req("/parameters/%2Fapp%2Fdb%2Fhost");
  check("GET deleted param 404", gone.status === 404);
}

// 3 validation
{
  const bad = await req("/parameters/no-leading-slash", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "x" }),
  });
  check("param without leading / -> 400", bad.status === 400);
  const noval = await req("/parameters/%2Fa", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  check("PUT without value -> 400", noval.status === 400);
}

// 4 secrets
let v1 = "";
{
  const cr = await req("/secrets", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "api/stripe", secretString: "sk-test" }),
  });
  const cj = await J(cr);
  v1 = cj.versionId || "";
  check("POST /secrets 201 + UUID versionId", cr.status === 201 && UUID_RE.test(v1), JSON.stringify(cj));

  const g = await req("/secrets/api%2Fstripe");
  const gj = await J(g);
  check("GET secret returns clear + AWSCURRENT", g.status === 200 && gj.secretString === "sk-test" && gj.versionStages?.includes("AWSCURRENT"), JSON.stringify(gj));

  const raw = await readFile(jsonPath, "utf8");
  check("cleartext NOT on disk (envelope only)", !raw.includes("sk-test") && raw.includes("AES-256-GCM"), raw.slice(0, 120));

  const sec = await req("/secrets", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "bin/data", secretBinary: Buffer.from([1, 2, 3]).toString("base64") }),
  });
  check("POST secretBinary 201", sec.status === 201);
  const bg = await J(await req("/secrets/bin%2Fdata"));
  check("GET secretBinary roundtrips", bg.secretBinary === Buffer.from([1, 2, 3]).toString("base64"), JSON.stringify(bg));

  const up = await req("/secrets/api%2Fstripe", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secretString: "sk-test-2" }),
  });
  const uj = await J(up);
  check("PUT rotates (new UUID)", up.status === 200 && UUID_RE.test(uj.versionId) && uj.versionId !== v1, JSON.stringify(uj));

  const old = await J(await req(`/secrets/api%2Fstripe?versionId=${v1}`));
  check("GET ?versionId=old returns previous + AWSPREVIOUS", old.secretString === "sk-test" && old.versionStages?.includes("AWSPREVIOUS"), JSON.stringify(old));

  const badVer = await req(`/secrets/api%2Fstripe?versionId=v1`);
  check("GET ?versionId=v1 -> 400 (UUID required)", badVer.status === 400);

  const list = await J(await req("/secrets"));
  check("GET /secrets never leaks values", list.items?.every((m) => m.secretString === undefined && m.value === undefined), JSON.stringify(list).slice(0, 200));

  const del = await req("/secrets/api%2Fstripe", { method: "DELETE" });
  check("DELETE secret 204", del.status === 204);
  check("GET deleted secret 404", (await req("/secrets/api%2Fstripe")).status === 404);
}

// 5 SecureString param encrypted at rest
{
  await req("/parameters/%2Fapp%2Ftoken", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "s3cr3t", type: "SecureString" }),
  });
  const raw = await readFile(jsonPath, "utf8");
  check("SecureString encrypted at rest", !raw.includes("s3cr3t") && raw.includes("AES-256-GCM"));
  const g = await J(await req("/parameters/%2Fapp%2Ftoken"));
  check("SecureString GET decrypts", g.value === "s3cr3t", JSON.stringify(g).slice(0, 160));
}

// 6 auth
{
  const guarded = createApp(
    { XPS_API_KEY: "k123", XPS_ENCRYPTION_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
    store
  );
  const denied = await guarded.request("/secrets");
  const allowed = await guarded.request("/secrets", { headers: { "x-api-key": "k123" } });
  const healthOpen = await guarded.request("/health");
  check("API key: 403 without, 200 with, /health open", denied.status === 403 && allowed.status === 200 && healthOpen.status === 200);
}

// 7 storage + key fail-fast
{
  let threw = "";
  try {
    storageFromEnv({ XPS_STORAGE: "bogus" });
  } catch (e) {
    threw = String(e.message || e);
  }
  check("XPS_STORAGE=bogus throws", /unknown XPS_STORAGE/.test(threw), threw.slice(0, 80));

  let keyErr = "";
  try {
    await getKey({ XPS_ENV: "production" });
  } catch (e) {
    keyErr = String(e.message || e);
  }
  check("production without XPS_ENCRYPTION_KEY fails fast", /required in production/.test(keyErr), keyErr.slice(0, 80));
}

// 8 Azure Key Vault Secrets facade (auth=none, dev)
{
  const kvDir = await mkdtemp(join(tmpdir(), "xps-kv-"));
  const kvStore = storageFromEnv({ XPS_STORAGE: "json", XPS_JSON_PATH: join(kvDir, "xsetup.json") });
  const encKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
  const kvEnv = {
    XPS_ENV: "dev",
    XPS_ENCRYPTION_KEY: encKey,
    XPS_AZURE_AUTH: "none",
    XPS_AZURE_VAULT_URL: "https://vault.test",
  };
  const kvApp = createKeyVaultApp(kvEnv, kvStore);
  const kvReq = (path, init) => kvApp.request(path, init);
  const kvAuth = { Authorization: "Bearer dev-anything" };
  const kvJson = { ...kvAuth, "Content-Type": "application/json" };

  const noAuth = await kvReq("https://vault.test/secrets/not-yet");
  const challenge = noAuth.headers.get("www-authenticate") || "";
  check(
    "kv challenge 401 + WWW-Authenticate",
    noAuth.status === 401 &&
      /^Bearer authorization="http:\/\/localhost:8787\/xid", resource="https:\/\/vault\.azure\.net"$/.test(challenge),
    challenge
  );
  const putNoAuth = await kvReq("https://vault.test/secrets/not-yet", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "x" }),
  });
  check(
    "kv unauth PUT rejected without creating",
    putNoAuth.status === 401 && !(await kvStore.getSecret("not-yet")),
    String(putNoAuth.status)
  );

  const put1 = await kvReq("https://vault.test/secrets/my-secret", {
    method: "PUT",
    headers: kvJson,
    body: JSON.stringify({
      value: "v1",
      contentType: "text/plain",
      tags: { env: "dev" },
      attributes: { enabled: true },
    }),
  });
  const pj1 = await J(put1);
  const kvV1 = String(pj1.id || "").split("/").pop();
  const kvV2Get = pj1.id || "";
  check(
    "kv PUT creates 200 bundle + UUID version",
    put1.status === 200 &&
      UUID_RE.test(kvV1) &&
      pj1.value === "v1" &&
      pj1.contentType === "text/plain" &&
      pj1.tags?.env === "dev" &&
      pj1.attributes?.enabled === true &&
      kvV2Get.startsWith("https://vault.test/secrets/my-secret/"),
    JSON.stringify(pj1)
  );

  const rawKv = await readFile(join(kvDir, "xsetup.json"), "utf8");
  check("kv value encrypted at rest", !rawKv.includes('"v1"') && rawKv.includes("AES-256-GCM"));

  const get1 = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  const gj1 = await J(get1);
  check(
    "kv GET returns value + metadata",
    get1.status === 200 && gj1.value === "v1" && gj1.contentType === "text/plain" && gj1.tags?.env === "dev",
    JSON.stringify(gj1)
  );
  const getSlash = await kvReq("https://vault.test/secrets/my-secret/", { headers: kvAuth });
  const getSlashJ = await J(getSlash);
  check(
    "kv GET tolerates trailing slash (SDK latest path)",
    getSlash.status === 200 && getSlashJ.value === "v1",
    JSON.stringify(getSlashJ)
  );

  const put2 = await kvReq("https://vault.test/secrets/my-secret", {
    method: "PUT",
    headers: kvJson,
    body: JSON.stringify({ value: "v2" }),
  });
  const pj2 = await J(put2);
  const kvV2 = String(pj2.id || "").split("/").pop();
  check(
    "kv PUT rotates + preserves metadata",
    put2.status === 200 && UUID_RE.test(kvV2) && kvV2 !== kvV1 && pj2.contentType === "text/plain" && pj2.tags?.env === "dev",
    JSON.stringify(pj2)
  );
  const oldGet = await J(
    await kvReq(`https://vault.test/secrets/my-secret/${kvV1}`, { headers: kvAuth })
  );
  check("kv GET old version", oldGet.value === "v1", JSON.stringify(oldGet));

  const patch = await kvReq(`https://vault.test/secrets/my-secret/${kvV2}`, {
    method: "PATCH",
    headers: kvJson,
    body: JSON.stringify({ tags: { env: "prod" }, attributes: { enabled: false } }),
  });
  const patchJ = await J(patch);
  check(
    "kv PATCH updates tags + disabled",
    patch.status === 200 && patchJ.tags?.env === "prod" && patchJ.attributes?.enabled === false && patchJ.value === undefined,
    JSON.stringify(patchJ)
  );
  const disabled = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  const disabledJ = await J(disabled);
  check(
    "kv disabled GET 403",
    disabled.status === 403 && disabledJ.error?.code === "Forbidden",
    JSON.stringify(disabledJ)
  );

  const nowSec = Math.floor(Date.now() / 1000);
  const patchFuture = await kvReq(`https://vault.test/secrets/my-secret/${kvV2}`, {
    method: "PATCH",
    headers: kvJson,
    body: JSON.stringify({ attributes: { enabled: true, nbf: nowSec + 3600 } }),
  });
  const futureGet = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  check("kv future nbf GET 403", patchFuture.status === 200 && futureGet.status === 403);
  const patchExpired = await kvReq(`https://vault.test/secrets/my-secret/${kvV2}`, {
    method: "PATCH",
    headers: kvJson,
    body: JSON.stringify({ attributes: { nbf: null, exp: nowSec - 10 } }),
  });
  const expiredGet = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  check("kv expired GET 403", patchExpired.status === 200 && expiredGet.status === 403);
  const reenabled = await kvReq(`https://vault.test/secrets/my-secret/${kvV2}`, {
    method: "PATCH",
    headers: kvJson,
    body: JSON.stringify({ attributes: { exp: null } }),
  });
  const reenabledJ = await J(reenabled);
  const okGet = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  check(
    "kv PATCH clears nbf/exp and re-enables",
    reenabled.status === 200 &&
      reenabledJ.attributes?.enabled === true &&
      reenabledJ.attributes?.nbf === undefined &&
      reenabledJ.attributes?.exp === undefined &&
      okGet.status === 200,
    JSON.stringify(reenabledJ)
  );

  // Non-Key-Vault-compatible names stay AWS-only; binary secrets come as base64.
  const awsKv = createApp(kvEnv, kvStore);
  await awsKv.request("/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "bad_name", secretString: "hidden" }),
  });
  await awsKv.request("/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "binary-secret", secretBinary: Buffer.from([1, 2, 3]).toString("base64") }),
  });
  await kvReq("https://vault.test/secrets/third-secret", {
    method: "PUT",
    headers: kvJson,
    body: JSON.stringify({ value: "three" }),
  });

  const list = await kvReq("https://vault.test/secrets", { headers: kvAuth });
  const listJ = await J(list);
  const names = (listJ.value || []).map((x) => x.id.split("/").pop());
  check(
    "kv list filters names + never leaks values",
    list.status === 200 &&
      names.includes("my-secret") &&
      names.includes("binary-secret") &&
      names.includes("third-secret") &&
      !names.includes("bad_name") &&
      listJ.value.every((x) => x.value === undefined),
    JSON.stringify(listJ).slice(0, 400)
  );
  const binGet = await J(await kvReq("https://vault.test/secrets/binary-secret", { headers: kvAuth }));
  check("kv binary secret is base64 in value", binGet.value === Buffer.from([1, 2, 3]).toString("base64"), JSON.stringify(binGet));

  const page1 = await J(await kvReq("https://vault.test/secrets?maxresults=2", { headers: kvAuth }));
  const page2 = page1.nextLink
    ? await J(await kvReq(page1.nextLink, { headers: kvAuth }))
    : { value: [] };
  check(
    "kv list pagination via nextLink",
    page1.value?.length === 2 &&
      typeof page1.nextLink === "string" &&
      page1.nextLink.startsWith("https://vault.test/secrets?") &&
      page2.value?.length === 1 &&
      page2.nextLink === undefined,
    JSON.stringify({ p1: page1.value?.length, next: page1.nextLink, p2: page2.value?.length })
  );

  const vp1 = await J(
    await kvReq("https://vault.test/secrets/my-secret/versions?maxresults=1", { headers: kvAuth })
  );
  const vp2 = vp1.nextLink
    ? await J(await kvReq(vp1.nextLink, { headers: kvAuth }))
    : { value: [] };
  check(
    "kv versions pagination + no values",
    vp1.value?.length === 1 &&
      typeof vp1.nextLink === "string" &&
      vp1.nextLink.includes("/secrets/my-secret/versions?") &&
      vp2.value?.length === 1 &&
      vp2.nextLink === undefined &&
      [...vp1.value, ...vp2.value].every((x) => x.value === undefined),
    JSON.stringify({ vp1, vp2 }).slice(0, 400)
  );

  const badName = await kvReq("https://vault.test/secrets/bad_name", {
    method: "PUT",
    headers: kvJson,
    body: JSON.stringify({ value: "x" }),
  });
  const badNameJ = await J(badName);
  check(
    "kv invalid name 400 BadParameter",
    badName.status === 400 && badNameJ.error?.code === "BadParameter",
    JSON.stringify(badNameJ)
  );
  const missing = await kvReq("https://vault.test/secrets/does-not-exist", { headers: kvAuth });
  const missingJ = await J(missing);
  check(
    "kv missing secret 404 SecretNotFound",
    missing.status === 404 && missingJ.error?.code === "SecretNotFound",
    JSON.stringify(missingJ)
  );
  const badJson = await kvReq("https://vault.test/secrets/my-secret", {
    method: "PUT",
    headers: kvJson,
    body: "{",
  });
  check("kv invalid JSON 400 BadParameter", badJson.status === 400);

  const del = await kvReq("https://vault.test/secrets/my-secret", {
    method: "DELETE",
    headers: kvAuth,
  });
  const delJ = await J(del);
  check(
    "kv DELETE 200 bundle without recoveryId",
    del.status === 200 &&
      String(delJ.id || "").startsWith("https://vault.test/secrets/my-secret/") &&
      delJ.recoveryId === undefined &&
      delJ.value === undefined,
    JSON.stringify(delJ)
  );
  const afterDel = await kvReq("https://vault.test/secrets/my-secret", { headers: kvAuth });
  check("kv deleted GET 404", afterDel.status === 404);

  let prodErr = "";
  try {
    resolveAzureAuthConfig({ XPS_ENV: "production", XPS_ENCRYPTION_KEY: encKey });
  } catch (e) {
    prodErr = String(e.message || e);
  }
  check("kv production without auth fails fast", /required in production/.test(prodErr), prodErr);
  let noneProdErr = "";
  try {
    resolveAzureAuthConfig({ XPS_ENV: "production", XPS_AZURE_AUTH: "none", XPS_ENCRYPTION_KEY: encKey });
  } catch (e) {
    noneProdErr = String(e.message || e);
  }
  check("kv production auth=none rejected", /not allowed in production/.test(noneProdErr), noneProdErr);
  let xidErr = "";
  try {
    resolveAzureAuthConfig({ XPS_ENV: "dev", XPS_AZURE_AUTH: "xid", XPS_ENCRYPTION_KEY: encKey });
  } catch (e) {
    xidErr = String(e.message || e);
  }
  check("kv auth=xid without URL fails fast", /XPS_AZURE_XID_URL is required/.test(xidErr), xidErr);

  const devDefault = resolveAzureAuthConfig({ XPS_ENV: "dev", XPS_ENCRYPTION_KEY: encKey });
  check(
    "kv dev auth defaults to none + default audience",
    devDefault.mode === "none" &&
      devDefault.audience === "https://vault.azure.net" &&
      devDefault.challengeAuthorization === "http://localhost:8787/xid",
    JSON.stringify(devDefault)
  );
  const devAutoXid = resolveAzureAuthConfig({
    XPS_ENV: "dev",
    XPS_ENCRYPTION_KEY: encKey,
    XPS_AZURE_XID_URL: "http://localhost:8787/",
  });
  check(
    "kv dev with XID_URL defaults to xid + strips trailing slash",
    devAutoXid.mode === "xid" && devAutoXid.issuer === "http://localhost:8787/xid",
    JSON.stringify(devAutoXid)
  );
  const prodXid = resolveAzureAuthConfig({
    XPS_ENV: "production",
    XPS_ENCRYPTION_KEY: encKey,
    XPS_AZURE_AUTH: "xid",
    XPS_AZURE_XID_URL: "https://xid.example.com",
    XPS_AZURE_TENANT: "xid",
  });
  check("kv production with xid config accepted", prodXid.mode === "xid", JSON.stringify(prodXid));
  let badAudErr = "";
  try {
    resolveAzureAuthConfig({
      XPS_ENV: "dev",
      XPS_AZURE_AUTH: "xid",
      XPS_AZURE_XID_URL: "http://localhost:8787",
      XPS_AZURE_AUDIENCE: "https://vault.azure.net/?x=1",
    });
  } catch (e) {
    badAudErr = String(e.message || e);
  }
  check("kv invalid audience rejected", /invalid XPS_AZURE_AUDIENCE/.test(badAudErr), badAudErr);

  // 9 Azure Key Vault facade with XID-style RS256 JWKS verification
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
  );
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk = { kty: "RSA", n: exported.n, e: exported.e, alg: "RS256", use: "sig", kid: "smoke-key" };
  const jwksServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === "/xid/discovery/v2.0/keys") return Response.json({ keys: [jwk] });
      return new Response("not found", { status: 404 });
    },
  });
  const xidUrl = `http://127.0.0.1:${jwksServer.port}`;
  const signToken = async (claims, header = { alg: "RS256", typ: "JWT", kid: "smoke-key" }) => {
    const h = Buffer.from(JSON.stringify(header)).toString("base64url");
    const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      pair.privateKey,
      new TextEncoder().encode(`${h}.${p}`)
    );
    return `${h}.${p}.${Buffer.from(new Uint8Array(sig)).toString("base64url")}`;
  };
  const claims = {
    iss: `${xidUrl}/xid`,
    aud: "https://vault.azure.net",
    sub: "svc-xps",
    client_id: "svc-xps",
    token_use: "access",
    iat: nowSec,
    nbf: nowSec - 5,
    exp: nowSec + 60,
  };
  const xidEnv = {
    ...kvEnv,
    XPS_AZURE_AUTH: "xid",
    XPS_AZURE_XID_URL: xidUrl,
    XPS_AZURE_TENANT: "xid",
    XPS_AZURE_AUDIENCE: "https://vault.azure.net",
  };
  const xidApp = createKeyVaultApp(xidEnv, kvStore);
  const xidReq = (path, token) =>
    xidApp.request(`http://localhost:8444${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });

  const xidChallenge = await xidReq("/secrets/binary-secret");
  const xidChallengeHeader = xidChallenge.headers.get("www-authenticate") || "";
  check(
    "kv xid challenge points at XID tenant + audience",
    xidChallenge.status === 401 &&
      xidChallengeHeader.includes(`authorization="${xidUrl}/xid"`) &&
      xidChallengeHeader.includes('resource="https://vault.azure.net"'),
    xidChallengeHeader
  );

  const goodToken = await signToken(claims);
  const good = await xidReq("/secrets/binary-secret", goodToken);
  check("kv xid valid RS256 token accepted", good.status === 200, `${good.status}`);
  const wrongAud = await xidReq("/secrets/binary-secret", await signToken({ ...claims, aud: "https://other.test" }));
  check("kv xid wrong aud rejected 401", wrongAud.status === 401);
  const wrongIss = await xidReq("/secrets/binary-secret", await signToken({ ...claims, iss: `${xidUrl}/other` }));
  check("kv xid wrong iss rejected 401", wrongIss.status === 401);
  const expiredToken = await xidReq("/secrets/binary-secret", await signToken({ ...claims, exp: nowSec - 1 }));
  check("kv xid expired token rejected 401", expiredToken.status === 401);
  const futureNbf = await xidReq("/secrets/binary-secret", await signToken({ ...claims, nbf: nowSec + 300 }));
  check("kv xid future nbf rejected 401", futureNbf.status === 401);
  const tamperedParts = goodToken.split(".");
  tamperedParts[2] = `${tamperedParts[2].slice(0, -2)}AA`;
  const tampered = await xidReq("/secrets/binary-secret", tamperedParts.join("."));
  check("kv xid tampered signature rejected 401", tampered.status === 401);
  const noneAlg = await signToken(claims, { alg: "none", typ: "JWT", kid: "smoke-key" });
  const noneRejected = await xidReq("/secrets/binary-secret", noneAlg);
  check("kv xid alg=none rejected 401", noneRejected.status === 401);

  await jwksServer.stop(true);
  await rm(kvDir, { recursive: true, force: true });
}

// 10 Azure App Configuration facade (official SDK-compatible REST subset)
{
  const acDir = await mkdtemp(join(tmpdir(), "xps-ac-"));
  const acJsonPath = join(acDir, "xsetup.json");
  const acKey = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
  const acStore = storageFromEnv({ XPS_STORAGE: "json", XPS_JSON_PATH: acJsonPath });
  const acEnv = {
    XPS_ENV: "dev",
    XPS_ENCRYPTION_KEY: acKey,
    XPS_AZURE_AUTH: "none",
    XPS_AZURE_APPCONFIG_URL: "https://cfg.test",
  };
  const acApp = createAppConfigurationApp(acEnv, acStore);
  const AC_VERSION = "2026-04-01";
  const acAuth = { Authorization: "Bearer dev-anything" };
  const acJson = { ...acAuth, "Content-Type": "application/json" };
  const acReq = (path, init = {}) =>
    acApp.request(/^https?:\/\//.test(path) ? path : `https://cfg.test${path}`, init);
  const acWithQuery = (path, entries = []) => {
    const params = new URLSearchParams();
    params.set("api-version", AC_VERSION);
    for (const [k, v] of entries) params.append(k, v);
    return `${path}?${params.toString()}`;
  };
  const acKeyPath = (key, entries = []) =>
    acWithQuery(`/kv/${encodeURIComponent(key)}`, entries);
  const acGet = (path, headers = {}) =>
    acReq(path, { headers: { ...acAuth, ...headers } });
  const acGetKey = (key, headers = {}, entries = []) =>
    acGet(acKeyPath(key, entries), headers);
  const acPutKey = (key, body, headers = {}, entries = []) =>
    acReq(acKeyPath(key, entries), {
      method: "PUT",
      headers: { ...acJson, ...headers },
      body: JSON.stringify(body),
    });
  const acDeleteKey = (key, headers = {}, entries = []) =>
    acReq(acKeyPath(key, entries), {
      method: "DELETE",
      headers: { ...acAuth, ...headers },
    });
  const acList = async (entries = [], headers = {}) => {
    const r = await acGet(acWithQuery("/kv", entries), headers);
    const j = r.status === 304 ? null : await J(r);
    return { r, j };
  };

  // auth challenge + api-version
  const noAuth = await acReq(acWithQuery("/kv", [["key", "missing"]]));
  const noAuthBody = await J(noAuth);
  const challengeHeader = noAuth.headers.get("www-authenticate") || "";
  check(
    "ac challenge 401 problem+json + WWW-Authenticate",
    noAuth.status === 401 &&
      (noAuth.headers.get("content-type") || "").startsWith("application/problem+json") &&
      noAuthBody.type === "https://azconfig.io/errors/unauthorized" &&
      noAuthBody.status === 401 &&
      /^Bearer authorization="http:\/\/localhost:8787\/xid", resource="https:\/\/appconfig\.azure\.com"$/.test(
        challengeHeader
      ),
    `${noAuth.status} ${challengeHeader} ${JSON.stringify(noAuthBody)}`
  );
  const noAuthPut = await acReq(acKeyPath("ac-unauth"), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: "x" }),
  });
  check(
    "ac unauth PUT rejected without creating",
    noAuthPut.status === 401 && !(await acStore.getSecret("ac-unauth")),
    String(noAuthPut.status)
  );

  const missingVersion = await acGet("/kv");
  const missingVersionJ = await J(missingVersion);
  check(
    "ac missing api-version 400 problem",
    missingVersion.status === 400 &&
      (missingVersion.headers.get("content-type") || "").startsWith("application/problem+json") &&
      missingVersionJ.status === 400 &&
      missingVersionJ.type === "https://azconfig.io/errors/invalid-argument",
    JSON.stringify(missingVersionJ)
  );
  const emptyVersion = await acGet("/kv?api-version=");
  check("ac empty api-version 400", emptyVersion.status === 400);
  const opaqueVersion = await acGet("/kv?api-version=opaque-dev");
  check("ac opaque api-version accepted", opaqueVersion.status === 200);

  // key grammar / invalid keys / trailing collection slash
  const trailingList = await acGet(acWithQuery("/kv/"));
  check("ac GET /kv/ empty key 400", trailingList.status === 400);
  const emptyKeyPut = await acReq(acWithQuery("/kv/"), {
    method: "PUT",
    headers: acJson,
    body: JSON.stringify({ value: "x" }),
  });
  check("ac PUT empty key 400", emptyKeyPut.status === 400);
  const dotKeyGet = await acGet(acWithQuery("/kv/."));
  const dotDotKeyGet = await acGet(acWithQuery("/kv/.."));
  const encodedDotKeyGet = await acGet(acWithQuery("/kv/%2E"));
  const encodedDotDotKeyGet = await acGet(acWithQuery("/kv/%2E%2E"));
  check(
    "ac . / .. / %2E / %2E%2E keys normalized then rejected 400",
    dotKeyGet.status === 400 &&
      dotDotKeyGet.status === 400 &&
      encodedDotKeyGet.status === 400 &&
      encodedDotDotKeyGet.status === 400,
    [dotKeyGet.status, dotDotKeyGet.status, encodedDotKeyGet.status, encodedDotDotKeyGet.status].join(
      "/"
    )
  );
  const percentKeyGet = await acGet(acWithQuery("/kv/bad%25key"));
  check("ac key containing % rejected 400", percentKeyGet.status === 400);
  const percentKeyPut = await acReq(acWithQuery("/kv/bad%25key"), {
    method: "PUT",
    headers: acJson,
    body: JSON.stringify({ value: "x" }),
  });
  check("ac PUT key containing % rejected 400", percentKeyPut.status === 400);

  // create / read / metadata / encryption at rest
  const alpha = "ac-alpha-main";
  const alphaPlain = "ac-plain-secret-value-7f3a9c";
  const createdRes = await acPutKey(alpha, {
    value: alphaPlain,
    content_type: "text/plain; charset=utf-8",
    description: "first description",
    tags: { env: "dev", team: "core" },
  });
  const created = await J(createdRes);
  let alphaEtag = created.etag || "";
  check(
    "ac PUT creates 200 setting with UUID etag + metadata",
    createdRes.status === 200 &&
      UUID_RE.test(alphaEtag) &&
      created.key === alpha &&
      created.value === alphaPlain &&
      created.content_type === "text/plain; charset=utf-8" &&
      created.description === "first description" &&
      created.tags?.env === "dev" &&
      created.tags?.team === "core" &&
      created.locked === false &&
      !("label" in created) &&
      Number.isFinite(Date.parse(created.last_modified)) &&
      (createdRes.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.kv+json"
      ) &&
      createdRes.headers.get("etag") === `"${alphaEtag}"` &&
      Number.isFinite(Date.parse(createdRes.headers.get("last-modified") || "")) &&
      !!createdRes.headers.get("x-ms-date"),
    JSON.stringify(created)
  );
  const rawAc1 = await readFile(acJsonPath, "utf8");
  check(
    "ac setting value encrypted at rest",
    !rawAc1.includes(alphaPlain) && rawAc1.includes("AES-256-GCM"),
    rawAc1.slice(0, 160)
  );
  const gotAlpha = await J(await acGetKey(alpha));
  check(
    "ac GET setting returns value + metadata",
    gotAlpha.key === alpha &&
      gotAlpha.value === alphaPlain &&
      gotAlpha.content_type === "text/plain; charset=utf-8" &&
      gotAlpha.description === "first description" &&
      gotAlpha.tags?.team === "core" &&
      !("label" in gotAlpha),
    JSON.stringify(gotAlpha)
  );
  const headAlpha = await acReq(acKeyPath(alpha), { method: "HEAD", headers: acAuth });
  check(
    "ac HEAD setting 200 empty + headers",
    headAlpha.status === 200 &&
      (await headAlpha.text()) === "" &&
      headAlpha.headers.get("etag") === `"${alphaEtag}"` &&
      (headAlpha.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.kv+json"
      ),
    `${headAlpha.status} ${headAlpha.headers.get("etag")}`
  );
  const missingKeyRes = await acGetKey("ac-does-not-exist");
  const missingKeyJ = await J(missingKeyRes);
  check(
    "ac GET missing setting 404 problem",
    missingKeyRes.status === 404 &&
      missingKeyJ.type === "https://azconfig.io/errors/not-found" &&
      missingKeyJ.status === 404 &&
      missingKeyJ.name === "ac-does-not-exist",
    JSON.stringify(missingKeyJ)
  );

  const updated1 = await J(
    await acPutKey(alpha, {
      value: "ac-value-v2",
      content_type: "application/json",
      description: "second description",
      tags: { env: "prod" },
    })
  );
  check(
    "ac PUT update rotates etag + replaces metadata",
    updated1.etag !== alphaEtag &&
      updated1.value === "ac-value-v2" &&
      updated1.content_type === "application/json" &&
      updated1.description === "second description" &&
      updated1.tags?.env === "prod" &&
      updated1.tags?.team === undefined &&
      updated1.locked === false,
    JSON.stringify(updated1)
  );
  const previousAlphaEtag = alphaEtag;
  alphaEtag = updated1.etag;
  const updated2 = await J(await acPutKey(alpha, { value: "ac-value-v3" }));
  check(
    "ac PUT omitted metadata clears content_type/description/tags",
    updated2.etag !== alphaEtag &&
      updated2.value === "ac-value-v3" &&
      !("content_type" in updated2) &&
      !("description" in updated2) &&
      Object.keys(updated2.tags || {}).length === 0,
    JSON.stringify(updated2)
  );
  const staleEtagBeforeCondition = alphaEtag;
  alphaEtag = updated2.etag;

  // conditionals + add duplicate + delete
  const getStaleIfMatch = await acGetKey(alpha, { "If-Match": `"${previousAlphaEtag}"` });
  check(
    "ac GET If-Match mismatch 412 problem",
    getStaleIfMatch.status === 412 &&
      (await J(getStaleIfMatch)).type === "https://azconfig.io/errors/precondition-failed"
  );
  const getGoodIfMatch = await acGetKey(alpha, { "If-Match": `"${alphaEtag}"` });
  check("ac GET If-Match match 200", getGoodIfMatch.status === 200);
  const getUnchanged = await acGetKey(alpha, { "If-None-Match": `"${alphaEtag}"` });
  check(
    "ac GET If-None-Match current 304 + etag",
    getUnchanged.status === 304 &&
      (await getUnchanged.text()) === "" &&
      getUnchanged.headers.get("etag") === `"${alphaEtag}"` &&
      !!getUnchanged.headers.get("last-modified"),
    `${getUnchanged.status} ${getUnchanged.headers.get("etag")}`
  );
  const getNoneMismatch = await acGetKey(alpha, {
    "If-None-Match": `"${staleEtagBeforeCondition}"`,
  });
  check("ac GET If-None-Match stale 200", getNoneMismatch.status === 200);
  const stalePut = await acPutKey(
    alpha,
    { value: "should-not-write" },
    { "If-Match": `"${staleEtagBeforeCondition}"` }
  );
  check("ac PUT stale If-Match 412", stalePut.status === 412);
  const afterStale = await J(await acGetKey(alpha));
  check(
    "ac rejected conditional PUT did not change value",
    afterStale.value === "ac-value-v3" && afterStale.etag === alphaEtag,
    JSON.stringify(afterStale)
  );
  const goodPut = await J(
    await acPutKey(alpha, { value: "ac-value-v4" }, { "If-Match": `"${alphaEtag}"` })
  );
  check(
    "ac PUT If-Match current updates",
    goodPut.value === "ac-value-v4" && goodPut.etag !== alphaEtag,
    JSON.stringify(goodPut)
  );
  alphaEtag = goodPut.etag;

  const beta = "ac-beta-main";
  const betaAdd = await acPutKey(
    beta,
    { value: "beta-v1" },
    { "If-None-Match": "*" }
  );
  const betaAdded = await J(betaAdd);
  check(
    "ac PUT If-None-Match:* creates missing 200",
    betaAdd.status === 200 && betaAdded.key === beta && UUID_RE.test(betaAdded.etag || ""),
    JSON.stringify(betaAdded)
  );
  const betaDup = await acPutKey(
    beta,
    { value: "beta-dup" },
    { "If-None-Match": "*" }
  );
  const betaDupJ = await J(betaDup);
  check(
    "ac PUT If-None-Match:* duplicate 412",
    betaDup.status === 412 &&
      betaDupJ.type === "https://azconfig.io/errors/precondition-failed",
    JSON.stringify(betaDupJ)
  );
  const gammaMissingIfMatch = await acPutKey(
    "ac-gamma-main",
    { value: "gamma" },
    { "If-Match": "*" }
  );
  check(
    "ac PUT If-Match:* missing 412 + not created",
    gammaMissingIfMatch.status === 412 && !(await acStore.getSecret("ac-gamma-main"))
  );
  const betaStaleDelete = await acDeleteKey(beta, {
    "If-Match": `"${previousAlphaEtag}"`,
  });
  check("ac DELETE stale If-Match 412", betaStaleDelete.status === 412);
  const betaDelete = await acDeleteKey(beta, {
    "If-Match": `"${betaAdded.etag}"`,
  });
  const betaDeleted = await J(betaDelete);
  check(
    "ac DELETE existing 200 returns deleted setting",
    betaDelete.status === 200 &&
      betaDeleted.key === beta &&
      betaDeleted.value === "beta-v1" &&
      betaDeleted.etag === betaAdded.etag,
    JSON.stringify(betaDeleted)
  );
  const betaGone = await acGetKey(beta);
  check("ac GET deleted setting 404", betaGone.status === 404);
  const betaDeleteMissing = await acDeleteKey(beta);
  check(
    "ac DELETE missing setting 204 empty",
    betaDeleteMissing.status === 204 && (await betaDeleteMissing.text()) === ""
  );

  // locks
  const lockStale = await acReq(acWithQuery(`/locks/${encodeURIComponent(alpha)}`), {
    method: "PUT",
    headers: { ...acAuth, "If-Match": `"${staleEtagBeforeCondition}"` },
  });
  check("ac PUT lock stale If-Match 412", lockStale.status === 412);
  const lockRes = await acReq(acWithQuery(`/locks/${encodeURIComponent(alpha)}`), {
    method: "PUT",
    headers: { ...acAuth, "If-Match": `"${alphaEtag}"` },
  });
  const lockJ = await J(lockRes);
  check(
    "ac PUT lock 200 locked=true + same etag",
    lockRes.status === 200 && lockJ.locked === true && lockJ.etag === alphaEtag,
    JSON.stringify(lockJ)
  );
  const lockedGet = await J(await acGetKey(alpha));
  check("ac locked setting GET locked=true", lockedGet.locked === true && lockedGet.value === "ac-value-v4");
  const lockedPut = await acPutKey(alpha, { value: "blocked" });
  const lockedPutJ = await J(lockedPut);
  check(
    "ac locked PUT 409 key-locked problem",
    lockedPut.status === 409 &&
      lockedPutJ.type === "https://azconfig.io/errors/key-locked" &&
      lockedPutJ.name === alpha &&
      lockedPutJ.status === 409 &&
      typeof lockedPutJ.title === "string" &&
      typeof lockedPutJ.detail === "string",
    JSON.stringify(lockedPutJ)
  );
  const lockedDelete = await acDeleteKey(alpha);
  check(
    "ac locked DELETE 409 key-locked + still exists",
    lockedDelete.status === 409 &&
      (await J(lockedDelete)).type === "https://azconfig.io/errors/key-locked" &&
      !!(await acStore.getSecret(alpha))
  );
  const lockLabel = await acReq(
    acWithQuery(`/locks/${encodeURIComponent(alpha)}`, [["label", "prod"]]),
    { method: "PUT", headers: acAuth }
  );
  check("ac lock with non-empty label 404", lockLabel.status === 404);
  const unlockLabel = await acReq(
    acWithQuery(`/locks/${encodeURIComponent(alpha)}`, [["label", "prod"]]),
    { method: "DELETE", headers: acAuth }
  );
  check("ac unlock with non-empty label 404", unlockLabel.status === 404);
  const lockMissing = await acReq(acWithQuery("/locks/ac-lock-missing"), {
    method: "PUT",
    headers: acAuth,
  });
  check("ac lock missing key 404", lockMissing.status === 404);
  const unlockStale = await acReq(acWithQuery(`/locks/${encodeURIComponent(alpha)}`), {
    method: "DELETE",
    headers: { ...acAuth, "If-Match": `"${staleEtagBeforeCondition}"` },
  });
  check("ac unlock stale If-Match 412", unlockStale.status === 412);
  const unlockRes = await acReq(acWithQuery(`/locks/${encodeURIComponent(alpha)}`), {
    method: "DELETE",
    headers: { ...acAuth, "If-Match": `"${alphaEtag}"` },
  });
  const unlockJ = await J(unlockRes);
  check(
    "ac DELETE lock unlocks 200",
    unlockRes.status === 200 && unlockJ.locked === false && unlockJ.etag === alphaEtag,
    JSON.stringify(unlockJ)
  );

  // labels MVP behavior
  const putLabeled = await acPutKey(alpha, { value: "x" }, {}, [["label", "prod"]]);
  check("ac PUT non-empty label query 400", putLabeled.status === 400);
  const putBodyLabel = await acPutKey("ac-labeled-body", { value: "x", label: "prod" });
  check(
    "ac PUT non-empty body label 400 + not created",
    putBodyLabel.status === 400 && !(await acStore.getSecret("ac-labeled-body"))
  );
  const getLabeled = await acGetKey(alpha, {}, [["label", "prod"]]);
  check("ac GET non-empty label 404", getLabeled.status === 404);
  const listLabeled = await acList([["key", alpha], ["label", "prod"]]);
  check(
    "ac list non-empty label returns empty",
    listLabeled.r.status === 200 && listLabeled.j.items?.length === 0,
    JSON.stringify(listLabeled.j)
  );
  const deleteLabeled = await acDeleteKey(alpha, {}, [["label", "prod"]]);
  check(
    "ac DELETE non-empty label 204 + setting untouched",
    deleteLabeled.status === 204 && !!(await acStore.getSecret(alpha))
  );
  const getNullLabel = await acGetKey(alpha, {}, [["label", "\0"]]);
  const getEmptyLabel = await acGetKey(alpha, {}, [["label", ""]]);
  check(
    "ac GET label=\\0/empty treated as unlabeled",
    getNullLabel.status === 200 && getEmptyLabel.status === 200
  );
  const listNullLabel = await acList([["key", alpha], ["label", "\0"]]);
  check(
    "ac list label=\\0 includes unlabeled setting",
    listNullLabel.j.items?.length === 1 && listNullLabel.j.items[0].key === alpha,
    JSON.stringify(listNullLabel.j)
  );
  const labelsRes = await acGet(acWithQuery("/labels"));
  const labelsJ = await J(labelsRes);
  check(
    "ac GET /labels empty labelset",
    labelsRes.status === 200 &&
      (labelsRes.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.labelset+json"
      ) &&
      Array.isArray(labelsJ.items) &&
      labelsJ.items.length === 0,
    JSON.stringify(labelsJ)
  );
  const labelsHead = await acReq(acWithQuery("/labels"), {
    method: "HEAD",
    headers: acAuth,
  });
  check(
    "ac HEAD /labels 200 empty",
    labelsHead.status === 200 && (await labelsHead.text()) === ""
  );
  const labelsFiltered = await acGet(acWithQuery("/labels", [["name", "prod*"]]));
  check(
    "ac GET /labels?name=prod* empty",
    labelsFiltered.status === 200 && (await J(labelsFiltered)).items?.length === 0
  );
  const labelsBad = await acGet(acWithQuery("/labels", [["name", "bad\\"]]));
  check("ac /labels invalid filter 400", labelsBad.status === 400);

  // full key grammar: slash, Unicode, reserved chars, direct raw slash path
  const specialKeys = [
    ["ac/slash:key", "slash-colon-value"],
    ["ac-ü-日本-😀", "unicode-value"],
    ["ac space,star*back\\slash?hash#colon:key", "reserved-value"],
  ];
  let specialsOk = true;
  for (const [key, value] of specialKeys) {
    const put = await acPutKey(key, { value });
    const get = await acGetKey(key);
    const putJ = await J(put);
    const getJ = await J(get);
    if (
      put.status !== 200 ||
      get.status !== 200 ||
      putJ.key !== key ||
      getJ.key !== key ||
      getJ.value !== value
    ) {
      specialsOk = false;
      console.log("special key failed", key, put.status, get.status, JSON.stringify(getJ));
    }
  }
  check("ac slash/Unicode/reserved/space keys roundtrip", specialsOk);
  const rawSlashKey = "ac/direct/slash";
  const rawSlashPut = await acReq(acWithQuery(`/kv/${rawSlashKey}`), {
    method: "PUT",
    headers: acJson,
    body: JSON.stringify({ value: "raw-slash-value" }),
  });
  const rawSlashJ = await J(rawSlashPut);
  const rawSlashGet = await J(await acGet(acWithQuery(`/kv/${rawSlashKey}`)));
  check(
    "ac direct raw slash path maps to slash key",
    rawSlashPut.status === 200 &&
      rawSlashJ.key === rawSlashKey &&
      rawSlashGet.value === "raw-slash-value",
    JSON.stringify(rawSlashGet)
  );
  const awsInspectApp = createApp(acEnv, acStore);
  const awsBadName = await awsInspectApp.request(
    `/secrets/${encodeURIComponent(specialKeys[2][0])}`
  );
  check(
    "ac non-AWS-valid key stays in store but AWS API rejects",
    awsBadName.status === 400 &&
      !!(await acStore.getSecret(specialKeys[2][0]))
  );
  const keysSpecial = await acGet(
    acWithQuery("/keys", [["name", "ac space*"]])
  );
  const keysSpecialJ = await J(keysSpecial);
  check(
    "ac GET /keys name filter finds reserved key",
    keysSpecial.status === 200 &&
      (keysSpecial.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.keyset+json"
      ) &&
      keysSpecialJ.items?.some((x) => x.name === specialKeys[2][0]),
    JSON.stringify(keysSpecialJ)
  );

  // binary XPS secret => base64 value + revisions preserve binary version
  const binaryName = "ac-binary-main";
  const binaryB64 = Buffer.from([0, 1, 2, 250, 255]).toString("base64");
  const awsAcApp = createApp(acEnv, acStore);
  const binCreate = await awsAcApp.request("/secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: binaryName,
      secretBinary: binaryB64,
      description: "binary description",
      tags: { kind: "binary" },
    }),
  });
  const binGet = await J(await acGetKey(binaryName));
  check(
    "ac binary XPS secret returns base64 value",
    binCreate.status === 201 &&
      binGet.value === binaryB64 &&
      binGet.description === "binary description" &&
      binGet.tags?.kind === "binary",
    JSON.stringify(binGet)
  );
  const binOverwrite = await J(await acPutKey(binaryName, { value: "binary-now-string" }));
  const binRevs = await J(
    await acGet(acWithQuery("/revisions", [["key", binaryName]]))
  );
  check(
    "ac binary revision + string revision listed",
    binOverwrite.value === "binary-now-string" &&
      binRevs.items?.length === 2 &&
      binRevs.items.some((x) => x.value === binaryB64) &&
      binRevs.items.some((x) => x.value === "binary-now-string"),
    JSON.stringify(binRevs)
  );
  const binDel = await acDeleteKey(binaryName);
  check("ac delete previously binary setting 200", binDel.status === 200);

  // filters, escaping, tags, $select
  const fltKeys = [
    ["flt-a", "va", { env: "prod", team: "core" }, "da"],
    ["flt-b", "vb", { env: "prod", team: "other" }, ""],
    ["flt-a,b", "vcomma", { team: "core" }, ""],
    ["flt-a*b", "vstar", { env: "prod", team: "core" }, ""],
    ["flt-aXb", "vx", {}, ""],
    ["flt-a\\b", "vback", { env: "prod" }, ""],
    ["flt-ü", "vuni", { env: "prod" }, ""],
  ];
  for (const [key, value, tags, description] of fltKeys) {
    await acPutKey(key, { value, tags, ...(description ? { description } : {}) });
  }
  const namesOf = (j) => (j.items || []).map((x) => x.key);
  const fltAll = await acList([["key", "flt-*"]]);
  const fltNames = namesOf(fltAll.j);
  check(
    "ac key filter wildcard + sorted deterministic",
    fltAll.r.status === 200 &&
      fltNames.length === 7 &&
      fltNames.every((n, i) => i === 0 || fltNames[i - 1] <= n) &&
      (fltAll.r.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.kvset+json"
      ) &&
      /^[0-9a-f]{64}$/.test(fltAll.j.etag || "") &&
      fltAll.r.headers.get("etag") === `"${fltAll.j.etag}"`,
    JSON.stringify(fltNames)
  );
  const fltAlt = await acList([["key", "flt-a,flt-b"]]);
  check(
    "ac key filter comma alternatives",
    JSON.stringify(namesOf(fltAlt.j)) === JSON.stringify(["flt-a", "flt-b"]),
    JSON.stringify(namesOf(fltAlt.j))
  );
  const fltComma = await acList([["key", "flt-a\\,b"]]);
  check(
    "ac key filter escaped comma literal",
    JSON.stringify(namesOf(fltComma.j)) === JSON.stringify(["flt-a,b"]),
    JSON.stringify(namesOf(fltComma.j))
  );
  const fltStar = await acList([["key", "flt-a\\*b"]]);
  check(
    "ac key filter escaped star literal",
    JSON.stringify(namesOf(fltStar.j)) === JSON.stringify(["flt-a*b"]),
    JSON.stringify(namesOf(fltStar.j))
  );
  const fltBack = await acList([["key", "flt-a\\\\b"]]);
  check(
    "ac key filter escaped backslash literal",
    JSON.stringify(namesOf(fltBack.j)) === JSON.stringify(["flt-a\\b"]),
    JSON.stringify(namesOf(fltBack.j))
  );
  const fltTooMany = await acList([["key", "a,b,c,d,e,f"]]);
  check("ac key filter >5 alternatives 400", fltTooMany.r.status === 400);
  const fltBadEscape = await acList([["key", "flt-*\\"]]);
  check("ac key filter trailing escape 400", fltBadEscape.r.status === 400);

  const tag1 = await acList([["key", "flt-*"], ["tags", "env=prod"]]);
  check(
    "ac tags filter exact",
    tag1.j.items?.length === 5 && tag1.j.items.every((x) => x.tags?.env === "prod"),
    JSON.stringify(namesOf(tag1.j))
  );
  const tag2 = await acList([
    ["key", "flt-*"],
    ["tags", "env=prod"],
    ["tags", "team=core"],
  ]);
  check(
    "ac repeated tags filter AND",
    JSON.stringify(namesOf(tag2.j).sort()) === JSON.stringify(["flt-a", "flt-a*b"]),
    JSON.stringify(namesOf(tag2.j))
  );
  const tagNone = await acList([
    ["key", "flt-*"],
    ["tags", "env=prod"],
    ["tags", "env=dev"],
  ]);
  check("ac conflicting tags filters empty", tagNone.j.items?.length === 0);
  const tagBad1 = await acList([["tags", "missing-equals"]]);
  const tagBad2 = await acList([["tags", "=value"]]);
  check(
    "ac malformed tags filters 400",
    tagBad1.r.status === 400 && tagBad2.r.status === 400
  );
  const tagTooMany = await acList([
    ["tags", "a=1"],
    ["tags", "b=2"],
    ["tags", "c=3"],
    ["tags", "d=4"],
    ["tags", "e=5"],
    ["tags", "f=6"],
  ]);
  check("ac >5 tags filters 400", tagTooMany.r.status === 400);

  const selectOne = await acGetKey("flt-a", {}, [["$select", "key,value"]]);
  const selectOneJ = await J(selectOne);
  check(
    "ac $select single setting only requested fields",
    selectOne.status === 200 &&
      JSON.stringify(Object.keys(selectOneJ).sort()) === JSON.stringify(["key", "value"]) &&
      selectOneJ.key === "flt-a" &&
      selectOneJ.value === "va",
    JSON.stringify(selectOneJ)
  );
  const selectUpper = await acGetKey("flt-a", {}, [["$Select", "key,value"]]);
  check("ac $Select case-insensitive accepted", selectUpper.status === 200);
  const selectLabel = await J(
    await acGetKey("flt-a", {}, [["$select", "key,content_type,label"]])
  );
  check(
    "ac $select optional content_type + unlabeled label",
    selectLabel.key === "flt-a" &&
      selectLabel.label === null &&
      !("content_type" in selectLabel),
    JSON.stringify(selectLabel)
  );
  const selectBad = await acGetKey("flt-a", {}, [["$select", "bogus"]]);
  check("ac $select unknown field 400", selectBad.status === 400);
  const selectList = await acList([["key", "flt-a"], ["$select", "key,value"]]);
  check(
    "ac list $select projected items",
    selectList.j.items?.length === 1 &&
      JSON.stringify(Object.keys(selectList.j.items[0]).sort()) ===
        JSON.stringify(["key", "value"]),
    JSON.stringify(selectList.j)
  );

  // 10 KB combined limit
  const sizeKey = "sz-edge";
  const sizeEdgeValue = "x".repeat(10240 - Buffer.byteLength(sizeKey, "utf8"));
  const sizeEdge = await acPutKey(sizeKey, { value: sizeEdgeValue });
  check("ac combined 10 KB exact accepted", sizeEdge.status === 200);
  await acDeleteKey(sizeKey);
  const sizeOver = await acPutKey("sz-over", { value: "x".repeat(10241) });
  const sizeCombo = await acPutKey("sz-combo", {
    value: "y".repeat(9900),
    description: "d".repeat(400),
  });
  const sizeUnicode = await acPutKey("sz-uni", { value: "é".repeat(6000) });
  check(
    "ac over 10 KB payloads rejected 400",
    sizeOver.status === 400 && sizeCombo.status === 400 && sizeUnicode.status === 400
  );
  const sizeOverGone = await acGetKey("sz-over");
  check("ac over-limit key not created", sizeOverGone.status === 404);

  // revisions
  const revKey = "rev-main";
  const rev1 = await J(await acPutKey(revKey, {
    value: "rev-v1",
    description: "d1",
    tags: { stage: "one" },
  }));
  const rev2 = await J(await acPutKey(revKey, {
    value: "rev-v2",
    description: "d2",
    tags: { stage: "two" },
  }));
  const revListRes = await acGet(acWithQuery("/revisions", [["key", revKey]]));
  const revList = await J(revListRes);
  check(
    "ac revisions list all versions newest metadata",
    revListRes.status === 200 &&
      (revListRes.headers.get("content-type") || "").includes(
        "application/vnd.microsoft.appconfig.kvset+json"
      ) &&
      revList.items?.length === 2 &&
      revList.items.some((x) => x.etag === rev1.etag && x.value === "rev-v1") &&
      revList.items.some((x) => x.etag === rev2.etag && x.value === "rev-v2") &&
      revList.items.every(
        (x) => x.key === revKey && Number.isFinite(Date.parse(x.last_modified))
      ) &&
      revList.etag &&
      revListRes.headers.get("etag") === `"${revList.etag}"`,
    JSON.stringify(revList)
  );
  const revHead = await acReq(acWithQuery("/revisions", [["key", revKey]]), {
    method: "HEAD",
    headers: acAuth,
  });
  check(
    "ac HEAD /revisions 200 empty + etag",
    revHead.status === 200 &&
      (await revHead.text()) === "" &&
      revHead.headers.get("etag") === `"${revList.etag}"`
  );
  const revLabel = await acGet(
    acWithQuery("/revisions", [["key", revKey], ["label", "prod"]])
  );
  check(
    "ac revisions non-empty label empty",
    revLabel.status === 200 && (await J(revLabel)).items?.length === 0
  );
  const revSelect = await acGet(
    acWithQuery("/revisions", [["key", revKey], ["$select", "key,value"]])
  );
  const revSelectJ = await J(revSelect);
  check(
    "ac revisions $select",
    revSelectJ.items?.length === 2 &&
      revSelectJ.items.every(
        (x) => JSON.stringify(Object.keys(x).sort()) === JSON.stringify(["key", "value"])
      ),
    JSON.stringify(revSelectJ)
  );
  const revBadFilter = await acGet(acWithQuery("/revisions", [["key", "rev-*\\"]]));
  check("ac revisions invalid filter 400", revBadFilter.status === 400);

  // >100 pagination for settings, keys, revisions + ETag/304/HEAD
  const pgCount = 105;
  const pgNames = [];
  for (let i = 0; i < pgCount; i++) {
    const key = `pg-${String(i).padStart(3, "0")}`;
    pgNames.push(key);
    const r = await acPutKey(key, { value: `pv-${i}` });
    if (r.status !== 200) throw new Error(`pagination setup failed ${r.status}`);
  }
  const page1 = await acList([["key", "pg-*"]]);
  const next1 = page1.j["@nextLink"] || "";
  const link1 = page1.r.headers.get("link") || "";
  check(
    "ac list paginates 100 + @nextLink + Link header",
    page1.r.status === 200 &&
      page1.j.items?.length === 100 &&
      typeof page1.j["@nextLink"] === "string" &&
      next1.startsWith("https://cfg.test/kv?") &&
      next1.includes("after=") &&
      link1 === `<${next1}>; rel="next"`,
    JSON.stringify({ count: page1.j.items?.length, next1, link1 })
  );
  const page2Res = await acGet(next1);
  const page2 = await J(page2Res);
  const pgCollected = [...page1.j.items, ...(page2.items || [])].map((x) => x.key);
  check(
    "ac pagination follows @nextLink to final 5 + unique page etags",
    page2Res.status === 200 &&
      page2.items?.length === 5 &&
      !page2["@nextLink"] &&
      !page2Res.headers.get("link") &&
      page2.etag !== page1.j.etag &&
      pgCollected.length === pgCount &&
      new Set(pgCollected).size === pgCount &&
      JSON.stringify(pgCollected.slice().sort()) === JSON.stringify(pgNames),
    JSON.stringify({
      p2: page2.items?.length,
      next: page2["@nextLink"],
      etags: [page1.j.etag, page2.etag],
    })
  );
  const badAfter = await acList([["key", "pg-*"], ["after", "not-a-token"]]);
  check("ac invalid after token 400", badAfter.r.status === 400);

  const listHead = await acReq(acWithQuery("/kv", [["key", "pg-*"]]), {
    method: "HEAD",
    headers: acAuth,
  });
  check(
    "ac HEAD /kv returns page etag + Link without body",
    listHead.status === 200 &&
      (await listHead.text()) === "" &&
      listHead.headers.get("etag") === `"${page1.j.etag}"` &&
      listHead.headers.get("link") === `<${next1}>; rel="next"`,
    `${listHead.status} ${listHead.headers.get("etag")} ${listHead.headers.get("link")}`
  );
  const unchangedPage1 = await acList(
    [["key", "pg-*"]],
    { "If-None-Match": `"${page1.j.etag}"` }
  );
  check(
    "ac list If-None-Match unchanged 304 + etag + Link",
    unchangedPage1.r.status === 304 &&
      (await unchangedPage1.r.text()) === "" &&
      unchangedPage1.r.headers.get("etag") === `"${page1.j.etag}"` &&
      unchangedPage1.r.headers.get("link") === `<${next1}>; rel="next"`,
    `${unchangedPage1.r.status} ${unchangedPage1.r.headers.get("etag")} ${unchangedPage1.r.headers.get("link")}`
  );
  const unchangedPage2 = await acList(
    [["key", "pg-*"], ["after", new URL(next1).searchParams.get("after")]],
    { "If-None-Match": `"${page2.etag}"` }
  );
  check(
    "ac final page 304 has no Link",
    unchangedPage2.r.status === 304 &&
      unchangedPage2.r.headers.get("etag") === `"${page2.etag}"` &&
      !unchangedPage2.r.headers.get("link")
  );
  const badListIfMatch = await acList(
    [["key", "pg-*"]],
    { "If-Match": `"${"0".repeat(64)}"` }
  );
  const goodListIfMatch = await acList(
    [["key", "pg-*"]],
    { "If-Match": `"${page1.j.etag}"` }
  );
  check(
    "ac list If-Match mismatch 412 / match 200",
    badListIfMatch.r.status === 412 && goodListIfMatch.r.status === 200,
    `${badListIfMatch.r.status}/${goodListIfMatch.r.status}`
  );

  const keysPage1Res = await acGet(
    acWithQuery("/keys", [["name", "pg-*"]])
  );
  const keysPage1 = await J(keysPage1Res);
  const keysNext = keysPage1["@nextLink"] || "";
  const keysPage2 = keysNext
    ? await J(await acGet(keysNext))
    : { items: [] };
  const keysAllNames = [
    ...(keysPage1.items || []),
    ...(keysPage2.items || []),
  ].map((x) => x.name);
  check(
    "ac /keys pagination 100 + next",
    keysPage1Res.status === 200 &&
      keysPage1.items?.length === 100 &&
      typeof keysNext === "string" &&
      keysPage2.items?.length === 5 &&
      !keysPage2["@nextLink"] &&
      keysAllNames.length === pgCount &&
      JSON.stringify(keysAllNames.slice().sort()) === JSON.stringify(pgNames),
    JSON.stringify({ p1: keysPage1.items?.length, next: keysNext, p2: keysPage2.items?.length })
  );
  const keysHead = await acReq(acWithQuery("/keys", [["name", "pg-*"]]), {
    method: "HEAD",
    headers: acAuth,
  });
  check(
    "ac HEAD /keys 200 empty + Link",
    keysHead.status === 200 &&
      (await keysHead.text()) === "" &&
      (keysHead.headers.get("link") || "").includes('rel="next"')
  );
  const keysAfter = new URL(keysNext).searchParams.get("after");
  const crossKind = await acList([["key", "pg-*"], ["after", keysAfter]]);
  check("ac after token kind mismatch 400", crossKind.r.status === 400);

  const revPage1Res = await acGet(
    acWithQuery("/revisions", [["key", "pg-*"]])
  );
  const revPage1 = await J(revPage1Res);
  const revNext = revPage1["@nextLink"] || "";
  const revPage2 = revNext ? await J(await acGet(revNext)) : { items: [] };
  check(
    "ac /revisions pagination 100 + next",
    revPage1Res.status === 200 &&
      revPage1.items?.length === 100 &&
      typeof revNext === "string" &&
      revPage2.items?.length === 5 &&
      !revPage2["@nextLink"],
    JSON.stringify({ p1: revPage1.items?.length, next: revNext, p2: revPage2.items?.length })
  );

  const fwdEnv = { ...acEnv };
  delete fwdEnv.XPS_AZURE_APPCONFIG_URL;
  const fwdApp = createAppConfigurationApp(fwdEnv, acStore);
  const fwdRes = await fwdApp.request(acWithQuery("/kv", [["key", "pg-*"]]), {
    headers: {
      ...acAuth,
      "X-Forwarded-Proto": "https",
      "X-Forwarded-Host": "cfg.forwarded.test",
    },
  });
  const fwdJ = await J(fwdRes);
  check(
    "ac nextLink uses X-Forwarded-* when URL unset",
    fwdRes.status === 200 &&
      (fwdJ["@nextLink"] || "").startsWith("https://cfg.forwarded.test/kv?"),
    fwdJ["@nextLink"]
  );

  // hard delete removes revisions too
  await acDeleteKey(revKey);
  const revGone = await acGet(acWithQuery("/revisions", [["key", revKey]]));
  check(
    "ac hard delete removes setting + revisions",
    revGone.status === 200 &&
      (await J(revGone)).items?.length === 0 &&
      (await acGetKey(revKey)).status === 404
  );

  // fail-fast auth/url config
  let acProdErr = "";
  try {
    createAppConfigurationApp(
      {
        XPS_ENV: "production",
        XPS_ENCRYPTION_KEY: acKey,
        XPS_AZURE_APPCONFIG_URL: "https://cfg.test",
      },
      acStore
    );
  } catch (e) {
    acProdErr = String(e.message || e);
  }
  check(
    "ac production without auth config fails fast",
    /required in production/.test(acProdErr),
    acProdErr
  );
  let acNoneProdErr = "";
  try {
    createAppConfigurationApp(
      {
        XPS_ENV: "production",
        XPS_ENCRYPTION_KEY: acKey,
        XPS_AZURE_AUTH: "none",
      },
      acStore
    );
  } catch (e) {
    acNoneProdErr = String(e.message || e);
  }
  check(
    "ac production auth=none rejected",
    /not allowed in production/.test(acNoneProdErr),
    acNoneProdErr
  );
  let acXidMissingErr = "";
  try {
    createAppConfigurationApp(
      {
        XPS_ENV: "dev",
        XPS_ENCRYPTION_KEY: acKey,
        XPS_AZURE_AUTH: "xid",
      },
      acStore
    );
  } catch (e) {
    acXidMissingErr = String(e.message || e);
  }
  check(
    "ac auth=xid without URL fails fast",
    /XPS_AZURE_XID_URL is required/.test(acXidMissingErr),
    acXidMissingErr
  );
  let acBadAudErr = "";
  try {
    createAppConfigurationApp(
      {
        XPS_ENV: "dev",
        XPS_ENCRYPTION_KEY: acKey,
        XPS_AZURE_AUTH: "xid",
        XPS_AZURE_XID_URL: "http://localhost:8787",
        XPS_AZURE_APPCONFIG_AUDIENCE: "https://appconfig.azure.com/?x=1",
      },
      acStore
    );
  } catch (e) {
    acBadAudErr = String(e.message || e);
  }
  check(
    "ac invalid audience env rejected",
    /invalid XPS_AZURE_APPCONFIG_AUDIENCE/.test(acBadAudErr),
    acBadAudErr
  );
  let acBadUrlErr = "";
  try {
    createAppConfigurationApp(
      { ...acEnv, XPS_AZURE_APPCONFIG_URL: "https://cfg.test/path" },
      acStore
    );
  } catch (e) {
    acBadUrlErr = String(e.message || e);
  }
  check(
    "ac invalid XPS_AZURE_APPCONFIG_URL rejected",
    /must be an origin/.test(acBadUrlErr),
    acBadUrlErr
  );

  // XID RS256 JWKS verification + separate AC audience default/override
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk = {
    kty: "RSA",
    n: exported.n,
    e: exported.e,
    alg: "RS256",
    use: "sig",
    kid: "ac-smoke-key",
  };
  const jwksServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === "/xid/discovery/v2.0/keys") {
        return Response.json({ keys: [jwk] });
      }
      return new Response("not found", { status: 404 });
    },
  });
  const xidUrl = `http://127.0.0.1:${jwksServer.port}`;
  const signToken = async (
    claims,
    header = { alg: "RS256", typ: "JWT", kid: "ac-smoke-key" }
  ) => {
    const h = Buffer.from(JSON.stringify(header)).toString("base64url");
    const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      pair.privateKey,
      new TextEncoder().encode(`${h}.${p}`)
    );
    return `${h}.${p}.${Buffer.from(new Uint8Array(sig)).toString("base64url")}`;
  };
  const acNowSec = Math.floor(Date.now() / 1000);
  const acClaims = {
    iss: `${xidUrl}/xid`,
    aud: "https://appconfig.azure.com",
    sub: "svc-xps-ac",
    client_id: "svc-xps",
    token_use: "access",
    iat: acNowSec,
    nbf: acNowSec - 5,
    exp: acNowSec + 60,
  };
  const xidAcEnv = {
    XPS_ENV: "dev",
    XPS_ENCRYPTION_KEY: acKey,
    XPS_AZURE_AUTH: "xid",
    XPS_AZURE_XID_URL: xidUrl,
    XPS_AZURE_TENANT: "xid",
    XPS_AZURE_APPCONFIG_URL: "https://cfg.test",
  };
  const acXidApp = createAppConfigurationApp(xidAcEnv, acStore);
  const acXidReq = (path, token, init = {}) =>
    acXidApp.request(`https://cfg.test${path}`, {
      ...init,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(init.headers || {}),
      },
    });
  const acXidChallenge = await acXidReq(acWithQuery("/kv", [["key", alpha]]));
  const acXidChallengeHeader = acXidChallenge.headers.get("www-authenticate") || "";
  check(
    "ac xid challenge points at XID tenant + appconfig audience",
    acXidChallenge.status === 401 &&
      (acXidChallenge.headers.get("content-type") || "").startsWith(
        "application/problem+json"
      ) &&
      acXidChallengeHeader.includes(`authorization="${xidUrl}/xid"`) &&
      acXidChallengeHeader.includes('resource="https://appconfig.azure.com"'),
    `${acXidChallenge.status} ${acXidChallengeHeader}`
  );
  const acGoodToken = await signToken(acClaims);
  const acGoodRes = await acXidReq(
    acWithQuery("/kv", [["key", alpha]]),
    acGoodToken
  );
  const acGoodJ = await J(acGoodRes);
  check(
    "ac xid valid RS256 token accepted (default appconfig audience)",
    acGoodRes.status === 200 &&
      acGoodJ.items?.length === 1 &&
      acGoodJ.items[0].key === alpha,
    `${acGoodRes.status} ${JSON.stringify(acGoodJ).slice(0, 160)}`
  );
  const acWrongAud = await acXidReq(
    acWithQuery("/kv", [["key", alpha]]),
    await signToken({ ...acClaims, aud: "https://vault.azure.net" })
  );
  check("ac xid vault audience token rejected 401", acWrongAud.status === 401);
  const acWrongIss = await acXidReq(
    acWithQuery("/kv", [["key", alpha]]),
    await signToken({ ...acClaims, iss: `${xidUrl}/other` })
  );
  check("ac xid wrong issuer rejected 401", acWrongIss.status === 401);
  const acExpired = await acXidReq(
    acWithQuery("/kv", [["key", alpha]]),
    await signToken({ ...acClaims, exp: acNowSec - 1 })
  );
  check("ac xid expired token rejected 401", acExpired.status === 401);
  const customAud = "https://custom-appconfig.test";
  const acXidCustomApp = createAppConfigurationApp(
    { ...xidAcEnv, XPS_AZURE_APPCONFIG_AUDIENCE: customAud },
    acStore
  );
  const customToken = await signToken({ ...acClaims, aud: customAud });
  const customAccepted = await acXidCustomApp.request(
    `https://cfg.test${acWithQuery("/kv", [["key", alpha]])}`,
    { headers: { Authorization: `Bearer ${customToken}` } }
  );
  const defaultRejectedCustom = await acXidCustomApp.request(
    `https://cfg.test${acWithQuery("/kv", [["key", alpha]])}`,
    { headers: { Authorization: `Bearer ${acGoodToken}` } }
  );
  check(
    "ac separate XPS_AZURE_APPCONFIG_AUDIENCE override works",
    customAccepted.status === 200 && defaultRejectedCustom.status === 401,
    `${customAccepted.status}/${defaultRejectedCustom.status}`
  );
  await jwksServer.stop(true);

  // dev startup validates all listeners before opening any socket
  const repoRoot = fileURLToPath(new URL("..", import.meta.url));
  const devBaseEnv = {
    PATH: process.env.PATH || "",
    HOME: process.env.HOME || "",
    TMPDIR: process.env.TMPDIR || "",
    PORT: "8799",
    XPS_STORAGE: "json",
    XPS_JSON_PATH: join(acDir, "dev-probe.json"),
    XPS_ENCRYPTION_KEY: acKey,
    XPS_ENV: "dev",
    XPS_AZURE_AUTH: "none",
  };
  const runDev = (extra) =>
    spawnSync(process.execPath, [join(repoRoot, "src", "dev.js")], {
      cwd: repoRoot,
      env: { ...devBaseEnv, ...extra },
      encoding: "utf8",
      timeout: 5000,
    });
  const devCollision = runDev({
    XPS_AZURE_KV_PORT: "8800",
    XPS_AZURE_APPCONFIG_PORT: "8800",
  });
  check(
    "dev rejects KV/AC port collision before startup",
    devCollision.status !== 0 &&
      /XPS_AZURE_APPCONFIG_PORT must differ from XPS_AZURE_KV_PORT/.test(
        devCollision.stderr || ""
      ),
    `status=${devCollision.status} ${devCollision.stderr}`
  );
  const devSameAsMain = runDev({ XPS_AZURE_APPCONFIG_PORT: "8799" });
  check(
    "dev rejects AC port equal PORT",
    devSameAsMain.status !== 0 &&
      /XPS_AZURE_APPCONFIG_PORT must differ from PORT/.test(
        devSameAsMain.stderr || ""
      ),
    `status=${devSameAsMain.status} ${devSameAsMain.stderr}`
  );
  const devBadPort = runDev({ XPS_AZURE_APPCONFIG_PORT: "99999" });
  check(
    "dev rejects invalid AC port",
    devBadPort.status !== 0 &&
      /invalid XPS_AZURE_APPCONFIG_PORT/.test(devBadPort.stderr || ""),
    `status=${devBadPort.status} ${devBadPort.stderr}`
  );
  const devProdNoAuth = runDev({
    XPS_ENV: "production",
    XPS_AZURE_AUTH: "",
    XPS_AZURE_APPCONFIG_PORT: "8801",
  });
  check(
    "dev production AC listener without auth fails fast",
    devProdNoAuth.status !== 0 &&
      /required in production/.test(devProdNoAuth.stderr || ""),
    `status=${devProdNoAuth.status} ${devProdNoAuth.stderr}`
  );

  await rm(acDir, { recursive: true, force: true });
}

await rm(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

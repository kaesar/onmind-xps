import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app.js";
import { storageFromEnv } from "../src/store.js";
import { getKey } from "../src/crypto.js";
import { createKeyVaultApp } from "../src/azure/keyvault.js";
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

await rm(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

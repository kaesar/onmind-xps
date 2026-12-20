// Dev-only compatibility harness using the official Azure SDK for JS.
//
// Defaults target a local facade started with:
//   XPS_AZURE_KV_PORT=8444 XPS_AZURE_AUTH=none bun run dev
// (the dummy TokenCredential satisfies the facade's challenge in none mode).
//
// To exercise the full XID client_credentials flow, set:
//   XPS_AZURE_AUTH=xid XPS_AZURE_XID_URL=http://localhost:8787 XPS_AZURE_KV_PORT=8444
// and provide XID_CLIENT_ID / XID_CLIENT_SECRET for a client granted
// `https://vault.azure.net/.default`.

import { SecretClient } from "@azure/keyvault-secrets";

const kvUrl = process.env.XPS_AZURE_KV_URL || "http://localhost:8444";
const xidUrl = process.env.XPS_AZURE_XID_URL || "http://localhost:8787";
const tenant = process.env.XPS_AZURE_TENANT || "xid";
const audience = process.env.XPS_AZURE_AUDIENCE || "https://vault.azure.net";
const clientId = process.env.XID_CLIENT_ID || "";
const clientSecret = process.env.XID_CLIENT_SECRET || "";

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

let credential;
if (clientId && clientSecret) {
  // @azure/identity rejects http:// authorityHost values, so for the HTTP-only
  // dev flow we make the same Entra client_credentials request directly.
  // Production clients can use ClientSecretCredential against HTTPS XID/Entra.
  credential = {
    async getToken() {
      const res = await fetch(`${xidUrl}/${tenant}/oauth2/v2.0/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: clientId,
          client_secret: clientSecret,
          scope: `${audience}/.default`,
        }),
      });
      const body = await res.json();
      if (!res.ok || !body.access_token) {
        throw new Error(`XID token request failed (${res.status}): ${JSON.stringify(body)}`);
      }
      return {
        token: body.access_token,
        expiresOnTimestamp: Date.now() + (body.expires_in || 3600) * 1000,
      };
    },
  };
  console.log(
    `[sdk] using XID client_credentials (${xidUrl}, tenant ${tenant}, client ${clientId}, scope ${audience}/.default)`
  );
} else {
  credential = {
    async getToken() {
      return { token: "dev-any-token", expiresOnTimestamp: Date.now() + 60 * 60 * 1000 };
    },
  };
  console.log("[sdk] XID_CLIENT_ID/XID_CLIENT_SECRET not set — using dummy credential (requires XPS_AZURE_AUTH=none)");
}

const client = new SecretClient(kvUrl, credential, {
  allowInsecureConnection: true,
  disableChallengeResourceVerification: true,
});

const name = `sdk-smoke-${Date.now()}`;
const uniqueTag = { suite: "azure-sdk", step: "1" };

// setSecret (create, v1)
const created = await client.setSecret(name, "sdk-value-1", {
  contentType: "text/plain",
  tags: uniqueTag,
});
const v1 = created.properties.version;
check(
  "setSecret creates value + metadata + UUID version",
  created.value === "sdk-value-1" &&
    /^[0-9a-f-]{36}$/i.test(v1 || "") &&
    created.properties.contentType === "text/plain" &&
    created.properties.tags?.suite === "azure-sdk",
  JSON.stringify({ value: created.value, properties: created.properties })
);

// getSecret
const got = await client.getSecret(name);
check("getSecret returns latest value", got.value === "sdk-value-1", JSON.stringify(got));

// updateSecretProperties -> disabled blocks getSecret with 403
const updatedOff = await client.updateSecretProperties(name, v1, {
  enabled: false,
  tags: { suite: "azure-sdk", step: "off" },
});
check(
  "updateSecretProperties disables + updates tags",
  updatedOff.enabled === false && updatedOff.tags?.step === "off",
  JSON.stringify(updatedOff)
);
let disabledStatus = 0;
try {
  await client.getSecret(name);
} catch (e) {
  disabledStatus = e.statusCode || e.status || 0;
}
check("disabled secret GET throws 403", disabledStatus === 403, String(disabledStatus));

const updatedOn = await client.updateSecretProperties(name, v1, { enabled: true });
check("updateSecretProperties re-enables", updatedOn.enabled === true, JSON.stringify(updatedOn));

// setSecret rotates version; old version remains readable
const rotated = await client.setSecret(name, "sdk-value-2");
const v2 = rotated.properties.version;
check(
  "setSecret rotates to a new version, preserves metadata",
  v2 !== v1 && rotated.properties.contentType === "text/plain" && rotated.properties.tags?.step === "off",
  JSON.stringify({ v1, v2, properties: rotated.properties })
);
const old = await client.getSecret(name, { version: v1 });
const latest = await client.getSecret(name);
check(
  "getSecret version + latest",
  old.value === "sdk-value-1" && latest.value === "sdk-value-2",
  JSON.stringify({ old: old.value, latest: latest.value })
);

// listPropertiesOfSecrets (must include name and never expose values)
const listed = [];
for await (const props of client.listPropertiesOfSecrets()) listed.push(props);
const own = listed.find((p) => p.name === name);
check(
  "listPropertiesOfSecrets sees secret without value",
  !!own && own.vaultUrl === kvUrl && own.value === undefined,
  JSON.stringify(own)
);

// listPropertiesOfSecretVersions
const versions = [];
for await (const props of client.listPropertiesOfSecretVersions(name)) versions.push(props);
const versionIds = versions.map((p) => p.version);
check(
  "listPropertiesOfSecretVersions returns both UUIDs",
  versionIds.includes(v1) && versionIds.includes(v2),
  JSON.stringify(versions)
);

// delete poller must finish without a recoveryId
const deletePoller = await client.beginDeleteSecret(name);
const deleted = await deletePoller.pollUntilDone();
check(
  "beginDeleteSecret poller finishes without recoveryId",
  deleted?.properties?.recoveryId === undefined,
  JSON.stringify(deleted)
);
let goneStatus = 0;
try {
  await client.getSecret(name);
} catch (e) {
  goneStatus = e.statusCode || e.status || 0;
}
check("deleted secret GET throws 404", goneStatus === 404, String(goneStatus));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

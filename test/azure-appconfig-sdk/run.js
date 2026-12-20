// Dev-only compatibility harness using the official Azure App Configuration SDK.
//
// Defaults target a local facade started with:
//   XPS_AZURE_APPCONFIG_PORT=8445 XPS_AZURE_AUTH=none bun run dev
// (the dummy TokenCredential satisfies the facade's challenge in none mode).
//
// To exercise the full XID client_credentials flow, set:
//   XPS_AZURE_AUTH=xid XPS_AZURE_XID_URL=http://localhost:8787
//   XPS_AZURE_APPCONFIG_PORT=8445
// and provide XID_CLIENT_ID / XID_CLIENT_SECRET for a client granted
// `https://appconfig.azure.com/.default`.
//
// HTTP dev note: the SDK's bearer-token policy rejects http:// endpoints even
// with allowInsecureConnection, so the client endpoint is https://localhost and
// a custom HttpClient forwards the same path to the local HTTP facade.

import { AppConfigurationClient } from "@azure/app-configuration";
import { createHttpHeaders } from "@azure/core-rest-pipeline";

const httpBase = (process.env.XPS_AZURE_APPCONFIG_URL || "http://localhost:8445").replace(
  /\/+$/,
  ""
);
const endpoint = httpBase.startsWith("http://")
  ? httpBase.replace(/^http:/, "https:")
  : httpBase;
const forwardBase = httpBase.startsWith("https://")
  ? httpBase.replace(/^https:/, "http:")
  : httpBase;
const xidUrl = process.env.XPS_AZURE_XID_URL || "http://localhost:8787";
const tenant = process.env.XPS_AZURE_TENANT || "xid";
const audience =
  process.env.XPS_AZURE_APPCONFIG_AUDIENCE || "https://appconfig.azure.com";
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
        throw new Error(
          `XID token request failed (${res.status}): ${JSON.stringify(body)}`
        );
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
  console.log(
    "[sdk] XID_CLIENT_ID/XID_CLIENT_SECRET not set — using dummy credential (requires XPS_AZURE_AUTH=none)"
  );
}

const httpClient = {
  async sendRequest(request) {
    const incoming = new URL(request.url);
    const target = new URL(incoming.pathname + incoming.search, forwardBase);
    const headers = Object.fromEntries(request.headers);
    const init = { method: request.method, headers };
    if (
      request.body !== undefined &&
      request.body !== null &&
      request.method !== "GET" &&
      request.method !== "HEAD"
    ) {
      init.body =
        typeof request.body === "string"
          ? request.body
          : new TextDecoder().decode(request.body);
    }
    const res = await fetch(target, init);
    const text = await res.text();
    const responseHeaders = {};
    res.headers.forEach((value, name) => {
      responseHeaders[name] = value;
    });
    return {
      request,
      status: res.status,
      headers: createHttpHeaders(responseHeaders),
      bodyAsText: text,
    };
  },
};

const client = new AppConfigurationClient(endpoint, credential, {
  httpClient,
  allowInsecureConnection: true,
});

const stamp = Date.now();
const key = `sdk-ac-${stamp}`;
const specialKey = `sdk/path:key-ü-${stamp}`;

const created = await client.addConfigurationSetting({
  key,
  value: "sdk-value-1",
  contentType: "text/plain",
  tags: { env: "dev", suite: "azure-sdk" },
  description: "first description",
});
check(
  "addConfigurationSetting creates value + metadata + UUID etag",
  created.key === key &&
    created.value === "sdk-value-1" &&
    created.contentType === "text/plain" &&
    created.tags?.env === "dev" &&
    created.description === "first description" &&
    created.isReadOnly === false &&
    /^[0-9a-f-]{36}$/i.test(created.etag || "") &&
    created.label === undefined,
  JSON.stringify(created)
);

let duplicateStatus = 0;
let duplicateMessage = "";
try {
  await client.addConfigurationSetting({ key, value: "duplicate" });
} catch (e) {
  duplicateStatus = e.statusCode || 0;
  duplicateMessage = e.message || "";
}
check(
  "addConfigurationSetting duplicate throws 412",
  duplicateStatus === 412 && /already present/.test(duplicateMessage),
  `${duplicateStatus} ${duplicateMessage}`
);

const got = await client.getConfigurationSetting({ key });
check(
  "getConfigurationSetting returns latest value",
  got.value === "sdk-value-1" && got.description === "first description",
  JSON.stringify(got)
);

const updated = await client.setConfigurationSetting(
  {
    ...got,
    value: "sdk-value-2",
    contentType: "application/json",
    tags: { env: "prod" },
    description: "second description",
  },
  { onlyIfUnchanged: true }
);
check(
  "setConfigurationSetting conditional update rotates etag",
  updated.value === "sdk-value-2" &&
    updated.etag !== got.etag &&
    updated.contentType === "application/json" &&
    updated.tags?.env === "prod" &&
    updated.description === "second description",
  JSON.stringify(updated)
);

let staleStatus = 0;
try {
  await client.setConfigurationSetting(
    { ...got, value: "stale" },
    { onlyIfUnchanged: true }
  );
} catch (e) {
  staleStatus = e.statusCode || 0;
}
check("setConfigurationSetting stale etag throws 412", staleStatus === 412, String(staleStatus));

const unchanged = await client.getConfigurationSetting(updated, { onlyIfChanged: true });
check(
  "getConfigurationSetting onlyIfChanged returns 304",
  unchanged.statusCode === 304 && unchanged.value === undefined && unchanged.key === key,
  JSON.stringify(unchanged)
);
const changed = await client.getConfigurationSetting(got, { onlyIfChanged: true });
check("getConfigurationSetting changed returns 200", changed.value === "sdk-value-2", JSON.stringify(changed));

const filtered = [];
for await (const setting of client.listConfigurationSettings({
  keyFilter: `${key}*`,
  tagsFilter: ["env=prod"],
})) {
  filtered.push(setting);
}
check(
  "listConfigurationSettings filters key + tags",
  filtered.length === 1 && filtered[0].key === key && filtered[0].value === "sdk-value-2",
  JSON.stringify(filtered)
);

const selected = [];
for await (const setting of client.listConfigurationSettings({
  keyFilter: key,
  fields: ["key", "value"],
})) {
  selected.push(setting);
}
check(
  "listConfigurationSettings fields selection",
  selected.length === 1 &&
    selected[0].key === key &&
    selected[0].value === "sdk-value-2" &&
    selected[0].contentType === undefined &&
    selected[0].tags === undefined,
  JSON.stringify(selected)
);

let checkedPage = null;
for await (const page of client.checkConfigurationSettings({ keyFilter: key }).byPage()) {
  checkedPage = page;
}
check(
  "checkConfigurationSettings HEAD returns page etag",
  !!checkedPage?.etag && checkedPage.items?.length === 0,
  JSON.stringify(checkedPage)
);

const revisions = [];
for await (const revision of client.listRevisions({ keyFilter: key })) {
  revisions.push(revision);
}
check(
  "listRevisions returns both values",
  revisions.length === 2 &&
    revisions.some((r) => r.value === "sdk-value-1") &&
    revisions.some((r) => r.value === "sdk-value-2"),
  JSON.stringify(revisions)
);

const locked = await client.setReadOnly(updated, true, { onlyIfUnchanged: true });
check("setReadOnly(true) marks setting read-only", locked.isReadOnly === true, JSON.stringify(locked));

let lockedStatus = 0;
try {
  await client.setConfigurationSetting({ key, value: "blocked" });
} catch (e) {
  lockedStatus = e.statusCode || 0;
}
check("locked setting set throws 409", lockedStatus === 409, String(lockedStatus));

const unlocked = await client.setReadOnly(locked, false, { onlyIfUnchanged: true });
check("setReadOnly(false) clears read-only", unlocked.isReadOnly === false, JSON.stringify(unlocked));

const labels = [];
for await (const label of client.listLabels()) labels.push(label);
check("listLabels returns empty labels in unlabeled MVP", labels.length === 0, JSON.stringify(labels));

const special = await client.setConfigurationSetting({
  key: specialKey,
  value: "special value",
});
const specialGot = await client.getConfigurationSetting({ key: specialKey });
check(
  "keys with slash/colon/unicode work",
  specialGot.value === "special value" && specialGot.etag === special.etag,
  JSON.stringify(specialGot)
);
await client.deleteConfigurationSetting({ key: specialKey });

let staleDeleteStatus = 0;
try {
  await client.deleteConfigurationSetting(
    { key, etag: created.etag },
    { onlyIfUnchanged: true }
  );
} catch (e) {
  staleDeleteStatus = e.statusCode || 0;
}
check("deleteConfigurationSetting stale etag throws 412", staleDeleteStatus === 412, String(staleDeleteStatus));

const latest = await client.getConfigurationSetting({ key });
const deleted = await client.deleteConfigurationSetting(latest);
check(
  "deleteConfigurationSetting returns deleted value",
  deleted.value === "sdk-value-2" && deleted.key === key,
  JSON.stringify(deleted)
);
let goneStatus = 0;
try {
  await client.getConfigurationSetting({ key });
} catch (e) {
  goneStatus = e.statusCode || 0;
}
check("deleted setting GET throws 404", goneStatus === 404, String(goneStatus));

const missingDelete = await client.deleteConfigurationSetting({ key });
check(
  "deleting missing setting yields 204",
  missingDelete?.statusCode === 204 || missingDelete === undefined,
  JSON.stringify(missingDelete)
);

const pagePrefix = `sdk-page-${stamp}`;
const pageKeys = [];
for (let i = 0; i < 105; i++) {
  const pageKey = `${pagePrefix}-${String(i).padStart(3, "0")}`;
  pageKeys.push(pageKey);
  await client.addConfigurationSetting({ key: pageKey, value: `v${i}` });
}
let pageCount = 0;
const pagedValues = [];
const pageEtags = [];
for await (const page of client
  .listConfigurationSettings({ keyFilter: `${pagePrefix}-*` })
  .byPage()) {
  pageCount++;
  if (page.etag) pageEtags.push(page.etag);
  for (const item of page.items) pagedValues.push(item.value);
}
check(
  "listConfigurationSettings paginates >100 with page etags",
  pageCount === 2 && pagedValues.length === 105 && pageEtags.length === 2,
  JSON.stringify({ pageCount, count: pagedValues.length, pageEtags })
);

const checkPages = [];
for await (const page of client
  .checkConfigurationSettings({ keyFilter: `${pagePrefix}-*` })
  .byPage()) {
  checkPages.push(page);
}
check(
  "checkConfigurationSettings paginates HEAD pages",
  checkPages.length === 2 && checkPages.every((page) => !!page.etag),
  JSON.stringify(checkPages.map((p) => ({ etag: p.etag, continuationToken: p.continuationToken })))
);

for (const pageKey of pageKeys) {
  await client.deleteConfigurationSetting({ key: pageKey });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

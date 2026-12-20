# OnMind-XPS — eXpress Parameters & Secrets

Express, free, serverless sibling of **OnMind-SPI** (and of **XID** `:8787` / **XIN** `:8788`).
Same stack/philosophy: **Bun 1.4 + Hono 4** locally, **Lambda Node 24** in cloud.
This service runs on **`:8789`**.

- Local: single `xsetup.json` (`{params, secrets}`), inspectable with `cat`.
- Cloud: single DynamoDB table `xsetup` (`pk = PARAM#<name> | SECRET#<name>`).
- Secrets + `SecureString` params encrypted with **AES-256-GCM (WebCrypto, zero deps)**,
  key in `XPS_ENCRYPTION_KEY`. `String`/`StringList` params are plaintext.

> Honest warning: v1 encrypts at app level with a key in env (no KMS, no auto-rotation).
> Suitable for labs/PoC and low-risk secrets.

## Quickstart

```bash
cp .env.example .env
bun install
bun run dev
curl -s http://localhost:8789/health
bun run smoke
```

> Works on `localhost:8789`

Docker:

```bash
docker build -t onmind-xps . && docker run -p 8789:8789 -v /srv/xps:/data onmind-xps
```

## API

| Method | Route | Notes |
|---|---|---|
| `GET` | `/health` | `{ok, env, storage}` — always open |
| `PUT` | `/parameters/*` | `{value, type?, description?, tags?}` — creates v1 or bumps `version++` |
| `GET` | `/parameters/*` | single (URL-encode the name: `/parameters/%2Fapp%2Fdb%2Fhost`) |
| `DELETE` | `/parameters/*` | `204` |
| `GET` | `/parameters?path=/a&maxResults=50&nextToken=` | prefix list, paginated |
| `POST` | `/secrets` | `{name, secretString\|secretBinary, description?, tags?}` → `201 {name, versionId (UUID), versionStages}` |
| `GET` | `/secrets/:id[?versionId=]` | value (+ `AWSCURRENT` by default) |
| `PUT` | `/secrets/:id` | `{secretString\|secretBinary, description?}` → rotates (`AWSCURRENT`/`AWSPREVIOUS`) |
| `DELETE` | `/secrets/:id[?forceDelete=true]` | direct delete → `204` (no recovery window in v1) |
| `GET` | `/secrets?maxResults=50&nextToken=` | **metadata only, never values** |

Types: params `String | StringList | SecureString` (`SecureString` encrypted like a secret).
`secretBinary` is base64 on the wire. `versionId` is UUID v4 (AWS/SPI-compatible).
Errors are JSON `{message}` with `400/403/404/500`. Auth: `x-api-key` header on
everything except `/health` (only when `XPS_API_KEY` is set; leave empty locally).

```bash
curl -s -X PUT http://localhost:8789/parameters/%2Fapp%2Fdb%2Fhost \
  -H 'Content-Type: application/json' -d '{"value":"db.local","type":"String"}'
curl -s http://localhost:8789/parameters/%2Fapp%2Fdb%2Fhost
curl -s -X POST http://localhost:8789/secrets \
  -H 'Content-Type: application/json' -d '{"name":"api/stripe","secretString":"sk-test"}'
curl -s http://localhost:8789/secrets/api%2Fstripe
```

## Azure Key Vault Secrets facade (MVP)

Optional second HTTP listener exposing a Key Vault Secrets subset compatible with
the official `@azure/keyvault-secrets` (`SecretClient`). It is started **only**
when `XPS_AZURE_KV_PORT` is defined; the AWS-compatible API on `PORT` is unchanged
and both listeners share the same store and AES-256-GCM envelopes.

> MVP transport is **HTTP only** (no TLS). Terminate TLS in front of it for real
> deployments. Keys, certificates, Managed HSM, soft-delete/recover/purge,
> backup/restore, RBAC and multi-vault are out of scope.

Routes:

| Method | Route | Notes |
|---|---|---|
| `GET` | `/secrets` | `value[]` metadata only + `nextLink` (`maxresults`, `$skiptoken`) |
| `GET` | `/secrets/:name` | current version with `value` |
| `GET` | `/secrets/:name/:version` | specific UUID version with `value` |
| `GET` | `/secrets/:name/versions` | version metadata only + `nextLink` |
| `PUT` | `/secrets/:name` | create or rotate (`AWSCURRENT`/`AWSPREVIOUS`), returns bundle |
| `PATCH` | `/secrets/:name/:version` | update metadata/tags/attributes |
| `DELETE` | `/secrets/:name` | delete directly, returns bundle without `recoveryId` |

Mapping and limits:

- KV secret name ↔ XPS secret `name`. Only names matching `^[A-Za-z0-9-]{1,127}$`
  are exposed; others are omitted from KV listings and rejected on KV routes.
- KV version ↔ XPS `versionId` (UUID v4).
- `value` is the decrypted string; XPS binary secrets are returned as base64 in
  `value`. KV writes create string secrets.
- `tags`, `description`, and `kv: { contentType, enabled, nbf, exp }` live at
  **secret level** (MVP limitation: versions share metadata). Reads of disabled,
  not-yet-valid, or expired secrets return `403`.
- Errors use Key Vault format: `{ "error": { "code", "message" } }`.

Auth:

- `XPS_AZURE_AUTH=xid` (default when `XPS_AZURE_XID_URL` is set; required in
  production): verifies RS256 Bearer tokens using XID JWKS at
  `${XPS_AZURE_XID_URL}/${XPS_AZURE_TENANT}/discovery/v2.0/keys` (signature,
  `exp`/`nbf`, exact `iss = ${XPS_AZURE_XID_URL}/${XPS_AZURE_TENANT}`, and
  `aud = XPS_AZURE_AUDIENCE`, default `https://vault.azure.net`).
- `XPS_AZURE_AUTH=none` (dev only): accepts any non-empty Bearer token; rejected
  when `XPS_ENV=production`.
- Every unauthenticated request (including the SDK's first challenge probe) gets
  `401` + `WWW-Authenticate: Bearer authorization="<XID_URL>/<tenant>", resource="<audience>"`.

In XID, grant the machine client scope `https://vault.azure.net/.default`:

```text
svc-xps:REPLACE_WITH_SECRET:https://vault.azure.net/.default
```

XID Phase 0 derives `aud = https://vault.azure.net` for this resource scope
(see sibling `../xid`).

Local dev with XID + facade:

```bash
# XID (:8787)
cd ../xid && bun run dev

# XPS facade (:8444) sharing the store
cd ../xps
XPS_AZURE_KV_PORT=8444 \
XPS_AZURE_XID_URL=http://localhost:8787 \
XPS_AZURE_AUTH=xid \
bun run dev

# Official SDK harness (dev-only, excluded from Lambda/Docker)
cd test/azure-keyvault-sdk && bun install
XID_CLIENT_ID=svc-xps XID_CLIENT_SECRET=REPLACE_WITH_SECRET bun run smoke
```

For a local no-auth facade (`XPS_AZURE_AUTH=none`), run `bun run dev` with
`XPS_AZURE_KV_PORT=8444`, then `cd test/azure-keyvault-sdk && bun install && bun run smoke`
(the harness uses a dummy `TokenCredential` when `XID_CLIENT_ID` is unset).

SDK client (HTTPS in real deployments):

```js
import { SecretClient } from "@azure/keyvault-secrets";
import { ClientSecretCredential } from "@azure/identity";

const credential = new ClientSecretCredential("xid", clientId, clientSecret, {
  authorityHost: "https://xid.example.com",
  disableInstanceDiscovery: true,
});
const client = new SecretClient("https://kv.example.com", credential, {
  allowInsecureConnection: true, // only for local HTTP dev
  disableChallengeResourceVerification: true,
});
await client.setSecret("my-secret", "value", {
  contentType: "text/plain",
  tags: { env: "dev" },
});
```

> HTTP dev caveats: `@azure/keyvault-common` 2.1.1+ enforces HTTPS even with
> `allowInsecureConnection` + `disableChallengeResourceVerification`, and
> `ClientSecretCredential` rejects `http://` authority hosts. The dev-only SDK
> harness pins `@azure/keyvault-common@2.1.0` and posts the `client_credentials`
> request directly so the HTTP-only facade can be tested end-to-end. Use HTTPS
> and the normal SDK flow in real deployments.

## Azure App Configuration facade (MVP)

Optional HTTP listener exposing a minimal App Configuration REST subset
compatible with the official `@azure/app-configuration`
(`AppConfigurationClient`). It starts **only** when
`XPS_AZURE_APPCONFIG_PORT` is defined (it must differ from `PORT` and from
`XPS_AZURE_KV_PORT`; all listener ports and collisions are validated before any
listener starts). It shares the same XPS store, AES-256-GCM envelopes and
version IDs as the AWS-compatible API and the Key Vault facade.

> **Scope note (mapped as secrets):** This facade stores App Configuration
> settings as **XPS secrets** (encrypted entries under `secrets`, with XPS
> version history), **not** as `/parameters` entries. It is an optional
> App Configuration-compatible adapter over XPS's secrets subsystem, not a full
> replacement for AWS Parameter Store or a Parameter Store mirror. Non-secret
> configuration kept in `/parameters` is not exposed through this facade.

> MVP transport is **HTTP only** (no TLS). Terminate TLS in front of it for real
> deployments. Snapshots, time-travel, RBAC and labels are out of scope; only
> unlabeled settings are exposed.

Routes:

| Method | Route | Notes |
|---|---|---|
| `GET/HEAD` | `/kv` | settings list + `etag` + `@nextLink` (page size 100) |
| `GET/HEAD` | `/kv/{key}` | current setting (supports `If-Match`/`If-None-Match`, 304) |
| `PUT` | `/kv/{key}` | create or rotate (`If-None-Match: *`, conditions, 409 if locked) |
| `DELETE` | `/kv/{key}` | hard delete; returns deleted setting 200, missing 204 |
| `GET/HEAD` | `/revisions` | all XPS versions as revisions + pagination |
| `GET/HEAD` | `/keys` | key names (`name` filter) + pagination |
| `GET/HEAD` | `/labels` | empty `items` (no labels in MVP) |
| `PUT/DELETE` | `/locks/{key}` | lock/unlock setting (returns setting; missing 404) |

Mapping and limits:

- App Configuration key ↔ XPS secret `name` (stored in `secrets`, never
  `params`). The full App Configuration key grammar is accepted: non-empty
  Unicode except `%`, and not `.` or `..` (so
  `/`, `:`, spaces, `*`, `,`, `\`, `?`, `#`, Unicode, etc. are allowed).
  Keys that are not valid AWS-API secret names are stored as-is and appear in
  the XPS store, but cannot be read through the AWS-compatible `/secrets` API
  validation.
- Current setting ↔ `currentVersion`; revisions ↔ all XPS versions (version
  `versionId` is the setting `etag`, UUID v4). `value` is the decrypted string;
  XPS binary secrets are returned base64. `last_modified` is `secret.updatedAt`
  for the current setting and `version.createdAt` for revisions.
- `tags` ↔ `secret.tags` (validated with XPS `validateTags`), `description` ↔
  `secret.description`, and `content_type`/`locked` live in
  `secret.ac = { contentType, locked }`, preserving existing secret fields
  including `kv` metadata. Writes create/rotate XPS versions encrypted with
  `seal`; `DELETE` hard-deletes the secret and its revisions.
- Labels are not supported: `label` omitted, empty, `%00` or `\0` means
  unlabeled. A non-empty label on `PUT` returns `400`; `GET`/`DELETE`/locks with
  a non-empty label behave as not found/`204`; list filters with a non-empty
  label return empty items.
- Combined `key` + `value` + `content_type` + `tags` + `description` size is
  limited to 10 KB (10240 bytes). Locked setting mutations/deletes return `409`
  with `type: "https://azconfig.io/errors/key-locked"`.
- Lists support `$select`, `key`/`name`/`label` filters (`*` wildcard, up to 5
  comma-separated alternatives, `\` escaping) and repeated exact
  `tags=name=value` filters. Pagination uses `after`/`After` tokens with
  `@nextLink` and `Link: <...>; rel="next"`; each list page carries a stable
  `etag` header/field (including 304 responses and `HEAD` checks for
  `checkConfigurationSettings`).
- `api-version` is required and non-empty (opaque, no negotiation); missing or
  empty returns `400`. Errors are RFC 7807 `application/problem+json`
  (`{ type, title, name?, detail, status }`) with `x-ms-date` on responses.

Auth:

- Shares `XPS_AZURE_AUTH` (`xid` required in production, `none` dev-only),
  `XPS_AZURE_XID_URL` and `XPS_AZURE_TENANT` with Key Vault. The expected token
  `aud` and challenge `resource` use a separate
  `XPS_AZURE_APPCONFIG_AUDIENCE` (default `https://appconfig.azure.com`) so KV
  and App Configuration listeners can coexist on the same token issuer.

In XID, grant the machine client scope `https://appconfig.azure.com/.default`:

```text
svc-xps:REPLACE_WITH_SECRET:https://appconfig.azure.com/.default
```

Local dev with XID + facade:

```bash
# XID (:8787)
cd ../xid && bun run dev

# XPS App Configuration facade (:8445) sharing the store
cd ../xps
XPS_AZURE_APPCONFIG_PORT=8445 \
XPS_AZURE_XID_URL=http://localhost:8787 \
XPS_AZURE_AUTH=xid \
bun run dev

# Official SDK harness (dev-only, excluded from Lambda/Docker)
cd test/azure-appconfig-sdk && bun install
XID_CLIENT_ID=svc-xps XID_CLIENT_SECRET=REPLACE_WITH_SECRET bun run smoke
```

For a local no-auth facade (`XPS_AZURE_AUTH=none`), run `bun run dev` with
`XPS_AZURE_APPCONFIG_PORT=8445`, then
`cd test/azure-appconfig-sdk && bun install && bun run smoke` (the harness uses
a dummy `TokenCredential` when `XID_CLIENT_ID` is unset).

## Configuration

| Var | Default | Use |
|---|---|---|
| `PORT` | `8789` | local http |
| `XPS_STORAGE` | `json` / auto `dynamodb` if `XPS_TABLE` set | backend (typo → loud error) |
| `XPS_JSON_PATH` | `./xsetup.json` | single local file |
| `XPS_TABLE` | `xsetup` | DynamoDB table |
| `XPS_DYNAMO_ENDPOINT` | — | custom endpoint (LocalStack / Floci) |
| `XPS_ENCRYPTION_KEY` | — (dev: ephemeral + warning; prod: **required**) | 32 bytes as 64-char hex or base64 (`openssl rand -hex 32`) |
| `XPS_API_KEY` | — (empty = open) | `x-api-key` gate (except `/health`) |
| `XPS_CORS_ORIGINS` | `*` | CORS allowlist |
| `XPS_KMS_KEY_ID` | — (reserved) | no effect in v1 |
| `XPS_ENV` | `dev` | `production` fails fast without storage/key, and requires `XPS_AZURE_AUTH=xid` for enabled Azure facade listeners |
| `AWS_REGION` | `us-east-1` | DynamoDB / Lambda region |
| `XPS_AZURE_KV_PORT` | — | if set, starts the Key Vault Secrets HTTP listener on this port (must differ from `PORT` and App Configuration port) |
| `XPS_AZURE_APPCONFIG_PORT` | — | if set, starts the App Configuration HTTP listener on this port (must differ from `PORT` and Key Vault port) |
| `XPS_AZURE_AUTH` | `xid` if `XPS_AZURE_XID_URL` set, else `none` (dev) | Azure facade Bearer auth: `xid` \| `none`; `production` requires `xid` |
| `XPS_AZURE_XID_URL` | — (`http://localhost:8787` for dev challenge only) | XID origin (required when `xid`) |
| `XPS_AZURE_TENANT` | `xid` | XID tenant path segment |
| `XPS_AZURE_AUDIENCE` | `https://vault.azure.net` | Key Vault expected token `aud` + challenge `resource` |
| `XPS_AZURE_VAULT_URL` | request origin (or `X-Forwarded-Proto`/`Host`) | base URL for KV `id`/`nextLink` |
| `XPS_AZURE_APPCONFIG_AUDIENCE` | `https://appconfig.azure.com` | App Configuration expected token `aud` + challenge `resource` |
| `XPS_AZURE_APPCONFIG_URL` | request origin (or `X-Forwarded-Proto`/`Host`) | base URL for App Configuration `@nextLink`/`Link` |

## Other apps integration

Any app (incl. XID/XIN) can read config with `GET /parameters/:name` + `x-api-key`
instead of env files. SPI can import `xsetup.json` (`format: xsetup/v1`) — see `PLAN.md §13`.

## Deploy

See `cdk/ARCHITECTURE.md`. Summary:

```bash
export XPS_API_KEY=$(openssl rand -hex 32)
export XPS_ENCRYPTION_KEY=$(openssl rand -hex 32)
cd cdk && npm install && npx cdk bootstrap
npx cdk deploy
```

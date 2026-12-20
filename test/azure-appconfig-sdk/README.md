# Azure App Configuration SDK harness (dev-only)

Compatibility smoke test for the XPS Azure App Configuration facade using the
official `@azure/app-configuration` JS package. It is intentionally outside the
runtime tree and excluded from the Lambda asset and Docker image.

> **HTTP dev note:** the SDK's bearer-token policy in `@azure/core-rest-pipeline`
> rejects `http://` endpoints even with `allowInsecureConnection`, and the MVP
> facade is intentionally HTTP-only. This harness points the client at
> `https://localhost:<port>`, installs a custom `HttpClient`, and forwards the
> same path/query to the local HTTP facade. Use HTTPS in real deployments.

## Auth=none (dev local facade)

Terminal 1:

```bash
XPS_AZURE_APPCONFIG_PORT=8445 XPS_AZURE_AUTH=none bun run dev
```

Terminal 2:

```bash
cd test/azure-appconfig-sdk
bun install
bun run smoke
```

With no `XID_CLIENT_ID`/`XID_CLIENT_SECRET`, the harness uses a dummy
`TokenCredential` (the facade still performs its initial `401` challenge).

## Full XID client_credentials flow

Grant a machine client the resource scope in XID (`xclients.txt`):

```text
svc-xps:REPLACE_WITH_SECRET:https://appconfig.azure.com/.default
```

Terminal 1 (XID on `:8787`), Terminal 2 (facade on `:8445`):

```bash
# Terminal 1
cd ../xid && bun run dev

# Terminal 2
cd ../xps
XPS_AZURE_APPCONFIG_PORT=8445 \
XPS_AZURE_XID_URL=http://localhost:8787 \
XPS_AZURE_AUTH=xid \
bun run dev
```

Terminal 3:

```bash
cd test/azure-appconfig-sdk
XID_CLIENT_ID=svc-xps XID_CLIENT_SECRET=REPLACE_WITH_SECRET bun run smoke
```

Optional overrides: `XPS_AZURE_APPCONFIG_URL` (default `http://localhost:8445`
for the local facade), `XPS_AZURE_XID_URL` (default `http://localhost:8787`),
`XPS_AZURE_TENANT` (default `xid`), `XPS_AZURE_APPCONFIG_AUDIENCE` (default
`https://appconfig.azure.com`).

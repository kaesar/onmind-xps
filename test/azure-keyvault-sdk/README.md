# Azure Key Vault SDK harness (dev-only)

Compatibility smoke test for the XPS Azure Key Vault Secrets facade using the
official `@azure/keyvault-secrets` JS package. It is intentionally outside the
runtime tree and excluded from the Lambda asset and Docker image.

> **HTTP dev note:** `@azure/keyvault-common` 2.1.1+ enforces HTTPS even with
> `allowInsecureConnection` / `disableChallengeResourceVerification`. This
> harness pins `@azure/keyvault-common` to `2.1.0` via `overrides` because the
> MVP facade is intentionally HTTP-only. Use HTTPS in real deployments.
> `@azure/identity`'s `ClientSecretCredential` also rejects `http://`
> authority hosts, so the XID mode below issues the same `client_credentials`
> request directly; use `ClientSecretCredential` only with HTTPS XID/Entra.

## Auth=none (dev local facade)

Terminal 1:

```bash
XPS_AZURE_KV_PORT=8444 XPS_AZURE_AUTH=none bun run dev
```

Terminal 2:

```bash
cd test/azure-keyvault-sdk
bun install
bun run smoke
```

With no `XID_CLIENT_ID`/`XID_CLIENT_SECRET`, the harness uses a dummy
`TokenCredential` (the facade still issues its initial 401 challenge).

## Full XID client_credentials flow

Grant a machine client the resource scope in XID (`xclients.txt`):

```text
svc-xps:REPLACE_WITH_SECRET:https://vault.azure.net/.default
```

Terminal 1:

```bash
XPS_AZURE_KV_PORT=8444 \
XPS_AZURE_XID_URL=http://localhost:8787 \
XPS_AZURE_AUTH=xid \
bun run dev
```

Terminal 2 (with XID running on `:8787`):

```bash
cd test/azure-keyvault-sdk
XID_CLIENT_ID=svc-xps XID_CLIENT_SECRET=REPLACE_WITH_SECRET bun run smoke
```

Optional overrides: `XPS_AZURE_KV_URL`, `XPS_AZURE_XID_URL`,
`XPS_AZURE_TENANT` (default `xid`), `XPS_AZURE_AUDIENCE` (default
`https://vault.azure.net`).

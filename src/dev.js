import { createApp } from "./app.js";
import { storageFromEnv } from "./store.js";
import { createKeyVaultApp } from "./azure/keyvault.js";

const PORT = parseInt(process.env.PORT || "8789", 10);

const store = storageFromEnv(process.env);
const app = createApp(process.env, store);

// eslint-disable-next-line no-undef
Bun.serve({ port: PORT, fetch: app.fetch });
console.log(`[xps] http :${PORT} (GET /health)`);
console.log(`[xps] storage ${store.mode}`);

// Optional Azure Key Vault Secrets facade on its own listener.
// Only started when XPS_AZURE_KV_PORT is explicitly configured.
const rawKvPort = String(process.env.XPS_AZURE_KV_PORT || "").trim();
if (rawKvPort) {
  if (!/^\d+$/.test(rawKvPort)) {
    throw new Error(`xps: invalid XPS_AZURE_KV_PORT=${JSON.stringify(rawKvPort)}`);
  }
  const kvPort = Number(rawKvPort);
  if (!Number.isSafeInteger(kvPort) || kvPort < 1 || kvPort > 65535) {
    throw new Error(`xps: invalid XPS_AZURE_KV_PORT=${JSON.stringify(rawKvPort)}`);
  }
  if (kvPort === PORT) {
    throw new Error("xps: XPS_AZURE_KV_PORT must differ from PORT");
  }
  const kvApp = createKeyVaultApp(process.env, store);
  // eslint-disable-next-line no-undef
  Bun.serve({ port: kvPort, fetch: kvApp.fetch });
  console.log(`[xps] azure key vault :${kvPort}`);
}

import { createApp } from "./app.js";
import { storageFromEnv } from "./store.js";
import { createKeyVaultApp } from "./azure/keyvault.js";
import { createAppConfigurationApp } from "./azure/appconfig.js";

function parsePort(raw, name) {
  const trimmed = String(raw).trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`xps: invalid ${name}=${JSON.stringify(raw)}`);
  }
  const port = Number(trimmed);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(`xps: invalid ${name}=${JSON.stringify(raw)}`);
  }
  return port;
}

const PORT = parsePort(process.env.PORT || "8789", "PORT");
const rawKvPort = String(process.env.XPS_AZURE_KV_PORT || "").trim();
const rawAcPort = String(process.env.XPS_AZURE_APPCONFIG_PORT || "").trim();
const kvPort = rawKvPort ? parsePort(rawKvPort, "XPS_AZURE_KV_PORT") : null;
const acPort = rawAcPort ? parsePort(rawAcPort, "XPS_AZURE_APPCONFIG_PORT") : null;

if (kvPort !== null && kvPort === PORT) {
  throw new Error("xps: XPS_AZURE_KV_PORT must differ from PORT");
}
if (acPort !== null && acPort === PORT) {
  throw new Error("xps: XPS_AZURE_APPCONFIG_PORT must differ from PORT");
}
if (kvPort !== null && acPort !== null && kvPort === acPort) {
  throw new Error("xps: XPS_AZURE_APPCONFIG_PORT must differ from XPS_AZURE_KV_PORT");
}

const store = storageFromEnv(process.env);
const app = createApp(process.env, store);
// Validate listener configs before starting any HTTP server.
const kvApp = kvPort !== null ? createKeyVaultApp(process.env, store) : null;
const acApp = acPort !== null ? createAppConfigurationApp(process.env, store) : null;

// eslint-disable-next-line no-undef
Bun.serve({ port: PORT, fetch: app.fetch });
console.log(`[xps] http :${PORT} (GET /health)`);
console.log(`[xps] storage ${store.mode}`);

// Optional Azure facades on their own listeners. Each starts only when its
// port variable is explicitly configured.
if (kvApp) {
  // eslint-disable-next-line no-undef
  Bun.serve({ port: kvPort, fetch: kvApp.fetch });
  console.log(`[xps] azure key vault :${kvPort}`);
}
if (acApp) {
  // eslint-disable-next-line no-undef
  Bun.serve({ port: acPort, fetch: acApp.fetch });
  console.log(`[xps] azure app config :${acPort}`);
}

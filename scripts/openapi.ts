/**
 * Writes contract/openapi.json from the configured Better Auth instance.
 * `bun scripts/openapi.ts --check` fails if the committed file is stale.
 */
import { memoryAdapter } from "better-auth/adapters/memory";
import { createAuth } from "../src/auth.ts";
import { loadConfig, VERSION } from "../src/config.ts";
import { HookClient } from "../src/hooks.ts";

const OUT = new URL("../contract/openapi.json", import.meta.url);

const config = loadConfig({
  BETTER_AUTH_URL: "http://localhost:3100",
  BETTER_AUTH_SECRET: "openapi-generation-secret-not-used-0000",
  DATABASE_URL: "postgres://unused",
  EMAIL_TRANSPORT: "console",
  GOOGLE_CLIENT_IDS: "google-web",
  // Every method on, so the contract documents every endpoint.
  EMAIL_PASSWORD_ENABLED: "true",
  EMAIL_OTP_ENABLED: "true",
  MAGIC_LINK_ENABLED: "true",
  PASSKEYS_ENABLED: "true",
});
const kit = createAuth({
  config,
  hooks: new HookClient({ ...config.hooks, emailTransport: "console" }),
  database: memoryAdapter({}),
});

const schema = (await kit.auth.api.generateOpenAPISchema()) as Record<string, unknown>;
schema.info = { ...(schema.info as object), title: "auth-kit server", version: VERSION };
const text = `${JSON.stringify(schema, null, 2)}\n`;

if (process.argv.includes("--check")) {
  const current = await Bun.file(OUT)
    .text()
    .catch(() => "");
  if (current !== text) {
    console.error("contract/openapi.json is stale: run `bun run openapi`");
    process.exit(1);
  }
  console.log("contract/openapi.json is current");
} else {
  await Bun.write(OUT, text);
  console.log("wrote contract/openapi.json");
}

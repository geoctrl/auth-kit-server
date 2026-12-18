import { memoryAdapter } from "better-auth/adapters/memory";
import { createFakeBackend } from "../../fake-backend/server.ts";
import { createApp } from "../../src/app.ts";
import { type AuthDeps, createAuth } from "../../src/auth.ts";
import { loadConfig } from "../../src/config.ts";
import { HookClient, type Logger } from "../../src/hooks.ts";
import { AuthClient, FakeBackendClient } from "./client.ts";

export const BASE = "http://localhost:3100";
export const HOOKS_SECRET = "test-hooks-secret";

export const silentLogger: Logger & { lines: string[] } = {
  lines: [],
  info(msg, meta) {
    this.lines.push(JSON.stringify({ msg, ...meta }));
  },
  warn(msg, meta) {
    this.lines.push(JSON.stringify({ msg, ...meta }));
  },
  error(msg, meta) {
    this.lines.push(JSON.stringify({ msg, ...meta }));
  },
};

export interface HarnessOptions {
  env?: Record<string, string>;
  socialOverrides?: AuthDeps["socialOverrides"];
  appleFetch?: typeof fetch;
}

export function createHarness(opts: HarnessOptions = {}) {
  const env = {
    BETTER_AUTH_URL: BASE,
    BETTER_AUTH_SECRET: "unit-test-secret-at-least-32-characters",
    DATABASE_URL: "postgres://unused",
    AUTH_HOOKS_URL: "http://backend.test/auth-hooks",
    AUTH_HOOKS_SECRET: HOOKS_SECRET,
    EMAIL_TRANSPORT: "hook",
    TRUSTED_ORIGINS: "http://app.localhost:5173",
    JWT_AUDIENCE: "https://api.example.test",
    PASSKEY_RP_ID: "localhost",
    PASSKEY_ORIGINS: "http://localhost:3100,https://localhost,android:apk-key-hash:test-hash",
    NATIVE_REDIRECT_URLS: "authkit-test://auth/callback",
    RATE_LIMIT_ENABLED: "false",
    EMAIL_PASSWORD_ENABLED: "true",
    EMAIL_OTP_ENABLED: "true",
    MAGIC_LINK_ENABLED: "true",
    PASSKEYS_ENABLED: "true",
    GOOGLE_CLIENT_IDS: "web.apps.googleusercontent.com,ios.apps.googleusercontent.com",
    GOOGLE_CLIENT_SECRET: "google-secret",
    ...opts.env,
  };
  const config = loadConfig(env);
  const fake = createFakeBackend({ secret: HOOKS_SECRET });
  const backendFetch = (input: string | URL | Request, init?: RequestInit) =>
    fake.fetch(new Request(input, init));
  const logger: Logger & { lines: string[] } = { ...silentLogger, lines: [] };
  const hooks = new HookClient({
    ...config.hooks,
    emailTransport: config.emailTransport,
    logger,
    fetch: backendFetch as typeof fetch,
    print: (line) => logger.lines.push(line),
  });
  const kit = createAuth({
    config,
    hooks,
    database: memoryAdapter({
      user: [],
      session: [],
      account: [],
      verification: [],
      passkey: [],
      jwks: [],
      rateLimit: [],
    }),
    logger,
    socialOverrides: opts.socialOverrides,
    appleFetch: opts.appleFetch,
  });
  const app = createApp(kit, config, logger);
  const client = new AuthClient(BASE, (input, init) =>
    app.fetch(new Request(input, init), "127.0.0.1"),
  );
  const backend = new FakeBackendClient("http://backend.test", (input, init) =>
    backendFetch(input, init),
  );
  return { config, kit, app, client, backend, hooks, logger };
}

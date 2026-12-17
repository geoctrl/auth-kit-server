import { describe, expect, test } from "bun:test";
import { ConfigError, loadConfig } from "../../src/config.ts";
import { isAllowedRedirect, withParam } from "../../src/native.ts";

const base = {
  BETTER_AUTH_URL: "https://auth.example.com",
  BETTER_AUTH_SECRET: "x".repeat(32),
  DATABASE_URL: "postgres://x",
  EMAIL_TRANSPORT: "console",
};

describe("loadConfig", () => {
  test("defaults", () => {
    const c = loadConfig(base);
    expect(c.port).toBe(3000);
    expect(c.databaseSchema).toBe("better_auth");
    expect(c.jwtIssuer).toBe("https://auth.example.com");
    expect(c.jwtAudience).toBe("https://auth.example.com");
    expect(c.passkey.rpId).toBe("auth.example.com");
    expect(c.passkey.origins).toEqual(["https://auth.example.com"]);
    expect(c.apple).toBeUndefined();
    expect(c.google).toBeUndefined();
    expect(c.rateLimit).toMatchObject({ enabled: true, emailMax: 3 });
  });

  test("lists and providers", () => {
    const c = loadConfig({
      ...base,
      PASSKEY_RP_ID: "fullplate.app",
      PASSKEY_ORIGINS: "https://fullplate.app, android:apk-key-hash:abc",
      GOOGLE_CLIENT_IDS: "web,ios,android",
      APPLE_SERVICE_ID: "app.fullplate.web",
      APPLE_BUNDLE_IDS: "app.fullplate.ios",
      APPLE_TEAM_ID: "TEAM",
      APPLE_KEY_ID: "KEY",
      APPLE_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----",
    });
    expect(c.passkey.origins).toEqual(["https://fullplate.app", "android:apk-key-hash:abc"]);
    expect(c.google?.clientIds).toEqual(["web", "ios", "android"]);
    expect(c.apple?.bundleIds).toEqual(["app.fullplate.ios"]);
    expect(c.apple?.privateKey).toContain("\nabc\n");
    expect(c.apple?.apiBase).toBe("https://appleid.apple.com");
  });

  test.each([
    [{ BETTER_AUTH_URL: "" }, /BETTER_AUTH_URL/],
    [{ EMAIL_TRANSPORT: "smtp" }, /EMAIL_TRANSPORT/],
    [{ EMAIL_TRANSPORT: "hook" }, /AUTH_HOOKS_URL/],
    [{ AUTH_HOOKS_URL: "http://b" }, /AUTH_HOOKS_SECRET/],
    [{ APPLE_SERVICE_ID: "x" }, /partly configured/],
    [{ PORT: "abc" }, /PORT/],
  ])("rejects %j", (over, msg) => {
    expect(() => loadConfig({ ...base, ...over })).toThrow(msg);
  });

  test("production refuses console email, short secrets and a missing hooks URL", () => {
    expect(() => loadConfig({ ...base, NODE_ENV: "production" })).toThrow(ConfigError);
    expect(() =>
      loadConfig({
        ...base,
        NODE_ENV: "production",
        EMAIL_TRANSPORT: "hook",
        AUTH_HOOKS_URL: "http://b",
        AUTH_HOOKS_SECRET: "s",
        BETTER_AUTH_SECRET: "short",
      }),
    ).toThrow(/32/);
    const ok = loadConfig({
      ...base,
      NODE_ENV: "production",
      EMAIL_TRANSPORT: "hook",
      AUTH_HOOKS_URL: "http://b/",
      AUTH_HOOKS_SECRET: "s",
    });
    expect(ok.hooks.url).toBe("http://b");
  });
});

describe("native redirect allow-list", () => {
  const allowed = ["fullplate://auth/callback", "https://fullplate.app/native/"];
  test.each([
    ["fullplate://auth/callback", true],
    ["fullplate://auth/callback/sub", true],
    ["fullplate://auth/callback?x=1", true],
    ["fullplate://auth/callbackevil", false],
    ["fullplate://evil/callback", false],
    ["otherapp://auth/callback", false],
    ["https://fullplate.app/native/done", true],
    ["https://fullplate.app/nativex", false],
    ["https://fullplate.app.evil.com/native/", false],
    ["https://user:pw@fullplate.app/native/", false],
    ["http://fullplate.app/native/", false],
    ["not a url", false],
    ["", false],
  ])("%s -> %p", (url, ok) => {
    expect(isAllowedRedirect(url, allowed)).toBe(ok);
  });

  test("empty allow-list allows nothing", () => {
    expect(isAllowedRedirect("fullplate://auth/callback", [])).toBe(false);
  });

  test("withParam keeps existing query", () => {
    expect(withParam("fullplate://auth/callback?a=1", "token", "t k")).toBe(
      "fullplate://auth/callback?a=1&token=t+k",
    );
  });
});

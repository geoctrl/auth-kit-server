import { describe, expect, test } from "bun:test";
import { resolveClientIp, WindowLimiter } from "../../src/app.ts";
import { loadConfig } from "../../src/config.ts";
import { pkce, signInWithEmailCode, uniqueEmail } from "../support/client.ts";
import { createHarness } from "../support/harness.ts";

const h = (v: Record<string, string>) => new Headers(v);

describe("resolveClientIp", () => {
  test.each([
    // [header, value, depth, expected]
    ["x-forwarded-for", "6.6.6.6, 203.0.113.7", 1, "203.0.113.7"],
    ["x-forwarded-for", "6.6.6.6,203.0.113.7", 1, "203.0.113.7"],
    ["x-forwarded-for", "6.6.6.6, 203.0.113.7, 10.0.0.2", 2, "203.0.113.7"],
    ["x-forwarded-for", "203.0.113.7", 2, "10.9.9.9"],
    ["x-forwarded-for", "6.6.6.6, not-an-ip", 1, "10.9.9.9"],
    ["x-forwarded-for", "2001:db8::1", 1, "2001:db8::1"],
    ["x-forwarded-for", "203.0.113.7:4000", 1, "10.9.9.9"],
    ["cf-connecting-ip", "198.51.100.4", 1, "198.51.100.4"],
    ["cf-connecting-ip", "6.6.6.6, 198.51.100.4", 1, "10.9.9.9"],
    ["x-real-ip", " 198.51.100.5 ", 1, "198.51.100.5"],
    ["x-real-ip", "<script>", 1, "10.9.9.9"],
  ])("%s: %s (depth %d) -> %s", (header, value, depth, expected) => {
    expect(resolveClientIp(h({ [header]: value }), header, depth, "10.9.9.9")).toBe(expected);
  });

  test("no CLIENT_IP_HEADER: the socket address, whatever the client sends", () => {
    expect(resolveClientIp(h({ "x-forwarded-for": "6.6.6.6" }), undefined, 1, "10.9.9.9")).toBe(
      "10.9.9.9",
    );
  });

  test("header missing: the socket address", () => {
    expect(resolveClientIp(h({}), "x-forwarded-for", 1, "10.9.9.9")).toBe("10.9.9.9");
  });
});

describe("spoofed X-Forwarded-For can't dodge the email-code limit", () => {
  test("random leftmost values share the rightmost (proxy-added) bucket", async () => {
    const app = createHarness({
      env: {
        RATE_LIMIT_ENABLED: "true",
        RATE_LIMIT_EMAIL_MAX: "2",
        CLIENT_IP_HEADER: "x-forwarded-for",
      },
    });
    const send = (xff: string) =>
      app.client.post(
        "/api/auth/email-otp/send-verification-otp",
        { email: uniqueEmail("xff"), type: "sign-in" },
        { headers: { "x-forwarded-for": xff } },
      );
    const statuses = [];
    for (let i = 0; i < 4; i++) statuses.push((await send(`10.0.${i}.1, 203.0.113.7`)).status);
    expect(statuses).toEqual([200, 200, 429, 429]);
    // A different real client still gets through.
    expect((await send("10.0.0.1, 203.0.113.8")).status).toBe(200);
  });

  test("CLIENT_IP_PROXY_DEPTH=2 picks the second from the right", async () => {
    const app = createHarness({
      env: {
        RATE_LIMIT_ENABLED: "true",
        RATE_LIMIT_EMAIL_MAX: "1",
        CLIENT_IP_HEADER: "x-forwarded-for",
        CLIENT_IP_PROXY_DEPTH: "2",
      },
    });
    const send = (xff: string) =>
      app.client.post(
        "/api/auth/email-otp/send-verification-otp",
        { email: uniqueEmail("d2"), type: "sign-in" },
        { headers: { "x-forwarded-for": xff } },
      );
    expect((await send("1.1.1.1, 203.0.113.7, 10.0.0.2")).status).toBe(200);
    expect((await send("2.2.2.2, 203.0.113.7, 10.0.0.3")).status).toBe(429);
    expect((await send("2.2.2.2, 203.0.113.9, 10.0.0.2")).status).toBe(200);
  });
});

describe("rate limits on /api/auth-kit/*", () => {
  test("WindowLimiter: max per window, then the retry-after seconds", () => {
    let now = 0;
    const l = new WindowLimiter(60, 2, () => now);
    expect([l.take("a"), l.take("a"), l.take("b")]).toEqual([0, 0, 0]);
    expect(l.take("a")).toBe(60);
    now = 59_500;
    expect(l.take("a")).toBe(1);
    now = 60_000;
    expect(l.take("a")).toBe(0);
  });

  test("native/start and link-intent answer 429 with Retry-After past the limit", async () => {
    const app = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_NATIVE_MAX: "2" } });
    const start = () =>
      app.client.get(
        `/api/auth-kit/native/start?provider=google&redirect=${encodeURIComponent("authkit-test://auth/callback")}`,
      );
    expect([(await start()).status, (await start()).status]).toEqual([302, 302]);
    const limited = await start();
    expect(limited.status).toBe(429);
    expect(await limited.json()).toMatchObject({ code: "TOO_MANY_REQUESTS" });
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);

    const s = await signInWithEmailCode(app.client, app.backend, uniqueEmail("rl"));
    const intent = () =>
      app.client.post(
        "/api/auth-kit/native/link-intent",
        {
          provider: "google",
          redirect: "authkit-test://auth/callback",
          codeChallenge: pkce().challenge,
        },
        { bearer: s.token },
      );
    expect([(await intent()).status, (await intent()).status, (await intent()).status]).toEqual([
      200, 200, 429,
    ]);
  });

  test("off when RATE_LIMIT_ENABLED=false", async () => {
    const app = createHarness({ env: { RATE_LIMIT_ENABLED: "false", RATE_LIMIT_NATIVE_MAX: "1" } });
    for (let i = 0; i < 3; i++) {
      const res = await app.client.get(
        `/api/auth-kit/native/start?provider=google&redirect=${encodeURIComponent("authkit-test://auth/callback")}`,
      );
      expect(res.status).toBe(302);
    }
  });
});

describe("custom-scheme redirects in production", () => {
  const prod = {
    NODE_ENV: "production",
    BETTER_AUTH_URL: "https://auth.example.com",
    BETTER_AUTH_SECRET: "x".repeat(32),
    DATABASE_URL: "postgres://x",
    AUTH_HOOKS_URL: "https://backend/auth-hooks",
    AUTH_HOOKS_SECRET: "s",
    EMAIL_OTP_ENABLED: "true",
  };

  test("warns about non-https entries", () => {
    const c = loadConfig({
      ...prod,
      NATIVE_REDIRECT_URLS: "fullplate://auth/callback,https://fullplate.app/native/",
    });
    expect(c.warnings).toHaveLength(1);
    expect(c.warnings[0]).toContain("fullplate://auth/callback");
    expect(c.warnings[0]).not.toContain("https://fullplate.app/native/");
  });

  test("no warning for https links, or outside production", () => {
    expect(
      loadConfig({ ...prod, NATIVE_REDIRECT_URLS: "https://fullplate.app/native/" }).warnings,
    ).toEqual([]);
    expect(
      loadConfig({
        ...prod,
        NODE_ENV: "development",
        NATIVE_REDIRECT_URLS: "fullplate://auth/callback",
      }).warnings,
    ).toEqual([]);
  });

  test("CLIENT_IP_PROXY_DEPTH must be >= 1", () => {
    expect(() => loadConfig({ ...prod, CLIENT_IP_PROXY_DEPTH: "0" })).toThrow(
      /CLIENT_IP_PROXY_DEPTH/,
    );
  });
});

import { describe, expect, test } from "bun:test";
import { ConfigError, enabledMethods, loadConfig } from "../../src/config.ts";
import { uniqueEmail } from "../support/client.ts";
import { createHarness } from "../support/harness.ts";

const base = {
  BETTER_AUTH_URL: "https://auth.example.com",
  BETTER_AUTH_SECRET: "x".repeat(32),
  DATABASE_URL: "postgres://x",
  EMAIL_TRANSPORT: "console",
};

const off = {
  EMAIL_PASSWORD_ENABLED: "false",
  EMAIL_OTP_ENABLED: "false",
  MAGIC_LINK_ENABLED: "false",
  PASSKEYS_ENABLED: "false",
};

describe("method switches (config)", () => {
  test("everything is off by default, with a startup warning", () => {
    const c = loadConfig(base);
    expect(c.methods).toEqual({
      emailPassword: false,
      emailOtp: false,
      magicLink: false,
      passkeys: false,
    });
    expect(c.emailVerificationRequired).toBe(true);
    expect(enabledMethods(c)).toEqual([]);
    expect(c.warnings.some((w) => w.startsWith("No sign-in method is enabled"))).toBe(true);
  });

  test("a social provider alone is enough; no warning", () => {
    const c = loadConfig({ ...base, GOOGLE_CLIENT_IDS: "g" });
    expect(enabledMethods(c)).toEqual(["google"]);
    expect(c.warnings).toEqual([]);
  });

  test("switches take true/false only, in a fixed order", () => {
    const c = loadConfig({
      ...base,
      PASSKEYS_ENABLED: "TRUE",
      MAGIC_LINK_ENABLED: "true",
      EMAIL_OTP_ENABLED: " false ",
    });
    expect(enabledMethods(c)).toEqual(["magic-link", "passkey"]);
    expect(() => loadConfig({ ...base, EMAIL_OTP_ENABLED: "yes" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...base, PASSKEYS_ENABLED: "1" })).toThrow(ConfigError);
  });

  test("empty page URLs are unset (compose passes them through as empty strings)", () => {
    const c = loadConfig({
      ...base,
      MAGIC_LINK_URL: "",
      RESET_PASSWORD_URL: " ",
      VERIFY_EMAIL_URL: "",
    });
    expect([c.magicLinkUrl, c.resetPasswordUrl, c.verifyEmailUrl]).toEqual([
      undefined,
      undefined,
      undefined,
    ]);
  });

  test("MAGIC_LINK_URL must be an absolute http(s) URL without a token, https in production", () => {
    const ok = loadConfig({ ...base, MAGIC_LINK_URL: "https://my.app/auth/magic-link?x=1" });
    expect(ok.magicLinkUrl).toBe("https://my.app/auth/magic-link?x=1");
    for (const bad of ["/auth/magic-link", "fullplate://magic", "https://my.app/m?token=1"]) {
      expect(() => loadConfig({ ...base, MAGIC_LINK_URL: bad })).toThrow(ConfigError);
    }
    expect(loadConfig({ ...base, MAGIC_LINK_URL: "http://localhost:5173/m" }).magicLinkUrl).toBe(
      "http://localhost:5173/m",
    );
    expect(() =>
      loadConfig({
        ...base,
        NODE_ENV: "production",
        EMAIL_TRANSPORT: "hook",
        AUTH_HOOKS_URL: "https://b/h",
        AUTH_HOOKS_SECRET: "s",
        MAGIC_LINK_URL: "http://my.app/m",
      }),
    ).toThrow("MAGIC_LINK_URL must be https in production");
  });
});

describe("method switches (endpoints)", () => {
  test("a method that's off has no endpoints (404) and isn't listed", async () => {
    const h = createHarness({ env: { ...off, MAGIC_LINK_ENABLED: "true" } });
    const cfg = await h.client.get("/api/auth-kit/config");
    expect(((await cfg.json()) as { methods: string[] }).methods).toEqual(["magic-link", "google"]);

    const otp = await h.client.post("/api/auth/email-otp/send-verification-otp", {
      email: uniqueEmail("off"),
      type: "sign-in",
    });
    expect(otp.status).toBe(404);
    expect(
      (await h.client.post("/api/auth/sign-in/email-otp", { email: "a@b.c", otp: "1" })).status,
    ).toBe(404);
    expect((await h.client.get("/api/auth/passkey/generate-authenticate-options")).status).toBe(
      404,
    );
    expect(
      (
        await h.client.post("/api/auth/sign-in/magic-link", {
          email: uniqueEmail("on"),
          callbackURL: "/",
        })
      ).status,
    ).toBe(200);
  });

  test("magic link off: its endpoints are 404", async () => {
    const h = createHarness({ env: { MAGIC_LINK_ENABLED: "false" } });
    const res = await h.client.post("/api/auth/sign-in/magic-link", { email: uniqueEmail("x") });
    expect(res.status).toBe(404);
    expect((await h.client.get("/api/auth/magic-link/verify?token=x")).status).toBe(404);
  });

  test("unlinking the last provider is allowed only while an email method is on", () => {
    const linking = (env: Record<string, string>) =>
      createHarness({ env }).kit.options.account.accountLinking.allowUnlinkingAll;
    expect(linking({})).toBe(true);
    expect(linking({ ...off, MAGIC_LINK_ENABLED: "true" })).toBe(true);
    expect(linking({ ...off, PASSKEYS_ENABLED: "true" })).toBe(false);
  });
});

describe("magic link with MAGIC_LINK_URL (app page)", () => {
  const PAGE = "https://my.app.test/auth/magic-link";

  test("the email links to the app page with ?token=; the page verifies over fetch", async () => {
    const h = createHarness({ env: { MAGIC_LINK_URL: PAGE } });
    const email = uniqueEmail("page");
    // No callbackURL needed in this mode.
    const sent = await h.client.post("/api/auth/sign-in/magic-link", { email });
    expect(sent.status).toBe(200);
    const [mail] = await h.backend.emails(email);
    const url = new URL(String(mail?.data.url));
    expect(`${url.origin}${url.pathname}`).toBe(PAGE);
    expect([...url.searchParams.keys()]).toEqual(["token"]);
    const token = String(url.searchParams.get("token"));

    const res = await h.client.get(`/api/auth/magic-link/verify?token=${token}`, {
      origin: "http://app.localhost:5173",
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("set-auth-token")).toBeTruthy();
    expect(res.headers.get("access-control-allow-origin")).toBe("http://app.localhost:5173");
    expect(res.headers.getSetCookie().some((c) => c.includes("session_token="))).toBe(true);
    // The token never reaches the logs.
    expect(h.logger.lines.join("\n")).not.toContain(token);
  });

  test("a callbackURL from the client is still checked but not put in the email", async () => {
    const h = createHarness({ env: { MAGIC_LINK_URL: PAGE } });
    const bad = await h.client.post("/api/auth/sign-in/magic-link", {
      email: uniqueEmail("cb"),
      callbackURL: "https://evil.example/",
    });
    expect(bad.status).toBe(403);
    const email = uniqueEmail("cb2");
    await h.client.post("/api/auth/sign-in/magic-link", {
      email,
      callbackURL: "http://app.localhost:5173/home",
    });
    const [mail] = await h.backend.emails(email);
    expect(String(mail?.data.url)).not.toContain("callbackURL");
  });
});

describe("magic link rate limits", () => {
  test("sending uses the email-code budget per client IP", async () => {
    const h = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_EMAIL_MAX: "2" } });
    const send = () =>
      h.client.post("/api/auth/sign-in/magic-link", {
        email: uniqueEmail("rl"),
        callbackURL: "/",
      });
    const statuses = [(await send()).status, (await send()).status, (await send()).status];
    expect(statuses).toEqual([200, 200, 429]);
  });

  test("verifying allows three tries per budget", async () => {
    const h = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_EMAIL_MAX: "1" } });
    const statuses = [];
    for (let i = 0; i < 4; i++) {
      statuses.push((await h.client.get(`/api/auth/magic-link/verify?token=bad${i}`)).status);
    }
    expect(statuses).toEqual([400, 400, 400, 429]);
  });
});

describe("email and password", () => {
  const PASSWORD = "correct horse battery";
  const signUp = (h: ReturnType<typeof createHarness>, email: string) =>
    h.client.post("/api/auth/sign-up/email", { email, password: PASSWORD, name: "Pat" });

  test("off: its routes are 404 and it isn't listed", async () => {
    const h = createHarness({ env: { EMAIL_PASSWORD_ENABLED: "false" } });
    for (const [method, path] of [
      ["POST", "/api/auth/sign-up/email"],
      ["POST", "/api/auth/sign-in/email"],
      ["POST", "/api/auth/request-password-reset"],
      ["POST", "/api/auth/reset-password"],
      ["GET", "/api/auth/reset-password/abc?callbackURL=/"],
      ["POST", "/api/auth/change-password"],
    ] as const) {
      const res =
        method === "GET"
          ? await h.client.get(path)
          : await h.client.post(path, { email: "a@b.c", password: PASSWORD });
      expect([path, res.status]).toEqual([path, 404]);
    }
    const cfg = (await (await h.client.get("/api/auth-kit/config")).json()) as {
      methods: string[];
    };
    expect(cfg.methods).not.toContain("email-password");
  });

  test("EMAIL_VERIFICATION_REQUIRED=false: sign-up signs in; a taken email is 422", async () => {
    const h = createHarness({ env: { EMAIL_VERIFICATION_REQUIRED: "false" } });
    const email = uniqueEmail("nover");
    const res = await signUp(h, email);
    expect(res.status).toBe(200);
    expect(res.headers.get("set-auth-token")).toBeTruthy();
    // The verification email still goes out (it matters for linking).
    expect((await h.backend.emails(email)).map((m) => m.type)).toEqual(["verify-email"]);
    const signIn = await h.client.post("/api/auth/sign-in/email", { email, password: PASSWORD });
    expect(signIn.status).toBe(200);
    const dup = await signUp(h, email);
    expect(dup.status).toBe(422);
  });

  test("RESET_PASSWORD_URL / VERIFY_EMAIL_URL: emails open the app pages with ?token=", async () => {
    const h = createHarness({
      env: {
        RESET_PASSWORD_URL: "https://my.app.test/auth/reset-password",
        VERIFY_EMAIL_URL: "https://my.app.test/auth/verify-email",
      },
    });
    const email = uniqueEmail("pages");
    await signUp(h, email);
    const [verifyMail] = await h.backend.emails(email);
    const verifyUrl = new URL(String(verifyMail?.data.url));
    expect(`${verifyUrl.origin}${verifyUrl.pathname}`).toBe(
      "https://my.app.test/auth/verify-email",
    );
    expect([...verifyUrl.searchParams.keys()]).toEqual(["token"]);
    const verified = await h.client.get(
      `/api/auth/verify-email?token=${verifyUrl.searchParams.get("token")}`,
    );
    expect(verified.status).toBe(200);

    // No redirectTo needed in this mode.
    const req = await h.client.post("/api/auth/request-password-reset", { email });
    expect(req.status).toBe(200);
    const resetMail = (await h.backend.emails(email)).find((m) => m.type === "reset-password");
    const resetUrl = new URL(String(resetMail?.data.url));
    expect(`${resetUrl.origin}${resetUrl.pathname}`).toBe(
      "https://my.app.test/auth/reset-password",
    );
    expect([...resetUrl.searchParams.keys()]).toEqual(["token"]);
    const reset = await h.client.post("/api/auth/reset-password", {
      token: resetUrl.searchParams.get("token"),
      newPassword: "a brand new password",
    });
    expect(reset.status).toBe(200);
    const signIn = await h.client.post("/api/auth/sign-in/email", {
      email,
      password: "a brand new password",
    });
    expect(signIn.status).toBe(200);
  });

  test("a failed verification email doesn't fail the sign-up (the user exists; resend later)", async () => {
    const h = createHarness();
    await h.backend.failEmail(true);
    const res = await signUp(h, uniqueEmail("vfail"));
    expect(res.status).toBe(200);
  });

  test("passwords and tokens never reach the logs", async () => {
    const h = createHarness({
      env: {
        RESET_PASSWORD_URL: "https://my.app.test/r",
        VERIFY_EMAIL_URL: "https://my.app.test/v",
      },
    });
    const captured: string[] = [];
    const orig = { log: console.log, info: console.info, warn: console.warn, error: console.error };
    for (const k of Object.keys(orig) as (keyof typeof orig)[]) {
      console[k] = (...args: unknown[]) => captured.push(args.map(String).join(" "));
    }
    const secrets: string[] = [PASSWORD, "a brand new password"];
    try {
      const email = uniqueEmail("logs");
      await signUp(h, email);
      await signUp(h, email); // existing-email path logs
      await h.client.post("/api/auth/sign-in/email", { email, password: "wrong password!" });
      await h.client.post("/api/auth/request-password-reset", { email });
      for (const m of await h.backend.emails(email)) {
        secrets.push(String(new URL(String(m.data.url)).searchParams.get("token")));
      }
      await h.client.post("/api/auth/reset-password", {
        token: secrets.at(-1),
        newPassword: "a brand new password",
      });
    } finally {
      Object.assign(console, orig);
    }
    const logs = [...captured, ...h.logger.lines].join("\n");
    expect(secrets.length).toBeGreaterThan(3);
    for (const secret of secrets) expect(logs).not.toContain(secret);
  });

  test("sign-in, sign-up and reset share the email budget", async () => {
    const h = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_EMAIL_MAX: "1" } });
    const email = uniqueEmail("rl");
    expect((await signUp(h, email)).status).toBe(200);
    expect((await signUp(h, uniqueEmail("rl"))).status).toBe(429);
    const signIn = () =>
      h.client.post("/api/auth/sign-in/email", { email, password: "wrong password!" });
    const statuses = [];
    for (let i = 0; i < 4; i++) statuses.push((await signIn()).status);
    expect(statuses).toEqual([401, 401, 401, 429]);
    const reset = () =>
      h.client.post("/api/auth/request-password-reset", { email, redirectTo: "/" });
    expect([(await reset()).status, (await reset()).status]).toEqual([200, 429]);
  });

  test("with only password on, unlinking the last provider is still allowed (reset sets one)", () => {
    const h = createHarness({ env: { ...off, EMAIL_PASSWORD_ENABLED: "true" } });
    expect(h.kit.options.account.accountLinking.allowUnlinkingAll).toBe(true);
  });
});

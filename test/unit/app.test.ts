import { describe, expect, test } from "bun:test";
import { pkce, signInWithEmailCode, uniqueEmail } from "../support/client.ts";
import { createHarness } from "../support/harness.ts";

describe("delete-user behaviour", () => {
  test("default: deletes immediately, no email, when the session is under 1 day old", async () => {
    const h = createHarness();
    const email = uniqueEmail("d");
    const s = await signInWithEmailCode(h.client, h.backend, email);
    const res = await h.client.post("/api/auth/delete-user", {}, { bearer: s.token });
    expect(await res.json()).toEqual({ success: true, message: "User deleted" });
    expect((await h.backend.emails(email)).filter((e) => e.type === "delete-account")).toHaveLength(
      0,
    );
  });

  test("session older than 1 day: 400 SESSION_EXPIRED; sign in again first", async () => {
    const h = createHarness();
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("old"));
    const ctx = await h.kit.auth.$context;
    const sessions = await ctx.internalAdapter.listSessions(s.user.id);
    for (const sess of sessions) {
      await ctx.adapter.update({
        model: "session",
        where: [{ field: "id", value: sess.id }],
        update: { createdAt: new Date(Date.now() - 2 * 24 * 3600 * 1000) },
      });
    }
    const res = await h.client.post("/api/auth/delete-user", {}, { bearer: s.token });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "SESSION_EXPIRED" });
  });

  test("DELETE_ACCOUNT_CONFIRM=email: sends delete-account email; the link deletes", async () => {
    const h = createHarness({ env: { DELETE_ACCOUNT_CONFIRM: "email" } });
    const email = uniqueEmail("conf");
    const s = await signInWithEmailCode(h.client, h.backend, email);
    const res = await h.client.post("/api/auth/delete-user", {}, { bearer: s.token });
    expect(await res.json()).toMatchObject({ success: true, message: "Verification email sent" });
    const [mail] = (await h.backend.emails(email)).filter((e) => e.type === "delete-account");
    const url = new URL(String(mail?.data.url));
    expect(url.pathname).toBe("/api/auth/delete-user/callback");
    const still = await h.client.get("/api/auth/get-session", { bearer: s.token });
    expect(await still.json()).not.toBeNull();
    const cb = await h.client.get(`${url.pathname}${url.search}`, { bearer: s.token });
    expect(cb.status).toBeLessThan(400);
    const gone = await h.client.get("/api/auth/get-session", { bearer: s.token });
    expect(await gone.json()).toBeNull();
  });
});

describe("cookies", () => {
  test("https base + COOKIE_DOMAIN: Secure, HttpOnly, Lax, Domain", async () => {
    const h = createHarness({
      env: {
        BETTER_AUTH_URL: "https://auth.example.com",
        COOKIE_DOMAIN: "example.com",
        PASSKEY_RP_ID: "example.com",
      },
    });
    const email = uniqueEmail("ck");
    await h.client.post("/api/auth/email-otp/send-verification-otp", { email, type: "sign-in" });
    const [mail] = await h.backend.emails(email);
    const res = await h.client.post("/api/auth/sign-in/email-otp", {
      email,
      otp: String(mail?.data.code),
    });
    const c = res.headers.getSetCookie().find((x) => x.includes("session_token=")) ?? "";
    expect(c).toMatch(/;\s*Secure/i);
    expect(c).toMatch(/;\s*HttpOnly/i);
    expect(c).toMatch(/;\s*SameSite=Lax/i);
    expect(c).toMatch(/;\s*Domain=\.?example\.com/i);
  });
});

describe("rate limiting", () => {
  test("email code endpoint is limited per client IP", async () => {
    const h = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_EMAIL_MAX: "2" } });
    const send = () =>
      h.client.post("/api/auth/email-otp/send-verification-otp", {
        email: uniqueEmail("rl"),
        type: "sign-in",
      });
    expect((await send()).status).toBe(200);
    expect((await send()).status).toBe(200);
    expect((await send()).status).toBe(429);
  });

  test("a client-supplied IP header is ignored without CLIENT_IP_HEADER", async () => {
    const h = createHarness({ env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_EMAIL_MAX: "1" } });
    const send = (ip: string) =>
      h.client.post(
        "/api/auth/email-otp/send-verification-otp",
        { email: uniqueEmail("ip"), type: "sign-in" },
        { headers: { "x-auth-kit-client-ip": ip, "x-forwarded-for": ip } },
      );
    expect((await send("1.1.1.1")).status).toBe(200);
    expect((await send("2.2.2.2")).status).toBe(429);
  });
});

describe("routing", () => {
  test("unknown path is a JSON 404", async () => {
    const h = createHarness();
    const res = await h.client.get("/nope");
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ code: "NOT_FOUND" });
  });

  test("console transport prints the code instead of calling the hook", async () => {
    const h = createHarness({ env: { EMAIL_TRANSPORT: "console" } });
    const email = uniqueEmail("con");
    const res = await h.client.post("/api/auth/email-otp/send-verification-otp", {
      email,
      type: "sign-in",
    });
    expect(res.status).toBe(200);
    expect(await h.backend.emails(email)).toHaveLength(0);
    expect(h.logger.lines.some((l) => l.includes("[auth-kit email]") && l.includes(email))).toBe(
      true,
    );
  });
});

describe("native link code expiry", () => {
  test("a link code older than 3 minutes is refused", async () => {
    const { setSystemTime } = await import("bun:test");
    const h = createHarness();
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("exp"));
    const res = await h.client.post(
      "/api/auth-kit/native/link-intent",
      {
        provider: "google",
        redirect: "authkit-test://auth/callback",
        codeChallenge: pkce().challenge,
      },
      { bearer: s.token },
    );
    const u = new URL(((await res.json()) as { url: string }).url);
    try {
      setSystemTime(new Date(Date.now() + 181_000));
      const open = await h.client.get(`${u.pathname}${u.search}`);
      expect(new URL(open.headers.get("location") ?? "").searchParams.get("error")).toBe(
        "invalid_link_code",
      );
    } finally {
      setSystemTime();
    }
  });
});

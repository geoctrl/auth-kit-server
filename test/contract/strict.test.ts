/**
 * Contract tests against the `auth-strict` service: the image in production mode behind a
 * (simulated) proxy that sets X-Forwarded-For, with low limits.
 */
import { describe, expect, test } from "bun:test";
import { VERSION } from "../../src/config.ts";
import {
  AuthClient,
  FakeBackendClient,
  pkce,
  signInWithEmailCode,
  uniqueEmail,
} from "../support/client.ts";

const STRICT = process.env.CONTRACT_STRICT_URL;
const BACKEND = process.env.CONTRACT_BACKEND_URL;
const PROJECT = process.env.CONTRACT_COMPOSE_PROJECT;

/** A fresh "real client" address, so reruns and tests don't share buckets. */
const realIp = () => `203.0.113.${1 + Math.floor(Math.random() * 250)}`;
const spoof = () => `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 255)}.0.1`;

if (!STRICT || !BACKEND) {
  describe.skip("contract (strict image) — set CONTRACT_STRICT_URL", () => {
    test("skipped", () => {});
  });
} else {
  const client = new AuthClient(STRICT, (input, init) => fetch(input, init));
  const backend = new FakeBackendClient(BACKEND, (input, init) => fetch(input, init));

  describe(`contract (strict image at ${STRICT})`, () => {
    test("spoofed leftmost X-Forwarded-For values don't get fresh email-code buckets", async () => {
      const ip = realIp();
      const send = () =>
        client.post(
          "/api/auth/email-otp/send-verification-otp",
          { email: uniqueEmail("xff"), type: "sign-in" },
          { headers: { "x-forwarded-for": `${spoof()}, ${ip}` } },
        );
      const statuses = [];
      for (let i = 0; i < 4; i++) statuses.push((await send()).status);
      expect(statuses).toEqual([200, 200, 429, 429]);
    });

    test("/api/auth-kit/* is rate limited per client IP and route", async () => {
      const ip = realIp();
      const start = () =>
        client.get(
          `/api/auth-kit/native/start?provider=google&redirect=${encodeURIComponent("authkit-dev://auth/callback")}`,
          { headers: { "x-forwarded-for": `${spoof()}, ${ip}` } },
        );
      const statuses = [(await start()).status, (await start()).status];
      const limited = await start();
      expect(statuses).toEqual([302, 302]);
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);

      const ip2 = realIp();
      // Sign in as yet another client: the socket address's bucket is shared with the main stack
      // (same Postgres rate-limit table) and is spent by the main suite.
      const asClient = new AuthClient(STRICT, (input, init) => {
        const headers = new Headers(init?.headers);
        headers.set("x-forwarded-for", realIp());
        return fetch(input, { ...init, headers });
      });
      const s = await signInWithEmailCode(asClient, backend, uniqueEmail("rl"));
      const intent = () =>
        client.post(
          "/api/auth-kit/native/link-intent",
          {
            provider: "google",
            redirect: "authkit-dev://auth/callback",
            codeChallenge: pkce().challenge,
          },
          { bearer: s.token, headers: { "x-forwarded-for": ip2 } },
        );
      expect([(await intent()).status, (await intent()).status, (await intent()).status]).toEqual([
        200, 200, 429,
      ]);
    });

    test("only the switched-on methods exist: passkeys are off here", async () => {
      const cfg = await client.get("/api/auth-kit/config");
      expect(await cfg.json()).toEqual({
        methods: ["email-password", "email-otp", "magic-link", "google"],
        version: VERSION,
      });
      const passkey = await client.get("/api/auth/passkey/generate-authenticate-options", {
        headers: { "x-forwarded-for": realIp() },
      });
      expect(passkey.status).toBe(404);
    });

    test("MAGIC_LINK_URL: the email opens the app page; it verifies over fetch, once", async () => {
      const headers = { "x-forwarded-for": realIp() };
      const email = uniqueEmail("mlpage");
      const sent = await client.post("/api/auth/sign-in/magic-link", { email }, { headers });
      expect(sent.status).toBe(200);
      const [mail] = await backend.emails(email);
      expect(mail?.type).toBe("magic-link");
      const url = new URL(String(mail?.data.url));
      expect(`${url.origin}${url.pathname}`).toBe("https://localhost/auth/magic-link");
      expect([...url.searchParams.keys()]).toEqual(["token"]);

      const verify = () =>
        client.get(`/api/auth/magic-link/verify?token=${url.searchParams.get("token")}`, {
          headers,
        });
      const res = await verify();
      expect(res.status).toBe(200);
      const bearer = String(res.headers.get("set-auth-token"));
      const session = await client.get("/api/auth/get-session", { bearer, headers });
      expect(((await session.json()) as { user: { email: string } }).user.email).toBe(email);
      const again = await verify();
      expect(again.status).toBe(400);
      expect(await again.json()).toMatchObject({ code: "INVALID_TOKEN" });
    });

    test("password with app pages: verify and reset links open VERIFY_EMAIL_URL / RESET_PASSWORD_URL", async () => {
      const headers = { "x-forwarded-for": realIp() };
      const email = uniqueEmail("pwpage");
      const up = await client.post(
        "/api/auth/sign-up/email",
        { email, password: "correct horse battery", name: "Pat" },
        { headers },
      );
      expect(up.status).toBe(200);
      const mailOf = async (type: string) => {
        for (let i = 0; i < 30; i++) {
          const m = (await backend.emails(email)).find((e) => e.type === type);
          if (m) return new URL(String(m.data.url));
          await new Promise((r) => setTimeout(r, 100));
        }
        throw new Error(`no ${type} email`);
      };
      const verify = await mailOf("verify-email");
      expect(`${verify.origin}${verify.pathname}`).toBe("https://localhost/auth/verify-email");
      const verified = await client.get(
        `/api/auth/verify-email?token=${verify.searchParams.get("token")}`,
        { headers },
      );
      expect(verified.status).toBe(200);

      const req = await client.post("/api/auth/request-password-reset", { email }, { headers });
      expect(req.status).toBe(200);
      const reset = await mailOf("reset-password");
      expect(`${reset.origin}${reset.pathname}`).toBe("https://localhost/auth/reset-password");
      const done = await client.post(
        "/api/auth/reset-password",
        { token: reset.searchParams.get("token"), newPassword: "a brand new password" },
        { headers },
      );
      expect(done.status).toBe(200);
      const signIn = await client.post(
        "/api/auth/sign-in/email",
        { email, password: "a brand new password" },
        { headers },
      );
      expect(signIn.status).toBe(200);
      expect(signIn.headers.get("set-auth-token")).toBeTruthy();
    });

    test("magic-link sends share the email-code budget per client IP", async () => {
      const headers = { "x-forwarded-for": `${spoof()}, ${realIp()}` };
      const send = () =>
        client.post("/api/auth/sign-in/magic-link", { email: uniqueEmail("mlrl") }, { headers });
      expect([(await send()).status, (await send()).status, (await send()).status]).toEqual([
        200, 200, 429,
      ]);
    });

    test.if(Boolean(PROJECT))(
      "production start-up warns about custom-scheme redirects",
      async () => {
        const proc = Bun.spawn(
          ["docker", "compose", "-p", PROJECT ?? "", "--profile", "strict", "logs", "auth-strict"],
          {
            stdout: "pipe",
            stderr: "pipe",
          },
        );
        const out =
          (await new Response(proc.stdout).text()) + (await new Response(proc.stderr).text());
        expect(out).toContain(
          "NATIVE_REDIRECT_URLS has non-https entries (authkit-dev://auth/callback)",
        );
        expect(out).not.toContain("https://localhost/native/callback)");
        expect(out).toContain(
          '"msg":"sign-in methods","enabled":["email-password","email-otp","magic-link","google"]',
        );
      },
    );
  });
}

/**
 * The contract suite. Runs twice: in-process against the app (unit run, memory DB)
 * and over HTTP against the built image + Postgres + fake-backend (contract run).
 */
import { beforeEach, describe, expect, test } from "bun:test";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import claimsSchema from "../../contract/claims.schema.json";
import hooksSchema from "../../contract/hooks.schema.json";
import { VERSION } from "../../src/config.ts";
import {
  type AuthClient,
  cookiesFrom,
  type FakeBackendClient,
  pkce,
  signInWithEmailCode,
  uniqueEmail,
  waitFor,
} from "./client.ts";
import { SoftAuthenticator } from "./webauthn.ts";

export interface SuiteTarget {
  client: AuthClient;
  backend: FakeBackendClient;
  /** BETTER_AUTH_URL of the target. */
  baseUrl: string;
  issuer: string;
  audience: string;
  rpId: string;
  trustedOrigin: string;
  nativeRedirect: string;
  androidOrigin: string;
  /** Adds a provider account row for the user (stands in for a verified social link). */
  insertAccount: (userId: string, providerId: string, accountId: string) => Promise<void>;
}

const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
const validateClaims = ajv.compile(claimsSchema);
ajv.addSchema(hooksSchema);
const hookDef = (name: string) => {
  const v = ajv.getSchema(`${hooksSchema.$id}#/$defs/${name}`);
  if (!v) throw new Error(`no schema ${name}`);
  return v;
};

export function contractSuite(label: string, getTarget: () => SuiteTarget) {
  describe(label, () => {
    let t: SuiteTarget;
    beforeEach(async () => {
      t = getTarget();
      await t.backend.reset();
    });

    test("GET /health", async () => {
      const res = await t.client.get("/health");
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, version: VERSION });
    });

    test("OpenAPI document is served", async () => {
      const res = await t.client.get("/api/auth/open-api/generate-schema");
      expect(res.status).toBe(200);
      const doc = (await res.json()) as { openapi: string; paths: Record<string, unknown> };
      expect(doc.openapi).toMatch(/^3\./);
      expect(Object.keys(doc.paths)).toContain("/sign-in/email-otp");
    });

    describe("email code sign-in", () => {
      test("end to end through fake-backend, with bearer session", async () => {
        const email = uniqueEmail("otp");
        const s = await signInWithEmailCode(t.client, t.backend, email);
        expect(s.user.email).toBe(email);
        expect(s.user.emailVerified).toBe(true);

        const [sent] = await t.backend.emails(email);
        expect(
          hookDef("sendEmailRequest")({ type: sent?.type, to: sent?.to, data: sent?.data }),
        ).toBe(true);
        expect(sent?.data.expiresInMinutes).toBe(10);

        const session = await t.client.get("/api/auth/get-session", { bearer: s.token });
        expect(session.status).toBe(200);
        const body = (await session.json()) as { user: { id: string } };
        expect(body.user.id).toBe(s.user.id);
      });

      test("sign-up gate is asked with {email, provider:'email-otp'}", async () => {
        const email = uniqueEmail("gate");
        await signInWithEmailCode(t.client, t.backend, email);
        const checks = await t.backend.signUpChecks();
        const mine = checks.filter((c) => c.email === email);
        expect(mine).toEqual([{ email, provider: "email-otp" }]);
        expect(hookDef("canSignUpRequest")(mine[0])).toBe(true);
      });

      test("gate deny: 403 SIGN_UP_NOT_ALLOWED with the backend's message", async () => {
        await t.backend.deny(true, "We're invite-only for now.");
        const email = uniqueEmail("denied");
        await t.client.post("/api/auth/email-otp/send-verification-otp", {
          email,
          type: "sign-in",
        });
        const [mail] = await t.backend.emails(email);
        const res = await t.client.post("/api/auth/sign-in/email-otp", {
          email,
          otp: String(mail?.data.code),
        });
        expect(res.status).toBe(403);
        expect(await res.json()).toMatchObject({
          code: "SIGN_UP_NOT_ALLOWED",
          message: "We're invite-only for now.",
        });
      });

      test("user-created hook fires once with the contract body", async () => {
        const email = uniqueEmail("created");
        const s = await signInWithEmailCode(t.client, t.backend, email);
        const users = await waitFor(async () => {
          const u = await t.backend.usersCreated(email);
          return u.length ? u : undefined;
        });
        expect(users).toHaveLength(1);
        expect(hookDef("userCreatedRequest")(users[0])).toBe(true);
        expect(users[0]).toMatchObject({ id: s.user.id, email, emailVerified: true });
        // Signing in again doesn't fire it again.
        await signInWithEmailCode(t.client, t.backend, email);
        await new Promise((r) => setTimeout(r, 100));
        expect(await t.backend.usersCreated(email)).toHaveLength(1);
      });

      test("send-email failure: 502 EMAIL_SEND_FAILED", async () => {
        await t.backend.failEmail(true);
        const res = await t.client.post("/api/auth/email-otp/send-verification-otp", {
          email: uniqueEmail("fail"),
          type: "sign-in",
        });
        expect(res.status).toBe(502);
        expect(await res.json()).toMatchObject({ code: "EMAIL_SEND_FAILED" });
      });

      test("only sign-in codes are offered", async () => {
        const res = await t.client.post("/api/auth/email-otp/send-verification-otp", {
          email: uniqueEmail("type"),
          type: "forget-password",
        });
        expect(res.status).toBe(400);
        expect(await res.json()).toMatchObject({ code: "UNSUPPORTED_OTP_TYPE" });
      });

      test("wrong code is rejected", async () => {
        const email = uniqueEmail("wrong");
        await t.client.post("/api/auth/email-otp/send-verification-otp", {
          email,
          type: "sign-in",
        });
        const [mail] = await t.backend.emails(email);
        const wrong = String(mail?.data.code) === "000000" ? "111111" : "000000";
        const res = await t.client.post("/api/auth/sign-in/email-otp", { email, otp: wrong });
        expect(res.status).toBe(400);
      });
    });

    describe("JWT for the backend", () => {
      test("/token is ES256, verifies against /jwks and matches the claims schema", async () => {
        const email = uniqueEmail("jwt");
        const s = await signInWithEmailCode(t.client, t.backend, email);
        const res = await t.client.get("/api/auth/token", { bearer: s.token });
        expect(res.status).toBe(200);
        const { token } = (await res.json()) as { token: string };

        const header = decodeProtectedHeader(token);
        expect(header.alg).toBe("ES256");
        expect(header.kid).toBeString();

        const jwks = await (await t.client.get("/api/auth/jwks")).json();
        const { payload } = await jwtVerify(token, createLocalJWKSet(jwks as never), {
          issuer: t.issuer,
          audience: t.audience,
          algorithms: ["ES256"],
        });
        const ok = validateClaims(payload);
        expect(validateClaims.errors ?? []).toEqual([]);
        expect(ok).toBe(true);
        expect(payload.sub).toBe(s.user.id);
        expect(payload.email).toBe(email);
        expect(payload.email_verified).toBe(true);
        expect((payload.exp ?? 0) - (payload.iat ?? 0)).toBe(900);
      });

      test("/token works with the session cookie too", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("jwtc"));
        const res = await t.client.get("/api/auth/token", { cookie: s.cookie });
        expect(res.status).toBe(200);
      });

      test("/token without a session is 401", async () => {
        expect((await t.client.get("/api/auth/token")).status).toBe(401);
      });
    });

    describe("passkeys (native style: bearer + echoed challenge cookie + Origin)", () => {
      async function registerAndSignIn(clientDataOrigin: string) {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("pk"));
        const authn = new SoftAuthenticator(t.rpId);

        const opts = await t.client.get("/api/auth/passkey/generate-register-options", {
          bearer: s.token,
        });
        expect(opts.status).toBe(200);
        const challengeCookie = cookiesFrom(opts, (n) => n.includes("passkey"));
        expect(challengeCookie).not.toBe("");
        const reg = await t.client.post(
          "/api/auth/passkey/verify-registration",
          { response: authn.register(await opts.json(), clientDataOrigin), name: "test device" },
          { bearer: s.token, cookie: challengeCookie, origin: t.baseUrl },
        );
        expect(reg.status).toBe(200);

        const aOpts = await t.client.get("/api/auth/passkey/generate-authenticate-options");
        expect(aOpts.status).toBe(200);
        const aCookie = cookiesFrom(aOpts, (n) => n.includes("passkey"));
        const auth = await t.client.post(
          "/api/auth/passkey/verify-authentication",
          { response: authn.authenticate(await aOpts.json(), clientDataOrigin) },
          { cookie: aCookie, origin: t.baseUrl },
        );
        expect(auth.status).toBe(200);
        const token = auth.headers.get("set-auth-token");
        expect(token).toBeString();
        const session = await t.client.get("/api/auth/get-session", { bearer: token ?? "" });
        const body = (await session.json()) as { user: { id: string } };
        expect(body.user.id).toBe(s.user.id);
      }

      test("iOS-style origin https://<rpID>", () => registerAndSignIn(`https://${t.rpId}`));
      test("Android apk-key-hash origin", () => registerAndSignIn(t.androidOrigin));

      test("Origin header in TRUSTED_ORIGINS also works", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("pko"));
        const authn = new SoftAuthenticator(t.rpId);
        const opts = await t.client.get("/api/auth/passkey/generate-register-options", {
          bearer: s.token,
        });
        const reg = await t.client.post(
          "/api/auth/passkey/verify-registration",
          { response: authn.register(await opts.json(), `https://${t.rpId}`) },
          {
            bearer: s.token,
            cookie: cookiesFrom(opts, (n) => n.includes("passkey")),
            origin: t.trustedOrigin,
          },
        );
        expect(reg.status).toBe(200);
      });

      test("echoed cookie without an Origin header is refused", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("pkn"));
        const authn = new SoftAuthenticator(t.rpId);
        const opts = await t.client.get("/api/auth/passkey/generate-register-options", {
          bearer: s.token,
        });
        const reg = await t.client.post(
          "/api/auth/passkey/verify-registration",
          { response: authn.register(await opts.json(), `https://${t.rpId}`) },
          { bearer: s.token, cookie: cookiesFrom(opts, (n) => n.includes("passkey")) },
        );
        expect(reg.status).toBe(403);
      });

      test("clientDataJSON origin not in PASSKEY_ORIGINS is refused", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("pkx"));
        const authn = new SoftAuthenticator(t.rpId);
        const opts = await t.client.get("/api/auth/passkey/generate-register-options", {
          bearer: s.token,
        });
        const reg = await t.client.post(
          "/api/auth/passkey/verify-registration",
          { response: authn.register(await opts.json(), "https://evil.example") },
          {
            bearer: s.token,
            cookie: cookiesFrom(opts, (n) => n.includes("passkey")),
            origin: t.baseUrl,
          },
        );
        expect(reg.status).toBeGreaterThanOrEqual(400);
      });
    });

    describe("native redirect handoff (one-time token)", () => {
      test("callback mints a one-time token for the allow-listed app link; verify gives a session once", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("ott"));
        const res = await t.client.get(
          `/api/auth-kit/native/callback?redirect=${encodeURIComponent(t.nativeRedirect)}`,
          { cookie: s.cookie },
        );
        expect(res.status).toBe(302);
        const loc = new URL(res.headers.get("location") ?? "");
        expect(`${loc.protocol}//${loc.host}${loc.pathname}`).toBe(t.nativeRedirect);
        const ott = loc.searchParams.get("token");
        expect(ott).toBeString();
        expect(res.headers.get("location")).not.toContain(s.token.split(".")[0] ?? "x");

        const verify = await t.client.post("/api/auth/one-time-token/verify", { token: ott });
        expect(verify.status).toBe(200);
        const token = verify.headers.get("set-auth-token");
        expect(token).toBeString();
        const me = await t.client.get("/api/auth/get-session", { bearer: token ?? "" });
        expect(((await me.json()) as { user: { id: string } }).user.id).toBe(s.user.id);

        const again = await t.client.post("/api/auth/one-time-token/verify", { token: ott });
        expect(again.status).toBe(400);
      });

      test("callback without a session redirects with error", async () => {
        const res = await t.client.get(
          `/api/auth-kit/native/callback?redirect=${encodeURIComponent(t.nativeRedirect)}`,
        );
        expect(res.status).toBe(302);
        expect(new URL(res.headers.get("location") ?? "").searchParams.get("error")).toBe(
          "no_session",
        );
      });

      test("redirect not on the allow-list is refused", async () => {
        for (const path of ["callback", "start"]) {
          const res = await t.client.get(
            `/api/auth-kit/native/${path}?provider=google&redirect=${encodeURIComponent("https://evil.example/cb")}`,
          );
          expect(res.status).toBe(400);
          expect(await res.json()).toMatchObject({ code: "INVALID_REDIRECT" });
        }
      });

      test("start sends the browser to the provider with a state cookie", async () => {
        const res = await t.client.get(
          `/api/auth-kit/native/start?provider=google&redirect=${encodeURIComponent(t.nativeRedirect)}`,
        );
        expect(res.status).toBe(302);
        const loc = new URL(res.headers.get("location") ?? "");
        expect(loc.host).toBe("accounts.google.com");
        expect(loc.searchParams.get("redirect_uri")).toBe(`${t.baseUrl}/api/auth/callback/google`);
        expect(res.headers.getSetCookie().length).toBeGreaterThan(0);
      });
    });

    describe("linked sign-ins", () => {
      test("unlinking the only provider is allowed; email-code sign-in still works", async () => {
        const email = uniqueEmail("unlink");
        const s = await signInWithEmailCode(t.client, t.backend, email);
        await t.insertAccount(s.user.id, "google", `google-${s.user.id}`);
        const listed = (await (
          await t.client.get("/api/auth/list-accounts", { bearer: s.token })
        ).json()) as {
          id: string;
          providerId: string;
        }[];
        expect(listed.map((a) => a.providerId)).toEqual(["google"]);

        const res = await t.client.post(
          "/api/auth/unlink-account",
          { accountId: listed[0]?.id },
          { bearer: s.token },
        );
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({ status: true });
        const after = (await (
          await t.client.get("/api/auth/list-accounts", { bearer: s.token })
        ).json()) as unknown[];
        expect(after).toEqual([]);

        const again = await signInWithEmailCode(t.client, t.backend, email);
        expect(again.user.id).toBe(s.user.id);
      });
    });

    describe("native linking through a redirect provider", () => {
      const intent = (body: unknown, bearer?: string, headers?: Record<string, string>) =>
        t.client.post("/api/auth-kit/native/link-intent", body, { bearer, headers });
      const linkPath = (url: string) => {
        const u = new URL(url);
        return `${u.pathname}${u.search}`;
      };

      test("link-intent validates session, redirect, provider and codeChallenge", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("li"));
        const ok = {
          provider: "google",
          redirect: t.nativeRedirect,
          codeChallenge: pkce().challenge,
        };
        expect((await intent(ok)).status).toBe(401);
        const bad = await intent({ ...ok, redirect: "https://evil.example/cb" }, s.token);
        expect(bad.status).toBe(400);
        expect(await bad.json()).toMatchObject({ code: "INVALID_REDIRECT" });
        const prov = await intent({ ...ok, provider: "github" }, s.token);
        expect(await prov.json()).toMatchObject({ code: "PROVIDER_NOT_FOUND" });
        for (const codeChallenge of [undefined, "short", "x".repeat(44)]) {
          const r = await intent({ ...ok, codeChallenge }, s.token);
          expect(r.status).toBe(400);
          expect(await r.json()).toMatchObject({ code: "INVALID_CODE_CHALLENGE" });
        }
        expect((await intent(ok, s.token)).status).toBe(200);
      });

      test("the link URL starts linkSocial at the provider, carries no credentials, works once", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("lu"));
        const res = await intent(
          { provider: "google", redirect: t.nativeRedirect, codeChallenge: pkce().challenge },
          s.token,
        );
        expect(res.status).toBe(200);
        const { url, expiresIn } = (await res.json()) as { url: string; expiresIn: number };
        expect(expiresIn).toBe(180);
        const u = new URL(url);
        expect(u.origin).toBe(new URL(t.baseUrl).origin);
        expect(u.pathname).toBe("/api/auth-kit/native/link");
        const rawToken = s.token.split(".")[0] ?? "";
        expect(url).not.toContain(rawToken);

        // Opened in the browser: no cookies, no bearer.
        const open = await t.client.get(linkPath(url));
        expect(open.status).toBe(302);
        const loc = open.headers.get("location") ?? "";
        const provider = new URL(loc);
        expect(provider.host).toBe("accounts.google.com");
        expect(provider.searchParams.get("redirect_uri")).toBe(
          `${t.baseUrl}/api/auth/callback/google`,
        );
        expect(provider.searchParams.get("state")).toBeString();
        expect(loc).not.toContain(rawToken);
        const cookies = open.headers.getSetCookie();
        expect(cookies.some((c) => /session_token|session_data/.test(c.split("=")[0] ?? ""))).toBe(
          false,
        );
        expect(cookies.join(";")).not.toContain(rawToken);
        const flow = cookies.find((c) => c.startsWith("auth-kit-link-flow="));
        expect(flow).toMatch(/Path=\/api\/auth-kit\/native\/link;/);
        expect(flow).toMatch(/HttpOnly/);

        const again = await t.client.get(linkPath(url));
        expect(again.status).toBe(302);
        expect(new URL(again.headers.get("location") ?? "").searchParams.get("error")).toBe(
          "invalid_link_code",
        );
      });

      test("a bad code with a non-allow-listed redirect is a plain 400", async () => {
        const res = await t.client.get(
          `/api/auth-kit/native/link?code=nope&redirect=${encodeURIComponent("https://evil.example/cb")}`,
        );
        expect(res.status).toBe(400);
        expect(res.headers.get("location")).toBeNull();
      });

      test("signed out between intent and open: error=session_expired", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("lo"));
        const res = await intent(
          { provider: "google", redirect: t.nativeRedirect, codeChallenge: pkce().challenge },
          s.token,
        );
        const { url } = (await res.json()) as { url: string };
        expect((await t.client.post("/api/auth/sign-out", {}, { bearer: s.token })).status).toBe(
          200,
        );
        const open = await t.client.get(linkPath(url));
        expect(new URL(open.headers.get("location") ?? "").searchParams.get("error")).toBe(
          "session_expired",
        );
      });

      test("link callback without a pending link ends with result or error, nothing else", async () => {
        const cb = (q: string, cookie?: string) =>
          t.client.get(`/api/auth-kit/native/link/callback?${q}`, { cookie });
        const r = encodeURIComponent(t.nativeRedirect);
        const ok = new URL((await cb(`redirect=${r}`)).headers.get("location") ?? "");
        expect(`${ok.protocol}//${ok.host}${ok.pathname}`).toBe(t.nativeRedirect);
        expect([...ok.searchParams.keys()]).toEqual(["result"]);
        expect(ok.searchParams.get("result")).toBe("linked");
        const err = new URL(
          (await cb(`redirect=${r}&error=unable_to_link_account`)).headers.get("location") ?? "",
        );
        expect([...err.searchParams.keys()]).toEqual(["error"]);
        // A made-up flow cookie mints nothing.
        const fake = await cb(
          `redirect=${r}&error=unable_to_link_account`,
          "auth-kit-link-flow=made-up",
        );
        const fakeLoc = new URL(fake.headers.get("location") ?? "");
        expect(fakeLoc.searchParams.get("ticket")).toBeNull();
        expect((await cb(`redirect=${encodeURIComponent("https://evil.example/")}`)).status).toBe(
          400,
        );
      });

      test("link-confirm needs a session and a valid ticket", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("lc"));
        const confirm = (body: unknown, bearer?: string) =>
          t.client.post("/api/auth-kit/native/link-confirm", body, { bearer });
        expect((await confirm({ ticket: "x", codeVerifier: pkce().verifier })).status).toBe(401);
        expect((await confirm({}, s.token)).status).toBe(400);
        const bad = await confirm({ ticket: "made-up", codeVerifier: pkce().verifier }, s.token);
        expect(bad.status).toBe(400);
        expect(await bad.json()).toMatchObject({ code: "INVALID_TICKET" });
      });
    });

    describe("request guards on /api/auth-kit POST routes", () => {
      const routes = [
        "/api/auth-kit/native/link-intent",
        "/api/auth-kit/native/link-confirm",
        "/api/auth-kit/apple/authorization-code",
      ];

      test("Content-Type must be application/json", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("ct"));
        for (const path of routes) {
          for (const type of ["text/plain", "application/x-www-form-urlencoded", ""]) {
            const res = await t.client.raw(path, {
              method: "POST",
              headers: {
                authorization: `Bearer ${s.token}`,
                ...(type ? { "content-type": type } : {}),
              },
              body: "{}",
            });
            expect(res.status).toBe(415);
            expect(await res.json()).toMatchObject({ code: "UNSUPPORTED_MEDIA_TYPE" });
          }
        }
      });

      test("an untrusted Origin is refused; trusted or absent is fine", async () => {
        const s = await signInWithEmailCode(t.client, t.backend, uniqueEmail("og"));
        const body = {
          provider: "google",
          redirect: t.nativeRedirect,
          codeChallenge: pkce().challenge,
        };
        for (const path of routes) {
          const res = await t.client.post(path, body, {
            bearer: s.token,
            origin: "https://evil.example",
          });
          expect(res.status).toBe(403);
          expect(await res.json()).toMatchObject({ code: "INVALID_ORIGIN" });
        }
        const intentPath = routes[0] ?? "";
        expect(
          (await t.client.post(intentPath, body, { bearer: s.token, origin: t.trustedOrigin }))
            .status,
        ).toBe(200);
        expect(
          (await t.client.post(intentPath, body, { bearer: s.token, origin: t.baseUrl })).status,
        ).toBe(200);
        expect((await t.client.post(intentPath, body, { bearer: s.token })).status).toBe(200);
      });
    });

    describe("account deletion", () => {
      test("POST /delete-user with a fresh bearer session deletes the user", async () => {
        const email = uniqueEmail("del");
        const s = await signInWithEmailCode(t.client, t.backend, email);
        const res = await t.client.post("/api/auth/delete-user", {}, { bearer: s.token });
        expect(res.status).toBe(200);
        // Our config deletes at once (no email) when the session is under 1 day old.
        expect(await res.json()).toEqual({ success: true, message: "User deleted" });
        expect((await t.backend.emails(email)).filter((e) => e.type === "delete-account")).toEqual(
          [],
        );
        const after = await t.client.get("/api/auth/get-session", { bearer: s.token });
        expect(await after.json()).toBeNull();
        // Signing in again is a new user.
        const again = await signInWithEmailCode(t.client, t.backend, email);
        expect(again.user.id).not.toBe(s.user.id);
      });
    });

    describe("CORS and cookies (web)", () => {
      test("preflight from a trusted origin", async () => {
        const res = await t.client.raw("/api/auth/get-session", {
          method: "OPTIONS",
          headers: {
            origin: t.trustedOrigin,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
          },
        });
        expect(res.status).toBe(204);
        expect(res.headers.get("access-control-allow-origin")).toBe(t.trustedOrigin);
        expect(res.headers.get("access-control-allow-credentials")).toBe("true");
        expect(res.headers.get("access-control-allow-methods")).toBe("GET, POST, OPTIONS");
        expect(res.headers.get("access-control-allow-headers")).toBe("Content-Type, Authorization");
        expect(res.headers.get("vary")).toContain("Origin");
      });

      test("responses to a trusted origin carry CORS headers and expose the token headers", async () => {
        for (const path of ["/api/auth/get-session", "/api/auth-kit/native/callback"]) {
          const res = await t.client.get(path, { origin: t.trustedOrigin });
          expect(res.headers.get("access-control-allow-origin")).toBe(t.trustedOrigin);
          expect(res.headers.get("access-control-allow-credentials")).toBe("true");
          expect(res.headers.get("vary")).toContain("Origin");
          const exposed = res.headers.get("access-control-expose-headers") ?? "";
          expect(exposed).toContain("set-auth-token");
          expect(exposed).toContain("set-auth-jwt");
        }
      });

      test("untrusted origins get no CORS headers", async () => {
        const pre = await t.client.raw("/api/auth/get-session", {
          method: "OPTIONS",
          headers: { origin: "https://evil.example", "access-control-request-method": "POST" },
        });
        expect(pre.headers.get("access-control-allow-origin")).toBeNull();
        const res = await t.client.get("/api/auth/get-session", { origin: "https://evil.example" });
        expect(res.headers.get("access-control-allow-origin")).toBeNull();
      });

      test("session cookie: HttpOnly, SameSite=Lax, not Secure on http://localhost", async () => {
        const email = uniqueEmail("cookie");
        await t.client.post("/api/auth/email-otp/send-verification-otp", {
          email,
          type: "sign-in",
        });
        const [mail] = await t.backend.emails(email);
        const res = await t.client.post("/api/auth/sign-in/email-otp", {
          email,
          otp: String(mail?.data.code),
        });
        const session = res.headers.getSetCookie().find((c) => c.includes("session_token="));
        expect(session).toBeDefined();
        expect(session).toMatch(/;\s*HttpOnly/i);
        expect(session).toMatch(/;\s*SameSite=Lax/i);
        if (t.baseUrl.startsWith("http://localhost")) expect(session).not.toMatch(/;\s*Secure/i);
      });
    });
  });
}

import { beforeEach, describe, expect, test } from "bun:test";
import { exportPKCS8, exportSPKI, generateKeyPair, importSPKI, jwtVerify } from "jose";
import { AppleClientSecrets, SECRET_LIFETIME_S, SECRET_REFRESH_BEFORE_S } from "../../src/apple.ts";
import type { AppleConfig } from "../../src/config.ts";
import { cookiesFrom, pkce, signInWithEmailCode, uniqueEmail } from "../support/client.ts";
import { createHarness } from "../support/harness.ts";

const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
const PKCS8 = await exportPKCS8(privateKey);
const SPKI = await exportSPKI(publicKey);

const SERVICE_ID = "app.example.web";
const BUNDLE_ID = "app.example.ios";

const appleEnv = {
  APPLE_SERVICE_ID: SERVICE_ID,
  APPLE_BUNDLE_IDS: BUNDLE_ID,
  APPLE_TEAM_ID: "TEAM123",
  APPLE_KEY_ID: "KEY123",
  APPLE_PRIVATE_KEY: PKCS8.replace(/\n/g, "\\n"),
  APPLE_API_BASE: "https://apple.fake",
};

/** An unsigned JWT; signature checks are replaced by the verifyIdToken override in these tests. */
function idToken(claims: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: "RS256", kid: "k" })}.${enc({ iat: now, exp: now + 600, ...claims })}.sig`;
}

interface AppleCall {
  path: string;
  form: URLSearchParams;
}

function setup(opts: { revokeStatus?: number } = {}) {
  const appleCalls: AppleCall[] = [];
  const appleFetch = (async (url: string, init: RequestInit) => {
    const u = new URL(url);
    const form = new URLSearchParams(String(init.body));
    appleCalls.push({ path: u.pathname, form });
    if (u.pathname === "/auth/token") {
      if (form.get("code") === "bad") return new Response("", { status: 400 });
      return Response.json({
        access_token: "apple-access",
        refresh_token: "apple-refresh",
        id_token: idToken({
          sub: form.get("code") === "other" ? "someone-else" : "apple-sub-1",
          aud: BUNDLE_ID,
        }),
      });
    }
    if (u.pathname === "/auth/revoke")
      return new Response("", { status: opts.revokeStatus ?? 200 });
    return new Response("", { status: 404 });
  }) as unknown as typeof fetch;
  const h = createHarness({
    env: appleEnv,
    appleFetch,
    socialOverrides: {
      apple: { verifyIdToken: async () => true },
      google: { verifyIdToken: async () => true },
    },
  });
  return { ...h, appleCalls };
}

async function appleSignIn(
  h: ReturnType<typeof setup>,
  claims: Record<string, unknown>,
  user?: unknown,
) {
  return h.client.post("/api/auth/sign-in/social", {
    provider: "apple",
    idToken: {
      token: idToken({ iss: "https://appleid.apple.com", aud: BUNDLE_ID, ...claims }),
      user,
    },
  });
}

describe("Apple native ID-token sign-in", () => {
  let h: ReturnType<typeof setup>;
  beforeEach(() => {
    h = setup();
  });

  test("saves the name from the first sign-in and keeps it afterwards", async () => {
    const email = uniqueEmail("apple");
    const claims = { sub: "apple-sub-1", email, email_verified: "true" };
    const first = await appleSignIn(h, claims, {
      name: { firstName: "Ada", lastName: "Lovelace" },
    });
    expect(first.status).toBe(200);
    expect(first.headers.get("set-auth-token")).toBeString();
    const body = (await first.json()) as { user: { id: string; name: string } };
    expect(body.user.name).toBe("Ada Lovelace");

    const second = await appleSignIn(h, claims);
    expect(second.status).toBe(200);
    const token = second.headers.get("set-auth-token") ?? "";
    const me = (await (await h.client.get("/api/auth/get-session", { bearer: token })).json()) as {
      user: { id: string; name: string };
    };
    expect(me.user.id).toBe(body.user.id);
    expect(me.user.name).toBe("Ada Lovelace");

    const checks = await h.backend.signUpChecks();
    expect(checks).toEqual([{ email, provider: "apple" }]);
  });

  test("gate deny applies to Apple too", async () => {
    await h.backend.deny(true, "Nope.");
    const res = await appleSignIn(h, { sub: "s2", email: uniqueEmail("ad"), email_verified: true });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "SIGN_UP_NOT_ALLOWED", message: "Nope." });
  });

  test("client secret is signed and installed at startup", async () => {
    const provider = (await h.kit.auth.$context).socialProviders.find((p) => p.id === "apple");
    const opts = provider?.options as { clientSecret: string };
    expect(opts.clientSecret).toBe("pending");
    const r = await h.kit.ready();
    r.stop();
    const secret = opts.clientSecret;
    const { payload, protectedHeader } = await jwtVerify(secret, await importSPKI(SPKI, "ES256"), {
      issuer: "TEAM123",
      audience: "https://appleid.apple.com",
      subject: SERVICE_ID,
    });
    expect(protectedHeader).toMatchObject({ alg: "ES256", kid: "KEY123" });
    expect((payload.exp ?? 0) - (payload.iat ?? 0)).toBe(SECRET_LIFETIME_S);
  });
});

describe("Apple token revoke on account deletion", () => {
  test("authorization code -> refresh token -> revoked on delete", async () => {
    const h = setup();
    const email = uniqueEmail("rev");
    const res = await appleSignIn(h, { sub: "apple-sub-1", email, email_verified: true });
    const token = res.headers.get("set-auth-token") ?? "";

    const code = await h.client.post(
      "/api/auth-kit/apple/authorization-code",
      { code: "good" },
      { bearer: token },
    );
    expect(code.status).toBe(200);
    const exchange = h.appleCalls.find((c) => c.path === "/auth/token");
    expect(exchange?.form.get("client_id")).toBe(BUNDLE_ID);
    expect(exchange?.form.get("grant_type")).toBe("authorization_code");

    const del = await h.client.post("/api/auth/delete-user", {}, { bearer: token });
    expect(del.status).toBe(200);
    const revoke = h.appleCalls.find((c) => c.path === "/auth/revoke");
    expect(revoke?.form.get("token")).toBe("apple-refresh");
    expect(revoke?.form.get("token_type_hint")).toBe("refresh_token");
    expect(revoke?.form.get("client_id")).toBe(BUNDLE_ID);
    const { payload } = await jwtVerify(
      revoke?.form.get("client_secret") ?? "",
      await importSPKI(SPKI, "ES256"),
    );
    expect(payload.sub).toBe(BUNDLE_ID);
  });

  test("revoke failure doesn't block deletion", async () => {
    const h = setup({ revokeStatus: 500 });
    const res = await appleSignIn(h, {
      sub: "apple-sub-1",
      email: uniqueEmail("rf"),
      email_verified: true,
    });
    const token = res.headers.get("set-auth-token") ?? "";
    await h.client.post(
      "/api/auth-kit/apple/authorization-code",
      { code: "good" },
      { bearer: token },
    );
    const del = await h.client.post("/api/auth/delete-user", {}, { bearer: token });
    expect(del.status).toBe(200);
    expect(h.logger.lines.some((l) => l.includes("apple revoke failed"))).toBe(true);
  });

  test("no token on file: deletion still works, warning logged", async () => {
    const h = setup();
    const res = await appleSignIn(h, {
      sub: "apple-sub-9",
      email: uniqueEmail("nt"),
      email_verified: true,
    });
    const del = await h.client.post(
      "/api/auth/delete-user",
      {},
      { bearer: res.headers.get("set-auth-token") ?? "" },
    );
    expect(del.status).toBe(200);
    expect(h.appleCalls.filter((c) => c.path === "/auth/revoke")).toHaveLength(0);
    expect(h.logger.lines.some((l) => l.includes("no token to revoke"))).toBe(true);
  });

  test("authorization-code endpoint validation", async () => {
    const h = setup();
    const res = await appleSignIn(h, {
      sub: "apple-sub-1",
      email: uniqueEmail("v"),
      email_verified: true,
    });
    const token = res.headers.get("set-auth-token") ?? "";
    const post = (body: unknown, bearer?: string) =>
      h.client.post("/api/auth-kit/apple/authorization-code", body, { bearer });
    expect((await post({ code: "good" })).status).toBe(401);
    expect((await post({}, token)).status).toBe(400);
    expect((await post({ code: "good", clientId: "not.ours" }, token)).status).toBe(400);
    expect(await (await post({ code: "bad" }, token)).json()).toMatchObject({
      code: "INVALID_CODE",
    });
    expect(await (await post({ code: "other" }, token)).json()).toMatchObject({
      code: "ACCOUNT_MISMATCH",
    });

    const otp = await signInWithEmailCode(h.client, h.backend, uniqueEmail("noapple"));
    expect(await (await post({ code: "good" }, otp.token)).json()).toMatchObject({
      code: "ACCOUNT_NOT_FOUND",
    });
  });

  test("404 when Apple isn't configured", async () => {
    const h = createHarness();
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("na"));
    const res = await h.client.post(
      "/api/auth-kit/apple/authorization-code",
      { code: "x" },
      { bearer: s.token },
    );
    expect(res.status).toBe(404);
  });
});

describe("Google ID-token sign-in and account linking", () => {
  async function googleSignIn(h: ReturnType<typeof setup>, claims: Record<string, unknown>) {
    return h.client.post("/api/auth/sign-in/social", {
      provider: "google",
      idToken: {
        token: idToken({
          iss: "https://accounts.google.com",
          aud: "ios.apps.googleusercontent.com",
          ...claims,
        }),
      },
    });
  }

  test("new Google user; gate sees provider 'google'", async () => {
    const h = setup();
    const email = uniqueEmail("g");
    const res = await googleSignIn(h, { sub: "g-1", email, email_verified: true, name: "Grace" });
    expect(res.status).toBe(200);
    expect(await h.backend.signUpChecks()).toEqual([{ email, provider: "google" }]);
  });

  test("an unverified password account is not linked by a Google sign-in", async () => {
    const h = setup();
    const email = uniqueEmail("pwlink");
    const up = await h.client.post("/api/auth/sign-up/email", {
      email,
      password: "attacker password",
      name: "Mallory",
    });
    expect(up.status).toBe(200);
    const res = await googleSignIn(h, { sub: "g-pw", email, email_verified: true });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ code: "OAUTH_LINK_ERROR" });
    const ctx = await h.kit.auth.$context;
    const user = await ctx.internalAdapter.findUserByEmail(email, { includeAccounts: true });
    expect(user?.accounts.map((a) => a.providerId)).toEqual(["credential"]);
  });

  test("links to an existing user when Google says the email is verified", async () => {
    const h = setup();
    const email = uniqueEmail("link");
    const otp = await signInWithEmailCode(h.client, h.backend, email);
    const res = await googleSignIn(h, { sub: "g-2", email, email_verified: true });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { user: { id: string } };
    expect(body.user.id).toBe(otp.user.id);
    const accounts = (await (
      await h.client.get("/api/auth/list-accounts", { bearer: otp.token })
    ).json()) as {
      providerId: string;
    }[];
    expect(accounts.some((a) => a.providerId === "google")).toBe(true);
  });

  test("a linked Google account can be unlinked even when it's the only one", async () => {
    const h = setup();
    const email = uniqueEmail("unlinkg");
    const otp = await signInWithEmailCode(h.client, h.backend, email);
    expect((await googleSignIn(h, { sub: "g-u", email, email_verified: true })).status).toBe(200);
    const listed = (await (
      await h.client.get("/api/auth/list-accounts", { bearer: otp.token })
    ).json()) as { id: string; providerId: string }[];
    const google = listed.find((a) => a.providerId === "google");
    const res = await h.client.post(
      "/api/auth/unlink-account",
      { accountId: google?.id },
      { bearer: otp.token },
    );
    expect(res.status).toBe(200);
    const again = await signInWithEmailCode(h.client, h.backend, email);
    expect(again.user.id).toBe(otp.user.id);
  });

  test("does not link when the provider's email is unverified", async () => {
    const h = setup();
    const email = uniqueEmail("nolink");
    const otp = await signInWithEmailCode(h.client, h.backend, email);
    const res = await googleSignIn(h, { sub: "g-3", email, email_verified: false });
    expect(res.status).toBeGreaterThanOrEqual(400);
    const accounts = (await (
      await h.client.get("/api/auth/list-accounts", { bearer: otp.token })
    ).json()) as {
      providerId: string;
    }[];
    expect(accounts.some((a) => a.providerId === "google")).toBe(false);
  });
});

describe("AppleClientSecrets rotation", () => {
  const cfg: AppleConfig = {
    serviceId: SERVICE_ID,
    bundleIds: [BUNDLE_ID],
    teamId: "T",
    keyId: "K",
    privateKey: PKCS8,
    apiBase: "https://apple.fake",
  };

  test("reuses the secret until the refresh window, then re-signs", async () => {
    let now = 1_800_000_000;
    const s = new AppleClientSecrets(cfg, () => now);
    const a = await s.get(SERVICE_ID);
    now += 60;
    expect(await s.get(SERVICE_ID)).toBe(a);
    expect(s.refreshIn(SERVICE_ID)).toBe(SECRET_LIFETIME_S - SECRET_REFRESH_BEFORE_S - 60);
    now += SECRET_LIFETIME_S - SECRET_REFRESH_BEFORE_S;
    const b = await s.get(SERVICE_ID);
    expect(b).not.toBe(a);
  });

  test("lifetime stays under Apple's 6-month limit", () => {
    expect(SECRET_LIFETIME_S).toBeLessThanOrEqual(15_777_000);
  });

  test("one secret per client id", async () => {
    const s = new AppleClientSecrets(cfg);
    expect(await s.get(SERVICE_ID)).not.toBe(await s.get(BUNDLE_ID));
  });
});

describe("native linking end to end (Google token endpoint mocked)", () => {
  type Harness = ReturnType<typeof createHarness>;
  const APP = "authkit-test://auth/callback";

  function harness(profile: { id: string; email: string; emailVerified: boolean }) {
    return createHarness({
      socialOverrides: {
        google: {
          getUserInfo: async () => ({
            user: { ...profile, name: "Linked", image: undefined },
            data: { sub: profile.id, email: profile.email },
          }),
        },
      },
    });
  }

  async function startIntent(h: Harness, bearer: string) {
    const p = pkce();
    const res = await h.client.post(
      "/api/auth-kit/native/link-intent",
      { provider: "google", redirect: APP, codeChallenge: p.challenge },
      { bearer },
    );
    expect(res.status).toBe(200);
    return { url: new URL(((await res.json()) as { url: string }).url), verifier: p.verifier };
  }

  /** Plays the browser: open the link URL, consent at "Google", follow back to the app link. */
  async function browserCompletes(h: Harness, link: URL, opts: { keepFlowCookie?: boolean } = {}) {
    const open = await h.client.get(`${link.pathname}${link.search}`);
    const cookies = cookiesFrom(
      open,
      (n) => opts.keepFlowCookie !== false || n !== "auth-kit-link-flow",
    );
    const state = new URL(open.headers.get("location") ?? "").searchParams.get("state") ?? "";
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.startsWith("https://oauth2.googleapis.com/token")) {
        return Response.json({ access_token: "g-access", token_type: "Bearer", expires_in: 3600 });
      }
      return realFetch(input, init);
    }) as typeof fetch;
    let cb: Response;
    try {
      cb = await h.client.get(
        `/api/auth/callback/google?code=provider-code&state=${encodeURIComponent(state)}`,
        {
          cookie: cookies,
        },
      );
    } finally {
      globalThis.fetch = realFetch;
    }
    expect(cb.headers.getSetCookie().some((c) => c.startsWith("better-auth.session_token="))).toBe(
      false,
    );
    const next = new URL(cb.headers.get("location") ?? "");
    expect(next.pathname).toBe("/api/auth-kit/native/link/callback");
    const end = await h.client.get(`${next.pathname}${next.search}`, { cookie: cookies });
    return new URL(end.headers.get("location") ?? "");
  }

  const providers = async (h: Harness, bearer: string) =>
    (
      (await (await h.client.get("/api/auth/list-accounts", { bearer })).json()) as {
        providerId: string;
      }[]
    ).map((a) => a.providerId);
  const confirm = (h: Harness, body: unknown, bearer: string) =>
    h.client.post("/api/auth-kit/native/link-confirm", body, { bearer });

  test("held back until the app confirms with the ticket and its verifier", async () => {
    const h = harness({ id: "g-native", email: uniqueEmail("other"), emailVerified: true });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("e2e"));
    const { url, verifier } = await startIntent(h, s.token);
    const appLink = await browserCompletes(h, url);
    expect(appLink.protocol).toBe("authkit-test:");
    expect(appLink.searchParams.get("result")).toBe("pending");
    const ticket = appLink.searchParams.get("ticket") ?? "";
    expect(ticket.length).toBeGreaterThan(20);
    expect(await providers(h, s.token)).toEqual([]);

    const res = await confirm(h, { ticket, codeVerifier: verifier }, s.token);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ linked: true, providerId: "google" });
    expect(await providers(h, s.token)).toEqual(["google"]);
    expect((await confirm(h, { ticket, codeVerifier: verifier }, s.token)).status).toBe(400);
  });

  test("forced linking: an attacker's link URL completed by a victim links nothing", async () => {
    const h = harness({ id: "g-victim", email: uniqueEmail("victim-g"), emailVerified: true });
    const attacker = await signInWithEmailCode(h.client, h.backend, uniqueEmail("attacker"));
    const victim = await signInWithEmailCode(h.client, h.backend, uniqueEmail("victim"));
    const { url, verifier } = await startIntent(h, attacker.token);

    // The victim opens the attacker's URL and consents; the ticket lands on the victim's device.
    const appLink = await browserCompletes(h, url);
    const ticket = appLink.searchParams.get("ticket") ?? "";
    expect(await providers(h, attacker.token)).toEqual([]);

    // The victim's app, signed in as the victim, has no matching verifier or user.
    const v = await confirm(h, { ticket, codeVerifier: pkce().verifier }, victim.token);
    expect(v.status).toBe(403);
    // The attacker has the verifier but never sees the ticket; guessing fails, and the
    // victim's attempt already burned the real one.
    expect(
      (await confirm(h, { ticket: "guess", codeVerifier: verifier }, attacker.token)).status,
    ).toBe(400);
    expect((await confirm(h, { ticket, codeVerifier: verifier }, attacker.token)).status).toBe(400);
    expect(await providers(h, attacker.token)).toEqual([]);
    expect(await providers(h, victim.token)).toEqual([]);
  });

  test("right user, wrong verifier: 403 INVALID_CODE_VERIFIER and the ticket is spent", async () => {
    const h = harness({ id: "g-wv", email: uniqueEmail("wv"), emailVerified: true });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("wv-user"));
    const { url, verifier } = await startIntent(h, s.token);
    const ticket = (await browserCompletes(h, url)).searchParams.get("ticket") ?? "";
    const bad = await confirm(h, { ticket, codeVerifier: pkce().verifier }, s.token);
    expect(bad.status).toBe(403);
    expect(await bad.json()).toMatchObject({ code: "INVALID_CODE_VERIFIER" });
    expect((await confirm(h, { ticket, codeVerifier: verifier }, s.token)).status).toBe(400);
    expect(await providers(h, s.token)).toEqual([]);
  });

  test("right verifier, different user: 403 USER_MISMATCH", async () => {
    const h = harness({ id: "g-um", email: uniqueEmail("um"), emailVerified: true });
    const a = await signInWithEmailCode(h.client, h.backend, uniqueEmail("um-a"));
    const b = await signInWithEmailCode(h.client, h.backend, uniqueEmail("um-b"));
    const { url, verifier } = await startIntent(h, a.token);
    const ticket = (await browserCompletes(h, url)).searchParams.get("ticket") ?? "";
    const res = await confirm(h, { ticket, codeVerifier: verifier }, b.token);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "USER_MISMATCH" });
  });

  test("a different browser (no flow cookie) gets no ticket", async () => {
    const h = harness({ id: "g-nc", email: uniqueEmail("nc"), emailVerified: true });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("nc-user"));
    const { url } = await startIntent(h, s.token);
    const appLink = await browserCompletes(h, url, { keepFlowCookie: false });
    expect(appLink.searchParams.get("ticket")).toBeNull();
    expect(appLink.searchParams.get("error")).toBe("unable_to_link_account");
    expect(await providers(h, s.token)).toEqual([]);
  });

  test("provider says the email is unverified: error at the app link, no ticket", async () => {
    const h = harness({ id: "g-unv", email: uniqueEmail("unv"), emailVerified: false });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("unv-user"));
    const { url } = await startIntent(h, s.token);
    const appLink = await browserCompletes(h, url);
    expect(appLink.searchParams.get("error")).toBe("unable_to_link_account");
    expect(appLink.searchParams.get("ticket")).toBeNull();
    expect(await providers(h, s.token)).toEqual([]);
  });

  test("the provider account got linked elsewhere meanwhile: 409 at confirm", async () => {
    const h = harness({ id: "g-race", email: uniqueEmail("race"), emailVerified: true });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("race-user"));
    const other = await signInWithEmailCode(h.client, h.backend, uniqueEmail("race-other"));
    const { url, verifier } = await startIntent(h, s.token);
    const ticket = (await browserCompletes(h, url)).searchParams.get("ticket") ?? "";
    const ctx = await h.kit.auth.$context;
    await ctx.internalAdapter.createAccount({
      userId: other.user.id,
      providerId: "google",
      accountId: "g-race",
    });
    const res = await confirm(h, { ticket, codeVerifier: verifier }, s.token);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: "ACCOUNT_ALREADY_LINKED" });
  });
});

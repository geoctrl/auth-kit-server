import { beforeEach, describe, expect, test } from "bun:test";
import { exportPKCS8, exportSPKI, generateKeyPair, importSPKI, jwtVerify } from "jose";
import { AppleClientSecrets, SECRET_LIFETIME_S, SECRET_REFRESH_BEFORE_S } from "../../src/apple.ts";
import type { AppleConfig } from "../../src/config.ts";
import { cookiesFrom, signInWithEmailCode, uniqueEmail } from "../support/client.ts";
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
  async function runLink(profile: { id: string; email: string; emailVerified: boolean }) {
    const h = createHarness({
      socialOverrides: {
        google: {
          getUserInfo: async () => ({
            user: { ...profile, name: "Linked", image: undefined },
            data: { sub: profile.id, email: profile.email },
          }),
        },
      },
    });
    const s = await signInWithEmailCode(h.client, h.backend, uniqueEmail("e2e"));
    const intent = await h.client.post(
      "/api/auth-kit/native/link-intent",
      { provider: "google", redirect: "authkit-test://auth/callback" },
      { bearer: s.token },
    );
    const link = new URL(((await intent.json()) as { url: string }).url);

    // Browser: open the link URL, keep its cookies.
    const open = await h.client.get(`${link.pathname}${link.search}`);
    const browserCookies = cookiesFrom(open);
    const state = new URL(open.headers.get("location") ?? "").searchParams.get("state") ?? "";

    // Provider sends the browser back with a code; Better Auth swaps it at Google (mocked).
    const realFetch = globalThis.fetch;
    const tokenCalls: string[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.startsWith("https://oauth2.googleapis.com/token")) {
        tokenCalls.push(u);
        return Response.json({ access_token: "g-access", token_type: "Bearer", expires_in: 3600 });
      }
      return realFetch(input, init);
    }) as typeof fetch;
    let cb: Response;
    try {
      cb = await h.client.get(
        `/api/auth/callback/google?code=provider-code&state=${encodeURIComponent(state)}`,
        {
          cookie: browserCookies,
        },
      );
    } finally {
      globalThis.fetch = realFetch;
    }
    expect(tokenCalls).toHaveLength(1);
    expect(cb.status).toBe(302);
    expect(cb.headers.getSetCookie().some((c) => c.startsWith("better-auth.session_token="))).toBe(
      false,
    );
    const next = new URL(cb.headers.get("location") ?? "");
    expect(next.pathname).toBe("/api/auth-kit/native/link/callback");
    const end = await h.client.get(`${next.pathname}${next.search}`);
    const appLink = new URL(end.headers.get("location") ?? "");
    const accounts = (await (
      await h.client.get("/api/auth/list-accounts", { bearer: s.token })
    ).json()) as {
      providerId: string;
    }[];
    return { appLink, accounts };
  }

  test("links Google to the signed-in user and ends at the app link with result=linked", async () => {
    const { appLink, accounts } = await runLink({
      id: "g-native",
      email: uniqueEmail("other"),
      emailVerified: true,
    });
    expect(appLink.protocol).toBe("authkit-test:");
    expect(appLink.searchParams.get("result")).toBe("linked");
    expect([...appLink.searchParams.keys()]).toEqual(["result"]);
    expect(accounts.map((a) => a.providerId)).toEqual(["google"]);
  });

  test("provider says the email is unverified: error at the app link, nothing linked", async () => {
    const { appLink, accounts } = await runLink({
      id: "g-unv",
      email: uniqueEmail("unv"),
      emailVerified: false,
    });
    expect(appLink.searchParams.get("error")).toBe("unable_to_link_account");
    expect(appLink.searchParams.get("result")).toBeNull();
    expect(accounts).toEqual([]);
  });
});

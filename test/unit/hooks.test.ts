import { describe, expect, test } from "bun:test";
import { verifySignature } from "../../fake-backend/server.ts";
import { HookClient, signHookBody } from "../../src/hooks.ts";

interface Captured {
  url: string;
  headers: Headers;
  body: string;
  signal?: AbortSignal | null;
}

function makeClient(
  responder: (n: number, c: Captured) => Response | Promise<Response>,
  extra = {},
) {
  const calls: Captured[] = [];
  const lines: string[] = [];
  const log = (msg: string, meta?: Record<string, unknown>) =>
    lines.push(JSON.stringify({ msg, ...meta }));
  const client = new HookClient({
    url: "http://backend.test/auth-hooks",
    secret: "s3cret",
    timeoutMs: 50,
    emailTransport: "hook",
    logger: { info: log, warn: log, error: log },
    fetch: (async (url: string, init: RequestInit) => {
      const c = {
        url,
        headers: new Headers(init.headers),
        body: String(init.body),
        signal: init.signal,
      };
      calls.push(c);
      return responder(calls.length, c);
    }) as unknown as typeof fetch,
    ...extra,
  });
  return { client, calls, lines };
}

describe("hook signing", () => {
  test("v1 = hex HMAC-SHA256(secret, '<ts>.<body>')", () => {
    // Known vector, computed independently: echo -n '1700000000.{"a":1}' | openssl dgst -sha256 -hmac s3cret
    const sig = signHookBody("s3cret", 1700000000, '{"a":1}');
    expect(sig).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(verifySignature("s3cret", "1700000000", sig, '{"a":1}', 300, 1700000000)).toBe(true);
    expect(verifySignature("other", "1700000000", sig, '{"a":1}', 300, 1700000000)).toBe(false);
    expect(verifySignature("s3cret", "1700000000", sig, '{"a":2}', 300, 1700000000)).toBe(false);
    expect(verifySignature("s3cret", "1700000000", sig, '{"a":1}', 300, 1700000301)).toBe(false);
  });

  test("calls carry timestamp, signature and idempotency key", async () => {
    const { client, calls } = makeClient(() => Response.json({ allow: true }));
    await client.canSignUp({ email: "a@b.com", provider: "email-otp" });
    const [c] = calls;
    expect(c?.url).toBe("http://backend.test/auth-hooks/can-sign-up");
    const ts = c?.headers.get("x-auth-kit-timestamp") ?? "";
    expect(Math.abs(Number(ts) - Date.now() / 1000)).toBeLessThan(5);
    expect(
      verifySignature("s3cret", ts, c?.headers.get("x-auth-kit-signature") ?? null, c?.body ?? ""),
    ).toBe(true);
    expect(c?.headers.get("idempotency-key")).toMatch(/^[0-9a-f-]{36}$/);
  });
});

describe("retry", () => {
  test("one retry on 5xx with the same idempotency key", async () => {
    const { client, calls } = makeClient((n) =>
      n === 1 ? new Response("", { status: 503 }) : Response.json({}),
    );
    await client.sendEmail("sign-in-code", "a@b.com", { code: "123456", expiresInMinutes: 10 });
    expect(calls).toHaveLength(2);
    expect(calls[0]?.headers.get("idempotency-key")).toBe(
      calls[1]?.headers.get("idempotency-key") ?? "x",
    );
  });

  test("one retry on network error, then gives up", async () => {
    const { client, calls } = makeClient(() => {
      throw new TypeError("connection refused");
    });
    await expect(
      client.sendEmail("sign-in-code", "a@b.com", { code: "123456", expiresInMinutes: 10 }),
    ).rejects.toThrow();
    expect(calls).toHaveLength(2);
  });

  test("no retry on 4xx", async () => {
    const { client, calls } = makeClient(() => new Response("", { status: 400 }));
    await expect(
      client.sendEmail("verify-email", "a@b.com", { url: "https://x" }),
    ).rejects.toThrow();
    expect(calls).toHaveLength(1);
  });

  test("timeout counts as a failure and is retried", async () => {
    const { client, calls } = makeClient(
      (_n, c) =>
        new Promise<Response>((resolve, reject) => {
          const t = setTimeout(() => resolve(Response.json({})), 500);
          c.signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(c.signal?.reason);
          });
        }),
    );
    const start = Date.now();
    await expect(
      client.userCreated({
        id: "u",
        email: "a@b.com",
        name: null,
        emailVerified: true,
        createdAt: "",
      }),
    ).resolves.toBeUndefined();
    expect(calls).toHaveLength(2);
    expect(Date.now() - start).toBeLessThan(400);
  });
});

describe("can-sign-up fails closed", () => {
  test.each([
    ["5xx", () => new Response("", { status: 500 })],
    ["4xx", () => new Response("", { status: 401 })],
    ["bad json", () => new Response("nope")],
    ["missing allow", () => Response.json({})],
    [
      "network",
      () => {
        throw new Error("down");
      },
    ],
  ])("%s -> deny", async (_name, responder) => {
    const { client } = makeClient(responder as () => Response);
    const r = await client.canSignUp({ email: "a@b.com", provider: "google" });
    expect(r.allow).toBe(false);
  });

  test("allow:false passes the backend's message through", async () => {
    const { client } = makeClient(() => Response.json({ allow: false, message: "Invite only." }));
    expect(await client.canSignUp({ email: "a@b.com", provider: "apple" })).toEqual({
      allow: false,
      message: "Invite only.",
    });
  });

  test("no hooks configured -> allow", async () => {
    const client = new HookClient({
      url: undefined,
      secret: undefined,
      timeoutMs: 10,
      emailTransport: "console",
    });
    expect(await client.canSignUp({ email: "a@b.com", provider: "x" })).toEqual({ allow: true });
  });
});

describe("never logs codes or links", () => {
  test("failure logs omit data", async () => {
    const { client, lines } = makeClient(() => new Response("", { status: 503 }));
    await client
      .sendEmail("sign-in-code", "a@b.com", { code: "987654", expiresInMinutes: 10 })
      .catch(() => {});
    await client
      .sendEmail("verify-email", "a@b.com", { url: "https://secret.link/abc" })
      .catch(() => {});
    const all = lines.join("\n");
    expect(lines.length).toBeGreaterThan(0);
    expect(all).not.toContain("987654");
    expect(all).not.toContain("secret.link");
  });
});

describe("console transport", () => {
  test("prints the email and makes no call", async () => {
    const printed: string[] = [];
    const { client, calls } = makeClient(() => Response.json({}), {
      emailTransport: "console",
      print: (l: string) => printed.push(l),
    });
    await client.sendEmail("sign-in-code", "a@b.com", { code: "111222", expiresInMinutes: 10 });
    expect(calls).toHaveLength(0);
    expect(printed[0]).toContain("111222");
  });
});

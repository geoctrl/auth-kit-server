/** Small HTTP helpers shared by the unit tests (in-process) and the contract tests (real image). */

export type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;

export interface CallOptions {
  bearer?: string;
  cookie?: string;
  origin?: string;
  headers?: Record<string, string>;
}

export class AuthClient {
  constructor(
    readonly baseUrl: string,
    private readonly fetcher: Fetcher,
  ) {}

  raw(path: string, init: RequestInit = {}): Promise<Response> {
    return this.fetcher(`${this.baseUrl}${path}`, { redirect: "manual", ...init });
  }

  private headers(opts: CallOptions, json: boolean): Headers {
    const h = new Headers(opts.headers);
    if (json) h.set("content-type", "application/json");
    if (opts.bearer) h.set("authorization", `Bearer ${opts.bearer}`);
    if (opts.cookie) h.set("cookie", opts.cookie);
    if (opts.origin) h.set("origin", opts.origin);
    return h;
  }

  get(path: string, opts: CallOptions = {}): Promise<Response> {
    return this.raw(path, { method: "GET", headers: this.headers(opts, false) });
  }

  post(path: string, body: unknown, opts: CallOptions = {}): Promise<Response> {
    return this.raw(path, {
      method: "POST",
      headers: this.headers(opts, true),
      body: JSON.stringify(body ?? {}),
    });
  }
}

/** Pulls `name=value` pairs out of Set-Cookie headers, ready for a Cookie header. */
export function cookiesFrom(res: Response, only?: (name: string) => boolean): string {
  return res.headers
    .getSetCookie()
    .map((c) => c.split(";")[0] ?? "")
    .filter((pair) => pair && (!only || only(pair.split("=")[0] ?? "")))
    .join("; ");
}

export interface BackendEmail {
  type: string;
  to: string;
  data: Record<string, unknown>;
}

export class FakeBackendClient {
  constructor(
    readonly baseUrl: string,
    private readonly fetcher: Fetcher,
  ) {}

  private async json<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await this.fetcher(`${this.baseUrl}${path}`, init);
    if (!res.ok) throw new Error(`fake-backend ${path} -> ${res.status}`);
    return (await res.json()) as T;
  }

  async emails(to: string): Promise<BackendEmail[]> {
    return (
      await this.json<{ emails: BackendEmail[] }>(`/test/emails?to=${encodeURIComponent(to)}`)
    ).emails;
  }

  async usersCreated(email: string): Promise<Record<string, unknown>[]> {
    return (
      await this.json<{ users: Record<string, unknown>[] }>(
        `/test/users-created?email=${encodeURIComponent(email)}`,
      )
    ).users;
  }

  async signUpChecks(): Promise<Record<string, unknown>[]> {
    return (await this.json<{ checks: Record<string, unknown>[] }>("/test/sign-up-checks")).checks;
  }

  private post(path: string, body: unknown) {
    return this.json(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  deny(deny: boolean, message?: string) {
    return this.post("/test/deny", { deny, message });
  }
  failEmail(fail: boolean) {
    return this.post("/test/fail-email", { fail });
  }
  reset() {
    return this.post("/test/reset", {});
  }
}

export function uniqueEmail(tag: string): string {
  return `${tag}-${crypto.randomUUID().slice(0, 8)}@example.com`;
}

export async function waitFor<T>(fn: () => Promise<T | undefined>, timeoutMs = 3000): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v !== undefined) return v;
    if (Date.now() > end) throw new Error("waitFor timed out");
    await new Promise((r) => setTimeout(r, 50));
  }
}

export interface SignedIn {
  token: string;
  cookie: string;
  user: { id: string; email: string; name: string; emailVerified: boolean };
}

/** Sends a code, reads it from fake-backend, signs in. Returns the bearer token and cookie. */
export async function signInWithEmailCode(
  client: AuthClient,
  backend: FakeBackendClient,
  email: string,
): Promise<SignedIn> {
  const send = await client.post("/api/auth/email-otp/send-verification-otp", {
    email,
    type: "sign-in",
  });
  if (send.status !== 200) throw new Error(`send code -> ${send.status} ${await send.text()}`);
  const code = await waitFor(async () => {
    const [latest] = await backend.emails(email);
    return latest?.type === "sign-in-code" ? String(latest.data.code) : undefined;
  });
  const res = await client.post("/api/auth/sign-in/email-otp", { email, otp: code });
  if (res.status !== 200) throw new Error(`sign in -> ${res.status} ${await res.text()}`);
  const token = res.headers.get("set-auth-token");
  if (!token) throw new Error("no set-auth-token header");
  const body = (await res.json()) as { user: SignedIn["user"] };
  return { token, cookie: cookiesFrom(res), user: body.user };
}

/** A PKCE-style pair for native link intents. */
export function pkce(): { verifier: string; challenge: string } {
  const verifier = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  const challenge = new Bun.CryptoHasher("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

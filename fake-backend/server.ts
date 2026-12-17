/**
 * Fake app backend for local dev and tests. Implements the three auth hooks,
 * verifies their signatures, and exposes /test/* helpers. Never deploy it.
 */
import { createHmac, timingSafeEqual } from "node:crypto";

export interface FakeBackendOptions {
  secret: string;
  port?: number;
  /** Max clock skew in seconds. */
  window?: number;
}

interface StoredEmail {
  type: string;
  to: string;
  data: Record<string, unknown>;
  receivedAt: string;
}

export function verifySignature(
  secret: string,
  timestamp: string | null,
  signature: string | null,
  body: string,
  window = 300,
  now = Math.floor(Date.now() / 1000),
): boolean {
  if (!timestamp || !signature) return false;
  const ts = Number(timestamp);
  if (!Number.isInteger(ts) || Math.abs(now - ts) > window) return false;
  const expected = `v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function createFakeBackend(opts: FakeBackendOptions) {
  const window = opts.window ?? 300;
  let emails: StoredEmail[] = [];
  let usersCreated: Record<string, unknown>[] = [];
  let signUpChecks: Record<string, unknown>[] = [];
  let seenKeys = new Map<string, Response>();
  let deny: { message: string } | null = null;
  let failEmail = false;

  async function hook(req: Request, name: string): Promise<Response> {
    const body = await req.text();
    const ok = verifySignature(
      opts.secret,
      req.headers.get("x-auth-kit-timestamp"),
      req.headers.get("x-auth-kit-signature"),
      body,
      window,
    );
    if (!ok) return Response.json({ error: "bad signature" }, { status: 401 });
    const key = req.headers.get("idempotency-key");
    if (!key) return Response.json({ error: "missing Idempotency-Key" }, { status: 400 });
    const cached = seenKeys.get(`${name}:${key}`);
    if (cached) return cached.clone();
    const payload = JSON.parse(body) as Record<string, unknown>;
    let res: Response;
    switch (name) {
      case "can-sign-up":
        signUpChecks.push(payload);
        res = Response.json(deny ? { allow: false, message: deny.message } : { allow: true });
        break;
      case "user-created":
        usersCreated.push(payload);
        res = Response.json({ ok: true });
        break;
      case "send-email":
        if (failEmail) return Response.json({ error: "email provider down" }, { status: 503 });
        emails.push({
          type: String(payload.type),
          to: String(payload.to),
          data: (payload.data ?? {}) as Record<string, unknown>,
          receivedAt: new Date().toISOString(),
        });
        res = Response.json({ ok: true });
        break;
      default:
        return Response.json({ error: "unknown hook" }, { status: 404 });
    }
    seenKeys.set(`${name}:${key}`, res.clone());
    return res;
  }

  async function readJson(req: Request): Promise<Record<string, unknown>> {
    try {
      return (await req.json()) as Record<string, unknown>;
    } catch {
      return {};
    }
  }

  async function fetchHandler(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === "/health") return Response.json({ ok: true });
    if (req.method === "POST" && p.startsWith("/auth-hooks/"))
      return hook(req, p.slice("/auth-hooks/".length));
    if (req.method === "GET" && p === "/test/emails") {
      const to = url.searchParams.get("to")?.toLowerCase();
      const list = emails.filter((e) => !to || e.to.toLowerCase() === to).reverse();
      return Response.json({ emails: list });
    }
    if (req.method === "GET" && p === "/test/users-created") {
      const email = url.searchParams.get("email")?.toLowerCase();
      return Response.json({
        users: usersCreated.filter((u) => !email || String(u.email).toLowerCase() === email),
      });
    }
    if (req.method === "GET" && p === "/test/sign-up-checks")
      return Response.json({ checks: signUpChecks });
    if (req.method === "POST" && p === "/test/deny") {
      const body = await readJson(req);
      const on = body.deny === undefined ? deny === null : Boolean(body.deny);
      deny = on
        ? { message: typeof body.message === "string" ? body.message : "Sign-up is invite-only." }
        : null;
      return Response.json({ deny: on });
    }
    if (req.method === "POST" && p === "/test/fail-email") {
      const body = await readJson(req);
      failEmail = body.fail === undefined ? !failEmail : Boolean(body.fail);
      return Response.json({ fail: failEmail });
    }
    if (req.method === "POST" && p === "/test/reset") {
      emails = [];
      usersCreated = [];
      signUpChecks = [];
      seenKeys = new Map();
      deny = null;
      failEmail = false;
      return Response.json({ ok: true });
    }
    return Response.json({ error: "not found" }, { status: 404 });
  }

  return { fetch: fetchHandler };
}

if (import.meta.main) {
  const secret = process.env.AUTH_HOOKS_SECRET;
  if (!secret) {
    console.error("AUTH_HOOKS_SECRET is required");
    process.exit(1);
  }
  const port = Number(process.env.PORT ?? 3200);
  const server = Bun.serve({ port, fetch: createFakeBackend({ secret }).fetch });
  console.log(JSON.stringify({ level: "info", msg: "fake-backend listening", port: server.port }));
}

import { isIP } from "node:net";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import { decodeJwt } from "jose";
import {
  type AuthKit,
  CLIENT_IP_HEADER,
  EMAIL_SEND_FAILED,
  type RequestState,
  requestState,
  SIGN_UP_NOT_ALLOWED,
} from "./auth.ts";
import { type Config, enabledMethods, VERSION } from "./config.ts";
import { consoleLogger, type Logger } from "./hooks.ts";
import { isAllowedRedirect, withParam } from "./native.ts";
import {
  decryptJson,
  ids,
  isValidChallenge,
  isValidVerifier,
  LINK_CODE_TTL_S,
  LINK_FLOW_COOKIE,
  LINK_FLOW_COOKIE_PATH,
  LINK_FLOW_TTL_S,
  LINK_TICKET_TTL_S,
  type LinkFlow,
  type PendingLink,
  putJson,
  random,
  s256,
  takeJson,
} from "./native-link.ts";

export { LINK_CODE_TTL_S };

const EXPOSED_HEADERS = "set-auth-token, set-auth-jwt";

function json(body: unknown, status = 200, headers?: HeadersInit): Response {
  return Response.json(body, { status, headers });
}

function errorJson(status: number, code: string, message: string, headers?: HeadersInit): Response {
  return json({ code, message }, status, headers);
}

function redirect(location: string, headers?: Headers): Response {
  const h = headers ?? new Headers();
  h.set("location", location);
  h.set("cache-control", "no-store");
  return new Response(null, { status: 302, headers: h });
}

/**
 * The client IP, from a trusted proxy header when CLIENT_IP_HEADER is set, else the socket.
 * X-Forwarded-For is appended to by each proxy, so only entries from the right are trustworthy:
 * we take the CLIENT_IP_PROXY_DEPTH-th from the right. Other headers (cf-connecting-ip,
 * x-real-ip) are single values set by the proxy. Anything that isn't an IP falls back to the
 * socket address.
 */
export function resolveClientIp(
  headers: Headers,
  proxyHeader: string | undefined,
  depth: number,
  socketIp?: string,
): string | undefined {
  if (!proxyHeader) return socketIp;
  const raw = headers.get(proxyHeader);
  if (!raw) return socketIp;
  let candidate: string | undefined;
  if (proxyHeader === "x-forwarded-for") {
    const parts = raw.split(",").map((p) => p.trim());
    candidate = parts.length >= depth ? parts[parts.length - depth] : undefined;
  } else {
    candidate = raw.trim();
  }
  return candidate && isIP(candidate) ? candidate : socketIp;
}

function withClientIp(req: Request, config: Config, socketIp?: string): Request {
  const ip = resolveClientIp(
    req.headers,
    config.clientIpHeader,
    config.clientIpProxyDepth,
    socketIp,
  );
  const headers = new Headers(req.headers);
  headers.delete(CLIENT_IP_HEADER);
  if (ip) headers.set(CLIENT_IP_HEADER, ip);
  return new Request(req, { headers });
}

/** Fixed-window limiter for our own routes, in memory (one service instance per app). */
export class WindowLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  constructor(
    private readonly windowS: number,
    private readonly max: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** Seconds to wait, or 0 when allowed. */
  take(key: string): number {
    const now = this.now();
    if (this.hits.size > 10_000) {
      for (const [k, v] of this.hits) if (v.resetAt <= now) this.hits.delete(k);
    }
    const hit = this.hits.get(key);
    if (!hit || hit.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowS * 1000 });
      return 0;
    }
    hit.count += 1;
    return hit.count > this.max ? Math.ceil((hit.resetAt - now) / 1000) : 0;
  }
}

/** Better Auth's built-in password routes; 404 when EMAIL_PASSWORD_ENABLED is off. */
const PASSWORD_PATHS =
  /^\/api\/auth\/(sign-up\/email|sign-in\/email|request-password-reset|reset-password(\/.*)?|change-password|set-password|verify-password)$/;

export function createApp(kit: AuthKit, config: Config, logger: Logger = consoleLogger) {
  const { auth } = kit;
  const corsOrigins = new Set(config.trustedOrigins.map((o) => new URL(o).origin));

  const corsPath = (req: Request) => {
    const { pathname } = new URL(req.url);
    return pathname.startsWith("/api/auth/") || pathname.startsWith("/api/auth-kit/");
  };

  function applyCors(req: Request, res: Response): Response {
    if (!corsPath(req)) return res;
    const origin = req.headers.get("origin");
    if (!origin || !corsOrigins.has(origin)) return res;
    const out = new Response(res.body, res);
    out.headers.set("access-control-allow-origin", origin);
    out.headers.set("access-control-allow-credentials", "true");
    out.headers.append("vary", "Origin");
    out.headers.set("access-control-allow-methods", "GET, POST, OPTIONS");
    out.headers.set("access-control-allow-headers", "Content-Type, Authorization");
    out.headers.set("access-control-expose-headers", EXPOSED_HEADERS);
    return out;
  }

  function preflight(req: Request): Response {
    const origin = req.headers.get("origin");
    if (!corsPath(req) || !origin || !corsOrigins.has(origin)) {
      return new Response(null, { status: 204, headers: { vary: "Origin" } });
    }
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": origin,
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "Content-Type, Authorization",
        "access-control-expose-headers": EXPOSED_HEADERS,
        "access-control-max-age": "600",
        vary: "Origin",
      },
    });
  }

  async function authHandler(req: Request, url: URL): Promise<Response> {
    if (!config.methods.emailPassword && PASSWORD_PATHS.test(url.pathname)) {
      return errorJson(404, "NOT_FOUND", "Not found");
    }
    const state: RequestState = {};
    const res = await requestState.run(state, () => auth.handler(req));
    if (state.emailFailed && url.pathname === "/api/auth/sign-up/email" && res.ok) {
      // The user exists by now, and a retry would get the generic answer without an email.
      // Keep the 200; the client offers "resend" (POST /send-verification-email).
      logger.error("sign-up verification email failed", { path: url.pathname });
      return res;
    }
    if (state.emailFailed) {
      return errorJson(502, EMAIL_SEND_FAILED, "Couldn't send the email. Try again in a moment.");
    }
    if (url.pathname === "/api/auth/magic-link/verify" && !url.searchParams.has("callbackURL")) {
      return magicLinkVerifyJson(res);
    }
    return res;
  }

  /**
   * Called over fetch (no callbackURL), Better Auth's verify answers JSON on success but
   * redirects to the service root with `?error=` on failure. Give fetch callers JSON instead.
   */
  function magicLinkVerifyJson(res: Response): Response {
    const location = res.headers.get("location");
    if (res.status < 300 || res.status >= 400 || !location) return res;
    const target = new URL(location, config.baseUrl);
    const error = target.searchParams.get("error");
    if (!error) return res;
    const code = error.toUpperCase();
    if (code === SIGN_UP_NOT_ALLOWED) {
      const message = target.searchParams.get("error_description") || "Sign-up is not allowed.";
      return errorJson(403, code, message);
    }
    if (code === "INVALID_TOKEN") {
      return errorJson(400, code, "This sign-in link is invalid, used or expired.");
    }
    return errorJson(400, code, "Couldn't sign in with this link.");
  }

  const methodsBody = JSON.stringify({ methods: enabledMethods(config), version: VERSION });

  const providers = new Set<string>([
    ...(config.apple ? ["apple"] : []),
    ...(config.google ? ["google"] : []),
  ]);

  async function nativeStart(req: Request, url: URL): Promise<Response> {
    const provider = url.searchParams.get("provider") ?? "";
    const appLink = url.searchParams.get("redirect") ?? "";
    if (!isAllowedRedirect(appLink, config.nativeRedirectUrls)) {
      return errorJson(400, "INVALID_REDIRECT", "redirect is not an allowed app link");
    }
    if (!providers.has(provider)) {
      return errorJson(400, "PROVIDER_NOT_FOUND", "provider is not enabled");
    }
    const callback = `${config.baseUrl}/api/auth-kit/native/callback?redirect=${encodeURIComponent(appLink)}`;
    const { headers, response } = await auth.api.signInSocial({
      body: { provider, callbackURL: callback, errorCallbackURL: callback, disableRedirect: true },
      headers: req.headers,
      returnHeaders: true,
    });
    if (!response || !("url" in response) || !response.url) {
      return errorJson(500, "NO_REDIRECT_URL", "provider did not return a sign-in URL");
    }
    const out = new Headers();
    for (const cookie of headers.getSetCookie()) out.append("set-cookie", cookie);
    return redirect(response.url, out);
  }

  async function nativeCallback(req: Request, url: URL): Promise<Response> {
    const appLink = url.searchParams.get("redirect") ?? "";
    if (!isAllowedRedirect(appLink, config.nativeRedirectUrls)) {
      return errorJson(400, "INVALID_REDIRECT", "redirect is not an allowed app link");
    }
    const error = url.searchParams.get("error");
    if (error) return redirect(withParam(appLink, "error", error));
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return redirect(withParam(appLink, "error", "no_session"));
    const { token } = await auth.api.generateOneTimeToken({ headers: req.headers });
    return redirect(withParam(appLink, "token", token));
  }

  // --- Native linking through a redirect provider (flow: see native-link.ts) ---------------

  interface LinkIntent {
    userId: string;
    /** Encrypted with BETTER_AUTH_SECRET. */
    sessionToken: string;
    provider: string;
    redirect: string;
    codeChallenge: string;
  }

  const secureCookie = config.baseUrl.startsWith("https://");
  const flowCookie = (value: string, maxAge: number) =>
    `${LINK_FLOW_COOKIE}=${value}; Path=${LINK_FLOW_COOKIE_PATH}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secureCookie ? "; Secure" : ""}`;
  const readCookie = (req: Request, name: string) =>
    (req.headers.get("cookie") ?? "")
      .split(";")
      .map((c) => c.trim().split("="))
      .find(([k]) => k === name)?.[1];

  async function nativeLinkIntent(req: Request): Promise<Response> {
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return errorJson(401, "UNAUTHORIZED", "Unauthorized");
    const body = await readJsonBody<{
      provider?: unknown;
      redirect?: unknown;
      codeChallenge?: unknown;
    }>(req);
    if (!body) return errorJson(400, "INVALID_BODY", "body must be a JSON object");
    const provider = typeof body.provider === "string" ? body.provider : "";
    const appLink = typeof body.redirect === "string" ? body.redirect : "";
    if (!isAllowedRedirect(appLink, config.nativeRedirectUrls)) {
      return errorJson(400, "INVALID_REDIRECT", "redirect is not an allowed app link");
    }
    if (!providers.has(provider))
      return errorJson(400, "PROVIDER_NOT_FOUND", "provider is not enabled");
    if (!isValidChallenge(body.codeChallenge)) {
      return errorJson(
        400,
        "INVALID_CODE_CHALLENGE",
        "codeChallenge must be base64url(SHA-256(codeVerifier)), 43 characters",
      );
    }

    const code = random();
    const intent: LinkIntent = {
      userId: session.user.id,
      // Encrypted at rest; only this server can turn it back into the session token.
      sessionToken: await symmetricEncrypt({ key: config.secret, data: session.session.token }),
      provider,
      redirect: appLink,
      codeChallenge: body.codeChallenge,
    };
    const ctx = await auth.$context;
    await putJson(ctx.internalAdapter, ids.code(code), intent, LINK_CODE_TTL_S);
    const linkUrl = new URL(`${config.baseUrl}/api/auth-kit/native/link`);
    linkUrl.searchParams.set("code", code);
    linkUrl.searchParams.set("redirect", appLink);
    return json({ url: linkUrl.toString(), expiresIn: LINK_CODE_TTL_S });
  }

  async function nativeLink(url: URL): Promise<Response> {
    const fallback = url.searchParams.get("redirect") ?? "";
    const fail = (appLink: string, error: string) =>
      isAllowedRedirect(appLink, config.nativeRedirectUrls)
        ? redirect(withParam(appLink, "error", error))
        : errorJson(400, error.toUpperCase(), "link code is invalid or expired");

    const code = url.searchParams.get("code") ?? "";
    const ctx = await auth.$context;
    const intent = code ? await takeJson<LinkIntent>(ctx.internalAdapter, ids.code(code)) : null;
    if (!intent) return fail(fallback, "invalid_link_code");
    // Re-check: the allow-list may have changed since the intent was made.
    if (!isAllowedRedirect(intent.redirect, config.nativeRedirectUrls)) {
      return errorJson(400, "INVALID_REDIRECT", "redirect is not an allowed app link");
    }
    const sessionToken = await symmetricDecrypt({
      key: config.secret,
      data: intent.sessionToken,
    }).catch(() => "");
    const live = sessionToken ? await ctx.internalAdapter.findSession(sessionToken) : null;
    if (!live || live.user.id !== intent.userId || new Date(live.session.expiresAt) < new Date()) {
      return fail(intent.redirect, "session_expired");
    }

    const callback = `${config.baseUrl}/api/auth-kit/native/link/callback?redirect=${encodeURIComponent(intent.redirect)}`;
    let result: { headers: Headers; response: { url?: string } | null };
    try {
      result = (await auth.api.linkSocialAccount({
        body: {
          provider: intent.provider,
          callbackURL: callback,
          errorCallbackURL: callback,
          disableRedirect: true,
        },
        headers: new Headers({ authorization: `Bearer ${sessionToken}` }),
        returnHeaders: true,
      })) as typeof result;
    } catch (err) {
      logger.warn("native link start failed", {
        error: err instanceof Error ? err.message : String(err),
      });
      return fail(intent.redirect, "link_failed");
    }
    const providerUrl = result.response?.url;
    const state = providerUrl ? new URL(providerUrl).searchParams.get("state") : null;
    if (!providerUrl || !state) return fail(intent.redirect, "link_failed");

    // Remember the flow by its OAuth state so the account hook can hold the link back.
    const flowId = random();
    const flow: LinkFlow = {
      flowId,
      userId: intent.userId,
      codeChallenge: intent.codeChallenge,
      redirect: intent.redirect,
    };
    await putJson(ctx.internalAdapter, ids.state(state), flow, LINK_FLOW_TTL_S);

    const out = new Headers();
    for (const cookie of result.headers.getSetCookie()) {
      // Only the OAuth state cookies go to the browser, never a session cookie.
      if (/session_token|session_data|dont_remember/.test(cookie.split("=")[0] ?? "")) continue;
      out.append("set-cookie", cookie);
    }
    out.append("set-cookie", flowCookie(flowId, LINK_FLOW_TTL_S));
    return redirect(providerUrl, out);
  }

  async function nativeLinkCallback(req: Request, url: URL): Promise<Response> {
    const appLink = url.searchParams.get("redirect") ?? "";
    if (!isAllowedRedirect(appLink, config.nativeRedirectUrls)) {
      return errorJson(400, "INVALID_REDIRECT", "redirect is not an allowed app link");
    }
    const out = new Headers();
    const flowId = readCookie(req, LINK_FLOW_COOKIE);
    if (flowId) {
      out.append("set-cookie", flowCookie("", 0));
      const ctx = await auth.$context;
      const sealed = await takeJson<string>(ctx.internalAdapter, ids.pending(flowId));
      if (sealed) {
        const pending = await decryptJson<PendingLink>(config.secret, sealed);
        // The ticket goes only to the app link registered for this flow.
        if (pending && pending.redirect === appLink) {
          const ticket = random();
          await putJson(ctx.internalAdapter, ids.ticket(ticket), sealed, LINK_TICKET_TTL_S);
          const to = withParam(withParam(appLink, "result", "pending"), "ticket", ticket);
          return redirect(to, out);
        }
      }
    }
    const error = url.searchParams.get("error");
    // No pending link and no error: the account was already linked to this user (tokens refreshed).
    return redirect(
      error ? withParam(appLink, "error", error) : withParam(appLink, "result", "linked"),
      out,
    );
  }

  async function nativeLinkConfirm(req: Request): Promise<Response> {
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return errorJson(401, "UNAUTHORIZED", "Unauthorized");
    const body = await readJsonBody<{ ticket?: unknown; codeVerifier?: unknown }>(req);
    if (!body || typeof body.ticket !== "string" || !body.ticket) {
      return errorJson(400, "INVALID_BODY", "ticket and codeVerifier are required");
    }
    const ctx = await auth.$context;
    // Single use: a wrong verifier or user burns the ticket.
    const sealed = await takeJson<string>(ctx.internalAdapter, ids.ticket(body.ticket));
    const pending = sealed ? await decryptJson<PendingLink>(config.secret, sealed) : null;
    if (!pending) return errorJson(400, "INVALID_TICKET", "ticket is invalid, used or expired");
    if (!isValidVerifier(body.codeVerifier) || s256(body.codeVerifier) !== pending.codeChallenge) {
      return errorJson(403, "INVALID_CODE_VERIFIER", "codeVerifier doesn't match the link intent");
    }
    if (session.user.id !== pending.userId) {
      return errorJson(403, "USER_MISMATCH", "the link was started by a different user");
    }
    const acc = pending.account;
    const providerId = String(acc.providerId);
    const accountId = String(acc.accountId);
    const existing = (await ctx.internalAdapter.findAccounts(pending.userId)).find(
      (a) => a.providerId === providerId && a.accountId === accountId,
    );
    if (!existing) {
      const owner = await ctx.internalAdapter.findAccountByKey({ providerId, accountId });
      if (owner) {
        return errorJson(409, "ACCOUNT_ALREADY_LINKED", "this sign-in is linked to another user");
      }
      const dates = ["accessTokenExpiresAt", "refreshTokenExpiresAt", "createdAt", "updatedAt"];
      const data: Record<string, unknown> = { ...acc, userId: pending.userId };
      for (const k of dates) if (typeof data[k] === "string") data[k] = new Date(data[k] as string);
      delete data.id;
      await ctx.internalAdapter.createAccount(
        data as Parameters<typeof ctx.internalAdapter.createAccount>[0],
      );
    }
    return json({ linked: true, providerId });
  }

  async function appleAuthorizationCode(req: Request): Promise<Response> {
    if (!kit.apple || !config.apple)
      return errorJson(404, "PROVIDER_NOT_FOUND", "Apple is not enabled");
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return errorJson(401, "UNAUTHORIZED", "Unauthorized");
    const body = await readJsonBody<{ code?: unknown; clientId?: unknown }>(req);
    if (!body) return errorJson(400, "INVALID_BODY", "body must be a JSON object");
    const { code, clientId } = body;
    if (typeof code !== "string" || !code)
      return errorJson(400, "INVALID_BODY", "code is required");
    const bundleIds = config.apple.bundleIds;
    const cid = typeof clientId === "string" && clientId ? clientId : bundleIds[0];
    if (!cid || !bundleIds.includes(cid)) {
      return errorJson(400, "INVALID_CLIENT_ID", "clientId must be one of APPLE_BUNDLE_IDS");
    }
    const ctx = await auth.$context;
    const accounts = await ctx.internalAdapter.findAccounts(session.user.id);
    const account = accounts.find((a) => a.providerId === "apple");
    if (!account) return errorJson(400, "ACCOUNT_NOT_FOUND", "no Apple account on this user");
    let tokens: Awaited<ReturnType<typeof kit.apple.api.exchangeCode>>;
    try {
      tokens = await kit.apple.api.exchangeCode(code, cid);
    } catch (err) {
      logger.warn("apple code exchange failed", {
        error: err instanceof Error ? err.message : String(err),
      });
      return errorJson(400, "INVALID_CODE", "Apple rejected the authorization code");
    }
    const sub = tokens.idToken ? decodeJwt(tokens.idToken).sub : undefined;
    if (sub !== account.accountId) {
      return errorJson(400, "ACCOUNT_MISMATCH", "the code belongs to a different Apple account");
    }
    await ctx.internalAdapter.updateAccount(account.id, {
      refreshToken: tokens.refreshToken ?? account.refreshToken,
      accessToken: tokens.accessToken ?? account.accessToken,
      idToken: tokens.idToken ?? account.idToken,
    });
    return json({ ok: true });
  }

  async function readJsonBody<T extends object>(req: Request): Promise<T | null> {
    try {
      const v = (await req.json()) as unknown;
      return v && typeof v === "object" && !Array.isArray(v) ? (v as T) : null;
    } catch {
      return null;
    }
  }

  const trustedOrigins = new Set([new URL(config.baseUrl).origin, ...corsOrigins]);
  const limiter = new WindowLimiter(config.rateLimit.nativeWindow, config.rateLimit.nativeMax);

  /** Our own POST routes: JSON only; an Origin header, if sent, must be trusted. */
  function guardPost(req: Request): Response | null {
    const type = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
    if (type !== "application/json") {
      return errorJson(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json");
    }
    const origin = req.headers.get("origin");
    if (origin !== null && !trustedOrigins.has(origin)) {
      return errorJson(403, "INVALID_ORIGIN", "Origin is not trusted");
    }
    return null;
  }

  async function route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const { pathname } = url;
    if (pathname === "/health" && req.method === "GET") return json({ ok: true, version: VERSION });
    if (pathname.startsWith("/api/auth/")) return authHandler(req, url);
    // Public and static, so not rate limited: SSR servers may ask on every page.
    if (pathname === "/api/auth-kit/config" && req.method === "GET") {
      return new Response(methodsBody, {
        headers: { "content-type": "application/json", "cache-control": "public, max-age=300" },
      });
    }
    if (pathname.startsWith("/api/auth-kit/")) {
      if (config.rateLimit.enabled) {
        const ip = req.headers.get(CLIENT_IP_HEADER) ?? "unknown";
        const wait = limiter.take(`${ip}|${pathname}`);
        if (wait > 0) {
          return errorJson(429, "TOO_MANY_REQUESTS", "Too many requests. Try again later.", {
            "retry-after": String(wait),
          });
        }
      }
      if (req.method === "POST") {
        const refused = guardPost(req);
        if (refused) return refused;
      }
    }
    if (pathname === "/api/auth-kit/native/start" && req.method === "GET")
      return nativeStart(req, url);
    if (pathname === "/api/auth-kit/native/callback" && req.method === "GET")
      return nativeCallback(req, url);
    if (pathname === "/api/auth-kit/native/link-intent" && req.method === "POST") {
      return nativeLinkIntent(req);
    }
    if (pathname === "/api/auth-kit/native/link" && req.method === "GET") return nativeLink(url);
    if (pathname === "/api/auth-kit/native/link/callback" && req.method === "GET") {
      return nativeLinkCallback(req, url);
    }
    if (pathname === "/api/auth-kit/native/link-confirm" && req.method === "POST") {
      return nativeLinkConfirm(req);
    }
    if (pathname === "/api/auth-kit/apple/authorization-code" && req.method === "POST") {
      return appleAuthorizationCode(req);
    }
    return errorJson(404, "NOT_FOUND", "Not found");
  }

  return {
    /** `socketIp` is the peer address; used unless CLIENT_IP_HEADER names a trusted proxy header. */
    async fetch(incoming: Request, socketIp?: string): Promise<Response> {
      if (incoming.method === "OPTIONS") return preflight(incoming);
      const req = withClientIp(incoming, config, socketIp);
      try {
        return applyCors(req, await route(req));
      } catch (err) {
        if (err && typeof err === "object" && "statusCode" in err && "body" in err) {
          // Better Auth APIError thrown from auth.api calls in our own routes.
          const e = err as { statusCode: number; body?: { code?: string; message?: string } };
          return applyCors(
            req,
            errorJson(e.statusCode, e.body?.code ?? "ERROR", e.body?.message ?? "Request failed"),
          );
        }
        logger.error("unhandled error", {
          error: err instanceof Error ? err.message : String(err),
        });
        return applyCors(req, errorJson(500, "INTERNAL_SERVER_ERROR", "Something went wrong"));
      }
    },
  };
}

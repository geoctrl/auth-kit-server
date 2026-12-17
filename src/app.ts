import { decodeJwt } from "jose";
import { type AuthKit, CLIENT_IP_HEADER, EMAIL_SEND_FAILED, requestState } from "./auth.ts";
import { type Config, VERSION } from "./config.ts";
import { consoleLogger, type Logger } from "./hooks.ts";
import { isAllowedRedirect, withParam } from "./native.ts";

const EXPOSED_HEADERS = "set-auth-token, set-auth-jwt";

function json(body: unknown, status = 200, headers?: HeadersInit): Response {
  return Response.json(body, { status, headers });
}

function errorJson(status: number, code: string, message: string): Response {
  return json({ code, message }, status);
}

function redirect(location: string, headers?: Headers): Response {
  const h = headers ?? new Headers();
  h.set("location", location);
  h.set("cache-control", "no-store");
  return new Response(null, { status: 302, headers: h });
}

function withClientIp(req: Request, proxyHeader: string | undefined, socketIp?: string): Request {
  const fromProxy = proxyHeader ? req.headers.get(proxyHeader)?.split(",")[0]?.trim() : undefined;
  const ip = fromProxy || socketIp;
  const headers = new Headers(req.headers);
  headers.delete(CLIENT_IP_HEADER);
  if (ip) headers.set(CLIENT_IP_HEADER, ip);
  return new Request(req, { headers });
}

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

  async function authHandler(req: Request): Promise<Response> {
    const state: { emailFailed?: boolean } = {};
    const res = await requestState.run(state, () => auth.handler(req));
    if (state.emailFailed) {
      return errorJson(502, EMAIL_SEND_FAILED, "Couldn't send the email. Try again in a moment.");
    }
    return res;
  }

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

  async function appleAuthorizationCode(req: Request): Promise<Response> {
    if (!kit.apple || !config.apple)
      return errorJson(404, "PROVIDER_NOT_FOUND", "Apple is not enabled");
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return errorJson(401, "UNAUTHORIZED", "Unauthorized");
    let code: unknown;
    let clientId: unknown;
    try {
      ({ code, clientId } = (await req.json()) as { code?: unknown; clientId?: unknown });
    } catch {
      return errorJson(400, "INVALID_BODY", "body must be JSON");
    }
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

  async function route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const { pathname } = url;
    if (pathname === "/health" && req.method === "GET") return json({ ok: true, version: VERSION });
    if (pathname.startsWith("/api/auth/")) return authHandler(req);
    if (pathname === "/api/auth-kit/native/start" && req.method === "GET")
      return nativeStart(req, url);
    if (pathname === "/api/auth-kit/native/callback" && req.method === "GET")
      return nativeCallback(req, url);
    if (pathname === "/api/auth-kit/apple/authorization-code" && req.method === "POST") {
      return appleAuthorizationCode(req);
    }
    return errorJson(404, "NOT_FOUND", "Not found");
  }

  return {
    /** `socketIp` is the peer address; used unless CLIENT_IP_HEADER names a trusted proxy header. */
    async fetch(incoming: Request, socketIp?: string): Promise<Response> {
      if (incoming.method === "OPTIONS") return preflight(incoming);
      const req = withClientIp(incoming, config.clientIpHeader, socketIp);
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

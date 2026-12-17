import { decodeJwt, importPKCS8, SignJWT } from "jose";
import type { AppleConfig } from "./config.ts";
import { consoleLogger, type Logger } from "./hooks.ts";

/** Apple accepts client secrets valid for at most 6 months; we sign for 150 days. */
export const SECRET_LIFETIME_S = 150 * 24 * 3600;
/** Re-sign when less than this is left. */
export const SECRET_REFRESH_BEFORE_S = 30 * 24 * 3600;

interface CachedSecret {
  jwt: string;
  exp: number;
}

/**
 * Signs Apple client secrets (ES256 JWTs from the .p8 key), one per client id
 * (the Services ID for web, each bundle ID for native code exchange), and
 * re-signs them before they expire.
 */
export class AppleClientSecrets {
  private readonly cache = new Map<string, CachedSecret>();
  private key: CryptoKey | undefined;

  constructor(
    private readonly config: AppleConfig,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async get(clientId: string): Promise<string> {
    const hit = this.cache.get(clientId);
    if (hit && hit.exp - this.now() > SECRET_REFRESH_BEFORE_S) return hit.jwt;
    const iat = this.now();
    const exp = iat + SECRET_LIFETIME_S;
    this.key ??= await importPKCS8(this.config.privateKey, "ES256");
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", kid: this.config.keyId })
      .setIssuer(this.config.teamId)
      .setIssuedAt(iat)
      .setExpirationTime(exp)
      .setAudience("https://appleid.apple.com")
      .setSubject(clientId)
      .sign(this.key);
    this.cache.set(clientId, { jwt, exp });
    return jwt;
  }

  /** Seconds until the cached secret for `clientId` must be re-signed (0 if none). */
  refreshIn(clientId: string): number {
    const hit = this.cache.get(clientId);
    if (!hit) return 0;
    return Math.max(0, hit.exp - SECRET_REFRESH_BEFORE_S - this.now());
  }
}

export interface AppleTokens {
  accessToken?: string;
  refreshToken?: string;
  idToken?: string;
}

export class AppleApi {
  private readonly logger: Logger;
  private readonly fetchFn: typeof fetch;

  constructor(
    private readonly config: AppleConfig,
    private readonly secrets: AppleClientSecrets,
    opts: { logger?: Logger; fetch?: typeof fetch } = {},
  ) {
    this.logger = opts.logger ?? consoleLogger;
    this.fetchFn = opts.fetch ?? fetch;
  }

  /** The client id an Apple token belongs to: the ID token's audience, else the Services ID. */
  clientIdFor(idToken: string | null | undefined): string {
    if (idToken) {
      try {
        const { aud } = decodeJwt(idToken);
        const a = Array.isArray(aud) ? aud[0] : aud;
        if (a && (a === this.config.serviceId || this.config.bundleIds.includes(a))) return a;
      } catch {
        // fall through
      }
    }
    return this.config.serviceId;
  }

  /** Exchanges a native authorization code (from ASAuthorization) for tokens. */
  async exchangeCode(code: string, clientId: string): Promise<AppleTokens> {
    const res = await this.fetchFn(`${this.config.apiBase}/auth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: await this.secrets.get(clientId),
        code,
        grant_type: "authorization_code",
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`Apple token exchange failed with ${res.status}`);
    const json = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      id_token?: string;
    };
    return {
      accessToken: json.access_token,
      refreshToken: json.refresh_token,
      idToken: json.id_token,
    };
  }

  /** Revokes a token at Apple. Throws on failure. */
  async revoke(token: string, hint: "refresh_token" | "access_token", clientId: string) {
    const res = await this.fetchFn(`${this.config.apiBase}/auth/revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: await this.secrets.get(clientId),
        token,
        token_type_hint: hint,
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`Apple revoke failed with ${res.status}`);
    this.logger.info("apple token revoked", { clientId, hint });
  }
}

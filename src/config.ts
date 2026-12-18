export const VERSION = "0.1.4";

export type EmailTransport = "hook" | "console";

export interface AppleConfig {
  serviceId: string;
  bundleIds: string[];
  teamId: string;
  keyId: string;
  privateKey: string;
  /** Base URL of Apple's auth API. Overridable so tests can point at a fake. */
  apiBase: string;
}

export interface GoogleConfig {
  clientIds: string[];
  clientSecret: string | undefined;
}

/** Sign-in methods, in the order `GET /api/auth-kit/config` lists them. */
export const METHODS = [
  "email-password",
  "email-otp",
  "magic-link",
  "passkey",
  "google",
  "apple",
] as const;
export type Method = (typeof METHODS)[number];

export interface Config {
  port: number;
  production: boolean;
  databaseUrl: string;
  databaseSchema: string;
  baseUrl: string;
  secret: string;
  trustedOrigins: string[];
  cookieDomain: string | undefined;
  jwtIssuer: string;
  jwtAudience: string;
  passkey: { rpId: string; rpName: string; origins: string[] };
  apple: AppleConfig | undefined;
  google: GoogleConfig | undefined;
  hooks: { url: string | undefined; secret: string | undefined; timeoutMs: number };
  emailTransport: EmailTransport;
  nativeRedirectUrls: string[];
  /** Per-method switches. Google and Apple are on when their keys are set. */
  methods: { emailPassword: boolean; emailOtp: boolean; magicLink: boolean; passkeys: boolean };
  /** Password accounts must verify their email before signing in. */
  emailVerificationRequired: boolean;
  /** Pages the emailed links open; the server appends `?token=`. Unset = Better Auth's own URL. */
  magicLinkUrl: string | undefined;
  resetPasswordUrl: string | undefined;
  verifyEmailUrl: string | undefined;
  rateLimit: {
    enabled: boolean;
    window: number;
    max: number;
    emailWindow: number;
    emailMax: number;
    /** /api/auth-kit/* routes, per client IP and route. */
    nativeWindow: number;
    nativeMax: number;
  };
  deleteAccountConfirm: "none" | "email";
  /** Header a trusted proxy sets with the client IP (e.g. x-forwarded-for); unset = socket address. */
  clientIpHeader: string | undefined;
  /** For X-Forwarded-For: which entry from the right is the client (1 = rightmost). */
  clientIpProxyDepth: number;
  /** Non-fatal problems to log at startup. */
  warnings: string[];
}

export class ConfigError extends Error {}

type Env = Record<string, string | undefined>;

function list(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function int(env: Env, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0)
    throw new ConfigError(`${name} must be a non-negative integer`);
  return n;
}

function bool(env: Env, name: string, fallback: boolean): boolean {
  const raw = env[name]?.trim().toLowerCase();
  if (raw === undefined || raw === "") return fallback;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new ConfigError(`${name} must be true or false`);
}

/** An app page an emailed link opens; the server appends `?token=`. */
function pageUrl(env: Env, name: string, production: boolean): string | undefined {
  const value = env[name]?.trim() || undefined;
  if (!value) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new ConfigError(`${name} must be an absolute URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:")
    throw new ConfigError(`${name} must be an http(s) URL`);
  if (production && parsed.protocol !== "https:")
    throw new ConfigError(`${name} must be https in production`);
  if (parsed.searchParams.has("token"))
    throw new ConfigError(`${name} must not have a token parameter`);
  return value;
}

function required(env: Env, name: string): string {
  const v = env[name];
  if (!v) throw new ConfigError(`${name} is required`);
  return v;
}

/** Turns `\n` escapes back into newlines, so a PEM key fits in one env line. */
function pem(value: string): string {
  return value.includes("\\n") ? value.replace(/\\n/g, "\n") : value;
}

export function loadConfig(env: Env = process.env): Config {
  const production = env.NODE_ENV === "production";
  const baseUrl = required(env, "BETTER_AUTH_URL").replace(/\/$/, "");
  const secret = required(env, "BETTER_AUTH_SECRET");
  if (production && secret.length < 32) {
    throw new ConfigError("BETTER_AUTH_SECRET must be at least 32 characters in production");
  }

  const emailTransport = (env.EMAIL_TRANSPORT ?? "hook") as EmailTransport;
  if (emailTransport !== "hook" && emailTransport !== "console") {
    throw new ConfigError("EMAIL_TRANSPORT must be 'hook' or 'console'");
  }
  if (emailTransport === "console" && production) {
    throw new ConfigError("EMAIL_TRANSPORT=console is refused when NODE_ENV=production");
  }

  const hooksUrl = env.AUTH_HOOKS_URL?.replace(/\/$/, "") || undefined;
  const hooksSecret = env.AUTH_HOOKS_SECRET || undefined;
  if (hooksUrl && !hooksSecret)
    throw new ConfigError("AUTH_HOOKS_SECRET is required with AUTH_HOOKS_URL");
  if (production && !hooksUrl) throw new ConfigError("AUTH_HOOKS_URL is required in production");
  if (emailTransport === "hook" && !hooksUrl) {
    throw new ConfigError(
      "EMAIL_TRANSPORT=hook needs AUTH_HOOKS_URL (or set EMAIL_TRANSPORT=console)",
    );
  }

  const appleVars = ["APPLE_SERVICE_ID", "APPLE_TEAM_ID", "APPLE_KEY_ID", "APPLE_PRIVATE_KEY"];
  const appleSet = appleVars.filter((n) => env[n]);
  if (appleSet.length > 0 && appleSet.length < appleVars.length) {
    const missing = appleVars.filter((n) => !env[n]).join(", ");
    throw new ConfigError(`Apple sign-in is partly configured; missing ${missing}`);
  }
  const apple: AppleConfig | undefined =
    appleSet.length === appleVars.length
      ? {
          serviceId: required(env, "APPLE_SERVICE_ID"),
          bundleIds: list(env.APPLE_BUNDLE_IDS),
          teamId: required(env, "APPLE_TEAM_ID"),
          keyId: required(env, "APPLE_KEY_ID"),
          privateKey: pem(required(env, "APPLE_PRIVATE_KEY")),
          apiBase: (env.APPLE_API_BASE || "https://appleid.apple.com").replace(/\/$/, ""),
        }
      : undefined;

  const googleIds = list(env.GOOGLE_CLIENT_IDS);
  const google: GoogleConfig | undefined =
    googleIds.length > 0
      ? { clientIds: googleIds, clientSecret: env.GOOGLE_CLIENT_SECRET || undefined }
      : undefined;

  const depth = int(env, "CLIENT_IP_PROXY_DEPTH", 1);
  if (depth < 1) throw new ConfigError("CLIENT_IP_PROXY_DEPTH must be at least 1");

  const nativeRedirectUrls = list(env.NATIVE_REDIRECT_URLS);
  const warnings: string[] = [];
  const customSchemes = nativeRedirectUrls.filter((u) => !/^https:\/\//i.test(u));
  if (production && customSchemes.length > 0) {
    warnings.push(
      `NATIVE_REDIRECT_URLS has non-https entries (${customSchemes.join(", ")}). Another app can ` +
        "register a custom scheme and receive one-time tokens and link tickets meant for yours. " +
        "Use https universal links / verified app links.",
    );
  }

  const magicLinkUrl = pageUrl(env, "MAGIC_LINK_URL", production);
  const resetPasswordUrl = pageUrl(env, "RESET_PASSWORD_URL", production);
  const verifyEmailUrl = pageUrl(env, "VERIFY_EMAIL_URL", production);

  const rpId = env.PASSKEY_RP_ID || new URL(baseUrl).hostname;
  const passkeyOrigins = list(env.PASSKEY_ORIGINS);

  const config: Config = {
    port: int(env, "PORT", 3000),
    production,
    databaseUrl: required(env, "DATABASE_URL"),
    databaseSchema: env.DATABASE_SCHEMA || "better_auth",
    baseUrl,
    secret,
    trustedOrigins: list(env.TRUSTED_ORIGINS),
    cookieDomain: env.COOKIE_DOMAIN || undefined,
    jwtIssuer: env.JWT_ISSUER || baseUrl,
    jwtAudience: env.JWT_AUDIENCE || baseUrl,
    passkey: {
      rpId,
      rpName: env.PASSKEY_RP_NAME || rpId,
      origins: passkeyOrigins.length > 0 ? passkeyOrigins : [new URL(baseUrl).origin],
    },
    apple,
    google,
    hooks: {
      url: hooksUrl,
      secret: hooksSecret,
      timeoutMs: int(env, "AUTH_HOOKS_TIMEOUT_MS", 5000),
    },
    emailTransport,
    nativeRedirectUrls,
    methods: {
      emailPassword: bool(env, "EMAIL_PASSWORD_ENABLED", false),
      emailOtp: bool(env, "EMAIL_OTP_ENABLED", false),
      magicLink: bool(env, "MAGIC_LINK_ENABLED", false),
      passkeys: bool(env, "PASSKEYS_ENABLED", false),
    },
    emailVerificationRequired: bool(env, "EMAIL_VERIFICATION_REQUIRED", true),
    magicLinkUrl,
    resetPasswordUrl,
    verifyEmailUrl,
    rateLimit: {
      enabled: env.RATE_LIMIT_ENABLED !== "false",
      window: int(env, "RATE_LIMIT_WINDOW", 60),
      max: int(env, "RATE_LIMIT_MAX", 100),
      emailWindow: int(env, "RATE_LIMIT_EMAIL_WINDOW", 60),
      emailMax: int(env, "RATE_LIMIT_EMAIL_MAX", 3),
      nativeWindow: int(env, "RATE_LIMIT_NATIVE_WINDOW", 60),
      nativeMax: int(env, "RATE_LIMIT_NATIVE_MAX", 10),
    },
    deleteAccountConfirm: env.DELETE_ACCOUNT_CONFIRM === "email" ? "email" : "none",
    clientIpHeader: env.CLIENT_IP_HEADER?.toLowerCase() || undefined,
    clientIpProxyDepth: depth,
    warnings,
  };
  if (enabledMethods(config).length === 0) {
    warnings.push(
      "No sign-in method is enabled. Set EMAIL_PASSWORD_ENABLED, EMAIL_OTP_ENABLED, " +
        "MAGIC_LINK_ENABLED or PASSKEYS_ENABLED to true, or configure Google or Apple.",
    );
  }
  return config;
}

/** Enabled sign-in methods, in `METHODS` order. */
export function enabledMethods(config: Config): Method[] {
  const on: Record<Method, boolean> = {
    "email-password": config.methods.emailPassword,
    "email-otp": config.methods.emailOtp,
    "magic-link": config.methods.magicLink,
    passkey: config.methods.passkeys,
    google: config.google !== undefined,
    apple: config.apple !== undefined,
  };
  return METHODS.filter((m) => on[m]);
}

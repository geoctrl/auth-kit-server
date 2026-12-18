import { AsyncLocalStorage } from "node:async_hooks";
import { passkey } from "@better-auth/passkey";
import { type BetterAuthOptions, type BetterAuthPlugin, betterAuth } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { bearer, emailOTP, jwt, magicLink, oneTimeToken, openAPI } from "better-auth/plugins";
import { AppleApi, AppleClientSecrets } from "./apple.ts";
import type { Config } from "./config.ts";
import {
  consoleLogger,
  type EmailData,
  type EmailType,
  type HookClient,
  type Logger,
} from "./hooks.ts";
import { withParam } from "./native.ts";
import { deferNativeLink } from "./native-link.ts";

export const SIGN_UP_NOT_ALLOWED = "SIGN_UP_NOT_ALLOWED";
export const EMAIL_SEND_FAILED = "EMAIL_SEND_FAILED";
export const OTP_EXPIRES_IN_S = 600;
export const MAGIC_LINK_EXPIRES_IN_S = 600;
export const RESET_PASSWORD_EXPIRES_IN_S = 1800;
export const PASSWORD_MIN = 8;
export const PASSWORD_MAX = 128;
export const CLIENT_IP_HEADER = "x-auth-kit-client-ip";

/** Per-request state the fetch handler reads after Better Auth answers. */
export interface RequestState {
  emailFailed?: boolean;
  /** Email the sign-up gate already allowed in this request (password sign-up asks up front). */
  gateAllowed?: string;
}
export const requestState = new AsyncLocalStorage<RequestState>();

export interface AuthDeps {
  config: Config;
  hooks: HookClient;
  database: BetterAuthOptions["database"];
  logger?: Logger;
  /** Test seam: extra options merged into each social provider (e.g. `verifyIdToken`). */
  socialOverrides?: { apple?: Record<string, unknown>; google?: Record<string, unknown> };
  appleFetch?: typeof fetch;
}

/** Maps Better Auth's provisioning source to the hook's `provider` field. */
export function providerName(source: { method: string; oauth?: { providerId: string } }): string {
  if (source.method === "oauth" && source.oauth) return source.oauth.providerId;
  return source.method;
}

export function createAuth(deps: AuthDeps) {
  const { config, hooks } = deps;
  const logger = deps.logger ?? consoleLogger;

  const apple = config.apple
    ? (() => {
        const secrets = new AppleClientSecrets(config.apple);
        return {
          secrets,
          api: new AppleApi(config.apple, secrets, { logger, fetch: deps.appleFetch }),
        };
      })()
    : undefined;

  async function sendEmail<T extends EmailType>(type: T, to: string, data: EmailData[T]) {
    try {
      await hooks.sendEmail(type, to, data);
    } catch {
      // Better Auth swallows errors thrown from send functions, so flag the
      // request and let the fetch handler turn the response into a 502.
      const state = requestState.getStore();
      if (state) state.emailFailed = true;
      else
        throw new APIError("BAD_GATEWAY", {
          code: EMAIL_SEND_FAILED,
          message: "Couldn't send the email.",
        });
    }
  }

  const socialProviders: NonNullable<BetterAuthOptions["socialProviders"]> = {};
  if (config.apple) {
    socialProviders.apple = {
      clientId: config.apple.serviceId,
      // Placeholder until the first signed secret is installed by `ready()`.
      clientSecret: "pending",
      audience: [config.apple.serviceId, ...config.apple.bundleIds],
      ...deps.socialOverrides?.apple,
    };
  }
  if (config.google) {
    socialProviders.google = {
      clientId: config.google.clientIds,
      clientSecret: config.google.clientSecret ?? "",
      ...deps.socialOverrides?.google,
    };
  }

  // A method that's off has no plugin, so its endpoints don't exist (404).
  const methodPlugins: BetterAuthPlugin[] = [];
  if (config.methods.emailOtp) {
    methodPlugins.push(
      emailOTP({
        expiresIn: OTP_EXPIRES_IN_S,
        otpLength: 6,
        storeOTP: "hashed",
        async sendVerificationOTP({ email, otp, type }) {
          // Other types are refused up front by the auth-kit plugin's before hook.
          if (type !== "sign-in") return;
          await sendEmail("sign-in-code", email, {
            code: otp,
            expiresInMinutes: OTP_EXPIRES_IN_S / 60,
          });
        },
      }),
    );
  }
  if (config.methods.magicLink) {
    methodPlugins.push(
      magicLink({
        expiresIn: MAGIC_LINK_EXPIRES_IN_S,
        storeToken: "hashed",
        async sendMagicLink({ email, url, token }) {
          // With MAGIC_LINK_URL the link opens the app's page (a universal/app link), which
          // verifies the token itself; the client's callbackURL is not used then.
          const link = config.magicLinkUrl ? withParam(config.magicLinkUrl, "token", token) : url;
          await sendEmail("magic-link", email, {
            url: link,
            expiresInMinutes: MAGIC_LINK_EXPIRES_IN_S / 60,
          });
        },
      }),
    );
  }
  if (config.methods.passkeys) {
    methodPlugins.push(
      passkey({
        rpID: config.passkey.rpId,
        rpName: config.passkey.rpName,
        origin: config.passkey.origins,
      }),
    );
  }

  const options = {
    appName: "auth-kit",
    baseURL: config.baseUrl,
    basePath: "/api/auth",
    secret: config.secret,
    database: deps.database,
    trustedOrigins: [...config.trustedOrigins, "https://appleid.apple.com"],
    session: {
      expiresIn: 30 * 24 * 3600,
      updateAge: 24 * 3600,
    },
    account: {
      accountLinking: {
        enabled: true,
        // Better Auth's trustedProviders link even when the provider says the
        // email is unverified. We want "verified email only", so none are trusted.
        trustedProviders: [],
        requireLocalEmailVerified: true,
        allowDifferentEmails: true,
        // Email-code users have no account row, so a linked provider is often the only one.
        // They can always sign in by email again, so losing the last provider never locks them out,
        // unless the app turned every email method off.
        allowUnlinkingAll:
          config.methods.emailOtp || config.methods.magicLink || config.methods.emailPassword,
      },
    },
    user: {
      validateUserInfo: async ({ user, source }) => {
        if (source.action !== "create-user") return;
        const email = typeof user.email === "string" ? user.email : "";
        if (email && requestState.getStore()?.gateAllowed === email.toLowerCase()) return;
        const result = await hooks.canSignUp({ email, provider: providerName(source) });
        if (!result.allow) return { error: SIGN_UP_NOT_ALLOWED, errorDescription: result.message };
      },
      changeEmail: {
        enabled: true,
        sendChangeEmailConfirmation: async ({ user, newEmail, url }) =>
          sendEmail("change-email", user.email, { url, newEmail }),
      },
      deleteUser: {
        enabled: true,
        sendDeleteAccountVerification:
          config.deleteAccountConfirm === "email"
            ? async ({ user, url }) => sendEmail("delete-account", user.email, { url })
            : undefined,
        beforeDelete: async (user) => {
          if (!apple) return;
          const ctx = await authRef.$context;
          const accounts = await ctx.internalAdapter.findAccounts(user.id);
          for (const acc of accounts.filter((a) => a.providerId === "apple")) {
            const token = acc.refreshToken ?? acc.accessToken;
            if (!token) {
              logger.warn("apple account has no token to revoke", { userId: user.id });
              continue;
            }
            const hint = acc.refreshToken ? "refresh_token" : "access_token";
            try {
              await apple.api.revoke(token, hint, apple.api.clientIdFor(acc.idToken));
            } catch (err) {
              // Don't block deletion: the user asked to leave, and the tokens die with
              // the account on our side. Logged for follow-up.
              logger.error("apple revoke failed", {
                userId: user.id,
                error: err instanceof Error ? err.message : String(err),
              });
            }
          }
        },
      },
    },
    emailAndPassword: {
      enabled: config.methods.emailPassword,
      minPasswordLength: PASSWORD_MIN,
      maxPasswordLength: PASSWORD_MAX,
      requireEmailVerification: config.emailVerificationRequired,
      // Required verification means sign-up returns no session (Better Auth then also answers
      // sign-ups for existing emails with the same generic body). Otherwise it signs in.
      autoSignIn: !config.emailVerificationRequired,
      revokeSessionsOnPasswordReset: true,
      resetPasswordTokenExpiresIn: RESET_PASSWORD_EXPIRES_IN_S,
      sendResetPassword: async ({ user, url, token }) => {
        const link = config.resetPasswordUrl
          ? withParam(config.resetPasswordUrl, "token", token)
          : url;
        await sendEmail("reset-password", user.email, {
          url: link,
          expiresInMinutes: RESET_PASSWORD_EXPIRES_IN_S / 60,
        });
      },
    },
    emailVerification: {
      sendOnSignUp: config.methods.emailPassword,
      // Clients resend with POST /send-verification-email; sign-in attempts don't send mail.
      sendOnSignIn: false,
      // The link only verifies; the user then signs in. (Verification tokens are reusable JWTs
      // until they expire, so they must not mint sessions.)
      autoSignInAfterVerification: false,
      sendVerificationEmail: async ({ user, url, token }) => {
        const link = config.verifyEmailUrl ? withParam(config.verifyEmailUrl, "token", token) : url;
        await sendEmail("verify-email", user.email, { url: link });
      },
    },
    databaseHooks: {
      account: {
        create: {
          // Native redirect links wait for the app to confirm (see native-link.ts).
          before: async (account, ctx) => deferNativeLink(config.secret, account, ctx),
        },
      },
      user: {
        create: {
          after: async (user) => {
            // Best effort and off the request path; the backend also creates the row lazily.
            void hooks.userCreated({
              id: user.id,
              email: user.email,
              name: user.name || null,
              emailVerified: user.emailVerified,
              createdAt: new Date(user.createdAt).toISOString(),
            });
          },
        },
      },
    },
    socialProviders,
    rateLimit: {
      enabled: config.rateLimit.enabled,
      window: config.rateLimit.window,
      max: config.rateLimit.max,
      storage: "database",
      customRules: {
        "/email-otp/send-verification-otp": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax,
        },
        "/sign-in/email-otp": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
        // Same budget as the email code: one email per send, three tries per email.
        "/sign-up/email": { window: config.rateLimit.emailWindow, max: config.rateLimit.emailMax },
        "/sign-in/email": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
        "/request-password-reset": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax,
        },
        "/reset-password": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
        "/reset-password/*": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
        "/send-verification-email": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax,
        },
        "/verify-email": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
        "/sign-in/magic-link": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax,
        },
        "/magic-link/verify": {
          window: config.rateLimit.emailWindow,
          max: config.rateLimit.emailMax * 3,
        },
      },
    },
    advanced: {
      // The fetch handler always sets this header itself (see app.ts), so clients can't spoof it.
      ipAddress: { ipAddressHeaders: [CLIENT_IP_HEADER] },
      // Explicit, so the origin/CSRF checks also run under NODE_ENV=test.
      disableOriginCheck: false,
      disableCSRFCheck: false,
      crossSubDomainCookies: config.cookieDomain
        ? { enabled: true, domain: config.cookieDomain }
        : undefined,
      useSecureCookies: config.baseUrl.startsWith("https://"),
    },
    telemetry: { enabled: false },
    plugins: [
      ...methodPlugins,
      bearer(),
      jwt({
        jwks: { keyPairConfig: { alg: "ES256" } },
        jwt: {
          issuer: config.jwtIssuer,
          audience: config.jwtAudience,
          expirationTime: "15m",
          definePayload: ({ user }) => ({
            email: user.email,
            email_verified: user.emailVerified,
            name: user.name || null,
          }),
        },
      }),
      oneTimeToken({ expiresIn: 3, storeToken: "hashed" }),
      openAPI(),
      {
        id: "auth-kit",
        hooks: {
          before: [
            {
              // With verification required, Better Auth turns any 403 from user creation into
              // its generic "check your email" answer, which would hide a gate refusal. So a
              // password sign-up for a new email asks the gate here first.
              matcher: (ctx) => ctx.path === "/sign-up/email",
              handler: createAuthMiddleware(async (ctx) => {
                const email = typeof ctx.body?.email === "string" ? ctx.body.email : "";
                if (!email) return;
                const existing = await ctx.context.internalAdapter.findUserByEmail(email);
                if (existing) return;
                const result = await hooks.canSignUp({ email, provider: "email-password" });
                if (!result.allow) {
                  throw new APIError("FORBIDDEN", {
                    code: SIGN_UP_NOT_ALLOWED,
                    message: result.message,
                  });
                }
                const state = requestState.getStore();
                if (state) state.gateAllowed = email.toLowerCase();
              }),
            },
            {
              // Without RESET_PASSWORD_URL the email opens Better Auth's callback, which needs
              // somewhere to send the token.
              matcher: (ctx) => ctx.path === "/request-password-reset" && !config.resetPasswordUrl,
              handler: createAuthMiddleware(async (ctx) => {
                if (!ctx.body?.redirectTo) {
                  throw new APIError("BAD_REQUEST", {
                    code: "REDIRECT_TO_REQUIRED",
                    message: "redirectTo is required when RESET_PASSWORD_URL is not set.",
                  });
                }
              }),
            },
            {
              // Without MAGIC_LINK_URL the email opens Better Auth's verify URL, which then
              // redirects; with no callbackURL that would land on the auth service's root.
              matcher: (ctx) => ctx.path === "/sign-in/magic-link" && !config.magicLinkUrl,
              handler: createAuthMiddleware(async (ctx) => {
                if (!ctx.body?.callbackURL) {
                  throw new APIError("BAD_REQUEST", {
                    code: "CALLBACK_URL_REQUIRED",
                    message: "callbackURL is required when MAGIC_LINK_URL is not set.",
                  });
                }
              }),
            },
            {
              matcher: (ctx) => ctx.path === "/email-otp/send-verification-otp",
              handler: createAuthMiddleware(async (ctx) => {
                if (ctx.body?.type !== "sign-in") {
                  throw new APIError("BAD_REQUEST", {
                    code: "UNSUPPORTED_OTP_TYPE",
                    message: "Only sign-in codes are supported.",
                  });
                }
              }),
            },
          ],
        },
      } satisfies BetterAuthPlugin,
    ],
  } satisfies BetterAuthOptions;

  const authRef = betterAuth(options);

  /** Installs the first Apple client secret and schedules re-signing. Call once at startup. */
  async function ready(): Promise<{ stop(): void }> {
    if (!apple || !config.apple) return { stop() {} };
    const { secrets } = apple;
    const serviceId = config.apple.serviceId;
    const install = async () => {
      const ctx = await authRef.$context;
      const provider = ctx.socialProviders.find((p) => p.id === "apple");
      if (provider)
        (provider.options as { clientSecret?: string }).clientSecret = await secrets.get(serviceId);
    };
    await install();
    // Check daily; `get` only re-signs inside the refresh window.
    const timer = setInterval(
      () => {
        install().catch((err) =>
          logger.error("apple secret refresh failed", { error: String(err) }),
        );
      },
      24 * 3600 * 1000,
    );
    timer.unref?.();
    return { stop: () => clearInterval(timer) };
  }

  return { auth: authRef, apple, ready, options };
}

export type AuthKit = ReturnType<typeof createAuth>;

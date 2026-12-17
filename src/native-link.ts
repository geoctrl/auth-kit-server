/**
 * Native linking through a redirect provider, bound to the app that started it.
 *
 * 1. POST /api/auth-kit/native/link-intent {provider, redirect, codeChallenge} (bearer)
 *    -> {url, expiresIn}. codeChallenge = base64url(SHA-256(codeVerifier)); the app keeps
 *    the verifier.
 * 2. The app opens `url` in ASWebAuthenticationSession / a Custom Tab. GET .../native/link
 *    consumes the single-use code, starts Better Auth's linkSocial for the user, and gives the
 *    browser a flow cookie.
 * 3. The provider returns to /api/auth/callback/<provider>. Better Auth goes to create the
 *    account; our `account.create.before` hook recognises the flow by its OAuth state and holds
 *    the account back instead (nothing is linked yet).
 * 4. The browser lands on .../native/link/callback, which, in the browser that holds the flow
 *    cookie, mints a single-use ticket and ends at <app link>?result=pending&ticket=<ticket>.
 * 5. The app POSTs /api/auth-kit/native/link-confirm {ticket, codeVerifier} with the same
 *    user's bearer session; only then is the account created.
 *
 * Someone who sends their link URL to a victim can't finish: the ticket lands on the victim's
 * device, and the victim's app has neither the attacker's verifier nor the attacker's session.
 */
import { createHash, randomBytes } from "node:crypto";
import type { GenericEndpointContext } from "better-auth";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";

export const LINK_CODE_TTL_S = 180;
export const LINK_FLOW_TTL_S = 600;
export const LINK_TICKET_TTL_S = 180;
export const LINK_FLOW_COOKIE = "auth-kit-link-flow";
export const LINK_FLOW_COOKIE_PATH = "/api/auth-kit/native/link";

const hash = (v: string) => createHash("sha256").update(v).digest("base64url");
export const ids = {
  code: (code: string) => `auth-kit-link:${hash(code)}`,
  state: (state: string) => `auth-kit-link-state:${hash(state)}`,
  pending: (flowId: string) => `auth-kit-link-pending:${hash(flowId)}`,
  ticket: (ticket: string) => `auth-kit-link-ticket:${hash(ticket)}`,
};

export const random = () => randomBytes(32).toString("base64url");

/** RFC 7636 S256: base64url(SHA-256(verifier)). */
export function s256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

/** 43-128 chars of [A-Za-z0-9-._~], as in RFC 7636. */
export function isValidVerifier(v: unknown): v is string {
  return typeof v === "string" && /^[A-Za-z0-9\-._~]{43,128}$/.test(v);
}
export function isValidChallenge(v: unknown): v is string {
  return typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);
}

/** Saved when the link URL is opened, keyed by the OAuth state. */
export interface LinkFlow {
  flowId: string;
  userId: string;
  codeChallenge: string;
  redirect: string;
}

/** Saved by the hook in place of the account, then moved under the ticket. Encrypted. */
export interface PendingLink {
  userId: string;
  codeChallenge: string;
  redirect: string;
  account: Record<string, unknown>;
}

interface VerificationStore {
  createVerificationValue(v: {
    identifier: string;
    value: string;
    expiresAt: Date;
  }): Promise<unknown>;
  consumeVerificationValue(
    identifier: string,
  ): Promise<{ value: string; expiresAt: Date | string } | null | undefined>;
}

export async function putJson(
  store: VerificationStore,
  identifier: string,
  value: unknown,
  ttlS: number,
) {
  await store.createVerificationValue({
    identifier,
    value: JSON.stringify(value),
    expiresAt: new Date(Date.now() + ttlS * 1000),
  });
}

/** Single-use read: the row is gone afterwards. Expired rows read as null. */
export async function takeJson<T>(store: VerificationStore, identifier: string): Promise<T | null> {
  const row = await store.consumeVerificationValue(identifier);
  if (!row || new Date(row.expiresAt) < new Date()) return null;
  return JSON.parse(row.value) as T;
}

export const encryptJson = (secret: string, v: unknown) =>
  symmetricEncrypt({ key: secret, data: JSON.stringify(v) });
export async function decryptJson<T>(secret: string, data: string): Promise<T | null> {
  try {
    return JSON.parse(await symmetricDecrypt({ key: secret, data })) as T;
  } catch {
    return null;
  }
}

/**
 * `databaseHooks.account.create.before`: when the account comes from a native link flow's
 * OAuth callback, hold it back (return false) and keep it as a pending link.
 */
export async function deferNativeLink(
  secret: string,
  account: Record<string, unknown>,
  ctx: GenericEndpointContext | null | undefined,
): Promise<false | undefined> {
  if (!ctx || ctx.path !== "/callback/:id") return undefined;
  const state = (ctx.query as Record<string, unknown> | undefined)?.state;
  if (typeof state !== "string" || !state) return undefined;
  const store = ctx.context.internalAdapter as unknown as VerificationStore;
  const flow = await takeJson<LinkFlow>(store, ids.state(state));
  if (!flow) return undefined;
  if (flow.userId !== account.userId) return false;
  const pending: PendingLink = {
    userId: flow.userId,
    codeChallenge: flow.codeChallenge,
    redirect: flow.redirect,
    account,
  };
  await putJson(
    store,
    ids.pending(flow.flowId),
    await encryptJson(secret, pending),
    LINK_FLOW_TTL_S,
  );
  return false;
}

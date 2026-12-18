import { createHmac, randomUUID } from "node:crypto";

export const EMAIL_TYPES = [
  "sign-in-code",
  "magic-link",
  "reset-password",
  "verify-email",
  "change-email",
  "delete-account",
  "org-invite",
] as const;
export type EmailType = (typeof EMAIL_TYPES)[number];

export type EmailData = {
  "sign-in-code": { code: string; expiresInMinutes: number };
  "magic-link": { url: string; expiresInMinutes: number };
  "reset-password": { url: string; expiresInMinutes: number };
  "verify-email": { url: string };
  "change-email": { url: string; newEmail: string };
  "delete-account": { url: string };
  "org-invite": { url: string; orgName: string; inviterName: string };
};

export interface CanSignUpBody {
  email: string;
  provider: string;
}
export interface UserCreatedBody {
  id: string;
  email: string;
  name: string | null;
  emailVerified: boolean;
  createdAt: string;
}

export type CanSignUpResult = { allow: true } | { allow: false; message: string };

export class HookError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

export function signHookBody(secret: string, timestamp: number, body: string): string {
  return `v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
}

export interface Logger {
  info(msg: string, meta?: Record<string, unknown>): void;
  warn(msg: string, meta?: Record<string, unknown>): void;
  error(msg: string, meta?: Record<string, unknown>): void;
}

export const consoleLogger: Logger = {
  info: (msg, meta) => console.log(JSON.stringify({ level: "info", msg, ...meta })),
  warn: (msg, meta) => console.warn(JSON.stringify({ level: "warn", msg, ...meta })),
  error: (msg, meta) => console.error(JSON.stringify({ level: "error", msg, ...meta })),
};

export interface HookClientOptions {
  url: string | undefined;
  secret: string | undefined;
  timeoutMs: number;
  emailTransport: "hook" | "console";
  logger?: Logger;
  fetch?: typeof fetch;
  /** Prints console-transport emails. Defaults to stdout. */
  print?: (line: string) => void;
}

/**
 * Signed calls from the auth service to the app backend.
 * Every call: HMAC signature over "<ts>.<body>", an Idempotency-Key that
 * stays the same on the single retry, and a timeout. Codes and links in
 * email bodies are never logged.
 */
export class HookClient {
  private readonly logger: Logger;
  private readonly fetchFn: typeof fetch;

  constructor(private readonly opts: HookClientOptions) {
    this.logger = opts.logger ?? consoleLogger;
    this.fetchFn = opts.fetch ?? fetch;
  }

  get configured(): boolean {
    return Boolean(this.opts.url && this.opts.secret);
  }

  /** POSTs to `<AUTH_HOOKS_URL><path>`; retries once on a network error or 5xx. */
  async call(path: string, payload: unknown): Promise<Response> {
    const { url, secret } = this.opts;
    if (!url || !secret) throw new HookError("auth hooks are not configured");
    const body = JSON.stringify(payload);
    const key = randomUUID();
    let lastError: unknown;
    for (let attempt = 1; attempt <= 2; attempt++) {
      const ts = Math.floor(Date.now() / 1000);
      try {
        const res = await this.fetchFn(`${url}${path}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-auth-kit-timestamp": String(ts),
            "x-auth-kit-signature": signHookBody(secret, ts, body),
            "idempotency-key": key,
          },
          body,
          signal: AbortSignal.timeout(this.opts.timeoutMs),
        });
        if (res.status < 500) return res;
        lastError = new HookError(`hook ${path} returned ${res.status}`, res.status);
      } catch (err) {
        lastError = err;
      }
      this.logger.warn("hook call failed", { path, attempt, error: describe(lastError) });
    }
    throw lastError instanceof HookError ? lastError : new HookError(describe(lastError));
  }

  /** Sign-up gate. Fails closed: any error, bad status or bad body is a denial. */
  async canSignUp(body: CanSignUpBody): Promise<CanSignUpResult> {
    if (!this.configured) return { allow: true };
    try {
      const res = await this.call("/can-sign-up", body);
      if (!res.ok) throw new HookError(`can-sign-up returned ${res.status}`, res.status);
      const json = (await res.json()) as { allow?: unknown; message?: unknown };
      if (json.allow === true) return { allow: true };
      return {
        allow: false,
        message:
          typeof json.message === "string" && json.message ? json.message : "Sign-up is closed.",
      };
    } catch (err) {
      this.logger.error("can-sign-up failed; denying", { error: describe(err) });
      return { allow: false, message: "Sign-up is unavailable right now. Try again later." };
    }
  }

  /** Best effort: never throws. */
  async userCreated(body: UserCreatedBody): Promise<void> {
    if (!this.configured) return;
    try {
      const res = await this.call("/user-created", body);
      if (!res.ok) throw new HookError(`user-created returned ${res.status}`, res.status);
    } catch (err) {
      this.logger.error("user-created failed", { userId: body.id, error: describe(err) });
    }
  }

  /** Throws HookError when the email can't be handed off. */
  async sendEmail<T extends EmailType>(type: T, to: string, data: EmailData[T]): Promise<void> {
    if (this.opts.emailTransport === "console") {
      const print = this.opts.print ?? ((line: string) => console.log(line));
      print(`[auth-kit email] ${JSON.stringify({ type, to, data })}`);
      return;
    }
    let res: Response;
    try {
      res = await this.call("/send-email", { type, to, data });
    } catch (err) {
      this.logger.error("send-email failed", { type, error: describe(err) });
      throw err instanceof HookError ? err : new HookError(describe(err));
    }
    if (!res.ok) {
      this.logger.error("send-email rejected", { type, status: res.status });
      throw new HookError(`send-email returned ${res.status}`, res.status);
    }
  }
}

function describe(err: unknown): string {
  if (err instanceof Error) return err.name === "TimeoutError" ? "timeout" : err.message;
  return String(err);
}

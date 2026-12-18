# auth-kit client contract (v0.1)

What every auth-kit client builds against: [web](https://github.com/geoctrl/auth-kit-web), [iOS](https://github.com/geoctrl/auth-kit-ios), [Android](https://github.com/geoctrl/auth-kit-android) and the [TypeScript backend kit](https://github.com/geoctrl/auth-kit-backend-ts). The machine-readable files in this repo win over this page: [`contract/openapi.json`](../contract/openapi.json), [`contract/claims.schema.json`](../contract/claims.schema.json), [`contract/hooks.schema.json`](../contract/hooks.schema.json) and the contract tests (`test/support/suite.ts`). A contract change lands here and in those files together.

## Versions

- Better Auth **1.7.30**, pinned exactly (all `better-auth` / `@better-auth/*` packages).
- Server image: `ghcr.io/geoctrl/auth-kit-server:<semver>`. Current: **0.1.4** (0.1.4 added email and password, magic link, per-method switches all **off by default**, and `GET /api/auth-kit/config`; 0.1.1 added unlinking the last provider; 0.1.2 added native linking through a redirect provider; 0.1.3 added a confirm step to native linking and request guards — **breaking for native linking**, so iOS and Android require `>=0.1.3 <0.2.0`).
- Clients and `@geoctrl/auth-kit-backend-ts` declare `supportedServer: ">=0.1.0 <0.2.0"` and test against a pinned image tag.

## Base URL and paths

- `AUTH_URL` is the service origin, e.g. `https://auth.fullplate.app` in prod, `http://localhost:3100` in dev.
- Better Auth `basePath` is **`/api/auth`** (the default).
- `GET /health` → `200 {"ok":true,"version":"<server version>"}` (outside Better Auth).
- OpenAPI: `GET /api/auth/open-api/generate-schema`; the server also commits it as `contract/openapi.json`.

## Sessions and tokens

- **Native (iOS, Android):** `bearer` plugin. Every sign-in response carries a `set-auth-token` header: the session token. The app keeps it in Keychain / Keystore and sends `Authorization: Bearer <session token>` to the auth service. The session lasts 30 days and slides (`updateAge` 1 day).
- **Web:** Better Auth cookies. `COOKIE_DOMAIN` (e.g. `fullplate.app`) turns on cross-subdomain cookies so SSR loaders on the app's domain can read the session.
- **For the app backend:** a JWT from `GET /api/auth/token` (`{"token":"<jwt>"}`), authenticated by cookie or bearer session token. Expires in **15 min**. Clients refresh it when under 60 s remain, or once on a 401 from the backend.
- `GET /get-session` also returns a `set-auth-jwt` header with a fresh JWT (jwt plugin behaviour). Clients may use it, but `/token` is the supported way.
- JWKS at `GET /api/auth/jwks`. Algorithm **ES256**, `kid` in the header.

## JWT claims

| Claim                | Type             | Notes                                            |
| -------------------- | ---------------- | ------------------------------------------------ |
| `iss`                | string           | `AUTH_URL` (`JWT_ISSUER` overrides)              |
| `aud`                | string           | `JWT_AUDIENCE`, e.g. `https://api.fullplate.app` |
| `sub`                | string           | our user id (never a provider's id)              |
| `iat`, `exp`         | number           | seconds                                          |
| `email`              | string           |                                                  |
| `email_verified`     | boolean          |                                                  |
| `name`               | string \| null   |                                                  |
| `org_id`, `org_role` | string, optional | B2B only (P3); absent in consumer apps           |

No other claims. [`@geoctrl/auth-kit-backend-ts`](https://github.com/geoctrl/auth-kit-backend-ts) exposes these as `AuthUser { id, email, emailVerified, name, orgId?, orgRole? }`.

## Endpoints the clients call

All under `/api/auth`. Exact request/response shapes come from the server's `contract/openapi.json`; names below are Better Auth 1.7's.

| Flow                                                       | Call                                                                                                                                                                                                              |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Email code: send                                           | `POST /email-otp/send-verification-otp {email, type:"sign-in"}`                                                                                                                                                   |
| Email code: verify                                         | `POST /sign-in/email-otp {email, otp}` → user + session, `set-auth-token` header                                                                                                                                  |
| Apple / Google native                                      | `POST /sign-in/social {provider:"apple"\|"google", idToken:{token, nonce?, accessToken?}}`                                                                                                                        |
| Redirect sign-in (web)                                     | `POST /sign-in/social {provider, callbackURL}` → `{url}`                                                                                                                                                          |
| Redirect sign-in (native)                                  | open `GET /api/auth-kit/native/start?provider=<p>&redirect=<app link>` in ASWebAuthenticationSession / Custom Tab → ends at `<app link>?token=<one-time token>` → `POST /one-time-token/verify {token}` → session |
| Passkey register                                           | `GET /passkey/generate-register-options` → `POST /passkey/verify-registration`                                                                                                                                    |
| Passkey sign-in                                            | `GET /passkey/generate-authenticate-options` → `POST /passkey/verify-authentication`                                                                                                                              |
| Session                                                    | `GET /get-session`                                                                                                                                                                                                |
| JWT                                                        | `GET /token`                                                                                                                                                                                                      |
| Sign out                                                   | `POST /sign-out`                                                                                                                                                                                                  |
| Linked sign-ins                                            | `GET /list-accounts`, `POST /link-social`, `POST /unlink-account {accountId}` (fresh session)                                                                                                                     |
| Apple code handoff (iOS native, right after Apple sign-in) | `POST /api/auth-kit/apple/authorization-code {code}` (bearer or cookie auth). Hands Apple's `authorizationCode` to the server so it can get a refresh token, needed to revoke on deletion.                        |
| Delete account                                             | `POST /delete-user` (Apple tokens revoked in `beforeDelete`)                                                                                                                                                      |

**Native linking through a redirect provider (server 0.1.3+)**, for Apple on Android and any provider without a native SDK. The confirm step stops forced linking: a link URL completed by someone else links nothing.

1. Make a `codeVerifier` (43–128 chars of `[A-Za-z0-9-._~]`, e.g. 32 random bytes base64url), keep it in memory, and send `codeChallenge = base64url-no-pad(SHA-256(codeVerifier))` (43 chars).
2. `POST /api/auth-kit/native/link-intent {provider, redirect, codeChallenge}` with `Authorization: Bearer <session token>` → `200 {url, expiresIn:180}`. Errors: 401; `400 INVALID_REDIRECT`; `400 PROVIDER_NOT_FOUND`; `400 INVALID_CODE_CHALLENGE`.
3. Open `url` in ASWebAuthenticationSession / a Custom Tab, **with cookies kept across the provider round trip** (Better Auth's state cookie and our `auth-kit-link-flow` cookie). The URL carries a single-use 3-minute code, never a session token; the browser never gets a session cookie.
4. Success ends at `<redirect>?result=pending&ticket=<ticket>`. `result=linked` now only means "already linked to this user". Errors end at `<redirect>?error=<code>`: `invalid_link_code`, `session_expired`, `link_failed`, or Better Auth's own (`unable_to_link_account`, `account_already_linked_to_different_user`).
5. `POST /api/auth-kit/native/link-confirm {ticket, codeVerifier}` (bearer, same user) → `200 {linked:true, providerId}`. Errors: 401, `400 INVALID_TICKET`, `403 INVALID_CODE_VERIFIER`, `403 USER_MISMATCH`, `409 ACCOUNT_ALREADY_LINKED`. Any attempt spends the ticket. Only confirm a ticket for a link this app started.
6. Refresh `GET /api/auth/list-accounts`.

**Our own routes' rules (0.1.3+):** every `POST /api/auth-kit/*` needs `Content-Type: application/json` (else `415 UNSUPPORTED_MEDIA_TYPE`) and either no `Origin` or a trusted one (else `403 INVALID_ORIGIN`). All `/api/auth-kit/*` routes are rate limited per IP and route (`429 TOO_MANY_REQUESTS` with `Retry-After`).

`/api/auth-kit/*` are our own routes, outside Better Auth. `redirect` must match one of `NATIVE_REDIRECT_URLS` (prefix match on scheme+host+path); the session token never appears in a URL.

Errors: Better Auth's JSON `{code, message}` with an HTTP status. The sign-up gate's denial is `403 {code:"SIGN_UP_NOT_ALLOWED", message:<backend's message>}`.

## Sign-in methods (server 0.1.4+)

Every method is **off unless the app turns it on**: `EMAIL_PASSWORD_ENABLED`, `EMAIL_OTP_ENABLED`, `MAGIC_LINK_ENABLED`, `PASSKEYS_ENABLED` (true/false, default false); Google and Apple are on when their keys are set. A method that's off has no endpoints (404).

**Clients ask what's on:** `GET /api/auth-kit/config` → `{methods:[…], version}`, a subset of `email-password`, `email-otp`, `magic-link`, `passkey`, `google`, `apple` in that order. Public, `Cache-Control: max-age=300`. Sign-in UIs show only these.

**App pages for email links:** `MAGIC_LINK_URL`, `RESET_PASSWORD_URL`, `VERIFY_EMAIL_URL` (per app; must be http(s), never a custom scheme; https in production). The server emails `<url>?token=T`. Make each one a universal link / app link: the app opens if installed, otherwise the web page handles it. Without them, Better Auth's own URLs are used (web only, allow-listed callbacks). Dev stack: set them when starting compose, e.g. `MAGIC_LINK_URL=http://localhost:5173/auth/magic-link docker compose up -d` (empty = unset).

| Flow               | Calls (under `/api/auth`)                                                                                                                                                                                                                                                                                                                                         |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Magic link         | `POST /sign-in/magic-link {email, name?}` → email. Then the page or app calls `GET /magic-link/verify?token=T` by fetch, **without** `callbackURL` → `200 {token,user,session}` + `set-auth-token` (native) / cookie (web). `400 INVALID_TOKEN`, `403 SIGN_UP_NOT_ALLOWED`. A new user is created (and the gate asked) when the link is used. 10 min, single use. |
| Sign up (password) | `POST /sign-up/email {email, password (8–128), name}` → `200 {token:null, user}`, no session while `EMAIL_VERIFICATION_REQUIRED=true` (default). A taken email gets the same answer and no email. `403 SIGN_UP_NOT_ALLOWED`, `400 PASSWORD_TOO_SHORT/LONG`.                                                                                                       |
| Verify email       | Page/app calls `GET /verify-email?token=T` → `200 {status:true}`; `401 INVALID_TOKEN/TOKEN_EXPIRED`. Verifying does **not** sign in. Resend: `POST /send-verification-email {email}`.                                                                                                                                                                             |
| Sign in (password) | `POST /sign-in/email {email, password}` → `200 {token,user}` + `set-auth-token` + cookie. `401 INVALID_EMAIL_OR_PASSWORD`; `403 EMAIL_NOT_VERIFIED` (offer resend).                                                                                                                                                                                               |
| Forgot password    | `POST /request-password-reset {email}` → always `200`. The page/app then calls `POST /reset-password {token, newPassword}` → `200`; `400 INVALID_TOKEN`. 30 min, single use, signs out **all** sessions, doesn't sign in.                                                                                                                                         |
| Change password    | Signed in: `POST /change-password {currentPassword, newPassword, revokeOtherSessions?}` → `200 {token,user}` (new `set-auth-token` when revoking); `400 INVALID_PASSWORD`.                                                                                                                                                                                        |

New hook values: `send-email` types `magic-link {url, expiresInMinutes:10}` and `reset-password {url, expiresInMinutes:30}`; `can-sign-up` providers `magic-link` and `email-password`. Full detail and every error: server README → "Email and password", "Magic link", "Config for clients".

## Native client notes

- **Apple nonce:** send `idToken.nonce` as the same string set on the Apple request (iOS sets `request.nonce = sha256hex(random)`). The server accepts a nonce claim equal to the sent value or to its SHA-256.
- **Apple first-sign-in name:** `idToken.user = {name:{firstName,lastName}, email?}` on `/sign-in/social`.
- **Passkeys from native apps:** the `generate-*-options` call sets a challenge cookie (`better-auth-passkey`). The app must echo it on the `verify-*` POST, and that POST must carry an HTTP `Origin` header equal to the `AUTH_URL` origin (always trusted) or a `TRUSTED_ORIGINS` entry. The WebAuthn origin inside `clientDataJSON` is checked separately against `PASSKEY_ORIGINS` (`https://<rpID>` on iOS, `android:apk-key-hash:<hash>` on Android).
- Plain bearer POSTs that carry no cookies need no `Origin` header.
- **Send `Origin` only on the passkey `verify-*` POSTs.** If the app reaches the server under a different host than `BETTER_AUTH_URL` (the Android emulator uses `10.0.2.2`, say), an `Origin` on other POSTs gets `403 INVALID_ORIGIN`. Clients let the app override the `Origin` value.
- **Drop the passkey challenge cookie after `verify-*`.** If it stays in the cookie jar, the next POST (sign-out, say) carries a cookie without an `Origin` and gets `403 MISSING_OR_NULL_ORIGIN`. Native clients shouldn't keep a general cookie jar for the auth service at all, only this one cookie for this one round trip.
- **Unlink:** email-code and magic-link users have no account row, so `/list-accounts` can be `[]`. Unlinking the last provider is allowed from server 0.1.1 while an email method is on (users can always sign in by email).
- **Unlink call:** `POST /unlink-account {accountId}`, where `accountId` is the Better Auth account `id` from `/list-accounts` (not `providerId`). It needs a **fresh session** (signed in within `freshAge`, default 1 day); otherwise `403 SESSION_NOT_FRESH`. Apps should ask the user to sign in again, then retry.
- **Delete account:** `POST /delete-user` deletes immediately (no email) → `200 {success:true}`. The session must be under 1 day old, else `400 {code:"SESSION_EXPIRED"}`: sign in again and retry. `DELETE_ACCOUNT_CONFIRM=email` switches a deployment to a confirmation email (`delete-account` type).
- **Email code:** only `type:"sign-in"` is accepted (others → `400 UNSUPPORTED_OTP_TYPE`). Codes last 10 minutes.
- **Session token:** the `set-auth-token` value looks like `<token>.<signature>`. Store and send it whole.

## CORS and cookies (web)

The browser client runs on the app's origin (e.g. `app.fullplate.app`) and calls the auth origin (`auth.fullplate.app`) with `credentials: "include"`. The server must:

- Answer CORS on `/api/auth/*` and `/api/auth-kit/*` for each origin in `TRUSTED_ORIGINS`: echo the origin in `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials: true`, `Vary: Origin`, methods `GET, POST, OPTIONS`, allowed headers `Content-Type, Authorization`, expose `set-auth-token, set-auth-jwt`, and handle preflight `OPTIONS`. Untrusted origins get no CORS headers.
- Set session cookies with `SameSite=Lax`, `Secure` (except on http://localhost), `HttpOnly`, and `Domain=COOKIE_DOMAIN` when set. App and auth service are same-site subdomains, so Lax works.

## Hooks (auth service → app backend)

Base: `AUTH_HOOKS_URL`, e.g. `http://backend:8787/auth-hooks`. All `POST`, JSON.

Headers on every call:

- `X-Auth-Kit-Timestamp: <unix seconds>`
- `X-Auth-Kit-Signature: v1=<hex HMAC-SHA256(AUTH_HOOKS_SECRET, "<timestamp>.<raw body>")>`
- `Idempotency-Key: <uuid>`: the same on a retry

The backend rejects a bad signature or a timestamp more than 300 s off. The service uses a 5 s timeout and one retry (network error or 5xx) with the same key.

| Hook            | Body                                                                                                                                                                                                                          | Response                                                                                         |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `/can-sign-up`  | `{email, provider}` (`provider`: `email-otp`, `apple`, `google`, …)                                                                                                                                                           | `{allow:true}` or `{allow:false, message}`. Fails closed: unreachable = deny.                    |
| `/user-created` | `{id, email, name, emailVerified, createdAt}`                                                                                                                                                                                 | any 2xx. Best effort: the backend must also create its user row lazily on the first JWT it sees. |
| `/send-email`   | `{type, to, data}` (types and `data` shapes in [`contract/hooks.schema.json`](../contract/hooks.schema.json): `sign-in-code`, `magic-link`, `reset-password`, `verify-email`, `change-email`, `delete-account`, `org-invite`) | any 2xx. Failure = the auth call fails with 502 `EMAIL_SEND_FAILED`.                             |

Dev: `EMAIL_TRANSPORT=console` prints emails instead of calling the hook (refused when `NODE_ENV=production`).

## Server config (env)

`PORT` (3000 in the container), `DATABASE_URL`, `DATABASE_SCHEMA` (default `better_auth`), `BETTER_AUTH_URL`, `BETTER_AUTH_SECRET`, `TRUSTED_ORIGINS`, `COOKIE_DOMAIN`, `JWT_AUDIENCE`, `JWT_ISSUER`, `PASSKEY_RP_ID`, `PASSKEY_RP_NAME`, `PASSKEY_ORIGINS` (comma list; includes `android:apk-key-hash:…`), `APPLE_SERVICE_ID`, `APPLE_BUNDLE_IDS`, `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY`, `GOOGLE_CLIENT_IDS` (comma list, web first), `GOOGLE_CLIENT_SECRET`, `AUTH_HOOKS_URL`, `AUTH_HOOKS_SECRET`, `EMAIL_TRANSPORT` (`hook`\|`console`), `NATIVE_REDIRECT_URLS`. A provider is on only when its env vars are set. The server may add vars; the [README](../README.md#configure) lists them all.

## Local dev stack (`compose.yaml`)

| Service                    | Host port |                                                                                                                                                                                      |
| -------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `postgres` (`postgres:17`) | 5434      |                                                                                                                                                                                      |
| `auth` (the image)         | 3100      | `PASSKEY_RP_ID=localhost`                                                                                                                                                            |
| `fake-backend` (Bun)       | 3200      | implements the three hooks, verifies signatures, and exposes `GET /test/emails?to=<email>` (last emails, including codes) and `POST /test/deny` (toggle the gate) **for tests only** |

Run it from a checkout of this repo: `AUTH_PORT=.. BACKEND_PORT=.. PG_PORT=.. docker compose -p <project> up -d --wait --no-build` (`AUTH_KIT_IMAGE` picks the image; default `ghcr.io/geoctrl/auth-kit-server:<current version>`). Dev defaults: `PASSKEY_ORIGINS` includes `https://localhost` and `android:apk-key-hash:authkit-contract-test`; `JWT_AUDIENCE` is `http://localhost:<BACKEND_PORT>`; `NATIVE_REDIRECT_URLS` is `authkit-dev://auth/callback,https://localhost/native/callback`. Fake-backend helpers (`/test/emails`, `/test/deny`, `/test/fail-email`, `/test/users-created`, `/test/sign-up-checks`, `/test/reset`) are in the [README](../README.md#image-and-local-stack).

Client integration tests bring this stack up with the pinned image tag, sign in with an email code read from `fake-backend`, and call `/token`.

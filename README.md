# auth-kit server

The auth service for auth-kit apps: Bun + [Better Auth](https://better-auth.com) **1.7.30** (pinned), Postgres, shipped as the Docker image `ghcr.io/geoctrl/auth-kit-server:<version>`. One instance per app. It owns the contract every client builds against: [`docs/contract.md`](docs/contract.md) for client authors, plus the machine-readable files in `contract/`.

What it does: email and password, email-code and magic-link sign-in, Apple and Google (native ID token and redirect), passkeys, bearer sessions for native apps, 15-minute ES256 JWTs for the app backend, account linking, account deletion with Apple token revoke, and signed HTTP hooks to the app backend (`can-sign-up`, `user-created`, `send-email`).

## Install

```sh
bun install
cp .env.example .env
docker compose -p authkit-server up -d postgres fake-backend   # or the full stack, below
bun run migrate
bun run dev
```

Requires Bun 1.3.10+ and Docker.

### Image and local stack

```sh
docker build -t ghcr.io/geoctrl/auth-kit-server:0.1.4 .
docker compose -p authkit-server up -d --wait
curl localhost:3100/health    # {"ok":true,"version":"0.1.4"}
```

`compose.yaml` runs `postgres:17`, `auth` (the image) and `fake-backend`. Host ports come from `AUTH_PORT` (3100), `BACKEND_PORT` (3200) and `PG_PORT` (5434), so several stacks can run side by side with different `-p` project names. `AUTH_KIT_IMAGE` picks the image tag.

`fake-backend` implements the three hooks, checks signatures, and has test-only helpers:

| Call                               | What                                                                        |
| ---------------------------------- | --------------------------------------------------------------------------- |
| `GET /test/emails?to=<email>`      | emails received, newest first (`{emails:[{type,to,data}]}`), codes included |
| `POST /test/deny {deny, message?}` | turn the sign-up gate on/off (no body toggles)                              |
| `POST /test/fail-email {fail}`     | make `send-email` answer 503                                                |
| `GET /test/users-created?email=`   | `user-created` bodies received                                              |
| `GET /test/sign-up-checks`         | `can-sign-up` bodies received                                               |
| `POST /test/reset`                 | clear everything                                                            |

The container runs pending migrations and then serves. `docker run ... ghcr.io/geoctrl/auth-kit-server:0.1.4 migrate` runs migrations only. Set `MIGRATE_ON_START=false` to skip them at start.

## Configure

All configuration is env. `.env.example` lists every variable with comments.

**Each app turns on the sign-in methods it wants; nothing is on by default** (since 0.1.4):

| Method             | Turned on by                                         | `GET /api/auth-kit/config` name |
| ------------------ | ---------------------------------------------------- | ------------------------------- |
| Email and password | `EMAIL_PASSWORD_ENABLED=true`                        | `email-password`                |
| Email code         | `EMAIL_OTP_ENABLED=true`                             | `email-otp`                     |
| Magic link         | `MAGIC_LINK_ENABLED=true` (and see `MAGIC_LINK_URL`) | `magic-link`                    |
| Passkeys           | `PASSKEYS_ENABLED=true`                              | `passkey`                       |
| Google             | `GOOGLE_CLIENT_IDS` set                              | `google`                        |
| Apple              | all four `APPLE_*` key variables set                 | `apple`                         |

The switches take `true` or `false`; anything else stops startup. A method that's off has no plugin loaded, so its endpoints answer 404. Startup logs `sign-in methods {enabled:[…]}` and warns when none is on.

Turning a method on later needs no manual database step: startup migrations (`MIGRATE_ON_START`, default on; or run `migrate`) create whatever its plugin needs, such as the `passkey` table. Turning a method off never drops tables or data; turn it back on and existing passkeys work again. Email and password keeps password hashes in the existing `account` table (provider `credential`); email code and magic link use the shared `verification` table. None of them needs a table of its own.

| Var                                                                                        | Default                     | Notes                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------ | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PORT`                                                                                     | 3000                        |                                                                                                                                                                                  |
| `DATABASE_URL`                                                                             | required                    |                                                                                                                                                                                  |
| `DATABASE_SCHEMA`                                                                          | `better_auth`               | created if missing; app tables stay in `public`                                                                                                                                  |
| `BETTER_AUTH_URL`                                                                          | required                    | public origin of this service (`AUTH_URL`)                                                                                                                                       |
| `BETTER_AUTH_SECRET`                                                                       | required                    | ≥32 chars in production                                                                                                                                                          |
| `TRUSTED_ORIGINS`                                                                          |                             | comma list of web origins; also the CORS allow-list                                                                                                                              |
| `COOKIE_DOMAIN`                                                                            |                             | e.g. `fullplate.app`; turns on cross-subdomain cookies                                                                                                                           |
| `JWT_ISSUER` / `JWT_AUDIENCE`                                                              | `BETTER_AUTH_URL`           |                                                                                                                                                                                  |
| `PASSKEY_RP_ID` / `PASSKEY_RP_NAME`                                                        | host of `BETTER_AUTH_URL`   |                                                                                                                                                                                  |
| `PASSKEY_ORIGINS`                                                                          | origin of `BETTER_AUTH_URL` | comma list; include `https://<rpID>` for iOS and `android:apk-key-hash:<hash>` for Android                                                                                       |
| `APPLE_SERVICE_ID`, `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY`                   |                             | all four or none; `.p8` contents, `\n` allowed                                                                                                                                   |
| `APPLE_BUNDLE_IDS`                                                                         |                             | comma list; accepted ID-token audiences and the client id for native code exchange                                                                                               |
| `APPLE_API_BASE`                                                                           | `https://appleid.apple.com` | for tests                                                                                                                                                                        |
| `GOOGLE_CLIENT_IDS`                                                                        |                             | comma list, web first; `GOOGLE_CLIENT_SECRET` for the redirect flow                                                                                                              |
| `AUTH_HOOKS_URL`, `AUTH_HOOKS_SECRET`                                                      |                             | required in production                                                                                                                                                           |
| `AUTH_HOOKS_TIMEOUT_MS`                                                                    | 5000                        |                                                                                                                                                                                  |
| `EMAIL_TRANSPORT`                                                                          | `hook`                      | `console` prints emails (refused in production)                                                                                                                                  |
| `EMAIL_PASSWORD_ENABLED` / `EMAIL_OTP_ENABLED` / `MAGIC_LINK_ENABLED` / `PASSKEYS_ENABLED` | `false`                     | per-method switches, see above                                                                                                                                                   |
| `EMAIL_VERIFICATION_REQUIRED`                                                              | `true`                      | password accounts must verify their email before they can sign in                                                                                                                |
| `RESET_PASSWORD_URL` / `VERIFY_EMAIL_URL`                                                  |                             | app pages the reset and verification links open (`?token=` appended); same rules as `MAGIC_LINK_URL`. Unset: Better Auth's own URLs                                              |
| `MAGIC_LINK_URL`                                                                           |                             | app page the magic link opens; the server appends `?token=`. Absolute http(s) URL, https in production. Unset: Better Auth's verify URL (web only)                               |
| `NATIVE_REDIRECT_URLS`                                                                     |                             | allowed app links for the native handoff                                                                                                                                         |
| `RATE_LIMIT_ENABLED`                                                                       | `true`                      | per client IP, stored in Postgres                                                                                                                                                |
| `RATE_LIMIT_WINDOW` / `RATE_LIMIT_MAX`                                                     | 60 / 100                    | all endpoints                                                                                                                                                                    |
| `RATE_LIMIT_EMAIL_WINDOW` / `RATE_LIMIT_EMAIL_MAX`                                         | 60 / 3                      | send-code (and 3× that for sign-in with a code)                                                                                                                                  |
| `RATE_LIMIT_NATIVE_WINDOW` / `RATE_LIMIT_NATIVE_MAX`                                       | 60 / 10                     | each `/api/auth-kit/*` route, per client IP; in memory per instance; `429 TOO_MANY_REQUESTS` with `Retry-After`                                                                  |
| `CLIENT_IP_HEADER`                                                                         |                             | header your trusted proxy sets with the client IP. Unset = the socket address, and client-sent IP headers are ignored. See [Client IP behind a proxy](#client-ip-behind-a-proxy) |
| `CLIENT_IP_PROXY_DEPTH`                                                                    | 1                           | for `x-forwarded-for` only: take the Nth entry from the right (1 = the address your outermost proxy saw)                                                                         |
| `DELETE_ACCOUNT_CONFIRM`                                                                   | `none`                      | `email` sends a `delete-account` email instead of deleting at once                                                                                                               |
| `MIGRATE_ON_START`                                                                         | `true`                      |                                                                                                                                                                                  |

The dev compose stack raises the rate limits so client test suites don't trip them.

### Client IP behind a proxy

Rate limits are per client IP, so the IP must be one the client can't choose.

- **No proxy:** leave `CLIENT_IP_HEADER` unset. The socket address is used and any `X-Forwarded-For` the client sends is ignored.
- **`x-forwarded-for`:** each proxy appends the address it saw, so everything left of your own proxies is client-controlled. The service takes the entry `CLIENT_IP_PROXY_DEPTH` places from the right: `1` when one proxy (say Traefik) sits in front, `2` for CDN → load balancer → service, and so on.
- **Single-value headers** (`cf-connecting-ip`, `x-real-ip`): trusted as-is. Use them only if your proxy overwrites them.
- A value that isn't a valid IP falls back to the socket address.

### Native redirect links: use https

`NATIVE_REDIRECT_URLS` should be https universal links (iOS) / verified app links (Android), e.g. `https://fullplate.app/native/callback`. Another app can register a custom scheme (`fullplate://`) and receive the one-time token or link ticket meant for yours (Android Custom Tabs in particular). In production the service logs a warning at startup for each non-https entry.

## Use

Base path `/api/auth` (Better Auth). Full shapes: `contract/openapi.json` (also served at `GET /api/auth/open-api/generate-schema`). The contract notes for clients are in [`docs/contract.md`](docs/contract.md).

### Sessions

- **Native:** every sign-in response has a `set-auth-token` header. Keep it; send `Authorization: Bearer <token>`. 30-day sessions, sliding daily.
- **Web:** cookies, `HttpOnly; SameSite=Lax`, `Secure` on https, `Domain=COOKIE_DOMAIN` when set.
- **Backend JWT:** `GET /api/auth/token` → `{token}`. ES256, `kid` header, 15 minutes, keys at `GET /api/auth/jwks`. Claims: exactly `contract/claims.schema.json` (`iss, aud, sub, iat, exp, email, email_verified, name`). `GET /api/auth/get-session` also returns a fresh JWT in a `set-auth-jwt` header.

### CORS

For each origin in `TRUSTED_ORIGINS`, on `/api/auth/*` and `/api/auth-kit/*`: the origin echoed, credentials allowed, `Vary: Origin`, methods `GET, POST, OPTIONS`, headers `Content-Type, Authorization`, `set-auth-token, set-auth-jwt` exposed, and preflight answered. Other origins get no CORS headers.

### Origin header (native clients)

Better Auth checks the `Origin` header only on POSTs that carry a `Cookie` header. Plain bearer calls need none. A native client that echoes a cookie (the passkey challenge cookie `better-auth-passkey`) must also send `Origin`, set to the auth service's own origin (`BETTER_AUTH_URL`, always trusted) or any `TRUSTED_ORIGINS` entry. Without it the call is `403`.

### Passkeys

`GET /passkey/generate-register-options` (signed in) → `POST /passkey/verify-registration {response, name?}`; `GET /passkey/generate-authenticate-options` → `POST /passkey/verify-authentication {response}`. Echo the `better-auth-passkey` cookie from the options call into the verify call, with `Origin` as above. The credential's `clientDataJSON.origin` must be in `PASSKEY_ORIGINS`: `https://<rpID>` from iOS, `android:apk-key-hash:<hash>` from Android, the page origin on the web.

### Apple

- Native: `POST /sign-in/social {provider:"apple", idToken:{token, nonce, user:{name:{firstName,lastName}}}}`. Send the name on the first sign-in; it's saved then, and Apple never sends it again. The nonce may be the raw value or its SHA-256 hex.
- Then `POST /api/auth-kit/apple/authorization-code {code, clientId?}` (bearer) with the `authorizationCode` from `ASAuthorizationAppleIDCredential`. The server exchanges it for a refresh token so it can revoke it when the account is deleted. `clientId` defaults to the first `APPLE_BUNDLE_IDS` entry. Errors: `401`, `400 INVALID_CODE | ACCOUNT_MISMATCH | ACCOUNT_NOT_FOUND | INVALID_CLIENT_ID`, `404` when Apple is off.
- The client secret JWT is signed from the `.p8` at startup (150-day lifetime) and re-signed 30 days before it expires.
- Redirect sign-in (web, Android) stores Apple's refresh token itself.

### Native redirect handoff

Open `GET /api/auth-kit/native/start?provider=<apple|google>&redirect=<app link>` in `ASWebAuthenticationSession` / a Custom Tab. After the provider, the browser lands on `<app link>?token=<one-time token>` (or `?error=<code>`). Swap it with `POST /api/auth/one-time-token/verify {token}` → session and `set-auth-token`. Tokens are single-use and last 3 minutes. `redirect` must match `NATIVE_REDIRECT_URLS` (same scheme and host, path prefix); otherwise `400 INVALID_REDIRECT`.

### Native linking through a redirect provider (since 0.1.2; confirm step since 0.1.3)

Lets a signed-in native app link a provider that has no native SDK on that platform (Apple on Android, or any redirect-only provider) in `ASWebAuthenticationSession` / a Custom Tab. Since 0.1.3 nothing is linked until the app that started the flow confirms it, so a link URL sent to someone else links nothing.

1. Make a PKCE-style pair: `codeVerifier` = 43–128 random chars from `[A-Za-z0-9-._~]` (e.g. 32 random bytes, base64url); `codeChallenge` = base64url(SHA-256(`codeVerifier`)), no padding (43 chars). Keep the verifier in memory.
2. `POST /api/auth-kit/native/link-intent {provider, redirect, codeChallenge}` with `Authorization: Bearer <session token>` → `200 {url, expiresIn: 180}`. Errors: `401`, `400 INVALID_REDIRECT` (not in `NATIVE_REDIRECT_URLS`), `400 PROVIDER_NOT_FOUND`, `400 INVALID_CODE_CHALLENGE`.
3. Open `url` in the browser session. It holds a single-use code (3 minutes, stored hashed; the session token stays encrypted server-side, never in a URL). The server starts Better Auth's link flow and sends the browser to the provider. The browser gets the OAuth state cookie and an `auth-kit-link-flow` cookie, never a session cookie.
4. After the provider, Better Auth holds the new account back and the browser ends at the app link:
   - `<redirect>?result=pending&ticket=<ticket>`: go to step 5. The ticket is single-use, lasts 3 minutes and is useless without the verifier and the same user's session.
   - `<redirect>?result=linked`: the provider account was already linked to this user (nothing new).
   - `<redirect>?error=<code>`: `invalid_link_code` (used, expired or unknown), `session_expired` (signed out since step 2), `link_failed`, or Better Auth's own, such as `unable_to_link_account` (the provider says the email is unverified, or the browser lost the flow cookie) and `account_already_linked_to_different_user`.
5. `POST /api/auth-kit/native/link-confirm {ticket, codeVerifier}` with the same user's bearer session → `200 {linked: true, providerId}`. Errors: `401`; `400 INVALID_TICKET` (unknown, used or expired); `403 INVALID_CODE_VERIFIER`; `403 USER_MISMATCH`; `409 ACCOUNT_ALREADY_LINKED` (linked to another user meanwhile). Any attempt spends the ticket. Only confirm a ticket for a link your app started (you have its verifier); ignore one that arrives otherwise.
6. Refresh `GET /api/auth/list-accounts`.

A bad code with a redirect that isn't allow-listed answers `400` JSON instead of redirecting. Linking needs a provider email marked verified; it may differ from the user's.

### Request rules for `/api/auth-kit/*`

- POST bodies must be `Content-Type: application/json`; otherwise `415 UNSUPPORTED_MEDIA_TYPE`.
- An `Origin` header, if sent, must be the service's own origin or in `TRUSTED_ORIGINS`; otherwise `403 INVALID_ORIGIN`. Native clients can leave it out.
- Rate limited per client IP and route (`RATE_LIMIT_NATIVE_*`): `429 TOO_MANY_REQUESTS` with `Retry-After`.

### Account deletion

`POST /api/auth/delete-user {}` with the session.

- **Default (`DELETE_ACCOUNT_CONFIRM=none`):** deletes at once, no email: `200 {success:true, message:"User deleted"}`. The session must be **less than 1 day old**; otherwise `400 {code:"SESSION_EXPIRED"}`, and the client signs the user in again (any method) and retries.
- **`DELETE_ACCOUNT_CONFIRM=email`:** sends a `delete-account` email with a link to `/api/auth/delete-user/callback?token=…` and answers `200 {success:true, message:"Verification email sent"}`. The user is deleted when the link is opened.
- Apple tokens are revoked first; a revoke failure is logged and doesn't block deletion.

### Config for clients

`GET /api/auth-kit/config` → `{methods: ["email-password", "email-otp", "magic-link", "passkey", "google", "apple"], version}`, listing only what's on, always in that order. Public, no auth, not rate limited, `Cache-Control: public, max-age=300`. Clients use it to show the right buttons.

### Email and password

On with `EMAIL_PASSWORD_ENABLED=true`. Passwords are 8 to 128 characters, hashed with Better Auth's scrypt, and never logged. Sign-up, sign-in, reset requests and resends share the email-code rate limits: `max` per window and client IP for anything that sends an email, `3×max` for sign-in and token checks.

- **Sign up:** `POST /sign-up/email {email, password, name, callbackURL?}`. For a new email the backend's `can-sign-up` is asked first with `{email, provider:"email-password"}`; if it says no, the answer is `403 {code:"SIGN_UP_NOT_ALLOWED", message}`. Otherwise the backend gets a `verify-email` email.
  - With `EMAIL_VERIFICATION_REQUIRED=true` (default): `200 {token:null, user}` and no session. A taken email gets the same answer, with no email sent and no gate check, so sign-up doesn't reveal who has an account. Show "check your email" either way.
  - With `EMAIL_VERIFICATION_REQUIRED=false`: `200 {token, user}` with `set-auth-token` and the cookie; a taken email is `422 USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL`.
  - If the verification email fails to send, sign-up still answers 200 (the user exists): offer "resend".
- **Verify:** the email link verifies the address but doesn't sign in.
  - With `VERIFY_EMAIL_URL`, it opens `VERIFY_EMAIL_URL?token=…`; the page or app calls `GET /verify-email?token=…` by fetch → `200 {status:true}`, or `401 {code:"INVALID_TOKEN" | "TOKEN_EXPIRED"}`.
  - Without it, the link is `<BETTER_AUTH_URL>/api/auth/verify-email?token=…&callbackURL=<sign-up callbackURL>` and redirects there (errors add `?error=`). `callbackURL` must be relative or on `TRUSTED_ORIGINS`.
  - Resend: `POST /send-verification-email {email, callbackURL?}` → `200`.
- **Sign in:** `POST /sign-in/email {email, password}` → `200 {token, user}` with `set-auth-token` and the cookie. `401 INVALID_EMAIL_OR_PASSWORD` for a wrong email or password; `403 EMAIL_NOT_VERIFIED` while verification is required and pending (no email is sent; use resend).
- **Forgot password:** `POST /request-password-reset {email, redirectTo?}` → always `200 {status:true, message}`; the backend gets `reset-password {url, expiresInMinutes:30}` only if the user exists.
  - With `RESET_PASSWORD_URL`, the link is `RESET_PASSWORD_URL?token=…`.
  - Without it, `redirectTo` is required (`400 REDIRECT_TO_REQUIRED`) and must be allow-listed (`403`). The link opens `/api/auth/reset-password/<token>`, which redirects to `redirectTo?token=…` (or `?error=INVALID_TOKEN`).
  - Then `POST /reset-password {token, newPassword}` → `200 {status:true}`, or `400 INVALID_TOKEN` (unknown, used or expired; single use). A reset signs out every session the user has, and creates a password for a user who signed up with a provider. It doesn't sign in: sign in with the new password.
- **Change password** (signed in): `POST /change-password {currentPassword, newPassword, revokeOtherSessions?}` → `200 {token, user}`; with `revokeOtherSessions: true` the other sessions end and `set-auth-token` carries the new token. `400 INVALID_PASSWORD` for a wrong current password.

A password account whose email isn't verified is never linked to a social sign-in with the same email (`401 OAUTH_LINK_ERROR`, "account not linked"). Proving the email with a magic link or email code removes access added before the proof, including that password, and marks the email verified.

### Magic link

`POST /sign-in/magic-link {email, name?, callbackURL?, newUserCallbackURL?, errorCallbackURL?}` → `200 {status:true}`, and the backend gets `send-email` `{type:"magic-link", data:{url, expiresInMinutes:10}}`. The link is single use, lasts 10 minutes, is stored hashed and is never logged. Send and verify share the email-code rate limits (`RATE_LIMIT_EMAIL_*`: `max` sends and `3×max` verify attempts per window and client IP). If the backend can't send the email: `502 EMAIL_SEND_FAILED`.

The user is created when the link is used, not when it's sent: `can-sign-up` is asked then, with `{email, provider:"magic-link"}`. New users start with a verified email. If an existing user's email isn't verified yet, the link proves it. Better Auth marks it verified and first removes the user's linked accounts and sessions, since those were made before anyone proved they owned the mailbox (same as an email code).

**With `MAGIC_LINK_URL` (recommended; web and native).** The email links to `MAGIC_LINK_URL?token=<token>`, say `https://my.fullplate.app/auth/magic-link?token=…`. Make that page a universal/app link. Whichever opens it calls:

`GET /api/auth/magic-link/verify?token=<token>` (no `callbackURL`), by fetch.

- `200 {token, user, session}` with a `set-auth-token` header (native: keep it as the bearer token) and the session cookie (web: send it with `credentials: "include"` from a `TRUSTED_ORIGINS` page).
- `400 {code:"INVALID_TOKEN"}`: unknown, used or expired.
- `403 {code:"SIGN_UP_NOT_ALLOWED", message}`: the gate said no.
- `429`: too many attempts.

Opening the link runs no request on its own, so mail scanners that prefetch links don't use it up (they don't run the page's script). In this mode the email ignores the client's `callbackURL` values; any that are sent must still be allow-listed. The token is the only credential in the URL and is spent on first use; the session token is never in a URL.

**Without `MAGIC_LINK_URL` (web only).** `callbackURL` is required (`400 CALLBACK_URL_REQUIRED`). All three callback URLs must be relative or on `TRUSTED_ORIGINS` (`403`), both when sending and when the link is opened. The email links to `<BETTER_AUTH_URL>/api/auth/magic-link/verify?token=…&callbackURL=…`. Opening it sets the session cookie and redirects to `newUserCallbackURL` (new user) or `callbackURL`. On failure it redirects to `errorCallbackURL` (or `callbackURL`) with `?error=INVALID_TOKEN` or `?error=SIGN_UP_NOT_ALLOWED&error_description=…`. A mail scanner that opens links can use up the token in this mode, which is one more reason to set `MAGIC_LINK_URL`.

### Email codes

`POST /email-otp/send-verification-otp {email, type:"sign-in"}` → the backend gets `send-email` `{type:"sign-in-code", data:{code, expiresInMinutes:10}}`. Only `type:"sign-in"` is accepted (`400 UNSUPPORTED_OTP_TYPE`). `POST /sign-in/email-otp {email, otp}` signs in, creating the user if new (gate permitting). If the backend can't send the email: `502 EMAIL_SEND_FAILED`.

### Hooks

Bodies: `contract/hooks.schema.json`. Every call is signed (`X-Auth-Kit-Timestamp`, `X-Auth-Kit-Signature: v1=<hex HMAC-SHA256(secret, "<ts>.<body>")>`) and has an `Idempotency-Key`, reused on the one retry (network error or 5xx). `can-sign-up` runs before any new user is created (email and password, email code, magic link, Apple, Google) and fails closed; a denial is `403 {code:"SIGN_UP_NOT_ALLOWED", message:<backend's message>}`. Linking a sign-in to an existing user doesn't ask the gate. `user-created` is best effort and doesn't block sign-in.

### Account linking

A social sign-in links to an existing user with the same email only when the provider says the email is verified and the local email is verified too. No provider skips this check. To connect an account with a different email (an Apple relay address, say), use `POST /link-social` while signed in.

`GET /list-accounts` lists linked providers. Email-code users have no account row of their own, so a linked provider is often the only entry. `POST /unlink-account {accountId}` (the `id` from `/list-accounts`, not `providerId`; session under a day old, else 403 `SESSION_NOT_FRESH`) may remove it anyway (`allowUnlinkingAll`): the user can always sign in again by email. That holds only while email and password, email code or magic link is on (a password reset sets a password for users without one); with all three off, removing the last linked provider is refused (`400 FAILED_TO_UNLINK_LAST_ACCOUNT`). Since 0.1.1; 0.1.0 answered `400 FAILED_TO_UNLINK_LAST_ACCOUNT`.

### Other routes

`GET /health` → `{ok:true, version}`. The `/api/auth-kit/*` routes aren't in the OpenAPI file; they're documented above.

## Supported clients

This is server **0.1.x**. Clients declare `supportedServer: ">=0.1.0 <0.2.0"`.

## Develop

```sh
bun run check            # typecheck + lint + openapi:check + unit tests
bun run test             # unit tests (includes the contract suite in-process, memory DB)
bun run test:contract    # builds the image, brings up compose (project authkit-server-contract), runs the contract suite over HTTP
bun run openapi          # regenerate contract/openapi.json after changing plugins or Better Auth
```

The contract suite (`test/support/suite.ts`) runs twice: in-process and against the image. It covers email-code sign-in through fake-backend, bearer sessions, `/token` verified against `/jwks` and the claims schema, the sign-up gate, `user-created`, `send-email` failure, passkey registration and sign-in with a software authenticator (iOS origin, Android `apk-key-hash` origin, missing `Origin` refused), the one-time-token handoff, account deletion, CORS and cookie attributes, and the schema the tables live in.

Release: bump `version` in `package.json` and `VERSION` in `src/config.ts`, run `bun run openapi` and `bun run test:contract`, tag `vX.Y.Z`, build `ghcr.io/geoctrl/auth-kit-server:X.Y.Z`.

## Passkey spike

`.env.passkey-spike.example` and `templates/well-known/` hold what the real-device spike needs (`rpID=fullplate.app`). The well-known files are served by the app's domain, not by this service.

## License

MIT. See [LICENSE](LICENSE).

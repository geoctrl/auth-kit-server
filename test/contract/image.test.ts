/**
 * Contract tests against the built image, Postgres and fake-backend.
 * Run with `bun run test:contract` (builds the image and brings up compose).
 */
import { describe, expect, test } from "bun:test";
import { Client } from "pg";
import {
  AuthClient,
  FakeBackendClient,
  signInWithEmailCode,
  uniqueEmail,
} from "../support/client.ts";
import { contractSuite } from "../support/suite.ts";

const AUTH = process.env.CONTRACT_AUTH_URL;
const BACKEND = process.env.CONTRACT_BACKEND_URL;
const PG = process.env.CONTRACT_DATABASE_URL;
const ANDROID = process.env.CONTRACT_ANDROID_ORIGIN ?? "android:apk-key-hash:authkit-contract-test";

if (!AUTH || !BACKEND) {
  describe.skip("contract (image) — set CONTRACT_AUTH_URL and CONTRACT_BACKEND_URL", () => {
    test("skipped", () => {});
  });
} else {
  const client = new AuthClient(AUTH, (input, init) => fetch(input, init));
  const backend = new FakeBackendClient(BACKEND, (input, init) => fetch(input, init));

  contractSuite(`contract (image at ${AUTH})`, () => ({
    client,
    backend,
    baseUrl: AUTH,
    issuer: AUTH,
    audience: process.env.CONTRACT_JWT_AUDIENCE ?? BACKEND,
    rpId: "localhost",
    trustedOrigin: "http://localhost:5173",
    nativeRedirect: "authkit-dev://auth/callback",
    androidOrigin: ANDROID,
    insertAccount: async (userId, providerId, accountId) => {
      if (!PG) throw new Error("CONTRACT_DATABASE_URL is required");
      const db = new Client({ connectionString: PG });
      await db.connect();
      try {
        await db.query(
          `insert into better_auth.account (id, "accountId", "providerId", "userId", "createdAt", "updatedAt")
           values ($1, $2, $3, $4, now(), now())`,
          [crypto.randomUUID(), accountId, providerId, userId],
        );
      } finally {
        await db.end();
      }
    },
  }));

  describe.if(Boolean(PG))("database", () => {
    test("Better Auth tables live in the better_auth schema, nothing in public", async () => {
      const db = new Client({ connectionString: PG });
      await db.connect();
      try {
        const { rows } = await db.query<{ table_schema: string; table_name: string }>(
          "select table_schema, table_name from information_schema.tables where table_schema in ('better_auth','public') order by 1, 2",
        );
        const ours = rows.filter((r) => r.table_schema === "better_auth").map((r) => r.table_name);
        expect(ours).toEqual(
          expect.arrayContaining([
            "user",
            "session",
            "account",
            "verification",
            "passkey",
            "jwks",
            "rateLimit",
          ]),
        );
        expect(rows.filter((r) => r.table_schema === "public")).toEqual([]);
      } finally {
        await db.end();
      }
    });

    test("delete-user with a session older than 1 day: 400 SESSION_EXPIRED", async () => {
      const s = await signInWithEmailCode(client, backend, uniqueEmail("stale"));
      const db = new Client({ connectionString: PG });
      await db.connect();
      try {
        await db.query(
          `update better_auth.session set "createdAt" = now() - interval '2 days' where "userId" = $1`,
          [s.user.id],
        );
      } finally {
        await db.end();
      }
      const res = await client.post("/api/auth/delete-user", {}, { bearer: s.token });
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ code: "SESSION_EXPIRED" });
    });
  });
}

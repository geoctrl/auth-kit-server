import { BASE, createHarness } from "../support/harness.ts";
import { contractSuite } from "../support/suite.ts";

const h = createHarness();

contractSuite("contract suite (in-process, memory DB)", () => ({
  client: h.client,
  backend: h.backend,
  baseUrl: BASE,
  issuer: BASE,
  audience: "https://api.example.test",
  rpId: "localhost",
  trustedOrigin: "http://app.localhost:5173",
  nativeRedirect: "authkit-test://auth/callback",
  androidOrigin: "android:apk-key-hash:test-hash",
  insertAccount: async (userId, providerId, accountId) => {
    const ctx = await h.kit.auth.$context;
    await ctx.internalAdapter.createAccount({ userId, providerId, accountId });
  },
}));

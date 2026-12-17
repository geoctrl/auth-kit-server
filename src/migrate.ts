import { getMigrations } from "better-auth/db/migration";
import type { Pool } from "pg";
import type { AuthKit } from "./auth.ts";
import { ensureSchema } from "./db.ts";
import type { Logger } from "./hooks.ts";

/** Creates the schema and applies Better Auth's pending table/column changes. Idempotent. */
export async function migrate(kit: AuthKit, pool: Pool, schema: string, logger: Logger) {
  await ensureSchema(pool, schema);
  const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(kit.options);
  if (toBeCreated.length === 0 && toBeAdded.length === 0) {
    logger.info("migrations: up to date", { schema });
    return { created: [], added: [] };
  }
  await runMigrations();
  const created = toBeCreated.map((t) => t.table);
  const added = toBeAdded.map((t) => t.table);
  logger.info("migrations: applied", { schema, created, added });
  return { created, added };
}

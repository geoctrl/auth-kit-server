import { Pool } from "pg";

const IDENT = /^[a-z_][a-z0-9_]*$/;

/** A pool whose connections use `schema` as the search path, so Better Auth's tables live there. */
export function createPool(databaseUrl: string, schema: string, max = 10): Pool {
  if (!IDENT.test(schema)) throw new Error(`invalid DATABASE_SCHEMA: ${schema}`);
  return new Pool({ connectionString: databaseUrl, max, options: `-c search_path=${schema}` });
}

export async function ensureSchema(pool: Pool, schema: string): Promise<void> {
  if (!IDENT.test(schema)) throw new Error(`invalid DATABASE_SCHEMA: ${schema}`);
  await pool.query(`CREATE SCHEMA IF NOT EXISTS "${schema}"`);
}

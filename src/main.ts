import { createApp } from "./app.ts";
import { createAuth } from "./auth.ts";
import { enabledMethods, loadConfig } from "./config.ts";
import { createPool } from "./db.ts";
import { consoleLogger, HookClient } from "./hooks.ts";
import { migrate } from "./migrate.ts";

export function bootstrap(env = process.env) {
  const config = loadConfig(env);
  const pool = createPool(config.databaseUrl, config.databaseSchema);
  const hooks = new HookClient({ ...config.hooks, emailTransport: config.emailTransport });
  const kit = createAuth({ config, hooks, database: pool });
  return { config, pool, kit };
}

const command = process.argv[2] ?? "serve";
const { config, pool, kit } = bootstrap();
consoleLogger.info("sign-in methods", { enabled: enabledMethods(config) });
for (const warning of config.warnings) consoleLogger.warn(warning);

if (command === "migrate") {
  await migrate(kit, pool, config.databaseSchema, consoleLogger);
  await pool.end();
} else if (command === "serve") {
  if (process.env.MIGRATE_ON_START !== "false") {
    await migrate(kit, pool, config.databaseSchema, consoleLogger);
  }
  await kit.ready();
  const app = createApp(kit, config);
  const server = Bun.serve({
    port: config.port,
    fetch: (req, srv) => app.fetch(req, srv.requestIP(req)?.address),
  });
  consoleLogger.info("auth-kit server listening", { port: server.port, baseUrl: config.baseUrl });
  const shutdown = async () => {
    await server.stop();
    await pool.end();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
} else {
  console.error(`unknown command: ${command} (use serve or migrate)`);
  process.exit(2);
}

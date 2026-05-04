import { buildApp } from "./app";
import { config } from "./config";
import { logger } from "./lib/logger";
import { pool } from "./lib/db";
import { redis } from "./lib/redis";

const app = buildApp();
const server = app.listen(config.PORT, () => {
  logger.info({ port: config.PORT }, "identity-service listening");
});

async function shutdown(signal: string) {
  logger.info({ signal }, "shutting down");
  server.close();
  await Promise.allSettled([pool.end(), redis.quit()]);
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

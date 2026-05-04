import express from "express";
import helmet from "helmet";
import pinoHttp from "pino-http";
import { logger } from "./lib/logger";
import { authRouter } from "./routes/auth";
import { usersRouter, internalUsersRouter } from "./routes/users";
import { publicJWKS } from "./lib/tokens";

export function buildApp() {
  const app = express();
  app.use(helmet());
  app.use(express.json({ limit: "100kb" }));
  app.use(pinoHttp({ logger }));

  app.get("/healthz", (_req, res) => res.json({ status: "ok" }));
  app.get("/.well-known/jwks.json", async (_req, res) => res.json(await publicJWKS()));

  app.use("/api/auth", authRouter);
  app.use("/api/users", usersRouter);
  app.use("/internal", internalUsersRouter);

  app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    logger.error({ err }, "unhandled error");
    res.status(500).json({ error: "internal" });
  });

  return app;
}

import pino from "pino";
import { config } from "../config";

export const logger = pino({
  level: config.LOG_LEVEL,
  base: { service: "identity-service" },
  redact: ["req.headers.authorization", "req.headers.cookie", "password", "*.password"],
});

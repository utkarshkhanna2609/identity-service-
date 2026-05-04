import { readFileSync } from "node:fs";
import { z } from "zod";

const schema = z.object({
  PORT: z.coerce.number().default(4001),
  NODE_ENV: z.enum(["development", "production", "test"]).default("development"),
  LOG_LEVEL: z.string().default("info"),
  DATABASE_URL: z.string().url(),
  REDIS_URL: z.string().url(),
  JWT_PRIVATE_KEY_PATH: z.string(),
  JWT_PUBLIC_KEY_PATH: z.string(),
  JWT_KID: z.string().default("v1"),
  JWT_ISSUER: z.string(),
  JWT_AUDIENCE: z.string(),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().default(900),
  REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().default(60 * 60 * 24 * 14),
  INTERNAL_API_KEY: z.string().min(16),
  INTERNAL_HMAC_SECRET: z.string().min(16),
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  console.error("Invalid environment:", parsed.error.flatten().fieldErrors);
  process.exit(1);
}

export const config = {
  ...parsed.data,
  jwtPrivateKeyPem: readFileSync(parsed.data.JWT_PRIVATE_KEY_PATH, "utf8"),
  jwtPublicKeyPem: readFileSync(parsed.data.JWT_PUBLIC_KEY_PATH, "utf8"),
};

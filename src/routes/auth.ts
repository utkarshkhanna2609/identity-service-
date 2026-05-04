import { Router } from "express";
import bcrypt from "bcrypt";
import { ulid } from "ulid";
import { z } from "zod";
import { jwtVerify, importSPKI } from "jose";
import { pool } from "../lib/db";
import { redis, refreshKey } from "../lib/redis";
import { issueTokenPair } from "../lib/tokens";
import { config } from "../config";
import { logger } from "../lib/logger";

export const authRouter = Router();

const credentialsSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(8).max(200),
});

let cachedPub: Awaited<ReturnType<typeof importSPKI>> | null = null;
async function publicKey() {
  if (!cachedPub) cachedPub = await importSPKI(config.jwtPublicKeyPem, "RS256");
  return cachedPub;
}

authRouter.post("/register", async (req, res) => {
  const parsed = credentialsSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "invalid_input", details: parsed.error.flatten() });

  const { email, password } = parsed.data;
  const passwordHash = await bcrypt.hash(password, 12);
  const id = ulid();

  try {
    await pool.query(
      "INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)",
      [id, email, passwordHash],
    );
  } catch (err: any) {
    if (err.code === "23505") return res.status(409).json({ error: "email_taken" });
    logger.error({ err }, "register failed");
    return res.status(500).json({ error: "internal" });
  }

  const tokens = await issueTokenPair(id, email);
  res.status(201).json({ user: { id, email }, ...tokens });
});

authRouter.post("/login", async (req, res) => {
  const parsed = credentialsSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "invalid_input" });

  // Coarse per-email throttle to slow online password guessing.
  const throttleKey = `login_attempts:${parsed.data.email}`;
  const attempts = await redis.incr(throttleKey);
  if (attempts === 1) await redis.expire(throttleKey, 60);
  if (attempts > 10) return res.status(429).json({ error: "too_many_attempts" });

  const result = await pool.query(
    "SELECT id, email, password_hash, status FROM users WHERE email = $1",
    [parsed.data.email],
  );
  const user = result.rows[0];
  if (!user || user.status !== "active") return res.status(401).json({ error: "invalid_credentials" });

  const ok = await bcrypt.compare(parsed.data.password, user.password_hash);
  if (!ok) return res.status(401).json({ error: "invalid_credentials" });

  await redis.del(throttleKey);
  const tokens = await issueTokenPair(user.id, user.email);
  res.json({ user: { id: user.id, email: user.email }, ...tokens });
});

const refreshSchema = z.object({ refreshToken: z.string().min(20) });

authRouter.post("/refresh", async (req, res) => {
  const parsed = refreshSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "invalid_input" });

  let payload: any;
  try {
    const verified = await jwtVerify(parsed.data.refreshToken, await publicKey(), {
      issuer: config.JWT_ISSUER,
      audience: config.JWT_AUDIENCE,
    });
    payload = verified.payload;
  } catch {
    return res.status(401).json({ error: "invalid_refresh_token" });
  }
  if (payload.typ !== "refresh" || !payload.jti || !payload.sub) {
    return res.status(401).json({ error: "invalid_refresh_token" });
  }

  // Refresh tokens are one-shot: confirm jti is still active, then rotate.
  const stored = await redis.get(refreshKey(payload.jti));
  if (!stored) return res.status(401).json({ error: "refresh_revoked" });
  await redis.del(refreshKey(payload.jti));

  const userResult = await pool.query("SELECT id, email FROM users WHERE id = $1", [payload.sub]);
  const user = userResult.rows[0];
  if (!user) return res.status(401).json({ error: "user_not_found" });

  const tokens = await issueTokenPair(user.id, user.email);
  res.json(tokens);
});

authRouter.post("/logout", async (req, res) => {
  const parsed = refreshSchema.safeParse(req.body);
  if (!parsed.success) return res.status(204).end();
  try {
    const { payload } = await jwtVerify(parsed.data.refreshToken, await publicKey(), {
      issuer: config.JWT_ISSUER,
      audience: config.JWT_AUDIENCE,
    });
    if (payload.jti) await redis.del(refreshKey(payload.jti as string));
  } catch {
    // best effort
  }
  res.status(204).end();
});

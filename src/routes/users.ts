import { Router } from "express";
import { pool } from "../lib/db";
import { requireAccessToken, requireInternalApiKey, AuthedRequest } from "../lib/auth";

export const usersRouter = Router();

// GET /api/users/me — authenticated end-user fetch (gateway forwards JWT).
usersRouter.get("/me", requireAccessToken, async (req: AuthedRequest, res) => {
  const result = await pool.query(
    "SELECT id, email, status, created_at FROM users WHERE id = $1",
    [req.user!.id],
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "not_found" });
  res.json(result.rows[0]);
});

export const internalUsersRouter = Router();

// GET /internal/users/:id — service-to-service lookup, used by billing-service.
internalUsersRouter.get("/users/:id", requireInternalApiKey, async (req, res) => {
  const result = await pool.query(
    "SELECT id, email, status, created_at FROM users WHERE id = $1",
    [req.params.id],
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "not_found" });
  res.json(result.rows[0]);
});

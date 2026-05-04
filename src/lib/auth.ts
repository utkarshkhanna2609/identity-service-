import { jwtVerify, importSPKI } from "jose";
import type { NextFunction, Request, Response } from "express";
import { config } from "../config";

let cachedPub: Awaited<ReturnType<typeof importSPKI>> | null = null;
async function publicKey() {
  if (!cachedPub) cachedPub = await importSPKI(config.jwtPublicKeyPem, "RS256");
  return cachedPub;
}

export interface AuthedRequest extends Request {
  user?: { id: string; email: string };
}

export async function requireAccessToken(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = req.header("authorization");
  if (!auth?.startsWith("Bearer ")) return res.status(401).json({ error: "unauthorized" });
  try {
    const { payload } = await jwtVerify(auth.slice(7), await publicKey(), {
      issuer: config.JWT_ISSUER,
      audience: config.JWT_AUDIENCE,
    });
    if (payload.typ !== "access") return res.status(401).json({ error: "wrong_token_type" });
    req.user = { id: payload.sub as string, email: payload.email as string };
    next();
  } catch {
    return res.status(401).json({ error: "invalid_token" });
  }
}

// Used by /internal/* endpoints called by other services (billing, notifications).
export function requireInternalApiKey(req: Request, res: Response, next: NextFunction) {
  if (req.header("x-internal-api-key") !== config.INTERNAL_API_KEY) {
    return res.status(401).json({ error: "internal_api_key_required" });
  }
  next();
}

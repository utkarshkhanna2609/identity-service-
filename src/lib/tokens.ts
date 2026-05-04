import { SignJWT, importPKCS8, exportJWK, importSPKI } from "jose";
import { ulid } from "ulid";
import { config } from "../config";
import { redis, refreshKey } from "./redis";

let cachedPriv: Awaited<ReturnType<typeof importPKCS8>> | null = null;
let cachedPub: Awaited<ReturnType<typeof importSPKI>> | null = null;

async function privateKey() {
  if (!cachedPriv) cachedPriv = await importPKCS8(config.jwtPrivateKeyPem, "RS256");
  return cachedPriv;
}

async function publicKey() {
  if (!cachedPub) cachedPub = await importSPKI(config.jwtPublicKeyPem, "RS256");
  return cachedPub;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  accessTokenExpiresIn: number;
  refreshTokenExpiresIn: number;
}

export async function issueTokenPair(userId: string, email: string): Promise<TokenPair> {
  const key = await privateKey();
  const now = Math.floor(Date.now() / 1000);

  const accessToken = await new SignJWT({ email, typ: "access" })
    .setProtectedHeader({ alg: "RS256", kid: config.JWT_KID })
    .setSubject(userId)
    .setIssuer(config.JWT_ISSUER)
    .setAudience(config.JWT_AUDIENCE)
    .setIssuedAt(now)
    .setExpirationTime(now + config.ACCESS_TOKEN_TTL_SECONDS)
    .setJti(ulid())
    .sign(key);

  const refreshJti = ulid();
  const refreshToken = await new SignJWT({ typ: "refresh" })
    .setProtectedHeader({ alg: "RS256", kid: config.JWT_KID })
    .setSubject(userId)
    .setIssuer(config.JWT_ISSUER)
    .setAudience(config.JWT_AUDIENCE)
    .setIssuedAt(now)
    .setExpirationTime(now + config.REFRESH_TOKEN_TTL_SECONDS)
    .setJti(refreshJti)
    .sign(key);

  await redis.set(refreshKey(refreshJti), userId, "EX", config.REFRESH_TOKEN_TTL_SECONDS);

  return {
    accessToken,
    refreshToken,
    accessTokenExpiresIn: config.ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenExpiresIn: config.REFRESH_TOKEN_TTL_SECONDS,
  };
}

export async function publicJWKS() {
  const jwk = await exportJWK(await publicKey());
  jwk.kid = config.JWT_KID;
  jwk.alg = "RS256";
  jwk.use = "sig";
  return { keys: [jwk] };
}

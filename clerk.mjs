// SPDX-License-Identifier: MPL-2.0
import { createHash } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

export function validWebOrigin(value) {
  const url = typeof value === "string" && URL.parse(value);
  return !!url && value === url.origin && (url.protocol === "https:" ||
    (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)));
}

export function webOrigin(value) {
  if (!validWebOrigin(value)) {
    throw new Error("Use an HTTPS origin or an HTTP loopback origin without a trailing slash.");
  }
  return value;
}

export function clerkIssuer(publishableKey) {
  const match = /^pk_(?:test|live)_([A-Za-z0-9_-]+={0,2})$/.exec(publishableKey);
  const domain = match && Buffer.from(match[1], "base64url").toString("utf8");
  if (!domain || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+\$$/.test(domain)) {
    throw new Error("Set CLERK_PUBLISHABLE_KEY to the application's publishable key.");
  }
  return webOrigin("https://" + domain.slice(0, -1));
}

// Clerk identifies the account at sign-in and on portal refresh. A Connect device key, a sidebar
// key and a particular host's grant each have a separate lifetime.
export function clerkVerifier({ issuer, origin, audience }, keys = createRemoteJWKSet(
  new URL("/.well-known/jwks.json", issuer), { timeoutDuration: 5000 }
)) {
  const verified = new Map();
  return async function verify(jwt, web = false) {
    if (typeof jwt !== "string") throw new Error("Invalid Clerk session.");
    const now = Date.now();
    const key = createHash("sha256").update(jwt).digest("base64url");
    const cached = verified.get(key);
    if (cached) {
      if (cached.expires > now) return web ? { ...cached } : cached.account;
      verified.delete(key);
    }
    const { payload } = await jwtVerify(jwt, keys, {
      issuer, algorithms: ["RS256"], ...(audience ? { audience } : {}),
      requiredClaims: ["sub", "sid", "exp", "iat", "nbf", "azp"],
      clockTolerance: 5, maxTokenAge: "5m",
    });
    if (payload.azp !== origin || typeof payload.sub !== "string" || !payload.sub ||
        typeof payload.sid !== "string" || !payload.sid || payload.sts === "pending" ||
        payload.act != null || payload.exp <= payload.iat) {
      throw new Error("Invalid Clerk session.");
    }
    const account = createHash("sha256").update(issuer + "\0" + payload.sub).digest("base64url");
    const session = createHash("sha256").update(account + "\0" + payload.sid).digest("base64url");
    const expires = Math.min(payload.exp, payload.iat + 300) * 1000;
    if (expires > now) {
      if (verified.size >= 1024) {
        for (const [k, entry] of verified) if (entry.expires <= now) verified.delete(k);
        if (verified.size >= 1024) verified.delete(verified.keys().next().value);
      }
      verified.set(key, { account, session, expires });
    }
    if (!web) return account;
    return { account, session, expires };
  };
}

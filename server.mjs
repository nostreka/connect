// SPDX-License-Identifier: MPL-2.0
import { createServer } from "node:http";
import { mkdirSync, readFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";
import { clerkIssuer, clerkVerifier, webOrigin } from "./clerk.mjs";
import { digest, openStore, Rejected, requireThat, validId, snapshotLimit } from "./store.mjs";
import { webSessions } from "./sessions.mjs";
import { relay } from "./relay.mjs";
import { portal } from "./portal.mjs";

const assets = new Map([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/sign-in", ["index.html", "text/html; charset=utf-8"]],
  ["/login.js", ["login.js", "text/javascript; charset=utf-8"]],
  ["/connect.css", ["connect.css", "text/css; charset=utf-8"]],
  ["/nostreka.svg", ["nostreka.svg", "image/svg+xml"]],
  ["/nostreka-small.svg", ["nostreka-small.svg", "image/svg+xml"]],
  ["/SchibstedGrotesk-Variable.ttf", ["SchibstedGrotesk-Variable.ttf", "font/ttf"]],
].map(([path, [file, type]]) => [path, { type, bytes: readFileSync(new URL("./web/" + file, import.meta.url)) }]));

function reply(res, status, value) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(value === undefined ? undefined : JSON.stringify(value));
}

async function parseBody(req, max) {
  requireThat(req.headers["content-type"]?.split(";")[0] === "application/json", 415);
  requireThat(Number(req.headers["content-length"] ?? 0) <= max, 413);
  let length = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    requireThat(length <= max, 413);
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    requireThat(body && typeof body === "object" && !Array.isArray(body));
    return body;
  } catch {
    throw new Rejected(400);
  }
}

export function createConnect({ path, origin, publishableKey, audience, stun, aiDir, allowedAccount }, verify) {
  if (allowedAccount !== undefined && !validId(allowedAccount)) throw new Error("Invalid CONNECT_ALLOWED_ACCOUNT_ID.");
  const servePortal = aiDir && portal(aiDir, origin);
  if (stun && !/^stun:[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(stun)) throw new Error("Invalid STUN URL.");
  const issuer = clerkIssuer(publishableKey);
  const host = new URL(webOrigin(origin)).host;
  const checkSession = verify ?? clerkVerifier({ issuer, origin, audience });
  const store = openStore(path, allowedAccount);
  const web = servePortal && webSessions(store);
  const waiting = new Map();

  function wait(res, d, auth, revision) {
    waiting.get(d.id)?.wake();
    const wake = () => {
      clearTimeout(timer);
      waiting.delete(d.id);
      if (res.destroyed || res.writableEnded) return;
      try {
        const value = store.dispatch(store.device(auth), "read", { revision });
        reply(res, value ? 200 : 204, value);
      } catch (error) {
        reply(res, error instanceof Rejected ? error.status : 500);
      }
    };
    const timer = setTimeout(wake, 20_000);
    waiting.set(d.id, { account: d.account, wake });
    res.on("close", () => {
      clearTimeout(timer);
      if (waiting.get(d.id)?.wake === wake) waiting.delete(d.id);
    });
  }

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    try {
      if (req.method === "GET" && req.url === "/healthz") return reply(res, 200, { ok: true });
      requireThat(req.headers.host === host, 421);
      if (req.method === "GET") {
        const path = req.url.split("?")[0];
        if (servePortal && servePortal(path, res)) return;
        if (path === "/config") return reply(res, 200, { issuer, publishableKey,
          ...(servePortal && { portal: true }), ...(allowedAccount && { restricted: true }) });
        const refresh = servePortal && path === "/session";
        const asset = assets.get(refresh || (servePortal && ["/login", "/web-access"].includes(path)) ? "/sign-in" : path);
        requireThat(asset, 404);
        // A no-referrer policy would send Origin: null on the host form POST.
        if (asset.type.startsWith("text/html")) res.setHeader("Referrer-Policy", "strict-origin");
        const hostForms = path === "/" ? " https://*:*/connect http://localhost:*/connect http://127.0.0.1:*/connect" : "";
        if (refresh) res.setHeader("X-Frame-Options", "SAMEORIGIN");
        res.setHeader("Content-Security-Policy", [
          "default-src 'none'", "base-uri 'none'", refresh ? "frame-ancestors 'self'" : "frame-ancestors 'none'",
          "script-src 'self' " + issuer + " https://challenges.cloudflare.com https://cdn.protect.clerk.com",
          "connect-src 'self' " + issuer + " https://*.protect.clerk.com:*", "font-src 'self' data:",
          "img-src 'self' data: https://img.clerk.com " + issuer,
          "style-src 'self' 'unsafe-inline'", "worker-src 'self' blob:",
          "form-action 'self' " + issuer + hostForms,
          "frame-src 'self' " + issuer + " https://challenges.cloudflare.com",
        ].join("; "));
        res.writeHead(200, { "Content-Type": asset.type });
        return res.end(asset.bytes);
      }

      requireThat(req.method === "POST" && /^\/v1\/[a-z]+$/.test(req.url), 404);
      const action = req.url.slice(4);
      const token = /^Bearer ([\w.=-]+)$/.exec(req.headers.authorization)?.[1];
      const browser = web && ["web", "renew", "logout", "leave"].includes(action);
      const sessionAction = browser || ["identify", "hosts", "open", "check"].includes(action);
      requireThat(token && (sessionAction || validId(token)), 401);
      const large = ["start", "write", "remove", "approve", "recovery", "recover"].includes(action);
      // Reject unauthenticated uploads before allocating a snapshot-sized buffer.
      if (large) store.device(digest(token));
      const body = await parseBody(req, large ? snapshotLimit + 512 * 1024 : 70 * 1024);
      if (sessionAction) {
        requireThat(req.headers.origin === origin, 403);
        const fields = Object.keys(body).length;
        if (!browser) requireThat(action === "hosts" ? fields === 0 : validId(body.id));
        if (action === "open") requireThat(fields === 1);
        let identity;
        try {
          identity = await checkSession(token, !!browser);
        } catch {
          throw new Rejected(401);
        }
        const account = browser ? identity.account : identity;
        requireThat(validId(account), 401);
        requireThat(allowedAccount === undefined || account === allowedAccount, 403);
        if (browser) {
          requireThat(validId(identity.session) && Number.isSafeInteger(identity.expires) && identity.expires > Date.now(), 401);
          const resume = action === "web" && fields === 2;
          if (resume) requireThat(body.session === identity.session, 403);
          requireThat(action === "logout" ? fields === 0 : fields === (resume ? 2 : 1) && typeof body.publicKey === "string");
          if (action === "web" || action === "renew") {
            return reply(res, 200, { ...web.open(identity, body.publicKey, action === "renew"), stun });
          }
          if (action === "logout") web.logout(identity);
          else web.release(identity, body.publicKey);
          tunnel.invalidate();
          return reply(res, 204);
        }
        if (action === "hosts") return reply(res, 200, { hosts: store.hosts(account) });
        if (action === "open") return reply(res, 200, store.open(account, body.id));
        if (action === "check") {
          if (web) throw new Rejected(410);
          store.checkWeb(body.id, account);
          return reply(res, 204);
        }
        store.identify(body.id, account);
        return reply(res, 204);
      }
      const auth = digest(token);
      const now = Date.now();
      if (action === "link") return reply(res, 201, store.link(auth, body, now));
      const d = store.device(auth, now);
      // Older portals must clear the view instead of reconnecting with a persistent device bearer.
      if (web && d.web && !d.expires) throw new Rejected(401);
      const result = store.dispatch(d, action, body, now);
      if (action === "status" && result.routes) {
        result.stun = stun;
        if (web && d.operator) result.webSessions = web.forOperator(d.id, d.account, result.routes);
        for (const device of result.devices) {
          if (device.operator) device.online = result.routes.some(r => r.host === device.id && tunnel.online(r.id));
        }
      }
      if (["remove", "revoke", "recover"].includes(action)) tunnel.invalidate();
      if (action === "read" && !result && body.wait === true) return wait(res, d, auth, body.revision);
      if (["write", "approve", "remove", "grant", "revoke", "retire", "recover", "recovery"].includes(action)) {
        for (const w of waiting.values()) if (w.account === d.account) w.wake();
      }
      reply(res, result ? 200 : 204, result);
    } catch (error) {
      // Neither Clerk tokens, device keys nor request data belong in logs.
      req.resume();
      reply(res, error instanceof Rejected ? error.status : 500);
    }
  });
  const tunnel = relay(server, origin, web?.authorize ?? store.authorize);
  if (web) {
    const timer = setInterval(() => { if (web.sweep()) tunnel.invalidate(); }, 500).unref();
    server.once("close", () => clearInterval(timer));
  }
  server.once("close", () => store.close());
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.umask(0o077);
  const port = Number(process.env.PORT ?? 8765);
  const origin = process.env.CONNECT_ORIGIN ?? "http://127.0.0.1:" + port;
  const bind = process.env.CONNECT_BIND ?? "127.0.0.1";
  if (bind !== "127.0.0.1" && (bind !== "0.0.0.0" || !origin.startsWith("https://"))) {
    throw new Error("Use loopback or configure a private HTTPS proxy.");
  }
  const dir = resolve(process.env.CONNECT_DATA_DIR ?? "data");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const server = createConnect({
    origin, publishableKey: process.env.CLERK_PUBLISHABLE_KEY, aiDir: process.env.CONNECT_AI_DIR,
    allowedAccount: process.env.CONNECT_ALLOWED_ACCOUNT_ID,
    audience: process.env.CLERK_AUDIENCE, stun: process.env.CONNECT_STUN, path: join(dir, "connect.sqlite"),
  });
  server.listen(port, bind, () => console.log("Connect listening on port " + port));
}

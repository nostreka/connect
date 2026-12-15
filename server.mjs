// SPDX-License-Identifier: MPL-2.0
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { mkdirSync, readFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";
import { clerkIssuer, clerkVerifier, webOrigin } from "./clerk.mjs";
import {
  boxToBase64Url, boxToBuffer, digest, openStore, rawSnapshotLimit, Rejected, requireThat, snapshotLimit, validId,
} from "./store.mjs";
import { webSessions } from "./sessions.mjs";
import { relay } from "./relay.mjs";
import { portal, prepareAsset, sendAsset } from "./portal.mjs";

const indexHtml = readFileSync(new URL("./web/index.html", import.meta.url), "utf8");
const assets = new Map([
  ["/login.js", ["login.js", "text/javascript; charset=utf-8"]],
  ["/connect.css", ["connect.css", "text/css; charset=utf-8"]],
  ["/nostreka.svg", ["nostreka.svg", "image/svg+xml"]],
  ["/nostreka-small.svg", ["nostreka-small.svg", "image/svg+xml"]],
  ["/SchibstedGrotesk-Variable.ttf", ["SchibstedGrotesk-Variable.ttf", "font/ttf"]],
].map(([path, [file, type]]) => [path, prepareAsset(readFileSync(new URL("./web/" + file, import.meta.url)), type)]));

const escapeAttr = s => s.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

function reply(res, status, value) {
  if (res.destroyed || res.writableEnded) return;
  if (value === undefined) {
    res.writeHead(status, status === 204 ? undefined : { "Content-Length": 0 });
    return res.end();
  }
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": body.length });
  res.end(body);
}

async function parseBinary(req, max) {
  requireThat(Number(req.headers["content-length"] ?? 0) <= max, 413);
  let length = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    requireThat(length <= max, 413);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function acceptsBinary(req) {
  const accept = req.headers.accept;
  if (!accept) return false;
  return accept.split(",").some(part => part.trim().split(";")[0].toLowerCase() === "application/octet-stream");
}

function replySnapshot(res, snapshot, device, binary) {
  if (res.destroyed || res.writableEnded) return;
  if (!snapshot) return reply(res, 204);
  if (binary) {
    const raw = boxToBuffer(snapshot.box);
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Content-Length": raw.length,
      "X-Connect-Revision": String(snapshot.revision),
      "X-Connect-Epoch": String(snapshot.epoch),
      "X-Connect-Key-Sender": device.keySender,
      "X-Connect-Key-Box": device.keyBox,
    });
    return res.end(raw);
  }
  reply(res, 200, {
    revision: snapshot.revision,
    epoch: snapshot.epoch,
    box: boxToBase64Url(snapshot.box),
    key: { sender: device.keySender, box: device.keyBox },
  });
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
  const boot = randomBytes(6).toString("base64url");
  let seq = 0;
  const statusVersions = new Map(), webVersions = new Map();
  const waiting = new Map(), statusWaiters = new Map(), webWaiters = new Map();

  function versionOf(map, account) {
    let v = map.get(account);
    if (!v) map.set(account, v = boot + "." + ++seq);
    return v;
  }

  function removeFrom(waitMap, account, id, entry) {
    const group = waitMap.get(account);
    if (group?.get(id) !== entry) return;
    group.delete(id);
    if (!group.size) waitMap.delete(account);
  }

  function registerWaiter(waitMap, account, id, res, delayMs, onWake) {
    waitMap.get(account)?.get(id)?.cancel();
    const entry = {
      wake(arg) {
        clearTimeout(timer);
        removeFrom(waitMap, account, id, entry);
        if (res.destroyed || res.writableEnded) return;
        onWake(arg);
      },
      cancel() {
        clearTimeout(timer);
        removeFrom(waitMap, account, id, entry);
        reply(res, 204);
      },
    };
    const timer = setTimeout(() => entry.cancel(), delayMs);
    let group = waitMap.get(account);
    if (!group) waitMap.set(account, group = new Map());
    group.set(id, entry);
    res.on("close", () => {
      clearTimeout(timer);
      removeFrom(waitMap, account, id, entry);
    });
  }

  function bumpStatus(account) {
    if (!account) return;
    statusVersions.set(account, boot + "." + ++seq);
    const group = statusWaiters.get(account);
    if (group?.size) for (const w of [...group.values()]) w.wake();
  }

  function bumpWeb(account, endedSession) {
    if (!account) return;
    webVersions.set(account, boot + "." + ++seq);
    const group = webWaiters.get(account);
    if (group?.size) for (const w of [...group.values()]) w.wake(endedSession);
  }

  const web = servePortal && webSessions(store, (account, endedSession) => {
    bumpStatus(account);
    if (endedSession) bumpWeb(account, endedSession);
  });
  const configJson = JSON.stringify({
    issuer, publishableKey,
    ...(servePortal && { portal: true }), ...(allowedAccount && { restricted: true }),
  });
  const configBytes = Buffer.from(configJson);
  const configMeta = `<meta name="connect-config" content="${escapeAttr(configJson)}">`;
  const signInPage = prepareAsset(indexHtml.replace("</head>", `    ${configMeta}\n  </head>`), "text/html; charset=utf-8");
  const sessionPage = prepareAsset(
    `<!doctype html><meta charset="utf-8">${configMeta}<script defer src="/login.js"></script>`,
    "text/html; charset=utf-8",
  );

  function buildStatus(d, now = Date.now()) {
    const result = store.dispatch(d, "status", {}, now);
    if (result.routes) {
      result.stun = stun;
      if (web && d.operator) result.webSessions = web.forOperator(d.id, d.account, result.routes);
      for (const device of result.devices) {
        if (device.operator) device.online = result.routes.some(r => r.host === device.id && tunnel.online(r.id));
      }
      result.version = versionOf(statusVersions, d.account);
    }
    return result;
  }

  function wait(res, d, auth, revision, binary = false) {
    registerWaiter(waiting, d.account, d.id, res, 20_000, snapshot => {
      try {
        const current = store.device(auth);
        requireThat(!current.expires && current.account && current.keyBox, 403);
        const value = snapshot !== undefined
          ? (snapshot && snapshot.revision !== revision ? snapshot : null)
          : store.readSnapshot(current.account);
        replySnapshot(res, value && value.revision !== revision ? value : null, current, binary);
      } catch (error) {
        reply(res, error instanceof Rejected ? error.status : 500);
      }
    });
  }

  function waitStatus(res, d, auth) {
    registerWaiter(statusWaiters, d.account, d.id, res, 20_000, () => {
      try {
        const current = store.device(auth);
        if (web && current.web && !current.expires) throw new Rejected(401);
        reply(res, 200, buildStatus(current));
      } catch (error) {
        reply(res, error instanceof Rejected ? error.status : 500);
      }
    });
  }

  function waitWeb(res, identity, publicKey, holdMs) {
    registerWaiter(webWaiters, identity.account, digest(publicKey), res, holdMs, endedSession => {
      if (endedSession && endedSession === identity.session) return reply(res, 401);
      try {
        const opened = web.open(identity, publicKey, true);
        ensureSweep();
        reply(res, 200, { ...opened, stun, version: versionOf(webVersions, identity.account) });
      } catch (error) {
        reply(res, error instanceof Rejected ? error.status : 500);
      }
    });
  }

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000, keepAliveTimeout: 65_000 }, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    try {
      if (req.method === "GET" && req.url === "/healthz") return reply(res, 200, { ok: true });
      requireThat(req.headers.host === host, 421);
      if (req.method === "GET") {
        const path = req.url.split("?")[0];
        if (servePortal && servePortal(path, req, res)) return;
        if (path === "/config") {
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": configBytes.length });
          return res.end(configBytes);
        }
        const refresh = servePortal && path === "/session";
        const asset = refresh ? sessionPage
          : (path === "/" || path === "/sign-in" || (servePortal && ["/login", "/web-access"].includes(path)))
            ? signInPage : assets.get(path);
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
        return sendAsset(req, res, asset);
      }

      requireThat(req.method === "POST" && /^\/v1\/[a-z]+$/.test(req.url), 404);
      const action = req.url.slice(4);
      const token = /^Bearer ([\w.=-]+)$/.exec(req.headers.authorization)?.[1];
      const browser = web && ["web", "renew", "logout", "leave"].includes(action);
      const sessionAction = browser || ["identify", "hosts", "open", "check"].includes(action);
      requireThat(token && (sessionAction || validId(token)), 401);
      const large = ["start", "write", "remove", "approve", "recovery", "recover"].includes(action);
      const auth = sessionAction ? null : digest(token);
      // Reject unauthenticated device requests before reading and parsing the body.
      if (!sessionAction && action !== "link") store.device(auth);
      const binaryWrite = action === "write" && req.headers["content-type"]?.split(";")[0] === "application/octet-stream";
      if (binaryWrite) {
        const revRaw = req.headers["x-connect-revision"];
        requireThat(typeof revRaw === "string" && /^\d+$/.test(revRaw));
        const revision = Number(revRaw);
        requireThat(Number.isSafeInteger(revision) && revision >= 0);
        const pre = store.device(auth);
        if (web && pre.web && !pre.expires) throw new Rejected(401);
        requireThat(!pre.expires && pre.account && pre.keyBox, 403);
        const box = await parseBinary(req, rawSnapshotLimit);
        requireThat(box.length >= 30 && box.length <= rawSnapshotLimit);
        const d = store.device(auth, Date.now());
        if (web && d.web && !d.expires) throw new Rejected(401);
        requireThat(!d.expires && d.account && d.keyBox, 403);
        const group = waiting.get(d.account);
        const hasWaiters = !!group?.size;
        const updated = await store.writeSnapshot(d.account, revision, box, !hasWaiters);
        const liveGroup = waiting.get(d.account);
        if (liveGroup?.size) {
          const snapshot = hasWaiters ? { revision: updated.revision, epoch: updated.epoch, box } : store.readSnapshot(d.account);
          for (const w of [...liveGroup.values()]) w.wake(snapshot);
        }
        return reply(res, 204);
      }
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
          const validRenew = action === "renew" &&
            Object.keys(body).every(k => k === "publicKey" || k === "version" || k === "wait") &&
            typeof body.publicKey === "string" &&
            (body.version === undefined || (typeof body.version === "string" && body.version.length <= 40)) &&
            (body.wait === undefined || typeof body.wait === "boolean");
          requireThat(action === "logout" ? fields === 0
            : action === "renew" ? validRenew
            : fields === (resume ? 2 : 1) && typeof body.publicKey === "string");
          if (action === "web" || action === "renew") {
            const opened = web.open(identity, body.publicKey, action === "renew");
            ensureSweep();
            const currentVersion = versionOf(webVersions, account);
            if (action === "renew" && body.wait === true && body.version === currentVersion) {
              const hold = Math.min(20_000, Math.max(0, identity.expires - Date.now() - 25_000));
              if (hold >= 500) return waitWeb(res, identity, body.publicKey, hold);
            }
            return reply(res, 200, { ...opened, stun, version: currentVersion });
          }
          const dropped = action === "logout" ? web.logout(identity) : web.release(identity, body.publicKey);
          if (dropped.length) tunnel.close(dropped, 4003);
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
        bumpStatus(account);
        return reply(res, 204);
      }
      const now = Date.now();
      if (action === "link") return reply(res, 201, store.link(auth, body, now));
      const d = store.device(auth, now);
      // Older portals must clear the view instead of reconnecting with a persistent device bearer.
      if (web && d.web && !d.expires) throw new Rejected(401);
      if (action === "status") {
        requireThat(body.version === undefined || (typeof body.version === "string" && body.version.length <= 40));
        requireThat(body.wait === undefined || typeof body.wait === "boolean");
        if (body.wait === true && d.account && !d.expires && body.version === versionOf(statusVersions, d.account)) {
          return waitStatus(res, d, auth);
        }
        return reply(res, 200, buildStatus(d, now));
      }
      if (action === "read") {
        requireThat(!d.expires && d.account && d.keyBox, 403);
        requireThat(Number.isSafeInteger(body.revision) && body.revision >= 0);
        const binary = acceptsBinary(req);
        const snapshot = await store.readSnapshotAsync(d.account, body.revision);
        if (!snapshot && body.wait === true) return wait(res, d, auth, body.revision, binary);
        return replySnapshot(res, snapshot, d, binary);
      }
      if (action === "write") {
        requireThat(!d.expires && d.account && d.keyBox, 403);
        const group = waiting.get(d.account);
        const updated = await store.writeSnapshot(d.account, body.revision, body.box);
        const liveGroup = waiting.get(d.account);
        if (liveGroup?.size) {
          const snapshot = { revision: updated.revision, epoch: updated.epoch, box: body.box };
          for (const w of [...liveGroup.values()]) w.wake(snapshot);
        }
        return reply(res, 204);
      }
      const result = store.dispatch(d, action, body, now);
      if (action === "revoke") {
        const dropped = web ? web.revokeSource(body.id) : [];
        tunnel.close([body.id, ...dropped], 4003);
      } else if (action === "remove" || action === "recover") tunnel.invalidate();
      if (["approve", "remove", "recover", "recovery"].includes(action)) {
        const group = waiting.get(d.account);
        if (group?.size) {
          const snapshot = store.readSnapshot(d.account);
          for (const w of [...group.values()]) w.wake(snapshot);
        }
      }
      if (["start", "approve", "remove", "cancel", "grant", "revoke", "retire", "accept", "recovery", "recover"].includes(action)) {
        bumpStatus(d.account);
      }
      if (["approve", "remove", "grant", "revoke", "recover"].includes(action)) bumpWeb(d.account);
      reply(res, result ? 200 : 204, result);
    } catch (error) {
      // Neither Clerk tokens, device keys nor request data belong in logs.
      req.resume();
      reply(res, error instanceof Rejected ? error.status : 500);
    }
  });
  const tunnel = relay(server, origin, web?.authorize ?? store.authorize);
  let sweepTimer = null;
  function ensureSweep() {
    if (!web || sweepTimer || !web.hasActive()) return;
    sweepTimer = setInterval(() => {
      const dropped = web.sweep();
      if (dropped.length) tunnel.close(dropped, 4003);
      if (!web.hasActive()) { clearInterval(sweepTimer); sweepTimer = null; }
    }, 500).unref();
  }
  server.once("close", () => {
    if (sweepTimer) clearInterval(sweepTimer);
    for (const map of [waiting, statusWaiters, webWaiters]) {
      for (const group of [...map.values()]) for (const w of [...group.values()]) w.cancel();
    }
    store.close();
  });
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

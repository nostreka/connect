// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createECDH, createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { start } from "./server.mjs";

const ISSUER = "https://issuer.example.org";
const digest = value => createHash("sha256").update(value).digest("base64url");
const opaque = (size = 32) => randomBytes(size).toString("base64url");
const genKey = () => createECDH("prime256v1").generateKeys("base64url");
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function post(srv, action, token, body = {}, headers = {}) {
  const res = await fetch(`${srv.origin}/v1/${action}`, {
    method: "POST",
    headers: {
      Origin: srv.origin,
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const isJson = res.headers.get("content-type")?.includes("application/json");
  return { status: res.status, headers: res.headers, body: buf, json: isJson && buf.length ? JSON.parse(buf) : null };
}

async function linkDevice(srv, clerkToken, opts = {}) {
  const token = opaque();
  const publicKey = genKey();
  const linked = await post(srv, "link", token, { name: "Node", publicKey, ...opts });
  assert.equal(linked.status, 201);
  const { id } = linked.json;
  const identified = await post(srv, "identify", clerkToken, { id });
  assert.equal(identified.status, 204);
  return { id, token, publicKey };
}

function makeGrant(host, device, service) {
  const id = opaque(), a = opaque(), b = opaque();
  return {
    id, a, b, service,
    grant: {
      id, host, device, service,
      hostAuth: digest(a), deviceAuth: digest(b),
      hostBox: opaque(96), deviceBox: opaque(96),
    },
  };
}

function makeAiDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "connect-portal-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const sub of ["client/view", "web/page", "shared", "overlay/src/zen/urlbar"]) {
    mkdirSync(join(dir, sub), { recursive: true });
  }
  for (const [rel, content] of [
    ["client/view/app.js", "console.log('nostreka');\n".repeat(40)],
    ["client/view/ui.js", "export {};"],
    ["client/view/view.css", "body{color:inherit}"],
    ["client/view/preview.html", "<!doctype html><p>preview</p>"],
    ["client/view/tet-small.svg", "<svg/>"],
    ["client/view/inter-latin-wght-normal-6JQDYOT4.woff2", "wOF2-fake-font-data"],
    ["web/page/web.js", "export {};"],
    ["web/page/web.css", "body{}"],
    ["web/page/bridge.js", "export {};"],
    ["web/page/portal.js", "export {};"],
    ["web/page/index.html", '<!doctype html><head><meta name="connect-api" content="2"></head><body>Opening the host…</body>'],
    ["shared/transport.mjs", "export {};"],
    ["overlay/src/zen/urlbar/NostrekaConnect.sys.mjs", "export {};"],
  ]) writeFileSync(join(dir, rel), content);
  return dir;
}

function dialWs(t, origin, hello, path = "/v1/relay") {
  const ws = new WebSocket(origin.replace(/^http/, "ws") + path);
  ws.binaryType = "arraybuffer";
  ws.addEventListener("error", () => {});
  t.after(() => { if (ws.readyState < 2) ws.close(); });
  const messages = [], waiters = [], closeWaiters = [];
  let closeCode = null;
  let resolveReady;
  const ready = new Promise(r => { resolveReady = r; });
  ws.addEventListener("open", () => { ws.send(JSON.stringify(hello)); resolveReady(); });
  ws.addEventListener("message", ev => {
    const data = ev.data instanceof ArrayBuffer ? Buffer.from(ev.data) : ev.data;
    if (waiters.length) waiters.shift()(data);
    else messages.push(data);
  });
  ws.addEventListener("close", ev => {
    closeCode = ev.code;
    resolveReady();
    for (const r of closeWaiters.splice(0)) r(ev.code);
    for (const r of waiters.splice(0)) r(ev.code);
  });
  return {
    ws, ready,
    send(value) { ws.send(JSON.stringify(value)); },
    async event(type) {
      for (;;) {
        const raw = await this.next();
        assert.equal(typeof raw, "string", "Unexpected disconnect before " + type);
        const value = JSON.parse(raw);
        if (value.type !== type && value.type === "changed") continue;
        assert.equal(value.type, type);
        return value;
      }
    },
    next: () => messages.length ? Promise.resolve(messages.shift())
      : closeCode !== null ? Promise.resolve(closeCode)
      : new Promise(r => waiters.push(r)),
    closed: () => closeCode !== null ? Promise.resolve(closeCode)
      : new Promise(r => closeWaiters.push(r)),
  };
}

// Catches regressions in Clerk RS256 claim rejection, Origin/allowedAccount enforcement and picker ticket redemption.
test("Clerk RS256 checks, Origin/account restriction and picker flow reject wrong identities", async t => {
  const memberAccount = digest(`${ISSUER}\0member`);
  const srv = await start(t, { allowedAccount: memberAccount, audience: "connect-api" });

  const cfg = await fetch(`${srv.origin}/config`);
  assert.equal(cfg.status, 200);
  assert.equal(cfg.headers.get("cache-control"), "no-store");
  const cfgJson = await cfg.json();
  assert.equal(cfgJson.issuer, ISSUER);
  assert.equal(typeof cfgJson.publishableKey, "string");
  assert.equal(cfgJson.restricted, true);
  assert.equal(cfgJson.portal, undefined);

  const picker = await fetch(`${srv.origin}/`);
  assert.equal(picker.status, 200);
  assert.equal(picker.headers.get("referrer-policy"), "strict-origin");
  assert.match(picker.headers.get("content-security-policy") ?? "", /form-action 'self' https:\/\/issuer\.example\.org https:\/\/\*:\*\/connect/);

  const hostTok = opaque();
  const hostPub = genKey();
  const webOrigin = "https://host.example.org";
  const linked = await post(srv, "link", hostTok, { name: "Studio", publicKey: hostPub, operator: true, webOrigin });
  assert.equal(linked.status, 201);
  const { id } = linked.json;

  // Reject bad RS256 claims (wrong azp/iss/aud, impersonated act, pending sts, empty sid, expired exp).
  const nowSec = Math.floor(Date.now() / 1000);
  for (const claims of [
    { sub: "member", azp: "https://other.example.org" },
    { sub: "member", iss: srv.origin },
    { sub: "member", aud: "other-audience" },
    { sub: "member", act: { sub: "actor" } },
    { sub: "member", sts: "pending" },
    { sub: "member", sid: "" },
    { sub: "member", exp: nowSec - 60 },
  ]) {
    assert.equal((await post(srv, "identify", srv.token(claims), { id })).status, 401);
  }

  // Reject wrong browser Origin even with a valid token, and reject another account on a restricted instance.
  const memberJwt = srv.token({ sub: "member", sid: "sess-a" });
  assert.equal((await post(srv, "identify", memberJwt, { id }, { Origin: "https://evil.example.org" })).status, 403);
  const otherJwt = srv.token({ sub: "other", sid: "sess-other" });
  for (const action of ["identify", "check", "hosts", "open"]) {
    assert.equal((await post(srv, action, otherJwt, action === "hosts" ? {} : { id })).status, 403);
  }
  assert.equal((await post(srv, "start", hostTok, {})).status, 403);

  // Enroll with allowed account, verify same sub across a different sid sees the host and single-use ticket redeems once.
  assert.equal((await post(srv, "identify", memberJwt, { id })).status, 204);
  assert.equal((await post(srv, "start", hostTok, {})).status, 204);
  const sameSubOtherSid = srv.token({ sub: "member", sid: "sess-b" });
  const hosts = await post(srv, "hosts", sameSubOtherSid, {});
  assert.equal(hosts.status, 200);
  assert.deepEqual(hosts.json.hosts, [{ id, name: "Studio", webOrigin }]);
  const opened = await post(srv, "open", sameSubOtherSid, { id });
  assert.equal(opened.status, 200);
  const redeemed = await post(srv, "redeem", hostTok, opened.json);
  assert.equal(redeemed.status, 200);
  assert.deepEqual(redeemed.json, { accountId: memberAccount });
  assert.equal((await post(srv, "redeem", hostTok, opened.json)).status, 403);
});

// Catches regressions in static asset compression, ETag caching, portal CSP/isolation headers and minimal /session HTML.
test("static assets negotiate compression and ETag while HTML stays no-store and /session stays minimal", async t => {
  const aiDir = makeAiDir(t);
  const srv = await start(t, { aiDir });

  const expectedApp = "console.log('nostreka');\n".repeat(40);
  const app = await fetch(`${srv.origin}/app.js`, { headers: { "Accept-Encoding": "br, gzip" } });
  assert.equal(app.status, 200);
  assert.equal(app.headers.get("content-encoding"), "br");
  assert.equal(app.headers.get("cache-control"), "public, max-age=0, must-revalidate");
  assert.equal(app.headers.get("vary"), "Accept-Encoding");
  assert.equal(app.headers.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(app.headers.get("cross-origin-resource-policy"), "same-origin");
  assert.ok(Number(app.headers.get("content-length")) < expectedApp.length);
  assert.equal(await app.text(), expectedApp);
  const cached = await fetch(`${srv.origin}/app.js`, { headers: { "If-None-Match": app.headers.get("etag") } });
  assert.equal(cached.status, 304);
  assert.equal((await cached.arrayBuffer()).byteLength, 0);

  const font = await fetch(`${srv.origin}/inter-latin-wght-normal-6JQDYOT4.woff2`, { headers: { "Accept-Encoding": "br" } });
  assert.equal(font.status, 200);
  assert.equal(font.headers.get("cache-control"), "public, max-age=31536000, immutable");
  assert.equal(font.headers.get("content-encoding"), null);

  const cfg = await fetch(`${srv.origin}/config`);
  assert.equal(cfg.status, 200);
  assert.equal(cfg.headers.get("cache-control"), "no-store");
  const cfgJson = await cfg.json();
  assert.equal(cfgJson.issuer, ISSUER);
  assert.equal(cfgJson.portal, true);

  const root = await fetch(`${srv.origin}/`);
  assert.equal(root.status, 200);
  assert.equal(root.headers.get("cache-control"), "no-store");
  const rootCsp = root.headers.get("content-security-policy") ?? "";
  assert.ok(rootCsp.includes("frame-ancestors 'none'") && rootCsp.includes("/v1/relay"));
  assert.ok((await root.text()).includes('<meta name="portal" content="connect">'));

  const preview = await fetch(`${srv.origin}/preview.html`);
  assert.equal(preview.status, 200);
  assert.match(preview.headers.get("content-security-policy") ?? "", /^sandbox allow-scripts;.*frame-ancestors 'self'/);

  const session = await fetch(`${srv.origin}/session`, { headers: { "Accept-Encoding": "gzip" } });
  assert.equal(session.status, 200);
  assert.equal(session.headers.get("cache-control"), "no-store");
  assert.equal(session.headers.get("x-frame-options"), "SAMEORIGIN");
  assert.equal(session.headers.get("etag"), null);
  assert.ok((session.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'self'"));
  const sessionHtml = await session.text();
  assert.ok(!sessionHtml.includes("connect.css"));
  assert.ok(sessionHtml.includes('name="connect-config"'));

  const login = await fetch(`${srv.origin}/login`);
  assert.equal(login.status, 200);
  assert.equal(login.headers.get("cache-control"), "no-store");
  assert.ok((login.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"));
  assert.ok((await login.text()).includes('name="connect-config"'));
});

// Catches regressions in web grant scoping, tab expiry, live status/renew long-polls and persisted logout replay across restarts.
test("web grants, tab expiry, status/renew long-polls and logout replay survive restart", { timeout: 10_000 }, async t => {
  const aiDir = makeAiDir(t);
  const srv1 = await start(t, { aiDir });
  const sid = "sess-live";
  const jwt = (extra = {}) => srv1.token({ sid, exp: Math.floor(Date.now() / 1000) + 120, ...extra });

  const owner = await linkDevice(srv1, jwt());
  assert.equal((await post(srv1, "start", owner.token, {})).status, 204);
  const host = await linkDevice(srv1, jwt(), { operator: true, services: ["host", "tet"] });
  assert.equal((await post(srv1, "approve", owner.token, { id: host.id, trustOperator: true })).status, 204);
  const nativeDev = await linkDevice(srv1, jwt());
  const nativeGrant = makeGrant(host.id, nativeDev.id, "host");
  assert.equal((await post(srv1, "approve", owner.token, { id: nativeDev.id, routes: [nativeGrant.grant] })).status, 204);
  const webDev = await linkDevice(srv1, jwt(), { web: true });
  const webHost = makeGrant(host.id, webDev.id, "host");
  const webTet = makeGrant(host.id, webDev.id, "tet");
  assert.equal((await post(srv1, "approve", owner.token, { id: webDev.id, routes: [webHost.grant, webTet.grant] })).status, 204);

  // Portal mode rejects legacy persistent web device bearers and unknown renew keys.
  assert.equal((await post(srv1, "status", webDev.token, {})).status, 401);
  assert.equal((await post(srv1, "renew", jwt(), { publicKey: genKey() })).status, 401);

  // Operator long-polls status; opening a web tab wakes it immediately with webSessions and only web grants.
  const initial = await post(srv1, "status", host.token, {});
  assert.equal(initial.status, 200);
  assert.equal(initial.json.webSessions.length, 0);
  // Sleeping polls must not pin large request bodies until their timeout.
  assert.equal((await post(srv1, "status", host.token, { wait: true, padding: "x".repeat(1024) })).status, 413);
  const waitingStatus = post(srv1, "status", host.token, { version: initial.json.version, wait: true });
  await delay(30);
  const tabPub = genKey();
  const opened = await post(srv1, "web", jwt(), { publicKey: tabPub });
  assert.equal(opened.status, 200);
  assert.equal(opened.json.routes.length, 2);
  assert.ok(opened.json.routes.every(r => r.grant !== digest(nativeGrant.id)));
  assert.equal((await post(srv1, "web", jwt({ sid: "sess-other" }), { publicKey: tabPub })).status, 403);
  const wokeStatus = await waitingStatus;
  assert.equal(wokeStatus.status, 200);
  assert.notEqual(wokeStatus.json.version, initial.json.version);
  assert.equal(wokeStatus.json.webSessions.length, 2);

  // Web tab long-polls renew; revoking the host grant updates routes immediately while tet remains.
  const waitingRevoke = post(srv1, "renew", jwt(), { publicKey: tabPub, version: opened.json.version, wait: true });
  await delay(30);
  assert.equal((await post(srv1, "revoke", owner.token, { id: webHost.id })).status, 204);
  const wokeRevoke = await waitingRevoke;
  assert.equal(wokeRevoke.status, 200);
  assert.deepEqual(wokeRevoke.json.routes.map(r => r.service), ["tet"]);

  // Logout immediately wakes waiting renew with 401.
  const waitingLogout = post(srv1, "renew", jwt(), { publicKey: tabPub, version: wokeRevoke.json.version, wait: true });
  await delay(30);
  assert.equal((await post(srv1, "logout", jwt(), {})).status, 204);
  assert.equal((await waitingLogout).status, 401);

  // Short-lived tab cannot be renewed after its verified expiry passes.
  const expiringPub = genKey();
  const shortTab = await post(srv1, "web", jwt({ sid: "sess-exp", exp: Math.floor(Date.now() / 1000) + 2 }), { publicKey: expiringPub });
  assert.equal(shortTab.status, 200);
  assert.deepEqual(shortTab.json.routes.map(r => r.service), ["tet"]);
  await delay(Math.max(100, shortTab.json.expires - Date.now() + 150));
  assert.equal((await post(srv1, "renew", jwt({ sid: "sess-exp" }), { publicKey: expiringPub })).status, 401);

  // Persisted logout survives restart: a fresh token for the same sid is rejected, a new sid succeeds.
  await srv1.stop();
  const srv2 = await start(t, { data: srv1.data, aiDir, port: new URL(srv1.origin).port });
  assert.equal((await post(srv2, "web", srv2.token({ sid }), { publicKey: genKey() })).status, 401);
  const fresh = await post(srv2, "web", srv2.token({ sid: "sess-fresh" }), { publicKey: genKey() });
  assert.equal(fresh.status, 200);
  assert.deepEqual(fresh.json.routes.map(r => r.service), ["tet"]);
});

// Catches regressions in /v1/relay handshake, binary forwarding, targeted withTet/web revocation and bindHost home isolation.
test("/v1/relay enforces auth, forwards ciphertext and closes bound routes on revocation", { timeout: 10_000 }, async t => {
  // Part 1: portal mode — withTet closure and web tab grant revocation isolation.
  const aiDir = makeAiDir(t);
  const portal = await start(t, { aiDir });
  const jwt = portal.token({ exp: Math.floor(Date.now() / 1000) + 120 });
  const owner = await linkDevice(portal, jwt);
  assert.equal((await post(portal, "start", owner.token, {})).status, 204);
  const host = await linkDevice(portal, jwt, { operator: true, services: ["host", "tet"] });
  assert.equal((await post(portal, "approve", owner.token, { id: host.id, trustOperator: true })).status, 204);
  const nativeDev = await linkDevice(portal, jwt);
  const webDev = await linkDevice(portal, jwt, { web: true });
  const hostR = makeGrant(host.id, nativeDev.id, "host");
  const tetR = makeGrant(host.id, nativeDev.id, "tet");
  const webR = makeGrant(host.id, webDev.id, "host");
  assert.equal((await post(portal, "approve", owner.token, { id: nativeDev.id, routes: [hostR.grant, tetR.grant] })).status, 204);
  assert.equal((await post(portal, "approve", owner.token, { id: webDev.id, routes: [webR.grant] })).status, 204);

  const [tabRoute] = (await post(portal, "web", jwt, { publicKey: genKey() })).json.routes;
  assert.equal(await dialWs(t, portal.origin, { id: hostR.id, token: opaque(), nonce: opaque() }).closed(), 4003);

  const nHost = opaque(), nDev = opaque();
  const wsHost = dialWs(t, portal.origin, { id: hostR.id, token: hostR.a, nonce: nHost, withTet: tetR.id });
  const wsDev = dialWs(t, portal.origin, { id: hostR.id, token: hostR.b, nonce: nDev });
  const wsWeb = dialWs(t, portal.origin, { id: tabRoute.id, token: tabRoute.token, nonce: opaque() });
  assert.deepEqual(await Promise.all([wsHost.next(), wsDev.next()]), [nDev, nHost]);
  await wsWeb.ready;
  assert.equal(await dialWs(t, portal.origin, { id: hostR.id, token: hostR.a, nonce: opaque() }).closed(), 4009);

  const cipher = randomBytes(64);
  wsHost.ws.send(cipher);
  assert.deepEqual(await wsDev.next(), cipher);
  await delay(30);

  // Revoking tetR closes hostR (bound via withTet) with 4000 while leaving unrelated wsWeb open.
  assert.equal((await post(portal, "revoke", owner.token, { id: tetR.id })).status, 204);
  assert.equal(await wsHost.closed(), 4000);
  assert.equal(wsWeb.ws.readyState, WebSocket.OPEN);

  // Revoking webR closes the derived web tab relay socket with 4003.
  assert.equal((await post(portal, "revoke", owner.token, { id: webR.id })).status, 204);
  assert.equal(await wsWeb.closed(), 4003);

  // Part 2: non-portal bindHost isolation — separate web home needs matching live host session and browser.
  const srv = await start(t);
  const jwt2 = srv.token();
  const mgr = await linkDevice(srv, jwt2);
  assert.equal((await post(srv, "start", mgr.token, {})).status, 204);
  const hostOp = await linkDevice(srv, jwt2, { operator: true, services: ["host"] });
  const homeOp = await linkDevice(srv, jwt2, { operator: true, services: ["tet"] });
  for (const op of [hostOp, homeOp]) {
    assert.equal((await post(srv, "approve", mgr.token, { id: op.id, trustOperator: true })).status, 204);
  }
  const webA = await linkDevice(srv, jwt2, { web: true });
  const webB = await linkDevice(srv, jwt2, { web: true });
  const routeHost = makeGrant(hostOp.id, webA.id, "host");
  const routeHomeA = makeGrant(homeOp.id, webA.id, "tet");
  const routeHomeB = makeGrant(homeOp.id, webB.id, "tet");
  assert.equal((await post(srv, "approve", mgr.token, { id: webA.id, routes: [routeHost.grant, routeHomeA.grant] })).status, 204);
  assert.equal((await post(srv, "approve", mgr.token, { id: webB.id, routes: [routeHomeB.grant] })).status, 204);

  async function bind(route, tag) {
    const op = dialWs(t, srv.origin, { id: route.id, token: route.a, nonce: opaque(), bindHost: true });
    const dev = dialWs(t, srv.origin, { id: route.id, token: route.b, nonce: opaque(), bindHost: true });
    const [opHello, devHello] = await Promise.all([op.next(), dev.next()]);
    assert.match(String(opHello), /^bind:/);
    assert.doesNotMatch(String(devHello), /^bind:/);
    op.ws.send(`${route.service}:${tag}`);
    return { bound: await op.next(), closed: op.closed };
  }

  const tag = opaque();
  const liveHost = await bind(routeHost, tag);
  assert.equal(liveHost.bound, routeHost.id);
  assert.equal((await bind(routeHomeB, tag)).bound, 4000);
  assert.equal((await bind(routeHomeA, opaque())).bound, 4000);
  const liveHome = await bind(routeHomeA, tag);
  assert.equal(liveHome.bound, routeHost.id);

  assert.equal((await post(srv, "revoke", mgr.token, { id: routeHost.id })).status, 204);
  assert.equal(await liveHost.closed(), 4003);
  assert.equal(await liveHome.closed(), 4000);
  assert.equal((await bind(routeHomeA, tag)).bound, 4000);
});

// Catches regressions in binary/JSON sidebar snapshot interop, waiting binary long-poll wakeup and CAS 409 conflicts.
test("binary sidebar snapshots interop with JSON, wake binary long-poll readers and enforce CAS", { timeout: 10_000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const devA = await linkDevice(srv, jwt);
  const devB = await linkDevice(srv, jwt);
  const keyA = opaque(64), keyB = opaque(64);
  const initialBox = randomBytes(128).toString("base64url");

  assert.equal((await post(srv, "start", devA.token, { key: keyA, box: initialBox })).status, 204);

  // Reading a legacy base64url TEXT snapshot with Accept: application/octet-stream decodes to raw bytes.
  const binFromText = await post(srv, "read", devA.token, { revision: 0 }, { Accept: "application/octet-stream" });
  assert.equal(binFromText.status, 200);
  assert.equal(binFromText.headers.get("content-type"), "application/octet-stream");
  assert.equal(binFromText.headers.get("x-connect-revision"), "1");
  assert.equal(binFromText.headers.get("x-connect-epoch"), "1");
  assert.equal(binFromText.headers.get("x-connect-key-sender"), devA.publicKey);
  assert.equal(binFromText.headers.get("x-connect-key-box"), keyA);
  assert.deepEqual(binFromText.body, Buffer.from(initialBox, "base64url"));

  // Binary write wakes a waiting binary long-poll reader and rejects stale revision with 409.
  assert.equal((await post(srv, "approve", devA.token, { id: devB.id, key: keyB, epoch: 1, revision: 1, box: initialBox })).status, 204);
  const waitingBin = post(srv, "read", devB.token, { revision: 2, wait: true }, { Accept: "application/octet-stream" });
  await delay(30);

  const rawPayload = randomBytes(128 * 1024);
  const binWrite = await fetch(`${srv.origin}/v1/write`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${devA.token}`,
      "Content-Type": "application/octet-stream",
      "X-Connect-Revision": "2",
    },
    body: rawPayload,
  });
  assert.equal(binWrite.status, 204);

  const woke = await waitingBin;
  assert.equal(woke.status, 200);
  assert.equal(woke.headers.get("content-type"), "application/octet-stream");
  assert.equal(woke.headers.get("x-connect-revision"), "3");
  assert.equal(woke.headers.get("x-connect-epoch"), "1");
  assert.deepEqual(woke.body, rawPayload);

  const conflict = await fetch(`${srv.origin}/v1/write`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${devA.token}`,
      "Content-Type": "application/octet-stream",
      "X-Connect-Revision": "2",
    },
    body: rawPayload,
  });
  assert.equal(conflict.status, 409);

  // JSON reader still receives the BLOB snapshot as canonical base64url, and current revision returns 204.
  const jsonFromBlob = await post(srv, "read", devA.token, { revision: 0 });
  assert.equal(jsonFromBlob.status, 200);
  assert.deepEqual(jsonFromBlob.json, {
    revision: 3,
    epoch: 1,
    box: rawPayload.toString("base64url"),
    key: { sender: devA.publicKey, box: keyA },
  });
  assert.equal((await post(srv, "read", devA.token, { revision: 3 })).status, 204);
});

async function enrolled(srv) {
  const jwt = srv.token();
  const owner = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "start", owner.token)).status, 204);
  const operator = await linkDevice(srv, jwt, { operator: true, services: ["host", "tet"] });
  const host = makeGrant(operator.id, owner.id, "host");
  const tet = makeGrant(operator.id, owner.id, "tet");
  assert.equal((await post(srv, "approve", owner.token, {
    id: operator.id, trustOperator: true, routes: [host.grant, tet.grant],
  })).status, 204);
  return { owner, operator, host, tet };
}

async function control(t, srv, device, services = []) {
  const response = await fetch(srv.origin + "/v2/attach", { method: "POST",
    headers: { Authorization: "Bearer " + device.token, "Content-Type": "application/json" }, body: "{}" });
  assert.equal(response.status, 200);
  const { ticket, wire, relay } = await response.json();
  assert.equal(wire, 2);
  assert.equal(relay, srv.origin.replace(/^http/, "ws") + "/v2/relay");
  const hello = { ticket, wire, services };
  const connection = dialWs(t, srv.origin, hello, "/v2/control");
  const ready = await connection.event("ready");
  assert.equal(ready.leaseMs, 15000);
  assert.equal(await dialWs(t, srv.origin, hello, "/v2/control").closed(), 4003);
  return connection;
}

async function openChannel(device, operator, route) {
  const nonce = opaque();
  device.send({ type: "open", id: route.id, token: route.b, nonce, wire: 2 });
  const { channel, request } = await device.event("pending");
  assert.equal(request, nonce);
  assert.equal((await operator.event("open")).channel, channel);
  operator.send({ type: "accept", id: route.id, channel, token: route.a, nonce: opaque(), wire: 2 });
  assert.equal((await device.event("connected")).channel, channel);
  assert.equal((await operator.event("connected")).nonce, nonce);
  return channel;
}

async function relay(t, srv, endpoint) {
  endpoint.send({ type: "ticket" });
  const { ticket } = await endpoint.event("ticket");
  const data = dialWs(t, srv.origin, { ticket, wire: 2 }, "/v2/relay");
  await data.event("ready");
  return data;
}

// Catches stale authorizations, leaked service notifications and unintended
// disconnection of unrelated channels on a shared endpoint.
test("v2 pairs on demand, scopes hints, leases and revocation, and introduces a waiting v1 peer", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host, tet } = await enrolled(srv);
  const device = await control(t, srv, owner);
  const op = await control(t, srv, operator, ["host", "tet"]);
  const snapshot = (await post(srv, "status", owner.token)).json;
  assert.ok(snapshot.routes.every(r => r.mode === "control"));
  device.send({ type: "subscribe", ids: [host.id] });
  assert.deepEqual((await op.event("watch")).services, ["host"]);
  op.send({ type: "hint", service: "tet" });
  op.send({ type: "hint", service: "host" });
  assert.equal((await device.event("hint")).id, host.id);

  const old = dialWs(t, srv.origin, { id: tet.id, token: tet.b, nonce: opaque() });
  assert.equal((await op.event("legacy")).id, tet.id);
  const listener = dialWs(t, srv.origin, { id: tet.id, token: tet.a, nonce: opaque() });
  await Promise.all([old.next(), listener.next()]);
  old.ws.close();
  await listener.closed();
  device.send({ type: "open", id: host.id, token: host.b, nonce: opaque(), wire: 2, required: ["future"] });
  assert.equal((await device.event("refused")).reason, "upgrade_required");
  device.send({ type: "open", id: host.id, token: host.b, nonce: opaque(), wire: 2 });
  const { channel } = await device.event("pending");
  assert.equal((await op.event("open")).channel, channel);
  op.send({ type: "accept", id: host.id, token: host.a, nonce: opaque(), channel, wire: 2, required: ["future"] });
  for (const ep of [op, device]) assert.equal((await ep.event("closed")).reason, "upgrade_required");
  const a = await openChannel(device, op, host), b = await openChannel(device, op, tet);
  assert.notEqual(a, b);
  const from = await relay(t, srv, device), to = await relay(t, srv, op);
  for (const endpoint of [device, op]) {
    const keys = [(await endpoint.event("relayed")).channel, (await endpoint.event("relayed")).channel];
    assert.deepEqual(keys.sort(), [a, b].sort());
  }
  assert.equal((await post(srv, "revoke", owner.token, { id: host.id })).status, 204);
  assert.deepEqual((await op.event("watch")).services, []);
  assert.equal((await op.event("closed")).channel, a);
  assert.equal((await device.event("closed")).code, 4003);
  op.send({ type: "lease", channels: [a, b], challenge: "check" });
  assert.deepEqual((await op.event("lease")).channels, [b]);
  for (const key of [a, b]) {
    const packet = randomBytes(256);
    packet.writeUInt32BE(key);
    packet[4] = 0;
    from.ws.send(packet);
  }
  assert.equal((await to.next()).readUInt32BE(), b);
  device.ws.close(1000);
  assert.equal(await device.closed(), 1000);
  assert.equal((await op.event("closed")).channel, b);
});

// A relay allowance must remain spent after a restart without taking down
// control, lease renewal, signaling or revocation.
test("relay exhaustion survives restart while a direct channel can still signal", { timeout: 15000 }, async t => {
  const limits = { CONNECT_RELAY_MIB: "1" };
  let srv = await start(t, { limits });
  const { owner, operator, host } = await enrolled(srv);
  for (let pass = 0; pass < 2; pass++) {
    const device = await control(t, srv, owner), op = await control(t, srv, operator, ["host"]);
    const channel = await openChannel(device, op, host);
    const from = await relay(t, srv, device), to = await relay(t, srv, op);
    await Promise.all([device.event("relayed"), op.event("relayed")]);
    const packet = randomBytes(65536);
    packet.writeUInt32BE(channel);
    packet[4] = 1;
    if (!pass) for (let i = 0; i < 16; i++) {
      from.ws.send(packet);
      assert.ok(packet.equals(await to.next()));
    }
    from.ws.send(packet);
    assert.ok((await device.event("relay_limited")).retryAt > Date.now());
    await op.event("relay_limited");
    const data = opaque();
    device.send({ type: "signal", channel, data });
    assert.equal((await op.event("signal")).data, data);
    if (!pass) {
      await srv.stop();
      srv = await start(t, { data: srv.data, port: new URL(srv.origin).port, limits });
    }
  }
});

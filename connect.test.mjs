// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createECDH, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { brotliDecompressSync, gunzipSync } from "node:zlib";
import { generateKeyPair, SignJWT } from "jose";
import WebSocket from "ws";
import { clerkVerifier } from "./clerk.mjs";
import { relay } from "./relay.mjs";
import { webSessions } from "./sessions.mjs";
import { createConnect } from "./server.mjs";
import { digest, openStore } from "./store.mjs";

test("a session for another origin or an impersonated user cannot bind a device", async () => {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const issuer = "https://issuer.example.org";
  const origin = "https://connect.example.org";
  const verify = clerkVerifier({ issuer, origin }, publicKey);
  const now = Math.floor(Date.now() / 1000);
  const sign = changes => new SignJWT({
    sub: "member", sid: "session", azp: origin, iss: issuer, iat: now, nbf: now, exp: now + 60,
    ...changes,
  }).setProtectedHeader({ alg: "RS256" }).sign(privateKey);

  const subject = await verify(await sign({}));
  assert.equal(subject, await verify(await sign({ sid: "new-session" })));
  assert.notEqual(subject, await verify(await sign({ sub: "other-member" })));
  for (const changes of [{ azp: "https://other.example.org" }, { iss: origin }, { act: { sub: "actor" } },
    { sts: "pending" }, { sid: undefined }, { exp: now - 60 }]) {
    await assert.rejects(verify(await sign(changes)));
  }
});

const opaque = (size = 32) => randomBytes(size).toString("base64url");

// A valid session for a different account must not claim the first computer on a restricted server.
test("only the configured account can enroll and open services", async t => {
  const origin = "http://127.0.0.1";
  const publishableKey = "pk_test_" + Buffer.from("issuer.example.org$").toString("base64url");
  const options = { path: ":memory:", origin, publishableKey, allowedAccount: digest("member") };
  for (const allowedAccount of ["", "invalid"]) {
    assert.throws(() => createConnect({ ...options, allowedAccount }), /CONNECT_ALLOWED_ACCOUNT_ID/);
  }
  const server = createConnect(options, digest);
  t.after(() => server.close());
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  async function post(action, key, data) {
    const req = request(origin, { port: server.address().port, method: "POST", path: "/v1/" + action,
      headers: { Host: "127.0.0.1", Origin: origin, Authorization: "Bearer " + key, "Content-Type": "application/json" } });
    req.end(JSON.stringify(data));
    const [response] = await once(req, "response");
    response.resume();
    return response.statusCode;
  }
  const publicKey = createECDH("prime256v1").generateKeys("base64url");
  const token = opaque(), id = digest(publicKey);
  assert.equal(await post("link", token, { name: "Laptop", publicKey }), 201);
  for (const action of ["identify", "check", "hosts", "open"]) {
    assert.equal(await post(action, "other", action === "hosts" ? {} : { id }), 403);
  }
  assert.equal(await post("start", token, {}), 403);
  assert.equal(await post("identify", "member", { id }), 204);
  assert.equal(await post("start", token, {}), 204);
});

function directory(t) {
  const store = openStore(":memory:");
  t.after(() => store.close());
  function link(operator = false, account = "one", webOrigin, publicKey = createECDH("prime256v1").generateKeys("base64url"), options) {
    const auth = opaque();
    const { id } = store.link(auth, { name: "Computer", publicKey, operator, webOrigin, ...options }, Date.now());
    store.identify(id, digest(account));
    return { id, publicKey, call: (action, body = {}) => store.dispatch(store.device(auth), action, body) };
  }
  return { store, link };
}

// A removed browser must lose both sides of its grants before an offline host comes back.
test("relay access is per service and stops before the host acknowledges revocation", t => {
  const { store, link } = directory(t);
  const owner = link();
  owner.call("start");
  const host = link(true, "one", undefined, undefined, { services: ["host", "tet"] });
  const web = link(false, "one", undefined, undefined, { web: true });
  owner.call("approve", { id: host.id, trustOperator: true });
  const grant = service => ({ id: opaque(), host: host.id, device: web.id, service,
    hostAuth: opaque(), deviceAuth: opaque(), hostBox: opaque(96), deviceBox: opaque(96) });
  const read = grant("host"), tet = grant("tet");
  assert.throws(() => owner.call("grant", read), { status: 403 });
  assert.throws(() => web.call("start"), { status: 403 });
  assert.throws(() => store.checkWeb(web.id, digest("other")), { status: 403 });
  owner.call("approve", { id: web.id, routes: [read, tet] });
  assert.equal(store.authorize(read.id, read.hostAuth, tet.id), "host");
  assert.equal(store.authorize(read.id, read.deviceAuth), "device");
  assert.equal(store.authorize(read.id, tet.deviceAuth), undefined);
  assert.throws(() => web.call("read", { revision: 0 }), { status: 403 });
  owner.call("revoke", { id: tet.id });
  assert.equal(store.authorize(read.id, read.hostAuth, tet.id), undefined);
  assert.equal(store.authorize(read.id, read.hostAuth), "host");
  owner.call("remove", { id: web.id });
  assert.equal(store.authorize(read.id, read.hostAuth), undefined);
  assert.equal(store.authorize(read.id, read.deviceAuth), undefined);
  assert.throws(() => store.checkWeb(web.id, digest("one")), { status: 410 });
  for (const route of host.call("status").routes) {
    assert.ok(route.pending && !route.box);
    host.call("retire", { id: route.id });
  }
  assert.deepEqual(host.call("status").routes, []);
});

// A home cannot borrow another browser's host session or keep using one after it ends.
test("a separate web home needs the same live host identity and browser", { timeout: 5000 }, async t => {
  const { store, link } = directory(t);
  const manager = link();
  manager.call("start");
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = "127.0.0.1:" + server.address().port;
  const tunnel = relay(server, "http://" + address, store.authorize);
  t.after(() => server.close());
  const browser = () => link(false, "one", undefined, undefined, { web: true });
  const web = browser(), other = browser();
  const tag = opaque();
  const homeOperator = link(true, "one", undefined, undefined, { services: ["tet"] });
  manager.call("approve", { id: homeOperator.id, trustOperator: true });
  function route(service, device, operator) {
    if (!operator) {
      operator = link(true, "one", undefined, undefined, { services: [service] });
      manager.call("approve", { id: operator.id, trustOperator: true });
    }
    const id = opaque(), a = opaque(), b = opaque();
    const grant = { id, host: operator.id, device: device.id, service, hostBox: opaque(96), deviceBox: opaque(96),
      hostAuth: digest(a), deviceAuth: digest(b) };
    if (manager.call("status").devices.find(d => d.id === device.id).pending) {
      manager.call("approve", { id: device.id, routes: [grant] });
    } else manager.call("grant", grant);
    return { id, a, b, service };
  }
  async function connect({ id, a, b, service }, identity) {
    function socket(token) {
      const ws = new WebSocket("ws://" + address + "/v1/relay");
      t.after(() => ws.terminate());
      ws.on("open", () => ws.send(JSON.stringify({ id, token, nonce: opaque(), bindHost: true })));
      return ws;
    }
    const operator = socket(a), client = socket(b);
    const [[aHello], [bHello]] = await Promise.all([once(operator, "message"), once(client, "message")]);
    assert.match(aHello.toString(), /^bind:/);
    assert.doesNotMatch(bHello.toString(), /^bind:/);
    const closed = once(operator, "close").then(([code]) => code);
    operator.send(service + ":" + identity);
    const bound = await Promise.race([closed, once(operator, "message").then(([data]) => data.toString())]);
    return { id, bound, closed };
  }
  const hostRoute = route("host", web);
  const otherHome = route("tet", other, homeOperator);
  const webHome = route("tet", web, homeOperator);
  const host = await connect(hostRoute, tag);
  assert.equal(host.bound, host.id);
  assert.equal((await connect(otherHome, tag)).bound, 4000);
  assert.equal((await connect(webHome, opaque())).bound, 4000);
  const home = await connect(webHome, tag);
  assert.equal(home.bound, host.id);
  manager.call("revoke", { id: host.id });
  tunnel.invalidate();
  assert.equal(await host.closed, 4003);
  assert.equal(await home.closed, 4000);
  assert.equal((await connect(webHome, tag)).bound, 4000);
});

// An account can have only one active Tet home across tet and tools routes until the last active route is revoked.
test("one active Tet home per account allows many devices and executors, and blocks switching until disconnected", t => {
  const { link } = directory(t);
  const owner = link();
  owner.call("start");
  const homeA = link(true, "one", undefined, undefined, { services: ["tet"] });
  const homeB = link(true, "one", undefined, undefined, { services: ["tet"] });
  const exec1 = link(true, "one", undefined, undefined, { services: ["tools"] });
  const exec2 = link(true, "one", undefined, undefined, { services: ["tools"] });
  for (const op of [homeA, homeB, exec1, exec2]) owner.call("approve", { id: op.id, trustOperator: true });
  const dev1 = link(false, "one", undefined, undefined, { web: true });
  const dev2 = link(false, "one", undefined, undefined, { web: true });
  const dev3 = link(false, "one", undefined, undefined, { web: true });
  const grant = (host, device, service) => ({ id: opaque(), host: host.id, device: device.id, service,
    hostAuth: opaque(), deviceAuth: opaque(), hostBox: opaque(96), deviceBox: opaque(96) });

  const tet1 = grant(homeA, dev1, "tet");
  const tet2 = grant(homeA, dev2, "tet");
  const tools1 = grant(exec1, homeA, "tools");
  const tools2 = grant(exec2, homeA, "tools");
  owner.call("approve", { id: dev1.id, routes: [tet1] });
  owner.call("approve", { id: dev2.id, routes: [tet2] });
  owner.call("grant", tools1);
  owner.call("grant", tools2);

  assert.throws(() => owner.call("grant", grant(homeB, dev1, "tet")), { status: 409 });
  assert.throws(() => owner.call("grant", grant(exec1, homeB, "tools")), { status: 409 });
  assert.throws(() => owner.call("approve", { id: dev3.id, routes: [grant(homeB, dev3, "tet")] }), { status: 409 });

  owner.call("revoke", { id: tet1.id });
  owner.call("revoke", { id: tet2.id });
  owner.call("revoke", { id: tools1.id });
  assert.throws(() => owner.call("grant", grant(homeB, dev1, "tet")), { status: 409 });
  assert.throws(() => owner.call("grant", grant(exec1, homeB, "tools")), { status: 409 });

  owner.call("revoke", { id: tools2.id });
  owner.call("grant", grant(homeB, dev1, "tet"));
  owner.call("grant", grant(exec1, homeB, "tools"));
  assert.throws(() => owner.call("grant", grant(homeA, dev2, "tet")), { status: 409 });
});

test("the picker lists only explicitly published hosts approved on this account until removal", t => {
  const { store, link } = directory(t);
  const webOrigin = "https://host.example.org";
  const browser = link();
  browser.call("start");
  assert.throws(() => link(false, "one", webOrigin), { status: 400 });
  for (const invalid of ["http://host.example.org", webOrigin + "/", "https://user@host.example.org",
    webOrigin + "?token", webOrigin + "#fragment", "http://[::1]", "https://[::ffff:7f00:1]", "not a URL", null]) {
    assert.throws(() => link(true, "one", invalid), { status: 400 });
  }
  const server = link(true, "one", webOrigin);
  const pending = browser.call("status").devices.find(row => row.id === server.id);
  assert.equal(pending.webOrigin, webOrigin);
  assert.equal(browser.call("status").accountId, undefined);
  assert.equal(server.call("status").accountId, undefined);
  assert.throws(() => store.open(digest("one"), server.id), { status: 404 });
  browser.call("approve", { id: link(true).id, trustOperator: true });
  assert.deepEqual(store.hosts(digest("one")), []);
  browser.call("approve", { id: server.id, trustOperator: true });
  assert.deepEqual(store.hosts(digest("one")).map(row => ({ ...row })), [{ id: server.id, name: "Computer", webOrigin }]);
  assert.deepEqual(store.hosts(digest("two")), []);
  const issued = store.open(digest("one"), server.id);
  browser.call("remove", { id: server.id });
  assert.throws(() => server.call("redeem", issued), { status: 401 });
  assert.deepEqual(store.hosts(digest("one")), []);
  const replacement = link(true, "one", webOrigin, server.publicKey);
  browser.call("approve", { id: replacement.id, trustOperator: true });
  assert.throws(() => replacement.call("redeem", issued), { status: 403 });
});

test("a host ticket can be redeemed once, before expiry, only by the selected operator at its enrolled origin", t => {
  const { store, link } = directory(t);
  const accountId = digest("one");
  const webOrigin = "https://host.example.org";
  const first = link(true, "one", webOrigin);
  const other = link(true, "one", webOrigin);
  const foreign = link(true, "two", webOrigin);
  assert.deepEqual(store.hosts(accountId), []);
  first.call("start");
  foreign.call("start");
  assert.equal(first.call("status").accountId, accountId);
  assert.throws(() => store.open(digest("two"), first.id), { status: 404 });
  const issued = store.open(accountId, first.id);
  assert.throws(() => other.call("redeem", issued), { status: 403 });
  first.call("approve", { id: other.id, trustOperator: true });
  assert.throws(() => other.call("redeem", issued), { status: 403 });
  assert.throws(() => foreign.call("redeem", issued), { status: 403 });
  assert.throws(() => first.call("redeem", { ...issued, webOrigin: "https://other.example.org" }), { status: 403 });
  assert.deepEqual(first.call("redeem", issued), { accountId });
  assert.throws(() => first.call("redeem", issued), { status: 403 });
  const expired = store.open(accountId, other.id, Date.now() - 60_000);
  assert.throws(() => other.call("redeem", expired), { status: 403 });
});

test("a trusted server can supply its approver without reading the sidebar or admitting another device", t => {
  const { link } = directory(t);
  const browser = link();
  const server = link(true);
  const second = link();
  const foreign = link(true, "two");
  browser.call("start");
  assert.throws(() => second.call("start"), { status: 409 });
  const initial = { key: opaque(64), box: opaque() };
  browser.call("start", initial);
  assert.throws(() => browser.call("start", initial), { status: 403 });
  assert.throws(() => browser.call("approve", { id: foreign.id, trustOperator: true }), { status: 404 });
  const grant = { id: opaque(), box: opaque(64) };
  const supply = target => server.call("approve", { id: target.id, grant });
  assert.throws(() => supply(browser), { status: 403 });
  browser.call("approve", { id: server.id, trustOperator: true });
  assert.throws(() => server.call("read", { revision: 0 }), { status: 403 });
  assert.throws(() => server.call("start", initial), { status: 403 });
  assert.throws(() => supply(second), { status: 403 });
  supply(browser);
  assert.equal(browser.call("status").grants[0].box, grant.box);
  browser.call("remove", { id: server.id });
  assert.throws(() => supply(browser), { status: 401 });
  assert.deepEqual(browser.call("status").grants, []);
  assert.equal(browser.call("read", { revision: 0 }).revision, 1);
});

// A signed-in tab must never inherit native grants or keep another account’s session alive.
test("web sessions require an active service grant and end on removal, expiry or sign-out", t => {
  const { store, link } = directory(t);
  const owner = link();
  owner.call("start");
  const host = link(true, "one", undefined, undefined, { services: ["host", "tet"] });
  owner.call("approve", { id: host.id, trustOperator: true });
  const grant = (device, service) => ({ id: opaque(), host: host.id, device, service,
    hostAuth: opaque(), deviceAuth: opaque(), hostBox: opaque(96), deviceBox: opaque(96) });
  const native = link();
  owner.call("approve", { id: native.id, routes: [grant(native.id, "host")] });
  const web = webSessions(store);
  const identity = { account: digest("one"), session: opaque(), expires: Date.now() + 60_000 };
  const key = () => createECDH("prime256v1").generateKeys("base64url");
  const tab = key();
  assert.deepEqual(web.open(identity, tab).routes, []);
  const legacy = link(false, "one", undefined, undefined, { web: true });
  const read = grant(legacy.id, "host"), tet = grant(legacy.id, "tet");
  owner.call("approve", { id: legacy.id, routes: [read, tet] });
  const [a, b] = web.open(identity, tab).routes;
  assert.equal(web.authorize(read.id, read.deviceAuth), undefined);
  assert.equal(web.authorize(a.id, digest(a.token)), "device");
  assert.equal(web.authorize(b.id, digest(a.token)), undefined);
  assert.equal(web.forOperator(host.id, identity.account, host.call("status").routes).length, 2);
  assert.equal(web.open(identity, tab).routes[0].id, a.id);
  assert.deepEqual(web.open({ ...identity, account: digest("other") }, key()).routes, []);
  assert.throws(() => web.open({ ...identity, session: opaque() }, tab), { status: 403 });
  const other = { ...identity, session: opaque() };
  const [independent] = web.open(other, key()).routes;
  // A reopened tab needs fresh routes but must recognize the same underlying grant.
  assert.notEqual(independent.id, a.id);
  assert.equal(independent.grant, digest(read.id));
  assert.equal(independent.grant, a.grant);
  assert.notEqual(independent.grant, b.grant);
  web.logout(other);
  assert.equal(web.authorize(independent.id, digest(independent.token)), undefined);
  assert.throws(() => web.open(other, key()), { status: 401 });
  const expiring = key();
  const [expired] = web.open({ ...identity, expires: Date.now() + 1000 }, expiring).routes;
  web.sweep(Date.now() + 2000);
  assert.throws(() => web.open(identity, expiring, true), { status: 401 });
  assert.equal(web.open(identity, tab, true).routes[0].id, a.id);
  assert.equal(web.authorize(expired.id, digest(expired.token)), undefined);
  owner.call("revoke", { id: read.id });
  assert.equal(web.authorize(a.id, digest(a.token)), undefined);
  assert.equal(web.authorize(b.id, digest(b.token)), "device");
  owner.call("remove", { id: legacy.id });
  assert.equal(web.authorize(b.id, digest(b.token)), undefined);
  assert.deepEqual(web.open(identity, tab).routes, []);
});

// Catches regressions in pre-compressed caching, HTML no-store isolation, minimal /session and canonical base64url validation.
test("static assets negotiate compression and ETag while HTML stays no-store and /session stays minimal", async t => {
  const aiDir = mkdtempSync(join(tmpdir(), "connect-portal-"));
  t.after(() => rmSync(aiDir, { recursive: true, force: true }));
  for (const dir of ["client/view", "web/page", "shared", "overlay/src/zen/urlbar"]) {
    mkdirSync(join(aiDir, dir), { recursive: true });
  }
  for (const [rel, body] of [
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
  ]) writeFileSync(join(aiDir, rel), body);

  const publishableKey = "pk_test_" + Buffer.from("issuer.example.org$").toString("base64url");
  const server = createConnect({ path: ":memory:", origin: "http://127.0.0.1", publishableKey, aiDir }, digest);
  t.after(() => server.close());
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const get = (path, headers = {}) => new Promise((resolve, reject) => {
    const req = request("http://127.0.0.1", { port: server.address().port, path, headers: { Host: "127.0.0.1", ...headers } }, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.end();
  });

  const app = await get("/app.js", { "Accept-Encoding": "br, gzip" });
  assert.equal(app.status, 200);
  assert.equal(app.headers["content-encoding"], "br");
  assert.equal(app.headers["cache-control"], "public, max-age=0, must-revalidate");
  assert.equal(Number(app.headers["content-length"]), app.body.length);
  assert.equal(brotliDecompressSync(app.body).toString("utf8"), "console.log('nostreka');\n".repeat(40));
  const cached = await get("/app.js", { "If-None-Match": app.headers.etag });
  assert.equal(cached.status, 304);
  assert.equal(cached.body.length, 0);

  const font = await get("/inter-latin-wght-normal-6JQDYOT4.woff2", { "Accept-Encoding": "br" });
  assert.equal(font.headers["cache-control"], "public, max-age=31536000, immutable");
  assert.equal(font.headers["content-encoding"], undefined);

  const session = await get("/session", { "Accept-Encoding": "gzip" });
  assert.equal(session.status, 200);
  assert.equal(session.headers["cache-control"], "no-store");
  assert.equal(session.headers["x-frame-options"], "SAMEORIGIN");
  assert.equal(session.headers["etag"], undefined);
  const sessionHtml = (session.headers["content-encoding"] === "gzip" ? gunzipSync(session.body) : session.body).toString("utf8");
  assert.ok(!sessionHtml.includes("connect.css"));
  assert.ok(sessionHtml.includes('name="connect-config"'));

  const login = await get("/login");
  assert.equal(login.headers["cache-control"], "no-store");
  assert.ok(login.body.toString("utf8").includes('name="connect-config"'));

  const store = openStore(":memory:");
  t.after(() => store.close());
  const auth = opaque(), publicKey = createECDH("prime256v1").generateKeys("base64url");
  const { id } = store.link(auth, { name: "Laptop", publicKey }, Date.now());
  store.identify(id, digest("one"));
  const badSnapshot = "A".repeat(41) + "B"; // len % 4 === 2 with non-zero trailing bits
  assert.throws(() => store.dispatch(store.device(auth), "start", { key: opaque(64), box: badSnapshot }), { status: 400 });
});

// Catches regressions where targeted relay close misses withTet/web revocations or a server restart clears ended web sessions.
test("targeted revocation closes bound relays and persisted logouts survive restart", { timeout: 5000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), "connect-persist-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "connect.sqlite");
  const store1 = openStore(dbPath);
  const account = digest("one");
  const link = (store, opts = {}) => {
    const auth = opaque(), publicKey = createECDH("prime256v1").generateKeys("base64url");
    const { id } = store.link(auth, { name: "Node", publicKey, ...opts }, Date.now());
    store.identify(id, account);
    return { id, auth, call: (action, body = {}) => store.dispatch(store.device(auth), action, body) };
  };
  const owner = link(store1);
  owner.call("start");
  const host = link(store1, { operator: true, services: ["host", "tet"] });
  const webDev = link(store1, { web: true });
  const native = link(store1);
  owner.call("approve", { id: host.id, trustOperator: true });
  const makeRoute = (device, service) => {
    const id = opaque(), a = opaque(), b = opaque();
    return { id, a, b, grant: { id, host: host.id, device, service, hostAuth: digest(a), deviceAuth: digest(b), hostBox: opaque(96), deviceBox: opaque(96) } };
  };
  const hostR = makeRoute(native.id, "host"), tetR = makeRoute(native.id, "tet"), webR = makeRoute(webDev.id, "host");
  owner.call("approve", { id: native.id, routes: [hostR.grant, tetR.grant] });
  owner.call("approve", { id: webDev.id, routes: [webR.grant] });

  const web1 = webSessions(store1);
  const srv = createServer();
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  t.after(() => srv.close());
  const port = srv.address().port;
  const tunnel = relay(srv, "http://127.0.0.1:" + port, web1.authorize);

  const tabPub = createECDH("prime256v1").generateKeys("base64url");
  const identity = { account, session: opaque(), expires: Date.now() + 60_000 };
  const [tabRoute] = web1.open(identity, tabPub).routes;
  const dial = (id, token, extra = {}) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/relay`);
    t.after(() => ws.terminate());
    ws.on("open", () => ws.send(JSON.stringify({ id, token, nonce: opaque(), ...extra })));
    return ws;
  };
  const wsHost = dial(hostR.id, hostR.a, { withTet: tetR.id });
  const wsDev = dial(hostR.id, hostR.b);
  const wsWeb = dial(tabRoute.id, tabRoute.token);
  await Promise.all([once(wsHost, "message"), once(wsDev, "message"), once(wsWeb, "open")]);
  await new Promise(r => setTimeout(r, 30));

  const hostClosed = once(wsHost, "close").then(([code]) => code);
  const webClosed = once(wsWeb, "close").then(([code]) => code);
  owner.call("revoke", { id: tetR.id });
  tunnel.close([tetR.id], 4003);
  assert.equal(await hostClosed, 4000);
  assert.equal(wsWeb.readyState, 1);

  owner.call("revoke", { id: webR.id });
  tunnel.close([webR.id, ...web1.revokeSource(webR.id)], 4003);
  assert.equal(await webClosed, 4003);

  web1.logout(identity);
  store1.close();

  const store2 = openStore(dbPath);
  t.after(() => store2.close());
  const web2 = webSessions(store2);
  assert.throws(() => web2.open(identity, createECDH("prime256v1").generateKeys("base64url")), { status: 401 });
});

// Catches regressions where status/renew long-polls fail to wake promptly on web session open, grant revoke or logout.
test("status and renew long-polls wake immediately on web session changes, revocations and logout", { timeout: 5000 }, async t => {
  const aiDir = mkdtempSync(join(tmpdir(), "connect-h1-"));
  t.after(() => rmSync(aiDir, { recursive: true, force: true }));
  for (const dir of ["client/view", "web/page", "shared", "overlay/src/zen/urlbar"]) {
    mkdirSync(join(aiDir, dir), { recursive: true });
  }
  for (const [rel, body] of [
    ["client/view/app.js", "export {};"], ["client/view/ui.js", "export {};"],
    ["client/view/view.css", ""], ["client/view/preview.html", "<!doctype html>"],
    ["client/view/tet-small.svg", "<svg/>"], ["web/page/web.js", "export {};"],
    ["web/page/web.css", ""], ["web/page/bridge.js", "export {};"], ["web/page/portal.js", "export {};"],
    ["web/page/index.html", '<!doctype html><head><meta name="connect-api" content="2"></head><body>Opening the host…</body>'],
    ["shared/transport.mjs", "export {};"], ["overlay/src/zen/urlbar/NostrekaConnect.sys.mjs", "export {};"],
  ]) writeFileSync(join(aiDir, rel), body);

  const publishableKey = "pk_test_" + Buffer.from("issuer.example.org$").toString("base64url");
  const account = digest("member"), sessionId = opaque();
  const verify = (tok, web) => web ? { account: digest(tok), session: sessionId, expires: Date.now() + 120_000 } : digest(tok);
  const server = createConnect({ path: ":memory:", origin: "http://127.0.0.1", publishableKey, aiDir }, verify);
  t.after(() => server.close());
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const post = (action, token, data) => new Promise((resolve, reject) => {
    const body = JSON.stringify(data);
    const req = request("http://127.0.0.1", {
      port: server.address().port, method: "POST", path: "/v1/" + action,
      headers: { Host: "127.0.0.1", Origin: "http://127.0.0.1", Authorization: "Bearer " + token,
        "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
    }, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: chunks.length ? JSON.parse(Buffer.concat(chunks)) : null }));
    });
    req.on("error", reject);
    req.end(body);
  });

  const ownerTok = opaque(), ownerPub = createECDH("prime256v1").generateKeys("base64url");
  const { body: { id: ownerId } } = await post("link", ownerTok, { name: "Owner", publicKey: ownerPub });
  await post("identify", "member", { id: ownerId });
  await post("start", ownerTok, {});
  const hostTok = opaque(), hostPub = createECDH("prime256v1").generateKeys("base64url");
  const { body: { id: hostId } } = await post("link", hostTok, { name: "Host", publicKey: hostPub, operator: true, services: ["host"] });
  await post("identify", "member", { id: hostId });
  await post("approve", ownerTok, { id: hostId, trustOperator: true });
  const webTok = opaque(), webPub = createECDH("prime256v1").generateKeys("base64url");
  const { body: { id: webId } } = await post("link", webTok, { name: "Web", publicKey: webPub, web: true });
  await post("identify", "member", { id: webId });
  const grantId = opaque();
  await post("approve", ownerTok, {
    id: webId,
    routes: [{ id: grantId, host: hostId, device: webId, service: "host", hostAuth: opaque(), deviceAuth: opaque(), hostBox: opaque(96), deviceBox: opaque(96) }],
  });

  const initial = await post("status", hostTok, {});
  assert.equal(initial.status, 200);
  assert.equal(typeof initial.body.version, "string");
  assert.equal(initial.body.webSessions.length, 0);

  // Operator long-polls status; opening a web tab must wake it immediately with the new webSession.
  const waitingStatus = post("status", hostTok, { version: initial.body.version, wait: true });
  await new Promise(r => setTimeout(r, 20));
  const tabPub = createECDH("prime256v1").generateKeys("base64url");
  const opened = await post("web", "member", { publicKey: tabPub });
  assert.equal(opened.status, 200);
  assert.equal(typeof opened.body.version, "string");
  const woke = await waitingStatus;
  assert.equal(woke.status, 200);
  assert.notEqual(woke.body.version, initial.body.version);
  assert.equal(woke.body.webSessions.length, 1);

  // Web tab long-polls renew; revoking the grant must wake it immediately with empty routes.
  const waitingRenew = post("renew", "member", { publicKey: tabPub, version: opened.body.version, wait: true });
  await new Promise(r => setTimeout(r, 20));
  assert.equal((await post("revoke", ownerTok, { id: grantId })).status, 204);
  const wokeRenew = await waitingRenew;
  assert.equal(wokeRenew.status, 200);
  assert.deepEqual(wokeRenew.body.routes, []);

  // Logout must immediately wake a waiting renew with 401.
  const waitingLogout = post("renew", "member", { publicKey: tabPub, version: wokeRenew.body.version, wait: true });
  await new Promise(r => setTimeout(r, 20));
  assert.equal((await post("logout", "member", {})).status, 204);
  assert.equal((await waitingLogout).status, 401);
});

// Catches regressions where a momentarily slow relay receiver is killed with 4008 instead of backpressured, or a dead receiver hangs forever.
test("relay pauses and resumes on slow receiver drain, and closes with 4008 if stalled past timeout", { timeout: 5000 }, async t => {
  const { store, link } = directory(t);
  const owner = link();
  owner.call("start");
  const host = link(true, "one", undefined, undefined, { services: ["host"] });
  const dev = link();
  owner.call("approve", { id: host.id, trustOperator: true });
  const routeId = opaque(), hostTok = opaque(), devTok = opaque();
  owner.call("approve", {
    id: dev.id,
    routes: [{ id: routeId, host: host.id, device: dev.id, service: "host",
      hostAuth: digest(hostTok), deviceAuth: digest(devTok), hostBox: opaque(96), deviceBox: opaque(96) }],
  });

  const srv = createServer();
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  t.after(() => srv.close());
  const port = srv.address().port;
  relay(srv, "http://127.0.0.1:" + port, store.authorize, { stallTimeout: 300 });

  async function openPair() {
    const a = new WebSocket(`ws://127.0.0.1:${port}/v1/relay`);
    const b = new WebSocket(`ws://127.0.0.1:${port}/v1/relay`);
    t.after(() => { a.terminate(); b.terminate(); });
    await Promise.all([once(a, "open"), once(b, "open")]);
    a.send(JSON.stringify({ id: routeId, token: hostTok, nonce: opaque() }));
    b.send(JSON.stringify({ id: routeId, token: devTok, nonce: opaque() }));
    await Promise.all([once(a, "message"), once(b, "message")]);
    return [a, b];
  }

  // 1. Transient slow receiver pauses for 120ms (< stallTimeout 300ms) and receives all 60 frames (~3 MiB) without 4008.
  const [a1, b1] = await openPair();
  let closed1 = null;
  a1.on("close", code => { closed1 = code; });
  b1._socket.pause();
  setTimeout(() => b1._socket.resume(), 120);
  const chunk = randomBytes(48 * 1024);
  let got = 0;
  const allGot = new Promise(resolve => b1.on("message", () => { if (++got === 60) resolve(); }));
  for (let i = 0; i < 60; i++) a1.send(chunk, { binary: true });
  await allGot;
  assert.equal(closed1, null);
  a1.close(); b1.close();
  await new Promise(r => setTimeout(r, 30));

  // 2. Permanently stalled receiver exceeds stallTimeout / hardLimit and terminates cleanly with 4008.
  const [a2, b2] = await openPair();
  const closed2 = once(a2, "close").then(([code]) => code);
  b2._socket.pause();
  for (let i = 0; i < 120 && a2.readyState === 1; i++) a2.send(chunk, { binary: true });
  assert.equal(await closed2, 4008);
});

// Catches regressions in binary octet-stream snapshot writes/reads, off-thread SQLite worker persistence, JSON/BLOB interop, and CAS conflicts.
test("binary sidebar snapshots round-trip off-thread, interop with JSON and wake binary long-poll readers", { timeout: 5000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), "connect-h3-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publishableKey = "pk_test_" + Buffer.from("issuer.example.org$").toString("base64url");
  const server = createConnect({ path: join(dir, "connect.sqlite"), origin: "http://127.0.0.1", publishableKey }, digest);
  t.after(() => server.close());
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const reqRaw = (path, headers, body) => new Promise((resolve, reject) => {
    const req = request("http://127.0.0.1", {
      port: server.address().port, method: "POST", path,
      headers: { Host: "127.0.0.1", Origin: "http://127.0.0.1", ...headers, "Content-Length": body.length },
    }, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.end(body);
  });
  const postJson = async (action, token, data, extraHeaders = {}) => {
    const res = await reqRaw("/v1/" + action, {
      Authorization: "Bearer " + token, "Content-Type": "application/json", ...extraHeaders,
    }, Buffer.from(JSON.stringify(data)));
    return { ...res, json: res.headers["content-type"]?.includes("application/json") && res.body.length ? JSON.parse(res.body) : null };
  };

  const tokA = opaque(), pubA = createECDH("prime256v1").generateKeys("base64url");
  const { json: { id: idA } } = await postJson("link", tokA, { name: "A", publicKey: pubA });
  await postJson("identify", "member", { id: idA });
  const initialBox = randomBytes(128).toString("base64url");
  assert.equal((await postJson("start", tokA, { key: opaque(64), box: initialBox })).status, 204);

  // Reading a legacy base64url TEXT snapshot with Accept: application/octet-stream decodes cleanly to raw bytes.
  const binFromText = await postJson("read", tokA, { revision: 0 }, { Accept: "application/octet-stream" });
  assert.equal(binFromText.status, 200);
  assert.equal(binFromText.headers["content-type"], "application/octet-stream");
  assert.equal(binFromText.headers["x-connect-revision"], "1");
  assert.equal(binFromText.headers["x-connect-epoch"], "1");
  assert.deepEqual(binFromText.body, Buffer.from(initialBox, "base64url"));

  // Binary write persists BLOB off-thread via snapshot-worker and wakes a waiting binary long-poll reader.
  const tokB = opaque(), pubB = createECDH("prime256v1").generateKeys("base64url");
  const { json: { id: idB } } = await postJson("link", tokB, { name: "B", publicKey: pubB });
  await postJson("identify", "member", { id: idB });
  assert.equal((await postJson("approve", tokA, { id: idB, key: opaque(64), epoch: 1, revision: 1, box: initialBox })).status, 204);

  const waitingBin = postJson("read", tokB, { revision: 2, wait: true }, { Accept: "application/octet-stream" });
  await new Promise(r => setTimeout(r, 25));
  const rawPayload = randomBytes(128 * 1024);
  const writeRes = await reqRaw("/v1/write", {
    Authorization: "Bearer " + tokA, "Content-Type": "application/octet-stream", "X-Connect-Revision": "2",
  }, rawPayload);
  assert.equal(writeRes.status, 204);

  const woke = await waitingBin;
  assert.equal(woke.status, 200);
  assert.equal(woke.headers["content-type"], "application/octet-stream");
  assert.equal(woke.headers["x-connect-revision"], "3");
  assert.deepEqual(woke.body, rawPayload);

  // Stale revision fails CAS with 409, and JSON reader still reads BLOB as canonical base64url.
  const conflict = await reqRaw("/v1/write", {
    Authorization: "Bearer " + tokA, "Content-Type": "application/octet-stream", "X-Connect-Revision": "2",
  }, rawPayload);
  assert.equal(conflict.status, 409);

  const jsonFromBlob = await postJson("read", tokA, { revision: 0 });
  assert.equal(jsonFromBlob.status, 200);
  assert.equal(jsonFromBlob.json.revision, 3);
  assert.equal(jsonFromBlob.json.box, rawPayload.toString("base64url"));
});

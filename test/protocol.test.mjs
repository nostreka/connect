// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createECDH, createHash, generateKeyPairSync, randomBytes, verify } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http2";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import test from "node:test";
import { buildBinaries, erase, start } from "./server.mjs";
import { capture, restore, snapshot } from "./recovery.mjs";

test.before(buildBinaries);

const ISSUER = "https://issuer.example.org";
const digest = value => createHash("sha256").update(value).digest("base64url");
const opaque = (size = 32) => randomBytes(size).toString("base64url");
const genKey = () => createECDH("prime256v1").generateKeys("base64url");
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function post(srv, action, token, body = {}, headers = {}) {
  const path = action.startsWith("/") ? action : `/v1/${action}`;
  const res = await fetch(srv.origin + path, {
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
  const linked = await post(srv, "link", token, { name: digest(publicKey).slice(0, 12), publicKey, ...opts });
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
    ["client/NOTICES", "Client notices and corresponding source"],
    ["client/view/app.js", "console.log('nostreka');\n".repeat(40)],
    ["client/view/ui.js", "export {};"],
    ["client/view/integration.js", "export {};"],
    ["client/view/view.css", "body{color:inherit}"],
    ["client/view/preview.html", "<!doctype html><p>preview</p>"],
    ["client/view/gecko.html", "<!doctype html><p>viewer</p>"],
    ["client/view/tet-small.svg", "<svg/>"],
    ["client/view/inter-latin-wght-normal-6JQDYOT4.woff2", "wOF2-fake-font-data"],
    ["client/view/chunk-2MSIMQOV.js", "export const shared = true;"],
    ["client/view/code-editor-GHV67S3N.js", "export const editor = true;"],
    ["client/view/file.js", "/* desktop-only */"],
    ["web/page/nostreka.svg", "<svg/>"],
    ["web/page/device.js", "export const version = 3;"],
    ["web/page/profile.js", "export {};"],
    ["web/page/exchange.js", "export {};"],
    ["shared/channel.mjs", "export {};"],
    ["shared/control.mjs", "export {};"],
    ["web/page/web.js", "export {};"],
    ["web/page/web.css", "body{}"],
    ["web/page/bridge.js", "export {};"],
    ["web/page/portal.js", "export {};"],
    ["web/page/link.html", "<!doctype html><p>link</p>"],
    ["client/view/link.js", "export {};"],
    ["web/page/index.html", '<!doctype html><head><meta name="connect-api" content="5"></head><body>Opening the host…</body>'],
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

// Catches regressions in Clerk RS256 claim rejection, Origin/allowedAccount enforcement and account isolation.
test("Clerk RS256 checks, Origin and account restriction reject wrong identities", async t => {
  const memberAccount = digest(`${ISSUER}\0member`);
  const srv = await start(t, { allowedAccount: memberAccount, audience: "connect-api" });

  const cfg = await fetch(`${srv.origin}/config`);
  assert.equal(cfg.status, 200);
  assert.equal(cfg.headers.get("cache-control"), "no-store");
  const cfgJson = await cfg.json();
  assert.equal(cfgJson.issuer, ISSUER);
  assert.match(cfgJson.publishableKey, /^pk_test_/);
  assert.equal(cfgJson.restricted, true);
  assert.ok(!JSON.stringify(cfgJson).includes(memberAccount));
  assert.equal(cfgJson.fleet, 1);
  const hostTok = opaque();
  const hostPub = genKey();
  const linked = await post(srv, "link", hostTok, { publicKey: hostPub });
  assert.equal(linked.status, 201);
  const { id } = linked.json;
  const before = (await post(srv, "status", hostTok)).json;
  assert.equal(before.fleet, 1);
  assert.equal(before.status, "sign-in");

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
  for (const action of ["identify", "block", "fleet"]) {
    assert.equal((await post(srv, action, otherJwt, action === "fleet" ? {} : { id })).status, 403);
  }
  assert.equal((await post(srv, "start", hostTok, {})).status, 403);

  assert.equal((await post(srv, "identify", memberJwt, { id })).status, 204);
  assert.equal((await post(srv, "start", hostTok)).status, 204);
  for (const action of ["fleet", "block"]) {
    assert.equal((await post(srv, action, memberJwt, { id }, { Origin: "" })).status, 403);
    assert.equal((await post(srv, action, hostTok, { id })).status, 401);
  }
  assert.equal((await post(srv, "logout", memberJwt)).status, 204);
  assert.equal((await post(srv, "fleet", memberJwt)).status, 401);
  assert.deepEqual((await post(srv, "fleet", srv.token({ sid: "sess-b" }))).json,
    { devices: [{ id, kind: "browser", blocked: false, online: false }] });
});

// Catches a missing portal asset, a license or cache regression, and sign-in and app pages sharing a looser policy.
test("sign-in and the static API 5 client are served with their own policies", async t => {
  const srv = await start(t, { aiDir: makeAiDir(t) });
  const entry = await fetch(srv.origin, { redirect: "manual" });
  assert.equal(entry.status, 302);
  assert.equal(entry.headers.get("location"), "/app/");
  const root = await fetch(srv.origin + "/login");
  assert.equal(root.status, 200);
  assert.equal(root.headers.get("cache-control"), "no-store");
  assert.equal(root.headers.get("referrer-policy"), "strict-origin");
  const policy = root.headers.get("content-security-policy");
  assert.match(policy, /frame-ancestors 'none'/);
  assert.match(policy, /worker-src 'none'/);
  assert.equal(root.headers.get("cross-origin-opener-policy"), "same-origin-allow-popups");
  const html = await root.text();
  assert.match(html, /name="connect-config"/);
  assert.match(html, /href="\/app\/">Open Nostreka AI/);
  assert.equal(await (await fetch(srv.origin + "/sign-in?manage")).text(), html);
  assert.equal(await (await fetch(srv.origin + "/sign-up")).text(), html);
  // A web bundle without the matching license file used to reach browsers unnoticed.
  for (const [path, expected] of [["/NOTICES.txt", "Schibsted Grotesk"], ["/OFL.txt", "SIL OPEN FONT LICENSE"], ["/app/NOTICES.txt", "Client notices"]]) {
    const response = await fetch(srv.origin + path);
    assert.match(response.headers.get("content-type"), /^text\/plain/);
    assert.ok((await response.text()).includes(expected));
  }
  const login = await fetch(srv.origin + "/login.js", { headers: { "Accept-Encoding": "br, gzip" } });
  assert.equal(login.headers.get("content-encoding"), "br");
  assert.equal(login.headers.get("vary"), "Accept-Encoding");
  assert.equal(await login.text(), readFileSync(new URL("../web/login.js", import.meta.url), "utf8"));
  assert.equal((await fetch(srv.origin + "/login.js", { headers: { "If-None-Match": login.headers.get("etag") } })).status, 304);

  const app = await fetch(srv.origin + "/app/");
  assert.equal(app.status, 200);
  assert.equal(app.headers.get("cache-control"), "no-store");
  assert.equal(app.headers.get("cross-origin-opener-policy"), "same-origin");
  const content = await app.text();
  assert.match(content, /<meta name="portal" content="connect">/);
  assert.doesNotMatch(content, /login\.js|clerk|connect-config/i);
  const csp = app.headers.get("content-security-policy");
  assert.ok(csp.includes("script-src " + srv.origin + "/app/"));
  assert.match(csp, /worker-src 'none'/);
  assert.doesNotMatch(csp, /unsafe|clerk|issuer|v1\/relay/i);
  for (const file of ["app.js", "ui.js", "integration.js", "view.css", "web.js", "web.css", "exchange.js", "bridge.js",
    "portal.js", "profile.js", "connect.mjs", "transport.mjs", "channel.mjs", "control.mjs", "tet-small.svg", "nostreka.svg", "link.js"]) {
    assert.equal((await fetch(srv.origin + "/app/" + file)).status, 200);
  }
  assert.equal(await (await fetch(srv.origin + "/app/device.js")).text(), "export const version = 3;");
  for (const script of ["/login.js", "/app/web.js"]) {
    assert.equal((await fetch(srv.origin + script, { headers: { "Service-Worker": "script" } })).status, 403);
  }
  const preview = await fetch(srv.origin + "/app/preview.html");
  assert.match(preview.headers.get("content-security-policy"), /^sandbox allow-scripts;.*script-src 'unsafe-inline' blob:;.*frame-ancestors 'self'/);
  assert.doesNotMatch(preview.headers.get("content-security-policy"), /allow-same-origin/);
  // Without its own policy the viewer inherits the one of the page and cannot run.
  assert.ok(csp.includes(srv.origin + "/app/gecko.html"));
  assert.match((await fetch(srv.origin + "/app/gecko.html")).headers.get("content-security-policy"),
    /^sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline';.*frame-ancestors 'self'$/);
  const font = await fetch(srv.origin + "/app/inter-latin-wght-normal-6JQDYOT4.woff2");
  assert.equal(font.headers.get("cache-control"), "public, max-age=31536000, immutable");
  // Split esbuild JS chunks (e.g. CodeMirror 6) are served immutably while desktop-only client/view/file.js stays hidden.
  for (const chunk of ["chunk-2MSIMQOV.js", "code-editor-GHV67S3N.js"]) {
    const res = await fetch(srv.origin + "/app/" + chunk);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "public, max-age=31536000, immutable");
  }
  assert.equal((await fetch(srv.origin + "/app/file.js")).status, 404);
  const link = await fetch(srv.origin + "/link");
  assert.equal(await link.text(), "<!doctype html><p>link</p>");
  assert.equal(link.headers.get("content-security-policy"), csp);
  assert.equal(link.headers.get("referrer-policy"), "no-referrer");

  assert.equal((await post(srv, "/v2/attach", srv.token())).status, 401);
});

// A reset, pending device, or blocked last manager must not bootstrap over the original vault.
test("vault is account scoped, manager-created once and readable only after identify", async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const manager = await linkDevice(srv, jwt);
  const pending = await linkDevice(srv, jwt);
  const outsider = await linkDevice(srv, srv.token({ sub: "other" }));
  const box = opaque(48 * 1024);
  const otherBox = opaque(128);
  assert.equal((await post(srv, "vault", jwt)).status, 401);
  const unaffiliated = opaque();
  assert.equal((await post(srv, "link", unaffiliated, { publicKey: genKey() })).status, 201);
  assert.equal((await post(srv, "vault", unaffiliated)).status, 403);
  assert.equal((await post(srv, "vault", manager.token, { box })).status, 403);
  assert.equal((await post(srv, "start", manager.token)).status, 204);
  assert.deepEqual((await post(srv, "vault", pending.token)).json, { box: null });
  for (const invalid of ["not ciphertext", "X".repeat(65540), opaque(40) + "="]) {
    assert.equal((await post(srv, "vault", manager.token, { box: invalid })).status, 400);
  }
  assert.equal((await post(srv, "vault", pending.token, { box })).status, 403);
  assert.equal((await post(srv, "vault", manager.token, { box })).status, 204);
  assert.equal((await post(srv, "vault", manager.token, { box: opaque(96) })).status, 409);
  assert.deepEqual((await post(srv, "vault", pending.token)).json, { box });
  assert.deepEqual((await post(srv, "vault", outsider.token)).json, { box: null });
  assert.equal((await post(srv, "start", outsider.token)).status, 204);
  assert.equal((await post(srv, "vault", outsider.token, { box: otherBox })).status, 204);
  assert.deepEqual((await post(srv, "vault", outsider.token)).json, { box: otherBox });
  // Two unlocked profiles adding hosts must not overwrite each other's verified list.
  const newer = opaque(256);
  const replace = { box: newer, previous: digest(otherBox) };
  assert.equal((await post(srv, "vault", pending.token, replace)).status, 403);
  assert.equal((await post(srv, "vault", manager.token, replace)).status, 409);
  assert.equal((await post(srv, "vault", outsider.token, replace)).status, 204);
  assert.equal((await post(srv, "vault", outsider.token, { ...replace, box: opaque(128) })).status, 409);
  assert.deepEqual((await post(srv, "vault", outsider.token)).json, { box: newer });
  assert.equal((await post(srv, "approve", outsider.token, { id: pending.id, manager: true })).status, 404);
  assert.equal((await post(srv, "block", jwt, { id: outsider.id })).status, 404);
  assert.equal((await post(srv, "block", jwt, { id: manager.id.slice(0, 12) })).status, 400);
  assert.equal((await post(srv, "block", jwt, { id: manager.id })).status, 204);
  assert.equal((await post(srv, "vault", manager.token)).status, 401);
  await srv.stop();
  const after = await start(t, { data: srv.data, port: new URL(srv.origin).port });
  const restored = await linkDevice(after, after.token({ sid: "after-reset" }));
  const status = (await post(after, "status", restored.token)).json;
  assert.equal(status.status, "pending");
  assert.equal(status.fleet, 1);
  assert.equal(status.key, undefined);
  assert.equal((await post(after, "start", restored.token)).status, 409);
  assert.equal((await post(after, "vault", restored.token, { box })).status, 403);
  assert.deepEqual((await post(after, "vault", restored.token)).json, { box });
  assert.equal((await post(after, "vault", manager.token)).status, 401);
  assert.equal((await post(after, "block", after.token(), { id: pending.id })).status, 204);
  assert.equal((await post(after, "vault", pending.token)).status, 401);
  assert.equal((await post(after, "link", opaque(), { publicKey: pending.publicKey })).status, 409);
});

// The remaining native legacy relay must enforce the same revocations as v2.
test("/v1/relay enforces auth, forwards ciphertext and closes bound routes on revocation", { timeout: 10_000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const owner = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "start", owner.token)).status, 204);
  const host = await linkDevice(srv, jwt, { operator: true, services: ["host", "tet"] });
  assert.equal((await post(srv, "approve", owner.token, { id: host.id, trustOperator: true })).status, 204);
  const nativeDev = await linkDevice(srv, jwt);
  const hostR = makeGrant(host.id, nativeDev.id, "host");
  const tetR = makeGrant(host.id, nativeDev.id, "tet");
  assert.equal((await post(srv, "approve", owner.token, { id: nativeDev.id, routes: [hostR.grant, tetR.grant] })).status, 204);
  assert.equal(await dialWs(t, srv.origin, { id: hostR.id, token: hostR.a, nonce: opaque(), bindHost: true }).closed(), 4003);
  assert.equal(await dialWs(t, srv.origin, { id: hostR.id, token: opaque(), nonce: opaque() }).closed(), 4003);

  const nHost = opaque(), nDev = opaque();
  const wsHost = dialWs(t, srv.origin, { id: hostR.id, token: hostR.a, nonce: nHost, withTet: tetR.id });
  const wsDev = dialWs(t, srv.origin, { id: hostR.id, token: hostR.b, nonce: nDev });
  await Promise.all([
    wsHost.next().then(value => assert.equal(value, nDev)),
    wsDev.next().then(value => assert.equal(value, nHost)),
  ]);
  assert.equal(await dialWs(t, srv.origin, { id: hostR.id, token: hostR.a, nonce: opaque() }).closed(), 4009);

  const cipher = randomBytes(64);
  wsHost.ws.send(cipher);
  assert.deepEqual(await wsDev.next(), cipher);

  assert.equal((await post(srv, "revoke", owner.token, { id: tetR.id })).status, 204);
  assert.equal(await wsHost.closed(), 4000);
  assert.equal(await wsDev.closed(), 4000);
});

// Adding sync later must preserve both service grants and never reopen device enrollment.
test("a paired browser can receive one sidebar key from its approver", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const browser = await linkDevice(srv, srv.token());
  const routes = ["host", "tet"].map(service => makeGrant(operator.id, browser.id, service).grant);
  const approve = body => post(srv, "approve", owner.token, { id: browser.id, ...body });
  const status = async () => (await post(srv, "status", browser.token)).json;
  assert.equal((await approve({ routes })).status, 204);
  const before = await status();
  assert.ok(!before.syncAvailable && !before.key);
  const box = opaque(128);
  assert.equal((await post(srv, "start", owner.token, { key: opaque(64), box })).status, 204);
  assert.equal((await status()).syncAvailable, true);
  const update = { epoch: 1, revision: 1, key: opaque(64), box };
  for (const extra of [{ manager: true }, { routes }, { trustOperator: true }, { revision: 0 }]) {
    assert.equal((await approve({ ...update, ...extra })).status, 409);
  }
  assert.equal((await approve(update)).status, 204);
  const after = await status();
  assert.deepEqual(after.routes, before.routes);
  assert.ok(!after.syncAvailable && !after.manager);
  assert.equal(after.key.box, update.key);
  assert.equal((await approve({ ...update, revision: 2 })).status, 409);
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

async function enrolled(srv, jwt = srv.token()) {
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

// A competing take or a delayed outcome must never displace a newer update or expose it to peers.
test("update slots compare holder and build and isolate operator status", async t => {
  const srv = await start(t);
  const { owner, operator: home } = await enrolled(srv);
  const peer = await linkDevice(srv, srv.token(), { operator: true, services: ["storage"] });
  const update = (device, op, build, holder) => post(srv, "updates", device.token, { op, build, holder });
  const status = (device, build) => post(srv, "status", device.token, { build });
  assert.equal((await update(peer, "take", 42)).status, 403);
  assert.equal((await update(owner, "take", 42)).status, 403);
  assert.equal((await status(owner, 42)).status, 403);
  assert.equal((await post(srv, "approve", owner.token, { id: peer.id, trustOperator: true })).status, 204);
  assert.equal((await status(peer, -1)).status, 400);
  assert.equal((await status(peer, 40)).status, 200);
  assert.equal((await status(home, 41)).status, 200);
  assert.equal((await update(home, "take", 42)).status, 204);
  assert.equal((await update(home, "take", 42)).status, 204);
  assert.equal((await update(home, "take", 43)).status, 409);
  assert.equal((await update(peer, "take", 42)).status, 409);
  assert.equal((await update(peer, "release", 42, home.id)).status, 403);
  assert.equal((await update(home, "release", 42, home.id)).status, 204);
  assert.equal((await update(peer, "take", 42)).status, 204);
  assert.equal((await update(home, "fail", 42, home.id)).status, 409);
  assert.equal((await update(peer, "fail", 42, peer.id)).status, 204);
  assert.equal((await update(home, "take", 42)).status, 409);
  assert.equal((await update(peer, "take", 43)).status, 204);
  assert.equal((await update(peer, "release", 42, peer.id)).status, 409);
  assert.deepEqual((await status(peer)).json.updates, { busy: true, failedBuilds: [42] });
  const expected = {
    busy: true, failedBuilds: [42], failures: [{ build: 42, device: peer.id }],
    holder: { id: peer.id, build: 43, online: false },
    builds: { [home.id]: 41, [peer.id]: 40 },
  };
  assert.deepEqual((await status(owner)).json.updates, expected);
  const directory = (await status(home)).json;
  assert.deepEqual(directory.updates, expected);
  assert.ok(!directory.devices.some(d => d.id === peer.id));
});

// A Tet operator with no route to the holder must still see live holder presence and the failure reporter, while peers stay isolated.
test("update status reports live holder presence and failure reporters without exposing peers", { timeout: 10000 }, async t => {
  const srv = await start(t);
  const { owner, operator: home } = await enrolled(srv);
  const peer = await linkDevice(srv, srv.token(), { operator: true, services: ["storage"] });
  assert.equal((await post(srv, "approve", owner.token, { id: peer.id, trustOperator: true })).status, 204);
  assert.equal((await post(srv, "updates", peer.token, { op: "take", build: 42 })).status, 204);

  const initial = (await post(srv, "status", home.token)).json;
  assert.deepEqual(initial.updates.holder, { id: peer.id, build: 42, online: false });
  assert.deepEqual(initial.updates.failures, []);
  assert.ok(!initial.routes.some(r => r.host === peer.id));

  const waitOnline = post(srv, "status", home.token, { wait: true, version: initial.version });
  await delay(50);
  const socket = await control(t, srv, peer, ["storage"]);
  const online = (await waitOnline).json;
  assert.deepEqual(online.updates.holder, { id: peer.id, build: 42, online: true });
  assert.deepEqual((await post(srv, "status", owner.token)).json.updates.holder, { id: peer.id, build: 42, online: true });

  const waitOffline = post(srv, "status", home.token, { wait: true, version: online.version });
  await delay(50);
  socket.ws.close();
  const offline = (await waitOffline).json;
  assert.deepEqual(offline.updates.holder, { id: peer.id, build: 42, online: false });

  assert.equal((await post(srv, "updates", peer.token, { op: "fail", build: 42, holder: peer.id })).status, 204);
  for (const viewer of [home, owner]) {
    const after = (await post(srv, "status", viewer.token)).json.updates;
    assert.equal(after.holder, null);
    assert.deepEqual(after.failedBuilds, [42]);
    assert.deepEqual(after.failures, [{ build: 42, device: peer.id }]);
  }
  assert.deepEqual((await post(srv, "status", peer.token)).json.updates, { busy: false, failedBuilds: [42] });

  // Once any host of the account runs a newer build, the older failure is gone for everyone.
  assert.equal((await post(srv, "status", home.token, { build: 43 })).status, 200);
  for (const viewer of [home, owner]) {
    const after = (await post(srv, "status", viewer.token)).json.updates;
    assert.deepEqual(after.failedBuilds, []);
    assert.deepEqual(after.failures, []);
  }
  assert.deepEqual((await post(srv, "status", peer.token)).json.updates, { busy: false, failedBuilds: [] });
});

// A client that opened Fleet before a passphrase change would write under the old key, and no passphrase would open it.
test("after a passphrase change only a declared change can bring another salt", async t => {
  const srv = await start(t);
  const owner = await linkDevice(srv, srv.token());
  assert.equal((await post(srv, "start", owner.token)).status, 204);
  const sealed = salt => Buffer.concat([salt, randomBytes(64)]).toString("base64url");
  const [older, first, second, third] = Array.from({ length: 4 }, () => randomBytes(32));
  let box = sealed(older), generation = 0;
  const write = async (salt, fields = {}) => {
    const next = sealed(salt);
    const { status } = await post(srv, "vault", owner.token, { box: next, previous: digest(box), generation, ...fields });
    if (status === 204) box = next;
    return status;
  };
  const browser = async salt => {
    const next = sealed(salt);
    const { status } = await post(srv, "browser", owner.token,
      { box: next, previous: digest(box), generation, grants: [], withdraw: [] });
    if (status === 200) { box = next; generation++; }
    return status;
  };
  assert.equal((await post(srv, "vault", owner.token, { box, rekey: true })).status, 400);
  assert.equal((await post(srv, "vault", owner.token, { box })).status, 204);
  // Converting an older vault picks a new salt too.
  assert.equal(await write(first), 204);
  assert.equal(await browser(older), 200);
  assert.equal(await write(first), 204);
  assert.equal(await write(first, { rekey: true }), 400);
  for (const rekey of [false, 1, null]) assert.equal(await write(second, { rekey }), 400);
  assert.equal(await write(second, { rekey: true, previous: digest("stale") }), 409);
  assert.equal(await write(second, { rekey: true }), 204);
  await srv.stop();
  const after = await start(t, { data: srv.data, port: new URL(srv.origin).port });
  assert.equal(await write(first), 409);
  assert.equal(await browser(first), 409);
  assert.deepEqual((await post(after, "vault", owner.token)).json, { box });
  assert.equal(await write(second), 204);
  assert.equal(await browser(second), 200);
  assert.equal(await write(third, { rekey: true }), 204);
  assert.equal(await write(second), 409);
  assert.equal(await write(third), 204);
});

// Agents run on hosts. A copy of the vault there would let them guess the passphrase offline.
test("a host can neither read nor write the vault", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const box = opaque(128);
  assert.equal((await post(srv, "vault", owner.token, { box })).status, 204);
  const waiting = await linkDevice(srv, srv.token(), { operator: true, services: ["host"] });
  for (const host of [operator, waiting]) {
    for (const body of [{}, { box: opaque(128) }, { box: opaque(128), previous: digest(box) }]) {
      const reply = await post(srv, "vault", host.token, body);
      assert.equal(reply.status, 403);
      assert.ok(!reply.body.includes(box));
    }
  }
  const pending = await linkDevice(srv, srv.token());
  for (const { token } of [owner, pending]) assert.deepEqual((await post(srv, "vault", token)).json, { box });
});

// The first computer must be able to leave the owner's key in the vault. Its replacement sees the whole
// account but nobody's sealed grants, and nobody can block the owner's key by mistake.
test("a computer continues under a new key and the owner's key leaves the device list", async t => {
  const srv = await start(t);
  const { owner, operator: home } = await enrolled(srv);
  const pending = async () => {
    const token = opaque(), publicKey = genKey();
    const { json } = await post(srv, "link", token, { publicKey });
    return { id: json.id, token, publicKey };
  };
  const computer = await pending();
  const { grant } = makeGrant(home.id, computer.id, "host");
  const adopt = (token, body) => post(srv, "adopt", token, body);
  const stranger = await linkDevice(srv, srv.token({ sub: "user_other" }));
  assert.equal((await adopt(home.token, { id: computer.id, routes: [grant] })).status, 403);
  assert.equal((await adopt(owner.token, { id: stranger.id, routes: [{ ...grant, device: stranger.id }] })).status, 409);
  assert.equal((await adopt(owner.token, { id: computer.id, routes: [grant], manager: true })).status, 400);
  assert.equal((await adopt(owner.token, { id: computer.id, routes: [makeGrant(home.id, owner.id, "storage").grant] })).status, 400);
  const list = async () => (await post(srv, "fleet", srv.token())).json.devices.map(d => d.id);
  assert.ok((await list()).includes(owner.id));

  assert.equal((await adopt(owner.token, { id: computer.id, routes: [grant] })).status, 204);
  assert.deepEqual((await list()).sort(), [home.id, computer.id].sort());
  assert.equal((await post(srv, "block", srv.token(), { id: owner.id })).status, 404);
  assert.equal((await post(srv, "status", owner.token)).json.manager, true);
  const bare = await pending();
  assert.equal((await adopt(owner.token, { id: bare.id, routes: [] })).status, 204);
  assert.equal((await post(srv, "status", bare.token)).json.status, "connected");

  const peer = await linkDevice(srv, srv.token(), { operator: true, services: ["storage"] });
  assert.equal((await post(srv, "approve", owner.token, { id: peer.id, trustOperator: true })).status, 204);
  const shared = makeGrant(peer.id, home.id, "storage").grant;
  assert.equal((await post(srv, "grant", owner.token, shared)).status, 204);
  const narrow = (await post(srv, "status", computer.token)).json;
  assert.deepEqual([narrow.manager, narrow.updates, narrow.devices.length, narrow.routes.length], [false, undefined, 1, 1]);
  const wide = (await post(srv, "status", computer.token, { overview: true })).json;
  assert.equal(wide.manager, false);
  assert.equal(wide.devices.find(d => d.id === owner.id).vaulted, true);
  assert.ok(wide.devices.some(d => d.id === peer.id) && peer.id in wide.updates.builds);
  assert.equal(wide.routes.find(r => r.id === grant.id).box, grant.deviceBox);
  assert.equal(wide.routes.find(r => r.id === shared.id).box, null);
  assert.equal((await post(srv, "revoke", computer.token, { id: shared.id })).status, 404);

  const phone = await linkDevice(srv, srv.token());
  const visit = makeGrant(home.id, phone.id, "host").grant;
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, session: true, routes: [visit] })).status, 204);
  assert.equal((await post(srv, "status", phone.token, { overview: true })).json.devices.length, 1);
});

// Every client takes the STUN address from status. An account that turned it off must stop receiving it.
test("built-in STUN reports the public address and each account can turn it off", { timeout: 10000 }, async t => {
  const probe = createSocket("udp4").bind(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  await new Promise(resolve => probe.close(resolve));
  const srv = await start(t, { limits: { CONNECT_STUN_PORT: String(port) } });
  const client = createSocket("udp4").bind(0, "127.0.0.1");
  t.after(() => client.close());
  const request = Buffer.concat([Buffer.from("000100002112a442", "hex"), randomBytes(12)]);
  client.send(request, port, "127.0.0.1");
  const [reply] = await once(client, "message");
  assert.equal(reply.readUInt16BE(26) ^ 0x2112, client.address().port);
  assert.equal((reply.readUInt32BE(28) ^ 0x2112a442) >>> 0, 0x7f000001);

  const { owner: manager, operator } = await enrolled(srv);
  const status = async ({ token }) => (await post(srv, "status", token)).json;
  const { stun, version } = await status(manager);
  assert.equal(stun, "stun:127.0.0.1:" + port);
  assert.equal((await post(srv, "stun", operator.token, { enabled: false })).status, 403);
  const waiting = post(srv, "status", manager.token, { version, wait: true });
  assert.equal((await post(srv, "stun", manager.token, { enabled: false })).status, 204);
  assert.equal((await waiting).json.stunOff, true);
  assert.equal((await status(manager)).stun, undefined);
  assert.equal((await post(srv, "stun", manager.token, { enabled: true })).status, 204);
  assert.equal((await status(manager)).stun, stun);
});

// Blocking or removing a holder must wake waiting operators and leave the slot available.
test("retiring an operator frees its update slot and wakes status polls", { timeout: 10000 }, async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  for (const action of ["block", "remove"]) {
    const peer = await linkDevice(srv, srv.token(), { operator: true, services: ["host"] });
    assert.equal((await post(srv, "approve", owner.token, { id: peer.id, trustOperator: true })).status, 204);
    assert.equal((await post(srv, "updates", peer.token, { op: "take", build: 42 })).status, 204);
    const { version, updates } = (await post(srv, "status", operator.token)).json;
    assert.equal(updates.holder.id, peer.id);
    const waiting = post(srv, "status", operator.token, { wait: true, version });
    await delay(50);
    const auth = action === "block" ? srv.token() : owner.token;
    assert.equal((await post(srv, action, auth, { id: peer.id })).status, 204);
    const after = (await waiting).json;
    assert.notEqual(after.version, version);
    assert.equal(after.updates.busy, false);
    assert.equal(after.updates.holder, null);
    assert.equal(after.updates.builds[peer.id], undefined);
  }
});

// A unilateral consent must never expose another account or leave a usable relay after withdrawal.
test("person relay requires both home managers and either can end the live pair", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const a = await enrolled(srv);
  const b = await enrolled(srv, srv.token({ sub: "second", sid: "elsewhere" }));
  const [left, right] = a.operator.id < b.operator.id ? [a, b] : [b, a];
  const status = async device => (await post(srv, "status", device.token)).json;
  for (const revoker of [right, left]) {
    const token = opaque(), other = opaque();
    const consent = (home, peer, secret) => ({ id: opaque(), home: home.operator.id, peer: peer.operator.id,
      auth: digest(secret), box: opaque(96) });
    const p = consent(left, right, token), q = consent(right, left, other);
    const id = `person/${p.id}/${q.id}`;
    const hello = { id, token, nonce: opaque() };
    assert.equal((await post(srv, "person", left.operator.token, p)).status, 403);
    assert.equal((await post(srv, "person", right.owner.token, p)).status, 403);
    assert.equal((await post(srv, "person", left.owner.token, { ...p, service: "host" })).status, 400);
    assert.equal((await post(srv, "person", left.owner.token, p)).status, 204);
    assert.deepEqual((await status(right.owner)).people, []);
    assert.deepEqual((await status(left.operator)).people, []);
    // The owner recognizes a waiting contact by the name it sealed itself.
    const [waiting] = (await status(left.owner)).people;
    assert.equal(waiting.box, p.box);
    assert.equal(waiting.other, null);
    assert.equal(await dialWs(t, srv.origin, hello).closed(), 4003);
    assert.equal((await post(srv, "person", right.owner.token, q)).status, 204);
    const home = await status(left.operator);
    assert.equal(home.people[0].box, p.box);
    assert.equal(home.people[0].publicKey, right.operator.publicKey);
    assert.equal(home.people[0].other, q.id);
    assert.ok(!home.devices.some(d => d.id === q.home));
    assert.ok(!home.routes.some(r => r.device === q.home || r.host === q.home));
    assert.equal(await dialWs(t, srv.origin, { ...hello, withTet: left.tet.id }).closed(), 4003);
    const first = dialWs(t, srv.origin, hello);
    const second = dialWs(t, srv.origin, { id, token: other, nonce: opaque() });
    assert.equal(await second.next(), hello.nonce);
    await first.next();
    const frame = randomBytes(64);
    second.ws.send(frame);
    assert.deepEqual(await first.next(), frame);
    const body = { id: revoker === left ? p.id : q.id, service: "person" };
    assert.equal((await post(srv, "revoke", revoker.owner.token, body)).status, 204);
    assert.equal(await first.closed(), 4003);
    assert.equal(await second.closed(), 4003);
    assert.equal(await dialWs(t, srv.origin, hello).closed(), 4003);
    assert.deepEqual((await status(left.owner)).people, []);
    assert.deepEqual((await status(right.owner)).people, []);
  }
});

async function control(t, srv, device, services = [], extra = {}) {
  const response = await fetch(srv.origin + "/v2/attach", { method: "POST",
    headers: { Authorization: "Bearer " + device.token, "Content-Type": "application/json" }, body: "{}" });
  assert.equal(response.status, 200);
  const { ticket, wire, relay } = await response.json();
  assert.equal(wire, 2);
  assert.equal(relay, srv.origin.replace(/^http/, "ws") + "/v2/relay");
  const hello = { ticket, wire, services, ...extra };
  const connection = dialWs(t, srv.origin, hello, "/v2/control");
  connection.ticket = ticket;
  const ready = connection.hello = await connection.event("ready");
  assert.equal(ready.leaseMs, 15000);
  return connection;
}

async function openChannel(device, operator, route, extra = {}) {
  const nonce = opaque();
  device.send({ type: "open", id: route.id, token: route.b, nonce, wire: 2, ...extra });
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

const visit = async (t, srv, token, extra = {}) => {
  const guest = dialWs(t, srv.origin, { wire: 2, link: token, relay: 1, ...extra }, "/v2/control");
  guest.hello = await guest.event("ready");
  return guest;
};
const announce = (operator, ...links) => operator.send({ type: "links",
  links: links.map(({ id, b, expires }) => ({ id, auth: digest(b), expires })) });
const settled = async endpoint => {
  endpoint.send({ type: "lease", channels: [], challenge: "settled" });
  await endpoint.event("lease");
};
function guestLink(expires = Date.now() + 60_000) {
  const token = opaque();
  return { id: opaque(), a: token, b: token, expires };
}

// A link must open one channel for a stranger, learn nothing about the account and end with its withdrawal.
test("a link lets people without an account reach only its operator until it ends", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host } = await enrolled(srv);
  const op = await control(t, srv, operator, ["host"], { resumes: 1 });
  assert.equal(op.hello.links, 1);
  const to = await relay(t, srv, op);
  const link = guestLink(), other = guestLink(), short = guestLink(Date.now() + 2500);
  const refused = token => dialWs(t, srv.origin, { wire: 2, link: token }, "/v2/control").closed();
  assert.equal(await refused(link.b), 4003);
  announce(op, link, other, short);
  await settled(op);
  assert.equal(await refused(link.id), 4003);
  assert.equal(await refused(digest(link.b)), 4003);

  const guests = await Promise.all([visit(t, srv, link.b, { resumes: 1 }), visit(t, srv, link.b)]);
  assert.deepEqual(Object.keys(guests[1].hello).sort(), ["leaseMs", "maxFrame", "relayTicket", "type", "version", "wire"]);
  assert.equal(guests[1].hello.version, "");
  const channels = [];
  for (const guest of guests) channels.push(await openChannel(guest, op, link));
  assert.notEqual(channels[0], channels[1]);
  const from = dialWs(t, srv.origin, { ticket: guests[0].hello.relayTicket, wire: 2 }, "/v2/relay");
  await from.event("ready");
  await guests[0].event("relayed");
  const packet = randomBytes(256);
  packet.writeUInt32BE(channels[0]);
  packet[4] = 1;
  from.ws.send(packet);
  assert.deepEqual(await to.next(), packet);
  to.ws.send(packet);
  assert.deepEqual(await from.next(), packet);

  // A dropped connection comes back, as for a paired device.
  guests[0].ws.close(4001);
  await guests[0].closed();
  const back = dialWs(t, srv.origin, { wire: 2, resume: guests[0].hello.resume }, "/v2/control");
  assert.deepEqual((await back.event("ready")).channels, [channels[0]]);

  // Another link, a paired route and the operator's own messages stay out of reach.
  for (const message of [
    { type: "open", id: other.id, token: other.b, nonce: opaque(), wire: 2 },
    { type: "open", id: host.id, token: host.b, nonce: opaque(), wire: 2 },
  ]) {
    const guest = await visit(t, srv, link.b);
    guest.send(message);
    assert.equal((await guest.event("refused")).reason, "revoked");
  }
  for (const message of [{ type: "subscribe", ids: [host.id] }, { type: "links", links: [] }, { type: "hint", service: "host" }]) {
    const guest = await visit(t, srv, link.b);
    guest.send(message);
    assert.equal(await guest.closed(), 4003);
  }
  const device = await control(t, srv, owner);
  device.send({ type: "links", links: [] });
  assert.equal(await device.closed(), 4003);

  // The deadline and a shorter list both end an open visit. The other link goes on.
  const late = await visit(t, srv, short.b), kept = await visit(t, srv, other.b);
  assert.equal(await late.closed(), 4003);
  assert.equal(await refused(short.b), 4003);
  announce(op, other);
  assert.deepEqual(await Promise.all([back.closed(), guests[1].closed()]), [4003, 4003]);
  assert.equal(await refused(link.b), 4003);
  op.ws.close(1000);
  assert.equal(await kept.closed(), 4003);
  assert.equal(await refused(other.b), 4003);
});

// A link passed around must not use up the owner's own access.
test("guests are limited in number and to half of the relay allowance", { timeout: 20000 }, async t => {
  const srv = await start(t, { limits: { CONNECT_RELAY_MIB: "2" } });
  const { owner, operator, host } = await enrolled(srv);
  const op = await control(t, srv, operator, ["host"]);
  const to = await relay(t, srv, op);
  const link = guestLink();
  announce(op, link);
  await settled(op);
  const device = await control(t, srv, owner);
  const own = await openChannel(device, op, host);
  const guest = await visit(t, srv, link.b);
  const channel = await openChannel(guest, op, link);
  const mine = await relay(t, srv, device);
  await Promise.all([device.event("relayed"), op.event("relayed")]);
  const theirs = dialWs(t, srv.origin, { ticket: guest.hello.relayTicket, wire: 2 }, "/v2/relay");
  await theirs.event("ready");
  await Promise.all([guest.event("relayed"), op.event("relayed")]);
  const packet = (id, size = 65536) => {
    const bytes = randomBytes(size);
    bytes.writeUInt32BE(id);
    bytes[4] = 1;
    return bytes;
  };
  for (let i = 0; i < 16; i++) {
    theirs.ws.send(packet(channel));
    await to.next();
  }
  theirs.ws.send(packet(channel));
  await guest.event("relay_limited");
  const next = packet(own);
  mine.ws.send(next);
  assert.ok(next.equals(await to.next()));

  const more = await Promise.all(Array.from({ length: 31 }, () => visit(t, srv, link.b)));
  assert.equal(more.length, 31);
  assert.equal(await dialWs(t, srv.origin, { wire: 2, link: link.b }, "/v2/control").closed(), 4008);
  await control(t, srv, owner);
});

// A server restart must reach both sockets before exit, even when control cleanup closes its relay.
test("shutdown announces service restart on control and relay", { timeout: 10000 }, async t => {
  const srv = await start(t);
  const { owner } = await enrolled(srv);
  const device = await control(t, srv, owner);
  const data = await relay(t, srv, device);
  await srv.stop();
  assert.deepEqual(await Promise.all([device.closed(), data.closed()]), [1012, 1012]);
});

// A lost connection used to end every channel, so each dropout downloaded all conversations again.
// Waiting must not outlive a withdrawal, a goodbye or a host that cannot wait.
test("a lost recipient takes its channels back unless access ended meanwhile", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host, tet } = await enrolled(srv);
  const resume = async token => {
    const next = dialWs(t, srv.origin, { wire: 2, resume: token, relay: 1 }, "/v2/control");
    next.hello = await next.event("ready");
    return next;
  };
  const refused = token => dialWs(t, srv.origin, { wire: 2, resume: token }, "/v2/control").closed();
  const op = await control(t, srv, operator, ["host", "tet"], { resumes: 1 });
  assert.equal(op.hello.resume, undefined);
  const to = await relay(t, srv, op);
  const device = await control(t, srv, owner, [], { resumes: 1, relay: 1 });
  const token = device.hello.resume;
  const a = await openChannel(device, op, host), b = await openChannel(device, op, tet);
  const from = dialWs(t, srv.origin, { ticket: device.hello.relayTicket, wire: 2 }, "/v2/relay");
  await from.event("ready");
  for (const endpoint of [device, op]) for (let i = 0; i < 2; i++) await endpoint.event("relayed");

  device.ws.close(4001);
  for (let i = 0; i < 2; i++) await op.event("unrelayed");
  op.send({ type: "lease", channels: [a, b], challenge: "away" });
  assert.deepEqual((await op.event("lease")).channels.sort(), [a, b].sort());
  assert.equal(await refused(token.slice(0, -4) + "AAAA"), 4003);

  const back = await resume(token);
  assert.deepEqual(back.hello.channels.sort(), [a, b].sort());
  const data = dialWs(t, srv.origin, { ticket: back.hello.relayTicket, wire: 2 }, "/v2/relay");
  await data.event("ready");
  for (const endpoint of [back, op]) for (let i = 0; i < 2; i++) await endpoint.event("relayed");
  const forwards = async socket => {
    const packet = randomBytes(256);
    packet.writeUInt32BE(a);
    packet[4] = 0;
    socket.ws.send(packet);
    assert.deepEqual(await to.next(), packet);
  };
  await forwards(data);

  // The recipient can notice first, while the old socket still looks open.
  const moved = await resume(token);
  assert.equal(await back.closed(), 4000);
  for (let i = 0; i < 2; i++) await op.event("unrelayed");
  moved.ws.close(4001);
  await moved.closed();

  // Its next relay socket needs no ticket and can overtake the control socket.
  const quick = dialWs(t, srv.origin, { wire: 2, resume: token }, "/v2/relay");
  await quick.event("ready");
  for (let i = 0; i < 2; i++) await op.event("relayed");
  const both = await resume(token);
  assert.equal(both.hello.relayTicket, undefined);
  for (let i = 0; i < 2; i++) await both.event("relayed");
  await forwards(quick);
  both.ws.close(4001);
  await both.closed();
  for (let i = 0; i < 2; i++) await op.event("unrelayed");
  assert.equal((await post(srv, "revoke", owner.token, { id: host.id })).status, 204);
  assert.equal((await op.event("closed")).channel, a);
  const last = await resume(token);
  assert.deepEqual(last.hello.channels, [b]);
  last.ws.close(1000);
  assert.equal((await op.event("closed")).channel, b);
  assert.equal(await refused(token), 4003);

  // An older host cannot wait, so its channel ends at once.
  op.ws.close(1000);
  await op.closed();
  const older = await control(t, srv, operator, ["host", "tet"]);
  const again = await control(t, srv, owner, [], { resumes: 1 });
  const c = await openChannel(again, older, tet);
  again.ws.close(4001);
  assert.equal((await older.event("closed")).channel, c);
  await resume(again.hello.resume);
  assert.equal((await post(srv, "remove", owner.token, { id: operator.id })).status, 204);
});

// Failing to prepare the relay ticket used to leave the endpoint without a socket and lose its channels.
test("a used-up ticket limit does not cost a returning recipient its channels", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host } = await enrolled(srv);
  const op = await control(t, srv, operator, ["host"], { resumes: 1 });
  const device = await control(t, srv, owner, [], { resumes: 1 });
  const channel = await openChannel(device, op, host);
  while ((await post(srv, "/v2/attach", owner.token)).status === 200);
  device.ws.close(4001);
  await device.closed();
  const back = dialWs(t, srv.origin, { wire: 2, resume: device.hello.resume, relay: 1 }, "/v2/control");
  const { channels, relayTicket } = await back.event("ready");
  assert.deepEqual([channels, relayTicket], [[channel], undefined]);
});

// Revoking one guidance scope must leave the contact and other Spaces on that home usable.
test("guidance has independent encrypted grants on the Tet endpoint", async t => {
  const srv = await start(t);
  const { owner, operator, tet } = await enrolled(srv);
  const edit = makeGrant(operator.id, owner.id, "guidance");
  const other = makeGrant(operator.id, owner.id, "guidance");
  const grant = body => post(srv, "grant", owner.token, body);
  assert.equal((await grant({ ...edit.grant, guidance: {} })).status, 400);
  assert.equal((await grant(edit.grant)).status, 204);
  assert.equal((await grant(other.grant)).status, 204);
  const device = await control(t, srv, owner);
  const host = await control(t, srv, operator, ["tet"]);
  const channel = await openChannel(device, host, edit);
  assert.equal((await post(srv, "revoke", owner.token, { id: edit.id })).status, 204);
  for (const ep of [device, host]) assert.equal((await ep.event("closed")).channel, channel);
  assert.ok(await openChannel(device, host, other));
  assert.ok(await openChannel(device, host, tet));
});

// A desktop with an older host grant could not unlock Fleet, because its upgraded grant was refused.
test("a new host grant replaces the current one but not a withdrawn one", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host, tet } = await enrolled(srv);
  const grant = route => post(srv, "grant", owner.token, route.grant);
  const device = await control(t, srv, owner);
  const op = await control(t, srv, operator, ["host", "tet"]);
  const old = await openChannel(device, op, host), contact = await openChannel(device, op, tet);
  const next = makeGrant(operator.id, owner.id, "host");
  assert.equal((await grant(next)).status, 204);
  for (const ep of [device, op]) assert.equal((await ep.event("closed")).channel, old);
  op.send({ type: "lease", channels: [old, contact], challenge: "check" });
  assert.deepEqual((await op.event("lease")).channels, [contact]);
  assert.ok(await openChannel(device, op, next));
  const hosts = async () => (await post(srv, "status", owner.token)).json.routes.filter(r => r.service === "host");
  assert.deepEqual((await hosts()).map(r => r.id), [next.id]);
  assert.equal((await post(srv, "revoke", owner.token, { id: host.id })).status, 404);
  assert.equal((await post(srv, "revoke", owner.token, { id: next.id })).status, 204);
  assert.equal((await grant(makeGrant(operator.id, owner.id, "host"))).status, 409);
  assert.deepEqual((await hosts()).map(r => [r.id, r.pending]), [[next.id, true]]);
});

// Catches stale authorizations, leaked service notifications and unintended
// disconnection of unrelated channels on a shared endpoint.
test("v2 pairs on demand, scopes hints, leases and revocation, and introduces a waiting v1 peer", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host, tet } = await enrolled(srv);
  const device = await control(t, srv, owner);
  const replay = { ticket: device.ticket, wire: 2, services: [] };
  assert.equal(await dialWs(t, srv.origin, replay, "/v2/control").closed(), 4003);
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

// Catches a watch notice sent before "ready". Peers drop such a connection, so
// a watched computer could never come back after a server restart.
test("a computer that someone watches is greeted before anything else", { timeout: 10000 }, async t => {
  const srv = await start(t);
  const { owner, operator, host } = await enrolled(srv);
  const device = await control(t, srv, owner);
  device.send({ type: "subscribe", ids: [host.id] });
  device.send({ type: "ticket" });
  await device.event("ticket");
  const op = await control(t, srv, operator, ["host", "tet"]);
  assert.deepEqual((await op.event("watch")).services, ["host"]);
});

// Catches a second tab replacing the first, a revoke or block that leaves
// another tab's channel, relay binding or hint subscription alive, and a
// manager gaining concurrent sessions from the client's web flag.
test("tabs of a remembered web recipient share a grant and all close on revoke and block", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const jwt = srv.token();
  const browser = await linkDevice(srv, jwt);
  const host = makeGrant(operator.id, browser.id, "host"), tet = makeGrant(operator.id, browser.id, "tet");
  assert.equal((await post(srv, "approve", owner.token, { id: browser.id, routes: [host.grant, tet.grant] })).status, 204);
  const op = await control(t, srv, operator, ["host", "tet"]);
  const tabA = await control(t, srv, browser, [], { web: true });
  const tabB = await control(t, srv, browser, [], { web: true });
  const manager = await control(t, srv, owner, [], { web: true });
  await control(t, srv, owner, [], { web: true });
  assert.equal(await manager.closed(), 4000);

  tabA.send({ type: "subscribe", ids: [host.id] });
  assert.deepEqual((await op.event("watch")).services, ["host"]);
  tabB.send({ type: "subscribe", ids: [host.id, tet.id] });
  assert.deepEqual((await op.event("watch")).services, ["host", "tet"]);
  op.send({ type: "hint", service: "host" });
  for (const tab of [tabA, tabB]) assert.equal((await tab.event("hint")).id, host.id);

  const nonce = opaque(), open = { type: "open", id: host.id, token: host.b, wire: 2 };
  tabA.send({ ...open, nonce });
  const { channel: a } = await tabA.event("pending");
  tabA.send({ ...open, nonce });
  assert.equal((await tabA.event("pending")).channel, a);
  tabA.send({ ...open, nonce: opaque() });
  assert.equal((await tabA.event("refused")).reason, "busy");
  assert.equal((await op.event("open")).channel, a);
  op.send({ type: "accept", id: host.id, channel: a, token: host.a, nonce: opaque(), wire: 2 });
  await Promise.all([tabA.event("connected"), op.event("connected")]);
  const b = await openChannel(tabB, op, host);
  assert.notEqual(a, b);
  const fromA = await relay(t, srv, tabA), fromB = await relay(t, srv, tabB), to = await relay(t, srv, op);
  assert.equal((await tabA.event("relayed")).channel, a);
  assert.equal((await tabB.event("relayed")).channel, b);
  assert.deepEqual([(await op.event("relayed")).channel, (await op.event("relayed")).channel].sort(), [a, b].sort());
  const packet = key => { const p = randomBytes(64); p.writeUInt32BE(key); p[4] = 0; return p; };
  for (const [key, data] of [[a, fromA], [b, fromB]]) {
    to.ws.send(packet(key));
    assert.equal((await data.next()).readUInt32BE(), key);
  }

  assert.equal((await post(srv, "revoke", owner.token, { id: host.id })).status, 204);
  assert.deepEqual((await op.event("watch")).services, ["tet"]);
  const closed = [await op.event("closed"), await op.event("closed")];
  assert.deepEqual(closed.map(c => c.channel).sort(), [a, b].sort());
  assert.ok(closed.every(c => c.code === 4003 && c.reason === "revoked"));
  for (const [tab, key] of [[tabA, a], [tabB, b]]) assert.equal((await tab.event("closed")).channel, key);
  op.send({ type: "hint", service: "host" });
  op.send({ type: "hint", service: "tet" });
  assert.equal((await tabB.event("hint")).id, tet.id);
  const c = await openChannel(tabA, op, tet);
  await Promise.all([tabA.event("relayed"), op.event("relayed")]);
  for (const key of [a, b, c]) to.ws.send(packet(key));
  assert.equal((await fromA.next()).readUInt32BE(), c);
  op.send({ type: "lease", channels: [a, b, c], challenge: "revoked" });
  assert.deepEqual((await op.event("lease")).channels, [c]);

  assert.equal((await post(srv, "block", jwt, { id: browser.id })).status, 204);
  for (const socket of [tabA, tabB, fromA, fromB]) assert.equal(await socket.closed(), 4003);
  op.send({ type: "lease", channels: [c], challenge: "blocked" });
  const seen = [];
  let v;
  while ((v = JSON.parse(await op.next())).type !== "lease") if (v.type !== "changed") seen.push(v);
  assert.deepEqual(v.channels, []);
  assert.deepEqual(seen.map(v => v.type).sort(), ["closed", "watch"]);
  assert.equal(seen.find(v => v.type === "closed").channel, c);
  assert.deepEqual(seen.find(v => v.type === "watch").services, []);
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

// A block must stop existing channels and outstanding credentials before the next write.
test("blocking shuts down live v1/v2 and waits for sidebar rotation", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const jwt = srv.token();
  const client = await linkDevice(srv, jwt);
  const host = makeGrant(operator.id, client.id, "host");
  const tet = makeGrant(operator.id, client.id, "tet");
  const box = opaque(128);
  assert.equal((await post(srv, "start", owner.token, { key: opaque(64), box })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, {
    id: client.id, routes: [host.grant, tet.grant], epoch: 1, revision: 1, key: opaque(64), box,
  })).status, 204);
  const device = await control(t, srv, client);
  const op = await control(t, srv, operator, ["host", "tet"]);
  const channel = await openChannel(device, op, host);
  const data = await relay(t, srv, device);
  await relay(t, srv, op);
  await Promise.all([device.event("relayed"), op.event("relayed")]);
  const standby = (await post(srv, "/v2/attach", client.token)).json;
  device.send({ type: "ticket" });
  const queued = await device.event("ticket");
  // Wait for the operator's legacy notification before answering on its v1 socket.
  const b = dialWs(t, srv.origin, { id: tet.id, token: tet.b, nonce: opaque() });
  assert.equal((await op.event("legacy")).id, tet.id);
  const a = dialWs(t, srv.origin, { id: tet.id, token: tet.a, nonce: opaque() });
  await Promise.all([a.next(), b.next()]);
  assert.deepEqual((await post(srv, "fleet", jwt)).json.devices, [
    { id: owner.id, kind: "browser", online: false, blocked: false },
    { id: operator.id, kind: "host", online: true, blocked: false },
    { id: client.id, kind: "browser", online: true, blocked: false },
  ]);
  const status = (await post(srv, "status", client.token)).json;
  assert.equal(status.fleet, 1);
  assert.ok(status.devices.every(d => d.name === d.id.slice(0, 12)));
  const poll = post(srv, "status", client.token, { wait: true, version: status.version });
  const read = post(srv, "read", client.token, { wait: true, revision: 2 });
  await delay(50);
  assert.equal((await post(srv, "block", jwt, { id: client.id })).status, 204);
  for (const socket of [a, b, data, device]) assert.equal(await socket.closed(), 4003);
  assert.equal((await poll).status, 401);
  assert.equal((await read).status, 401);
  op.send({ type: "lease", channels: [channel], challenge: "blocked" });
  assert.deepEqual((await op.event("closed")).reason, "revoked");
  assert.deepEqual((await op.event("lease")).channels, []);
  assert.equal(await dialWs(t, srv.origin, standby, "/v2/control").closed(), 4003);
  assert.equal(await dialWs(t, srv.origin, { ticket: queued.ticket, wire: 2 }, "/v2/relay").closed(), 4003);
  assert.equal(await dialWs(t, srv.origin, { id: host.id, token: host.b, nonce: opaque() }).closed(), 4003);
  assert.equal((await post(srv, "/v2/attach", client.token)).status, 401);
  const { lastUsed, ...listed } = (await post(srv, "fleet", jwt)).json.devices.at(-1);
  assert.ok(lastUsed);
  assert.deepEqual(listed, { id: client.id, kind: "browser", blocked: true, online: false });
  const current = (await post(srv, "status", operator.token)).json;
  assert.ok(current.devices.some(d => d.id === client.id && d.blocked));
  assert.ok(current.routes.filter(r => r.device === client.id).every(r => r.pending && !r.box));
  assert.equal((await post(srv, "grant", owner.token, makeGrant(operator.id, client.id, "host").grant)).status, 403);
  assert.equal((await post(srv, "write", owner.token, { revision: 2, box })).status, 409);
  const keys = [{ id: owner.id, box: opaque(64) }];
  const removal = { id: client.id, revision: 2, box: opaque(128), keys };
  assert.equal((await post(srv, "remove", owner.token, {
    ...removal, keys: [...keys, { id: client.id, box: opaque(64) }],
  })).status, 409);
  assert.equal((await post(srv, "remove", owner.token, removal)).status, 204);
  const rotated = (await post(srv, "read", owner.token, { revision: 2 })).json;
  assert.equal(rotated.epoch, 2);
  assert.equal(rotated.key.box, keys[0].box);
  assert.equal((await post(srv, "write", owner.token, { revision: 3, box: opaque(128) })).status, 204);
});

// Cutover removes invitations, recovery and stale grants once, without losing encrypted sync.
test("startup scrubs private fields, retires old grants and preserves fresh ones on restart", async t => {
  const srv = await start(t);
  const { owner, operator, host } = await enrolled(srv);
  const box = opaque(128), key = opaque(64);
  assert.equal((await post(srv, "start", owner.token, { key, box })).status, 204);
  const browser = await linkDevice(srv, srv.token());
  const webGrant = makeGrant(operator.id, browser.id, "host");
  const grant = { id: opaque(), box: opaque(96) };
  const approve = { id: browser.id, routes: [webGrant.grant] };
  assert.equal((await post(srv, "approve", operator.token, { id: owner.id, grant })).status, 403);
  assert.equal((await post(srv, "approve", owner.token, { ...approve, grant })).status, 403);
  assert.equal((await post(srv, "approve", owner.token, {
    id: browser.id, routes: [{ ...webGrant.grant, grant }],
  })).status, 400);
  assert.equal((await post(srv, "approve", owner.token, approve)).status, 204);
  const pending = await linkDevice(srv, srv.token());
  await srv.stop();
  const path = join(srv.data, "connect.sqlite");
  const db = new DatabaseSync(path);
  // Recreate the 0.2.1 device fields around real persisted credentials and grants.
  db.exec(`DROP TRIGGER require_rotation;
    DROP INDEX temporary;
    DROP TABLE vaults;
    ALTER TABLE devices DROP COLUMN temporaryUntil;
    ALTER TABLE devices DROP COLUMN blocked;
    ALTER TABLE devices ADD COLUMN web INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE devices ADD COLUMN name TEXT;
    ALTER TABLE devices ADD COLUMN webOrigin TEXT;
    UPDATE devices SET name='private-label-sentinel', webOrigin='https://private-origin.test';`);
  db.prepare("UPDATE devices SET web=1 WHERE id=?").run(browser.id);
  db.exec(`CREATE TABLE deliveries (
      id TEXT PRIMARY KEY, sender TEXT REFERENCES devices(id) ON DELETE CASCADE,
      recipient TEXT REFERENCES devices(id) ON DELETE CASCADE, box TEXT, expires INTEGER);
    CREATE TABLE recoveries (
      account TEXT PRIMARY KEY REFERENCES accounts(id), device TEXT REFERENCES devices(id) ON DELETE CASCADE,
      proof TEXT, publicKey TEXT, box TEXT, keyBox TEXT, keySender TEXT, failures INTEGER, retry INTEGER);
    ALTER TABLE sync_support ADD COLUMN recovering INTEGER;`);
  const proof = opaque(), privateBox = opaque(128);
  db.prepare("INSERT INTO recoveries VALUES(?,?,?,?,?,?,?,0,0)")
    .run(srv.account, owner.id, digest(proof), genKey(), privateBox, opaque(64), owner.publicKey);
  db.prepare("INSERT INTO deliveries VALUES(?,?,?,?,?)")
    .run(grant.id, operator.id, owner.id, grant.box, Date.now() + 600000);
  db.prepare("INSERT INTO sync_support(device,recovering) VALUES(?,1)").run(pending.id);
  db.close();
  const options = { data: srv.data, port: new URL(srv.origin).port };
  const migrated = await start(t, options);
  for (const old of [browser, pending]) assert.equal((await post(migrated, "status", old.token)).status, 401);
  for (const route of [host, webGrant]) {
    assert.equal(await dialWs(t, migrated.origin, { id: route.id, token: route.b, nonce: opaque() }).closed(), 4003);
  }
  const state = (await post(migrated, "status", owner.token)).json;
  assert.equal(state.manager, true);
  const recipient = await linkDevice(migrated, migrated.token());
  const waiting = (await post(migrated, "status", recipient.token)).json;
  assert.equal(waiting.status, "pending");
  assert.equal((await post(migrated, "accept", owner.token, { id: grant.id })).status, 410);
  assert.equal((await post(migrated, "recovery", owner.token, { proof })).status, 410);
  assert.equal((await post(migrated, "recover", recipient.token, { proof, key, box })).status, 410);
  assert.equal((await post(migrated, "/v2/sync/head", recipient.token, { proof })).status, 403);
  assert.equal((await post(migrated, "cancel", recipient.token)).status, 204);
  assert.equal(state.routes.length, 3);
  assert.ok(state.routes.every(r => r.pending && r.box === null));
  assert.deepEqual(state.devices.map(d => d.id), [owner.id, operator.id]);
  assert.deepEqual((await post(migrated, "read", owner.token, { revision: 0 })).json,
    { box, revision: 1, epoch: 1, key: { sender: owner.publicKey, box: key } });
  assert.equal((await post(migrated, "retire", operator.token, { id: host.id })).status, 204);
  const fresh = makeGrant(operator.id, owner.id, "host");
  assert.equal((await post(migrated, "grant", owner.token, fresh.grant)).status, 204);
  await migrated.stop();
  const cleaned = new DatabaseSync(path, { readOnly: true });
  assert.equal(cleaned.prepare("SELECT name FROM sqlite_schema WHERE name IN ('deliveries','recoveries')").get(), undefined);
  assert.deepEqual(cleaned.prepare("PRAGMA table_info(sync_support)").all().map(row => row.name), ["device"]);
  cleaned.close();
  const bytes = readFileSync(path);
  for (const text of ["private-label-sentinel", "private-origin.test", host.grant.hostBox,
    webGrant.grant.deviceBox, digest(proof), privateBox, grant.box]) {
    assert.equal(bytes.includes(text), false);
  }
  const after = await start(t, options);
  assert.equal((await post(after, "status", browser.token)).status, 401);
  const status = (await post(after, "status", operator.token)).json;
  assert.deepEqual(status.routes.filter(r => !r.pending).map(r => r.id), [fresh.id]);
});

// A tab's separate edit must never outlive its original contact or extend its deadline.
test("temporary edits require a live Tet route and close with it", async t => {
  const srv = await start(t);
  const { owner, operator, tet } = await enrolled(srv);
  const tab = await linkDevice(srv, srv.token());
  const contact = makeGrant(operator.id, tab.id, "tet");
  const edit = makeGrant(operator.id, tab.id, "guidance");
  const approve = route => post(srv, "approve", owner.token, { id: tab.id, temporary: true, routes: [route.grant] });
  assert.equal((await approve(edit)).status, 403);
  assert.equal((await approve(contact)).status, 204);
  const db = new DatabaseSync(join(srv.data, "connect.sqlite"), { readOnly: true });
  t.after(() => db.close());
  const deadline = () => db.prepare("SELECT temporaryUntil FROM devices WHERE id=?").get(tab.id).temporaryUntil;
  const until = deadline();
  const grant = (route, tetRouteId) => post(srv, "grant", owner.token, { ...route.grant, tetRouteId });
  assert.equal((await grant(edit)).status, 403);
  assert.equal((await grant(edit, tet.id)).status, 403);
  assert.equal((await grant(makeGrant(operator.id, tab.id, "host"), contact.id)).status, 400);
  assert.equal((await grant(edit, contact.id)).status, 204);
  assert.equal(deadline(), until);
  const device = await control(t, srv, tab);
  const host = await control(t, srv, operator, ["tet"]);
  const channel = await openChannel(device, host, edit);
  assert.equal((await post(srv, "revoke", tab.token, { id: contact.id })).status, 204);
  for (const ep of [device, host]) assert.equal((await ep.event("closed")).channel, channel);
  assert.equal((await grant(makeGrant(operator.id, tab.id, "guidance"), contact.id)).status, 403);
});

// Polls, background navigation and leases must not save an abandoned tab or expire an active conversation.
test("session use slides the idle limit and expiry withdraws every route", { timeout: 15000 }, async t => {
  const idle = 3000;
  const srv = await start(t, { limits: { CONNECT_TEST_SESSION_IDLE_MS: String(idle) } });
  const { owner, operator } = await enrolled(srv);
  const jwt = srv.token();
  const capable = { sessionManage: 1 };
  const op = await control(t, srv, operator, ["host", "tet"], capable);
  const status = async device => (await post(srv, "status", device.token, capable)).json;
  const roster = async () => (await status(owner)).devices;
  const desktop = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "approve", owner.token, { id: desktop.id,
    routes: [makeGrant(operator.id, desktop.id, "host").grant] })).status, 204);
  const session = async () => {
    const client = await linkDevice(srv, jwt);
    const routes = ["host", "tet", "manage"].map(service => makeGrant(operator.id, client.id, service));
    routes[2].grant.sessionManage = 1;
    assert.equal((await post(srv, "approve", owner.token, { id: client.id, session: true,
      routes: routes.map(r => r.grant) })).status, 204);
    const me = (await status(client)).devices[0];
    assert.equal(me.session, true);
    assert.ok(me.lastUsed > 0);
    return { client, routes, approved: me.lastUsed, socket: await control(t, srv, client, [], { web: true, ...capable }) };
  };
  const active = await session(), tab = await session();
  await delay(10); // Past one simulated hour in the three-second trial.
  const background = await openChannel(tab.socket, op, tab.routes[2], { background: true });
  const channel = await openChannel(active.socket, op, active.routes[0]);
  assert.ok((await status(active.client)).devices[0].lastUsed > active.approved);
  op.send({ type: "use", channel: background });
  tab.socket.send({ type: "use", channel }); // another recipient's channel
  const data = await relay(t, srv, tab.socket);
  const standby = (await post(srv, "/v2/attach", tab.client.token)).json;
  for (let i = 0; i < 3; i++) {
    await delay(700);
    active.socket.send({ type: "use", channel });
    op.send({ type: "lease", channels: [channel, background], challenge: "renew" });
    assert.deepEqual((await op.event("lease")).channels, [channel, background]);
    assert.equal((await status(tab.client)).devices[0].lastUsed, tab.approved);
  }
  assert.equal(await tab.socket.closed(), 4003);
  assert.equal(await data.closed(), 4003);
  assert.equal((await op.event("closed")).reason, "revoked");
  assert.ok(Date.now() >= active.approved + idle);
  assert.equal((await status(active.client)).status, "connected");
  const gone = await post(srv, "status", tab.client.token);
  assert.equal(gone.status, 401);
  assert.deepEqual(gone.json, { code: "revoked", instance: standby.instance });
  assert.equal((await post(srv, "status", "invalid")).json, null);
  assert.equal(await dialWs(t, srv.origin, standby, "/v2/control").closed(), 4003);
  const devices = await roster();
  assert.equal(devices.some(d => d.id === tab.client.id), false);
  for (const { id } of [owner, operator, desktop]) assert.equal(devices.find(d => d.id === id).session, undefined);
  const pending = (await status(operator)).routes.filter(r => r.device === tab.client.id);
  assert.equal(pending.length, 3);
  assert.ok(pending.every(r => r.pending && !r.box));
  for (const { id, b } of tab.routes) {
    assert.equal(await dialWs(t, srv.origin, { id, token: b, nonce: opaque() }).closed(), 4003);
    assert.equal((await post(srv, "retire", operator.token, { id })).status, 204);
  }
  assert.equal((await status(operator)).routes.some(r => r.device === tab.client.id), false);
});

// Operators ask every six seconds and a sidebar edit wakes its readers. Repeating the list cost gigabytes a day,
// and an answer that hides a real change would keep a withdrawn grant alive.
test("an unchanged directory is named instead of repeated, and only sidebar readers follow its edits", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const status = async (device, body) => (await post(srv, "status", device.token, body)).json;
  const phone = await linkDevice(srv, srv.token());
  const host = makeGrant(operator.id, phone.id, "host");
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, session: true, routes: [host.grant] })).status, 204);
  assert.equal((await post(srv, "start", owner.token, { key: opaque(64), box: opaque(128) })).status, 204);

  const full = await status(operator);
  const short = await status(operator, { directory: full.directory });
  const { devices, routes, contactOnly, people, ...rest } = full;
  assert.ok(devices.length && routes.length && contactOnly && people);
  assert.deepEqual(short, { ...rest, unchanged: 1 });
  // Other questions select other rows.
  assert.ok((await status(operator, { directory: full.directory, sessionManage: 1 })).devices);
  assert.ok((await status(operator, { directory: "older" })).devices);
  assert.equal((await post(srv, "status", operator.token, { directory: 1 })).status, 400);

  const reader = await status(owner), session = await status(phone);
  const socket = await control(t, srv, phone, []);
  const woken = status(owner, { wait: true, version: reader.version, directory: reader.directory });
  const sleeping = status(phone, { wait: true, version: session.version, directory: session.directory });
  await delay(50);
  assert.equal((await post(srv, "write", owner.token, { revision: 1, epoch: 1, box: opaque(128) })).status, 204);
  const edited = await woken;
  assert.equal(edited.revision, 2);
  assert.equal(edited.unchanged, 1);
  assert.notEqual(edited.version, reader.version);
  assert.equal((await status(phone)).version, session.version);

  assert.equal((await post(srv, "revoke", owner.token, { id: host.id })).status, 204);
  assert.equal((await sleeping).routes.find(r => r.id === host.id)?.pending ?? true, true);
  assert.equal(JSON.parse(await socket.next()).sequence, 1);
  const after = await status(operator, { directory: full.directory });
  assert.equal(after.routes.find(r => r.id === host.id).pending, true);
  assert.notEqual(after.directory, full.directory);
});

// Sessions cannot receive desktop grants and repeated requests within the same hour must not rewrite last use.
test("session approval excludes elevated roles and only recipient route requests count", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const client = await linkDevice(srv, srv.token());
  const approve = extra => post(srv, "approve", owner.token, { id: client.id, session: true, ...extra });
  const host = makeGrant(operator.id, client.id, "host");
  for (const extra of [{ manager: true }, { key: opaque(64) }, { temporary: true }, { trustOperator: true }]) {
    assert.equal((await approve({ routes: [host.grant], ...extra })).status, 403);
  }
  assert.equal((await approve({ session: "web" })).status, 400);
  assert.equal((await approve({ routes: [] })).status, 204);
  const grant = route => post(srv, "grant", owner.token, route.grant);
  assert.equal((await grant(host)).status, 204);
  assert.equal((await grant(makeGrant(operator.id, client.id, "manage"))).status, 403);
  assert.equal((await post(srv, "start", owner.token, { key: opaque(64), box: opaque(128) })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: client.id, epoch: 1, revision: 1,
    key: opaque(64), box: opaque(128) })).status, 409);
  const state = async () => (await post(srv, "status", client.token)).json;
  const before = await state();
  assert.ok(!before.syncAvailable);
  const tet = makeGrant(operator.id, client.id, "tet");
  assert.equal((await grant(tet)).status, 204);
  const controlSocket = await control(t, srv, client);
  const home = await control(t, srv, operator, ["tet"]);
  const channel = await openChannel(controlSocket, home, tet);
  controlSocket.send({ type: "use", channel });
  controlSocket.send({ type: "ticket" });
  await controlSocket.event("ticket"); // The preceding use was processed.
  assert.equal((await state()).devices[0].lastUsed, before.devices[0].lastUsed);
  const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
  const previous = Date.now() - 3_600_000;
  db.prepare("UPDATE devices SET sessionLastUsed=? WHERE id=?").run(previous, client.id);
  db.close();
  const dial = token => dialWs(t, srv.origin, { id: host.id, token, nonce: opaque() });
  const op = dial(host.a);
  await op.ready;
  assert.equal(await dial(opaque()).closed(), 4003);
  assert.equal((await state()).devices[0].lastUsed, previous);
  const device = dial(host.b);
  await device.next();
  assert.ok((await state()).devices[0].lastUsed > before.devices[0].lastUsed);
  assert.equal((await post(srv, "remove", client.token, { id: client.id })).status, 204);
  assert.equal(await device.closed(), 4003);
  assert.equal((await state()).code, "revoked");
});

// An installed browser has no idle limit, so its last contact must never look like a session's.
test("an installed browser reports its last contact at most once per hour", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const before = Date.now();
  const row = async id => (await post(srv, "status", owner.token)).json.devices.find(d => d.id === id);
  await post(srv, "status", operator.token);
  const me = await row(owner.id);
  assert.ok(me.lastUsed >= before - 3_600_000);
  assert.equal(me.session, undefined);
  assert.equal((await row(operator.id)).lastUsed, undefined);
  const set = value => {
    const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
    db.prepare("UPDATE devices SET lastSeen=? WHERE id=?").run(value, owner.id);
    db.close();
  };
  const recent = Date.now() - 600_000;
  set(recent);
  assert.equal((await row(owner.id)).lastUsed, recent);
  const { version } = (await post(srv, "status", owner.token)).json;
  set(Date.now() - 40 * 24 * 3_600_000);
  const waiting = post(srv, "status", owner.token, { version, wait: true });
  await delay(300);
  const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
  const seen = db.prepare("SELECT lastSeen FROM devices WHERE id=?").get(owner.id).lastSeen;
  db.close();
  assert.ok(seen >= before);
  assert.equal((await post(srv, "cancel", (await linkDevice(srv, srv.token())).token, {})).status, 204);
  await waiting;
});

// The one-time cleanup must leave installed devices and still-live temporary grants alone.
test("session migration removes only old temporary approvals with no live routes", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const enroll = async temporary => {
    const device = await linkDevice(srv, srv.token());
    const route = makeGrant(operator.id, device.id, "host");
    assert.equal((await post(srv, "approve", owner.token, { id: device.id, temporary, routes: [route.grant] })).status, 204);
    return { device, route };
  };
  const desktop = await enroll(false), expired = await enroll(true), live = await enroll(true);
  await srv.stop();
  const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
  db.exec("DROP INDEX sessions; ALTER TABLE devices DROP COLUMN sessionLastUsed; ALTER TABLE devices DROP COLUMN lastSeen;");
  db.prepare("DELETE FROM routes WHERE id=?").run(desktop.route.id);
  db.prepare("UPDATE routes SET temporaryUntil=1 WHERE id=?").run(expired.route.id);
  db.close();
  const opts = { data: srv.data, port: new URL(srv.origin).port };
  const migrated = await start(t, opts);
  const status = (srv, device) => post(srv, "status", device.token);
  assert.equal((await status(migrated, expired.device)).status, 401);
  for (const { device } of [desktop, live]) assert.equal((await status(migrated, device)).status, 200);
  assert.equal((await post(migrated, "revoke", owner.token, { id: live.route.id })).status, 204);
  await migrated.stop();
  const again = await start(t, opts);
  assert.equal((await status(again, live.device)).status, 200);
  const pending = (await status(again, operator)).json.routes.find(r => r.id === expired.route.id);
  assert.ok(pending.pending && !pending.box);
});

// A killed tab must not occupy a device slot or keep forwarding after its 30-minute grant.
test("temporary recipients accept routes only and disappear on lock or expiry", { timeout: 10000 }, async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const jwt = srv.token();
  const client = await linkDevice(srv, jwt);
  const host = makeGrant(operator.id, client.id, "host");
  const approve = { id: client.id, temporary: true, routes: [host.grant] };
  for (const extra of [{ manager: true }, { key: opaque(64) }, { trustOperator: true }]) {
    assert.equal((await post(srv, "approve", owner.token, { ...approve, ...extra })).status, 403);
  }
  const before = Date.now();
  assert.equal((await post(srv, "approve", owner.token, approve)).status, 204);
  const after = Date.now();
  assert.equal((await post(srv, "grant", owner.token, makeGrant(operator.id, client.id, "tet").grant)).status, 403);
  const device = await control(t, srv, client);
  const op = await control(t, srv, operator, ["host"]);
  await openChannel(device, op, host);

  // Advance only this synthetic row's deadline and let the normal writer reap it.
  const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
  const { temporaryUntil } = db.prepare("SELECT temporaryUntil FROM devices WHERE id=?").get(client.id);
  assert.ok(temporaryUntil >= before + 1_800_000 && temporaryUntil <= after + 1_800_000);
  db.prepare("UPDATE devices SET temporaryUntil=1 WHERE id=?").run(client.id);
  db.close();
  assert.equal(await device.closed(), 4003);
  assert.equal((await op.event("closed")).reason, "revoked");
  assert.equal((await post(srv, "status", client.token)).status, 401);
  assert.equal(await dialWs(t, srv.origin, { id: host.id, token: host.b, nonce: opaque() }).closed(), 4003);
  assert.equal((await post(srv, "fleet", jwt)).json.devices.length, 2);
  assert.equal((await post(srv, "retire", operator.token, { id: host.id })).status, 204);

  const other = await linkDevice(srv, jwt);
  const fresh = makeGrant(operator.id, other.id, "host");
  assert.equal((await post(srv, "approve", owner.token, { id: other.id, temporary: true, routes: [fresh.grant] })).status, 204);
  assert.equal((await post(srv, "block", jwt, { id: owner.id })).status, 204);
  assert.equal((await post(srv, "remove", other.token, { id: other.id })).status, 204);
  assert.equal((await post(srv, "fleet", jwt)).json.devices.length, 2);
});

async function sidebar(srv, { token }) {
  assert.equal((await post(srv, "start", token, { key: opaque(64), box: opaque(128) })).status, 204);
  const { convert } = (await post(srv, "status", token, { sync: 2 })).json.sync;
  const id = opaque(), data = randomBytes(96), box = opaque(128);
  for (const block of [id, opaque()]) {
    const response = await fetch(srv.origin + "/v2/sync/stage", {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/octet-stream" },
      body: Buffer.concat([Buffer.from(block), data]),
    });
    assert.equal(response.status, 204);
  }
  assert.equal((await post(srv, "/v2/sync/commit", token, {
    op: "convert", revision: 1, epoch: 1, live: [id], box, convert,
  })).status, 204);
  assert.deepEqual((await post(srv, "/v2/sync/block", token, { id })).body, data);
  return { id, data, box };
}

// Erasing one subject must invalidate even an unexpired login without losing another account or its allowance.
test("offline account erasure closes access and purges the directory and encrypted records", { timeout: 60000 }, async t => {
  const removed = new Set();
  const srv = await start(t, { removed });
  const login = srv.token(), other = srv.token({ sub: "other", sid: "elsewhere" });
  const { owner, operator, host } = await enrolled(srv, login);
  const pending = await linkDevice(srv, login);
  const second = await enrolled(srv, other);
  const vault = opaque(128);
  assert.equal((await post(srv, "updates", operator.token, { op: "take", build: 42 })).status, 204);
  assert.equal((await post(srv, "vault", owner.token, { box: vault })).status, 204);
  const { id } = await sidebar(srv, owner);
  const client = await control(t, srv, owner), op = await control(t, srv, operator, ["host"]);
  await openChannel(client, op, host);
  const standby = (await post(srv, "/v2/attach", owner.token)).json;
  assert.match(erase(srv, "member").stderr, /already in use/);
  assert.equal((await post(srv, "fleet", login)).status, 200);
  await srv.stop();
  {
    const db = new DatabaseSync(join(srv.data, "connect.sqlite"));
    try {
      db.prepare("INSERT INTO account_tiers(account,tier,updated) VALUES(?,?,1),(?,?,1)")
        .run(srv.account, "owner", digest(ISSUER + "\0other"), "pro");
    } finally { db.close(); }
  }
  await Promise.all([client.closed(), op.closed()]);
  removed.add("member");
  assert.throws(() => srv.token(), /removed/);
  assert.match(erase({ ...srv, origin: "https://wrong.example.org" }, "member").stderr, /original Connect origin/);
  assert.match(erase(srv, "member\nother").stderr, /exact Clerk user ID/);
  assert.match(erase(srv, "unknown").stderr, /No matching/);
  const result = erase(srv, "member");
  assert.equal(result.status, 0, result.stderr);
  const path = join(srv.data, "connect.sqlite");
  assert.equal(statSync(path + "-wal", { throwIfNoEntry: false })?.size ?? 0, 0);
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
    assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
    for (const table of ["accounts", "identities", "vaults", "devices", "sync_heads", "sync_blocks", "egress", "account_tiers", "account_updates", "stun_off"]) {
      const column = table === "accounts" ? "id" : "account";
      assert.equal(db.prepare(`SELECT 1 FROM ${table} WHERE ${column}=?`).get(srv.account), undefined);
    }
    assert.equal(db.prepare("SELECT tier FROM account_tiers WHERE account=?").get(digest(ISSUER + "\0other"))?.tier, "pro");
    assert.equal(db.prepare("SELECT count(*) AS n FROM routes").get().n, 2);
    assert.ok(db.prepare("SELECT 1 FROM egress WHERE account='' AND bytes>0").get());
    assert.deepEqual({ ...db.prepare("SELECT bytes,blocks FROM sync_usage").get() }, { bytes: 0, blocks: 0 });
  } finally { db.close(); }
  const bytes = readFileSync(path);
  for (const value of [srv.account, vault, id, host.id, operator.id, pending.id]) assert.ok(!bytes.includes(value));
  const after = await start(t, { data: srv.data, port: new URL(srv.origin).port, removed });
  assert.equal((await post(after, "fleet", login)).status, 401);
  assert.equal(await dialWs(t, after.origin, standby, "/v2/control").closed(), 4003);
  assert.equal(await dialWs(t, after.origin, { id: host.id, token: host.b, nonce: opaque() }).closed(), 4003);
  for (const device of [owner, operator, pending]) assert.equal((await post(after, "status", device.token)).status, 401);
  assert.equal((await post(after, "fleet", other)).status, 200);
  await openChannel(await control(t, after, second.owner), await control(t, after, second.operator, ["host"]), second.host);
});

// A WAL snapshot from before erasure, block and revocation must never decide who gets access after recovery.
test("isolated recovery keeps only currently authorized access and matching live ciphertext", { timeout: 60000 }, async t => {
  const removed = new Set();
  const srv = await start(t, { removed });
  const login = srv.token(), other = srv.token({ sub: "other", sid: "elsewhere" });
  const ended = srv.token({ sub: "other", sid: "logout" });
  const gone = await enrolled(srv, login);
  const deleted = await sidebar(srv, gone.owner);
  const { owner, operator, host, tet } = await enrolled(srv, other);
  const { id, data, box } = await sidebar(srv, owner);
  const blocked = await linkDevice(srv, other), tab = await linkDevice(srv, other);
  const restricted = makeGrant(operator.id, blocked.id, "host"), temporary = makeGrant(operator.id, tab.id, "tet");
  const retiring = makeGrant(operator.id, blocked.id, "tet");
  assert.equal((await post(srv, "approve", owner.token, { id: blocked.id, routes: [restricted.grant, retiring.grant] })).status, 204);
  assert.equal((await post(srv, "revoke", owner.token, { id: retiring.id })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: tab.id, temporary: true, routes: [temporary.grant] })).status, 204);
  const client = await control(t, srv, owner), op = await control(t, srv, operator, ["host", "tet"]);
  const cut = await openChannel(client, op, tet);
  const path = join(srv.data, "connect.sqlite");
  const dir = mkdtempSync(join(tmpdir(), "connect-rehearsal-"));
  const copy = join(dir, "snapshot.sqlite"), stale = join(dir, "before.json"), current = join(dir, "current.json");
  const target = join(dir, "restored");
  let after;
  t.after(async () => { await after?.stop(); rmSync(dir, { recursive: true, force: true }); });
  const pending = await linkDevice(srv, other);
  assert.ok(statSync(path + "-wal").size > 0);
  // The uncheckpointed enrollment must appear in the online backup even though the main file lacks it.
  assert.ok(!readFileSync(path).includes(pending.id));
  await snapshot(path, copy);
  const original = readFileSync(copy);
  assert.ok(original.includes(pending.id));
  capture(copy, stale);
  assert.equal((await post(srv, "status", operator.token, { build: 41 })).status, 200);
  assert.equal((await post(srv, "updates", operator.token, { op: "take", build: 42 })).status, 204);
  assert.equal((await post(srv, "stun", owner.token, { enabled: false })).status, 204);
  assert.equal((await post(srv, "block", other, { id: blocked.id })).status, 204);
  assert.equal((await post(srv, "revoke", owner.token, { id: tet.id })).status, 204);
  assert.equal((await op.event("closed")).channel, cut);
  assert.equal((await post(srv, "logout", ended)).status, 204);
  const vault = opaque(128);
  assert.equal((await post(srv, "vault", owner.token, { box: vault })).status, 204);
  assert.deepEqual((await post(srv, "vault", owner.token)).json, { box: vault });
  await srv.stop();
  removed.add("member");
  assert.equal(erase(srv, "member").status, 0);
  const expected = capture(path, current);
  await assert.rejects(restore(copy, join(dir, "missing.json"), expected, target), { code: "ENOENT" });
  await assert.rejects(restore(copy, current, undefined, target), /independent state/);
  await assert.rejects(restore(copy, stale, expected, target), /independent state/);
  const wrong = join(dir, "mismatch.sqlite");
  for (const [sql, error] of [
    ["UPDATE installation SET instance='another'", /Wrong installation/],
    ["UPDATE accounts SET epoch=epoch+1", /current sync data/],
    ["DELETE FROM sync_blocks WHERE expires IS NULL", /current sync data/],
  ]) {
    copyFileSync(copy, wrong);
    const db = new DatabaseSync(wrong);
    try { db.exec(sql); } finally { db.close(); }
    await assert.rejects(restore(wrong, current, expected, target), error);
    assert.ok(!existsSync(target));
  }
  await restore(copy, current, expected, target);
  await assert.rejects(restore(copy, current, expected, target), { code: "EEXIST" });
  assert.ok(readFileSync(copy).equals(original));
  assert.ok(!readFileSync(join(target, "connect.sqlite")).includes(deleted.data));
  const db = new DatabaseSync(join(target, "connect.sqlite"), { readOnly: true });
  try {
    assert.deepEqual({ ...db.prepare("SELECT bytes,blocks FROM sync_usage").get() }, { bytes: box.length + data.length, blocks: 1 });
    assert.equal(db.prepare("SELECT sum(bytes) AS total FROM egress WHERE account=''").get().total,
      deleted.data.length + data.length + vault.length);
    assert.equal(db.prepare("SELECT 1 FROM egress WHERE account=?").get(srv.account), undefined);
    assert.equal(db.prepare("SELECT count(*) AS n FROM accounts").get().n, 1);
  } finally { db.close(); }
  after = await start(t, { data: target, port: new URL(srv.origin).port, removed });
  for (const token of [login, ended]) assert.equal((await post(after, "fleet", token)).status, 401);
  for (const device of [gone.owner, gone.operator, blocked, tab, pending]) {
    assert.equal((await post(after, "status", device.token)).status, 401);
  }
  assert.ok((await post(after, "fleet", other)).json.devices.some(d => d.id === blocked.id && d.blocked));
  const status = (await post(after, "status", operator.token)).json;
  assert.deepEqual(status.updates.holder, { id: operator.id, build: 42, online: false });
  assert.equal(status.updates.builds[operator.id], 41);
  for (const route of [retiring, tet, restricted, temporary]) {
    assert.ok(status.routes.some(r => r.id === route.id && r.pending && !r.box));
    assert.equal(await dialWs(t, after.origin, { id: route.id, token: route.b, nonce: opaque() }).closed(), 4003);
  }
  assert.deepEqual((await post(after, "vault", owner.token)).json, { box: vault });
  assert.equal((await post(after, "/v2/sync/head", owner.token, { revision: 0 })).json.box, box);
  assert.deepEqual((await post(after, "/v2/sync/block", owner.token, { id })).body, data);
  const allowed = await control(t, after, owner), operatorAgain = await control(t, after, operator, ["host", "tet"]);
  allowed.send({ type: "open", id: tet.id, token: tet.b, nonce: opaque(), wire: 2 });
  assert.equal((await allowed.event("refused")).reason, "revoked");
  await openChannel(allowed, operatorAgain, host);
});

// Catches regressions in per-account tier enforcement across static config overrides and SQLite account_tiers.
test("account tiers raise relay and device limits per account from config and SQLite", { timeout: 20000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), "connect-tiers-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ownerAccount = digest(ISSUER + "\0member");
  const paidAccount = digest(ISSUER + "\0paid");
  const tiersPath = join(dir, "tiers.json");
  writeFileSync(tiersPath, JSON.stringify({
    tiers: {
      default: { relayMib: 1, devices: 2 },
      pro: { relayMib: 2, devices: 3 },
      owner: { relayMib: 4, relayRateMib: 32, relayBurstMib: 32, devices: 4 },
    },
    accounts: {
      [ownerAccount]: "owner",
    },
  }));
  const limits = { CONNECT_TIERS_FILE: tiersPath };
  let srv = await start(t, { limits });
  const data = srv.data;
  const port = new URL(srv.origin).port;
  await srv.stop();
  {
    const db = new DatabaseSync(join(data, "connect.sqlite"));
    try {
      db.prepare("INSERT INTO account_tiers(account,tier,updated) VALUES(?,?,1)").run(paidAccount, "pro");
    } finally { db.close(); }
  }
  srv = await start(t, { data, port, limits });
  const ownerJwt = srv.token();
  const freeJwt = srv.token({ sub: "other", sid: "free-sess" });
  const paidJwt = srv.token({ sub: "paid", sid: "paid-sess" });

  // Free account (default tier: 2 devices, 1 MiB relay) hits device cap on 3rd device and relay_limited after 1 MiB.
  const free = await enrolled(srv, freeJwt);
  const freeExtra = (await post(srv, "link", opaque(), { publicKey: genKey() })).json.id;
  assert.equal((await post(srv, "identify", freeJwt, { id: freeExtra })).status, 429);
  {
    const device = await control(t, srv, free.owner), op = await control(t, srv, free.operator, ["host"]);
    const channel = await openChannel(device, op, free.host);
    const from = await relay(t, srv, device), to = await relay(t, srv, op);
    await Promise.all([device.event("relayed"), op.event("relayed")]);
    const packet = randomBytes(65536);
    packet.writeUInt32BE(channel);
    packet[4] = 1;
    for (let i = 0; i < 16; i++) {
      from.ws.send(packet);
      assert.ok(packet.equals(await to.next()));
    }
    from.ws.send(packet);
    assert.ok((await device.event("relay_limited")).retryAt > Date.now());
  }

  // Static owner tier (4 devices, 4 MiB relay) enrolls 4 devices and forwards > 1 MiB without relay_limited.
  const privileged = await enrolled(srv, ownerJwt);
  await linkDevice(srv, ownerJwt);
  await linkDevice(srv, ownerJwt);
  const ownerOverflow = (await post(srv, "link", opaque(), { publicKey: genKey() })).json.id;
  assert.equal((await post(srv, "identify", ownerJwt, { id: ownerOverflow })).status, 429);
  {
    const device = await control(t, srv, privileged.owner), op = await control(t, srv, privileged.operator, ["host"]);
    const channel = await openChannel(device, op, privileged.host);
    const from = await relay(t, srv, device), to = await relay(t, srv, op);
    await Promise.all([device.event("relayed"), op.event("relayed")]);
    const packet = randomBytes(65536);
    packet.writeUInt32BE(channel);
    packet[4] = 1;
    for (let i = 0; i < 20; i++) {
      from.ws.send(packet);
      assert.ok(packet.equals(await to.next()));
    }
  }

  // SQLite-backed pro tier (3 devices) admits 3 devices and rejects the 4th.
  await enrolled(srv, paidJwt);
  await linkDevice(srv, paidJwt);
  const paidOverflow = (await post(srv, "link", opaque(), { publicKey: genKey() })).json.id;
  assert.equal((await post(srv, "identify", paidJwt, { id: paidOverflow })).status, 429);
});

// An old writer, stale manager or ineligible peer must never bypass the Browser policy transaction.
test("Browser grants and vault writes share a generation and ciphertext precondition", { timeout: 20000 }, async t => {
  const first = await start(t);
  const { owner, operator, host } = await enrolled(first);
  const box = opaque(96);
  assert.equal((await post(first, "vault", owner.token, { box })).status, 204);
  await first.stop();
  // Upgrade a pre-Browser database with existing routes and a manager vault.
  const db = new DatabaseSync(join(first.data, "connect.sqlite"));
  db.exec(`ALTER TABLE vaults DROP COLUMN browserGeneration;
    ALTER TABLE routes DROP COLUMN browserGeneration;
    DROP INDEX unique_service_route;
    CREATE UNIQUE INDEX unique_service ON routes(host,device,service) WHERE service!='guidance';`);
  db.close();
  const srv = await start(t, { data: first.data, port: new URL(first.origin).port });
  const jwt = srv.token();
  const status = async () => (await post(srv, "status", owner.token)).json;
  assert.deepEqual((await status()).browser, { version: 1, generation: 0 });
  assert.ok((await status()).routes.some(r => r.id === host.id && !r.pending));
  assert.equal((await post(srv, "link", opaque(), {
    publicKey: genKey(), operator: true, services: ["host", "browser"],
  })).status, 400);
  const browser = await linkDevice(srv, jwt, { operator: true, services: ["browser"] });
  assert.deepEqual((await post(srv, "status", browser.token)).json.browser, { version: 1, generation: 0 });
  const executor = makeGrant(browser.id, operator.id, "browser").grant;
  const approve = body => post(srv, "approve", owner.token, body);
  assert.equal((await approve({ id: browser.id, trustOperator: true, routes: [executor] })).status, 403);
  assert.equal((await approve({ id: browser.id, trustOperator: true })).status, 204);
  assert.equal((await post(srv, "grant", owner.token, executor)).status, 403);
  const web = await linkDevice(srv, jwt);
  const tab = await linkDevice(srv, jwt);
  const native = await linkDevice(srv, jwt);
  const tools = await linkDevice(srv, jwt, { operator: true, services: ["tools", "tet", "storage"] });
  const manager = await linkDevice(srv, jwt);
  const sibling = await linkDevice(srv, jwt, { operator: true, services: ["host"] });
  const other = await enrolled(srv, srv.token({ sub: "second" }));
  assert.equal((await approve({ id: manager.id, manager: true })).status, 204);
  assert.equal((await post(srv, "approve", manager.token, { id: sibling.id, trustOperator: true })).status, 204);
  assert.equal((await post(srv, "approve", manager.token, { id: web.id, session: true })).status, 204);
  assert.equal((await approve({ id: native.id, routes: [makeGrant(operator.id, native.id, "host").grant] })).status, 204);
  assert.equal((await approve({ id: tab.id, temporary: true,
    routes: [makeGrant(operator.id, tab.id, "host").grant] })).status, 204);
  assert.equal((await approve({ id: tools.id, trustOperator: true })).status, 204);
  const viewer = makeGrant(browser.id, native.id, "browser").grant;
  const change = { previous: digest(box), box: opaque(128), generation: 0, grants: [executor, viewer], withdraw: [] };
  const commit = body => post(srv, "browser", owner.token, { ...change, ...body });
  assert.equal((await post(srv, "browser", operator.token, change)).status, 403);
  for (const peer of [web, tab, tools, sibling, other.owner, other.operator]) {
    const invalid = makeGrant(browser.id, peer.id, "browser").grant;
    assert.equal((await commit({ grants: [executor, invalid] })).status, 403);
  }
  assert.equal((await commit({ grants: [{ ...executor, placement: "open" }] })).status, 400);
  assert.equal((await commit({ grants: [makeGrant(operator.id, owner.id, "host").grant] })).status, 403);
  assert.equal((await commit({ previous: opaque() })).status, 409);
  assert.deepEqual((await post(srv, "vault", owner.token)).json, { box });
  assert.equal((await status()).browser.generation, 0);
  assert.ok(!(await status()).routes.some(r => r.service === "browser"));
  const contenders = await Promise.all([commit({}), commit({})]);
  assert.deepEqual(contenders.map(r => r.status).sort(), [200, 409]);
  assert.deepEqual(contenders.find(r => r.status === 200).json, { generation: 1 });
  const write = { previous: digest(change.box), box: opaque(128) };
  for (const body of [write, { ...write, generation: 0 }]) {
    assert.equal((await post(srv, "vault", owner.token, body)).status, 409);
  }
  assert.equal((await post(srv, "vault", owner.token, { ...write, generation: 1 })).status, 204);
  assert.equal((await commit({ generation: 1, previous: write.previous })).status, 409);
  assert.equal((await commit({ previous: digest(write.box) })).status, 409);
  assert.equal((await post(srv, "block", jwt, { id: operator.id })).status, 204);
  assert.equal((await status()).browser.generation, 2);
  assert.ok((await status()).routes.find(r => r.id === executor.id).pending);
  await srv.stop();
  const after = await start(t, { data: first.data, port: new URL(first.origin).port });
  const snapshot = (await post(after, "status", native.token)).json;
  assert.equal(snapshot.browser.generation, 2);
  assert.equal(snapshot.routes.find(r => r.id === viewer.id).box, viewer.deviceBox);
  assert.equal((await post(after, "vault", owner.token, { previous: digest(write.box), box })).status, 409);
});

// One Browser row that an older peer cannot parse costs it every route, and an
// older manager would withdraw it. Also catches a web socket on another device's
// route, tabs replacing each other and a withdrawal that spares the session.
test("Browser routes for sessions stay hidden from older peers and end with the session", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const { owner, operator } = await enrolled(srv, jwt);
  const capable = { browserSessions: 1 };
  const box = opaque(128);
  const browser = await linkDevice(srv, jwt, { operator: true, services: ["browser"] });
  const phone = await linkDevice(srv, jwt), web = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "vault", owner.token, { box })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: browser.id, trustOperator: true })).status, 204);
  const host = makeGrant(operator.id, web.id, "host");
  assert.equal((await post(srv, "approve", owner.token, { id: web.id, session: true, routes: [host.grant] })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, session: true })).status, 204);
  const commit = (generation, grants, withdraw = [], token = owner.token) =>
    post(srv, "browser", token, { generation, previous: digest(box), grants, withdraw });
  const [own, tab, app] = [owner, web, phone].map(d => makeGrant(browser.id, d.id, "browser"));
  for (const device of [web, browser, operator]) {
    assert.equal((await commit(0, [tab.grant], [], device.token)).status, 403);
  }
  assert.deepEqual((await commit(0, [own.grant, tab.grant, app.grant])).json, { generation: 1 });

  const rows = async (device, options) => (await post(srv, "status", device.token, options)).json.routes
    .filter(r => r.service === "browser").map(r => r.id).sort();
  const seen = (...routes) => routes.map(r => r.id).sort();
  assert.equal((await post(srv, "status", web.token)).json.browserSessions, 1);
  for (const [device, before, now] of [[owner, [own], [own, tab, app]], [browser, [own], [own, tab, app]],
    [web, [], [tab]], [phone, [], [app]]]) {
    assert.deepEqual(await rows(device), seen(...before));
    assert.deepEqual(await rows(device, { sessionManage: 1 }), seen(...before));
    assert.deepEqual(await rows(device, capable), seen(...now));
  }

  const open = (socket, route) => socket.send({ type: "open", id: route.id, token: route.b, nonce: opaque(), wire: 2 });
  const old = await control(t, srv, web, [], { web: true });
  await control(t, srv, browser, ["browser"], capable);
  open(old, tab);
  assert.equal((await old.event("refused")).reason, "upgrade_required");
  await control(t, srv, browser, ["browser"]);
  const tabs = [await control(t, srv, web, [], { web: true, ...capable }), await control(t, srv, web, [], { web: true, ...capable })];
  open(tabs[0], tab);
  assert.equal((await tabs[0].event("refused")).reason, "upgrade_required");
  const op = await control(t, srv, browser, ["browser"], capable);
  for (const [device, options, route] of [[owner, { web: true }, own], [phone, {}, tab]]) {
    const socket = await control(t, srv, device, [], { ...options, ...capable });
    open(socket, route);
    assert.equal(await socket.closed(), 4003);
  }
  assert.equal(await dialWs(t, srv.origin, { id: tab.id, token: tab.b, nonce: opaque() }).closed(), 4003);
  tabs[0].send({ type: "subscribe", ids: [tab.id] });
  assert.deepEqual((await op.event("watch")).services, ["browser"]);
  const phoneEp = await control(t, srv, phone, [], capable);
  const channels = [await openChannel(tabs[0], op, tab), await openChannel(tabs[1], op, tab)];
  const kept = await openChannel(phoneEp, op, app);
  const lease = async () => {
    op.send({ type: "lease", channels: [...channels, kept], challenge: "check" });
    return (await op.event("lease")).channels;
  };
  assert.deepEqual(await lease(), [...channels, kept]);

  assert.deepEqual((await commit(1, [], [{ host: browser.id, device: web.id }])).json, { generation: 2 });
  assert.deepEqual((await op.event("watch")).services, []);
  const closed = [await op.event("closed"), await op.event("closed")];
  assert.deepEqual(closed.map(c => c.channel).sort(), channels.toSorted());
  assert.deepEqual(await lease(), [kept]);
  assert.ok((await post(srv, "status", web.token)).json.routes.some(r => r.id === host.id && !r.pending));
  assert.equal((await post(srv, "remove", phone.token, { id: phone.id })).status, 204);
  assert.equal(await phoneEp.closed(), 4003);
  assert.equal((await op.event("closed")).channel, kept);
  // A withdrawal outlives its session and stays hidden until Browser confirms it.
  assert.deepEqual(await rows(browser), seen(own));
  assert.deepEqual(await rows(browser, capable), seen(own, tab, app));
  for (const { id } of [tab, app]) assert.equal((await post(srv, "retire", browser.token, { id })).status, 204);
  assert.equal((await post(srv, "status", owner.token)).json.browser.generation, 3);
});

// Changing placement must keep live channels, while a withdrawal must stop forwarding even on immediate regrant.
test("Browser v2 subscriptions, sealed reassignment, withdrawal and retirement", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const browser = await linkDevice(srv, srv.token(), { operator: true, services: ["browser"] });
  const box = opaque(128);
  assert.equal((await post(srv, "vault", owner.token, { box })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: browser.id, trustOperator: true })).status, 204);
  const commit = (generation, grants, withdraw = []) =>
    post(srv, "browser", owner.token, { generation, previous: digest(box), grants, withdraw });
  const ownerGrant = makeGrant(browser.id, owner.id, "browser");
  const executor = makeGrant(browser.id, operator.id, "browser");
  assert.deepEqual((await commit(0, [ownerGrant.grant, executor.grant])).json, { generation: 1 });
  const route = async (peer, id) => (await post(srv, "status", peer.token)).json.routes.find(r => r.id === id);
  const web = await control(t, srv, owner, [], { web: true });
  web.send({ type: "open", id: ownerGrant.id, token: ownerGrant.b, nonce: opaque(), wire: 2 });
  assert.equal(await web.closed(), 4003);
  assert.equal(await dialWs(t, srv.origin, { id: executor.id, token: executor.b, nonce: opaque() }).closed(), 4003);
  const host = await control(t, srv, browser, ["browser"]);
  const agent = await control(t, srv, operator, ["host", "tet"]);
  const client = await control(t, srv, owner);
  agent.send({ type: "subscribe", ids: [executor.id] });
  assert.deepEqual((await host.event("watch")).services, ["browser"]);
  host.send({ type: "hint", service: "browser" });
  assert.equal((await agent.event("hint")).id, executor.id);
  const viewer = await openChannel(client, host, ownerGrant);
  const channel = await openChannel(agent, host, executor);
  const from = await relay(t, srv, agent), to = await relay(t, srv, host);
  for (const ep of [agent, host]) assert.equal((await ep.event("relayed")).channel, channel);
  const updated = { ...executor.grant, hostBox: opaque(128), deviceBox: opaque(128) };
  assert.equal((await commit(1, [{ ...updated, hostAuth: opaque() }])).status, 409);
  assert.deepEqual((await commit(1, [updated])).json, { generation: 2 });
  const managerRow = await route(owner, executor.id);
  assert.equal(managerRow.generation, 2);
  assert.equal(managerRow.hostBox, updated.hostBox);
  assert.equal(managerRow.deviceBox, updated.deviceBox);
  assert.equal((await route(owner, ownerGrant.id)).generation, 1);
  for (const [peer, sealed] of [[browser, updated.hostBox], [operator, updated.deviceBox]]) {
    const row = await route(peer, executor.id);
    assert.equal(row.mode, "control");
    assert.equal(row.box, sealed);
    assert.equal(row.generation, 2);
    assert.ok(!("hostBox" in row || "deviceBox" in row));
  }
  assert.equal((await post(srv, "revoke", owner.token, { id: executor.id })).status, 403);
  const withdraw = [{ host: browser.id, device: operator.id }];
  const replacement = makeGrant(browser.id, operator.id, "browser");
  assert.equal((await commit(2, [replacement.grant])).status, 409);
  assert.equal((await commit(2, [executor.grant], withdraw)).status, 409);
  host.send({ type: "lease", channels: [viewer, channel], challenge: "refresh" });
  assert.deepEqual((await host.event("lease")).channels, [viewer, channel]);
  const packet = randomBytes(256);
  packet.writeUInt32BE(channel);
  packet[4] = 0;
  from.ws.send(packet);
  assert.deepEqual(await to.next(), packet);
  assert.deepEqual((await commit(2, [replacement.grant], withdraw)).json, { generation: 3 });
  assert.deepEqual((await host.event("watch")).services, []);
  for (const ep of [host, agent]) assert.equal((await ep.event("closed")).channel, channel);
  host.send({ type: "lease", channels: [viewer, channel], challenge: "withdraw" });
  assert.deepEqual((await host.event("lease")).channels, [viewer]);
  const pending = await route(browser, executor.id);
  assert.ok(pending.pending && pending.box === null);
  assert.equal((await post(srv, "retire", browser.token, { id: executor.id })).status, 204);
  assert.equal(await route(browser, executor.id), undefined);
  const active = await openChannel(agent, host, replacement);
  for (const ep of [agent, host]) assert.equal((await ep.event("relayed")).channel, active);
  from.ws.send(packet);
  packet.writeUInt32BE(active);
  from.ws.send(packet);
  assert.deepEqual(await to.next(), packet);
  assert.deepEqual((await commit(3, [], withdraw)).json, { generation: 4 });
  assert.equal((await agent.event("closed")).reason, "revoked");
  assert.equal((await commit(3, [executor.grant])).status, 409);
});

// Catches regressions in storage-only and 4-service operator handshakes, storage hint subscriptions, and 1-hop channel revocation.
test("storage service supports storage-only and 4-service operators, hints and 1-hop channels", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const owner = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "start", owner.token, {})).status, 204);
  const storageOnly = await linkDevice(srv, jwt, { operator: true, services: ["storage"] });
  const allServices = await linkDevice(srv, jwt, { operator: true, services: ["host", "tet", "tools", "storage"] });
  for (const op of [storageOnly, allServices]) {
    assert.equal((await post(srv, "approve", owner.token, { id: op.id, trustOperator: true })).status, 204);
  }
  const clientStorage = makeGrant(storageOnly.id, owner.id, "storage");
  const tetToStorage = makeGrant(storageOnly.id, allServices.id, "storage");
  assert.equal((await post(srv, "grant", owner.token, clientStorage.grant)).status, 204);
  assert.equal((await post(srv, "grant", owner.token, tetToStorage.grant)).status, 204);

  const storageEp = await control(t, srv, storageOnly, ["storage"]);
  const homeEp = await control(t, srv, allServices, ["host", "tet", "tools", "storage"]);
  const clientEp = await control(t, srv, owner);

  homeEp.send({ type: "subscribe", ids: [tetToStorage.id] });
  assert.deepEqual((await storageEp.event("watch")).services, ["storage"]);
  storageEp.send({ type: "hint", service: "storage" });
  assert.equal((await homeEp.event("hint")).id, tetToStorage.id);

  const clientCh = await openChannel(clientEp, storageEp, clientStorage);
  const homeCh = await openChannel(homeEp, storageEp, tetToStorage);
  assert.notEqual(clientCh, homeCh);

  assert.equal((await post(srv, "revoke", owner.token, { id: clientStorage.id })).status, 204);
  assert.equal((await storageEp.event("closed")).channel, clientCh);
  assert.equal((await clientEp.event("closed")).code, 4003);
  storageEp.send({ type: "lease", channels: [clientCh, homeCh], challenge: "storage-check" });
  assert.deepEqual((await storageEp.event("lease")).channels, [homeCh]);
});

// Catches a peer grant escaping its two approved operators or surviving the loss of either endpoint.
test("peer grants require native work hosts and retire in both directions", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const { owner, operator: a, host } = await enrolled(srv, jwt);
  const foreign = await enrolled(srv, srv.token({ sub: "second", sid: "elsewhere" }));
  const approve = async services => {
    const op = await linkDevice(srv, jwt, { operator: true, services });
    assert.equal((await post(srv, "approve", owner.token, { id: op.id, trustOperator: true })).status, 204);
    return op;
  };
  const grant = async route => (await post(srv, "grant", owner.token, route.grant)).status;
  const session = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "approve", owner.token, {
    id: session.id, session: true, routes: [makeGrant(a.id, session.id, "host").grant],
  })).status, 204);
  for (const other of [owner, session, foreign.operator, await approve(["tet"])]) {
    assert.equal(await grant(makeGrant(a.id, other.id, "peer")), 403);
    assert.equal(await grant(makeGrant(other.id, a.id, "peer")), 403);
  }
  const aEp = await control(t, srv, a, ["host"], { peer: 1 });
  const ownerEp = await control(t, srv, owner);
  const ordinary = await openChannel(ownerEp, aEp, host);
  for (const action of ["block", "remove"]) {
    const b = await approve(["host", "tools"]);
    const ab = makeGrant(b.id, a.id, "peer"), ba = makeGrant(a.id, b.id, "peer");
    assert.equal(await grant(ab), 204);
    assert.equal(await grant(ba), 204);
    assert.equal(await grant(makeGrant(b.id, a.id, "peer")), 409);
    assert.equal((await post(srv, "status", a.token)).json.peer, 1);
    const open = () => aEp.send({ type: "open", id: ab.id, token: ab.b, nonce: opaque(), wire: 2 });
    const web = await control(t, srv, b, ["host"], { peer: 1, web: true });
    web.send({ type: "open", id: ba.id, token: ba.b, nonce: opaque(), wire: 2 });
    assert.equal(await web.closed(), 4003);
    assert.equal(await dialWs(t, srv.origin, { id: ab.id, token: ab.b, nonce: opaque() }).closed(), 4003);
    await control(t, srv, b, ["host"]);
    open();
    assert.equal((await aEp.event("refused")).reason, "upgrade_required");
    const bEp = await control(t, srv, b, ["host"], { peer: 1 });
    const channels = new Set([await openChannel(aEp, bEp, ab), await openChannel(bEp, aEp, ba)]);
    assert.equal((await post(srv, action, action === "block" ? jwt : owner.token, { id: b.id })).status, 204);
    for (let i = 0; i < 2; i++) {
      const closed = await aEp.event("closed");
      assert.equal(closed.code, 4003);
      assert.ok(channels.delete(closed.channel));
    }
    open();
    assert.equal((await aEp.event("refused")).reason, "revoked");
    assert.equal(await grant(makeGrant(a.id, b.id, "peer")), 403);
    assert.equal(await grant(makeGrant(b.id, a.id, "peer")), 403);
    aEp.send({ type: "lease", channels: [ordinary], challenge: "still-open" });
    assert.deepEqual((await aEp.event("lease")).channels, [ordinary]);
  }
});

// A session management envelope must never reach an unapproved recipient or an older route parser.
test("session management requires a separate grant from the approving owner", async t => {
  const srv = await start(t);
  const { owner, operator } = await enrolled(srv);
  const approve = (device, options) => post(srv, "approve", owner.token, { id: device.id, ...options });
  const grant = (device, issuer = owner) => post(srv, "grant", issuer.token, {
    ...makeGrant(operator.id, device.id, "manage").grant, sessionManage: 1,
  });
  const phone = await linkDevice(srv, srv.token());
  const conversation = makeGrant(operator.id, phone.id, "host");
  assert.equal((await grant(phone)).status, 403);
  assert.equal((await approve(phone, { session: true, routes: [conversation.grant] })).status, 204);
  assert.equal((await grant(phone, phone)).status, 400);
  const temporary = await linkDevice(srv, srv.token());
  assert.equal((await approve(temporary, { temporary: true,
    routes: [{ ...makeGrant(operator.id, temporary.id, "manage").grant, sessionManage: 1 }] })).status, 403);
  assert.equal((await approve(temporary, { temporary: true,
    routes: [makeGrant(operator.id, temporary.id, "host").grant] })).status, 204);
  const other = await linkDevice(srv, srv.token());
  assert.equal((await approve(other, { manager: true })).status, 204);
  const visitor = await linkDevice(srv, srv.token());
  assert.equal((await post(srv, "approve", other.token, { id: visitor.id, session: true })).status, 204);
  const foreignJwt = srv.token({ sub: "second", sid: "elsewhere" });
  const foreign = await enrolled(srv, foreignJwt);
  const stranger = await linkDevice(srv, foreignJwt);
  assert.equal((await post(srv, "approve", foreign.owner.token, { id: stranger.id, session: true })).status, 204);
  for (const device of [temporary, other, visitor, stranger]) {
    assert.equal((await grant(device)).status, 403);
  }
  const op = await linkDevice(srv, srv.token(), { operator: true, services: ["host"] });
  assert.equal((await approve(op, { trustOperator: true })).status, 204);
  assert.equal((await grant(op)).status, 403);
  const installed = await linkDevice(srv, srv.token());
  assert.equal((await approve(installed, { routes: [makeGrant(operator.id, installed.id, "host").grant] })).status, 204);
  assert.equal((await grant(installed)).status, 403);
  const status = async (device, options) => (await post(srv, "status", device.token, options)).json;
  assert.equal((await status(owner)).sessionManage, 1);
  const capable = { sessionManage: 1 };
  assert.deepEqual((await status(phone, capable)).routes.map(r => r.id), [conversation.id]);
  assert.equal((await grant(phone)).status, 204);
  for (const device of [owner, operator, phone]) {
    const old = await status(device, { sync: 2 });
    assert.ok(old.routes.some(r => r.id === conversation.id));
    assert.ok(!old.routes.some(r => r.service === "manage"));
    const current = await status(device, capable);
    const route = current.routes.find(r => r.service === "manage");
    assert.equal(route.sessionManage, 1);
    assert.equal(route.device, phone.id);
  }
});

// Withdrawal must stop direct leases and relayed traffic, including every tab sharing the session.
test("management needs capable endpoints and ends on withdrawal, removal or blocking", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const { owner, operator } = await enrolled(srv, jwt);
  const capable = { sessionManage: 1 };
  const guest = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "approve", owner.token, { id: guest.id, session: true,
    routes: [makeGrant(operator.id, guest.id, "host").grant] })).status, 204);
  for (const action of ["remove", "block", "revoke"]) {
    const web = action !== "remove";
    const client = await linkDevice(srv, jwt);
    const route = makeGrant(operator.id, client.id, "manage");
    const conversation = makeGrant(operator.id, client.id, "host");
    assert.equal((await post(srv, "approve", owner.token, {
      id: client.id, session: true, routes: [conversation.grant, { ...route.grant, ...capable }],
    })).status, 204);
    const open = socket => socket.send({ type: "open", id: route.id, token: route.b, nonce: opaque(), wire: 2 });
    const old = await control(t, srv, client, [], { web });
    await control(t, srv, operator, ["host"], capable);
    open(old);
    assert.equal((await old.event("refused")).reason, "upgrade_required");
    await control(t, srv, operator, ["host"]);
    const socket = await control(t, srv, client, [], { web, ...capable });
    open(socket);
    assert.equal((await socket.event("refused")).reason, "upgrade_required");
    const op = await control(t, srv, operator, ["host"], capable);
    const visitor = await control(t, srv, guest, [], capable);
    open(visitor);
    assert.equal(await visitor.closed(), 4003);
    const channels = new Set([await openChannel(socket, op, route)]);
    let data;
    if (web) {
      const tab = await control(t, srv, client, [], { web, ...capable });
      const channel = await openChannel(tab, op, route);
      channels.add(channel);
      data = await relay(t, srv, tab);
      const to = await relay(t, srv, op);
      assert.equal((await tab.event("relayed")).channel, channel);
      assert.equal((await op.event("relayed")).channel, channel);
      const packet = randomBytes(64);
      packet.writeUInt32BE(channel);
      packet[4] = 0;
      data.ws.send(packet);
      assert.deepEqual(await to.next(), packet);
    }
    const lease = async () => {
      op.send({ type: "lease", channels: [...channels], challenge: "check" });
      return (await op.event("lease")).channels;
    };
    assert.deepEqual(await lease(), [...channels]);
    const id = action === "revoke" ? route.id : client.id;
    assert.equal((await post(srv, action, action === "block" ? jwt : owner.token, { id })).status, 204);
    if (action === "revoke") {
      assert.equal((await socket.event("closed")).code, 4003);
      open(socket);
      assert.equal((await socket.event("refused")).reason, "revoked");
    } else {
      assert.equal(await socket.closed(), 4003);
      if (data) assert.equal(await data.closed(), 4003);
    }
    const closed = new Set();
    for (let i = 0; i < channels.size; i++) {
      const event = await op.event("closed");
      assert.equal(event.code, 4003);
      closed.add(event.channel);
    }
    assert.deepEqual(closed, channels);
    assert.deepEqual(await lease(), []);
    if (action === "revoke") assert.ok(await openChannel(socket, op, conversation));
    assert.ok(!(await post(srv, "status", operator.token)).json.routes.some(r => r.id === route.id));
    const pending = (await post(srv, "status", operator.token, capable)).json.routes.find(r => r.id === route.id);
    assert.ok(pending.pending && !pending.box && pending.sessionManage === 1);
    assert.equal((await post(srv, "retire", operator.token, { id: route.id })).status, 204);
  }
});

// Desktop grants must remain usable without negotiation and inaccessible on web sockets and the legacy relay.
test("desktop management opens over host/tet control sockets, revokes independently, and rejects web and legacy", { timeout: 15000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const owner = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "start", owner.token, {})).status, 204);
  const worker = await linkDevice(srv, jwt, { operator: true, services: ["host", "tools"] });
  const tetHome = await linkDevice(srv, jwt, { operator: true, services: ["tet"] });
  for (const op of [worker, tetHome]) {
    assert.equal((await post(srv, "approve", owner.token, { id: op.id, trustOperator: true })).status, 204);
  }
  const browser = await linkDevice(srv, jwt);
  const hostRoute = makeGrant(worker.id, browser.id, "host");
  const manageWorker = makeGrant(worker.id, browser.id, "manage");
  const manageTet = makeGrant(tetHome.id, browser.id, "manage");
  assert.equal((await post(srv, "approve", owner.token, {
    id: browser.id,
    routes: [hostRoute.grant, manageWorker.grant, manageTet.grant],
  })).status, 204);

  const workerEp = await control(t, srv, worker, ["host", "tools"]);
  const tetEp = await control(t, srv, tetHome, ["tet"]);

  const status = (await post(srv, "status", browser.token)).json;
  for (const route of [hostRoute, manageWorker, manageTet]) {
    const entry = status.routes.find(r => r.id === route.id);
    assert.equal(entry?.mode, "control");
  }

  // Advertising session support cannot turn a desktop grant into a web grant.
  const webEp = await control(t, srv, browser, [], { web: true, sessionManage: 1 });
  webEp.send({ type: "open", wire: 2, id: manageWorker.id, token: manageWorker.b, nonce: opaque() });
  assert.equal(await webEp.closed(), 4003);
  assert.equal(await dialWs(t, srv.origin, { id: manageWorker.id, token: manageWorker.b, nonce: opaque() }).closed(), 4003);

  const browserEp = await control(t, srv, browser);
  const hostCh = await openChannel(browserEp, workerEp, hostRoute);
  const manageWorkerCh = await openChannel(browserEp, workerEp, manageWorker);
  const manageTetCh = await openChannel(browserEp, tetEp, manageTet);

  // Revoking `manage` closes only the management channel; everyday `host` stays live.
  assert.equal((await post(srv, "revoke", owner.token, { id: manageWorker.id })).status, 204);
  assert.equal((await workerEp.event("closed")).channel, manageWorkerCh);
  assert.equal((await browserEp.event("closed")).code, 4003);
  workerEp.send({ type: "lease", channels: [hostCh, manageWorkerCh], challenge: "manage-check" });
  assert.deepEqual((await workerEp.event("lease")).channels, [hostCh]);
  tetEp.send({ type: "lease", channels: [manageTetCh], challenge: "manage-tet-check" });
  assert.deepEqual((await tetEp.event("lease")).channels, [manageTetCh]);
});

// A local HTTP/2 stand-in for one APNs environment. `reply` may hold a response with a promise.
async function fakeApns(t, reply = () => [200, ""]) {
  const requests = [], waiters = [];
  const server = createServer();
  server.on("stream", (stream, headers) => {
    const chunks = [];
    stream.on("data", chunk => chunks.push(chunk));
    stream.on("end", async () => {
      const request = { headers, body: Buffer.concat(chunks).toString() };
      if (waiters.length) waiters.shift()(request);
      else requests.push(request);
      const [status, body] = await reply(request);
      stream.respond({ ":status": status, "content-type": "application/json" });
      stream.end(body);
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return {
    requests,
    origin: `http://127.0.0.1:${server.address().port}`,
    next: () => requests.length ? Promise.resolve(requests.shift()) : new Promise(r => waiters.push(r)),
  };
}

// Catches a push sent without a live route from the sender, to the wrong APNs
// environment, without the provider token, collapse ID or generic alert, a
// token kept after APNs reports it gone, or a notify that closes an operator
// on an installation without APNs.
test("notify relays sealed boxes to APNs over live routes and forgets gone tokens", { timeout: 20000 }, async t => {
  const gone = "ab".repeat(32);
  const development = await fakeApns(t);
  const production = await fakeApns(t, ({ headers }) =>
    headers[":path"].endsWith(gone) ? [410, JSON.stringify({ reason: "Unregistered" })] : [200, ""]);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const dir = mkdtempSync(join(tmpdir(), "connect-apns-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyFile = join(dir, "AuthKey.p8");
  writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
  const srv = await start(t, { limits: {
    CONNECT_APNS_KEY_FILE: keyFile, CONNECT_APNS_KEY_ID: "KEY1234567", CONNECT_APNS_TEAM_ID: "2EWK24Z876",
    CONNECT_TEST_APNS_PRODUCTION: production.origin, CONNECT_TEST_APNS_DEVELOPMENT: development.origin,
  } });
  const { owner, operator } = await enrolled(srv);
  const jwt = srv.token();
  const phone = await linkDevice(srv, jwt), stranger = await linkDevice(srv, jwt);
  const revoked = makeGrant(operator.id, stranger.id, "host");
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, session: true,
    routes: [makeGrant(operator.id, phone.id, "tet").grant] })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: stranger.id, routes: [revoked.grant] })).status, 204);
  assert.equal((await post(srv, "revoke", owner.token, { id: revoked.id })).status, 204);

  const push = (device, method, body) => fetch(srv.origin + "/v1/push", { method,
    headers: { Authorization: `Bearer ${device.token}`, ...(body && { "Content-Type": "application/json" }) },
    body: body && JSON.stringify(body) });
  const register = (token, environment) => ({ token, environment, bundleId: "com.nostreka.ai" });
  assert.equal((await push(owner, "POST", register(opaque(), "production"))).status, 404);
  assert.equal((await push(owner, "PUT", register("ab", "production"))).status, 400);
  assert.equal((await push(owner, "PUT", register("cd".repeat(32), "production"))).status, 204);
  assert.equal((await push(owner, "DELETE")).status, 204);
  assert.equal((await push(owner, "PUT", register("ef".repeat(32), "development"))).status, 204);
  assert.equal((await push(phone, "PUT", register(gone, "production"))).status, 204);
  assert.equal((await push(stranger, "PUT", register("12".repeat(32), "production"))).status, 204);

  const op = await control(t, srv, operator, ["host", "tet"]);
  const box = opaque(512);
  op.send({ type: "notify", eventId: "event-1", kind: "tet-message", conversation: "conversation-1",
    recipients: [owner, phone, stranger].map(({ id }) => ({ device: id, box })) });
  const [toOwner, toPhone] = await Promise.all([development.next(), production.next()]);
  assert.equal(toOwner.headers[":method"], "POST");
  assert.equal(toOwner.headers[":path"], "/3/device/" + "ef".repeat(32));
  assert.equal(toPhone.headers[":path"], "/3/device/" + gone);
  for (const [name, value] of Object.entries({ "apns-topic": "com.nostreka.ai", "apns-push-type": "alert",
    "apns-priority": "10", "apns-collapse-id": "event-1" })) assert.equal(toOwner.headers[name], value);
  const [header, claims, signature] = toOwner.headers.authorization.replace(/^bearer /, "").split(".");
  assert.ok(verify("sha256", Buffer.from(header + "." + claims), { key: publicKey, dsaEncoding: "ieee-p1363" },
    Buffer.from(signature, "base64url")));
  assert.equal(JSON.parse(Buffer.from(header, "base64url")).kid, "KEY1234567");
  const { iss, iat } = JSON.parse(Buffer.from(claims, "base64url"));
  assert.equal(iss, "2EWK24Z876");
  assert.ok(Math.abs(iat - Date.now() / 1000) < 60);
  assert.deepEqual(JSON.parse(toOwner.body), {
    aps: { alert: { title: "Tet", body: "Nowe powiadomienie" }, "mutable-content": 1, sound: "default",
      "thread-id": "conversation-1" },
    box, kind: "tet-message", eventId: "event-1",
  });

  const db = new DatabaseSync(join(srv.data, "connect.sqlite"), { readOnly: true });
  t.after(() => db.close());
  const holds = id => db.prepare("SELECT 1 FROM push_tokens WHERE device=?").get(id) !== undefined;
  for (let i = 0; holds(phone.id) && i < 50; i++) await delay(100);
  assert.equal(holds(phone.id), false);
  assert.equal(holds(stranger.id), true);

  // The revoked recipient and the forgotten token get nothing, the owner still does.
  op.send({ type: "notify", eventId: "event-2", kind: "question", conversation: "conversation-2",
    recipients: [stranger, phone, owner].map(({ id }) => ({ device: id, box })) });
  assert.equal(JSON.parse((await development.next()).body).aps.alert.title, "Nostreka");
  assert.equal(production.requests.length, 0);
  op.send({ type: "notify", eventId: "event-3", kind: "chat", conversation: "conversation-3", recipients: [] });
  assert.equal(await op.closed(), 4000);

  const disabled = await start(t);
  const other = await enrolled(disabled);
  const unconfigured = await control(t, disabled, other.operator, ["host"]);
  unconfigured.send({ type: "notify", eventId: "event-4", kind: "failed", conversation: "conversation-4",
    recipients: [{ device: other.owner.id, box }] });
  unconfigured.send({ type: "lease", channels: [], challenge: "still-open" });
  assert.equal((await unconfigured.event("lease")).challenge, "still-open");
});

// Catches a queued delivery sent after its route was revoked or its token
// registration replaced, an APNs error that is retried or deletes the token,
// and a provider token APNs refused being reused or re-signed on every error.
test("queued deliveries recheck access and APNs errors are never retried", { timeout: 20000 }, async t => {
  const script = [];
  const apns = await fakeApns(t, () => script.shift() ?? [200, ""]);
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const dir = mkdtempSync(join(tmpdir(), "connect-apns-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyFile = join(dir, "AuthKey.p8");
  writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
  const srv = await start(t, { limits: {
    CONNECT_APNS_KEY_FILE: keyFile, CONNECT_APNS_KEY_ID: "KEY1234567", CONNECT_APNS_TEAM_ID: "2EWK24Z876",
    CONNECT_TEST_APNS_PRODUCTION: apns.origin, CONNECT_TEST_APNS_SLOTS: "1",
  } });
  const { owner, operator } = await enrolled(srv);
  const phone = await linkDevice(srv, srv.token()), tablet = await linkDevice(srv, srv.token());
  const phoneRoute = makeGrant(operator.id, phone.id, "host");
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, routes: [phoneRoute.grant] })).status, 204);
  assert.equal((await post(srv, "approve", owner.token, { id: tablet.id,
    routes: [makeGrant(operator.id, tablet.id, "host").grant] })).status, 204);
  const register = (device, token) => fetch(srv.origin + "/v1/push", { method: "PUT",
    headers: { Authorization: `Bearer ${device.token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ token, environment: "production", bundleId: "com.nostreka.ai" }) });
  for (const [device, token] of [[owner, "a1"], [phone, "b2"], [tablet, "c3"]]) {
    assert.equal((await register(device, token.repeat(32))).status, 204);
  }
  const op = await control(t, srv, operator, ["host", "tet"]);
  const notify = (eventId, devices) => op.send({ type: "notify", eventId, kind: "question", conversation: "c",
    recipients: devices.map(({ id }) => ({ device: id, box: opaque(64) })) });
  const next = async () => {
    const { headers, body } = await apns.next();
    return { path: headers[":path"], bearer: headers.authorization, eventId: JSON.parse(body).eventId };
  };

  // Hold the only slot, queue deliveries, then end their access before the slot frees.
  let release;
  script.push(new Promise(resolve => { release = () => resolve([200, ""]); }));
  notify("held", [owner]);
  assert.equal((await next()).eventId, "held");
  notify("stale", [phone, tablet]);
  op.send({ type: "lease", channels: [], challenge: "queued" });
  assert.equal((await op.event("lease")).challenge, "queued");
  assert.equal((await post(srv, "revoke", owner.token, { id: phoneRoute.id })).status, 204);
  assert.equal((await register(tablet, "d4".repeat(32))).status, 204);
  release();
  notify("after", [owner]);
  const after = await next();
  assert.equal(after.eventId, "after");
  assert.equal(after.path, "/3/device/" + "a1".repeat(32));

  // Each error is attempted once and keeps the token. Only a 403 replaces the provider token.
  const seen = {};
  for (const [status, reason] of [[400, "BadDeviceToken"], [403, "ExpiredProviderToken"],
    [429, "TooManyRequests"], [500, "InternalServerError"], [503, "ServiceUnavailable"]]) {
    script.push([status, JSON.stringify({ reason })]);
    notify(`error-${status}`, [owner]);
    const request = await next();
    assert.equal(request.eventId, `error-${status}`);
    seen[status] = request.bearer;
    if (status === 403) await delay(1100); // A new provider token needs a new iat second.
  }
  notify("final", [owner]);
  const last = await next();
  assert.equal(last.eventId, "final");
  assert.equal(last.path, "/3/device/" + "a1".repeat(32));
  assert.equal(seen[400], after.bearer);
  assert.equal(seen[403], after.bearer);
  assert.notEqual(seen[429], seen[403]);
  for (const bearer of [seen[500], seen[503], last.bearer]) assert.equal(bearer, seen[429]);
  assert.equal(apns.requests.length, 0);
});

// Catches a signed owner block failing WebCrypto verification, accepting a non-vaulted or wrong-instance
// signer, touching another account or a vaulted key, failing to close live channels, or breaking /v1/block.
test("/v1/owner-block verifies WebCrypto P-256 owner signatures, invalidates channels and is idempotent", { timeout: 20000 }, async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const makeWebCryptoDevice = async (clerkToken, opts = {}) => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const publicKey = Buffer.from(await crypto.subtle.exportKey("raw", pair.publicKey)).toString("base64url");
    const token = opaque();
    const linked = await post(srv, "link", token, { name: digest(publicKey).slice(0, 12), publicKey, ...opts });
    assert.equal(linked.status, 201);
    const { id } = linked.json;
    if (clerkToken) assert.equal((await post(srv, "identify", clerkToken, { id })).status, 204);
    return { id, token, publicKey, privateKey: pair.privateKey };
  };
  const signBlock = async (signer, instance, target, overrides = {}) => {
    const owner = overrides.owner ?? signer.id;
    const payload = Buffer.from(JSON.stringify(["nostreka/owner-block/1", instance, owner, target]));
    const sig = Buffer.from(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.privateKey, payload),
    ).toString("base64url");
    return { instance, owner, target, publicKey: signer.publicKey, signature: sig, ...overrides };
  };
  const ownerBlock = async body => {
    const res = await fetch(srv.origin + "/v1/owner-block", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.status;
  };

  const owner = await makeWebCryptoDevice(jwt);
  assert.equal((await post(srv, "start", owner.token)).status, 204);
  const { instance } = (await post(srv, "status", owner.token)).json;
  const host = await linkDevice(srv, jwt, { operator: true, services: ["host", "tet"] });
  assert.equal((await post(srv, "approve", owner.token, { id: host.id, trustOperator: true })).status, 204);

  const computer = await makeWebCryptoDevice(null);
  const route = makeGrant(host.id, computer.id, "host");
  const phone = await linkDevice(srv, jwt);
  assert.equal((await post(srv, "approve", owner.token, { id: phone.id, session: true, routes: [makeGrant(host.id, phone.id, "host").grant] })).status, 204);

  // Another account's device must never be blockable by this owner.
  const otherJwt = srv.token({ sub: "other-user" });
  const otherOwner = await linkDevice(srv, otherJwt);
  assert.equal((await post(srv, "start", otherOwner.token)).status, 204);

  // Before adopt (vaulted=0) and before any vault is stored: no ownerVaulted, no vaultHash.
  const phoneBefore = (await post(srv, "status", phone.token)).json;
  assert.equal(phoneBefore.ownerVaulted, undefined);
  assert.equal(phoneBefore.vaultHash, undefined);
  assert.equal(await ownerBlock(await signBlock(owner, instance, phone.id)), 403);
  assert.equal((await post(srv, "status", phone.token)).json.status, "connected");

  // Store vault and move owner key into the vault via adopt.
  const vaultBox = opaque(128);
  assert.equal((await post(srv, "vault", owner.token, { box: vaultBox })).status, 204);
  assert.equal((await post(srv, "adopt", owner.token, { id: computer.id, routes: [route.grant] })).status, 204);

  // Non-operator recipients (installed computer and phone session) get ownerVaulted:true and vaultHash,
  // including on unchanged polls; operators get neither.
  for (const recipient of [computer, phone]) {
    const first = (await post(srv, "status", recipient.token)).json;
    assert.equal(first.ownerVaulted, true);
    assert.equal(first.vaultHash, digest(vaultBox));
    const again = (await post(srv, "status", recipient.token, { directory: first.directory })).json;
    assert.equal(again.unchanged, 1);
    assert.equal(again.ownerVaulted, true);
    assert.equal(again.vaultHash, digest(vaultBox));
  }
  const hostStatus = (await post(srv, "status", host.token)).json;
  assert.equal(hostStatus.ownerVaulted, undefined);
  assert.equal(hostStatus.vaultHash, undefined);
  const nextVaultBox = opaque(128);
  assert.equal((await post(srv, "vault", owner.token, { box: nextVaultBox, previous: digest(vaultBox) })).status, 204);
  assert.equal((await post(srv, "status", phone.token)).json.vaultHash, digest(nextVaultBox));

  // Rejection cases: wrong instance, non-manager signer, bad signature, fingerprint mismatch,
  // extra field, vaulted target, cross-account target, nonexistent target.
  assert.equal(await ownerBlock(await signBlock(owner, opaque(), computer.id)), 403);
  assert.equal(await ownerBlock(await signBlock(computer, instance, phone.id)), 403);
  assert.equal(await ownerBlock({ ...(await signBlock(owner, instance, computer.id)), target: phone.id }), 401);
  assert.equal(await ownerBlock({ ...(await signBlock(computer, instance, phone.id)), publicKey: owner.publicKey, owner: owner.id }), 401);
  assert.equal(await ownerBlock({ ...(await signBlock(owner, instance, computer.id)), owner: phone.id }), 400);
  assert.equal(await ownerBlock({ ...(await signBlock(owner, instance, computer.id)), extra: 1 }), 400);
  assert.equal(await ownerBlock(await signBlock(owner, instance, owner.id)), 404);
  assert.equal(await ownerBlock(await signBlock(owner, instance, otherOwner.id)), 404);
  assert.equal(await ownerBlock(await signBlock(owner, instance, opaque())), 404);
  assert.equal((await post(srv, "status", otherOwner.token)).json.status, "connected");

  // Open live control + v2 relay channel between host and computer, then block computer via /v1/owner-block.
  const hostCtrl = await control(t, srv, host, ["host"]);
  const compCtrl = await control(t, srv, computer);
  const channel = await openChannel(compCtrl, hostCtrl, route);
  const signed = await signBlock(owner, instance, computer.id);
  assert.equal(await ownerBlock(signed), 204);

  // Live control socket and active channel are invalidated immediately.
  assert.equal(await compCtrl.closed(), 4003);
  const closed = await hostCtrl.event("closed");
  assert.equal(closed.channel, channel);
  assert.equal(closed.code, 4003);
  assert.equal((await post(srv, "status", computer.token)).status, 401);
  assert.equal((await post(srv, "status", computer.token)).json.code, "revoked");
  const fleet = (await post(srv, "fleet", jwt)).json.devices;
  const { lastUsed, ...listed } = fleet.find(d => d.id === computer.id);
  assert.ok(lastUsed);
  assert.deepEqual(listed, { id: computer.id, kind: "browser", blocked: true, online: false });

  // Duplicate signed owner-block succeeds with 204.
  assert.equal(await ownerBlock(signed), 204);

  // Existing account-authenticated /v1/block remains unaffected.
  assert.equal((await post(srv, "block", jwt, { id: owner.id })).status, 404);
  assert.equal((await post(srv, "block", jwt, { id: phone.id })).status, 204);
  assert.equal((await post(srv, "status", phone.token)).status, 401);
});

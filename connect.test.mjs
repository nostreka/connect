// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createECDH, randomBytes } from "node:crypto";
import test from "node:test";
import { generateKeyPair, SignJWT } from "jose";
import { clerkVerifier } from "./clerk.mjs";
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

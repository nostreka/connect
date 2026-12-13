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

test("a trusted server can supply its approver without reading the sidebar or admitting another device", t => {
  const store = openStore(":memory:");
  t.after(() => store.close());
  const opaque = (size = 32) => randomBytes(size).toString("base64url");
  function link(operator = false, account = "one") {
    const auth = opaque();
    const publicKey = createECDH("prime256v1").generateKeys("base64url");
    const { id } = store.link(auth, { name: "Computer", publicKey, operator }, Date.now());
    store.identify(id, digest(account));
    return { id, call: (action, body = {}) => store.dispatch(store.device(auth), action, body) };
  }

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

// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createECDH, randomBytes } from "node:crypto";
import test from "node:test";
import { digest, openStore } from "./store.mjs";

const opaque = (size = 32) => randomBytes(size).toString("base64url");

// Catches a recovery that trusts the sign-in alone, allows unlimited guesses,
// outlives a key rotation or its creator, or can be spent twice.
test("only a current recovery key on a signed-in pending device restores sync, once", t => {
  const store = openStore(":memory:");
  t.after(() => store.close());
  function link(account = "one") {
    const auth = opaque();
    const publicKey = createECDH("prime256v1").generateKeys("base64url");
    const { id } = store.link(auth, { name: "Computer", publicKey }, Date.now());
    store.identify(id, digest(account));
    return { id, publicKey, call: (action, body = {}, now) => store.dispatch(store.device(auth), action, body, now) };
  }
  function create(device, epoch, revision, previous = null) {
    const secret = { proof: opaque(), publicKey: createECDH("prime256v1").generateKeys("base64url"), key: opaque(64) };
    device.call("recovery", { previous, proof: secret.proof, publicKey: secret.publicKey, privateKey: opaque(100),
      key: secret.key, epoch, revision, box: opaque() });
    return secret;
  }
  const join = (device, proof, epoch, revision) => device.call("recover", { proof, key: opaque(64), epoch, revision, box: opaque() });

  const browser = link();
  browser.call("start", { key: opaque(64), box: opaque() });
  const first = create(browser, 1, 1);
  assert.throws(() => create(browser, 1, 2), { status: 409 });
  assert.throws(() => link("two").call("recover", { proof: first.proof }), { status: 404 });

  const replacement = link();
  assert.deepEqual(replacement.call("status"), { status: "pending", recovery: true });
  assert.throws(() => replacement.call("recover", { proof: opaque() }), { status: 403 });
  const found = replacement.call("recover", { proof: first.proof });
  assert.deepEqual([found.epoch, found.revision, found.key.box, found.recovery.publicKey], [1, 2, first.key, first.publicKey]);
  assert.throws(() => join(replacement, first.proof, 1, 1), { status: 409 });
  join(replacement, first.proof, 1, 2);
  const joined = replacement.call("status");
  assert.equal(joined.manager && joined.recovery === false && joined.devices.find(d => d.id === replacement.id).sidebar, true);
  assert.deepEqual([joined.grants, joined.routes], [[], []]);

  // A rotation must wrap the next key to the recovery key, or refuse.
  const second = create(browser, 1, 3);
  const rotation = { id: replacement.id, revision: 4, box: opaque(), keys: [{ id: browser.id, box: opaque(64) }] };
  assert.throws(() => browser.call("remove", rotation), { status: 409 });
  const rewrapped = opaque(64);
  browser.call("remove", { ...rotation, recovery: { id: digest(second.publicKey), box: rewrapped } });

  const late = link();
  for (let i = 0; i < 5; i++) assert.throws(() => late.call("recover", { proof: opaque() }), { status: 403 });
  assert.throws(() => late.call("recover", { proof: second.proof }), { status: 429 });
  const later = Date.now() + 61 * 60 * 1000;
  assert.deepEqual(late.call("recover", { proof: second.proof }, later).key.box, rewrapped);
  join(late, second.proof, 2, 5);
  assert.throws(() => link().call("recover", { proof: second.proof }), { status: 404 });

  // Removing the device that created a recovery key clears it.
  create(late, 2, 6);
  browser.call("remove", { id: late.id, revision: 7, box: opaque(), keys: [{ id: browser.id, box: opaque(64) }] });
  assert.equal(browser.call("status").recovery, false);
});

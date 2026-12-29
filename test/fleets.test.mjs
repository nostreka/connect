// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import test from "node:test";
import { buildBinaries, erase, start } from "./server.mjs";

test.before(buildBinaries);

const digest = value => createHash("sha256").update(value).digest("base64url");
const opaque = (size = 32) => randomBytes(size).toString("base64url");

async function post(srv, action, token, body = {}) {
  const res = await fetch(srv.origin + "/v1/" + action, { method: "POST", body: JSON.stringify(body),
    headers: { Origin: srv.origin, Authorization: "Bearer " + token, "Content-Type": "application/json" } });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null };
}

async function pending(srv, jwt, opts = {}) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const publicKey = Buffer.from(await crypto.subtle.exportKey("raw", pair.publicKey)).toString("base64url");
  const token = opaque();
  const { status, json } = await post(srv, "link", token, { publicKey, ...opts });
  assert.equal(status, 201);
  if (jwt) assert.equal((await post(srv, "identify", jwt, { id: json.id })).status, 204);
  return { id: json.id, token, publicKey, key: pair.privateKey };
}

const grant = (host, device, service) => ({ id: opaque(), host: host.id, device: device.id, service,
  hostAuth: digest(opaque()), deviceAuth: digest(opaque()), hostBox: opaque(96), deviceBox: opaque(96) });

// The owner's key lives only in the vault, as after a normal setup.
async function adopt(srv, owner, routes = () => [], session) {
  const device = await pending(srv);
  assert.equal((await post(srv, "adopt", owner.token, { id: device.id, routes: routes(device), session })).status, 204);
  return device;
}

async function fleet(srv, jwt, fresh) {
  const owner = await pending(srv, jwt);
  assert.equal((await post(srv, "start", owner.token, fresh ? { fresh } : {})).status, 204);
  const vault = opaque(96);
  assert.equal((await post(srv, "vault", owner.token, { box: vault })).status, 204);
  return { owner, vault };
}

async function first(srv, jwt = srv.token()) {
  const { owner, vault } = await fleet(srv, jwt);
  const host = await pending(srv, jwt, { operator: true, services: ["host", "tet"] });
  const peer = await pending(srv, jwt, { operator: true, services: ["host", "tet"] });
  for (const { id } of [host, peer]) {
    assert.equal((await post(srv, "approve", owner.token, { id, trustOperator: true })).status, 204);
  }
  const browser = await adopt(srv, owner, device => [grant(host, device, "host")]);
  assert.equal((await post(srv, "grant", owner.token, grant(host, peer, "peer"))).status, 204);
  assert.equal((await post(srv, "grant", owner.token, grant(peer, host, "peer"))).status, 204);
  return { owner, vault, host, peer, browser };
}

const status = async (srv, device, body = {}) => (await post(srv, "status", device.token, body)).json;

async function restore(srv, owner, device, id, key = owner.key) {
  const { instance } = await status(srv, device);
  const payload = Buffer.from(JSON.stringify(["nostreka/fleet-restore/1", instance, id, device.id]));
  const signature = Buffer.from(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, payload)).toString("base64url");
  return (await post(srv, "restore", device.token, { fleet: id, publicKey: owner.publicKey, signature })).status;
}

async function moveHost(srv, host, owner) {
  const { json: { id } } = await post(srv, "move", host.token, { op: "open", request: "hello" });
  const step = async (device, op, body) => (await post(srv, "move", device.token, { op, id, ...body })).status;
  const [entry] = (await post(srv, "move", owner.token, { op: "list" })).json.moves;
  assert.deepEqual([entry.id, entry.device, entry.request, entry.answered], [id, host.id, "hello", false]);
  assert.equal(await step(host, "confirm", { confirm: "early" }), 409);
  assert.equal(await step(owner, "answer", { answer: "code" }), 204);
  assert.equal(await step(owner, "answer", { answer: "again" }), 409);
  assert.equal(await step(owner, "finish", { devices: [host.id], result: "forced" }), 409);
  assert.equal(await step(host, "agree", { owner: owner.id }), 204);
  assert.equal(await step(host, "confirm", { confirm: "yes" }), 204);
  assert.equal(await step(owner, "finish", { devices: [host.id], result: "done" }), 204);
  assert.deepEqual((await post(srv, "move", host.token, { op: "get", id })).json, { answer: "code", result: "done", done: true });
}

test("a new Fleet on the same sign-in account leaves the old one working and gets no computer by itself", async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const old = await first(srv, jwt);
  const box = opaque(60);
  const accountId = (await status(srv, old.host)).accountId;
  const { owner, vault } = await fleet(srv, jwt, true);

  // The pairing, access and vault of the old Fleet stay as they were.
  const before = await status(srv, old.browser);
  assert.equal(before.routes.length, 1);
  assert.equal(before.routes[0].pending, false);
  assert.equal(before.replacement.restored, false);
  assert.equal((await post(srv, "vault", old.browser.token)).json.box, old.vault);
  assert.equal((await post(srv, "vault", owner.token)).json.box, vault);
  assert.equal((await status(srv, owner)).devices.length, 1);
  // Sync data is separate too.
  assert.equal((await post(srv, "start", old.owner.token, { box, key: opaque(80) })).status, 204);
  assert.equal((await post(srv, "start", owner.token, { box, key: opaque(80) })).status, 204);
  assert.equal((await status(srv, old.owner)).revision, 1);

  // Neither owner reaches across, and nobody takes a computer that has not agreed.
  assert.equal((await post(srv, "approve", owner.token, { id: old.host.id, trustOperator: true })).status, 404);
  assert.equal((await post(srv, "revoke", owner.token, { id: before.routes[0].id })).status, 404);
  assert.equal((await post(srv, "move", old.owner.token, { op: "list" })).status, 403);
  const stranger = await pending(srv, srv.token({ sub: "other" }));
  assert.equal((await post(srv, "start", stranger.token)).status, 204);
  assert.equal((await post(srv, "move", stranger.token, { op: "open", request: "x" })).status, 409);

  await moveHost(srv, old.host, owner);
  const moved = await status(srv, old.host);
  assert.equal(moved.accountId, accountId, "the computer still belongs to the same person");
  assert.equal(moved.devices.find(d => d.id === old.host.id).approvedBy, owner.id);
  assert.deepEqual(moved.routes, []);
  assert.deepEqual((await status(srv, old.browser)).routes, []);
  // The computer that stayed has to retire its link to the one that moved.
  assert.deepEqual((await status(srv, old.peer)).routes.map(r => [r.host, r.pending]), [[old.peer.id, true]]);

  const phone = await adopt(srv, owner, undefined, true);
  assert.equal((await status(srv, phone)).devices[0].session, true);
  assert.equal((await post(srv, "grant", owner.token, grant(old.host, phone, "host"))).status, 204);

  // Without a passphrase the list still tells the devices apart. The same page can block any of them.
  const { devices } = (await post(srv, "fleet", jwt)).json;
  const row = id => devices.find(d => d.id === id);
  assert.deepEqual([row(old.host.id).kind, row(old.host.id).old, row(old.browser.id).kind, row(old.browser.id).old,
    row(phone.id).kind], ["host", undefined, "browser", true, "session"]);
  assert.ok(row(phone.id).lastUsed);
  const signedIn = await pending(srv, jwt);
  const summary = (await status(srv, signedIn, { summary: 1 })).blockDevices;
  assert.deepEqual(summary.filter(d => d.id !== signedIn.id).map(d => d.id), devices.map(d => d.id));
  for (const device of [phone, old.host, await pending(srv)]) {
    assert.equal((await status(srv, device, { summary: 1 })).blockDevices, undefined);
  }
  assert.equal((await post(srv, "block", jwt, { id: old.browser.id })).status, 204);
  assert.equal((await post(srv, "status", old.browser.token)).status, 401);
});

test("only the old passphrase restores a Fleet, no later one pushes it out and moved computers stay", async t => {
  const srv = await start(t);
  const jwt = srv.token();
  const old = await first(srv, jwt);
  const next = await fleet(srv, jwt, true);
  await moveHost(srv, old.host, next.owner);
  for (let i = 0; i < 12; i++) await fleet(srv, jwt, true);

  const asking = await pending(srv, jwt);
  const { oldFleets } = await status(srv, asking);
  assert.equal(oldFleets.length, 2, "Fleets that never had a computer are not offered");
  const { id, until } = oldFleets.at(-1);
  assert.ok(Math.abs(until - Date.now() - 30 * 86_400_000) < 60_000);
  assert.equal((await post(srv, "vault", asking.token, { fleet: id })).json.box, old.vault);
  assert.equal((await post(srv, "vault", old.host.token, { fleet: id })).status, 403);
  const stranger = await pending(srv, srv.token({ sub: "other" }));
  assert.equal((await post(srv, "vault", stranger.token, { fleet: id })).status, 404);

  assert.equal(await restore(srv, old.owner, asking, id, next.owner.key), 401);
  assert.equal(await restore(srv, next.owner, asking, id), 403);
  // A leaked owner key alone is not a device of this person.
  assert.equal(await restore(srv, old.owner, old.owner, id), 403);
  assert.equal((await post(srv, "adopt", old.owner.token, { id: (await pending(srv)).id, routes: [] })).status, 409);

  const waiting = await pending(srv, jwt);
  assert.equal(await restore(srv, old.owner, asking, id), 204);
  assert.equal((await post(srv, "status", waiting.token)).status, 401, "a stranger's request ends");
  assert.equal((await status(srv, old.browser)).replacement, undefined);
  assert.equal((await status(srv, old.host)).devices.find(d => d.id === old.host.id).approvedBy, next.owner.id);
  assert.equal((await status(srv, old.host)).replacement.restored, true);
  assert.equal((await post(srv, "adopt", old.owner.token, { id: (await pending(srv)).id, routes: [] })).status, 204);
  await moveHost(srv, old.host, old.owner);
  assert.equal((await status(srv, old.host)).devices.find(d => d.id === old.host.id).approvedBy, old.owner.id);
});

// Someone with only the sign-in account can prepare several Fleets before the owner notices.
test("a stranger's earlier Fleet cannot come back after the owner restores theirs", async t => {
  const srv = await start(t);
  const mine = srv.token(), theirs = srv.token({ sid: "stranger" });
  const old = await first(srv, mine);
  const a = await fleet(srv, theirs, true);
  const operator = await pending(srv, theirs, { operator: true, services: ["host"] });
  assert.equal((await post(srv, "approve", a.owner.token, { id: operator.id, trustOperator: true })).status, 204);
  const b = await fleet(srv, theirs, true);
  const listed = (await status(srv, b.owner)).oldFleets;
  assert.equal(listed.length, 2);

  assert.equal((await post(srv, "signoutothers", mine)).status, 204);
  const asking = await pending(srv, mine);
  assert.equal(await restore(srv, old.owner, asking, listed[1].id), 204);
  assert.equal((await status(srv, b.owner)).oldFleets, undefined);
  assert.equal(await restore(srv, a.owner, b.owner, listed[0].id), 404);
  assert.equal(await restore(srv, a.owner, a.owner, listed[0].id), 404);
  assert.equal((await status(srv, old.browser)).replacement, undefined);
  assert.equal((await status(srv, asking)).status, "pending");
  assert.equal((await post(srv, "vault", (await pending(srv, mine)).token)).json.box, old.vault);
});

test("signing out other sessions ends what they started", async t => {
  const srv = await start(t);
  const mine = srv.token(), theirs = srv.token({ sid: "stranger" });
  await first(srv, mine);
  const own = await pending(srv, mine), foreign = await pending(srv, theirs);
  assert.equal((await post(srv, "signoutothers", mine)).status, 204);
  assert.equal((await status(srv, own)).status, "pending");
  assert.equal((await post(srv, "status", foreign.token)).status, 401);
  assert.equal((await post(srv, "fleet", theirs)).status, 401);
});

test("a database from before new Fleets keeps every device, vault and grant", async t => {
  const data = mkdtempSync(join(tmpdir(), "connect-old-"));
  const copy = data + "-copy";
  t.after(() => { for (const path of [data, copy]) rmSync(path, { recursive: true, force: true }); });
  let srv = await start(t, { data });
  const old = await first(srv);
  await srv.stop();
  const dump = file => {
    using db = new DatabaseSync(join(file, "connect.sqlite"));
    return ["accounts", "devices", "vaults", "routes", "identities", "sync_heads"].map(table =>
      db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all().map(({ signIn, lastSeen, ...row }) => row));
  };
  {
    using db = new DatabaseSync(join(data, "connect.sqlite"));
    db.exec("DROP TABLE fleets; ALTER TABLE devices DROP COLUMN signIn");
  }
  const before = dump(data);
  cpSync(data, copy, { recursive: true });
  srv = await start(t, { data: copy, port: new URL(srv.origin).port });
  assert.deepEqual(dump(copy), before);
  // A client that knows nothing about new Fleets sees no difference.
  const seen = await status(srv, old.browser);
  assert.equal(seen.status, "connected");
  assert.equal(seen.routes.length, 1);
  assert.deepEqual([seen.replacement, seen.oldFleets], [undefined, undefined]);
  assert.equal((await post(srv, "vault", old.browser.token)).json.box, old.vault);
  await fleet(srv, srv.token(), true);
  await srv.stop();
  assert.equal(erase(srv, "member").status, 0);
  using db = new DatabaseSync(join(copy, "connect.sqlite"));
  for (const table of ["accounts", "devices", "vaults", "fleets"]) {
    assert.equal(db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n, 0);
  }
});

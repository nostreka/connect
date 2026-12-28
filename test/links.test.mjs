// SPDX-License-Identifier: MPL-2.0
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { start } from "./server.mjs";

const domain = "link.example.org";
const label = () => Array.from(randomBytes(26), b => "abcdefghijklmnopqrstuvwxyz234567"[b & 31]).join("");
const later = (ms = 60_000) => Date.now() + ms;

async function until(check) {
  for (let i = 0; i < 100; i++) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.fail("Timed out");
}

function computer(connect, { operator = 1 } = {}) {
  const id = randomBytes(32).toString("base64url"), token = randomBytes(32).toString("base64url");
  using db = new DatabaseSync(join(connect.data, "connect.sqlite"), { timeout: 5000 });
  const columns = db.prepare("PRAGMA table_info(devices)").all();
  const row = { id, account: connect.account, auth: createHash("sha256").update(token).digest("base64url"),
    publicKey: "key-" + id, name: "fixture", operator, manager: 0, services: '["host"]' };
  for (const { name, notnull, dflt_value: value, type } of columns)
    if (notnull && value === null && !(name in row)) row[name] = type === "INTEGER" ? 0 : "";
  const fields = Object.keys(row).filter(key => columns.some(c => c.name === key));
  db.prepare("INSERT OR IGNORE INTO accounts(id) VALUES (?)").run(connect.account);
  db.prepare(`INSERT INTO devices(${fields}) VALUES (${fields.map(() => "?")})`).run(...fields.map(key => row[key]));
  return { id, token };
}

// What a computer does: one socket with its list, one more per visit.
async function publish(server, { token }, port, links) {
  const response = await fetch(server.origin + "/v2/attach", { method: "POST", body: "{}",
    headers: { authorization: "Bearer " + token, "content-type": "application/json" } });
  assert.equal(response.status, 200);
  const { ticket } = await response.json();
  const base = server.origin.replace("http", "ws") + "/v2/links";
  const control = new WebSocket(base);
  const state = { ready: 0, visits: 0, code: undefined, send: list => control.send(JSON.stringify({ links: list })),
    close: () => control.close() };
  control.onclose = event => { state.code = event.code; };
  control.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.type === "ready") {
      assert.equal(message.host, domain);
      state.ready++;
      return;
    }
    state.visits++;
    request(base.replace("ws", "http") + "/visit", { agent: false, headers: { connection: "Upgrade", upgrade: "nostreka-link",
      authorization: "Bearer " + message.ticket } }).on("upgrade", (_, visit, head) => {
      if (head.length) visit.unshift(head);
      const socket = connect(port, "127.0.0.1");
      visit.pipe(socket).pipe(visit);
      for (const [a, b] of [[visit, socket], [socket, visit]]) a.on("error", () => {}).on("close", () => b.destroy());
    }).on("error", () => {}).end();
  };
  await once(control, "open");
  control.send(JSON.stringify({ wire: 2, ticket, links }));
  await until(() => state.ready || state.code !== undefined);
  return state;
}

function visit(server, name, path = "/", { headers = {}, method, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(server.origin + path, { method, agent: false, headers: { host: name + "." + domain, ...headers } }, async res => {
      const chunks = [];
      try { for await (const chunk of res) chunks.push(chunk); } catch (error) { return reject(error); }
      resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) });
    });
    req.on("error", reject).end(body);
  });
}

const upgrade = (server, name) => new Promise((resolve, reject) => {
  request(server.origin + "/hmr", { headers: { host: name + "." + domain, connection: "Upgrade", upgrade: "websocket",
    "sec-websocket-key": "a2V5", "sec-websocket-version": "13" } })
    .on("upgrade", (_, socket) => resolve(socket)).on("error", reject)
    .on("response", res => reject(new Error("Status " + res.statusCode))).end();
});

async function site(t) {
  const seen = [];
  const server = createServer(async (req, res) => {
    seen.push(req.headers);
    if (req.url === "/slow") return void res.write("first");
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    res.setHeader("set-cookie", ["a=1; Domain=" + domain + "; Path=/", "b=2; HttpOnly"]);
    res.end(req.url === "/large" ? Buffer.alloc(3_000_000, "x") : req.url + ":" + Buffer.concat(chunks));
  });
  server.on("upgrade", (_, socket) => {
    socket.write("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n");
    socket.on("data", data => socket.write(data)).on("error", () => {});
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.closeAllConnections(); server.close(); });
  return { port: server.address().port, seen, server };
}

async function gateway(t, allowed = true) {
  const folder = mkdtempSync(join(tmpdir(), "connect-links-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const account = createHash("sha256").update("https://issuer.example.org\0member").digest("base64url");
  const file = join(folder, "tiers.json");
  writeFileSync(file, JSON.stringify(allowed ? { tiers: { home: { webLinks: 2 } }, accounts: { [account]: "home" } } : {}));
  return start(t, { limits: { CONNECT_LINKS_DOMAIN: domain, CONNECT_TIERS_FILE: file } });
}

test("a link carries pages, uploads and WebSockets of one computer and nothing of Connect", { timeout: 30_000 }, async t => {
  const connect = await gateway(t), page = await site(t), name = label();
  const host = await publish(connect, computer(connect), page.port, [{ label: name, expires: later() }]);

  const first = await visit(connect, name, "/app?x=1", { method: "POST", body: "hello", headers: { "x-forwarded-for": "1.2.3.4" } });
  assert.equal(first.status, 200);
  assert.equal(first.body.toString(), "/app?x=1:hello");
  assert.deepEqual(first.headers["set-cookie"], ["a=1; Path=/", "b=2; HttpOnly"]);
  assert.equal(first.headers["x-frame-options"], undefined);
  assert.equal(page.seen[0].host, name + "." + domain);
  assert.equal(page.seen[0]["x-forwarded-for"], undefined);
  assert.equal((await visit(connect, name, "/large")).body.length, 3_000_000);
  // The paths of Connect itself belong to the page here.
  assert.equal((await visit(connect, name, "/healthz")).body.toString(), "/healthz:");
  assert.equal((await visit(connect, name, "/v2/attach")).body.toString(), "/v2/attach:");
  assert.equal((await visit(connect, label())).status, 404);
  assert.equal((await visit(connect, "a." + name)).status, 404);

  // More requests than a link has connections. They wait for a free one.
  const many = await Promise.all(Array.from({ length: 200 }, (_, i) => visit(connect, name, "/" + i)));
  assert.deepEqual(many.map(r => r.body.toString()), many.map((_, i) => "/" + i + ":"));
  assert.ok(host.visits <= 64, "reuses connections: " + host.visits);

  const socket = await upgrade(connect, name);
  socket.write("ping");
  assert.equal((await once(socket, "data"))[0].toString(), "ping");
  socket.destroy();
  page.server.close();
  page.server.closeAllConnections();
  assert.equal((await visit(connect, name)).status, 502);
});

test("a withdrawn, expired or disconnected link ends open pages at once", { timeout: 30_000 }, async t => {
  const connect = await gateway(t), page = await site(t), owner = computer(connect);
  const [a, b] = [label(), label()];
  const host = await publish(connect, owner, page.port, [{ label: a, expires: later() }, { label: b, expires: later() }]);
  const open = async name => {
    const socket = await upgrade(connect, name);
    const stream = visit(connect, name, "/slow").then(() => "ended", () => "ended");
    return Promise.all([once(socket, "close"), stream]);
  };
  const [first, second] = [open(a), open(b)];
  await until(() => page.seen.length === 2);
  host.send([{ label: b, expires: later(60_001) }]);
  await first;
  assert.equal((await visit(connect, a)).status, 404);
  await second; // A changed end is a new link.
  const third = open(b);
  await until(() => page.seen.length === 3);
  host.close();
  await third;
  assert.equal((await visit(connect, b)).status, 404);

  const short = label();
  await publish(connect, owner, page.port, [{ label: short, expires: later(1500) }]);
  assert.equal((await visit(connect, short)).status, 200);
  const last = open(short);
  await last;
  assert.equal((await visit(connect, short)).status, 404);
});

test("only an approved computer of an allowed account publishes, within its limit", { timeout: 30_000 }, async t => {
  const connect = await gateway(t), page = await site(t);
  const link = () => ({ label: label(), expires: later() });
  assert.equal((await publish(connect, computer(connect, { operator: 0 }), page.port, [link()])).code, 4003);
  assert.equal((await publish(connect, computer(connect), page.port, [link(), link(), link()])).code, 4000);
  assert.equal((await publish(connect, computer(connect), page.port, [{ label: "short", expires: later() }])).code, 4000);
  const taken = link();
  assert.equal((await publish(connect, computer(connect), page.port, [taken])).code, undefined);
  assert.equal((await publish(connect, computer(connect), page.port, [taken])).code, 4000);
  const other = await gateway(t, false);
  assert.equal((await publish(other, computer(other), page.port, [link()])).code, 4003);
});

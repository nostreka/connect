// SPDX-License-Identifier: MPL-2.0
import { createHash, ECDH, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { validWebOrigin } from "./clerk.mjs";

export class Rejected extends Error {
  constructor(status) {
    super("Request rejected");
    this.status = status;
  }
}

export function requireThat(condition, status = 400) {
  if (!condition) throw new Rejected(status);
}

export const digest = value => createHash("sha256").update(value).digest("base64url");
const encoded = (v, min, max) => typeof v === "string" && v.length >= min &&
  v.length <= max && /^[\w-]+$/.test(v) && Buffer.from(v, "base64url").toString("base64url") === v;
export const validId = v => encoded(v, 43, 43);
const validKeyBox = v => encoded(v, 80, 512);
const validSnapshot = v => encoded(v, 40, 4 * 1024 * 1024);
const maxDevices = 32;
const linkTTL = 10 * 60 * 1000;

// Match the picker's HTTP form destinations. CSP cannot name an IPv6 literal.
function validHostOrigin(value) {
  return validWebOrigin(value) && !value.startsWith("http://[") && !value.startsWith("https://[::ffff:");
}

function deviceId(publicKey) {
  requireThat(encoded(publicKey, 87, 87));
  try {
    const key = Buffer.from(publicKey, "base64url");
    requireThat(key[0] === 4 && ECDH.convertKey(key, "prime256v1").equals(key));
    return digest(publicKey);
  } catch {
    throw new Rejected(400);
  }
}

// A null expiry means a trusted device. Binding a Clerk subject to a request
// never clears its expiry. Only the first computer or an approver can do that.
export function openStore(path) {
  const db = new DatabaseSync(path);
  const tickets = new Map();
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA secure_delete = ON;
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0,
      epoch INTEGER NOT NULL DEFAULT 0, box TEXT
    );
    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY, auth TEXT UNIQUE NOT NULL, publicKey TEXT NOT NULL,
      name TEXT NOT NULL, expires INTEGER, account TEXT, manager INTEGER NOT NULL DEFAULT 0,
      operator INTEGER NOT NULL DEFAULT 0, webOrigin TEXT,
      approvedBy TEXT, keyBox TEXT, keySender TEXT
    );
    CREATE INDEX IF NOT EXISTS membership ON devices(account);
    CREATE INDEX IF NOT EXISTS pending ON devices(expires);
    CREATE TABLE IF NOT EXISTS deliveries (
      id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      recipient TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      box TEXT NOT NULL, expires INTEGER NOT NULL
    );
  `);
  const statement = sql => db.prepare(sql);
  if (!statement("PRAGMA table_info(devices)").all().some(column => column.name === "webOrigin")) {
    db.exec("ALTER TABLE devices ADD COLUMN webOrigin TEXT");
  }
  const find = id => statement("SELECT * FROM devices WHERE id = ?").get(id);
  const state = account => statement("SELECT revision,epoch FROM accounts WHERE id = ?").get(account);
  const roster = (account, now) => statement(`
    SELECT id,publicKey,name,expires,approvedBy,manager,operator,webOrigin,keyBox IS NOT NULL AS sidebar
    FROM devices WHERE account = ? AND (expires IS NULL OR expires > ?) ORDER BY rowid
  `).all(account, now);

  function transaction(fn) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  function link(auth, { publicKey, name, operator = false, webOrigin }, now) {
    requireThat(typeof operator === "boolean");
    requireThat(webOrigin === undefined || (operator && validHostOrigin(webOrigin)));
    const id = deviceId(publicKey);
    requireThat(typeof name === "string" && name.trim() === name && name.length >= 1 &&
      name.length <= 60 && !/[\p{Cc}\p{Cf}]/u.test(name));
    statement("DELETE FROM devices WHERE expires <= ?").run(now);
    statement("DELETE FROM deliveries WHERE expires <= ?").run(now);
    const previous = find(id);
    if (previous) {
      requireThat(previous.auth === auth && previous.expires && previous.name === name &&
        !!previous.operator === operator && previous.webOrigin === (webOrigin ?? null), 409);
      return { id, expires: previous.expires };
    }
    requireThat(statement("SELECT COUNT(*) AS n FROM devices WHERE expires IS NOT NULL").get().n < 1000, 429);
    const expires = now + linkTTL;
    requireThat(statement(`INSERT OR IGNORE INTO devices(id,auth,publicKey,name,expires,operator,webOrigin)
      VALUES (?,?,?,?,?,?,?)`).run(id, auth, publicKey, name, expires, Number(operator), webOrigin ?? null).changes, 409);
    return { id, expires };
  }

  function hosts(account) {
    return statement(`
      SELECT id,name,webOrigin FROM devices
      WHERE account = ? AND operator = 1 AND expires IS NULL AND (manager = 1 OR approvedBy IS NOT NULL)
        AND webOrigin IS NOT NULL ORDER BY name COLLATE NOCASE, webOrigin
    `).all(account).filter(row => validHostOrigin(row.webOrigin));
  }

  function open(account, id, now = Date.now()) {
    const host = hosts(account).find(row => row.id === id);
    requireThat(host, 404);
    for (const [hash, entry] of tickets) if (entry.expires <= now) tickets.delete(hash);
    requireThat(tickets.size < 1000, 429);
    const ticket = randomBytes(32).toString("base64url");
    tickets.set(digest(ticket), { account, id, webOrigin: host.webOrigin, expires: now + 60_000 });
    return { ticket, webOrigin: host.webOrigin };
  }

  function redeem(d, body, now) {
    const { ticket, webOrigin } = body;
    requireThat(Object.keys(body).length === 2 && validId(ticket) && validHostOrigin(webOrigin));
    const hash = digest(ticket);
    const entry = tickets.get(hash);
    requireThat(entry && entry.expires > now && entry.id === d.id && entry.account === d.account &&
      entry.webOrigin === webOrigin && hosts(d.account).some(row => row.id === d.id && row.webOrigin === webOrigin), 403);
    tickets.delete(hash);
    return { accountId: d.account };
  }

  function identify(id, account, now = Date.now()) {
    requireThat(validId(id) && validId(account));
    const device = find(id);
    requireThat(device?.expires > now, 410);
    requireThat(!device.account || device.account === account, 409);
    if (device.account) return;
    requireThat(roster(account, now).length < maxDevices, 429);
    statement("UPDATE devices SET account = ? WHERE id = ?").run(account, id);
  }

  function device(auth, now = Date.now()) {
    const d = statement("SELECT * FROM devices WHERE auth = ?").get(auth);
    requireThat(d && (d.expires === null || d.expires > now), 401);
    return d;
  }

  function status(d, now) {
    if (!d.account) return { status: "sign-in" };
    const current = state(d.account);
    if (d.expires) return { status: current ? "pending" : "first" };
    const devices = roster(d.account, now)
      .filter(row => d.manager || row.id === d.id || (d.operator && row.id === d.approvedBy))
      .map(row => ({
        id: row.id, publicKey: row.publicKey, name: row.name, pending: !!row.expires,
        sidebar: !!row.sidebar, manager: !!row.manager, operator: !!row.operator, approvedBy: row.approvedBy,
        webOrigin: row.webOrigin,
      }));
    const grants = statement(`
      SELECT g.id, g.box, s.publicKey AS sender FROM deliveries g
      JOIN devices s ON s.id = g.sender WHERE recipient = ? AND g.expires > ?
    `).all(d.id, now);
    return { status: "connected", manager: !!d.manager, devices, grants,
      ...(d.operator ? { accountId: d.account } : {}),
      ...(d.keyBox ? { ...current, key: { box: d.keyBox, sender: d.keySender } } : {}) };
  }

  function start(d, { box, key }) {
    const sidebar = box !== undefined || key !== undefined;
    requireThat(d.account && (d.expires || (sidebar && d.manager && !d.keyBox)), 403);
    if (sidebar) requireThat(validSnapshot(box) && validKeyBox(key));
    transaction(() => {
      if (d.expires) {
        requireThat(statement("INSERT OR IGNORE INTO accounts(id) VALUES (?)").run(d.account).changes, 409);
      }
      if (sidebar) {
        requireThat(statement(`UPDATE accounts SET revision=1, epoch=1, box=?
          WHERE id=? AND epoch=0`).run(box, d.account).changes, 409);
      }
      statement(`UPDATE devices SET manager=1, expires=NULL, keyBox=?, keySender=? WHERE id=?`)
        .run(key ?? null, sidebar ? d.publicKey : null, d.id);
    });
  }

  function approve(d, { id, key, epoch, grant, revision, box, trustOperator = false }, now) {
    // A server approved by a browser can deliver its own encrypted invitations
    // only to that browser. It never needs a sidebar key or management rights.
    const supplying = d.operator && !d.manager && d.approvedBy === id;
    requireThat(d.manager || supplying, 403);
    requireThat(validId(id) && id !== d.id && (grant || key || trustOperator === true));
    const other = find(id);
    requireThat(other?.account === d.account && (other.expires === null || other.expires > now), 404);
    if (supplying) {
      requireThat(other.manager && !other.expires && grant && !key && !trustOperator, 403);
    } else {
      requireThat(other.expires, 409);
      requireThat(trustOperator === !!other.operator && (!trustOperator || (!grant && !key)), 403);
    }
    if (key) {
      requireThat(d.keyBox && !other.keyBox, 403);
      requireThat(validKeyBox(key) && validSnapshot(box));
      const current = state(d.account);
      requireThat(current.epoch === epoch && current.revision === revision, 409);
    }
    if (grant) {
      requireThat(validId(grant.id) && encoded(grant.box, 48, 65536));
      const count = statement("SELECT COUNT(*) AS n FROM deliveries WHERE recipient=? AND expires>?")
        .get(id, now).n;
      requireThat(count < maxDevices, 429);
    }
    transaction(() => {
      if (grant) {
        requireThat(statement(`INSERT OR IGNORE INTO deliveries(id,sender,recipient,box,expires)
          VALUES(?,?,?,?,?)`).run(grant.id, d.id, id, grant.box, now + linkTTL).changes, 409);
      }
      if (other.expires) {
        statement("UPDATE devices SET expires=NULL, approvedBy=? WHERE id=?").run(d.id, id);
      }
      if (key) {
        statement("UPDATE accounts SET revision=revision+1, box=? WHERE id=?").run(box, d.account);
        statement("UPDATE devices SET manager=1, keyBox=?, keySender=? WHERE id=?")
          .run(key, d.publicKey, id);
      }
    });
  }

  function remove(d, { id, revision, box, keys }, now) {
    requireThat(validId(id));
    requireThat(d.manager || id === d.id, 403);
    const active = roster(d.account, now);
    const victim = active.find(row => row.id === id);
    requireThat(victim, 404);
    const remaining = active.filter(row => row.id !== id && !row.expires);
    requireThat(remaining.some(row => row.manager), 409);
    if (victim.sidebar) {
      requireThat(d.keyBox, 403);
      requireThat(validSnapshot(box) && Array.isArray(keys));
      const readers = remaining.filter(row => row.sidebar);
      requireThat(readers.length && keys.length === readers.length &&
        readers.every(row => keys.some(k => k?.id === row.id && validKeyBox(k.box))), 409);
      requireThat(state(d.account).revision === revision, 409);
    }
    transaction(() => {
      if (victim.sidebar) {
        for (const k of keys) {
          statement("UPDATE devices SET keyBox=?, keySender=? WHERE id=? AND account=?")
            .run(k.box, d.publicKey, k.id, d.account);
        }
        statement("UPDATE accounts SET revision=revision+1, epoch=epoch+1, box=? WHERE id=?")
          .run(box, d.account);
      }
      statement("DELETE FROM devices WHERE account=? AND operator=1 AND approvedBy=?").run(d.account, id);
      statement("DELETE FROM devices WHERE id=? AND account=?").run(id, d.account);
    });
    // Removing a manager also removes its operators. Re-enrollment can reuse a public key.
    const published = new Set(hosts(d.account).map(host => host.id));
    for (const [hash, entry] of tickets) {
      if (entry.account === d.account && !published.has(entry.id)) tickets.delete(hash);
    }
  }

  function dispatch(d, action, body, now = Date.now()) {
    if (action === "status") return status(d, now);
    if (action === "cancel") {
      requireThat(d.expires, 409);
      statement("DELETE FROM devices WHERE id=?").run(d.id);
      return;
    }
    if (action === "start") return start(d, body);
    requireThat(!d.expires && d.account, 403);
    if (action === "redeem") return redeem(d, body, now);
    if (action === "approve") return approve(d, body, now);
    if (action === "remove") return remove(d, body, now);
    if (action === "accept") {
      requireThat(validId(body.id));
      statement("DELETE FROM deliveries WHERE id=? AND recipient=?").run(body.id, d.id);
      return;
    }
    requireThat(action === "read" || action === "write", 404);
    requireThat(d.keyBox, 403);
    const { revision, box } = body;
    requireThat(Number.isSafeInteger(revision) && revision >= 0);
    if (action === "read") {
      const snapshot = statement(`SELECT revision,epoch,box FROM accounts
        WHERE id=? AND revision!=?`).get(d.account, revision);
      return snapshot && { ...snapshot, key: { sender: d.keySender, box: d.keyBox } };
    }
    requireThat(validSnapshot(box));
    requireThat(statement(`UPDATE accounts SET revision=revision+1, box=?
      WHERE id=? AND revision=?`).run(box, d.account, revision).changes, 409);
  }

  return { link, identify, hosts, open, device, dispatch, close: () => db.close() };
}

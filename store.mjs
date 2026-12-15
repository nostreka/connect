// SPDX-License-Identifier: MPL-2.0
import { createHash, ECDH, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { Worker } from "node:worker_threads";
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
const encoded = (v, min, max) => {
  if (typeof v !== "string") return false;
  const len = v.length;
  if (len < min || len > max) return false;
  const rem = len & 3;
  if (rem === 1) return false;
  if (rem === 2 && !"AQgw".includes(v[len - 1])) return false;
  if (rem === 3 && !"AEIMQUYcgkosw048".includes(v[len - 1])) return false;
  return /^[\w-]+$/.test(v);
};
export const validId = v => encoded(v, 43, 43);
const validKeyBox = v => encoded(v, 80, 512);
export const snapshotLimit = 16 * 1024 * 1024;
export const rawSnapshotLimit = 12 * 1024 * 1024;
const validSnapshot = v => encoded(v, 40, snapshotLimit);
export const boxToBuffer = box => box instanceof Uint8Array
  ? Buffer.from(box.buffer, box.byteOffset, box.byteLength) : Buffer.from(box, "base64url");
export const boxToBase64Url = box => typeof box === "string"
  ? box : Buffer.from(box.buffer, box.byteOffset, box.byteLength).toString("base64url");
const services = ["host", "tet", "tools"];
const maxDevices = 32;
const linkTTL = 10 * 60 * 1000;

// Match the picker's HTTP form destinations. CSP cannot name an IPv6 literal.
function validHostOrigin(value) {
  return validWebOrigin(value) && !value.startsWith("http://[") && !value.startsWith("https://[::ffff:");
}

export function deviceId(publicKey) {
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
export function openStore(path, allowedAccount) {
  const db = new DatabaseSync(path);
  const tickets = new Map();
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA secure_delete = FAST;
    PRAGMA busy_timeout = 5000;
    PRAGMA temp_store = MEMORY;
    PRAGMA mmap_size = 67108864;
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
    CREATE TABLE IF NOT EXISTS routes (
      id TEXT PRIMARY KEY, host TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      device TEXT NOT NULL, service TEXT NOT NULL, issuer TEXT NOT NULL,
      hostAuth TEXT, deviceAuth TEXT, hostBox TEXT, deviceBox TEXT,
      pending INTEGER NOT NULL DEFAULT 0, UNIQUE(host,device,service)
    );
    CREATE TRIGGER IF NOT EXISTS retire_routes AFTER DELETE ON devices BEGIN
      UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
        WHERE device=OLD.id OR issuer=OLD.id;
    END;
    CREATE TABLE IF NOT EXISTS deliveries (
      id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      recipient TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      box TEXT NOT NULL, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS recoveries (
      account TEXT PRIMARY KEY REFERENCES accounts(id),
      device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      proof TEXT NOT NULL, publicKey TEXT NOT NULL, box TEXT NOT NULL, keyBox TEXT NOT NULL,
      keySender TEXT NOT NULL, failures INTEGER NOT NULL DEFAULT 0, retry INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS ended_sessions (
      session TEXT PRIMARY KEY, until INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS routes_device ON routes(device);
    CREATE INDEX IF NOT EXISTS routes_issuer ON routes(issuer);
    CREATE INDEX IF NOT EXISTS deliveries_recipient ON deliveries(recipient, expires);
    CREATE INDEX IF NOT EXISTS deliveries_sender ON deliveries(sender);
    CREATE INDEX IF NOT EXISTS deliveries_expires ON deliveries(expires);
    CREATE INDEX IF NOT EXISTS recoveries_device ON recoveries(device);
    CREATE INDEX IF NOT EXISTS ended_sessions_until ON ended_sessions(until);
  `);
  const cache = new Map();
  const statement = sql => {
    let stmt = cache.get(sql);
    if (!stmt) cache.set(sql, stmt = db.prepare(sql));
    return stmt;
  };
  const fields = statement("PRAGMA table_info(devices)").all().map(row => row.name);
  if (!fields.includes("services")) db.exec(`ALTER TABLE devices ADD COLUMN services TEXT NOT NULL DEFAULT '[]'`);
  if (!fields.includes("web")) db.exec("ALTER TABLE devices ADD COLUMN web INTEGER NOT NULL DEFAULT 0");
  if (!fields.includes("webOrigin")) {
    db.exec("ALTER TABLE devices ADD COLUMN webOrigin TEXT");
  }
  const find = id => statement("SELECT * FROM devices WHERE id = ?").get(id);
  const state = account => statement("SELECT revision,epoch FROM accounts WHERE id = ?").get(account);
  const recoveryOf = account => statement("SELECT * FROM recoveries WHERE account = ?").get(account);
  const roster = (account, now) => statement(`
    SELECT id,publicKey,name,expires,approvedBy,manager,operator,webOrigin,web,services,keyBox IS NOT NULL AS sidebar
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

  function link(auth, { publicKey, name, operator = false, webOrigin, web = false, services: offered = [] }, now) {
    requireThat(typeof operator === "boolean");
    requireThat(typeof web === "boolean" && !(web && operator));
    requireThat(Array.isArray(offered) && offered.length <= services.length && (!offered.length || operator) &&
      offered.every(s => services.includes(s)) && new Set(offered).size === offered.length);
    const published = JSON.stringify(offered);
    requireThat(webOrigin === undefined || (operator && validHostOrigin(webOrigin)));
    const id = deviceId(publicKey);
    requireThat(typeof name === "string" && name.trim() === name && name.length >= 1 &&
      name.length <= 60 && !/[\p{Cc}\p{Cf}]/u.test(name));
    return transaction(() => {
      statement("DELETE FROM devices WHERE expires <= ?").run(now);
      statement("DELETE FROM deliveries WHERE expires <= ?").run(now);
      const previous = find(id);
      if (previous) {
        requireThat(previous.auth === auth && previous.expires && previous.name === name &&
          !!previous.operator === operator && previous.webOrigin === (webOrigin ?? null) &&
          !!previous.web === web && previous.services === published, 409);
        return { id, expires: previous.expires };
      }
      requireThat(statement("SELECT COUNT(*) AS n FROM devices WHERE expires IS NOT NULL").get().n < 1000, 429);
      const expires = now + linkTTL;
      requireThat(statement(`INSERT OR IGNORE INTO devices(id,auth,publicKey,name,expires,operator,webOrigin,web,services)
        VALUES (?,?,?,?,?,?,?,?,?)`).run(id, auth, publicKey, name, expires, Number(operator), webOrigin ?? null,
          Number(web), published).changes, 409);
      return { id, expires };
    });
  }

  function hosts(account) {
    return statement(`
      SELECT id,name,webOrigin FROM devices
      WHERE account = ? AND operator = 1 AND expires IS NULL AND (manager = 1 OR approvedBy IS NOT NULL)
        AND webOrigin IS NOT NULL ORDER BY name COLLATE NOCASE, webOrigin
    `).all(account).filter(row => validHostOrigin(row.webOrigin));
  }

  function host(account, id) {
    const row = statement(`
      SELECT id,name,webOrigin FROM devices
      WHERE id = ? AND account = ? AND operator = 1 AND expires IS NULL AND (manager = 1 OR approvedBy IS NOT NULL)
        AND webOrigin IS NOT NULL
    `).get(id, account);
    return row && validHostOrigin(row.webOrigin) ? row : undefined;
  }

  function open(account, id, now = Date.now()) {
    const target = host(account, id);
    requireThat(target, 404);
    for (const [hash, entry] of tickets) if (entry.expires <= now) tickets.delete(hash);
    requireThat(tickets.size < 1000, 429);
    const ticket = randomBytes(32).toString("base64url");
    tickets.set(digest(ticket), { account, id, webOrigin: target.webOrigin, expires: now + 60_000 });
    return { ticket, webOrigin: target.webOrigin };
  }

  function redeem(d, body, now) {
    const { ticket, webOrigin } = body;
    requireThat(Object.keys(body).length === 2 && validId(ticket) && validHostOrigin(webOrigin));
    const hash = digest(ticket);
    const entry = tickets.get(hash);
    requireThat(entry && entry.expires > now && entry.id === d.id && entry.account === d.account &&
      entry.webOrigin === webOrigin && host(d.account, d.id)?.webOrigin === webOrigin, 403);
    tickets.delete(hash);
    return { accountId: d.account };
  }

  function identify(id, account, now = Date.now()) {
    requireThat(validId(id) && validId(account));
    const device = find(id);
    requireThat(device?.expires > now, 410);
    requireThat(!device.account || device.account === account, 409);
    if (device.account) return;
    const active = statement("SELECT COUNT(*) AS n FROM devices WHERE account = ? AND (expires IS NULL OR expires > ?)").get(account, now).n;
    requireThat(active < maxDevices, 429);
    statement("UPDATE devices SET account = ? WHERE id = ?").run(account, id);
  }

  function checkWeb(id, account) {
    const row = find(id);
    requireThat(row && (!row.expires || row.expires > Date.now()), 410);
    requireThat(row.web && row.account === account, 403);
  }

  function device(auth, now = Date.now()) {
    const d = statement("SELECT * FROM devices WHERE auth = ?").get(auth);
    requireThat(d && (d.expires === null || d.expires > now), 401);
    requireThat(!d.account || allowedAccount === undefined || d.account === allowedAccount, 403);
    return d;
  }

  function webGrants(account) {
    return statement(`
      SELECT r.id AS source, r.host, r.service, h.publicKey FROM routes r
      JOIN devices h ON h.id=r.host JOIN devices d ON d.id=r.device
      JOIN devices m ON m.id=r.issuer
      WHERE h.account=? AND d.account=h.account AND m.account=h.account
        AND h.operator=1 AND h.approvedBy=m.id AND m.manager=1 AND d.web=1
        AND h.expires IS NULL AND d.expires IS NULL AND m.expires IS NULL
        AND r.pending=0 AND r.service IN ('host','tet') ORDER BY r.rowid
    `).all(account);
  }

  function hasWebGrant(source, account, hostId, service) {
    return !!statement(`
      SELECT 1 FROM routes r
      JOIN devices h ON h.id=r.host JOIN devices d ON d.id=r.device
      JOIN devices m ON m.id=r.issuer
      WHERE r.id=? AND r.host=? AND r.service=? AND r.pending=0 AND r.service IN ('host','tet')
        AND h.account=? AND d.account=h.account AND m.account=h.account
        AND h.operator=1 AND h.approvedBy=m.id AND m.manager=1 AND d.web=1
        AND h.expires IS NULL AND d.expires IS NULL AND m.expires IS NULL
        AND (? IS NULL OR h.account=?)
    `).get(source, hostId, service, account, allowedAccount ?? null, allowedAccount ?? null);
  }

  let worker = null, workerSeq = 0;
  const workerPending = new Map();
  const workerUrl = new URL("./snapshot-worker.mjs", import.meta.url);
  function runWorker(message, transfer) {
    if (!worker) {
      worker = new Worker(workerUrl, { workerData: { path } });
      worker.unref();
      worker.on("message", reply => {
        const job = workerPending.get(reply.id);
        if (!job) return;
        workerPending.delete(reply.id);
        if (reply.ok) job.resolve(reply);
        else job.reject(new Error(reply.message));
      });
      const failAll = error => {
        worker = null;
        for (const job of workerPending.values()) job.reject(error);
        workerPending.clear();
      };
      worker.on("error", failAll);
      worker.on("exit", code => { if (workerPending.size) failAll(new Error("Snapshot worker exited: " + code)); });
    }
    return new Promise((resolve, reject) => {
      const id = ++workerSeq;
      workerPending.set(id, { resolve, reject });
      worker.postMessage({ id, ...message }, transfer);
    });
  }

  async function writeSnapshot(account, revision, box, detach = false) {
    requireThat(Number.isSafeInteger(revision) && revision >= 0);
    if (box instanceof Uint8Array) requireThat(box.byteLength >= 30 && box.byteLength <= rawSnapshotLimit);
    else requireThat(validSnapshot(box));
    if (path === ":memory:") {
      const row = statement("UPDATE accounts SET revision=revision+1, box=? WHERE id=? AND revision=? RETURNING revision, epoch")
        .get(box, account, revision);
      requireThat(row, 409);
      return row;
    }
    const transfer = detach && box instanceof Uint8Array && box.byteOffset === 0 && box.byteLength === box.buffer.byteLength
      ? [box.buffer] : [];
    const { row } = await runWorker({ op: "write", account, revision, box }, transfer);
    requireThat(row, 409);
    return row;
  }

  async function readSnapshotAsync(account, revision) {
    requireThat(Number.isSafeInteger(revision) && revision >= 0);
    if (path === ":memory:") {
      return statement("SELECT revision,epoch,box FROM accounts WHERE id=? AND revision!=?").get(account, revision) ?? null;
    }
    const { snapshot } = await runWorker({ op: "read", account, revision });
    return snapshot;
  }

  function readSnapshot(account) {
    return statement("SELECT revision,epoch,box FROM accounts WHERE id=?").get(account);
  }

  function loadEndedSessions(now = Date.now()) {
    statement("DELETE FROM ended_sessions WHERE until <= ?").run(now);
    return statement("SELECT session, until FROM ended_sessions WHERE until > ?").all(now);
  }

  function endSession(session, until, now = Date.now()) {
    transaction(() => {
      statement("DELETE FROM ended_sessions WHERE until <= ?").run(now);
      statement("INSERT OR REPLACE INTO ended_sessions(session, until) VALUES (?, ?)").run(session, until);
    });
  }

  function pruneEndedSessions(now = Date.now()) {
    statement("DELETE FROM ended_sessions WHERE until <= ?").run(now);
  }

  function authorize(id, hash, withTet, webHost, nativeOnly = false) {
    if (nativeOnly && statement(`SELECT 1 FROM routes r JOIN devices d ON d.id=r.device
      WHERE r.id=? AND d.web=1`).get(id)) return;
    if (webHost && !statement(`SELECT 1 FROM routes t JOIN routes h ON h.device=t.device AND h.issuer=t.issuer
      JOIN devices d ON d.id=t.device WHERE t.id=? AND t.service='tet' AND h.id=? AND h.service='host'
      AND h.pending=0 AND d.web=1 AND d.expires IS NULL`).get(id, webHost)) return;
    if (withTet && !statement(`SELECT 1 FROM routes h JOIN routes t ON h.host=t.host AND h.device=t.device
      WHERE h.id=? AND h.service='host' AND t.id=? AND t.service='tet' AND t.pending=0`).get(id, withTet)) return;
    const row = statement(`SELECT r.hostAuth,r.deviceAuth FROM routes r JOIN devices h ON h.id=r.host
      WHERE r.id=? AND r.pending=0 AND (? IS NULL OR h.account=?)`).get(id, allowedAccount ?? null, allowedAccount ?? null);
    if (!hash) return !!row;
    if (row?.hostAuth === hash) return "host";
    if (row?.deviceAuth === hash) return "device";
  }

  function routes(d) {
    return statement(`
      SELECT r.id,r.host,r.device,r.service,r.issuer,r.pending, s.publicKey AS sender,
        CASE WHEN r.host=? THEN r.hostBox WHEN r.device=? THEN r.deviceBox END AS box
      FROM routes r JOIN devices h ON h.id=r.host LEFT JOIN devices s ON r.issuer=s.id
      WHERE h.account=? AND (? OR r.host=? OR r.device=?)
    `).all(d.id, d.id, d.account, d.manager, d.id, d.id).map(r => ({ ...r, pending: !!r.pending }));
  }

  function addRoute(d, r) {
    requireThat(d.manager && r && [r.id, r.host, r.device, r.hostAuth, r.deviceAuth].every(validId) &&
      r.host !== r.device && r.hostAuth !== r.deviceAuth && services.includes(r.service) &&
      encoded(r.hostBox, 80, 2048) && encoded(r.deviceBox, 80, 2048));
    const host = find(r.host), client = find(r.device);
    requireThat(host?.account === d.account && host.operator && !host.expires && host.approvedBy === d.id &&
      JSON.parse(host.services).includes(r.service) && client?.account === d.account && !client.expires, 403);
    if (r.service === "tools") {
      requireThat(client.operator && client.approvedBy === d.id && JSON.parse(client.services).includes("tet"), 403);
    } else requireThat(!client.operator, 403);
    const home = r.service === "tet" ? r.host : r.service === "tools" ? r.device : null;
    if (home) {
      requireThat(!statement(`SELECT 1 FROM routes r JOIN devices h ON h.id=r.host
        WHERE h.account=? AND r.pending=0 AND ((r.service='tet' AND r.host!=?) OR (r.service='tools' AND r.device!=?))`)
        .get(d.account, home, home), 409);
    }
    requireThat(statement(`INSERT OR IGNORE INTO routes(id,host,device,service,issuer,hostAuth,deviceAuth,hostBox,deviceBox)
      VALUES (?,?,?,?,?,?,?,?,?)`).run(r.id, r.host, r.device, r.service, d.id, r.hostAuth, r.deviceAuth,
        r.hostBox, r.deviceBox).changes, 409);
  }

  function status(d, now) {
    if (!d.account) return { status: "sign-in" };
    const current = state(d.account);
    if (d.expires) return current ? { status: "pending", recovery: !!recoveryOf(d.account) } : { status: "first" };
    const devices = roster(d.account, now)
      .filter(row => d.manager || row.id === d.id || (d.keyBox && row.sidebar) || (d.operator && row.id === d.approvedBy))
      .map(row => ({
        id: row.id, publicKey: row.publicKey, name: row.name, pending: !!row.expires,
        sidebar: !!row.sidebar, manager: !!row.manager, operator: !!row.operator, approvedBy: row.approvedBy,
        webOrigin: row.webOrigin, services: JSON.parse(row.services), web: !!row.web,
      }));
    const grants = statement(`
      SELECT g.id, g.box, s.publicKey AS sender FROM deliveries g
      JOIN devices s ON s.id = g.sender WHERE recipient = ? AND g.expires > ?
    `).all(d.id, now);
    const saved = recoveryOf(d.account);
    return { status: "connected", manager: !!d.manager, devices, grants, routes: routes(d), recovery: !!saved,
      ...(d.operator ? { accountId: d.account } : {}),
      ...(d.keyBox ? { ...current, key: { box: d.keyBox, sender: d.keySender } } : {}),
      ...(d.keyBox && saved ? { recoveryKey: saved.publicKey } : {}) };
  }

  function start(d, { box, key }) {
    requireThat(!d.web && d.services === "[]", 403);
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

  function approve(d, { id, key, epoch, grant, revision, box, trustOperator = false, manager = false, routes = [] }, now) {
    requireThat(typeof manager === "boolean" && Array.isArray(routes) && routes.length <= maxDevices * 3);
    // A server approved by a browser can deliver its own encrypted invitations
    // only to that browser. It never needs a sidebar key or management rights.
    const supplying = d.operator && !d.manager && d.approvedBy === id;
    requireThat(d.manager || supplying, 403);
    requireThat(validId(id) && id !== d.id && (grant || key || trustOperator === true || manager || routes.length));
    const other = find(id);
    requireThat(other?.account === d.account && (other.expires === null || other.expires > now), 404);
    if (supplying) {
      requireThat(other.manager && !other.expires && grant && !key && !trustOperator && !manager && !routes.length, 403);
    } else {
      requireThat(other.expires, 409);
      requireThat(trustOperator === !!other.operator && (!trustOperator || (!grant && !key && !manager)), 403);
      requireThat(!other.web || (!key && !grant && !manager), 403);
      requireThat(routes.every(r => r && (r.host === id || r.device === id)));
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
        statement("UPDATE devices SET expires=NULL, approvedBy=?,manager=? WHERE id=?").run(d.id, Number(manager), id);
      }
      for (const route of routes) addRoute(d, route);
      if (key) {
        statement("UPDATE accounts SET revision=revision+1, box=? WHERE id=?").run(box, d.account);
        statement("UPDATE devices SET keyBox=?, keySender=? WHERE id=?")
          .run(key, d.publicKey, id);
      }
    });
  }

  function remove(d, { id, revision, box, keys, recovery }, now) {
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
    // A rotation also wraps the new key to the recovery key. Removing the
    // device that created it deletes it through the foreign key instead.
    const saved = recoveryOf(d.account);
    const rewrap = victim.sidebar && saved && saved.device !== id;
    if (rewrap) requireThat(recovery?.id === digest(saved.publicKey) && validKeyBox(recovery.box), 409);
    transaction(() => {
      if (victim.sidebar) {
        for (const k of keys) {
          statement("UPDATE devices SET keyBox=?, keySender=? WHERE id=? AND account=?")
            .run(k.box, d.publicKey, k.id, d.account);
        }
        statement("UPDATE accounts SET revision=revision+1, epoch=epoch+1, box=? WHERE id=?")
          .run(box, d.account);
        if (rewrap) {
          statement("UPDATE recoveries SET keyBox=?, keySender=? WHERE account=?")
            .run(recovery.box, d.publicKey, d.account);
        }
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

  // An independent recovery key restores the sidebar and device management on
  // a new device after the trusted ones are lost. Signing in to the account
  // binds that device, and the key is the second condition. Connect keeps a
  // digest of the key's proof, a recovery public key, its private key sealed
  // with the recovery key and the sidebar key wrapped to it as to a reader.
  function replaceRecovery(d, { previous, proof, publicKey, privateKey, key, epoch, revision, box }) {
    requireThat(d.manager && d.keyBox, 403);
    requireThat(validId(proof) && deviceId(publicKey) && encoded(privateKey, 80, 8192) && validKeyBox(key) &&
      validSnapshot(box) && (previous === null || validId(previous)));
    const current = state(d.account);
    const saved = recoveryOf(d.account);
    requireThat(current.epoch === epoch && current.revision === revision &&
      (saved ? digest(saved.publicKey) : null) === previous, 409);
    transaction(() => {
      statement("UPDATE accounts SET revision=revision+1, box=? WHERE id=?").run(box, d.account);
      statement(`INSERT OR REPLACE INTO recoveries(account,device,proof,publicKey,box,keyBox,keySender)
        VALUES (?,?,?,?,?,?,?)`).run(d.account, d.id, digest(proof), publicKey, privateKey, key, d.publicKey);
    });
  }

  // Without a key, a correct proof returns the sealed material. With one, the
  // pending device joins as a manager and reader and the recovery key is spent.
  // Recovery restores no host session, invitation or operator.
  function recover(d, { proof, key, epoch, revision, box }, now) {
    requireThat(d.account && d.expires && !d.web && d.services === "[]", 403);
    requireThat(validId(proof));
    const saved = recoveryOf(d.account);
    requireThat(saved, 404);
    requireThat(saved.retry <= now, 429);
    if (digest(proof) !== saved.proof) {
      // Five wrong keys per account, then one attempt an hour.
      const failures = saved.failures + 1;
      statement("UPDATE recoveries SET failures=?, retry=? WHERE account=?")
        .run(failures, failures >= 5 ? now + 60 * 60 * 1000 : 0, d.account);
      throw new Rejected(403);
    }
    if (saved.failures) statement("UPDATE recoveries SET failures=0, retry=0 WHERE account=?").run(d.account);
    const current = statement("SELECT revision,epoch,box FROM accounts WHERE id=?").get(d.account);
    if (key === undefined) {
      return { ...current, box: boxToBase64Url(current.box), recovery: { publicKey: saved.publicKey, box: saved.box },
        key: { sender: saved.keySender, box: saved.keyBox } };
    }
    requireThat(validKeyBox(key) && validSnapshot(box));
    requireThat(current.epoch === epoch && current.revision === revision, 409);
    transaction(() => {
      statement("UPDATE accounts SET revision=revision+1, box=? WHERE id=?").run(box, d.account);
      statement("UPDATE devices SET expires=NULL, manager=1, keyBox=?, keySender=? WHERE id=?")
        .run(key, d.publicKey, d.id);
      statement("DELETE FROM recoveries WHERE account=?").run(d.account);
    });
  }

  function dispatch(d, action, body, now = Date.now()) {
    if (action === "status") return status(d, now);
    if (action === "cancel") {
      requireThat(d.expires, 409);
      statement("DELETE FROM devices WHERE id=?").run(d.id);
      return;
    }
    if (action === "start") return start(d, body);
    if (action === "recover") return recover(d, body, now);
    requireThat(!d.expires && d.account, 403);
    if (action === "recovery") return replaceRecovery(d, body);
    if (action === "redeem") return redeem(d, body, now);
    if (action === "approve") return approve(d, body, now);
    if (action === "remove") return remove(d, body, now);
    if (action === "grant") return addRoute(d, body);
    if (action === "revoke" || action === "retire") {
      requireThat(validId(body.id));
      const route = statement(`
        SELECT r.id,r.host,r.device,r.pending FROM routes r JOIN devices h ON h.id=r.host
        WHERE r.id=? AND h.account=? AND (? OR r.host=? OR r.device=?)
      `).get(body.id, d.account, d.manager, d.id, d.id);
      requireThat(route, 404);
      if (action === "retire") {
        requireThat(route.host === d.id && route.pending, 403);
        statement("DELETE FROM routes WHERE id=?").run(route.id);
      } else {
        requireThat(d.manager || route.host === d.id || route.device === d.id, 403);
        statement(`UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
          WHERE id=?`).run(route.id);
      }
      return;
    }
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
      return snapshot && { ...snapshot, box: boxToBase64Url(snapshot.box), key: { sender: d.keySender, box: d.keyBox } };
    }
    requireThat(validSnapshot(box));
    requireThat(statement(`UPDATE accounts SET revision=revision+1, box=?
      WHERE id=? AND revision=?`).run(box, d.account, revision).changes, 409);
  }

  function close() {
    if (worker) {
      const active = worker;
      worker = null;
      for (const job of workerPending.values()) job.reject(new Error("Store closed"));
      workerPending.clear();
      void active.terminate();
    }
    db.close();
  }

  return {
    link, identify, checkWeb, webGrants, hasWebGrant, hosts, open, device, dispatch, authorize,
    readSnapshot, readSnapshotAsync, writeSnapshot, loadEndedSessions, endSession, pruneEndedSessions, close,
  };
}

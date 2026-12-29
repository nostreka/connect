// SPDX-License-Identifier: MPL-2.0
// Offline rehearsal only. Authenticating both inputs and establishing freshness are external.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";

const controls = ["installation", "identities", "ended_sessions", "devices", "vaults",
  "routes", "person_consents", "sync_support", "sync_heads", "egress", "account_tiers", "account_updates", "stun_off", "push_tokens", "fleet_events", "fleets"];
const digest = value => createHash("sha256").update(value).digest("hex");

function check(db) {
  if (db.prepare("PRAGMA integrity_check").get().integrity_check !== "ok" ||
      db.prepare("PRAGMA foreign_key_check").get()) throw new Error("Invalid SQLite database");
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    .all().map(row => row.name).sort();
  if (tables.join() !== [...controls, "accounts", "sync_blocks", "sync_usage"].sort().join()) {
    throw new Error("Unsupported Connect schema");
  }
  if (!db.prepare(`SELECT 1 FROM sync_usage WHERE id=1 AND blocks=(SELECT count(*) FROM sync_blocks)
    AND bytes=(SELECT coalesce(sum(length(data)),0) FROM sync_blocks)
             +(SELECT coalesce(sum(octet_length(box)),0) FROM accounts)`).get()) throw new Error("Invalid sync totals");
}

function installation(db) {
  const { instance, salt } = db.prepare("SELECT instance,salt FROM installation WHERE id=1").get();
  const schema = db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name").all();
  return digest(JSON.stringify([instance, salt, schema]));
}

// Check the exact epoch, revision and ciphertext, including every live block in a stable order.
function payload(db) {
  db.function("sha256", value => value === null ? null : digest(value));
  const hash = createHash("sha256");
  for (const sql of ["SELECT id,revision,epoch,typeof(box),sha256(box) FROM accounts ORDER BY id",
    "SELECT account,id,sha256(data) FROM sync_blocks WHERE expires IS NULL AND writer IS NULL ORDER BY account,id"]) {
    for (const row of db.prepare(sql).iterate()) hash.update(JSON.stringify(row));
  }
  return hash.digest("hex");
}

export async function snapshot(source, path) {
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    writeFileSync(path, "", { flag: "wx", mode: 0o600 });
    await backup(db, path);
  } finally { db.close(); }
}

export function capture(source, path) {
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    db.exec("BEGIN");
    check(db);
    const accounts = db.prepare("SELECT id FROM accounts ORDER BY id").all().map(row => row.id);
    const rows = {};
    for (const table of controls) {
      const stmt = db.prepare(`SELECT * FROM ${table} ORDER BY rowid`);
      stmt.setReturnArrays(true);
      rows[table] = stmt.all();
    }
    const state = JSON.stringify({ installation: installation(db), accounts, payload: payload(db), rows });
    writeFileSync(path, state, { flag: "wx", mode: 0o600 });
    return digest(state);
  } finally { db.close(); }
}

function reconcile(path, state) {
  const db = new DatabaseSync(path);
  try {
    db.exec("PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE");
    check(db);
    if (installation(db) !== state.installation) throw new Error("Wrong installation or schema");
    for (const table of controls.toReversed()) db.exec(`DELETE FROM ${table}`);
    db.exec("CREATE TEMP TABLE keep(id TEXT PRIMARY KEY)");
    const keep = db.prepare("INSERT INTO keep VALUES(?)");
    for (const id of state.accounts) keep.run(id);
    db.exec(`DELETE FROM accounts WHERE id NOT IN (SELECT id FROM keep);
      DELETE FROM sync_blocks WHERE expires IS NOT NULL OR writer IS NOT NULL`);
    if (payload(db) !== state.payload) throw new Error("Snapshot cannot supply current sync data");
    for (const table of controls) {
      const rows = state.rows[table];
      if (!rows.length) continue;
      const insert = db.prepare(`INSERT INTO ${table} VALUES(${rows[0].map(() => "?").join(",")})`);
      for (const row of rows) insert.run(...row);
    }
    // Use the ordinary device retirement trigger so sleeping operators still receive revocations.
    db.exec("DELETE FROM devices WHERE expires IS NOT NULL OR temporaryUntil IS NOT NULL");
    db.exec(`UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
      WHERE temporaryUntil IS NOT NULL`);
    check(db);
    db.exec("COMMIT");
    if (db.prepare("PRAGMA wal_checkpoint(TRUNCATE)").get().busy) throw new Error("Checkpoint failed");
  } finally { db.close(); }
}

export async function restore(copy, record, expected, directory) {
  const state = readFileSync(record);
  if (digest(state) !== expected) throw new Error("Missing or mismatched independent state digest");
  mkdirSync(directory, { mode: 0o700 });
  const path = join(directory, "candidate.sqlite");
  try {
    await snapshot(copy, path);
    reconcile(path, JSON.parse(state));
    renameSync(path, join(directory, "connect.sqlite"));
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

if (import.meta.main) {
  const [action, ...args] = process.argv.slice(2);
  if (action === "snapshot" && args.length === 2) await snapshot(...args);
  else if (action === "capture" && args.length === 2) console.log(capture(...args));
  else if (action === "restore" && args.length === 4) await restore(...args);
  else throw new Error("Expected snapshot SOURCE COPY, capture CURRENT RECORD or restore COPY RECORD CURRENT_SHA256 NEW_DIR");
}

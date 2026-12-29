// SPDX-License-Identifier: MPL-2.0
use std::collections::HashSet;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    PublicKey,
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    elliptic_curve::sec1::ToSec1Point,
};
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};
use serde_json::{Map, Value, json};
use url::Url;

use crate::error::{Error, Result, ensure};
use crate::quota::Tier;
use crate::{digest, now, valid_id};

mod browser;
mod fleets;
mod people;
mod push;
mod updates;

pub use push::PushToken;

const SNAPSHOT_LIMIT: usize = 16 * 1024 * 1024;
const RAW_SNAPSHOT_LIMIT: usize = 12 * 1024 * 1024;
const MIN_RAW_SNAPSHOT: usize = 30;
const MAX_SAFE_INTEGER: i64 = (1_i64 << 53) - 1;
pub(crate) const SERVICES: &[&str] = &["host", "tet", "tools", "storage", "browser"];
const LINK_TTL_MS: i64 = 10 * 60 * 1000;
const TEMPORARY_TTL_MS: i64 = 30 * 60 * 1000;
const SESSION_IDLE_HOURS: i64 = 30 * 24;

fn session_cutoff(time: i64) -> i64 {
    let idle_ms = SESSION_IDLE_HOURS * 3_600_000;
    #[cfg(test)]
    let idle_ms = crate::option("CONNECT_TEST_SESSION_IDLE_MS")
        .map(|s| s.parse::<i64>().expect("invalid test session idle limit"))
        .unwrap_or(idle_ms);
    time - idle_ms
}

const PRAGMAS: &str = "
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 67108864;";

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0,
  epoch INTEGER NOT NULL DEFAULT 0, box TEXT
);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, auth TEXT UNIQUE NOT NULL, publicKey TEXT NOT NULL,
  expires INTEGER, account TEXT, manager INTEGER NOT NULL DEFAULT 0,
  operator INTEGER NOT NULL DEFAULT 0, services TEXT NOT NULL DEFAULT '[]',
  blocked INTEGER NOT NULL DEFAULT 0, temporaryUntil INTEGER,
  approvedBy TEXT, keyBox TEXT, keySender TEXT, sessionLastUsed INTEGER, build INTEGER,
  vaulted INTEGER NOT NULL DEFAULT 0, lastSeen INTEGER
);
CREATE INDEX IF NOT EXISTS membership ON devices(account);
CREATE INDEX IF NOT EXISTS pending ON devices(expires);
CREATE TABLE IF NOT EXISTS routes (
  id TEXT PRIMARY KEY, host TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  device TEXT NOT NULL, service TEXT NOT NULL, issuer TEXT NOT NULL,
  hostAuth TEXT, deviceAuth TEXT, hostBox TEXT, deviceBox TEXT,
  pending INTEGER NOT NULL DEFAULT 0, temporaryUntil INTEGER
);
DROP INDEX IF EXISTS unique_service;
CREATE UNIQUE INDEX IF NOT EXISTS unique_service_route ON routes(host,device,service)
  WHERE service!='guidance' AND (service!='browser' OR pending=0);
CREATE TRIGGER IF NOT EXISTS retire_routes AFTER DELETE ON devices BEGIN
  UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
    WHERE device=OLD.id OR issuer=OLD.id;
END;
CREATE TABLE IF NOT EXISTS person_consents (
  id TEXT PRIMARY KEY, home TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  peer TEXT NOT NULL, issuer TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  auth TEXT NOT NULL, box TEXT NOT NULL, UNIQUE(home,peer)
);
CREATE TRIGGER IF NOT EXISTS withdraw_person AFTER DELETE ON person_consents BEGIN
  DELETE FROM person_consents WHERE home=OLD.peer AND peer=OLD.home;
END;
DROP TABLE IF EXISTS deliveries;
DROP TABLE IF EXISTS recoveries;
CREATE TABLE IF NOT EXISTS vaults (
  account TEXT PRIMARY KEY REFERENCES accounts(id), box TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ended_sessions (
  session TEXT PRIMARY KEY, until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS account_updates (
  account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  holder TEXT, build INTEGER, failed TEXT NOT NULL DEFAULT '[]',
  CHECK ((holder IS NULL) = (build IS NULL))
);
CREATE TRIGGER IF NOT EXISTS free_update_slot AFTER DELETE ON devices BEGIN
  UPDATE account_updates SET holder=NULL, build=NULL WHERE account=OLD.account AND holder=OLD.id;
END;
CREATE TABLE IF NOT EXISTS stun_off (
  account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS push_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device TEXT UNIQUE NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token TEXT UNIQUE NOT NULL, production INTEGER NOT NULL, bundle TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  deviceId TEXT,
  actorId TEXT,
  createdAt INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fleet_events_account ON fleet_events(account, id);
CREATE TABLE IF NOT EXISTS fleets (
  id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  login TEXT NOT NULL, createdAt INTEGER NOT NULL,
  replacedAt INTEGER, restoreUntil INTEGER, joined INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS current_fleet ON fleets(login) WHERE replacedAt IS NULL;
CREATE INDEX IF NOT EXISTS routes_device ON routes(device);
CREATE INDEX IF NOT EXISTS routes_issuer ON routes(issuer);
CREATE INDEX IF NOT EXISTS ended_sessions_until ON ended_sessions(until);
";

const DEVICE_COLUMNS: &str = "id, auth, publicKey, expires, account, manager, operator, \
    approvedBy, keyBox, keySender, services, sessionLastUsed IS NOT NULL";

struct DeviceRow {
    id: String,
    auth: String,
    public_key: String,
    expires: Option<i64>,
    account: Option<String>,
    manager: i64,
    operator: i64,
    approved_by: Option<String>,
    key_box: Option<String>,
    key_sender: Option<String>,
    services: String,
    session: bool,
}

impl DeviceRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            auth: row.get(1)?,
            public_key: row.get(2)?,
            expires: row.get(3)?,
            account: row.get(4)?,
            manager: row.get(5)?,
            operator: row.get(6)?,
            approved_by: row.get(7)?,
            key_box: row.get(8)?,
            key_sender: row.get(9)?,
            services: row.get(10)?,
            session: row.get(11)?,
        })
    }

    fn into_json(self) -> Value {
        json!({
            "id": self.id,
            "auth": self.auth,
            "publicKey": self.public_key,
            "expires": self.expires,
            "account": self.account,
            "manager": self.manager,
            "operator": self.operator,
            "approvedBy": self.approved_by,
            "keyBox": self.key_box,
            "keySender": self.key_sender,
            "services": self.services,
            "session": self.session,
        })
    }
}

struct DeviceCtx<'a> {
    id: &'a str,
    public_key: &'a str,
    expires: Option<i64>,
    account: Option<&'a str>,
    manager: bool,
    operator: bool,
    approved_by: Option<&'a str>,
    key_box: Option<&'a str>,
    key_sender: Option<&'a str>,
    services: &'a str,
}

impl<'a> DeviceCtx<'a> {
    fn from_value(d: &'a Value) -> Result<Self> {
        let obj = d.as_object().ok_or(Error(401))?;
        Ok(Self {
            id: obj.get("id").and_then(Value::as_str).ok_or(Error(401))?,
            public_key: obj
                .get("publicKey")
                .and_then(Value::as_str)
                .ok_or(Error(401))?,
            expires: obj.get("expires").and_then(Value::as_i64),
            account: obj.get("account").and_then(Value::as_str),
            manager: flag_value(obj.get("manager")),
            operator: flag_value(obj.get("operator")),
            approved_by: obj.get("approvedBy").and_then(Value::as_str),
            key_box: obj.get("keyBox").and_then(Value::as_str),
            key_sender: obj.get("keySender").and_then(Value::as_str),
            services: obj.get("services").and_then(Value::as_str).unwrap_or("[]"),
        })
    }

    fn is_pending(&self) -> bool {
        self.expires.is_some_and(|e| e != 0)
    }
}

struct RosterRow {
    id: String,
    public_key: String,
    expires: Option<i64>,
    approved_by: Option<String>,
    manager: bool,
    operator: bool,
    blocked: bool,
    services: String,
    sidebar: bool,
    session_last_used: Option<i64>,
    build: Option<i64>,
    vaulted: bool,
    last_seen: Option<i64>,
    contact_only: bool,
    phone_key_biometry: Option<String>,
    phone_key_salt: Option<String>,
    fleet_box: Option<String>,
    fleet_sender: Option<String>,
}

struct RouteRef {
    id: String,
    host: String,
    device: String,
    pending: i64,
    service: String,
}

pub struct Store {
    pub db: Connection,
    allowed: Option<String>,
}

pub fn valid_origin(origin: &str) -> bool {
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if origin != parsed.origin().ascii_serialization() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    }
}

pub(crate) fn encoded(value: &str, min: usize, max: usize) -> bool {
    let bytes = value.as_bytes();
    let len = bytes.len();
    if len < min || len > max {
        return false;
    }
    let rem = len & 3;
    if rem == 1 {
        return false;
    }
    if rem == 2 && !matches!(bytes[len - 1], b'A' | b'Q' | b'g' | b'w') {
        return false;
    }
    if rem == 3
        && !matches!(
            bytes[len - 1],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
    {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_key_box(value: &str) -> bool {
    encoded(value, 80, 512)
}

fn valid_snapshot(value: &str) -> bool {
    encoded(value, 40, SNAPSHOT_LIMIT)
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerBlock {
    pub instance: String,
    pub owner: String,
    pub target: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
    pub signature: String,
}

fn parse_public_key(public_key: &str) -> Result<PublicKey> {
    ensure(encoded(public_key, 87, 87), 400)?;
    let bytes = URL_SAFE_NO_PAD.decode(public_key).map_err(|_| Error(400))?;
    ensure(bytes.len() == 65 && bytes[0] == 4, 400)?;
    let key = PublicKey::from_sec1_bytes(&bytes).map_err(|_| Error(400))?;
    ensure(key.to_sec1_point(false).as_bytes() == bytes.as_slice(), 400)?;
    Ok(key)
}

pub fn device_id(public_key: &str) -> Result<String> {
    parse_public_key(public_key)?;
    Ok(digest(public_key))
}

pub fn verify_owner_block(body: &Value) -> Result<OwnerBlock> {
    let req: OwnerBlock = serde_json::from_value(body.clone())?;
    ensure(
        valid_id(&req.instance) && valid_id(&req.owner) && valid_id(&req.target),
        400,
    )?;
    parse_public_key(&req.public_key)?;
    ensure(ct_eq(&digest(&req.public_key), &req.owner), 400)?;
    verify(
        &req.public_key,
        &[
            "nostreka/owner-block/1",
            &req.instance,
            &req.owner,
            &req.target,
        ],
        &req.signature,
    )?;
    Ok(req)
}

fn verify(public_key: &str, fields: &[&str], signature: &str) -> Result<()> {
    let key = parse_public_key(public_key)?;
    ensure(encoded(signature, 86, 86), 400)?;
    let bytes = URL_SAFE_NO_PAD.decode(signature).map_err(|_| Error(400))?;
    let signature = Signature::from_slice(&bytes).map_err(|_| Error(400))?;
    VerifyingKey::from(&key)
        .verify(&serde_json::to_vec(fields)?, &signature)
        .map_err(|_| Error(401))
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn flag_value(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
        Some(Value::Bool(b)) => *b,
        _ => false,
    }
}

fn opt_bool(obj: &Map<String, Value>, key: &str, default: bool) -> Result<bool> {
    match obj.get(key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(Error(400)),
    }
}

fn json_safe_nonneg_i64(value: Option<&Value>) -> Option<i64> {
    let v = value?.as_i64()?;
    (0..=MAX_SAFE_INTEGER).contains(&v).then_some(v)
}

fn box_to_base64url(value: ValueRef<'_>) -> Result<String> {
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Error(500)),
        ValueRef::Blob(bytes) => Ok(URL_SAFE_NO_PAD.encode(bytes)),
        _ => Err(Error(500)),
    }
}

fn box_to_bytes(value: ValueRef<'_>) -> Result<Vec<u8>> {
    match value {
        ValueRef::Blob(bytes) => Ok(bytes.to_vec()),
        ValueRef::Text(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| Error(500))?;
            URL_SAFE_NO_PAD.decode(text).map_err(|_| Error(500))
        }
        _ => Err(Error(500)),
    }
}

fn checkpoint(db: &Connection) -> Result<()> {
    let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    ensure(busy == 0, 503)
}

// The caller holds connect.lock. Never initialize or migrate the operator's target.
pub fn delete_account(path: &Path, origin: &str, external: &str) -> Result<()> {
    let mut db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let salt: String =
        db.query_row("SELECT salt FROM installation WHERE id=1", [], |r| r.get(0))?;
    ensure(origin == salt, 409)?;
    db.execute_batch(PRAGMAS)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account: String = tx.query_row(
        "SELECT coalesce((SELECT account FROM identities WHERE external=?1),?1)",
        [external],
        |r| r.get(0),
    )?;
    let mut identities = tx.prepare(
        "SELECT external FROM identities WHERE account=?1 UNION SELECT ?1 UNION SELECT ?2",
    )?;
    let until = now() + crate::clerk::DENY_MS;
    for id in identities.query_map(params![account, external], |r| r.get::<_, String>(0))? {
        tx.execute(
            "INSERT OR REPLACE INTO ended_sessions(session,until) VALUES(?,?)",
            params![crate::clerk::closed_account(&id?), until],
        )?;
    }
    drop(identities);
    tx.execute("DELETE FROM identities WHERE account=?", [&account])?;
    tx.execute("DELETE FROM egress WHERE account=?", [&account])?;
    tx.execute("DELETE FROM account_tiers WHERE account=?", [&account])?;
    let fleets = tx
        .prepare("SELECT id FROM fleets WHERE login=?1 UNION SELECT ?1")?
        .query_map([&account], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut erased = 0;
    for fleet in fleets {
        erased += fleets::erase(&tx, &fleet)?;
    }
    ensure(erased > 0, 404)?;
    tx.commit()?;
    checkpoint(&db)
}

impl Store {
    #[cfg(test)]
    pub fn open(path: &Path, allowed: Option<String>) -> Result<Self> {
        Self::open_with(path, allowed, |_, _| Ok(())).map(|(store, ())| store)
    }

    pub fn reader(path: &Path, allowed: Option<String>) -> Result<Self> {
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=1000;")?;
        Ok(Self { db, allowed })
    }

    // Retire old access and install the new schema in a single transaction.
    pub fn open_with<T>(
        path: &Path,
        allowed: Option<String>,
        install: impl FnOnce(&Connection, bool) -> Result<T>,
    ) -> Result<(Self, T)> {
        let mut connection = Connection::open(path)?;
        connection.set_prepared_statement_cache_capacity(64);
        connection.execute_batch(PRAGMAS)?;
        let db = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let legacy = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='accounts')
            AND NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='ended_sessions')",
            [],
            |row| row.get(0),
        )?;
        // Older databases enforce one grant per service and pair. Guidance
        // scopes are private and each needs its own revocable route.
        let old_routes: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_index_list('routes') WHERE origin='u')",
            [],
            |row| row.get(0),
        )?;
        if old_routes {
            db.execute_batch(
                "DROP TRIGGER IF EXISTS retire_routes;
                DROP INDEX IF EXISTS routes_device;
                DROP INDEX IF EXISTS routes_issuer;
                ALTER TABLE routes RENAME TO previous_routes;",
            )?;
        }
        db.execute_batch(SCHEMA_SQL)?;
        if old_routes {
            db.execute_batch("INSERT INTO routes(id,host,device,service,issuer,hostAuth,deviceAuth,hostBox,deviceBox,pending)
                SELECT id,host,device,service,issuer,hostAuth,deviceAuth,hostBox,deviceBox,pending FROM previous_routes;
                DROP TABLE previous_routes;")?;
        }
        let fields = {
            let mut stmt = db.prepare("PRAGMA table_info(devices)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut names = HashSet::new();
            for row in rows {
                names.insert(row?);
            }
            names
        };
        if !fields.contains("contactOnly") {
            db.execute_batch(
                "ALTER TABLE devices ADD COLUMN contactOnly INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        if !fields.contains("services") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN services TEXT NOT NULL DEFAULT '[]'")?;
        }
        // The column marks the one-time cutover. Leave revocation tombstones
        // for sleeping operators, but no old service secrets.
        if !fields.contains("blocked") {
            db.execute_batch("
                ALTER TABLE devices ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;
                UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL;
                DELETE FROM devices WHERE expires IS NOT NULL;
            ")?;
        }
        if !fields.contains("temporaryUntil") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN temporaryUntil INTEGER")?;
        }
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('routes') WHERE name='temporaryUntil')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            db.execute_batch("ALTER TABLE routes ADD COLUMN temporaryUntil INTEGER")?;
        }
        // A withdrawal outlives its recipient. Keep the envelope version on
        // the route so an older peer never sees a row it cannot parse. One
        // unknown Browser row makes it reject its whole directory.
        for column in ["sessionManage", "browserSession"] {
            if !db.column_exists(None, "routes", column)? {
                db.execute_batch(&format!(
                    "ALTER TABLE routes ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0"
                ))?;
            }
        }
        for table in ["vaults", "routes"] {
            if !db.column_exists(None, table, "browserGeneration")? {
                db.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN browserGeneration INTEGER NOT NULL DEFAULT 0"
                ))?;
            }
        }
        if !db.column_exists(None, "vaults", "rekeyed")? {
            db.execute_batch("ALTER TABLE vaults ADD COLUMN rekeyed INTEGER NOT NULL DEFAULT 0")?;
        }
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS temporary ON devices(temporaryUntil)
            WHERE temporaryUntil IS NOT NULL;
            CREATE INDEX IF NOT EXISTS temporary_routes ON routes(temporaryUntil)
            WHERE temporaryUntil IS NOT NULL AND pending=0",
        )?;
        let time = now();
        if !fields.contains("sessionLastUsed") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN sessionLastUsed INTEGER")?;
            // Only a temporary approval identifies an old tab. An installed
            // client can also have no routes, or only pending withdrawals.
            db.execute(
                "DELETE FROM devices WHERE temporaryUntil IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM routes WHERE device=devices.id AND pending=0
                    AND (temporaryUntil IS NULL OR temporaryUntil>?)
                )",
                [time],
            )?;
        }
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS sessions ON devices(sessionLastUsed)
             WHERE sessionLastUsed IS NOT NULL",
        )?;
        db.execute(
            "DELETE FROM devices WHERE temporaryUntil<=? OR sessionLastUsed<=?",
            params![time, session_cutoff(time)],
        )?;
        if !fields.contains("build") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN build INTEGER")?;
        }
        if !fields.contains("vaulted") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN vaulted INTEGER NOT NULL DEFAULT 0")?;
        }
        if !fields.contains("lastSeen") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN lastSeen INTEGER")?;
        }
        for column in [
            "phoneKeyBiometry",
            "phoneKeySalt",
            "fleetBox",
            "fleetSender",
            "signIn",
        ] {
            if !fields.contains(column) {
                db.execute_batch(&format!("ALTER TABLE devices ADD COLUMN {column} TEXT"))?;
            }
        }
        if fields.contains("web") {
            db.execute_batch(
                "DELETE FROM devices WHERE web!=0; ALTER TABLE devices DROP COLUMN web;",
            )?;
        }
        if fields.contains("webOrigin") {
            db.execute_batch("ALTER TABLE devices DROP COLUMN webOrigin;")?;
        }
        if fields.contains("name") {
            db.execute_batch("ALTER TABLE devices DROP COLUMN name;")?;
        }
        // A blocked reader still knows the current key. Only a removal with
        // a fresh epoch may publish new sidebar data until rotation finishes.
        db.execute_batch(
            "
            CREATE TRIGGER IF NOT EXISTS require_rotation BEFORE UPDATE OF box ON accounts
            WHEN NEW.epoch=OLD.epoch AND EXISTS (
                SELECT 1 FROM devices WHERE account=OLD.id AND blocked=1 AND keyBox IS NOT NULL
            ) BEGIN
                SELECT RAISE(ABORT, 'sidebar rotation required');
            END;
        ",
        )?;
        let setup = install(&db, legacy)?;
        db.commit()?;
        // Do not leave old pages containing names, origins or credentials in the WAL.
        checkpoint(&connection)?;
        Ok((
            Self {
                db: connection,
                allowed,
            },
            setup,
        ))
    }

    fn check_allowed(&self, account: &str) -> Result<()> {
        if let Some(ref allowed) = self.allowed {
            ensure(*allowed == self.login(account)?, 403)?;
        }
        Ok(())
    }

    fn run_tx<T>(&mut self, in_tx: bool, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if in_tx {
            self.db.execute_batch("SAVEPOINT connect_store_op")?;
            match f(self) {
                Ok(value) => {
                    self.db
                        .execute_batch("RELEASE SAVEPOINT connect_store_op")?;
                    Ok(value)
                }
                Err(error) => {
                    let _ = self.db.execute_batch(
                        "ROLLBACK TO SAVEPOINT connect_store_op; RELEASE SAVEPOINT connect_store_op",
                    );
                    Err(error)
                }
            }
        } else {
            self.db.execute_batch("BEGIN IMMEDIATE")?;
            match f(self) {
                Ok(value) => {
                    if let Err(error) = self.db.execute_batch("COMMIT") {
                        let _ = self.db.execute_batch("ROLLBACK");
                        return Err(error.into());
                    }
                    Ok(value)
                }
                Err(error) => {
                    let _ = self.db.execute_batch("ROLLBACK");
                    Err(error)
                }
            }
        }
    }

    // General grants and enrollment always exclude temporary recipients.
    fn find(&self, id: &str) -> Result<Option<DeviceRow>> {
        let mut stmt = self.db.prepare_cached(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices WHERE id = ?1 AND blocked=0 AND temporaryUntil IS NULL
             AND (sessionLastUsed IS NULL OR sessionLastUsed>?2)"
        ))?;
        Ok(stmt
            .query_row(params![id, session_cutoff(now())], DeviceRow::from_row)
            .optional()?)
    }

    fn state(&self, account: &str) -> Result<Option<(i64, i64)>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT revision, epoch FROM accounts WHERE id = ?1")?;
        Ok(stmt
            .query_row([account], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?)
    }

    fn roster(&self, account: &str, now_ms: i64) -> Result<Vec<RosterRow>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT id, publicKey, expires, approvedBy, manager, operator, blocked, \
             services, keyBox IS NOT NULL AS sidebar, sessionLastUsed, build, vaulted, lastSeen, contactOnly, \
             phoneKeyBiometry, phoneKeySalt, fleetBox, fleetSender \
             FROM devices WHERE account = ?1 AND (expires IS NULL OR expires > ?2) ORDER BY rowid",
        )?;
        let rows = stmt.query_map(params![account, now_ms], |row| {
            Ok(RosterRow {
                id: row.get(0)?,
                public_key: row.get(1)?,
                expires: row.get(2)?,
                approved_by: row.get(3)?,
                manager: row.get(4)?,
                operator: row.get(5)?,
                blocked: row.get(6)?,
                services: row.get(7)?,
                sidebar: row.get(8)?,
                session_last_used: row.get(9)?,
                build: row.get(10)?,
                vaulted: row.get(11)?,
                last_seen: row.get(12)?,
                contact_only: row.get(13)?,
                phone_key_biometry: row.get(14)?,
                phone_key_salt: row.get(15)?,
                fleet_box: row.get(16)?,
                fleet_sender: row.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn device(&self, auth: &str) -> Result<Value> {
        self.device_at(auth, now())
    }

    fn device_at(&self, auth: &str, now_ms: i64) -> Result<Value> {
        let mut stmt = self.db.prepare_cached(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices WHERE auth = ?1 AND blocked=0 \
             AND (temporaryUntil IS NULL OR temporaryUntil>?2)
             AND (sessionLastUsed IS NULL OR sessionLastUsed>?3)"
        ))?;
        let row = stmt
            .query_row(
                params![auth, now_ms, session_cutoff(now_ms)],
                DeviceRow::from_row,
            )
            .optional()?
            .ok_or(Error(401))?;
        ensure(row.expires.is_none_or(|e| e > now_ms), 401)?;
        if let Some(ref account) = row.account {
            self.check_allowed(account)?;
        }
        Ok(row.into_json())
    }

    pub fn link(&mut self, auth: &str, body: &Value) -> Result<Value> {
        self.link_at(auth, body, now())
    }

    fn link_at(&mut self, auth: &str, body: &Value, now_ms: i64) -> Result<Value> {
        let obj = body.as_object().ok_or(Error(400))?;
        let operator = opt_bool(obj, "operator", false)?;
        ensure(
            !opt_bool(obj, "web", false)?
                && !obj.contains_key("webOrigin")
                && !obj.contains_key("temporary")
                && !obj.contains_key("session"),
            400,
        )?;
        let offered: Vec<&str> = match obj.get("services") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                ensure(
                    items.len() <= SERVICES.len() && (items.is_empty() || operator),
                    400,
                )?;
                let mut seen = HashSet::with_capacity(items.len());
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    let s = item.as_str().ok_or(Error(400))?;
                    ensure(SERVICES.contains(&s) && seen.insert(s), 400)?;
                    list.push(s);
                }
                ensure(!seen.contains("browser") || list.len() == 1, 400)?;
                list
            }
            Some(_) => return Err(Error(400)),
        };
        let published = serde_json::to_string(&offered)?;
        let public_key = obj
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let id = device_id(public_key)?;
        if let Some(name) = obj.get("name") {
            let prefix = name.as_str().ok_or(Error(400))?;
            ensure(prefix.len() >= 8 && id.starts_with(prefix), 400)?;
        }

        let in_tx = !self.db.is_autocommit();
        self.run_tx(in_tx, |this| {
            this.db
                .prepare_cached("DELETE FROM devices WHERE expires <= ?1")?
                .execute([now_ms])?;
            if let Some(prev) = this.find(&id)? {
                ensure(
                    ct_eq(&prev.auth, auth)
                        && prev.expires.is_some_and(|e| e != 0)
                        && (prev.operator != 0) == operator
                        && prev.services == published,
                    409,
                )?;
                return Ok(json!({ "id": id, "expires": prev.expires }));
            }
            let pending_count: i64 = this
                .db
                .prepare_cached("SELECT COUNT(*) FROM devices WHERE expires IS NOT NULL")?
                .query_row([], |row| row.get(0))?;
            ensure(pending_count < 1000, 429)?;
            let expires = now_ms + LINK_TTL_MS;
            let changes = this
                .db
                .prepare_cached(
                    "INSERT OR IGNORE INTO devices(id,auth,publicKey,expires,operator,services) \
                     VALUES (?1,?2,?3,?4,?5,?6)",
                )?
                .execute(params![
                    &id, auth, public_key, expires, operator, &published
                ])?;
            ensure(changes > 0, 409)?;
            Ok(json!({ "id": id, "expires": expires }))
        })
    }

    pub fn identify(&mut self, id: &str, account: &str, max_devices: i64) -> Result<()> {
        self.identify_at(id, account, max_devices, now())
    }

    fn identify_at(
        &mut self,
        id: &str,
        account: &str,
        max_devices: i64,
        now_ms: i64,
    ) -> Result<()> {
        ensure(valid_id(id) && valid_id(account), 400)?;
        self.check_allowed(account)?;
        let in_tx = !self.db.is_autocommit();
        self.run_tx(in_tx, |this| {
            let device = this.find(id)?.ok_or(Error(410))?;
            ensure(device.expires.is_some_and(|e| e > now_ms), 410)?;
            if let Some(ref existing) = device.account {
                ensure(existing == account, 409)?;
                return Ok(());
            }
            let active: i64 = this
                .db
                .prepare_cached(
                    "SELECT COUNT(*) FROM devices WHERE account = ?1 AND vaulted=0
                     AND (expires IS NULL OR expires > ?2)",
                )?
                .query_row(params![account, now_ms], |row| row.get(0))?;
            ensure(active < max_devices, 429)?;
            this.db
                .prepare_cached("UPDATE devices SET account = ?1 WHERE id = ?2")?
                .execute(params![account, id])?;
            Ok(())
        })
    }

    // Without the passphrase nobody can read the names. The kind and the last
    // use still let a person recognize a device to block.
    pub fn fleet(&self, login: &str, online: impl Fn(&str, &str) -> bool) -> Result<Value> {
        let current = self.current_fleet(login)?;
        let mut stmt = self.db.prepare_cached(
            "SELECT id, blocked, account, operator, services, sessionLastUsed, lastSeen FROM devices
             WHERE account IN (SELECT id FROM fleets WHERE login=?1 UNION SELECT ?1)
             AND vaulted=0 AND (expires IS NULL OR expires>?2)
             AND (temporaryUntil IS NULL OR temporaryUntil>?2) ORDER BY rowid",
        )?;
        let devices = stmt
            .query_map(params![login, now()], |r| {
                let id: String = r.get(0)?;
                let blocked: bool = r.get(1)?;
                let account: String = r.get(2)?;
                let services: String = r.get(4)?;
                let session: Option<i64> = r.get(5)?;
                let kind = if r.get::<_, bool>(3)? {
                    match services.as_str() {
                        r#"["browser"]"# => "browser-host",
                        r#"["storage"]"# => "storage",
                        _ => "host",
                    }
                } else if session.is_some() {
                    "session"
                } else {
                    "browser"
                };
                let mut row = json!({"id": id, "blocked": blocked, "kind": kind,
                    "online": !blocked && online(&account, &id)});
                if let Some(used) = session.or(r.get(6)?) {
                    row["lastUsed"] = json!(used);
                }
                if account != current {
                    row["old"] = json!(true);
                }
                Ok(row)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"devices": devices}))
    }

    pub fn device_fleet(&self, login: &str, id: &str) -> Result<String> {
        let account: Option<String> = self
            .db
            .prepare_cached("SELECT account FROM devices WHERE id=?")?
            .query_row([id], |r| r.get(0))
            .optional()?
            .flatten();
        let account = account.ok_or(Error(404))?;
        ensure(self.login(&account)? == login, 404)?;
        Ok(account)
    }

    // A request queued after the cutoff cannot revive a session between sweeps.
    pub fn record_use(&self, device: &str) -> Result<()> {
        let time = now();
        let cutoff = session_cutoff(time);
        // Write at most once per hour, scaled with the idle period in tests.
        let hour_ms = (time - cutoff) / SESSION_IDLE_HOURS;
        self.db
            .prepare_cached(
                "UPDATE devices SET sessionLastUsed=?1 WHERE id=?2
                 AND sessionLastUsed>?3 AND sessionLastUsed<=?1-?4",
            )?
            .execute(params![time, device, cutoff, hour_ms])?;
        Ok(())
    }

    // An installed browser has no idle limit. Its last contact, written at most
    // once per hour, only helps people tell their browsers apart.
    pub fn record_contact(&self, device: &str) -> Result<()> {
        self.db
            .prepare_cached(
                "UPDATE devices SET lastSeen=?1 WHERE id=?2 AND operator=0 AND vaulted=0
                 AND expires IS NULL AND temporaryUntil IS NULL AND sessionLastUsed IS NULL
                 AND (lastSeen IS NULL OR lastSeen<=?1-3600000)",
            )?
            .execute(params![now(), device])?;
        Ok(())
    }

    pub fn expire_access(&self, time: i64) -> Result<HashSet<String>> {
        let mut stmt = self.db.prepare_cached(
            "DELETE FROM devices WHERE temporaryUntil<=? OR sessionLastUsed<=? RETURNING account",
        )?;
        let mut accounts: HashSet<String> = stmt
            .query_map(params![time, session_cutoff(time)], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        // A tab's editing key is ephemeral, even on a remembered browser.
        let mut edits = self.db.prepare_cached(
            "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
             WHERE temporaryUntil<=? AND pending=0
             RETURNING (SELECT account FROM devices WHERE id=host)",
        )?;
        for account in edits.query_map([time], |row| row.get(0))? {
            accounts.insert(account?);
        }
        Ok(accounts)
    }

    pub fn owner_block_account(&self, owner: &str, public_key: &str) -> Result<String> {
        let now_ms = now();
        let row = self
            .db
            .prepare_cached(
                "SELECT account, publicKey, manager, vaulted FROM devices \
                 WHERE id = ?1 AND blocked = 0 AND expires IS NULL AND temporaryUntil IS NULL \
                 AND (sessionLastUsed IS NULL OR sessionLastUsed > ?2)",
            )?
            .query_row(params![owner, session_cutoff(now_ms)], |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .optional()?;
        let (account, stored_key, manager, vaulted) = row.ok_or(Error(401))?;
        ensure(ct_eq(&stored_key, public_key), 401)?;
        let account = account.ok_or(Error(403))?;
        self.check_allowed(&account)?;
        ensure(manager != 0 && vaulted != 0, 403)?;
        Ok(account)
    }

    // Called on the writer inside the same transaction that stops forwarding.
    pub fn block(&self, account: &str, id: &str) -> Result<()> {
        let count = self.db.execute(
            "UPDATE devices SET blocked=1, manager=0, expires=NULL, temporaryUntil=NULL
             WHERE account=? AND id=? AND vaulted=0 AND (expires IS NULL OR expires>?)",
            params![account, id, now()],
        )?;
        ensure(count == 1, 404)?;
        self.fence_browser_removal(account, id)?;
        self.db.execute(
            "UPDATE account_updates SET holder=NULL, build=NULL WHERE account=? AND holder=?",
            [account, id],
        )?;
        self.db.execute(
            "DELETE FROM person_consents WHERE home=?1 OR issuer=?1",
            [id],
        )?;
        self.db
            .execute("DELETE FROM push_tokens WHERE device=?", [id])?;
        self.db.execute(
            "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
             WHERE host=?1 OR device=?1 OR issuer=?1",
            [id],
        )?;
        Ok(())
    }

    pub fn vault(&self, d: &Value, body: &Value) -> Result<Value> {
        let account = d["account"].as_str().ok_or(Error(403))?;
        // Agents run on hosts. A copy there could be used to guess the passphrase offline.
        ensure(d["operator"] == 0, 403)?;
        let fields = body.as_object().ok_or(Error(400))?;
        if let Some(fleet) = fields.get("fleet") {
            ensure(fields.len() == 1, 400)?;
            return self.old_vault(account, fleet.as_str().ok_or(Error(400))?);
        }
        if fields.is_empty() {
            let sealed = self
                .db
                .query_row("SELECT box FROM vaults WHERE account=?", [account], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            return Ok(json!({"box": sealed}));
        }
        ensure(d["expires"].is_null() && d["manager"] == 1, 403)?;
        let sealed = body["box"].as_str().ok_or(Error(400))?;
        ensure(encoded(sealed, 40, 64 * 1024), 400)?;
        // Legacy writers can only update vaults that have never enabled Browser.
        let generation = match fields.get("generation") {
            None => 0,
            Some(n) => n
                .as_i64()
                .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                .ok_or(Error(400))?,
        };
        let rekey = match fields.get("rekey") {
            None => false,
            Some(value) => {
                ensure(value == true, 400)?;
                true
            }
        };
        let actor_id = match fields.get("actorId") {
            None => None,
            Some(value) => {
                ensure(rekey, 400)?;
                let actor = value.as_str().filter(|s| valid_id(s)).ok_or(Error(400))?;
                Some(self.verified_actor(account, actor)?)
            }
        };
        let count = fields.len()
            - usize::from(fields.contains_key("generation"))
            - usize::from(rekey)
            - usize::from(actor_id.is_some());
        if let Some(previous) = fields.get("previous") {
            let hash = previous.as_str().ok_or(Error(400))?;
            ensure(count == 2, 400)?;
            self.replace_vault(account, hash, Some(sealed), generation, generation, rekey)?;
            // A computer changes it after the current one was typed there. The
            // others ask for the new one anyway. Only a phone can skip that.
            if let Some(actor) = &actor_id {
                self.record_fleet_event(account, "passphrase-changed", None, Some(actor), now())?;
            }
        } else {
            ensure(count == 1 && !rekey, 400)?;
            ensure(generation == 0, 409)?;
            self.db.execute(
                "INSERT INTO vaults(account,box) VALUES(?,?)",
                [account, sealed],
            )?;
        }
        Ok(Value::Null)
    }

    fn vault_salt_prefix(&self, account: &str) -> Result<Option<String>> {
        let Some(sealed) = self
            .db
            .prepare_cached("SELECT box FROM vaults WHERE account=?")?
            .query_row([account], |r| r.get::<_, String>(0))
            .optional()?
        else {
            return Ok(None);
        };
        let bytes = URL_SAFE_NO_PAD.decode(&sealed).map_err(|_| Error(500))?;
        if bytes.len() < 32 {
            return Ok(None);
        }
        Ok(Some(URL_SAFE_NO_PAD.encode(&bytes[..32])))
    }

    fn verified_actor(&self, account: &str, actor_id: &str) -> Result<String> {
        let ok = self
            .db
            .prepare_cached(
                "SELECT 1 FROM devices WHERE id=?1 AND account=?2 AND operator=0 AND blocked=0 AND expires IS NULL",
            )?
            .query_row(params![actor_id, account], |_| Ok(()))
            .optional()?
            .is_some();
        ensure(ok, 403)?;
        Ok(actor_id.to_owned())
    }

    fn record_fleet_event(
        &self,
        account: &str,
        kind: &str,
        device_id: Option<&str>,
        actor_id: Option<&str>,
        now_ms: i64,
    ) -> Result<()> {
        self.db
            .prepare_cached(
                "INSERT INTO fleet_events(account,kind,deviceId,actorId,createdAt) VALUES(?1,?2,?3,?4,?5)",
            )?
            .execute(params![account, kind, device_id, actor_id, now_ms])?;
        self.db
            .prepare_cached(
                "DELETE FROM fleet_events WHERE account=?1 AND id NOT IN (
                    SELECT id FROM fleet_events WHERE account=?1 ORDER BY id DESC LIMIT 20
                )",
            )?
            .execute([account])?;
        Ok(())
    }

    pub fn set_phone_key(&self, d: &Value, body: &Value) -> Result<bool> {
        let ctx = DeviceCtx::from_value(d)?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure(!ctx.operator && !ctx.is_pending(), 403)?;
        let obj = body.as_object().ok_or(Error(400))?;
        if obj.get("enabled") == Some(&Value::Bool(false)) {
            ensure(obj.len() == 1, 400)?;
            let changed = self
                .db
                .prepare_cached(
                    "UPDATE devices SET phoneKeyBiometry=NULL, phoneKeySalt=NULL \
                     WHERE id=?1 AND (phoneKeyBiometry IS NOT NULL OR phoneKeySalt IS NOT NULL)",
                )?
                .execute([ctx.id])?;
            return Ok(changed > 0);
        }
        let biometry = obj
            .get("biometry")
            .and_then(Value::as_str)
            .filter(|b| matches!(*b, "face-id" | "biometric"))
            .ok_or(Error(400))?;
        let salt = obj
            .get("salt")
            .and_then(Value::as_str)
            .filter(|s| valid_id(s))
            .ok_or(Error(400))?;
        ensure(obj.len() == 2, 400)?;
        let current_salt = self.vault_salt_prefix(account)?.ok_or(Error(409))?;
        ensure(ct_eq(salt, &current_salt), 409)?;
        let changed = self
            .db
            .prepare_cached(
                "UPDATE devices SET phoneKeyBiometry=?1, phoneKeySalt=?2 \
                 WHERE id=?3 AND (phoneKeyBiometry IS NOT ?1 OR phoneKeySalt IS NOT ?2)",
            )?
            .execute(params![biometry, salt, ctx.id])?;
        Ok(changed > 0)
    }

    pub fn clear_fleet_box(&self, d: &Value) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(!ctx.operator && !ctx.is_pending(), 403)?;
        self.db
            .prepare_cached("UPDATE devices SET fleetBox=NULL, fleetSender=NULL WHERE id=?1")?
            .execute([ctx.id])?;
        Ok(())
    }

    pub fn authorize(
        &self,
        id: &str,
        hash: Option<&str>,
        with_tet: Option<&str>,
    ) -> Result<Option<&'static str>> {
        if let Some(wt) = with_tet {
            let ok = self
                .db
                .prepare_cached(
                    "SELECT 1 FROM routes h JOIN routes t ON h.host=t.host AND h.device=t.device \
                     WHERE h.id=?1 AND h.service='host' AND t.id=?2 AND t.service='tet' AND t.pending=0",
                )?
                .query_row(params![id, wt], |_| Ok(()))
                .optional()?
                .is_some();
            if !ok {
                return Ok(None);
            }
        }
        let time = now();
        let row: Option<(Option<String>, Option<String>)> = self
            .db
            .prepare_cached(
                "SELECT r.hostAuth, r.deviceAuth FROM routes r JOIN devices h ON h.id=r.host \
                 JOIN devices d ON d.id=r.device \
                 WHERE r.id=?1 AND r.pending=0 AND (?2 IS NULL OR h.account=?2 OR h.account IN (SELECT id FROM fleets WHERE login=?2)) \
                 AND (r.service!='manage' OR h.contactOnly=0) \
                 AND (d.temporaryUntil IS NULL OR d.temporaryUntil>?3) \
                 AND (d.sessionLastUsed IS NULL OR d.sessionLastUsed>?4) \
                 AND (r.temporaryUntil IS NULL OR r.temporaryUntil>?3)",
            )?
            .query_row(
                params![id, self.allowed.as_deref(), time, session_cutoff(time)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((host_auth, device_auth)) = row else {
            return Ok(None);
        };
        let Some(h) = hash else {
            return Ok(Some("valid"));
        };
        if host_auth.as_deref().is_some_and(|a| ct_eq(a, h)) {
            return Ok(Some("host"));
        }
        if device_auth.as_deref().is_some_and(|a| ct_eq(a, h)) {
            return Ok(Some("device"));
        }
        Ok(None)
    }

    pub fn end_session(&mut self, session: &str, until: i64) -> Result<()> {
        self.end_session_at(session, until, now())
    }

    fn end_session_at(&mut self, session: &str, until: i64, now_ms: i64) -> Result<()> {
        let in_tx = !self.db.is_autocommit();
        self.run_tx(in_tx, |this| {
            this.db
                .prepare_cached("DELETE FROM ended_sessions WHERE until <= ?1")?
                .execute([now_ms])?;
            this.db
                .prepare_cached(
                    "INSERT OR REPLACE INTO ended_sessions(session, until) VALUES (?1, ?2)",
                )?
                .execute(params![session, until])?;
            Ok(())
        })
    }

    pub fn ended(&self, session: &str) -> Result<bool> {
        self.ended_at(session, now())
    }

    fn ended_at(&self, session: &str, now_ms: i64) -> Result<bool> {
        let exists = self
            .db
            .prepare_cached("SELECT 1 FROM ended_sessions WHERE session = ?1 AND until > ?2")?
            .query_row(params![session, now_ms], |_| Ok(()))
            .optional()?
            .is_some();
        Ok(exists)
    }

    pub fn write_binary(&mut self, d: &Value, revision: i64, bytes: &[u8]) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(!ctx.is_pending() && ctx.key_box.is_some(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure((0..=MAX_SAFE_INTEGER).contains(&revision), 400)?;
        ensure(
            bytes.len() >= MIN_RAW_SNAPSHOT && bytes.len() <= RAW_SNAPSHOT_LIMIT,
            400,
        )?;
        let changes = self
            .db
            .prepare_cached(
                "UPDATE accounts SET revision=revision+1, box=?1 WHERE id=?2 AND revision=?3",
            )?
            .execute(params![bytes, account, revision])?;
        ensure(changes == 1, 409)?;
        Ok(())
    }

    pub fn read_binary(&self, d: &Value, revision: i64) -> Result<Option<(i64, i64, Vec<u8>)>> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(!ctx.is_pending() && ctx.key_box.is_some(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure((0..=MAX_SAFE_INTEGER).contains(&revision), 400)?;
        let mut stmt = self.db.prepare_cached(
            "SELECT revision, epoch, box FROM accounts WHERE id=?1 AND revision!=?2",
        )?;
        let row = stmt
            .query_row(params![account, revision], |row| {
                let rev: i64 = row.get(0)?;
                let epoch: i64 = row.get(1)?;
                let raw = box_to_bytes(row.get_ref(2)?);
                Ok((rev, epoch, raw))
            })
            .optional()?;
        match row {
            None => Ok(None),
            Some((rev, epoch, raw)) => Ok(Some((rev, epoch, raw?))),
        }
    }

    pub fn stun_off(&self, account: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM stun_off WHERE account=?1")?
            .exists([account])?)
    }

    // The choice covers every device on the account, so only a manager makes it.
    pub fn set_stun(&self, d: &Value, body: &Value) -> Result<bool> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(ctx.manager && !ctx.is_pending(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure(body.as_object().is_some_and(|b| b.len() == 1), 400)?;
        let sql = if body["enabled"].as_bool().ok_or(Error(400))? {
            "DELETE FROM stun_off WHERE account=?1"
        } else {
            "INSERT OR IGNORE INTO stun_off VALUES(?1)"
        };
        Ok(self.db.execute(sql, [account])? != 0)
    }

    pub fn dispatch(&mut self, d: &Value, action: &str, body: &Value, tier: Tier) -> Result<Value> {
        let in_tx = !self.db.is_autocommit();
        self.dispatch_inner(d, action, body, tier, now(), in_tx)
    }

    pub fn dispatch_in_transaction(
        &mut self,
        d: &Value,
        action: &str,
        body: &Value,
        tier: Tier,
    ) -> Result<Value> {
        self.dispatch_inner(d, action, body, tier, now(), true)
    }

    fn dispatch_inner(
        &mut self,
        d: &Value,
        action: &str,
        body: &Value,
        tier: Tier,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<Value> {
        let ctx = DeviceCtx::from_value(d)?;
        match action {
            "status" => return self.status(&ctx, body, now_ms),
            "cancel" => {
                ensure(ctx.is_pending(), 409)?;
                self.db
                    .prepare_cached("DELETE FROM devices WHERE id=?1")?
                    .execute([ctx.id])?;
                return Ok(Value::Null);
            }
            "start" => {
                self.start(&ctx, body, in_tx)?;
                return Ok(Value::Null);
            }
            _ => {}
        }

        ensure(!ctx.is_pending(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;

        match action {
            "approve" => {
                self.approve(&ctx, account, body, tier, now_ms, in_tx)?;
                Ok(Value::Null)
            }
            "remove" => {
                self.remove(&ctx, account, body, now_ms, in_tx)?;
                Ok(Value::Null)
            }
            "adopt" => {
                self.adopt(&ctx, account, body, tier, now_ms, in_tx)?;
                Ok(Value::Null)
            }
            "contactonly" => {
                // A former dedicated Tet can only narrow its own pairing, permanently.
                ensure(
                    ctx.operator && serde_json::from_str::<Value>(ctx.services)? == json!(["tet"]),
                    403,
                )?;
                self.db
                    .execute("UPDATE devices SET contactOnly=1 WHERE id=?1", [ctx.id])?;
                Ok(Value::Null)
            }
            "person" => self.consent(&ctx, account, body, tier.devices),
            "browser" => self.run_tx(in_tx, |this| this.browser(&ctx, account, body, tier)),
            "grant" => {
                self.run_tx(in_tx, |this| {
                    // A desktop upgrades its sealed host grant in one step, without losing access.
                    // A withdrawn grant still waits for its host.
                    if body["service"] == "host" {
                        this.db
                            .prepare_cached(
                                "DELETE FROM routes WHERE host=?1 AND device=?2 AND service='host' \
                                 AND issuer=?3 AND pending=0",
                            )?
                            .execute(params![
                                body["host"].as_str(),
                                body["device"].as_str(),
                                ctx.id
                            ])?;
                    }
                    this.add_route_inner(&ctx, account, body, tier.guidance_routes, None)
                })?;
                Ok(Value::Null)
            }
            "revoke" | "retire" => {
                let obj = body.as_object().ok_or(Error(400))?;
                let route_id = obj.get("id").and_then(Value::as_str).ok_or(Error(400))?;
                ensure(valid_id(route_id), 400)?;
                if action == "revoke" && body["service"] == "person" {
                    return self.withdraw(&ctx, account, route_id);
                }
                self.run_tx(in_tx, |this| {
                    let route = this
                        .db
                        .prepare_cached(
                            "SELECT r.id, r.host, r.device, r.pending, r.service FROM routes r \
                             JOIN devices h ON h.id=r.host \
                             WHERE r.id=?1 AND h.account=?2 AND (?3 OR r.host=?4 OR r.device=?4)",
                        )?
                        .query_row(
                            params![route_id, account, i64::from(ctx.manager), ctx.id],
                            |row| {
                                Ok(RouteRef {
                                    id: row.get(0)?,
                                    host: row.get(1)?,
                                    device: row.get(2)?,
                                    pending: row.get(3)?,
                                    service: row.get(4)?,
                                })
                            },
                        )
                        .optional()?
                        .ok_or(Error(404))?;
                    if action == "retire" {
                        ensure(route.host == ctx.id && route.pending != 0, 403)?;
                        this.db
                            .prepare_cached("DELETE FROM routes WHERE id=?1")?
                            .execute([&route.id])?;
                    } else {
                        ensure(
                            route.service != "browser"
                                && (ctx.manager || route.host == ctx.id || route.device == ctx.id),
                            403,
                        )?;
                        this.db
                            .prepare_cached(
                                "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, \
                                 hostBox=NULL, deviceBox=NULL WHERE id=?1 OR (
                                   service='guidance' AND host=?2 AND device=?3 AND EXISTS (
                                     SELECT 1 FROM routes t JOIN devices d ON d.id=t.device
                                     WHERE t.id=?1 AND t.service='tet' AND
                                       (d.temporaryUntil IS NOT NULL OR routes.temporaryUntil IS NOT NULL)
                                   ))",
                            )?
                            .execute(params![&route.id, &route.host, &route.device])?;
                    }
                    Ok(())
                })?;
                Ok(Value::Null)
            }
            "read" | "write" => {
                let key_box = ctx.key_box.ok_or(Error(403))?;
                let obj = body.as_object().ok_or(Error(400))?;
                let revision = json_safe_nonneg_i64(obj.get("revision")).ok_or(Error(400))?;
                if action == "read" {
                    let row = self
                        .db
                        .prepare_cached(
                            "SELECT revision, epoch, box FROM accounts WHERE id=?1 AND revision!=?2",
                        )?
                        .query_row(params![account, revision], |row| {
                            let rev: i64 = row.get(0)?;
                            let epoch: i64 = row.get(1)?;
                            let b64 = box_to_base64url(row.get_ref(2)?);
                            Ok((rev, epoch, b64))
                        })
                        .optional()?;
                    let Some((rev, epoch, b64)) = row else {
                        return Ok(Value::Null);
                    };
                    return Ok(json!({
                        "revision": rev,
                        "epoch": epoch,
                        "box": b64?,
                        "key": {
                            "sender": ctx.key_sender,
                            "box": key_box,
                        }
                    }));
                }
                let box_str = obj.get("box").and_then(Value::as_str).ok_or(Error(400))?;
                ensure(valid_snapshot(box_str), 400)?;
                let changes = self
                    .db
                    .prepare_cached(
                        "UPDATE accounts SET revision=revision+1, box=?1 WHERE id=?2 AND revision=?3",
                    )?
                    .execute(params![box_str, account, revision])?;
                ensure(changes > 0, 409)?;
                Ok(Value::Null)
            }
            _ => Err(Error(404)),
        }
    }

    fn routes(
        &self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        overview: bool,
        session_manage: bool,
        browser_sessions: bool,
    ) -> Result<Vec<Value>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT r.id, r.host, r.device, r.service, r.issuer, r.pending, s.publicKey AS sender, \
               CASE WHEN r.host=?1 THEN r.hostBox WHEN r.device=?1 THEN r.deviceBox END AS box, \
               r.browserGeneration, r.hostBox, r.deviceBox, r.sessionManage \
             FROM routes r JOIN devices h ON h.id=r.host LEFT JOIN devices s ON r.issuer=s.id \
             WHERE h.account=?2 AND (?3 OR r.host=?1 OR r.device=?1) AND (?4 OR r.sessionManage=0) \
               AND (?5 OR r.browserSession=0)",
        )?;
        let args = params![ctx.id, account, overview, session_manage, browser_sessions];
        let rows = stmt.query_map(args, |row| {
            let mut route = json!({
                "id": row.get::<_, String>(0)?,
                "host": row.get::<_, String>(1)?,
                "device": row.get::<_, String>(2)?,
                "service": row.get::<_, String>(3)?,
                "issuer": row.get::<_, String>(4)?,
                "pending": row.get::<_, i64>(5)? != 0,
                "sender": row.get::<_, Option<String>>(6)?,
                "box": row.get::<_, Option<String>>(7)?,
            });
            if row.get::<_, bool>(11)? {
                route["sessionManage"] = json!(1);
            }
            if route["service"] == "browser" {
                route["generation"] = json!(row.get::<_, i64>(8)?);
                if ctx.manager && route["pending"] == false {
                    // The manager reseals a changed assignment without rotating the channel keys.
                    route["hostBox"] = json!(row.get::<_, String>(9)?);
                    route["deviceBox"] = json!(row.get::<_, String>(10)?);
                }
            }
            Ok(route)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn status(&self, ctx: &DeviceCtx<'_>, body: &Value, now_ms: i64) -> Result<Value> {
        let Some(account) = ctx.account else {
            return Ok(json!({ "status": "sign-in" }));
        };
        let current = self.state(account)?;
        if ctx.is_pending() {
            let mut map = Map::new();
            let status = if current.is_some() {
                "pending"
            } else {
                "first"
            };
            map.insert("status".into(), json!(status));
            self.describe_fleets(ctx, account, &mut map, now_ms)?;
            return Ok(Value::Object(map));
        }

        // An installed computer can look at the whole account. It still gets only
        // its own sealed grants and cannot change anyone's access.
        let installed = !ctx.operator && self.find(ctx.id)?.is_some_and(|d| !d.session);
        let overview = ctx.manager || (body["overview"] == true && installed);
        let mut routes = self.routes(
            ctx,
            account,
            overview,
            body["sessionManage"] == 1,
            body["browserSessions"] == 1,
        )?;
        let mut devices = Vec::new();
        let mut contact_only = Vec::new();
        let mut sync_available = false;
        let mut owner_vaulted = false;
        let mut self_fleet_box: Option<(String, String)> = None;
        let vault_salt = if !ctx.operator {
            self.vault_salt_prefix(account)?
        } else {
            None
        };
        let roster = self.roster(account, now_ms)?;
        let mut map = Map::new();
        self.describe_fleets(ctx, account, &mut map, now_ms)?;
        if overview || ctx.operator {
            map.insert(
                "updates".into(),
                self.updates(ctx, account, &roster, overview)?,
            );
        }
        if ctx.manager || ctx.operator {
            map.insert("people".into(), self.people(ctx, account)?);
        }
        for row in roster {
            if ctx.approved_by == Some(&row.id) && row.manager && row.sidebar && !row.blocked {
                sync_available = true;
            }
            if !ctx.operator
                && ctx.approved_by == Some(&row.id)
                && row.manager
                && row.vaulted
                && !row.blocked
            {
                owner_vaulted = true;
            }
            let visible = overview
                || row.id == ctx.id
                || (ctx.key_box.is_some() && row.sidebar)
                || (ctx.operator
                    && (ctx.approved_by == Some(row.id.as_str())
                        || (row.blocked
                            && routes
                                .iter()
                                .any(|r| r["device"] == row.id || r["host"] == row.id))));
            if row.contact_only && (visible || routes.iter().any(|r| r["host"] == row.id)) {
                contact_only.push(row.id.clone());
            }
            if row.id == ctx.id
                && let (Some(fb), Some(fs)) = (&row.fleet_box, &row.fleet_sender)
            {
                self_fleet_box = Some((fb.clone(), fs.clone()));
            }
            if !visible {
                continue;
            }
            let services: Value = serde_json::from_str(&row.services)?;
            let mut device = json!({
                "id": row.id,
                "publicKey": row.public_key,
                "name": row.id.get(..12).ok_or(Error(500))?,
                "pending": row.expires.is_some(),
                "sidebar": row.sidebar,
                "manager": row.manager,
                "operator": row.operator,
                "approvedBy": row.approved_by,
                "blocked": row.blocked,
                "services": services,
            });
            if row.vaulted {
                device["vaulted"] = json!(true);
            }
            if !row.blocked
                && !row.operator
                && row.expires.is_none()
                && let (Some(bio), Some(salt), Some(current_salt)) =
                    (&row.phone_key_biometry, &row.phone_key_salt, &vault_salt)
                && ct_eq(salt, current_salt)
            {
                device["phoneKey"] = json!(bio);
            }
            if let Some(last_used) = row.session_last_used {
                device["session"] = json!(true);
                device["lastUsed"] = json!(last_used);
            } else if let Some(last_seen) = row.last_seen {
                device["lastUsed"] = json!(last_seen);
            }
            devices.push(device);
        }

        // Old sessions require every pinned device envelope to resume. Keep their
        // inert management pin offline. No operator can receive or use it.
        routes.retain_mut(|r| {
            if r["service"] != "manage"
                || !contact_only.iter().any(|id| r["host"] == *id)
                || r["pending"] == true
            {
                return true;
            }
            if ctx.operator || body["contactOnly"] == 1 {
                return false;
            }
            r["contactOnly"] = json!(true);
            true
        });
        map.insert("contactOnly".into(), json!(contact_only));
        map.insert("status".into(), json!("connected"));
        map.insert("manager".into(), json!(ctx.manager));
        map.insert("devices".into(), Value::Array(devices));
        map.insert("routes".into(), Value::Array(routes));
        if sync_available && installed && ctx.key_box.is_none() {
            map.insert("syncAvailable".into(), json!(true));
        }
        if owner_vaulted {
            map.insert("ownerVaulted".into(), json!(true));
        }
        if !ctx.operator
            && let Some(sealed) = self
                .db
                .prepare_cached("SELECT box FROM vaults WHERE account=?")?
                .query_row([account], |r| r.get::<_, String>(0))
                .optional()?
        {
            map.insert("vaultHash".into(), json!(digest(&sealed)));
        }
        if let Some((fb, fs)) = self_fleet_box {
            map.insert("fleetBox".into(), json!({ "box": fb, "sender": fs }));
        }
        if !ctx.operator {
            let cutoff = now_ms - 30 * 86_400_000;
            let mut stmt = self.db.prepare_cached(
                // A device learns only what happened after it joined.
                "SELECT id, kind, deviceId, actorId, createdAt FROM fleet_events \
                 WHERE account=?1 AND createdAt>?2 \
                   AND id>COALESCE((SELECT MAX(id) FROM fleet_events WHERE account=?1 AND deviceId=?3), 0) \
                   AND (deviceId IS NULL OR deviceId!=?3) \
                   AND (actorId IS NULL OR actorId!=?3) \
                 ORDER BY id ASC",
            )?;
            let events: Vec<Value> = stmt
                .query_map(params![account, cutoff, ctx.id], |row| {
                    Ok(json!({
                        "id": row.get::<_, i64>(0)?,
                        "kind": row.get::<_, String>(1)?,
                        "deviceId": row.get::<_, Option<String>>(2)?,
                        "actorId": row.get::<_, Option<String>>(3)?,
                        "at": row.get::<_, i64>(4)?,
                    }))
                })?
                .collect::<rusqlite::Result<_>>()?;
            if !events.is_empty() {
                map.insert("fleetEvents".into(), Value::Array(events));
            }
        }
        if ctx.operator {
            map.insert("accountId".into(), json!(self.login(account)?));
        }
        if let Some(key_box) = ctx.key_box {
            if let Some((revision, epoch)) = current {
                map.insert("revision".into(), json!(revision));
                map.insert("epoch".into(), json!(epoch));
            }
            map.insert(
                "key".into(),
                json!({ "box": key_box, "sender": ctx.key_sender }),
            );
        }
        Ok(Value::Object(map))
    }

    fn start(&mut self, ctx: &DeviceCtx<'_>, body: &Value, in_tx: bool) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        ensure(ctx.services == "[]", 403)?;
        let box_val = obj.get("box");
        let key_val = obj.get("key");
        let sidebar = box_val.is_some() || key_val.is_some();
        let account = ctx.account.ok_or(Error(403))?;
        let fresh = opt_bool(obj, "fresh", false)?;
        ensure(!fresh || (ctx.is_pending() && !sidebar), 400)?;
        ensure(
            ctx.is_pending() || (sidebar && ctx.manager && ctx.key_box.is_none()),
            403,
        )?;
        let (box_str, key_str) = if sidebar {
            let b = box_val.and_then(Value::as_str).ok_or(Error(400))?;
            let k = key_val.and_then(Value::as_str).ok_or(Error(400))?;
            ensure(valid_snapshot(b) && valid_key_box(k), 400)?;
            (Some(b), Some(k))
        } else {
            (None, None)
        };

        self.run_tx(in_tx, |this| {
            if fresh {
                this.start_fresh(ctx.id, account, now())?;
            } else if ctx.is_pending() {
                let changes = this
                    .db
                    .prepare_cached("INSERT OR IGNORE INTO accounts(id) VALUES (?1)")?
                    .execute([account])?;
                ensure(changes > 0, 409)?;
            }
            if let Some(b) = box_str {
                let changes = this
                    .db
                    .prepare_cached(
                        "UPDATE accounts SET revision=1, epoch=1, box=?1 WHERE id=?2 AND epoch=0",
                    )?
                    .execute(params![b, account])?;
                ensure(changes > 0, 409)?;
            }
            this.db
                .prepare_cached(
                    "UPDATE devices SET manager=1, expires=NULL, keyBox=?1, keySender=?2 WHERE id=?3",
                )?
                .execute(params![
                    key_str,
                    if sidebar { Some(ctx.public_key) } else { None },
                    ctx.id,
                ])?;
            Ok(())
        })
    }

    fn require_home(&self, account: &str, home_id: &str) -> Result<()> {
        let conflict = self
                .db
                .prepare_cached(
                    "SELECT 1 FROM routes r JOIN devices h ON h.id=r.host \
                     WHERE h.account=?1 AND r.pending=0 \
                       AND ((r.service IN ('tet','guidance') AND r.host!=?2) OR (r.service='tools' AND r.device!=?2))
                     UNION ALL SELECT 1 FROM person_consents p JOIN devices h ON h.id=p.home
                     WHERE h.account=?1 AND p.home!=?2",
                )?
                .query_row(params![account, home_id], |_| Ok(()))
                .optional()?
                .is_some();
        ensure(!conflict, 409)
    }

    fn add_route_inner(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        r: &Value,
        max_guidance_routes: i64,
        browser_generation: Option<i64>,
    ) -> Result<()> {
        let ro = r.as_object().ok_or(Error(400))?;
        ensure(
            ctx.manager
                && !ro.contains_key("grant")
                && !ro.contains_key("temporary")
                && !ro.contains_key("web")
                && !ro.contains_key("webOrigin"),
            400,
        )?;
        let id = ro.get("id").and_then(Value::as_str).ok_or(Error(400))?;
        let host_id = ro.get("host").and_then(Value::as_str).ok_or(Error(400))?;
        let device_id_str = ro.get("device").and_then(Value::as_str).ok_or(Error(400))?;
        let host_auth = ro
            .get("hostAuth")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let device_auth = ro
            .get("deviceAuth")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let service = ro
            .get("service")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let host_box = ro
            .get("hostBox")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let device_box = ro
            .get("deviceBox")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let guidance = service == "guidance";
        let manage = service == "manage";
        let session_manage = ro.contains_key("sessionManage");
        ensure(!session_manage || (manage && r["sessionManage"] == 1), 400)?;
        let peer = service == "peer";
        ensure((service == "browser") == browser_generation.is_some(), 403)?;
        if browser_generation.is_some() {
            // Only the eight ordinary route fields. Assignments stay sealed.
            ensure(ro.len() == 8, 400)?;
        }
        let limit = if guidance { 8192 } else { 2048 };
        ensure(
            valid_id(id)
                && valid_id(host_id)
                && valid_id(device_id_str)
                && valid_id(host_auth)
                && valid_id(device_auth)
                && host_id != device_id_str
                && host_auth != device_auth
                && (guidance || manage || peer || SERVICES.contains(&service))
                && encoded(host_box, 80, limit)
                && encoded(device_box, 80, limit),
            400,
        )?;

        let host = self.find(host_id)?.ok_or(Error(403))?;
        // A tab can add a Space only under its original, still live Tet route.
        let client = if let Some(parent) = ro.get("tetRouteId") {
            let parent = parent.as_str().ok_or(Error(400))?;
            ensure(guidance && valid_id(parent), 400)?;
            self.db
                .prepare_cached(&format!(
                    "SELECT {DEVICE_COLUMNS} FROM devices WHERE id=?1 AND blocked=0
                     AND (temporaryUntil IS NULL OR temporaryUntil>?2) AND approvedBy=?3
                     AND operator=0 AND manager=0 AND keyBox IS NULL AND EXISTS (
                       SELECT 1 FROM routes WHERE id=?4 AND host=?5 AND device=?1
                       AND issuer=?3 AND service='tet' AND pending=0
                     )"
                ))?
                .query_row(
                    params![device_id_str, now(), ctx.id, parent, host_id],
                    DeviceRow::from_row,
                )
                .optional()?
        } else {
            self.find(device_id_str)?
        }
        .ok_or(Error(403))?;
        let host_services: Vec<String> = serde_json::from_str(&host.services)?;
        let host_offers = if guidance {
            host_services.iter().any(|s| s == "tet")
        } else if peer {
            host_services.iter().any(|s| s == "host") && !host.session
        } else if manage {
            host_services.iter().any(|s| s == "host" || s == "tet")
        } else {
            host_services.iter().any(|s| s == service)
        };
        ensure(
            host.account.as_deref() == Some(account)
                && host.operator != 0
                && host.expires.is_none()
                && host.approved_by.as_deref() == Some(ctx.id)
                && host_offers
                && client.account.as_deref() == Some(account)
                && client.expires.is_none(),
            403,
        )?;
        if guidance {
            ensure(!ro.contains_key("guidance"), 400)?;
            ensure(!client.session || ro.contains_key("tetRouteId"), 403)?;
            let count: i64 = self.db.query_row(
                "SELECT COUNT(*) FROM routes r JOIN devices h ON h.id=r.host
                 WHERE h.account=? AND r.service='guidance'",
                [account],
                |r| r.get(0),
            )?;
            ensure(count < max_guidance_routes, 429)?;
            if client.operator != 0 {
                let offers: Vec<String> = serde_json::from_str(&client.services)?;
                ensure(
                    client.approved_by.as_deref() == Some(ctx.id)
                        && offers.iter().any(|s| s == "tools"),
                    403,
                )?;
            }
        } else if manage {
            ensure(
                client.operator == 0 && client.session == session_manage,
                403,
            )?;
            let approved = client.approved_by.as_deref() == Some(ctx.id);
            if session_manage {
                ensure(
                    approved && client.manager == 0 && client.key_box.is_none(),
                    403,
                )?;
            } else {
                ensure(client.id == ctx.id || client.manager != 0 || approved, 403)?;
            }
        } else if service == "browser" {
            if client.session {
                ensure(
                    client.operator == 0
                        && client.manager == 0
                        && client.key_box.is_none()
                        && client.approved_by.as_deref() == Some(ctx.id),
                    403,
                )?;
            } else if client.operator != 0 {
                let offers: Vec<String> = serde_json::from_str(&client.services)?;
                ensure(
                    client.approved_by.as_deref() == Some(ctx.id)
                        && offers.iter().any(|s| s == "host"),
                    403,
                )?;
            } else {
                ensure(
                    client.manager != 0 || client.approved_by.as_deref() == Some(ctx.id),
                    403,
                )?;
            }
        } else if peer {
            let offers: Vec<String> = serde_json::from_str(&client.services)?;
            ensure(
                client.operator != 0
                    && !client.session
                    && client.approved_by.as_deref() == Some(ctx.id)
                    && offers.iter().any(|s| s == "host"),
                403,
            )?;
        } else if service == "tools" {
            let client_services: Vec<String> = serde_json::from_str(&client.services)?;
            ensure(
                client.operator != 0
                    && client.approved_by.as_deref() == Some(ctx.id)
                    && client_services.iter().any(|s| s == "tet"),
                403,
            )?;
        } else if service == "storage" {
            if client.operator != 0 {
                let client_services: Vec<String> = serde_json::from_str(&client.services)?;
                ensure(
                    client.approved_by.as_deref() == Some(ctx.id)
                        && client_services
                            .iter()
                            .any(|s| matches!(s.as_str(), "tet" | "host" | "tools")),
                    403,
                )?;
            }
        } else {
            ensure(client.operator == 0, 403)?;
        }

        let home = match service {
            "tet" | "guidance" => Some(host_id),
            "tools" => Some(device_id_str),
            _ => None,
        };
        if let Some(home_id) = home {
            self.require_home(account, home_id)?;
        }

        let changes = self
            .db
            .prepare_cached(
                "INSERT OR IGNORE INTO routes(id,host,device,service,issuer,hostAuth,deviceAuth,hostBox,deviceBox,temporaryUntil,browserGeneration,sessionManage,browserSession)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                 ON CONFLICT(id) DO UPDATE SET hostBox=?8, deviceBox=?9, browserGeneration=?11
                 WHERE service='browser' AND service=?4 AND host=?2 AND device=?3 AND issuer=?5
                   AND hostAuth=?6 AND deviceAuth=?7 AND pending=0 AND browserGeneration<?11",
            )?
            .execute(params![
                id,
                host_id,
                device_id_str,
                service,
                ctx.id,
                host_auth,
                device_auth,
                host_box,
                device_box,
                ro.contains_key("tetRouteId").then(|| now() + TEMPORARY_TTL_MS),
                browser_generation.unwrap_or(0),
                session_manage,
                service == "browser" && client.session,
            ])?;
        ensure(changes > 0, 409)?;
        Ok(())
    }

    fn approve(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        tier: Tier,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        ensure(ctx.manager && !obj.contains_key("grant"), 403)?;
        let id = obj.get("id").and_then(Value::as_str).ok_or(Error(400))?;
        let trust_operator = opt_bool(obj, "trustOperator", false)?;
        let has_key = obj.contains_key("key");
        let manager = opt_bool(obj, "manager", false)?;
        let temporary = opt_bool(obj, "temporary", false)?;
        let session = opt_bool(obj, "session", false)?;
        let fleet_box = match obj.get("fleetBox") {
            None => None,
            Some(value) => {
                let s = value
                    .as_str()
                    .filter(|s| encoded(s, 40, 64 * 1024))
                    .ok_or(Error(400))?;
                Some(s)
            }
        };
        let actor_id = match obj.get("actorId") {
            None => None,
            Some(value) => {
                let actor = value.as_str().filter(|s| valid_id(s)).ok_or(Error(400))?;
                Some(self.verified_actor(account, actor)?)
            }
        };
        let routes: &[Value] = match obj.get("routes") {
            None => &[],
            Some(Value::Array(items)) => {
                ensure(
                    items.len() <= (tier.devices as usize).saturating_mul(SERVICES.len()),
                    400,
                )?;
                items.as_slice()
            }
            Some(_) => return Err(Error(400)),
        };

        if temporary || session {
            ensure(
                !manager
                    && !trust_operator
                    && !has_key
                    && (!temporary || (!session && !routes.is_empty()))
                    && routes.iter().all(|r| {
                        matches!(r["service"].as_str(), Some("tet" | "host" | "storage"))
                            || (session && r["service"] == "manage" && r["sessionManage"] == 1)
                    }),
                403,
            )?;
        }
        ensure(
            valid_id(id)
                && id != ctx.id
                && (has_key
                    || trust_operator
                    || manager
                    || session
                    || fleet_box.is_some()
                    || !routes.is_empty())
                && routes.iter().all(|r| r["host"] == id || r["device"] == id),
            400,
        )?;

        self.run_tx(in_tx, |this| {
            let other = this.find(id)?.ok_or(Error(404))?;
            ensure(
                other.account.as_deref() == Some(account)
                    && other.expires.is_none_or(|e| e > now_ms),
                404,
            )?;
            // After pairing, only the original approver may add a missing
            // sidebar key. Never repeat enrollment or change service grants.
            if other.expires.is_none() {
                ensure(
                    has_key
                        && !other.session
                        && other.key_box.is_none()
                        && other.approved_by.as_deref() == Some(ctx.id)
                        && other.operator == 0
                        && !manager
                        && !trust_operator
                        && routes.is_empty(),
                    409,
                )?;
            }
            ensure(
                trust_operator == (other.operator != 0)
                    && (!trust_operator || (!has_key && !manager)),
                403,
            )?;

            let key_pair = if has_key {
                ensure(ctx.key_box.is_some() && other.key_box.is_none(), 403)?;
                let k = obj.get("key").and_then(Value::as_str).ok_or(Error(400))?;
                let b = obj.get("box").and_then(Value::as_str).ok_or(Error(400))?;
                ensure(valid_key_box(k) && valid_snapshot(b), 400)?;
                let (cur_rev, cur_epoch) = this.state(account)?.ok_or(Error(409))?;
                ensure(
                    obj.get("epoch").and_then(Value::as_i64) == Some(cur_epoch)
                        && obj.get("revision").and_then(Value::as_i64) == Some(cur_rev),
                    409,
                )?;
                Some((k, b))
            } else {
                None
            };

            if other.expires.is_some() {
                ensure(fleet_box.is_none() || other.operator == 0, 403)?;
                this.db
                    .prepare_cached(
                        "UPDATE devices SET expires=NULL, approvedBy=?1, manager=?2, sessionLastUsed=?3, fleetBox=?4, fleetSender=?5 WHERE id=?6",
                    )?
                    .execute(params![
                        ctx.id,
                        i64::from(manager),
                        session.then_some(now_ms),
                        fleet_box,
                        fleet_box.map(|_| ctx.public_key),
                        id,
                    ])?;
                if other.operator != 0 {
                    this.mark_joined(account)?;
                }
                if other.operator == 0 && !temporary {
                    this.record_fleet_event(
                        account,
                        "device-added",
                        Some(id),
                        actor_id.as_deref(),
                        now_ms,
                    )?;
                }
            } else {
                ensure(fleet_box.is_none(), 409)?;
            }
            for route in routes {
                this.add_route_inner(ctx, account, route, tier.guidance_routes, None)?;
            }
            if temporary {
                this.db.execute(
                    "UPDATE devices SET temporaryUntil=? WHERE id=?",
                    params![now_ms + TEMPORARY_TTL_MS, id],
                )?;
            }
            if let Some((k, b)) = key_pair {
                this.db
                    .prepare_cached("UPDATE accounts SET revision=revision+1, box=?1 WHERE id=?2")?
                    .execute(params![b, account])?;
                this.db
                    .prepare_cached("UPDATE devices SET keyBox=?1, keySender=?2 WHERE id=?3")?
                    .execute(params![k, ctx.public_key, id])?;
            }
            Ok(())
        })
    }

    // The owner's computer continues under a new key. The owner's own key stays
    // only in the vault, so it is no longer a computer that can be lost.
    fn adopt(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        tier: Tier,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<()> {
        ensure(ctx.manager, 403)?;
        let id = body["id"].as_str().ok_or(Error(400))?;
        let routes = body["routes"].as_array().ok_or(Error(400))?;
        let fields = body.as_object().ok_or(Error(400))?;
        let session = opt_bool(fields, "session", false)?;
        ensure(
            fields.len() == 2 + usize::from(fields.contains_key("session"))
                && routes.len() <= (tier.devices as usize).saturating_mul(SERVICES.len())
                && routes.iter().all(|r| r["device"] == id),
            400,
        )?;
        self.run_tx(in_tx, |this| {
            // A leaked owner key must not add devices to a Fleet that was replaced because of it.
            let vaulted: bool =
                this.db
                    .query_row("SELECT vaulted FROM devices WHERE id=?", [ctx.id], |r| {
                        r.get(0)
                    })?;
            ensure(!vaulted || !this.replaced(account)?, 409)?;
            this.db
                .execute("UPDATE devices SET vaulted=1 WHERE id=?", [ctx.id])?;
            this.identify_at(id, account, tier.devices, now_ms)?;
            // A computer without any host to reach yet still moves to its own key.
            let count = this.db.execute(
                "UPDATE devices SET expires=NULL, approvedBy=?1, sessionLastUsed=?3 WHERE id=?2 AND operator=0",
                params![ctx.id, id, session.then_some(now_ms)],
            )?;
            ensure(count == 1, 403)?;
            for route in routes {
                this.add_route_inner(ctx, account, route, tier.guidance_routes, None)?;
            }
            Ok(())
        })
    }

    fn remove(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        let id = obj.get("id").and_then(Value::as_str).ok_or(Error(400))?;
        ensure(valid_id(id) && !obj.contains_key("recovery"), 400)?;

        self.run_tx(in_tx, |this| {
            let active = this.roster(account, now_ms)?;
            let victim = active.iter().find(|row| row.id == id).ok_or(Error(404))?;
            let rotating = victim.blocked && victim.sidebar && ctx.key_box.is_some();
            ensure(ctx.manager || id == ctx.id || rotating, 403)?;
            let remaining: Vec<&RosterRow> = active
                .iter()
                .filter(|row| row.id != id && row.expires.is_none() && !row.blocked)
                .collect();
            ensure(!victim.manager || remaining.iter().any(|row| row.manager), 409)?;

            if victim.sidebar {
                ensure(ctx.key_box.is_some(), 403)?;
                let box_str = obj.get("box").and_then(Value::as_str).ok_or(Error(400))?;
                let keys = obj
                    .get("keys")
                    .and_then(Value::as_array)
                    .ok_or(Error(400))?;
                ensure(valid_snapshot(box_str), 400)?;

                let readers: Vec<&RosterRow> = remaining
                    .iter()
                    .copied()
                    .filter(|row| row.sidebar)
                    .collect();
                ensure(!readers.is_empty() && keys.len() == readers.len(), 409)?;

                let mut updates = Vec::with_capacity(readers.len());
                for reader in &readers {
                    let key_box = keys
                        .iter()
                        .find_map(|k| {
                            let ko = k.as_object()?;
                            if ko.get("id").and_then(Value::as_str) != Some(reader.id.as_str()) {
                                return None;
                            }
                            let kb = ko.get("box").and_then(Value::as_str)?;
                            valid_key_box(kb).then_some(kb)
                        })
                        .ok_or(Error(409))?;
                    updates.push((reader.id.as_str(), key_box));
                }

                let (cur_rev, _) = this.state(account)?.ok_or(Error(409))?;
                ensure(obj.get("revision").and_then(Value::as_i64) == Some(cur_rev), 409)?;

                this.db.execute(
                    "UPDATE devices SET keyBox=NULL,keySender=NULL WHERE account=? AND blocked=1",
                    [account],
                )?;
                for (reader_id, kb) in updates {
                    this.db
                        .prepare_cached(
                            "UPDATE devices SET keyBox=?1, keySender=?2 WHERE id=?3 AND account=?4",
                        )?
                        .execute(params![kb, ctx.public_key, reader_id, account])?;
                }
                this.db
                    .prepare_cached(
                        "UPDATE accounts SET revision=revision+1, epoch=epoch+1, box=?1 WHERE id=?2",
                    )?
                    .execute(params![box_str, account])?;
            }
            this.fence_browser_removal(account, id)?;
            this.db
                .prepare_cached(
                    "DELETE FROM devices WHERE account=?1 AND operator=1 AND approvedBy=?2 AND blocked=0",
                )?
                .execute(params![account, id])?;
            this.db
                .prepare_cached("DELETE FROM devices WHERE id=?1 AND account=?2")?
                .execute(params![id, account])?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: MPL-2.0
use std::collections::{HashMap, HashSet};
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{PublicKey, elliptic_curve::sec1::ToEncodedPoint};
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};
use serde_json::{Map, Value, json};
use url::Url;

use crate::error::{Error, Result, ensure};
use crate::{digest, now, random, valid_id};

const SNAPSHOT_LIMIT: usize = 16 * 1024 * 1024;
const RAW_SNAPSHOT_LIMIT: usize = 12 * 1024 * 1024;
const MIN_RAW_SNAPSHOT: usize = 30;
const MAX_SAFE_INTEGER: i64 = (1_i64 << 53) - 1;
const SERVICES: &[&str] = &["host", "tet", "tools"];
const MAX_DEVICES: i64 = 32;
const LINK_TTL_MS: i64 = 10 * 60 * 1000;
const TICKET_TTL_MS: i64 = 60_000;
const RECOVERY_LOCKOUT_MS: i64 = 60 * 60 * 1000;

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
";

const DEVICE_COLUMNS: &str = "id, auth, publicKey, name, expires, account, manager, operator, \
    webOrigin, approvedBy, keyBox, keySender, services, web";

type Rotation<'a> = (&'a str, Vec<(&'a str, &'a str)>, Option<&'a str>);

struct Ticket {
    account: String,
    id: String,
    web_origin: String,
    expires: i64,
}

struct DeviceRow {
    id: String,
    auth: String,
    public_key: String,
    name: String,
    expires: Option<i64>,
    account: Option<String>,
    manager: i64,
    operator: i64,
    web_origin: Option<String>,
    approved_by: Option<String>,
    key_box: Option<String>,
    key_sender: Option<String>,
    services: String,
    web: i64,
}

impl DeviceRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            auth: row.get(1)?,
            public_key: row.get(2)?,
            name: row.get(3)?,
            expires: row.get(4)?,
            account: row.get(5)?,
            manager: row.get(6)?,
            operator: row.get(7)?,
            web_origin: row.get(8)?,
            approved_by: row.get(9)?,
            key_box: row.get(10)?,
            key_sender: row.get(11)?,
            services: row.get(12)?,
            web: row.get(13)?,
        })
    }

    fn into_json(self) -> Value {
        json!({
            "id": self.id,
            "auth": self.auth,
            "publicKey": self.public_key,
            "name": self.name,
            "expires": self.expires,
            "account": self.account,
            "manager": self.manager,
            "operator": self.operator,
            "webOrigin": self.web_origin,
            "approvedBy": self.approved_by,
            "keyBox": self.key_box,
            "keySender": self.key_sender,
            "services": self.services,
            "web": self.web,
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
    web: bool,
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
            web: flag_value(obj.get("web")),
        })
    }

    fn is_pending(&self) -> bool {
        self.expires.is_some_and(|e| e != 0)
    }
}

struct RosterRow {
    id: String,
    public_key: String,
    name: String,
    expires: Option<i64>,
    approved_by: Option<String>,
    manager: bool,
    operator: bool,
    web_origin: Option<String>,
    web: bool,
    services: String,
    sidebar: bool,
}

struct HostRow {
    id: String,
    name: String,
    web_origin: String,
}

struct RecoveryRow {
    device: String,
    proof: String,
    public_key: String,
    box_data: String,
    key_box: String,
    key_sender: String,
    failures: i64,
    retry: i64,
}

struct RouteRef {
    id: String,
    host: String,
    device: String,
    pending: i64,
}

pub struct Store {
    pub db: Connection,
    allowed: Option<String>,
    tickets: HashMap<String, Ticket>,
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

// Match the picker's HTTP form destinations. CSP cannot name an IPv6 literal.
fn valid_host_origin(origin: &str) -> bool {
    valid_origin(origin)
        && !origin.starts_with("http://[")
        && !origin.starts_with("https://[::ffff:")
}

fn encoded(value: &str, min: usize, max: usize) -> bool {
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

pub fn device_id(public_key: &str) -> Result<String> {
    ensure(encoded(public_key, 87, 87), 400)?;
    let bytes = URL_SAFE_NO_PAD.decode(public_key).map_err(|_| Error(400))?;
    ensure(bytes.len() == 65 && bytes[0] == 4, 400)?;
    let key = PublicKey::from_sec1_bytes(&bytes).map_err(|_| Error(400))?;
    ensure(
        key.to_encoded_point(false).as_bytes() == bytes.as_slice(),
        400,
    )?;
    Ok(digest(public_key))
}

fn is_unicode_format(c: char) -> bool {
    matches!(
        c as u32,
        0xAD
            | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn valid_name(name: &str) -> bool {
    let utf16_len = name.encode_utf16().count();
    (1..=60).contains(&utf16_len)
        && name.trim() == name
        && !name.chars().any(|c| c.is_control() || is_unicode_format(c))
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

fn json_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0 && !v.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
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

impl Store {
    #[cfg(test)]
    pub fn open(path: &Path, allowed: Option<String>) -> Result<Self> {
        Self::open_with(path, allowed, |_, _| Ok(())).map(|(store, ())| store)
    }

    pub fn reader(path: &Path, allowed: Option<String>) -> Result<Self> {
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=1000;")?;
        Ok(Self {
            db,
            allowed,
            tickets: HashMap::new(),
        })
    }

    // The upgrade and the cutoff for pre-persistence web sessions must either
    // both happen or neither happen, even on an interrupted first start.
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
        db.execute_batch(SCHEMA_SQL)?;
        let fields = {
            let mut stmt = db.prepare("PRAGMA table_info(devices)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut names = HashSet::new();
            for row in rows {
                names.insert(row?);
            }
            names
        };
        if !fields.contains("services") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN services TEXT NOT NULL DEFAULT '[]'")?;
        }
        if !fields.contains("web") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN web INTEGER NOT NULL DEFAULT 0")?;
        }
        if !fields.contains("webOrigin") {
            db.execute_batch("ALTER TABLE devices ADD COLUMN webOrigin TEXT")?;
        }
        let setup = install(&db, legacy)?;
        db.commit()?;
        Ok((
            Self {
                db: connection,
                allowed,
                tickets: HashMap::new(),
            },
            setup,
        ))
    }

    fn check_allowed(&self, account: &str) -> Result<()> {
        if let Some(ref allowed) = self.allowed {
            ensure(allowed == account, 403)?;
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

    fn find(&self, id: &str) -> Result<Option<DeviceRow>> {
        let mut stmt = self.db.prepare_cached(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices WHERE id = ?1"
        ))?;
        Ok(stmt.query_row([id], DeviceRow::from_row).optional()?)
    }

    fn state(&self, account: &str) -> Result<Option<(i64, i64)>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT revision, epoch FROM accounts WHERE id = ?1")?;
        Ok(stmt
            .query_row([account], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?)
    }

    fn recovery_of(&self, account: &str) -> Result<Option<RecoveryRow>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT device, proof, publicKey, box, keyBox, keySender, failures, retry \
             FROM recoveries WHERE account = ?1",
        )?;
        Ok(stmt
            .query_row([account], |row| {
                Ok(RecoveryRow {
                    device: row.get(0)?,
                    proof: row.get(1)?,
                    public_key: row.get(2)?,
                    box_data: row.get(3)?,
                    key_box: row.get(4)?,
                    key_sender: row.get(5)?,
                    failures: row.get(6)?,
                    retry: row.get(7)?,
                })
            })
            .optional()?)
    }

    fn roster(&self, account: &str, now_ms: i64) -> Result<Vec<RosterRow>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT id, publicKey, name, expires, approvedBy, manager, operator, webOrigin, web, \
             services, keyBox IS NOT NULL AS sidebar \
             FROM devices WHERE account = ?1 AND (expires IS NULL OR expires > ?2) ORDER BY rowid",
        )?;
        let rows = stmt.query_map(params![account, now_ms], |row| {
            Ok(RosterRow {
                id: row.get(0)?,
                public_key: row.get(1)?,
                name: row.get(2)?,
                expires: row.get(3)?,
                approved_by: row.get(4)?,
                manager: row.get::<_, i64>(5)? != 0,
                operator: row.get::<_, i64>(6)? != 0,
                web_origin: row.get(7)?,
                web: row.get::<_, i64>(8)? != 0,
                services: row.get(9)?,
                sidebar: row.get::<_, i64>(10)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn host_rows(&self, account: &str) -> Result<Vec<HostRow>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT id, name, webOrigin FROM devices \
             WHERE account = ?1 AND operator = 1 AND expires IS NULL \
               AND (manager = 1 OR approvedBy IS NOT NULL) AND webOrigin IS NOT NULL \
             ORDER BY name COLLATE NOCASE, webOrigin",
        )?;
        let rows = stmt.query_map([account], |row| {
            Ok(HostRow {
                id: row.get(0)?,
                name: row.get(1)?,
                web_origin: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let item = row?;
            if valid_host_origin(&item.web_origin) {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn host(&self, account: &str, id: &str) -> Result<Option<HostRow>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT id, name, webOrigin FROM devices \
             WHERE id = ?1 AND account = ?2 AND operator = 1 AND expires IS NULL \
               AND (manager = 1 OR approvedBy IS NOT NULL) AND webOrigin IS NOT NULL",
        )?;
        let row = stmt
            .query_row(params![id, account], |row| {
                Ok(HostRow {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    web_origin: row.get(2)?,
                })
            })
            .optional()?;
        Ok(row.filter(|h| valid_host_origin(&h.web_origin)))
    }

    pub fn device(&self, auth: &str) -> Result<Value> {
        self.device_at(auth, now())
    }

    fn device_at(&self, auth: &str, now_ms: i64) -> Result<Value> {
        let mut stmt = self.db.prepare_cached(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices WHERE auth = ?1"
        ))?;
        let row = stmt
            .query_row([auth], DeviceRow::from_row)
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
        let web = opt_bool(obj, "web", false)?;
        ensure(!(web && operator), 400)?;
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
                list
            }
            Some(_) => return Err(Error(400)),
        };
        let published = serde_json::to_string(&offered)?;
        let web_origin: Option<&str> = match obj.get("webOrigin") {
            None => None,
            Some(Value::String(origin)) => {
                ensure(operator && valid_host_origin(origin), 400)?;
                Some(origin.as_str())
            }
            Some(_) => return Err(Error(400)),
        };
        let public_key = obj
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let id = device_id(public_key)?;
        let name = obj.get("name").and_then(Value::as_str).ok_or(Error(400))?;
        ensure(valid_name(name), 400)?;

        let in_tx = !self.db.is_autocommit();
        self.run_tx(in_tx, |this| {
            this.db
                .prepare_cached("DELETE FROM devices WHERE expires <= ?1")?
                .execute([now_ms])?;
            this.db
                .prepare_cached("DELETE FROM deliveries WHERE expires <= ?1")?
                .execute([now_ms])?;
            if let Some(prev) = this.find(&id)? {
                ensure(
                    ct_eq(&prev.auth, auth)
                        && prev.expires.is_some_and(|e| e != 0)
                        && prev.name == name
                        && (prev.operator != 0) == operator
                        && prev.web_origin.as_deref() == web_origin
                        && (prev.web != 0) == web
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
                    "INSERT OR IGNORE INTO devices(id,auth,publicKey,name,expires,operator,webOrigin,web,services) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                )?
                .execute(params![
                    &id,
                    auth,
                    public_key,
                    name,
                    expires,
                    i64::from(operator),
                    web_origin,
                    i64::from(web),
                    &published,
                ])?;
            ensure(changes > 0, 409)?;
            Ok(json!({ "id": id, "expires": expires }))
        })
    }

    pub fn hosts(&self, account: &str) -> Result<Value> {
        self.check_allowed(account)?;
        let items: Vec<Value> = self
            .host_rows(account)?
            .into_iter()
            .map(|row| json!({ "id": row.id, "name": row.name, "webOrigin": row.web_origin }))
            .collect();
        Ok(Value::Array(items))
    }

    pub fn open_host(&mut self, account: &str, id: &str) -> Result<Value> {
        self.open_host_at(account, id, now())
    }

    fn open_host_at(&mut self, account: &str, id: &str, now_ms: i64) -> Result<Value> {
        self.check_allowed(account)?;
        let target = self.host(account, id)?.ok_or(Error(404))?;
        self.tickets.retain(|_, entry| entry.expires > now_ms);
        ensure(self.tickets.len() < 1000, 429)?;
        let ticket = random();
        let web_origin = target.web_origin;
        self.tickets.insert(
            digest(&ticket),
            Ticket {
                account: account.to_owned(),
                id: id.to_owned(),
                web_origin: web_origin.clone(),
                expires: now_ms + TICKET_TTL_MS,
            },
        );
        Ok(json!({ "ticket": ticket, "webOrigin": web_origin }))
    }

    pub fn identify(&mut self, id: &str, account: &str) -> Result<()> {
        self.identify_at(id, account, now())
    }

    fn identify_at(&mut self, id: &str, account: &str, now_ms: i64) -> Result<()> {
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
                    "SELECT COUNT(*) FROM devices WHERE account = ?1 AND (expires IS NULL OR expires > ?2)",
                )?
                .query_row(params![account, now_ms], |row| row.get(0))?;
            ensure(active < MAX_DEVICES, 429)?;
            this.db
                .prepare_cached("UPDATE devices SET account = ?1 WHERE id = ?2")?
                .execute(params![account, id])?;
            Ok(())
        })
    }

    pub fn check_web(&self, id: &str, account: &str) -> Result<()> {
        self.check_web_at(id, account, now())
    }

    fn check_web_at(&self, id: &str, account: &str, now_ms: i64) -> Result<()> {
        self.check_allowed(account)?;
        let row = self.find(id)?.ok_or(Error(410))?;
        ensure(row.expires.is_none_or(|e| e > now_ms), 410)?;
        ensure(row.web != 0 && row.account.as_deref() == Some(account), 403)?;
        Ok(())
    }

    pub fn web_grants(&self, account: &str) -> Result<Vec<Value>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT r.id AS source, r.host, r.service, h.publicKey FROM routes r \
             JOIN devices h ON h.id=r.host JOIN devices d ON d.id=r.device \
             JOIN devices m ON m.id=r.issuer \
             WHERE h.account=?1 AND d.account=h.account AND m.account=h.account \
               AND h.operator=1 AND h.approvedBy=m.id AND m.manager=1 AND d.web=1 \
               AND h.expires IS NULL AND d.expires IS NULL AND m.expires IS NULL \
               AND r.pending=0 AND r.service IN ('host','tet') \
               AND (?2 IS NULL OR h.account=?2) \
             ORDER BY r.rowid",
        )?;
        let rows = stmt.query_map(params![account, self.allowed.as_deref()], |row| {
            Ok(json!({
                "source": row.get::<_, String>(0)?,
                "host": row.get::<_, String>(1)?,
                "service": row.get::<_, String>(2)?,
                "publicKey": row.get::<_, String>(3)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn authorize(
        &self,
        id: &str,
        hash: Option<&str>,
        with_tet: Option<&str>,
        web_host: Option<&str>,
        native_only: bool,
    ) -> Result<Option<&'static str>> {
        if native_only {
            let is_web = self
                .db
                .prepare_cached(
                    "SELECT 1 FROM routes r JOIN devices d ON d.id=r.device WHERE r.id=?1 AND d.web=1",
                )?
                .query_row([id], |_| Ok(()))
                .optional()?
                .is_some();
            if is_web {
                return Ok(None);
            }
        }
        if let Some(wh) = web_host {
            let ok = self
                .db
                .prepare_cached(
                    "SELECT 1 FROM routes t JOIN routes h ON h.device=t.device AND h.issuer=t.issuer \
                     JOIN devices d ON d.id=t.device \
                     WHERE t.id=?1 AND t.service='tet' AND h.id=?2 AND h.service='host' \
                       AND h.pending=0 AND d.web=1 AND d.expires IS NULL",
                )?
                .query_row(params![id, wh], |_| Ok(()))
                .optional()?
                .is_some();
            if !ok {
                return Ok(None);
            }
        }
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
        let row: Option<(Option<String>, Option<String>)> = self
            .db
            .prepare_cached(
                "SELECT r.hostAuth, r.deviceAuth FROM routes r JOIN devices h ON h.id=r.host \
                 WHERE r.id=?1 AND r.pending=0 AND (?2 IS NULL OR h.account=?2)",
            )?
            .query_row(params![id, self.allowed.as_deref()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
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

    pub fn dispatch(&mut self, d: &Value, action: &str, body: &Value) -> Result<Value> {
        let in_tx = !self.db.is_autocommit();
        self.dispatch_inner(d, action, body, now(), in_tx)
    }

    pub fn dispatch_in_transaction(
        &mut self,
        d: &Value,
        action: &str,
        body: &Value,
    ) -> Result<Value> {
        self.dispatch_inner(d, action, body, now(), true)
    }

    fn dispatch_inner(
        &mut self,
        d: &Value,
        action: &str,
        body: &Value,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<Value> {
        let ctx = DeviceCtx::from_value(d)?;
        match action {
            "status" => return self.status(&ctx, now_ms),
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
            "recover" => return self.recover(&ctx, body, now_ms, in_tx),
            _ => {}
        }

        ensure(!ctx.is_pending(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;

        match action {
            "recovery" => {
                self.replace_recovery(&ctx, account, body, in_tx)?;
                Ok(Value::Null)
            }
            "redeem" => self.redeem(&ctx, account, body, now_ms),
            "approve" => {
                self.approve(&ctx, account, body, now_ms, in_tx)?;
                Ok(Value::Null)
            }
            "remove" => {
                self.remove(&ctx, account, body, now_ms, in_tx)?;
                Ok(Value::Null)
            }
            "grant" => {
                self.run_tx(in_tx, |this| this.add_route_inner(&ctx, account, body))?;
                Ok(Value::Null)
            }
            "revoke" | "retire" => {
                let obj = body.as_object().ok_or(Error(400))?;
                let route_id = obj.get("id").and_then(Value::as_str).ok_or(Error(400))?;
                ensure(valid_id(route_id), 400)?;
                self.run_tx(in_tx, |this| {
                    let route = this
                        .db
                        .prepare_cached(
                            "SELECT r.id, r.host, r.device, r.pending FROM routes r \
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
                            ctx.manager || route.host == ctx.id || route.device == ctx.id,
                            403,
                        )?;
                        this.db
                            .prepare_cached(
                                "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, \
                                 hostBox=NULL, deviceBox=NULL WHERE id=?1",
                            )?
                            .execute([&route.id])?;
                    }
                    Ok(())
                })?;
                Ok(Value::Null)
            }
            "accept" => {
                let obj = body.as_object().ok_or(Error(400))?;
                let delivery_id = obj.get("id").and_then(Value::as_str).ok_or(Error(400))?;
                ensure(valid_id(delivery_id), 400)?;
                self.db
                    .prepare_cached("DELETE FROM deliveries WHERE id=?1 AND recipient=?2")?
                    .execute(params![delivery_id, ctx.id])?;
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

    fn routes(&self, ctx: &DeviceCtx<'_>, account: &str) -> Result<Vec<Value>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT r.id, r.host, r.device, r.service, r.issuer, r.pending, s.publicKey AS sender, \
               CASE WHEN r.host=?1 THEN r.hostBox WHEN r.device=?1 THEN r.deviceBox END AS box \
             FROM routes r JOIN devices h ON h.id=r.host LEFT JOIN devices s ON r.issuer=s.id \
             WHERE h.account=?2 AND (?3 OR r.host=?1 OR r.device=?1)",
        )?;
        let rows = stmt.query_map(params![ctx.id, account, i64::from(ctx.manager)], |row| {
            Ok(json!({
                "id": row.get::<_, String>(0)?,
                "host": row.get::<_, String>(1)?,
                "device": row.get::<_, String>(2)?,
                "service": row.get::<_, String>(3)?,
                "issuer": row.get::<_, String>(4)?,
                "pending": row.get::<_, i64>(5)? != 0,
                "sender": row.get::<_, Option<String>>(6)?,
                "box": row.get::<_, Option<String>>(7)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn status(&self, ctx: &DeviceCtx<'_>, now_ms: i64) -> Result<Value> {
        let Some(account) = ctx.account else {
            return Ok(json!({ "status": "sign-in" }));
        };
        let current = self.state(account)?;
        if ctx.is_pending() {
            return if current.is_some() {
                Ok(json!({
                    "status": "pending",
                    "recovery": self.recovery_of(account)?.is_some(),
                }))
            } else {
                Ok(json!({ "status": "first" }))
            };
        }

        let mut devices = Vec::new();
        for row in self.roster(account, now_ms)? {
            let visible = ctx.manager
                || row.id == ctx.id
                || (ctx.key_box.is_some() && row.sidebar)
                || (ctx.operator && ctx.approved_by == Some(row.id.as_str()));
            if !visible {
                continue;
            }
            let services: Value = serde_json::from_str(&row.services)?;
            devices.push(json!({
                "id": row.id,
                "publicKey": row.public_key,
                "name": row.name,
                "pending": row.expires.is_some(),
                "sidebar": row.sidebar,
                "manager": row.manager,
                "operator": row.operator,
                "approvedBy": row.approved_by,
                "webOrigin": row.web_origin,
                "services": services,
                "web": row.web,
            }));
        }

        let grants = {
            let mut stmt = self.db.prepare_cached(
                "SELECT g.id, g.box, s.publicKey AS sender FROM deliveries g \
                 JOIN devices s ON s.id = g.sender WHERE recipient = ?1 AND g.expires > ?2",
            )?;
            let rows = stmt.query_map(params![ctx.id, now_ms], |row| {
                Ok(json!({
                    "id": row.get::<_, String>(0)?,
                    "box": row.get::<_, String>(1)?,
                    "sender": row.get::<_, String>(2)?,
                }))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let saved = self.recovery_of(account)?;
        let routes = self.routes(ctx, account)?;
        let mut map = Map::new();
        map.insert("status".into(), json!("connected"));
        map.insert("manager".into(), json!(ctx.manager));
        map.insert("devices".into(), Value::Array(devices));
        map.insert("grants".into(), Value::Array(grants));
        map.insert("routes".into(), Value::Array(routes));
        map.insert("recovery".into(), json!(saved.is_some()));
        if ctx.operator {
            map.insert("accountId".into(), json!(account));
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
            if let Some(ref rec) = saved {
                map.insert("recoveryKey".into(), json!(rec.public_key));
            }
        }
        Ok(Value::Object(map))
    }

    fn start(&mut self, ctx: &DeviceCtx<'_>, body: &Value, in_tx: bool) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        ensure(!ctx.web && ctx.services == "[]", 403)?;
        let box_val = obj.get("box");
        let key_val = obj.get("key");
        let sidebar = box_val.is_some() || key_val.is_some();
        let account = ctx.account.ok_or(Error(403))?;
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
            if ctx.is_pending() {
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

    fn redeem(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        now_ms: i64,
    ) -> Result<Value> {
        let obj = body.as_object().ok_or(Error(400))?;
        ensure(obj.len() == 2, 400)?;
        let ticket = obj
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let web_origin = obj
            .get("webOrigin")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        ensure(valid_id(ticket) && valid_host_origin(web_origin), 400)?;
        let hash = digest(ticket);
        let valid_entry = self.tickets.get(&hash).is_some_and(|entry| {
            entry.expires > now_ms
                && entry.id == ctx.id
                && entry.account == account
                && entry.web_origin == web_origin
        });
        ensure(valid_entry, 403)?;
        let live_origin = self.host(account, ctx.id)?.map(|h| h.web_origin);
        ensure(live_origin.as_deref() == Some(web_origin), 403)?;
        self.tickets.remove(&hash);
        Ok(json!({ "accountId": account }))
    }

    fn add_route_inner(&mut self, ctx: &DeviceCtx<'_>, account: &str, r: &Value) -> Result<()> {
        let ro = r.as_object().ok_or(Error(400))?;
        ensure(ctx.manager, 400)?;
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
        ensure(
            valid_id(id)
                && valid_id(host_id)
                && valid_id(device_id_str)
                && valid_id(host_auth)
                && valid_id(device_auth)
                && host_id != device_id_str
                && host_auth != device_auth
                && SERVICES.contains(&service)
                && encoded(host_box, 80, 2048)
                && encoded(device_box, 80, 2048),
            400,
        )?;

        let host = self.find(host_id)?.ok_or(Error(403))?;
        let client = self.find(device_id_str)?.ok_or(Error(403))?;
        let host_services: Vec<String> = serde_json::from_str(&host.services)?;
        ensure(
            host.account.as_deref() == Some(account)
                && host.operator != 0
                && host.expires.is_none()
                && host.approved_by.as_deref() == Some(ctx.id)
                && host_services.iter().any(|s| s == service)
                && client.account.as_deref() == Some(account)
                && client.expires.is_none(),
            403,
        )?;
        if service == "tools" {
            let client_services: Vec<String> = serde_json::from_str(&client.services)?;
            ensure(
                client.operator != 0
                    && client.approved_by.as_deref() == Some(ctx.id)
                    && client_services.iter().any(|s| s == "tet"),
                403,
            )?;
        } else {
            ensure(client.operator == 0, 403)?;
        }

        let home = match service {
            "tet" => Some(host_id),
            "tools" => Some(device_id_str),
            _ => None,
        };
        if let Some(home_id) = home {
            let conflict = self
                .db
                .prepare_cached(
                    "SELECT 1 FROM routes r JOIN devices h ON h.id=r.host \
                     WHERE h.account=?1 AND r.pending=0 \
                       AND ((r.service='tet' AND r.host!=?2) OR (r.service='tools' AND r.device!=?2))",
                )?
                .query_row(params![account, home_id], |_| Ok(()))
                .optional()?
                .is_some();
            ensure(!conflict, 409)?;
        }

        let changes = self
            .db
            .prepare_cached(
                "INSERT OR IGNORE INTO routes(id,host,device,service,issuer,hostAuth,deviceAuth,hostBox,deviceBox) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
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
            ])?;
        ensure(changes > 0, 409)?;
        Ok(())
    }

    fn approve(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        let manager = opt_bool(obj, "manager", false)?;
        let routes: &[Value] = match obj.get("routes") {
            None => &[],
            Some(Value::Array(items)) => {
                ensure(items.len() <= (MAX_DEVICES as usize) * 3, 400)?;
                items.as_slice()
            }
            Some(_) => return Err(Error(400)),
        };

        // A server approved by a browser can deliver its own encrypted invitations
        // only to that browser. It never needs a sidebar key or management rights.
        let id_opt = obj.get("id").and_then(Value::as_str);
        let supplying =
            ctx.operator && !ctx.manager && ctx.approved_by.is_some() && ctx.approved_by == id_opt;
        ensure(ctx.manager || supplying, 403)?;

        let trust_val = obj.get("trustOperator");
        let trust_is_true = trust_val == Some(&Value::Bool(true));
        let trust_truthy = json_truthy(trust_val);
        let trust_bool = match trust_val {
            None => Some(false),
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => None,
        };
        let has_grant = json_truthy(obj.get("grant"));
        let has_key = json_truthy(obj.get("key"));

        let id = id_opt.ok_or(Error(400))?;
        ensure(
            valid_id(id)
                && id != ctx.id
                && (has_grant || has_key || trust_is_true || manager || !routes.is_empty()),
            400,
        )?;

        self.run_tx(in_tx, |this| {
            let other = this.find(id)?.ok_or(Error(404))?;
            ensure(
                other.account.as_deref() == Some(account)
                    && other.expires.is_none_or(|e| e > now_ms),
                404,
            )?;
            if supplying {
                ensure(
                    other.manager != 0
                        && other.expires.is_none()
                        && has_grant
                        && !has_key
                        && !trust_truthy
                        && !manager
                        && routes.is_empty(),
                    403,
                )?;
            } else {
                ensure(other.expires.is_some_and(|e| e != 0), 409)?;
                let other_operator = other.operator != 0;
                ensure(
                    trust_bool == Some(other_operator)
                        && (!other_operator || (!has_grant && !has_key && !manager)),
                    403,
                )?;
                ensure(other.web == 0 || (!has_key && !has_grant && !manager), 403)?;
                ensure(
                    routes.iter().all(|r| {
                        r.as_object().is_some_and(|ro| {
                            ro.get("host").and_then(Value::as_str) == Some(id)
                                || ro.get("device").and_then(Value::as_str) == Some(id)
                        })
                    }),
                    400,
                )?;
            }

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

            let grant_pair = if has_grant {
                let grant_obj = obj
                    .get("grant")
                    .and_then(Value::as_object)
                    .ok_or(Error(400))?;
                let gid = grant_obj
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or(Error(400))?;
                let gbox = grant_obj
                    .get("box")
                    .and_then(Value::as_str)
                    .ok_or(Error(400))?;
                ensure(valid_id(gid) && encoded(gbox, 48, 65536), 400)?;
                let count: i64 = this
                    .db
                    .prepare_cached(
                        "SELECT COUNT(*) FROM deliveries WHERE recipient=?1 AND expires>?2",
                    )?
                    .query_row(params![id, now_ms], |row| row.get(0))?;
                ensure(count < MAX_DEVICES, 429)?;
                Some((gid, gbox))
            } else {
                None
            };

            if let Some((gid, gbox)) = grant_pair {
                let changes = this
                    .db
                    .prepare_cached(
                        "INSERT OR IGNORE INTO deliveries(id,sender,recipient,box,expires) \
                         VALUES(?1,?2,?3,?4,?5)",
                    )?
                    .execute(params![gid, ctx.id, id, gbox, now_ms + LINK_TTL_MS])?;
                ensure(changes > 0, 409)?;
            }
            if other.expires.is_some_and(|e| e != 0) {
                this.db
                    .prepare_cached(
                        "UPDATE devices SET expires=NULL, approvedBy=?1, manager=?2 WHERE id=?3",
                    )?
                    .execute(params![ctx.id, i64::from(manager), id])?;
            }
            for route in routes {
                this.add_route_inner(ctx, account, route)?;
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
        ensure(valid_id(id), 400)?;
        ensure(ctx.manager || id == ctx.id, 403)?;

        self.run_tx(in_tx, |this| {
            let active = this.roster(account, now_ms)?;
            let victim = active.iter().find(|row| row.id == id).ok_or(Error(404))?;
            let remaining: Vec<&RosterRow> = active
                .iter()
                .filter(|row| row.id != id && row.expires.is_none())
                .collect();
            ensure(remaining.iter().any(|row| row.manager), 409)?;

            let mut rotation: Option<Rotation<'_>> = None;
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

                // A rotation also wraps the new key to the recovery key. Removing the
                // device that created it deletes it through the foreign key instead.
                let saved = this.recovery_of(account)?;
                let rewrap_box = match saved {
                    Some(ref rec) if rec.device != id => {
                        let rec_obj = obj
                            .get("recovery")
                            .and_then(Value::as_object)
                            .ok_or(Error(409))?;
                        let rec_id = rec_obj
                            .get("id")
                            .and_then(Value::as_str)
                            .ok_or(Error(409))?;
                        let rec_box = rec_obj
                            .get("box")
                            .and_then(Value::as_str)
                            .ok_or(Error(409))?;
                        ensure(
                            rec_id == digest(&rec.public_key) && valid_key_box(rec_box),
                            409,
                        )?;
                        Some(rec_box)
                    }
                    _ => None,
                };
                rotation = Some((box_str, updates, rewrap_box));
            }

            if let Some((box_str, updates, rewrap_box)) = rotation {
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
                if let Some(rec_box) = rewrap_box {
                    this.db
                        .prepare_cached(
                            "UPDATE recoveries SET keyBox=?1, keySender=?2 WHERE account=?3",
                        )?
                        .execute(params![rec_box, ctx.public_key, account])?;
                }
            }
            this.db
                .prepare_cached(
                    "DELETE FROM devices WHERE account=?1 AND operator=1 AND approvedBy=?2",
                )?
                .execute(params![account, id])?;
            this.db
                .prepare_cached("DELETE FROM devices WHERE id=?1 AND account=?2")?
                .execute(params![id, account])?;
            Ok(())
        })?;

        // Removing a manager also removes its operators. Re-enrollment can reuse a public key.
        let published: HashSet<String> =
            self.host_rows(account)?.into_iter().map(|h| h.id).collect();
        self.tickets
            .retain(|_, entry| entry.account != account || published.contains(&entry.id));
        Ok(())
    }

    // An independent recovery key restores the sidebar and device management on
    // a new device after the trusted ones are lost. Signing in to the account
    // binds that device, and the key is the second condition.
    fn replace_recovery(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        in_tx: bool,
    ) -> Result<()> {
        let obj = body.as_object().ok_or(Error(400))?;
        ensure(ctx.manager && ctx.key_box.is_some(), 403)?;
        let proof = obj.get("proof").and_then(Value::as_str).ok_or(Error(400))?;
        let public_key = obj
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let private_key = obj
            .get("privateKey")
            .and_then(Value::as_str)
            .ok_or(Error(400))?;
        let key = obj.get("key").and_then(Value::as_str).ok_or(Error(400))?;
        let box_str = obj.get("box").and_then(Value::as_str).ok_or(Error(400))?;
        let previous: Option<&str> = match obj.get("previous") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if valid_id(s) => Some(s.as_str()),
            _ => return Err(Error(400)),
        };
        ensure(valid_id(proof), 400)?;
        device_id(public_key)?;
        ensure(
            encoded(private_key, 80, 8192) && valid_key_box(key) && valid_snapshot(box_str),
            400,
        )?;

        self.run_tx(in_tx, |this| {
            let (cur_rev, cur_epoch) = this.state(account)?.ok_or(Error(409))?;
            let saved = this.recovery_of(account)?;
            let expected_prev = saved.as_ref().map(|s| digest(&s.public_key));
            ensure(
                obj.get("epoch").and_then(Value::as_i64) == Some(cur_epoch)
                    && obj.get("revision").and_then(Value::as_i64) == Some(cur_rev)
                    && expected_prev.as_deref() == previous,
                409,
            )?;
            this.db
                .prepare_cached("UPDATE accounts SET revision=revision+1, box=?1 WHERE id=?2")?
                .execute(params![box_str, account])?;
            this.db
                .prepare_cached(
                    "INSERT OR REPLACE INTO recoveries(account,device,proof,publicKey,box,keyBox,keySender) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7)",
                )?
                .execute(params![
                    account,
                    ctx.id,
                    digest(proof),
                    public_key,
                    private_key,
                    key,
                    ctx.public_key,
                ])?;
            Ok(())
        })
    }

    // Without a key, a correct proof returns the sealed material. With one, the
    // pending device joins as a manager and reader and the recovery key is spent.
    // Recovery restores no host session, invitation or operator.
    fn recover(
        &mut self,
        ctx: &DeviceCtx<'_>,
        body: &Value,
        now_ms: i64,
        in_tx: bool,
    ) -> Result<Value> {
        let obj = body.as_object().ok_or(Error(400))?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure(ctx.is_pending() && !ctx.web && ctx.services == "[]", 403)?;
        let proof = obj.get("proof").and_then(Value::as_str).ok_or(Error(400))?;
        ensure(valid_id(proof), 400)?;

        let saved = self.recovery_of(account)?.ok_or(Error(404))?;
        ensure(saved.retry <= now_ms, 429)?;
        if !ct_eq(&digest(proof), &saved.proof) {
            // Five wrong keys per account, then one attempt an hour.
            let failures = saved.failures + 1;
            let retry = if failures >= 5 {
                now_ms + RECOVERY_LOCKOUT_MS
            } else {
                0
            };
            self.db
                .prepare_cached("UPDATE recoveries SET failures=?1, retry=?2 WHERE account=?3")?
                .execute(params![failures, retry, account])?;
            return Err(Error(403));
        }
        if saved.failures != 0 {
            self.db
                .prepare_cached("UPDATE recoveries SET failures=0, retry=0 WHERE account=?1")?
                .execute([account])?;
        }

        let (cur_rev, cur_epoch) = self.state(account)?.ok_or(Error(500))?;
        let Some(key_val) = obj.get("key") else {
            let cur_box = self
                .db
                .prepare_cached("SELECT box FROM accounts WHERE id=?1")?
                .query_row([account], |row| Ok(box_to_base64url(row.get_ref(0)?)))??;
            return Ok(json!({
                "revision": cur_rev,
                "epoch": cur_epoch,
                "box": cur_box,
                "recovery": {
                    "publicKey": saved.public_key,
                    "box": saved.box_data,
                },
                "key": {
                    "sender": saved.key_sender,
                    "box": saved.key_box,
                },
            }));
        };

        let key = key_val.as_str().ok_or(Error(400))?;
        let box_str = obj.get("box").and_then(Value::as_str).ok_or(Error(400))?;
        ensure(valid_key_box(key) && valid_snapshot(box_str), 400)?;
        ensure(
            obj.get("epoch").and_then(Value::as_i64) == Some(cur_epoch)
                && obj.get("revision").and_then(Value::as_i64) == Some(cur_rev),
            409,
        )?;

        self.run_tx(in_tx, |this| {
            this.db
                .prepare_cached("UPDATE accounts SET revision=revision+1, box=?1 WHERE id=?2")?
                .execute(params![box_str, account])?;
            this.db
                .prepare_cached(
                    "UPDATE devices SET expires=NULL, manager=1, keyBox=?1, keySender=?2 WHERE id=?3",
                )?
                .execute(params![key, ctx.public_key, ctx.id])?;
            this.db
                .prepare_cached("DELETE FROM recoveries WHERE account=?1")?
                .execute([account])?;
            Ok(())
        })?;
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: MPL-2.0
// A migrated accounts.box contains the sealed manifest. The same store mutations
// can then rotate keys, spend recovery and change the roster and head atomically.
use crate::{
    digest,
    error::{Error, Result, ensure},
    now,
    store::Store,
    valid_id,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

const MIB: i64 = 1024 * 1024;
const BLOCK: usize = 512 * 1024;
const LIFETIME: i64 = 5 * 60 * 1000;

pub enum Reply {
    Json(Value),
    Binary(Vec<u8>),
}

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS sync_support(
            device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, recovering INTEGER
        );
        CREATE TABLE IF NOT EXISTS sync_heads(
            account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS sync_blocks(
            account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            id TEXT NOT NULL, data BLOB NOT NULL, writer TEXT, expires INTEGER,
            PRIMARY KEY(account, id)
        );
        CREATE INDEX IF NOT EXISTS sync_expiry ON sync_blocks(expires) WHERE expires IS NOT NULL;
        CREATE TABLE IF NOT EXISTS sync_usage(id INTEGER PRIMARY KEY, bytes INTEGER, blocks INTEGER);
        INSERT INTO sync_usage
            SELECT 1, (SELECT coalesce(sum(octet_length(box)),0) FROM accounts), 0
            WHERE NOT EXISTS (SELECT 1 FROM sync_usage WHERE id=1);
        CREATE TRIGGER IF NOT EXISTS sync_ceiling BEFORE UPDATE OF bytes ON sync_usage
        WHEN NEW.bytes>OLD.bytes AND NEW.bytes>16*1024*1024*1024 BEGIN
            SELECT RAISE(ABORT,'sync storage limit');
        END;
        CREATE TRIGGER IF NOT EXISTS sync_box_insert AFTER INSERT ON accounts
        WHEN NEW.box IS NOT NULL BEGIN
            UPDATE sync_usage SET bytes=bytes+octet_length(NEW.box) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS sync_box_update AFTER UPDATE OF box ON accounts BEGIN
            UPDATE sync_usage SET bytes=bytes+coalesce(octet_length(NEW.box),0)
                -coalesce(octet_length(OLD.box),0) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS sync_box_delete AFTER DELETE ON accounts
        WHEN OLD.box IS NOT NULL BEGIN
            UPDATE sync_usage SET bytes=bytes-octet_length(OLD.box) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS sync_insert AFTER INSERT ON sync_blocks BEGIN
            UPDATE sync_usage SET bytes=bytes+length(NEW.data), blocks=blocks+1 WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS sync_delete AFTER DELETE ON sync_blocks BEGIN
            UPDATE sync_usage SET bytes=bytes-length(OLD.data), blocks=blocks-1 WHERE id=1;
        END;
    ")?;
    collect(db)
}

pub fn collect(db: &Connection) -> Result<()> {
    // Bound the cleanup in the writer queue even after an extended shutdown.
    db.execute(
        "DELETE FROM sync_blocks WHERE rowid IN (
        SELECT rowid FROM sync_blocks WHERE expires<=? ORDER BY expires LIMIT 16)",
        [now()],
    )?;
    Ok(())
}

fn migrated(db: &Connection, account: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_heads WHERE account=?)",
        [account],
        |r| r.get(0),
    )?)
}

fn supported(db: &Connection, id: &str) -> Result<()> {
    ensure(
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_support WHERE device=?)",
            [id],
            |r| r.get(0),
        )?,
        426,
    )
}

// Remember the last explicit declaration, including pending and offline
// devices. The final upgrade must wake a manager already waiting on status.
pub fn declare(db: &Connection, d: &Value, body: &Value) -> Result<bool> {
    let id = d["id"].as_str().ok_or(Error(403))?;
    let present: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM sync_support WHERE device=?)")?
        .query_row([id], |r| r.get(0))?;
    if present == (body["sync"] == 2) {
        return Ok(false);
    }
    if present {
        db.execute("DELETE FROM sync_support WHERE device=?", [id])?;
    } else {
        db.execute("INSERT INTO sync_support(device) VALUES(?)", [id])?;
    }
    Ok(true)
}

pub fn guard(db: &Connection, d: &Value, action: &str, body: &Value) -> Result<()> {
    let Some(account) = d["account"].as_str() else {
        return Ok(());
    };
    if !matches!(
        action,
        "start" | "read" | "write" | "recovery" | "recover" | "approve" | "remove"
    ) || !migrated(db, account)?
    {
        return Ok(());
    }
    let target = body["id"].as_str().unwrap_or_default();
    match action {
        "approve" if body["key"].is_null() => {
            if body["manager"] == true {
                supported(db, target)?;
            }
            Ok(())
        }
        "remove" => ensure(
            !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices
                WHERE account=? AND id=? AND keyBox IS NOT NULL)",
                [account, target],
                |r| r.get::<_, bool>(0),
            )?,
            426,
        ),
        _ => Err(Error(426)),
    }
}

// The revision alone does not change on manager-only approvals/removals.
fn conversion(db: &Connection, account: &str) -> Result<Option<String>> {
    let mut stmt = db.prepare(
        "SELECT d.id,d.manager,d.keyBox IS NOT NULL,s.device IS NOT NULL
        FROM devices d LEFT JOIN sync_support s ON s.device=d.id
        WHERE d.account=? AND d.expires IS NULL ORDER BY d.id",
    )?;
    let mut rows = stmt.query([account])?;
    let mut roster = String::new();
    while let Some(row) = rows.next()? {
        let manager = row.get::<_, bool>(1)?;
        let reader = row.get::<_, bool>(2)?;
        if (manager || reader) && !row.get::<_, bool>(3)? {
            return Ok(None);
        }
        roster.push_str(&row.get::<_, String>(0)?);
        roster.push(if manager { 'm' } else { '-' });
        roster.push(if reader { 'r' } else { '-' });
    }
    Ok(Some(digest(roster)))
}

pub fn decorate(db: &Connection, d: &Value, result: &mut Value) -> Result<()> {
    let account = d["account"].as_str().unwrap_or_default();
    let current = migrated(db, account)?;
    result["sync"] = json!({ "format": if current {2} else {1} });
    if result["recoveryKey"].is_string() {
        result["sync"]["creator"] = json!(db.query_row(
            "SELECT device FROM recoveries WHERE account=?",
            [account],
            |r| r.get::<_, String>(0)
        )?);
    }
    if !current
        && d["manager"] == 1
        && d["keyBox"].is_string()
        && let Some(token) = conversion(db, account)?
    {
        result["sync"]["convert"] = json!(token);
    }
    Ok(())
}

fn stage(db: &Connection, account: &str, device: &str, bytes: &[u8]) -> Result<Reply> {
    ensure(bytes.len() >= 43 + 28, 400)?;
    ensure(bytes.len() <= 43 + BLOCK, 413)?;
    let (id, data) = bytes.split_at(43);
    let id = std::str::from_utf8(id).map_err(|_| Error(400))?;
    ensure(valid_id(id), 400)?;
    collect(db)?;
    // Include staged and recently retired blocks. Admission and insertion are
    // a single statement so failed uploads cannot grow the store unboundedly.
    let rows = db.execute(
        "INSERT INTO sync_blocks(account,id,data,writer,expires)
        SELECT ?1,?2,?3,?4,?5 FROM sync_usage WHERE id=1
          AND blocks<1000000
          AND (SELECT count(*)<4096 AND coalesce(sum(length(data)),0)+length(?3)<=?6
               FROM sync_blocks WHERE account=?1)",
        params![account, id, data, device, now() + LIFETIME, 128 * MIB],
    )?;
    ensure(rows == 1, 429)?;
    Ok(Reply::Json(Value::Null))
}

fn publish(store: &mut Store, d: &Value, account: &str, device: &str, body: &Value) -> Result<()> {
    let revision = body["revision"].as_i64().ok_or(Error(400))?;
    let epoch = body["epoch"].as_i64().ok_or(Error(400))?;
    let op = body["op"].as_str().ok_or(Error(400))?;
    let converting = op == "convert";
    ensure(migrated(&store.db, account)? != converting, 409)?;
    ensure(
        store.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE id=? AND revision=? AND epoch=?)",
            params![account, revision, epoch],
            |r| r.get(0),
        )?,
        409,
    )?;
    match op {
        "convert" => {
            ensure(d["manager"] == 1, 403)?;
            let token = body["convert"].as_str().ok_or(Error(400))?;
            ensure(
                conversion(&store.db, account)?.as_deref() == Some(token),
                409,
            )?;
        }
        "approve" => {
            ensure(body["key"].is_string(), 400)?;
            supported(&store.db, body["id"].as_str().ok_or(Error(400))?)?;
        }
        "recover" => ensure(body["key"].is_string(), 400)?,
        "write" | "recovery" | "remove" => (),
        _ => return Err(Error(400)),
    }
    let live = body["live"].as_array().ok_or(Error(400))?;
    let manifest = body["box"].as_str().ok_or(Error(400))?;
    ensure(manifest.len() <= MIB as usize && live.len() <= 1024, 413)?;
    ensure(
        !live.is_empty() && live.iter().all(|id| id.as_str().is_some_and(valid_id)),
        400,
    )?;
    let ids = serde_json::to_string(live)?;
    let time = now();
    // The primary key also rules out duplicate IDs in the submitted list.
    let (count, size): (usize, i64) = store.db.query_row(
        "SELECT count(*),coalesce(sum(length(data)),0) FROM sync_blocks
         WHERE account=?1 AND id IN (SELECT value FROM json_each(?2))
           AND ((expires IS NULL AND ?3) OR (writer=?4 AND expires>?5))",
        params![account, ids, op != "remove", device, time],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure(count == live.len(), 409)?;
    ensure(size <= 32 * MIB, 413)?;
    store.dispatch_in_transaction(d, if converting { "write" } else { op }, body)?;
    // Reject a metadata-only mutation mislabeled as a sync commit.
    ensure(
        store.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE id=? AND revision=? AND epoch=?)",
            params![account, revision + 1, epoch + i64::from(op == "remove")],
            |r| r.get(0),
        )?,
        409,
    )?;
    if converting {
        store
            .db
            .execute("INSERT INTO sync_heads VALUES(?)", [account])?;
    }
    store.db.execute(
        "UPDATE sync_blocks SET expires=?3 WHERE account=?1 AND expires IS NULL
        AND id NOT IN (SELECT value FROM json_each(?2))",
        params![account, ids, time + LIFETIME],
    )?;
    store.db.execute(
        "UPDATE sync_blocks SET writer=NULL,expires=NULL WHERE account=?1 AND writer=?3
        AND id IN (SELECT value FROM json_each(?2))",
        params![account, ids, device],
    )?;
    Ok(())
}

// A pending recovery authorizes reads only at the exact proof-bound revision.
pub fn authorize(db: &Connection, d: &Value) -> Result<()> {
    let account = d["account"].as_str().ok_or(Error(403))?;
    let device = d["id"].as_str().ok_or(Error(403))?;
    ensure(
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices d
            JOIN accounts a ON a.id=d.account LEFT JOIN sync_support s ON s.device=d.id
            WHERE d.id=? AND d.account=? AND d.auth=? AND d.manager=? AND d.keyBox IS ? AND
                ((d.expires IS NULL AND d.keyBox IS NOT NULL) OR
                 (d.expires>? AND s.recovering=a.revision)))",
            params![
                device,
                account,
                d["auth"].as_str(),
                d["manager"].as_i64(),
                d["keyBox"].as_str(),
                now()
            ],
            |r| r.get(0),
        )?,
        403,
    )
}

pub fn handle(
    store: &mut Store,
    d: &Value,
    action: &str,
    body: &Value,
    bytes: Option<&[u8]>,
) -> Result<Reply> {
    let account = d["account"].as_str().ok_or(Error(403))?;
    let device = d["id"].as_str().ok_or(Error(403))?;
    let pending = !d["expires"].is_null();
    ensure(bytes.is_some() == (action == "stage"), 415)?;
    if action == "head" {
        ensure(migrated(&store.db, account)?, 409)?;
        if !pending {
            return Ok(Reply::Json(store.dispatch(d, "read", body)?));
        }
        // Use the ordinary proof check outside the publish transaction so a
        // wrong proof increments the durable throttle even on failure.
        let found = store.dispatch(d, "recover", &json!({"proof":body["proof"]}))?;
        store.db.execute(
            "INSERT INTO sync_support(device,recovering) VALUES(?,?)
            ON CONFLICT(device) DO UPDATE SET recovering=excluded.recovering",
            params![device, found["revision"].as_i64().ok_or(Error(500))?],
        )?;
        return Ok(Reply::Json(found));
    }
    let commit = action == "commit" && store.db.is_autocommit();
    if commit {
        store.db.execute_batch("BEGIN IMMEDIATE")?;
    }
    let result = (|| {
        authorize(&store.db, d)?;
        match action {
            "stage" => stage(&store.db, account, device, bytes.ok_or(Error(400))?),
            "block" => {
                let id = body["id"].as_str().ok_or(Error(400))?;
                ensure(valid_id(id), 400)?;
                let block = store
                    .db
                    .query_row(
                        "SELECT data FROM sync_blocks
                    WHERE account=? AND id=? AND writer IS NULL AND (expires IS NULL OR expires>?)",
                        params![account, id, now()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(Error(409))?;
                Ok(Reply::Binary(block))
            }
            "commit" => {
                ensure(pending == (body["op"] == "recover"), 403)?;
                publish(store, d, account, device, body)?;
                if commit {
                    store.db.execute_batch("COMMIT")?;
                }
                Ok(Reply::Json(Value::Null))
            }
            _ => Err(Error(404)),
        }
    })();
    if commit && result.is_err() {
        store.db.execute_batch("ROLLBACK")?;
    }
    result
}

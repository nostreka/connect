// SPDX-License-Identifier: MPL-2.0
//! One sign-in account can start a new Fleet after losing the passphrase. Every
//! Fleet is its own row in `accounts`, so devices, vault and sync never mix. A
//! sign-in account without a row here has only its first Fleet, with the same ID.
use super::*;

pub const RESTORE_MS: i64 = 30 * 86_400_000;
// Replaced Fleets that never had a computer hold nothing to restore.
const EMPTY_FLEETS: i64 = 8;

impl Store {
    pub fn login(&self, fleet: &str) -> Result<String> {
        Ok(self
            .db
            .prepare_cached("SELECT login FROM fleets WHERE id=?")?
            .query_row([fleet], |r| r.get(0))
            .optional()?
            .unwrap_or_else(|| fleet.to_owned()))
    }

    pub fn current_fleet(&self, login: &str) -> Result<String> {
        Ok(self
            .db
            .prepare_cached("SELECT id FROM fleets WHERE login=? AND replacedAt IS NULL")?
            .query_row([login], |r| r.get(0))
            .optional()?
            .unwrap_or_else(|| login.to_owned()))
    }

    pub fn fleets(&self, login: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT id FROM fleets WHERE login=?1 UNION SELECT ?1")?;
        Ok(stmt
            .query_map([login], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(super) fn replaced(&self, fleet: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM fleets WHERE id=? AND replacedAt IS NOT NULL")?
            .exists([fleet])?)
    }

    pub(super) fn mark_joined(&self, fleet: &str) -> Result<()> {
        self.db
            .prepare_cached("UPDATE fleets SET joined=1 WHERE id=? AND joined=0")?
            .execute([fleet])?;
        Ok(())
    }

    // Only a sign-in admits the pending device that calls this. It gets no
    // computer: each one has to move by itself.
    pub(super) fn start_fresh(&self, id: &str, previous: &str, now_ms: i64) -> Result<String> {
        let login = self.login(previous)?;
        ensure(self.current_fleet(&login)? == previous, 409)?;
        ensure(self.state(previous)?.is_some(), 409)?;
        self.db.execute(
            "INSERT OR IGNORE INTO fleets(id,login,createdAt,joined) VALUES(?1,?1,0,1)",
            [&login],
        )?;
        self.db.execute(
            "UPDATE fleets SET replacedAt=?2, restoreUntil=?3 WHERE id=?1",
            params![previous, now_ms, now_ms + RESTORE_MS],
        )?;
        let fleet = crate::random();
        self.db
            .execute("INSERT INTO accounts(id) VALUES(?)", [&fleet])?;
        self.db.execute(
            "INSERT INTO fleets(id,login,createdAt) VALUES(?,?,?)",
            params![fleet, login, now_ms],
        )?;
        self.db
            .execute("UPDATE devices SET account=? WHERE id=?", [&fleet, id])?;
        let mut stmt = self.db.prepare(
            "SELECT id FROM fleets WHERE login=? AND replacedAt IS NOT NULL AND joined=0
             ORDER BY replacedAt DESC, rowid DESC LIMIT -1 OFFSET ?",
        )?;
        let empty = stmt
            .query_map(params![login, EMPTY_FLEETS], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in empty {
            self.erase_fleet(&id)?;
        }
        Ok(fleet)
    }

    fn erase_fleet(&self, id: &str) -> Result<()> {
        erase(&self.db, id).map(|_| ())
    }

    // The vault of a replaced Fleet, for a device of the same sign-in account.
    pub(super) fn old_vault(&self, account: &str, fleet: &str) -> Result<Value> {
        self.restorable(account, fleet, now())?;
        let sealed: Option<String> = self
            .db
            .query_row("SELECT box FROM vaults WHERE account=?", [fleet], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(json!({"box": sealed}))
    }

    fn restorable(&self, account: &str, fleet: &str, now_ms: i64) -> Result<String> {
        let login = self.login(account)?;
        let found = self
            .db
            .prepare_cached(
                "SELECT 1 FROM fleets WHERE id=? AND login=? AND replacedAt IS NOT NULL AND restoreUntil>?",
            )?
            .exists(params![fleet, login, now_ms])?;
        ensure(found, 404)?;
        Ok(login)
    }

    // The old owner's signature proves the passphrase and names the device that
    // asks. A leaked owner key alone belongs to no device here, so it cannot
    // switch Fleets by itself.
    pub fn restore_fleet(&self, d: &Value, body: &Value, instance: &str) -> Result<String> {
        let ctx = DeviceCtx::from_value(d)?;
        let account = ctx.account.ok_or(Error(403))?;
        let req: Restore = serde_json::from_value(body.clone())?;
        ensure(!ctx.operator, 403)?;
        let owner = device_id(&req.public_key)?;
        verify(
            &req.public_key,
            &["nostreka/fleet-restore/1", instance, &req.fleet, ctx.id],
            &req.signature,
        )?;
        let now_ms = now();
        let login = self.restorable(account, &req.fleet, now_ms)?;
        let manages = self
            .db
            .prepare_cached(
                "SELECT 1 FROM devices WHERE id=? AND account=? AND manager=1 AND blocked=0 AND expires IS NULL",
            )?
            .exists([&owner, &req.fleet])?;
        let vaulted: bool =
            self.db
                .query_row("SELECT vaulted FROM devices WHERE id=?", [ctx.id], |r| {
                    r.get(0)
                })?;
        ensure(manages && !vaulted, 403)?;
        let displaced = self.current_fleet(&login)?;
        // Whoever started the later Fleets may be a stranger, so none of them can switch back.
        self.db.execute(
            "UPDATE fleets SET restoreUntil=NULL WHERE login=?1
             AND rowid>(SELECT rowid FROM fleets WHERE id=?2)",
            [&login, &req.fleet],
        )?;
        self.db.execute(
            "UPDATE fleets SET replacedAt=?2, restoreUntil=NULL WHERE id=?1",
            params![displaced, now_ms],
        )?;
        self.db.execute(
            "UPDATE fleets SET replacedAt=NULL, restoreUntil=NULL WHERE id=?",
            [&req.fleet],
        )?;
        self.db.execute(
            "DELETE FROM devices WHERE expires IS NOT NULL AND id!=?1
             AND account IN (SELECT id FROM fleets WHERE login=?2)",
            params![ctx.id, login],
        )?;
        self.db.execute(
            "UPDATE devices SET account=? WHERE id=? AND expires IS NOT NULL",
            [&req.fleet, ctx.id],
        )?;
        Ok(displaced)
    }

    // What a device needs to know about the other Fleets of its sign-in account.
    pub(super) fn describe_fleets(
        &self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        map: &mut Map<String, Value>,
        now_ms: i64,
    ) -> Result<()> {
        let login = self.login(account)?;
        let current = self.current_fleet(&login)?;
        if current != account {
            let (at, restored): (i64, bool) = self.db.query_row(
                "SELECT CASE WHEN old.restoreUntil IS NULL THEN old.replacedAt ELSE new.createdAt END,
                 old.restoreUntil IS NULL FROM fleets old, fleets new WHERE old.id=? AND new.id=?",
                [account, &current],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            map.insert(
                "replacement".into(),
                json!({"at": at, "restored": restored}),
            );
        }
        if !ctx.operator {
            let mut stmt = self.db.prepare_cached(
                "SELECT id, restoreUntil FROM fleets WHERE login=? AND joined=1
                 AND replacedAt IS NOT NULL AND restoreUntil>? ORDER BY replacedAt DESC, rowid DESC",
            )?;
            let old = stmt
                .query_map(params![login, now_ms], |r| {
                    Ok(json!({"id": r.get::<_, String>(0)?, "until": r.get::<_, i64>(1)?}))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !old.is_empty() {
                map.insert("oldFleets".into(), Value::Array(old));
            }
        }
        Ok(())
    }

    // The computer agreed with its own credential and the new owner with theirs.
    pub fn move_operator(
        &self,
        id: &str,
        owner: &str,
        target: &str,
        max_devices: i64,
    ) -> Result<String> {
        let device = self.find(id)?.ok_or(Error(404))?;
        let source = device.account.ok_or(Error(403))?;
        ensure(device.operator == 1 && device.expires.is_none(), 403)?;
        ensure(
            source != target && self.login(&source)? == self.login(target)?,
            409,
        )?;
        let count: i64 = self.db.query_row(
            "SELECT count(*) FROM devices WHERE account=? AND vaulted=0 AND (expires IS NULL OR expires>?)",
            params![target, now()],
            |r| r.get(0),
        )?;
        ensure(count < max_devices, 429)?;
        self.fence_browser_removal(&source, id)?;
        self.db.execute(
            "UPDATE account_updates SET holder=NULL, build=NULL WHERE account=? AND holder=?",
            [&source, id],
        )?;
        self.db.execute(
            "DELETE FROM person_consents WHERE home=?1 OR issuer=?1",
            [id],
        )?;
        self.db.execute("DELETE FROM routes WHERE host=?", [id])?;
        // Computers that stay behind still have to retire their side.
        self.db.execute(
            "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
             WHERE device=?",
            [id],
        )?;
        self.db.execute(
            "UPDATE devices SET account=?, approvedBy=? WHERE id=?",
            [target, owner, id],
        )?;
        self.mark_joined(target)?;
        Ok(source)
    }

    pub fn record_sign_in(&self, id: &str, session: &str) -> Result<()> {
        self.db
            .prepare_cached("UPDATE devices SET signIn=? WHERE id=? AND expires IS NOT NULL")?
            .execute([session, id])?;
        Ok(())
    }

    // After a password change nothing that another session started may finish.
    pub fn end_other_sessions(&mut self, login: &str, session: &str) -> Result<()> {
        let until = now() + crate::clerk::DENY_MS;
        self.db.execute(
            "INSERT OR REPLACE INTO ended_sessions(session,until)
             SELECT DISTINCT signIn, ?3 FROM devices WHERE expires IS NOT NULL AND signIn!=?2
             AND account IN (SELECT id FROM fleets WHERE login=?1 UNION SELECT ?1)",
            params![login, session, until],
        )?;
        self.db.execute(
            "DELETE FROM devices WHERE expires IS NOT NULL AND signIn IS NOT ?2
             AND account IN (SELECT id FROM fleets WHERE login=?1 UNION SELECT ?1)",
            [login, session],
        )?;
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Restore {
    fleet: String,
    #[serde(rename = "publicKey")]
    public_key: String,
    signature: String,
}

// Foreign keys remove hosted routes, update state, push tokens, sync declarations, heads and all block states.
pub(super) fn erase(db: &Connection, id: &str) -> Result<usize> {
    let devices = db.execute("DELETE FROM devices WHERE account=?", [id])?;
    db.execute("DELETE FROM vaults WHERE account=?", [id])?;
    let accounts = db.execute("DELETE FROM accounts WHERE id=?", [id])?;
    Ok(devices + accounts)
}

// SPDX-License-Identifier: MPL-2.0
use super::*;

pub struct PushToken {
    // Each registration gets a new, never reused ID.
    pub id: i64,
    pub token: String,
    pub production: bool,
    pub topic: String,
}

fn valid_token(token: &str) -> bool {
    (32..=200).contains(&token.len())
        && token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_bundle(bundle: &str) -> bool {
    (3..=155).contains(&bundle.len())
        && bundle.contains('.')
        && bundle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

impl Store {
    // One token per device. A token names one app install, so it can move to
    // another device of the same account. Another account gets a bare 409
    // until the holder deregisters or its device is removed.
    pub fn register_push(&mut self, d: &Value, body: &Value) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(!ctx.is_pending(), 403)?;
        let account = ctx.account.ok_or(Error(403))?;
        let fields = body.as_object().ok_or(Error(400))?;
        let token = body["token"]
            .as_str()
            .filter(|t| valid_token(t))
            .ok_or(Error(400))?
            .to_ascii_lowercase();
        let production = match body["environment"].as_str() {
            Some("production") => true,
            Some("development") => false,
            _ => return Err(Error(400)),
        };
        let bundle = body["bundleId"]
            .as_str()
            .filter(|b| valid_bundle(b))
            .ok_or(Error(400))?;
        ensure(fields.len() == 3, 400)?;
        let in_tx = !self.db.is_autocommit();
        self.run_tx(in_tx, |this| {
            let foreign: bool = this
                .db
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM push_tokens p JOIN devices d ON d.id=p.device
                     WHERE p.token=?1 AND d.account IS NOT ?2)",
                )?
                .query_row(params![token, account], |r| r.get(0))?;
            ensure(!foreign, 409)?;
            this.db
                .prepare_cached("DELETE FROM push_tokens WHERE device=?1 OR token=?2")?
                .execute(params![ctx.id, token])?;
            this.db
                .prepare_cached(
                    "INSERT INTO push_tokens(device,token,production,bundle) VALUES(?,?,?,?)",
                )?
                .execute(params![ctx.id, token, production, bundle])?;
            Ok(())
        })
    }

    pub fn unregister_push(&self, d: &Value) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        self.db
            .prepare_cached("DELETE FROM push_tokens WHERE device=?")?
            .execute([ctx.id])?;
        Ok(())
    }

    // APNs reported a token gone. Only that registration ends, never a newer one.
    pub fn expire_push(&self, registration: i64) -> Result<()> {
        self.db
            .prepare_cached("DELETE FROM push_tokens WHERE id=?")?
            .execute([registration])?;
        Ok(())
    }

    // A recipient qualifies only through its own live host or Tet route from
    // an approved, unblocked sender.
    pub fn push_target(&self, host: &str, device: &str) -> Result<Option<PushToken>> {
        let time = now();
        Ok(self
            .db
            .prepare_cached(
                "SELECT p.id, p.token, p.production, p.bundle FROM push_tokens p JOIN devices d ON d.id=p.device
                 WHERE p.device=?2 AND d.blocked=0 AND d.expires IS NULL
                 AND (d.temporaryUntil IS NULL OR d.temporaryUntil>?3)
                 AND (d.sessionLastUsed IS NULL OR d.sessionLastUsed>?4)
                 AND EXISTS (SELECT 1 FROM routes r JOIN devices h ON h.id=r.host
                   WHERE r.host=?1 AND r.device=?2 AND r.pending=0 AND h.blocked=0 AND h.expires IS NULL
                   AND r.service IN ('host','tet') AND (r.temporaryUntil IS NULL OR r.temporaryUntil>?3))",
            )?
            .query_row(params![host, device, time, session_cutoff(time)], |r| {
                Ok(PushToken {
                    id: r.get(0)?,
                    token: r.get(1)?,
                    production: r.get(2)?,
                    topic: r.get(3)?,
                })
            })
            .optional()?)
    }
}

// SPDX-License-Identifier: MPL-2.0
use super::*;

pub struct PushToken {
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
    // One token per device. A token names one app install, so the latest
    // device to register it takes it over.
    pub fn register_push(&self, d: &Value, body: &Value) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(!ctx.is_pending() && ctx.account.is_some(), 403)?;
        let fields = body.as_object().ok_or(Error(400))?;
        let token = body["token"]
            .as_str()
            .filter(|t| valid_token(t))
            .ok_or(Error(400))?;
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
        self.db
            .prepare_cached(
                "INSERT OR REPLACE INTO push_tokens(device,token,production,bundle) VALUES(?,?,?,?)",
            )?
            .execute(params![
                ctx.id,
                token.to_ascii_lowercase(),
                production,
                bundle
            ])?;
        Ok(())
    }

    pub fn unregister_push(&self, d: &Value) -> Result<()> {
        let ctx = DeviceCtx::from_value(d)?;
        self.db
            .prepare_cached("DELETE FROM push_tokens WHERE device=?")?
            .execute([ctx.id])?;
        Ok(())
    }

    // APNs reported the token as gone. Keep a newer registration.
    pub fn expire_push(&self, device: &str, token: &str) -> Result<()> {
        self.db
            .prepare_cached("DELETE FROM push_tokens WHERE device=? AND token=?")?
            .execute([device, token])?;
        Ok(())
    }

    // A recipient qualifies only through its own live host or Tet route from the sender.
    pub fn push_target(&self, host: &str, device: &str) -> Result<Option<PushToken>> {
        let time = now();
        Ok(self
            .db
            .prepare_cached(
                "SELECT p.token, p.production, p.bundle FROM push_tokens p JOIN devices d ON d.id=p.device
                 WHERE p.device=?2 AND d.blocked=0 AND d.expires IS NULL
                 AND (d.temporaryUntil IS NULL OR d.temporaryUntil>?3)
                 AND (d.sessionLastUsed IS NULL OR d.sessionLastUsed>?4)
                 AND EXISTS (SELECT 1 FROM routes r WHERE r.host=?1 AND r.device=?2 AND r.pending=0
                   AND r.service IN ('host','tet') AND (r.temporaryUntil IS NULL OR r.temporaryUntil>?3))",
            )?
            .query_row(params![host, device, time, session_cutoff(time)], |r| {
                Ok(PushToken {
                    token: r.get(0)?,
                    production: r.get(1)?,
                    topic: r.get(2)?,
                })
            })
            .optional()?)
    }
}

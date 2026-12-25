// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::control::Grant;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    id: String,
    home: String,
    peer: String,
    auth: String,
    #[serde(rename = "box")]
    envelope: String,
}

impl Store {
    pub(super) fn consent(
        &self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        limit: i64,
    ) -> Result<Value> {
        ensure(ctx.manager && self.allowed.is_none(), 403)?;
        let Consent {
            id,
            home,
            peer,
            auth,
            envelope,
        } = serde_json::from_value(body.clone())?;
        ensure(
            [&id, &home, &peer, &auth].iter().all(|s| valid_id(s))
                && home != peer
                && encoded(&envelope, 80, 2048),
            400,
        )?;
        let operator = self.find(&home)?.ok_or(Error(403))?;
        let services: Vec<String> = serde_json::from_str(&operator.services)?;
        ensure(
            operator.account.as_deref() == Some(account)
                && operator.approved_by.as_deref() == Some(ctx.id)
                && operator.expires.is_none()
                && operator.operator == 1
                && services.iter().any(|s| s == "tet"),
            403,
        )?;
        self.require_home(account, &home)?;
        let count: i64 = self.db.query_row(
            "SELECT count(*) FROM person_consents p JOIN devices h ON h.id=p.home WHERE h.account=?",
            [account], |r| r.get(0),
        )?;
        ensure(count < limit, 429)?;
        // Do not look up or notify an unconsenting peer, even to confirm it exists.
        self.db.execute(
            "INSERT INTO person_consents VALUES(?,?,?,?,?,?)",
            params![id, home, peer, ctx.id, auth, envelope],
        )?;
        Ok(Value::Null)
    }

    pub(super) fn withdraw(&self, ctx: &DeviceCtx<'_>, account: &str, id: &str) -> Result<Value> {
        let n = self.db.execute(
            "DELETE FROM person_consents WHERE id=?1 AND home IN
            (SELECT id FROM devices WHERE account=?2 AND (?3 OR id=?4))",
            params![id, account, ctx.manager, ctx.id],
        )?;
        ensure(n == 1, 404)?;
        Ok(Value::Null)
    }

    pub(super) fn people(&self, ctx: &DeviceCtx<'_>, account: &str) -> Result<Value> {
        let mut stmt = self.db.prepare_cached(
            "SELECT p.id,p.home,p.peer,p.issuer,m.publicKey,
            CASE WHEN ?1 IN (p.home,p.issuer) THEN p.box END, q.id,d.publicKey
            FROM person_consents p JOIN devices h ON h.id=p.home JOIN devices m ON m.id=p.issuer
            LEFT JOIN person_consents q ON q.home=p.peer AND q.peer=p.home
            LEFT JOIN devices d ON d.id=q.home AND d.account!=h.account
            WHERE h.account=?2 AND (?3 OR (p.home=?1 AND d.id IS NOT NULL))",
        )?;
        let rows = stmt.query_map(params![ctx.id, account, ctx.manager], |r| Ok(json!({
            "id":r.get::<_,String>(0)?, "home":r.get::<_,String>(1)?, "peer":r.get::<_,String>(2)?,
            "issuer":r.get::<_,String>(3)?, "sender":r.get::<_,String>(4)?, "box":r.get::<_,Option<String>>(5)?,
            "other":r.get::<_,Option<String>>(6)?, "publicKey":r.get::<_,Option<String>>(7)?
        })))?;
        Ok(Value::Array(rows.collect::<rusqlite::Result<_>>()?))
    }

    pub fn partners(&self, account: &str) -> Result<HashSet<(String, String)>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT p.id, d.account FROM person_consents p
            JOIN person_consents q ON q.home=p.peer AND q.peer=p.home
            JOIN devices h ON h.id=p.home JOIN devices d ON d.id=q.home
            WHERE h.account=? AND d.account!=h.account",
        )?;
        Ok(stmt
            .query_map([account], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    // The pair is never a service route. Only the single-channel relay can open it.
    pub fn person_pair(&self, id: &str, token: Option<&str>) -> Result<Option<Grant>> {
        let Some((a, b)) = id
            .strip_prefix("person/")
            .and_then(|ids| ids.split_once('/'))
        else {
            return Ok(None);
        };
        if self.allowed.is_some() || !valid_id(a) || !valid_id(b) {
            return Ok(None);
        }
        let row = self
            .db
            .query_row(
                "SELECT h.account,p.home,q.home,p.auth,q.auth FROM person_consents p
            JOIN person_consents q ON q.home=p.peer AND q.peer=p.home
            JOIN devices h ON h.id=p.home JOIN devices d ON d.id=q.home
            WHERE p.id=? AND q.id=? AND p.home<q.home AND h.account!=d.account",
                params![a, b],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((account, host, device, left, right)) = row else {
            return Ok(None);
        };
        let side = match token.map(digest) {
            None => "valid",
            Some(hash) if ct_eq(&hash, &left) => "host",
            Some(hash) if ct_eq(&hash, &right) => "device",
            _ => return Ok(None),
        };
        Ok(Some(Grant {
            session_manage: false,
            browser_session: false,
            account,
            host,
            device,
            service: "person".into(),
            side,
            expires: i64::MAX,
        }))
    }
}

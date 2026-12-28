// SPDX-License-Identifier: MPL-2.0
use super::*;

// The rest of the box is ciphertext. Clients derive its key from this salt.
fn salt(sealed: &str) -> Result<[u8; 32]> {
    URL_SAFE_NO_PAD
        .decode(sealed)
        .ok()
        .and_then(|bytes| bytes.get(..32)?.try_into().ok())
        .ok_or(Error(400))
}

impl Store {
    // Blocking or removing a peer is also a withdrawal. Fence any transaction
    // prepared before that device identity was removed, even if it pairs again.
    pub(super) fn fence_browser_removal(&self, account: &str, id: &str) -> Result<()> {
        self.db.execute(
            "UPDATE vaults SET browserGeneration=browserGeneration+1
             WHERE account=?1 AND browserGeneration>0 AND EXISTS (
               SELECT 1 FROM routes WHERE service='browser' AND pending=0
                 AND (host=?2 OR device=?2 OR issuer=?2)
             )",
            [account, id],
        )?;
        Ok(())
    }

    pub fn browser_generation(&self, account: &str) -> Result<i64> {
        Ok(self
            .db
            .prepare_cached("SELECT browserGeneration FROM vaults WHERE account=?")?
            .query_row([account], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    // Both vault writers compare the exact ciphertext just read. Only a
    // Browser transaction also advances the generation, even on reconciliation.
    // After a passphrase change, a client that opened Fleet before it could
    // still write under the old key, and no passphrase would open the result.
    // Such a write carries the old salt. Until the first change a new salt is
    // fine, because converting an older vault also picks one.
    pub(super) fn replace_vault(
        &self,
        account: &str,
        previous: &str,
        sealed: Option<&str>,
        generation: i64,
        next: i64,
        rekey: bool,
    ) -> Result<()> {
        ensure(valid_id(previous), 400)?;
        let (old, rekeyed): (String, bool) = self
            .db
            .query_row(
                "SELECT box, rekeyed FROM vaults WHERE account=?",
                [account],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error(409))?;
        ensure(digest(&old) == previous, 409)?;
        if let Some(sealed) = sealed {
            if rekey {
                ensure(salt(sealed)? != salt(&old)?, 400)?;
            } else if rekeyed {
                ensure(salt(sealed)? == salt(&old)?, 409)?;
            }
        }
        let changed = self.db.execute(
            "UPDATE vaults SET box=coalesce(?,box), browserGeneration=?, rekeyed=(rekeyed OR ?)
             WHERE account=? AND box=? AND browserGeneration=?",
            params![sealed, next, rekey, account, old, generation],
        )?;
        ensure(changed == 1, 409)
    }

    pub(super) fn browser(
        &mut self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        body: &Value,
        tier: Tier,
    ) -> Result<Value> {
        ensure(ctx.manager, 403)?;
        let fields = body.as_object().ok_or(Error(400))?;
        let previous = body["previous"].as_str().ok_or(Error(400))?;
        let generation = body["generation"]
            .as_i64()
            .filter(|n| (0..MAX_SAFE_INTEGER).contains(n))
            .ok_or(Error(400))?;
        let grants = body["grants"].as_array().ok_or(Error(400))?;
        let withdraw = body["withdraw"].as_array().ok_or(Error(400))?;
        let sealed = match fields.get("box") {
            Some(value) => Some(
                value
                    .as_str()
                    .filter(|s| encoded(s, 40, 64 * 1024))
                    .ok_or(Error(400))?,
            ),
            None => None,
        };
        ensure(fields.len() == 4 + usize::from(sealed.is_some()), 400)?;
        let next = generation + 1;
        self.replace_vault(account, previous, sealed, generation, next, false)?;

        // Leave the old id for the operator to retire. A new route for this
        // pair can coexist with that tombstone, never reuse the live channel.
        let mut retired = HashSet::new();
        for pair in withdraw {
            let host = pair["host"].as_str().ok_or(Error(400))?;
            let device = pair["device"].as_str().ok_or(Error(400))?;
            ensure(
                pair.as_object().is_some_and(|p| p.len() == 2)
                    && valid_id(host)
                    && valid_id(device),
                400,
            )?;
            let (a, b): (String, String) = self
                .db
                .prepare_cached(
                    "SELECT r.hostAuth, r.deviceAuth FROM routes r JOIN devices h ON h.id=r.host
                     WHERE r.host=? AND r.device=? AND r.service='browser' AND r.pending=0 AND h.account=?",
                )?
                .query_row(params![host, device, account], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .ok_or(Error(409))?;
            retired.extend([a, b]);
            self.db.prepare_cached(
                "UPDATE routes SET pending=1, hostAuth=NULL, deviceAuth=NULL, hostBox=NULL, deviceBox=NULL
                 WHERE host=? AND device=? AND service='browser' AND pending=0",
            )?.execute([host, device])?;
        }
        for grant in grants {
            for key in ["hostAuth", "deviceAuth"] {
                ensure(
                    !retired.contains(grant[key].as_str().ok_or(Error(400))?),
                    409,
                )?;
            }
            self.add_route_inner(ctx, account, grant, tier.guidance_routes, Some(next))?;
        }
        // Repeated replacements while a host sleeps must not grow the
        // directory without bound. Never prevent a withdrawal or retirement.
        if !grants.is_empty() {
            let count: i64 = self.db.query_row(
                "SELECT count(*) FROM routes r JOIN devices h ON h.id=r.host
                 WHERE h.account=? AND r.service='browser'",
                [account],
                |r| r.get(0),
            )?;
            ensure(count <= tier.devices * tier.devices, 429)?;
        }
        Ok(json!({"generation":next}))
    }
}

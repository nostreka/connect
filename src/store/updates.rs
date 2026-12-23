// SPDX-License-Identifier: MPL-2.0
use super::*;

#[derive(Clone, serde::Serialize)]
struct Failure {
    build: i64,
    device: Option<String>,
}

impl<'de> serde::Deserialize<'de> for Failure {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Build(i64),
            Detailed { build: i64, device: Option<String> },
        }
        match Raw::deserialize(deserializer)? {
            Raw::Build(build) => Ok(Self {
                build,
                device: None,
            }),
            Raw::Detailed { build, device } => Ok(Self { build, device }),
        }
    }
}

#[derive(Default)]
struct Updates {
    holder: Option<String>,
    build: Option<i64>,
    failed: Vec<Failure>,
}

impl Store {
    pub fn report_build(&self, d: &Value, body: &Value) -> Result<bool> {
        let ctx = DeviceCtx::from_value(d)?;
        ensure(
            ctx.operator && !ctx.is_pending() && ctx.account.is_some(),
            403,
        )?;
        let build = json_safe_nonneg_i64(body.get("build")).ok_or(Error(400))?;
        let changed = self.db.execute(
            "UPDATE devices SET build=?1 WHERE id=?2 AND build IS NOT ?1",
            params![build, ctx.id],
        )? != 0;
        if changed && let Some(account) = ctx.account {
            self.prune_failed(account)?;
        }
        Ok(changed)
    }

    fn newest_build(&self, account: &str) -> Result<Option<i64>> {
        Ok(self.db.query_row(
            "SELECT MAX(build) FROM devices
             WHERE account=? AND operator=1 AND blocked=0 AND expires IS NULL",
            [account],
            |row| row.get(0),
        )?)
    }

    // A host running a newer build means the feed has moved past every older
    // failure, so no host can take those builds again. Forget them.
    fn prune_failed(&self, account: &str) -> Result<()> {
        let Some(newest) = self.newest_build(account)? else {
            return Ok(());
        };
        let mut state = self.account_updates(account)?;
        let before = state.failed.len();
        state.failed.retain(|f| f.build >= newest);
        if state.failed.len() != before {
            self.db.execute(
                "UPDATE account_updates SET failed=? WHERE account=?",
                params![serde_json::to_string(&state.failed)?, account],
            )?;
        }
        Ok(())
    }

    fn account_updates(&self, account: &str) -> Result<Updates> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT holder,build,failed FROM account_updates WHERE account=?")?;
        let mut rows = stmt.query([account])?;
        let Some(row) = rows.next()? else {
            return Ok(Updates::default());
        };
        Ok(Updates {
            holder: row.get(0)?,
            build: row.get(1)?,
            failed: serde_json::from_str(&row.get::<_, String>(2)?)?,
        })
    }

    // The directory writer holds BEGIN IMMEDIATE across the comparison and write.
    pub fn update_slot(&self, d: &Value, body: &Value) -> Result<bool> {
        let ctx = DeviceCtx::from_value(d)?;
        let account = ctx.account.ok_or(Error(403))?;
        ensure(ctx.operator && !ctx.is_pending(), 403)?;
        let fields = body.as_object().ok_or(Error(400))?;
        let build = json_safe_nonneg_i64(fields.get("build")).ok_or(Error(400))?;
        let mut state = self.account_updates(account)?;
        let held = state.holder.as_deref() == Some(ctx.id) && state.build == Some(build);
        match body["op"].as_str() {
            Some("take") if fields.len() == 2 => {
                if held {
                    return Ok(false);
                }
                ensure(
                    state.holder.is_none() && !state.failed.iter().any(|f| f.build == build),
                    409,
                )?;
                self.db.execute(
                    "INSERT INTO account_updates(account,holder,build) VALUES(?1,?2,?3)
                     ON CONFLICT(account) DO UPDATE SET holder=?2,build=?3",
                    params![account, ctx.id, build],
                )?;
            }
            Some("release" | "fail") if fields.len() == 3 => {
                let holder = body["holder"]
                    .as_str()
                    .filter(|s| valid_id(s))
                    .ok_or(Error(400))?;
                ensure(holder == ctx.id, 403)?;
                ensure(held, 409)?;
                if body["op"] == "fail" {
                    state.failed.push(Failure {
                        build,
                        device: Some(ctx.id.to_owned()),
                    });
                }
                self.db.execute(
                    "UPDATE account_updates SET holder=NULL,build=NULL,failed=? WHERE account=?",
                    params![serde_json::to_string(&state.failed)?, account],
                )?;
                self.prune_failed(account)?;
            }
            _ => return Err(Error(400)),
        }
        Ok(true)
    }

    pub(super) fn updates(
        &self,
        ctx: &DeviceCtx<'_>,
        account: &str,
        roster: &[RosterRow],
        overview: bool,
    ) -> Result<Value> {
        let mut state = self.account_updates(account)?;
        let newest = roster
            .iter()
            .filter(|row| row.operator && !row.blocked && row.expires.is_none())
            .filter_map(|row| row.build)
            .max();
        if let Some(newest) = newest {
            state.failed.retain(|f| f.build >= newest);
        }
        let failed_builds: Vec<i64> = state.failed.iter().map(|f| f.build).collect();
        let mut result = json!({"busy": state.holder.is_some(), "failedBuilds": failed_builds});
        let services: Vec<String> = serde_json::from_str(ctx.services)?;
        if overview || services.iter().any(|s| s == "tet") {
            result["holder"] = state
                .holder
                .map_or(Value::Null, |id| json!({"id": id, "build": state.build}));
            result["failures"] = json!(state.failed);
            let mut builds = Map::new();
            for row in roster {
                if row.operator && !row.blocked && row.expires.is_none() {
                    builds.insert(row.id.clone(), json!(row.build));
                }
            }
            result["builds"] = Value::Object(builds);
        }
        Ok(result)
    }
}

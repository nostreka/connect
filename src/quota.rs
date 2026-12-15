// SPDX-License-Identifier: MPL-2.0
//! Charge forwarded bytes, including legacy traffic. A crash can lose unused
//! reservations, never the record of bytes we already allowed onto the network.
use crate::{
    directory::Directory,
    error::{Error, Result, ensure},
    now,
};
use rusqlite::{Connection, params};
use std::time::Instant;
use tokio::sync::Mutex;

pub const MIB: usize = 1024 * 1024;
const DAY: i64 = 86_400_000;

#[derive(Clone, Copy)]
pub struct Limits {
    pub relay: i64,
    pub total: i64,
    pub sync: i64,
    pub sync_total: i64,
}

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS egress(
        day INTEGER NOT NULL,kind TEXT NOT NULL,account TEXT NOT NULL,
        bytes INTEGER NOT NULL, PRIMARY KEY(day,kind,account));",
    )?;
    db.execute("DELETE FROM egress WHERE day<?", [now() / DAY - 1])?;
    Ok(())
}

pub struct Rate {
    credit: f64,
    when: Instant,
}

impl Rate {
    pub fn new(burst: usize) -> Self {
        Self {
            credit: burst as f64,
            when: Instant::now(),
        }
    }
    pub fn take(&mut self, cost: usize, rate: usize, burst: usize) -> bool {
        let at = Instant::now();
        self.credit = (self.credit + at.duration_since(self.when).as_secs_f64() * rate as f64)
            .min(burst as f64);
        self.when = at;
        if self.credit < cost as f64 {
            return false;
        }
        self.credit -= cost as f64;
        true
    }
    pub fn idle(&self) -> u64 {
        self.when.elapsed().as_secs()
    }

    async fn pace(&mut self, cost: usize, rate: usize, burst: usize) {
        while !self.take(cost, rate, burst) {
            let delay = (cost as f64 - self.credit) / rate as f64;
            tokio::time::sleep(std::time::Duration::from_secs_f64(delay)).await;
        }
    }
}

fn reserve(
    db: &Connection,
    account: &str,
    day: i64,
    kind: &str,
    caps: (i64, i64),
    need: i64,
    block: i64,
) -> Result<i64> {
    let tx = db.unchecked_transaction()?;
    let mut available = block.max(need);
    for (owner, limit) in [(account, caps.0), ("", caps.1)] {
        let spent: i64 = tx.query_row(
            "SELECT COALESCE((SELECT bytes FROM egress WHERE day=? AND kind=? AND account=?),0)",
            params![day, kind, owner],
            |r| r.get(0),
        )?;
        available = available.min(limit - spent);
    }
    ensure(available >= need, 429)?;
    for owner in [account, ""] {
        tx.execute(
            "INSERT INTO egress(day,kind,account,bytes) VALUES(?,?,?,?)
            ON CONFLICT(day,kind,account) DO UPDATE SET bytes=bytes+excluded.bytes",
            params![day, kind, owner, available],
        )?;
    }
    tx.commit()?;
    Ok(available)
}

pub fn sync(db: &Connection, limits: Limits, account: &str, bytes: usize) -> Result<()> {
    if bytes != 0 {
        reserve(
            db,
            account,
            now() / DAY,
            "sync",
            (limits.sync, limits.sync_total),
            bytes as i64,
            0,
        )?;
    }
    Ok(())
}

struct Credit {
    day: i64,
    left: i64,
    rate: Rate,
}

pub struct Budget {
    account: String,
    credit: Mutex<Credit>,
}

impl Budget {
    pub fn new(account: &str) -> Self {
        Self {
            account: account.to_string(),
            credit: Mutex::new(Credit {
                day: 0,
                left: 0,
                rate: Rate::new(16 * MIB),
            }),
        }
    }

    pub async fn charge(&self, dir: &Directory, n: usize) -> Result<()> {
        let mut c = self.credit.lock().await;
        // A brief rate burst is backpressure, not exhaustion of the daily allowance.
        c.rate.pace(n + 64, 4 * MIB, 16 * MIB).await;
        dir.relay_rate
            .lock()
            .await
            .pace(n + 64, 64 * MIB, 16 * MIB)
            .await;
        let day = now() / DAY;
        if day != c.day {
            c.day = day;
            c.left = 0;
        }
        if c.left < n as i64 {
            let need = n as i64 - c.left;
            let account = self.account.clone();
            c.left += dir
                .call(move |d| {
                    reserve(
                        &d.store.db,
                        &account,
                        day,
                        "relay",
                        (d.limits.relay, d.limits.total),
                        need,
                        256 * 1024,
                    )
                })
                .await?;
        }
        c.left -= n as i64;
        Ok(())
    }

    // Only on clean teardown of an idle account, after its last data socket has gone.
    pub fn release(&self, db: &Connection) -> Result<()> {
        let mut c = self.credit.try_lock().map_err(|_| Error(503))?;
        if c.left > 0 {
            db.execute("UPDATE egress SET bytes=bytes-? WHERE day=? AND kind='relay' AND account IN ('',?)",
                params![c.left,c.day,self.account])?;
            c.left = 0;
        }
        Ok(())
    }
}

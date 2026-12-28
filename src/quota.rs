// SPDX-License-Identifier: MPL-2.0
//! Charge forwarded bytes, including legacy traffic, and resolve per-account tiers.
//! A crash can lose unused reservations, never the record of bytes we already allowed onto the network.
use crate::{
    directory::Directory,
    error::{Error, Result, ensure},
    now, valid_id,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use std::{collections::HashMap, io, time::Instant};
use tokio::sync::Mutex;

pub const KIB: usize = 1024;
pub const MIB: usize = 1024 * 1024;
const DAY: i64 = 86_400_000;
const GLOBAL_SYNC_MIB: i64 = 16 * 1024;
const GLOBAL_SYNC_BLOCKS: i64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub relay: i64,
    pub sync: i64,
    pub relay_rate: usize,
    pub relay_burst: usize,
    pub devices: i64,
    pub guidance_routes: i64,
    pub sync_live_bytes: i64,
    pub sync_live_blocks: usize,
    pub sync_total_bytes: i64,
    pub sync_total_blocks: i64,
    pub control_clients: usize,
    pub channels: usize,
    pub channels_per_device: usize,
    pub legacy_pairs: usize,
    pub subscriptions: usize,
    pub tickets: usize,
    pub requests_rate: usize,
    pub requests_burst: usize,
    pub opens_rate: usize,
    pub opens_burst: usize,
    pub signals_rate: usize,
    pub signals_burst: usize,
    pub web_links: usize,
}

impl Default for Tier {
    fn default() -> Self {
        Self {
            relay: 1024 * MIB as i64,
            sync: 512 * MIB as i64,
            relay_rate: 4 * MIB,
            relay_burst: 16 * MIB,
            devices: 32,
            guidance_routes: 128,
            sync_live_bytes: 32 * MIB as i64,
            sync_live_blocks: 1024,
            sync_total_bytes: 128 * MIB as i64,
            sync_total_blocks: 4096,
            control_clients: 128,
            channels: 512,
            channels_per_device: 96,
            legacy_pairs: 512,
            subscriptions: 256,
            tickets: 128,
            requests_rate: 128,
            requests_burst: 256,
            opens_rate: 24,
            opens_burst: 96,
            signals_rate: 128 * KIB,
            signals_burst: 512 * KIB,
            // Public pages on this server's domain. The operator picks who may publish.
            web_links: 0,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TierConfig {
    #[serde(default)]
    tiers: HashMap<String, TierPatch>,
    #[serde(default)]
    accounts: HashMap<String, String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TierPatch {
    relay_mib: Option<i64>,
    sync_mib: Option<i64>,
    relay_rate_mib: Option<usize>,
    relay_burst_mib: Option<usize>,
    devices: Option<i64>,
    guidance_routes: Option<i64>,
    sync_live_mib: Option<i64>,
    sync_live_blocks: Option<usize>,
    sync_total_mib: Option<i64>,
    sync_total_blocks: Option<i64>,
    control_clients: Option<usize>,
    channels: Option<usize>,
    channels_per_device: Option<usize>,
    legacy_pairs: Option<usize>,
    subscriptions: Option<usize>,
    tickets: Option<usize>,
    requests_per_sec: Option<usize>,
    requests_burst: Option<usize>,
    opens_per_sec: Option<usize>,
    opens_burst: Option<usize>,
    signals_kib_per_sec: Option<usize>,
    signals_burst_kib: Option<usize>,
    web_links: Option<usize>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn valid_tier_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn scale_i64(value: i64, unit: i64, field: &str, min: i64, max: i64) -> io::Result<i64> {
    if !(min..=max).contains(&value) {
        return Err(invalid(format!("{field} must be between {min} and {max}")));
    }
    value
        .checked_mul(unit)
        .ok_or_else(|| invalid(format!("{field} overflows")))
}

fn scale_usize(
    value: usize,
    unit: usize,
    field: &str,
    min: usize,
    max: usize,
) -> io::Result<usize> {
    if !(min..=max).contains(&value) {
        return Err(invalid(format!("{field} must be between {min} and {max}")));
    }
    value
        .checked_mul(unit)
        .ok_or_else(|| invalid(format!("{field} overflows")))
}

fn bounded_i64(value: i64, field: &str, min: i64, max: i64) -> io::Result<i64> {
    if !(min..=max).contains(&value) {
        return Err(invalid(format!("{field} must be between {min} and {max}")));
    }
    Ok(value)
}

fn bounded_usize(value: usize, field: &str, min: usize, max: usize) -> io::Result<usize> {
    if !(min..=max).contains(&value) {
        return Err(invalid(format!("{field} must be between {min} and {max}")));
    }
    Ok(value)
}

impl Tier {
    fn apply(mut self, patch: &TierPatch, name: &str) -> io::Result<Self> {
        let f = |k: &str| format!("tier '{name}'.{k}");
        if let Some(v) = patch.relay_mib {
            self.relay = scale_i64(v, MIB as i64, &f("relayMib"), 0, i64::MAX / MIB as i64)?;
        }
        if let Some(v) = patch.sync_mib {
            self.sync = scale_i64(v, MIB as i64, &f("syncMib"), 0, i64::MAX / MIB as i64)?;
        }
        if let Some(v) = patch.relay_rate_mib {
            self.relay_rate = scale_usize(v, MIB, &f("relayRateMib"), 1, 1024)?;
        }
        if let Some(v) = patch.relay_burst_mib {
            // Burst must exceed the 64 KiB max frame + 64 B overhead so pacing always terminates.
            self.relay_burst = scale_usize(v, MIB, &f("relayBurstMib"), 1, 1024)?;
        }
        if let Some(v) = patch.devices {
            self.devices = bounded_i64(v, &f("devices"), 1, 10_000)?;
        }
        if let Some(v) = patch.guidance_routes {
            self.guidance_routes = bounded_i64(v, &f("guidanceRoutes"), 0, 100_000)?;
        }
        if let Some(v) = patch.sync_live_mib {
            self.sync_live_bytes = scale_i64(v, MIB as i64, &f("syncLiveMib"), 1, GLOBAL_SYNC_MIB)?;
        }
        if let Some(v) = patch.sync_live_blocks {
            self.sync_live_blocks = bounded_usize(v, &f("syncLiveBlocks"), 1, 65_536)?;
        }
        if let Some(v) = patch.sync_total_mib {
            self.sync_total_bytes =
                scale_i64(v, MIB as i64, &f("syncTotalMib"), 1, GLOBAL_SYNC_MIB)?;
        }
        if let Some(v) = patch.sync_total_blocks {
            self.sync_total_blocks = bounded_i64(v, &f("syncTotalBlocks"), 1, GLOBAL_SYNC_BLOCKS)?;
        }
        if let Some(v) = patch.control_clients {
            self.control_clients = bounded_usize(v, &f("controlClients"), 1, 16_384)?;
        }
        if let Some(v) = patch.channels {
            self.channels = bounded_usize(v, &f("channels"), 1, 65_536)?;
        }
        if let Some(v) = patch.channels_per_device {
            self.channels_per_device = bounded_usize(v, &f("channelsPerDevice"), 1, 65_536)?;
        }
        if let Some(v) = patch.legacy_pairs {
            self.legacy_pairs = bounded_usize(v, &f("legacyPairs"), 0, 16_384)?;
        }
        if let Some(v) = patch.subscriptions {
            self.subscriptions = bounded_usize(v, &f("subscriptions"), 1, 16_384)?;
        }
        if let Some(v) = patch.tickets {
            self.tickets = bounded_usize(v, &f("tickets"), 1, 32_768)?;
        }
        if let Some(v) = patch.requests_per_sec {
            self.requests_rate = bounded_usize(v, &f("requestsPerSec"), 1, 1_000_000)?;
        }
        if let Some(v) = patch.requests_burst {
            self.requests_burst = bounded_usize(v, &f("requestsBurst"), 1, 1_000_000)?;
        }
        if let Some(v) = patch.opens_per_sec {
            self.opens_rate = bounded_usize(v, &f("opensPerSec"), 1, 100_000)?;
        }
        if let Some(v) = patch.opens_burst {
            self.opens_burst = bounded_usize(v, &f("opensBurst"), 1, 100_000)?;
        }
        if let Some(v) = patch.signals_kib_per_sec {
            self.signals_rate = scale_usize(v, KIB, &f("signalsKibPerSec"), 1, 1024 * 1024)?;
        }
        if let Some(v) = patch.signals_burst_kib {
            // Burst must exceed the 48 KiB max signal payload + 64 B overhead.
            self.signals_burst = scale_usize(v, KIB, &f("signalsBurstKib"), 64, 1024 * 1024)?;
        }
        if let Some(v) = patch.web_links {
            self.web_links = bounded_usize(v, &f("webLinks"), 0, 64)?;
        }
        if self.sync_total_bytes < self.sync_live_bytes {
            return Err(invalid(format!(
                "tier '{name}': syncTotalMib must be >= syncLiveMib"
            )));
        }
        if self.sync_total_blocks < self.sync_live_blocks as i64 {
            return Err(invalid(format!(
                "tier '{name}': syncTotalBlocks must be >= syncLiveBlocks"
            )));
        }
        if self.channels_per_device > self.channels {
            return Err(invalid(format!(
                "tier '{name}': channelsPerDevice must be <= channels"
            )));
        }
        Ok(self)
    }
}

#[derive(Clone)]
pub struct Limits {
    pub total: i64,
    pub sync_total: i64,
    pub default: Tier,
    tiers: HashMap<String, Tier>,
    accounts: HashMap<String, String>,
}

impl Limits {
    pub fn parse(
        default_relay: Option<i64>,
        default_sync: Option<i64>,
        total: i64,
        sync_total: i64,
        config_json: Option<&str>,
    ) -> io::Result<Self> {
        let parsed: TierConfig = match config_json {
            Some(text) => serde_json::from_str(text)
                .map_err(|e| invalid(format!("Invalid CONNECT_TIERS_FILE: {e}")))?,
            None => TierConfig::default(),
        };
        for name in parsed.tiers.keys() {
            if !valid_tier_name(name) {
                return Err(invalid(format!("Invalid tier name '{name}'")));
            }
        }
        let mut default = Tier::default();
        if let Some(patch) = parsed.tiers.get("default") {
            default = default.apply(patch, "default")?;
        }
        if let Some(relay) = default_relay {
            default.relay = relay;
        }
        if let Some(sync) = default_sync {
            default.sync = sync;
        }
        let mut tiers = HashMap::with_capacity(parsed.tiers.len() + 1);
        tiers.insert("default".to_owned(), default);
        for (name, patch) in &parsed.tiers {
            if name == "default" {
                continue;
            }
            tiers.insert(name.clone(), default.apply(patch, name)?);
        }
        for (account, tier_name) in &parsed.accounts {
            if !valid_id(account) {
                return Err(invalid(format!(
                    "Invalid account ID in CONNECT_TIERS_FILE: '{account}'"
                )));
            }
            if !tiers.contains_key(tier_name) {
                return Err(invalid(format!(
                    "Unknown tier '{tier_name}' assigned in CONNECT_TIERS_FILE"
                )));
            }
        }
        Ok(Self {
            total,
            sync_total,
            default,
            tiers,
            accounts: parsed.accounts,
        })
    }

    pub fn static_tier(&self, account: &str) -> Option<Tier> {
        self.accounts
            .get(account)
            .and_then(|name| self.tiers.get(name))
            .copied()
    }

    pub fn resolve(&self, db: &Connection, account: &str) -> Result<Tier> {
        if let Some(tier) = self.static_tier(account) {
            return Ok(tier);
        }
        let stored: Option<String> = db
            .prepare_cached("SELECT tier FROM account_tiers WHERE account=?")?
            .query_row([account], |r| r.get(0))
            .optional()?;
        Ok(stored
            .as_deref()
            .and_then(|name| self.tiers.get(name))
            .copied()
            .unwrap_or(self.default))
    }

    pub fn max_sync_live_blocks(&self) -> usize {
        self.tiers
            .values()
            .map(|t| t.sync_live_blocks)
            .max()
            .unwrap_or(self.default.sync_live_blocks)
    }

    pub fn max_devices(&self) -> usize {
        self.tiers
            .values()
            .map(|t| t.devices as usize)
            .max()
            .unwrap_or(self.default.devices as usize)
    }
}

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS egress(
        day INTEGER NOT NULL,kind TEXT NOT NULL,account TEXT NOT NULL,
        bytes INTEGER NOT NULL, PRIMARY KEY(day,kind,account));
        CREATE TABLE IF NOT EXISTS account_tiers(
        account TEXT PRIMARY KEY,tier TEXT NOT NULL,updated INTEGER NOT NULL);",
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

pub fn sync(
    db: &Connection,
    limits: &Limits,
    tier: Tier,
    account: &str,
    bytes: usize,
) -> Result<()> {
    if bytes != 0 {
        reserve(
            db,
            account,
            now() / DAY,
            "sync",
            (tier.sync, limits.sync_total),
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
    guests: bool,
    relay_rate: usize,
    relay_burst: usize,
    credit: Mutex<Credit>,
}

impl Budget {
    pub fn new(account: &str, tier: Tier) -> Self {
        Self {
            account: account.to_string(),
            guests: false,
            relay_rate: tier.relay_rate,
            relay_burst: tier.relay_burst,
            credit: Mutex::new(Credit {
                day: 0,
                left: 0,
                rate: Rate::new(tier.relay_burst),
            }),
        }
    }

    /// Guests of links draw on the account's allowance, but never on more than half
    /// of it. A link passed around must not cut the owner off from their computers.
    pub fn guests(account: &str, tier: Tier) -> Self {
        Self {
            guests: true,
            ..Self::new(account, tier)
        }
    }

    pub async fn charge(&self, dir: &Directory, n: usize) -> Result<()> {
        let mut c = self.credit.lock().await;
        // A brief rate burst is backpressure, not exhaustion of the daily allowance.
        c.rate.pace(n + 64, self.relay_rate, self.relay_burst).await;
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
            let guests = self.guests;
            c.left += dir
                .call(move |d| {
                    let tier = d.tier(&account)?;
                    let mut block = 256 * 1024;
                    if guests {
                        let caps = (tier.relay / 2, i64::MAX);
                        block = reserve(&d.store.db, &account, day, "links", caps, need, block)?;
                    }
                    reserve(
                        &d.store.db,
                        &account,
                        day,
                        "relay",
                        (tier.relay, d.limits.total),
                        need,
                        block,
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
            db.execute("UPDATE egress SET bytes=bytes-? WHERE day=? AND (kind='relay' OR kind='links' AND ?) AND account IN ('',?)",
                params![c.left,c.day,self.guests,self.account])?;
            c.left = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random;

    // Catches regressions in tier inheritance, validation bounds, env overrides and DB precedence.
    #[test]
    fn tiers_inherit_validate_and_resolve_with_static_override() -> Result<()> {
        let static_account = random();
        let db_account = random();
        let unknown_tier_account = random();
        let json = serde_json::json!({
            "tiers": {
                "default": { "devices": 16, "relayMib": 200 },
                "pro": { "relayMib": 2048, "devices": 64, "channels": 1024 },
                "owner": { "relayMib": 51200, "relayRateMib": 32, "relayBurstMib": 32, "devices": 256 }
            },
            "accounts": {
                static_account.clone(): "owner"
            }
        })
        .to_string();
        let limits = Limits::parse(
            Some(500 * MIB as i64),
            None,
            102400 * MIB as i64,
            51200 * MIB as i64,
            Some(&json),
        )
        .unwrap();
        // Explicit env overrides default.relay while preserving other default fields from file.
        assert_eq!(limits.default.relay, 500 * MIB as i64);
        assert_eq!(limits.default.devices, 16);
        assert_eq!(limits.max_devices(), 256);

        let db = Connection::open_in_memory()?;
        init(&db)?;
        db.execute(
            "INSERT INTO account_tiers(account,tier,updated) VALUES(?,?,1),(?,?,1),(?,?,1)",
            params![
                static_account,
                "pro",
                db_account,
                "pro",
                unknown_tier_account,
                "retired"
            ],
        )?;
        // Static config wins over SQLite.
        let owner = limits.resolve(&db, &static_account)?;
        assert_eq!(owner.relay, 51200 * MIB as i64);
        assert_eq!(owner.relay_rate, 32 * MIB);
        assert_eq!(owner.devices, 256);
        // SQLite tier inherits unspecified fields from default (including default.sync).
        let pro = limits.resolve(&db, &db_account)?;
        assert_eq!(pro.relay, 2048 * MIB as i64);
        assert_eq!(pro.sync, limits.default.sync);
        assert_eq!(pro.devices, 64);
        assert_eq!(pro.channels, 1024);
        // Unknown stored tier safely falls back to default.
        assert_eq!(limits.resolve(&db, &unknown_tier_account)?, limits.default);

        // Validation catches bad tier references, unknown fields and inverted bounds.
        assert!(
            Limits::parse(
                None,
                None,
                1024,
                1024,
                Some(r#"{"tiers":{"x":{"nope":1}}}"#)
            )
            .is_err()
        );
        assert!(
            Limits::parse(
                None,
                None,
                1024,
                1024,
                Some(r#"{"tiers":{"x":{"syncLiveMib":64,"syncTotalMib":32}}}"#)
            )
            .is_err()
        );
        assert!(
            Limits::parse(
                None,
                None,
                1024,
                1024,
                Some(r#"{"tiers":{"x":{"channels":64,"channelsPerDevice":96}}}"#)
            )
            .is_err()
        );
        assert!(
            Limits::parse(
                None,
                None,
                1024,
                1024,
                Some(r#"{"tiers":{"x":{"signalsBurstKib":32}}}"#)
            )
            .is_err()
        );
        Ok(())
    }
}

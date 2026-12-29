// SPDX-License-Identifier: MPL-2.0
//! Directory updates, opening a channel and revocation share one ordering.
// One writer orders authority changes. Independent WAL readers copy bulk data.
use crate::{
    clerk::Identity,
    control::{Channel, Endpoint, Tickets},
    error::{Error, Result, ensure},
    guests::Links,
    legacy::Pair,
    moves::Moves,
    now,
    quota::{self, Budget, Limits, Rate, Tier},
    random,
    store::{OwnerBlock, Store},
    sync,
};
use bytes::Bytes;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

type Job = Box<dyn FnOnce(&mut State) + Send>;

#[derive(Clone)]
pub struct Directory {
    jobs: mpsc::Sender<Job>,
    access: mpsc::Sender<Job>,
    readers: Arc<Mutex<Vec<Store>>>,
    available: Arc<Semaphore>,
    pub relay_rate: Arc<tokio::sync::Mutex<Rate>>,
}

impl Directory {
    pub fn spawn(state: State, path: &Path) -> Result<Self> {
        let readers = (0..4)
            .map(|_| Store::reader(path, state.allowed.clone()))
            .collect::<Result<Vec<_>>>()?;
        let (jobs, mut receiver) = mpsc::channel::<Job>(512);
        let (access, mut priority) = mpsc::channel::<Job>(32);
        let runtime = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("directory".into())
            .spawn(move || {
                let mut state = state;
                runtime.block_on(async {
                    loop {
                        tokio::select! {
                            biased;
                            Some(call) = priority.recv() => call(&mut state),
                            Some(call) = receiver.recv() => call(&mut state),
                            else => break,
                        }
                    }
                });
                state.release();
            })
            .map_err(|_| Error(500))?;
        let sender = jobs.downgrade();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(tx) = sender.upgrade() else { break };
                if tx.send(Box::new(State::expire)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            jobs,
            access,
            available: Arc::new(Semaphore::new(readers.len())),
            readers: Arc::new(Mutex::new(readers)),
            relay_rate: Arc::new(tokio::sync::Mutex::new(Rate::new(16 * quota::MIB))),
        })
    }

    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.enqueue(false, f).await
    }

    pub async fn enqueue<T: Send + 'static>(
        &self,
        access: bool,
        f: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let queue = if access { &self.access } else { &self.jobs };
        let (send, recv) = oneshot::channel();
        queue
            .try_send(Box::new(move |d| {
                let _ = send.send(f(d));
            }))
            .map_err(|_| Error(503))?;
        recv.await.map_err(|_| Error(503))?
    }

    // Background work waits for room in the queue instead of failing under load.
    pub async fn wait_call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (send, recv) = oneshot::channel();
        self.jobs
            .send(Box::new(move |d| {
                let _ = send.send(f(d));
            }))
            .await
            .map_err(|_| Error(503))?;
        recv.await.map_err(|_| Error(503))?
    }

    pub async fn request(&self, req: Arc<Request>, wait: bool) -> Result<Reply> {
        let access = matches!(
            req.action.as_str(),
            "remove" | "revoke" | "logout" | "block" | "owner-block" | "browser"
        ) || req.action == "sync/commit" && req.body["op"] == "remove";
        if !matches!(req.action.as_str(), "read" | "sync/block") {
            return self.enqueue(access, move |s| s.request(&req, wait)).await;
        }
        let readers = self.readers.clone();
        let permit = self
            .available
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error(503))?;
        let request = req.clone();
        let (d, reply) = tokio::task::spawn_blocking(move || {
            let mut store = readers.lock().unwrap().pop().unwrap();
            let result = download(&mut store, &request);
            readers.lock().unwrap().push(store);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error(503))??;
        // A revocation, rotation or format conversion may have won the race
        // while a reader was copying bytes. Never publish under stale authority.
        self.call(move |s| {
            let current = s.device(&req.auth)?;
            ensure(current == d, 409)?;
            let account = d["account"].as_str().ok_or(Error(403))?;
            let tier = {
                let room = s.room(account)?;
                ensure(
                    room.requests
                        .take(1, room.tier.requests_rate, room.tier.requests_burst),
                    429,
                )?;
                room.tier
            };
            let n = match &reply {
                Reply::Binary(b) => b.len(),
                Reply::Snapshot(b, _, _, _, _) => {
                    sync::guard(&s.store.db, &d, "read", &req.body)?;
                    if req.binary {
                        b.len()
                    } else {
                        (b.len() * 4).div_ceil(3)
                    }
                }
                _ => {
                    sync::guard(&s.store.db, &d, "read", &req.body)?;
                    // Subscribe on the writer and check for a concurrently
                    // committed revision before sleeping.
                    let rev: i64 = s.store.db.query_row(
                        "SELECT revision FROM accounts WHERE id=?",
                        [account],
                        |r| r.get(0),
                    )?;
                    ensure(req.body["revision"] == rev, 409)?;
                    if wait && req.body["wait"] == true {
                        let room = s.room(account)?;
                        return room.wait(&room.changes, 20_000);
                    }
                    return Ok(reply);
                }
            };
            s.charge_sync(tier, account, n)?;
            Ok(reply)
        })
        .await
    }

    pub async fn cleanup(&self, f: impl FnOnce(&mut State) + Send + 'static) {
        let _ = self.jobs.send(Box::new(f)).await;
    }
}

fn download(store: &mut Store, req: &Request) -> Result<(Value, Reply)> {
    let d = store.device(&req.auth)?;
    let reply = if req.action == "sync/block" {
        let sync::Reply::Binary(b) =
            sync::handle(store, &d, "block", &req.body, None, Tier::default())?
        else {
            return Err(Error(500));
        };
        Reply::Binary(b)
    } else {
        sync::guard(&store.db, &d, "read", &req.body)?;
        let revision = req.body["revision"].as_i64().ok_or(Error(400))?;
        match store.read_binary(&d, revision)? {
            Some((rev, epoch, bytes)) => Reply::Snapshot(
                bytes,
                rev,
                epoch,
                d["keySender"].as_str().ok_or(Error(500))?.into(),
                d["keyBox"].as_str().ok_or(Error(500))?.into(),
            ),
            None => Reply::Json(Value::Null),
        }
    };
    Ok((d, reply))
}

pub struct Room {
    status: watch::Sender<String>,
    operators: watch::Sender<String>,
    pub changes: watch::Sender<String>,
    // Guests learn nothing about the account, so this feed never changes.
    pub guests: watch::Sender<String>,
    pub clients: HashMap<u64, Endpoint>,
    pub channels: HashMap<u32, Channel>,
    pub legacy: HashMap<String, Pair>,
    pub budget: Arc<Budget>,
    pub guest_budget: Arc<Budget>,
    pub guest_opens: Rate,
    pub guest_signals: Rate,
    pub tier: Tier,
    pub opens: Rate,
    pub signals: Rate,
    pub notices: HashMap<String, Rate>,
    requests: Rate,
    pub last_seen: Instant,
    pub next_channel: u32,
}

fn version() -> String {
    random()[..16].to_owned()
}

impl Room {
    // Every Fleet of a sign-in account draws on the same allowance.
    fn new(payer: &str, tier: Tier) -> Self {
        Self {
            status: watch::channel(version()).0,
            operators: watch::channel(version()).0,
            changes: watch::channel(version()).0,
            guests: watch::channel(String::new()).0,
            clients: HashMap::new(),
            channels: HashMap::new(),
            legacy: HashMap::new(),
            budget: Arc::new(Budget::new(payer, tier)),
            guest_budget: Arc::new(Budget::guests(payer, tier)),
            guest_opens: Rate::new(crate::guests::GUESTS),
            guest_signals: Rate::new(tier.signals_burst),
            tier,
            last_seen: Instant::now(),
            opens: Rate::new(tier.opens_burst),
            signals: Rate::new(tier.signals_burst),
            notices: HashMap::new(),
            requests: Rate::new(tier.requests_burst),
            next_channel: 1,
        }
    }

    // Sidebar edits wake its readers. Operators, web tabs and phones never receive the
    // sidebar and only need the directory, presence and grants.
    pub fn directory(&self, quiet: bool) -> &watch::Sender<String> {
        if quiet { &self.operators } else { &self.status }
    }

    pub fn bump(&mut self) {
        self.status.send_replace(version());
        self.operators.send_replace(version());
    }

    pub fn routes(&self, rows: &mut Value) {
        for route in rows.as_array_mut().into_iter().flatten() {
            let id = route["id"].as_str().unwrap_or_default();
            let host = route["host"].as_str().unwrap_or_default();
            let service = route["service"].as_str().unwrap_or_default();
            let online = self.clients.values().any(|ep| ep.serves(host, service));
            let legacy = self.legacy.get(id);
            let mode = if route["contactOnly"] == true {
                "offline"
            } else if online {
                "control"
            } else if legacy.is_some_and(Pair::listening) {
                "legacy"
            } else {
                "offline"
            };
            route["mode"] = json!(mode);
        }
    }

    fn subscribers(&self) -> usize {
        self.status.receiver_count()
            + self.operators.receiver_count()
            + self.changes.receiver_count()
    }

    fn wait(&self, changes: &watch::Sender<String>, ms: i64) -> Result<Reply> {
        // Control sockets share these feeds and have their own admission limit.
        // A storm of legacy polls must leave room for other accounts.
        ensure(self.subscribers() < self.tier.subscriptions, 429)?;
        Ok(Reply::Wait(changes.subscribe(), ms))
    }

    fn idle(&self) -> bool {
        self.clients.is_empty()
            && self.legacy.is_empty()
            && self.channels.is_empty()
            && self.subscribers() == 0
            && self.last_seen.elapsed().as_secs() > 60
    }
}

pub struct State {
    pub store: Store,
    pub rooms: HashMap<String, Room>,
    pub tickets: Tickets,
    pub links: Links,
    pub moves: Moves,
    pub busy: HashSet<String>,
    pub limits: Limits,
    pub instance: String,
    pub salt: String,
    pub origin: String,
    pub stun: Option<String>,
    pub allowed: Option<String>,
    pub push: Option<mpsc::Sender<crate::push::Delivery>>,
    cutoff: i64,
    cleaned: Instant,
}

pub enum Reply {
    Json(Value),
    Created(Value),
    Revoked(String),
    Binary(Vec<u8>),
    Snapshot(Vec<u8>, i64, i64, String, String),
    Wait(watch::Receiver<String>, i64),
}

pub struct Request {
    pub auth: String,
    pub identity: Option<Identity>,
    pub owner_block: Option<OwnerBlock>,
    pub action: String,
    pub body: Value,
    pub bytes: Option<Bytes>,
    pub binary: bool,
}

impl State {
    pub fn open(
        path: &Path,
        origin: String,
        stun: Option<String>,
        allowed: Option<String>,
        limits: Limits,
    ) -> Result<Self> {
        let (store, (instance, salt, cutoff)) = Store::open_with(
            path,
            allowed.clone(),
            |tx, legacy| {
                tx.execute_batch("CREATE TABLE IF NOT EXISTS installation(
            id INTEGER PRIMARY KEY CHECK(id=1),instance TEXT NOT NULL,salt TEXT NOT NULL,cutoff INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS identities(
                external TEXT PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id));
            INSERT OR IGNORE INTO identities SELECT id,id FROM accounts
                WHERE id NOT IN (SELECT id FROM fleets WHERE id!=login);")?;
                tx.execute(
                    "INSERT OR IGNORE INTO installation VALUES(1,?,?,?)",
                    params![random(), origin, if legacy { now() } else { 0 }],
                )?;
                let (instance, salt, cutoff): (String, String, i64) =
                    tx.query_row("SELECT instance,salt,cutoff FROM installation", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?;
                ensure(salt == origin, 409)?;
                sync::init(tx)?;
                quota::init(tx)?;
                Ok((instance, salt, cutoff))
            },
        )?;
        Ok(Self {
            store,
            origin,
            instance,
            salt,
            cutoff,
            allowed,
            stun,
            limits,
            push: None,
            tickets: Tickets::default(),
            links: Links::default(),
            moves: Moves::default(),
            rooms: HashMap::new(),
            busy: HashSet::new(),
            cleaned: Instant::now(),
        })
    }

    pub fn tier(&self, account: &str) -> Result<Tier> {
        if account.is_empty() {
            return Ok(self.limits.default);
        }
        self.limits
            .resolve(&self.store.db, &self.store.login(account)?)
    }

    fn charge_sync(&self, tier: Tier, account: &str, bytes: usize) -> Result<()> {
        let payer = self.store.login(account)?;
        quota::sync(&self.store.db, &self.limits, tier, &payer, bytes)
    }

    pub fn move_devices(&mut self, devices: &[String], owner: &str, target: &str) -> Result<()> {
        let tier = self.tier(target)?;
        let sources = self.access(|s| {
            let mut sources = HashSet::new();
            for id in devices {
                let source = s.store.device_fleet(&s.store.login(target)?, id)?;
                let partners = s.store.partners(&source)?;
                sources.insert(s.store.move_operator(id, owner, target, tier.devices)?);
                for (_, peer) in partners {
                    s.invalidate(&peer)?;
                    s.changed(&peer, "person");
                }
            }
            for source in &sources {
                if let Some(room) = s.rooms.get_mut(source) {
                    room.leave(devices);
                }
                s.invalidate(source)?;
            }
            Ok(sources)
        })?;
        for source in &sources {
            self.changed(source, "remove");
        }
        self.changed(target, "approve");
        Ok(())
    }

    pub fn room(&mut self, account: &str) -> Result<&mut Room> {
        if !self.rooms.contains_key(account) {
            let tier = self.tier(account)?;
            let payer = self.store.login(account)?;
            self.rooms
                .insert(account.to_owned(), Room::new(&payer, tier));
        }
        let r = self.rooms.get_mut(account).unwrap();
        r.last_seen = Instant::now();
        Ok(r)
    }

    fn expire(&mut self) {
        let time = now();
        self.tickets.expire(time);
        // Retire idle sessions and temporary grants through the same removal path.
        // Retry on the next tick if the transaction or reconciliation fails.
        let _ = self.access(|s| {
            for account in s.store.expire_access(time)? {
                if let Some(room) = s.rooms.get_mut(&account) {
                    room.reconcile(&s.store)?;
                    room.bump();
                }
            }
            Ok(())
        });
        self.expire_links();
        self.busy.retain(|account| {
            let Some(room) = self.rooms.get_mut(account) else {
                return false;
            };
            room.expire_channels();
            room.expire_away();
            room.waiting()
        });
        if self.cleaned.elapsed().as_secs() > 60 {
            self.cleaned = Instant::now();
            for device in self.rooms.values().flat_map(Room::recipients) {
                let _ = self.store.record_contact(device);
            }
            let _ = sync::collect(&self.store.db);
            let _ = self
                .store
                .db
                .execute("DELETE FROM ended_sessions WHERE until<=?", [time]);
            let _ = self
                .store
                .db
                .execute("DELETE FROM egress WHERE day<?", [time / 86_400_000 - 1]);
            for room in self.rooms.values_mut() {
                // A bucket idle for a full refill is full again, so forgetting it changes nothing.
                room.notices
                    .retain(|_, rate| rate.idle() < crate::push::REFILL_SECS);
            }
            self.rooms.retain(|_, r| {
                !r.idle()
                    || [&r.budget, &r.guest_budget].into_iter().any(|budget| {
                        Arc::strong_count(budget) != 1 || budget.release(&self.store.db).is_err()
                    })
            });
        }
    }

    // The writer is the sole authority for opens, leases and access changes.
    // Cancel forwarding before COMMIT. A failed COMMIT never revives a binding.
    fn access<T>(&mut self, apply: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.store.db.execute_batch("BEGIN IMMEDIATE")?;
        let result = apply(self).and_then(|v| {
            self.store.db.execute_batch("COMMIT")?;
            Ok(v)
        });
        if result.is_err() {
            let _ = self.store.db.execute_batch("ROLLBACK");
        }
        result
    }

    // A block or device deletion can withdraw a pair in another account’s relay room.
    fn access_with_people<T>(
        &mut self,
        account: &str,
        apply: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        self.access(|s| {
            let partners = s.store.partners(account)?;
            let result = apply(s)?;
            let current = s.store.partners(account)?;
            for (_, peer) in partners.symmetric_difference(&current) {
                s.invalidate(peer)?;
                s.changed(peer, "person");
            }
            Ok(result)
        })
    }

    pub fn release(&mut self) {
        for room in self.rooms.values() {
            let _ = room.budget.release(&self.store.db);
            let _ = room.guest_budget.release(&self.store.db);
        }
    }

    pub fn device(&self, auth: &str) -> Result<Value> {
        self.store.device(auth)
    }

    fn identity(&self, identity: &Identity) -> Result<Identity> {
        ensure(
            identity.expires > now()
                && identity.issued > self.cutoff
                && !self.store.ended(&identity.session)?
                && !self
                    .store
                    .ended(&crate::clerk::closed_account(&identity.account))?,
            401,
        )?;
        let account = self
            .store
            .db
            .query_row(
                "SELECT account FROM identities WHERE external=?",
                [&identity.account],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_else(|| identity.account.clone());
        ensure(self.allowed.as_ref().is_none_or(|a| *a == account), 403)?;
        Ok(Identity {
            account,
            ..identity.clone()
        })
    }

    fn session(&mut self, request: &Request, id: &Identity) -> Result<Reply> {
        let id = self.identity(id)?;
        let login = id.account.as_str();
        let current = self.store.current_fleet(login)?;
        let account = current.as_str();
        let body = &request.body;
        let fields = body.as_object().ok_or(Error(400))?;
        let action = request.action.as_str();
        if !matches!(action, "block" | "logout") {
            let room = self.room(account)?;
            ensure(
                room.requests
                    .take(1, room.tier.requests_rate, room.tier.requests_burst),
                429,
            )?;
        }
        match action {
            "fleet" => {
                ensure(fields.is_empty(), 400)?;
                let devices = self.store.fleet(login, |fleet, device| {
                    self.rooms.get(fleet).is_some_and(|r| r.online(device))
                })?;
                return Ok(Reply::Json(devices));
            }
            "logout" => {
                ensure(fields.is_empty(), 400)?;
                self.store
                    .end_session(&id.session, now() + crate::clerk::DENY_MS)?;
            }
            "signoutothers" => {
                ensure(fields.is_empty(), 400)?;
                self.access(|s| s.store.end_other_sessions(login, &id.session))?;
            }
            "identify" | "block" => {
                let target = body["id"].as_str().ok_or(Error(400))?;
                ensure(fields.len() == 1 && crate::valid_id(target), 400)?;
                if action == "identify" {
                    let tier = self.tier(account)?;
                    self.store.identify(target, account, tier.devices)?;
                    self.store.record_sign_in(target, &id.session)?;
                    self.changed(account, action);
                } else {
                    let account = &self.store.device_fleet(login, target)?;
                    self.access_with_people(account, |s| {
                        s.store.block(account, target)?;
                        s.invalidate(account)
                    })?;
                    self.changed(account, action);
                }
            }
            _ => return Err(Error(404)),
        }
        Ok(Reply::Json(Value::Null))
    }

    fn status(&mut self, d: &Value, body: &Value, wait: bool) -> Result<Reply> {
        validate_wait(body)?;
        self.store
            .record_contact(d["id"].as_str().ok_or(Error(403))?)?;
        let account = d["account"].as_str().unwrap_or_default();
        // A woken poll is evaluated again. Never replay its older build report.
        if wait && body.get("build").is_some() && self.store.report_build(d, body)? {
            self.changed(account, "status");
        }
        if wait && d["expires"].is_null() && !account.is_empty() && body["wait"] == true {
            let room = self.room(account)?;
            let status = room.directory(quiet(d));
            if body["version"] == *status.borrow() {
                return room.wait(status, 20_000);
            }
        }
        let tier = self.tier(account)?;
        let mut result = self.store.dispatch(d, "status", body, tier)?;
        result["fleet"] = json!(1);
        result["browser"] =
            json!({"version": 1, "generation": self.store.browser_generation(account)?});
        result["wire"] = json!(2);
        result["peer"] = json!(1);
        result["sessionManage"] = json!(1);
        result["browserSessions"] = json!(1);
        result["newFleet"] = json!(1);
        result["instance"] = json!(self.instance);
        result["salt"] = json!(self.salt);
        // A device that has just signed in may see what the sign-in page shows.
        if body["summary"] == 1
            && d["operator"] == 0
            && !d["expires"].is_null()
            && !account.is_empty()
        {
            let login = self.store.login(account)?;
            let mut list = self.store.fleet(&login, |fleet, device| {
                self.rooms.get(fleet).is_some_and(|r| r.online(device))
            })?;
            result["blockDevices"] = list["devices"].take();
        }
        sync::decorate(&self.store.db, d, &mut result)?;
        if result["routes"].is_array() {
            if let Some(s) = &self.stun {
                if self.store.stun_off(account)? {
                    result["stunOff"] = json!(true);
                } else {
                    result["stun"] = json!(s);
                }
            }
            let room = self.room(account)?;
            room.routes(&mut result["routes"]);
            if let Some(holder) = result
                .get_mut("updates")
                .and_then(|u| u.get_mut("holder"))
                .and_then(Value::as_object_mut)
                && let Some(id) = holder.get("id").and_then(Value::as_str)
            {
                holder.insert("online".into(), json!(room.online(id)));
            }
            result["version"] = json!(*room.directory(quiet(d)).borrow());
            // Polling every few seconds and after every sidebar edit, a client mostly gets a list
            // that it already has. The token also names what it asked for, which selects the rows.
            let asked = [
                "overview",
                "sessionManage",
                "contactOnly",
                "browserSessions",
            ]
            .map(|name| {
                if body[name] == true || body[name] == 1 {
                    '1'
                } else {
                    '0'
                }
            });
            let directory = format!(
                "{}.{}",
                *room.operators.borrow(),
                asked.iter().collect::<String>()
            );
            let unchanged = body["directory"] == directory;
            result["directory"] = json!(directory);
            if unchanged {
                let fields = result.as_object_mut().ok_or(Error(500))?;
                for name in ["devices", "routes", "contactOnly", "people"] {
                    fields.remove(name);
                }
                fields.insert("unchanged".into(), json!(1));
                return Ok(Reply::Json(result));
            }
            let mut devices = result["devices"].take();
            for device in devices
                .as_array_mut()
                .into_iter()
                .flatten()
                .filter(|v| v["operator"] == true)
            {
                device["online"] = json!(result["routes"].as_array().unwrap().iter().any(
                    |r| r["host"] == device["id"]
                        && r["mode"] != "offline"
                        && r["pending"] == false
                ));
            }
            result["devices"] = devices;
        }
        Ok(Reply::Json(result))
    }

    fn invalidate(&mut self, account: &str) -> Result<()> {
        if let Some(room) = self.rooms.get_mut(account) {
            // Revoking a contact can close several dependent channels.
            room.reconcile(&self.store)?;
        }
        Ok(())
    }

    fn changed(&mut self, account: &str, action: &str) {
        if account.is_empty() {
            return;
        }
        let Some(room) = self.rooms.get_mut(account) else {
            return;
        };
        if matches!(action, "write" | "convert") {
            room.status.send_replace(version());
        } else {
            room.bump();
        }
        if matches!(action, "write" | "convert" | "approve" | "block" | "remove") {
            room.changes.send_replace(version());
        }
    }

    fn owner_block(&mut self, block: &OwnerBlock) -> Result<Reply> {
        ensure(block.instance == self.instance, 403)?;
        let account = self
            .store
            .owner_block_account(&block.owner, &block.public_key)?;
        self.access_with_people(&account, |s| {
            s.store.block(&account, &block.target)?;
            s.invalidate(&account)
        })?;
        self.changed(&account, "block");
        Ok(Reply::Json(Value::Null))
    }

    pub fn request(&mut self, req: &Request, wait: bool) -> Result<Reply> {
        if let Some(id) = &req.identity {
            return self.session(req, id);
        }
        if let Some(block) = &req.owner_block {
            return self.owner_block(block);
        }
        let action = req.action.as_str();
        let body = &req.body;
        if action == "link" {
            return Ok(Reply::Created(self.store.link(&req.auth, body)?));
        }
        let d = match self.device(&req.auth) {
            // A sleeping client can miss the 4003 close. Only the directory's
            // definitive rejection of a well-formed credential carries this signal.
            Err(Error(401)) if action == "status" => {
                return Ok(Reply::Revoked(self.instance.clone()));
            }
            result => result?,
        };
        let account = d["account"].as_str().unwrap_or_default();
        if !account.is_empty()
            && !matches!(action, "revoke" | "remove" | "retire")
            && !(action == "sync/commit" && body["op"] == "remove")
        {
            let room = self.room(account)?;
            ensure(
                room.requests
                    .take(1, room.tier.requests_rate, room.tier.requests_burst),
                429,
            )?;
        }
        if action == "push" {
            self.store.register_push(&d, body)?;
            return Ok(Reply::Json(Value::Null));
        }
        if action == "push/delete" {
            self.store.unregister_push(&d)?;
            return Ok(Reply::Json(Value::Null));
        }
        let tier = self.tier(account)?;
        if action == "updates" {
            if self.access(|s| s.store.update_slot(&d, body))? {
                self.changed(account, action);
            }
            return Ok(Reply::Json(Value::Null));
        }
        if action == "stun" {
            if self.store.set_stun(&d, body)? {
                self.changed(account, action);
            }
            return Ok(Reply::Json(Value::Null));
        }
        if action == "phonekey" {
            if self.store.set_phone_key(&d, body)? {
                self.changed(account, action);
            }
            return Ok(Reply::Json(Value::Null));
        }
        if action == "fleetbox" {
            self.store.clear_fleet_box(&d)?;
            return Ok(Reply::Json(Value::Null));
        }
        if action == "move" {
            return Ok(Reply::Json(self.move_action(&d, body)?));
        }
        if action == "restore" {
            let instance = self.instance.clone();
            let displaced = self.access(|s| s.store.restore_fleet(&d, body, &instance))?;
            let login = self.store.login(&displaced)?;
            for fleet in self.store.fleets(&login)? {
                self.changed(&fleet, "remove");
            }
            return Ok(Reply::Json(Value::Null));
        }
        if action == "vault" {
            let value = self.store.vault(&d, body)?;
            if let Some(sealed) = value["box"].as_str() {
                self.charge_sync(tier, account, sealed.len())?;
            } else {
                self.changed(account, action);
            }
            return Ok(Reply::Json(value));
        }
        if action == "attach" {
            ensure(d["expires"].is_null() && !account.is_empty(), 403)?;
            return self.attach(
                account,
                d["id"].as_str().ok_or(Error(403))?,
                req.auth.clone(),
            );
        }
        if let Some(op) = action.strip_prefix("sync/") {
            let reply = if op == "commit" && body["op"] == "remove" {
                self.access_with_people(account, |s| {
                    let reply = sync::handle(&mut s.store, &d, op, body, None, tier)?;
                    s.invalidate(account)?;
                    Ok(reply)
                })?
            } else {
                sync::handle(&mut self.store, &d, op, body, req.bytes.as_deref(), tier)?
            };
            if op == "commit" {
                self.changed(account, body["op"].as_str().ok_or(Error(400))?);
            }
            return match reply {
                sync::Reply::Json(v) => {
                    if let Some(b) = v["box"].as_str() {
                        self.charge_sync(tier, account, b.len())?;
                    }
                    Ok(Reply::Json(v))
                }
                sync::Reply::Binary(b) => {
                    self.charge_sync(tier, account, b.len())?;
                    Ok(Reply::Binary(b))
                }
            };
        }
        if action == "status" {
            if sync::declare(&self.store.db, &d, body)?
                && !account.is_empty()
                && (d["manager"] == 1 || d["keyBox"].is_string())
            {
                self.room(account)?.status.send_replace(version());
            }
            return self.status(&d, body, wait);
        }
        sync::guard(&self.store.db, &d, action, body)?;
        if action == "write" {
            let revision = body["revision"].as_i64().ok_or(Error(400))?;
            if let Some(b) = &req.bytes {
                self.store.write_binary(&d, revision, b)?;
                self.changed(account, action);
                return Ok(Reply::Json(Value::Null));
            }
        }
        let value = if matches!(action, "browser" | "contactonly" | "grant") {
            self.access(|s| {
                let result = s.store.dispatch_in_transaction(&d, action, body, tier)?;
                s.invalidate(account)?;
                Ok(result)
            })?
        } else if matches!(action, "remove" | "revoke" | "start" | "person") {
            self.access_with_people(account, |s| {
                let result = s.store.dispatch_in_transaction(&d, action, body, tier)?;
                if action == "start" {
                    s.store.db.execute(
                        "INSERT OR IGNORE INTO identities(external,account) VALUES(?1,?1)",
                        params![s.store.login(account)?],
                    )?;
                } else {
                    s.invalidate(account)?;
                }
                Ok(result)
            })?
        } else {
            self.store.dispatch(&d, action, body, tier)?
        };
        self.changed(account, action);
        if let Some(b) = value["box"].as_str() {
            self.charge_sync(tier, account, b.len())?;
        }
        Ok(Reply::Json(value))
    }
}

fn validate_wait(body: &Value) -> Result<()> {
    ensure(
        body.get("wait").is_none_or(Value::is_boolean)
            && ["version", "directory"].iter().all(|name| {
                body.get(name)
                    .is_none_or(|v| v.as_str().is_some_and(|s| s.len() <= 40))
            }),
        400,
    )
}

pub fn quiet(d: &Value) -> bool {
    d["operator"] == 1 || d["session"] == true
}

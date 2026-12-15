// SPDX-License-Identifier: MPL-2.0
//! Directory updates, opening a channel and revocation share one ordering.
// One writer orders authority changes. Independent WAL readers copy bulk data.
use crate::{
    clerk::Identity,
    control::{Channel, Endpoint, Tickets},
    error::{Error, Result, ensure},
    legacy::Pair,
    now,
    quota::{self, Budget, Limits, Rate},
    random,
    store::{self, Store},
    sync,
    web::{Removal, Web},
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

    pub async fn request(&self, req: Arc<Request>, wait: bool) -> Result<Reply> {
        let access = matches!(
            req.action.as_str(),
            "remove" | "revoke" | "logout" | "leave"
        ) || req.action == "sync/commit"
            && matches!(req.body["op"].as_str(), Some("remove" | "recover"));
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
            ensure(s.room(account).requests.take(1, 128, 256), 429)?;
            let n = match &reply {
                Reply::Binary(b) => {
                    if !d["expires"].is_null() {
                        sync::authorize(&s.store.db, &d)?;
                    }
                    b.len()
                }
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
                        let room = s.room(account);
                        return room.wait(&room.changes, 20_000);
                    }
                    return Ok(reply);
                }
            };
            quota::sync(&s.store.db, s.limits, account, n)?;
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
        let sync::Reply::Binary(b) = sync::handle(store, &d, "block", &req.body, None)? else {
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
    pub web_version: watch::Sender<String>,
    pub changes: watch::Sender<String>,
    pub clients: HashMap<u64, Endpoint>,
    pub channels: HashMap<u32, Channel>,
    pub legacy: HashMap<String, Pair>,
    pub budget: Arc<Budget>,
    pub opens: Rate,
    pub signals: Rate,
    requests: Rate,
    pub last_seen: Instant,
    pub next_channel: u32,
}

fn version() -> String {
    random()[..16].to_owned()
}

impl Room {
    fn new(account: &str) -> Self {
        Self {
            status: watch::channel(version()).0,
            operators: watch::channel(version()).0,
            web_version: watch::channel(version()).0,
            changes: watch::channel(version()).0,
            clients: HashMap::new(),
            channels: HashMap::new(),
            legacy: HashMap::new(),
            budget: Arc::new(Budget::new(account)),
            last_seen: Instant::now(),
            opens: Rate::new(96),
            signals: Rate::new(512 * 1024),
            requests: Rate::new(256),
            next_channel: 1,
        }
    }

    // Sidebar edits wake readers. Operators only need the directory, presence and grants.
    pub fn directory(&self, operator: bool) -> &watch::Sender<String> {
        if operator {
            &self.operators
        } else {
            &self.status
        }
    }

    pub fn bump(&mut self, web: bool) {
        self.status.send_replace(version());
        self.operators.send_replace(version());
        if web {
            self.web_version.send_replace(version());
        }
    }

    pub fn routes(&self, rows: &mut Value) {
        for route in rows.as_array_mut().into_iter().flatten() {
            let id = route["id"].as_str().unwrap_or_default();
            let host = route["host"].as_str().unwrap_or_default();
            let service = route["service"].as_str().unwrap_or_default();
            let online = self.clients.values().any(|ep| ep.serves(host, service));
            let legacy = self.legacy.get(id);
            let mode = if online {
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
            + self.web_version.receiver_count()
            + self.changes.receiver_count()
    }

    fn wait(&self, changes: &watch::Sender<String>, ms: i64) -> Result<Reply> {
        // Control sockets share these feeds and have their own admission limit.
        // A storm of legacy polls must leave room for other accounts.
        ensure(self.subscribers() < 256, 429)?;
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
    pub web: Web,
    pub rooms: HashMap<String, Room>,
    pub tickets: Tickets,
    pub busy: HashSet<String>,
    pub limits: Limits,
    pub portal: bool,
    pub instance: String,
    pub salt: String,
    pub origin: String,
    pub stun: Option<String>,
    pub allowed: Option<String>,
    cutoff: i64,
    cleaned: Instant,
}

pub enum Reply {
    Json(Value),
    Created(Value),
    Binary(Vec<u8>),
    Snapshot(Vec<u8>, i64, i64, String, String),
    Wait(watch::Receiver<String>, i64),
}

pub struct Request {
    pub auth: String,
    pub identity: Option<Identity>,
    pub action: String,
    pub body: Value,
    pub bytes: Option<Bytes>,
    pub binary: bool,
}

impl State {
    pub fn open(
        path: &Path,
        origin: String,
        portal: bool,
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
            INSERT OR IGNORE INTO identities SELECT id,id FROM accounts;")?;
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
            portal,
            origin,
            instance,
            salt,
            cutoff,
            allowed,
            stun,
            limits,
            web: Web::default(),
            tickets: Tickets::default(),
            rooms: HashMap::new(),
            busy: HashSet::new(),
            cleaned: Instant::now(),
        })
    }

    pub fn room(&mut self, account: &str) -> &mut Room {
        let r = self
            .rooms
            .entry(account.to_owned())
            .or_insert_with(|| Room::new(account));
        r.last_seen = Instant::now();
        r
    }

    fn drop_tab(&mut self, removal: Removal, code: u16) {
        if let Some(room) = self.rooms.get_mut(&removal.account) {
            for id in removal.routes {
                room.end_route(&id, code);
            }
            room.disconnect_tab(&removal.device, code);
            room.bump(false);
        }
    }

    fn expire(&mut self) {
        let time = now();
        self.tickets.expire(time);
        for item in self.web.expired(time) {
            // Expiring a tab does not revoke the underlying web grant.
            self.drop_tab(item, 4000);
        }
        self.busy.retain(|account| {
            let Some(room) = self.rooms.get_mut(account) else {
                return false;
            };
            room.expire_channels();
            !room.channels.is_empty()
        });
        if self.cleaned.elapsed().as_secs() > 60 {
            self.cleaned = Instant::now();
            let _ = sync::collect(&self.store.db);
            let _ = self
                .store
                .db
                .execute("DELETE FROM ended_sessions WHERE until<=?", [time]);
            let _ = self
                .store
                .db
                .execute("DELETE FROM egress WHERE day<?", [time / 86_400_000 - 1]);
            self.rooms.retain(|_, r| {
                !r.idle()
                    || Arc::strong_count(&r.budget) != 1
                    || r.budget.release(&self.store.db).is_err()
            });
        }
    }

    // The writer is the sole authority for opens, renewals and access changes.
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

    pub fn release(&mut self) {
        for room in self.rooms.values() {
            let _ = room.budget.release(&self.store.db);
        }
    }

    pub fn device(&self, auth: &str) -> Result<Value> {
        let d = self.store.device(auth)?;
        ensure(
            !self.portal || d["web"] != 1 || !d["expires"].is_null(),
            401,
        )?;
        Ok(d)
    }

    fn identity(&self, identity: &Identity) -> Result<Identity> {
        ensure(
            identity.expires > now()
                && identity.issued > self.cutoff
                && !self.store.ended(&identity.session)?,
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

    fn session(&mut self, request: &Request, id: &Identity, wait: bool) -> Result<Reply> {
        let id = self.identity(id)?;
        let account = id.account.as_str();
        let body = &request.body;
        let fields = body.as_object().ok_or(Error(400))?;
        let action = request.action.as_str();
        if !matches!(action, "leave" | "logout") {
            ensure(self.room(account).requests.take(1, 128, 256), 429)?;
        }
        if matches!(action, "hosts" | "open" | "identify" | "check") {
            if action == "hosts" {
                ensure(fields.is_empty(), 400)?;
                return Ok(Reply::Json(json!({"hosts":self.store.hosts(account)?})));
            }
            let target = body["id"].as_str().ok_or(Error(400))?;
            ensure(crate::valid_id(target), 400)?;
            match action {
                "open" => {
                    ensure(fields.len() == 1, 400)?;
                    return Ok(Reply::Json(self.store.open_host(account, target)?));
                }
                "check" => {
                    ensure(!self.portal, 410)?;
                    self.store.check_web(target, account)?;
                }
                _ => {
                    self.store.identify(target, account)?;
                    self.room(account).bump(false);
                }
            }
            return Ok(Reply::Json(Value::Null));
        }
        ensure(self.portal, 404)?;
        if action == "logout" {
            ensure(fields.is_empty(), 400)?;
            self.access(|s| {
                s.store.end_session(&id.session, now() + 305_000)?;
                for item in s.web.release(&id, None)? {
                    s.drop_tab(item, 4003);
                }
                Ok(())
            })?;
            self.room(account).bump(true);
            return Ok(Reply::Json(Value::Null));
        }
        let key = body["publicKey"].as_str().ok_or(Error(400))?;
        if action == "leave" {
            ensure(fields.len() == 1, 400)?;
            for item in self.web.release(&id, Some(key))? {
                self.drop_tab(item, 4003);
            }
            return Ok(Reply::Json(Value::Null));
        }
        if action == "attach" {
            ensure(fields.len() == 1, 400)?;
            let device = store::device_id(key)?;
            let tab = self.web.tab(&device)?;
            ensure(
                tab.identity.session == id.session && tab.identity.account == id.account,
                403,
            )?;
            return self.attach(account, &device, None, Some(id.session));
        }
        ensure(matches!(action, "web" | "renew"), 404)?;
        if action == "web" {
            ensure(
                fields.len() == 1 || fields.len() == 2 && body["session"] == id.session,
                403,
            )?;
        } else {
            ensure(
                fields
                    .keys()
                    .all(|k| matches!(k.as_str(), "publicKey" | "wait" | "version")),
                400,
            )?;
            validate_wait(body)?;
        }
        let (mut value, changed) =
            self.web
                .open(&id, key, action == "renew", self.store.web_grants(account)?)?;
        let stun = self.stun.clone();
        self.room(account);
        let room = self.rooms.get_mut(account).unwrap();
        if changed {
            room.bump(false);
            room.renew_tab(
                &crate::digest(key),
                value["expires"].as_i64().ok_or(Error(500))?,
                &self.web,
            );
        }
        let current = room.web_version.borrow().clone();
        if wait && action == "renew" && body["wait"] == true && body["version"] == current {
            let duration = (id.expires - now() - 25_000).min(20_000);
            if duration >= 500 {
                return room.wait(&room.web_version, duration);
            }
        }
        room.routes(&mut value["routes"]);
        value["version"] = json!(current);
        value["wire"] = json!(2);
        if let Some(stun) = stun {
            value["stun"] = json!(stun);
        }
        Ok(Reply::Json(value))
    }

    fn status(&mut self, d: &Value, body: &Value, wait: bool) -> Result<Reply> {
        validate_wait(body)?;
        let account = d["account"].as_str().unwrap_or_default();
        if wait && d["expires"].is_null() && !account.is_empty() && body["wait"] == true {
            let room = self.room(account);
            let status = room.directory(d["operator"] == 1);
            if body["version"] == *status.borrow() {
                return room.wait(status, 20_000);
            }
        }
        let mut result = self.store.dispatch(d, "status", body)?;
        result["wire"] = json!(2);
        result["instance"] = json!(self.instance);
        result["salt"] = json!(self.salt);
        sync::decorate(&self.store.db, d, &mut result)?;
        if result["routes"].is_array() {
            if let Some(s) = &self.stun {
                result["stun"] = json!(s);
            }
            if self.portal && d["operator"] == 1 {
                result["webSessions"] = json!(self.web.for_operator(
                    account,
                    d["id"].as_str().ok_or(Error(500))?,
                    result["routes"].as_array().unwrap()
                ));
            }
            let room = self.room(account);
            room.routes(&mut result["routes"]);
            result["version"] = json!(*room.directory(d["operator"] == 1).borrow());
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

    fn invalidate(&mut self, account: &str, action: &str, body: &Value) -> Result<()> {
        let valid = self.store.web_grants(account)?;
        let sources = valid
            .iter()
            .filter_map(|row| row["source"].as_str())
            .collect::<HashSet<_>>();
        let dropped = self.web.retain(account, &sources);
        if let Some(room) = self.rooms.get_mut(account) {
            for id in dropped {
                room.end_route(&id, 4003);
            }
            if action == "revoke" {
                room.end_route(body["id"].as_str().ok_or(Error(400))?, 4003);
            } else {
                room.reconcile(&self.store, &self.web)?;
            }
        }
        Ok(())
    }

    fn changed(&mut self, account: &str, action: &str) {
        if account.is_empty() {
            return;
        }
        let grants = matches!(
            action,
            "approve" | "remove" | "grant" | "revoke" | "recover"
        );
        let room = self.room(account);
        if matches!(action, "write" | "convert" | "recovery") {
            room.status.send_replace(version());
        } else {
            room.bump(grants);
        }
        if matches!(
            action,
            "write" | "convert" | "approve" | "remove" | "recovery" | "recover"
        ) {
            room.changes.send_replace(version());
        }
    }

    pub fn request(&mut self, req: &Request, wait: bool) -> Result<Reply> {
        if let Some(id) = &req.identity {
            return self.session(req, id, wait);
        }
        let action = req.action.as_str();
        let body = &req.body;
        if action == "link" {
            return Ok(Reply::Created(self.store.link(&req.auth, body)?));
        }
        let d = self.device(&req.auth)?;
        let account = d["account"].as_str().unwrap_or_default();
        if !account.is_empty()
            && !matches!(action, "revoke" | "remove" | "retire")
            && !(action == "sync/commit" && body["op"] == "remove")
        {
            ensure(self.room(account).requests.take(1, 128, 256), 429)?;
        }
        if action == "attach" {
            ensure(
                d["expires"].is_null() && !account.is_empty() && d["web"] == 0,
                403,
            )?;
            return self.attach(
                account,
                d["id"].as_str().ok_or(Error(403))?,
                Some(req.auth.clone()),
                None,
            );
        }
        if let Some(op) = action.strip_prefix("sync/") {
            let reply =
                if op == "commit" && matches!(body["op"].as_str(), Some("remove" | "recover")) {
                    self.access(|s| {
                        let reply = sync::handle(&mut s.store, &d, op, body, None)?;
                        s.invalidate(account, body["op"].as_str().ok_or(Error(400))?, body)?;
                        Ok(reply)
                    })?
                } else {
                    sync::handle(&mut self.store, &d, op, body, req.bytes.as_deref())?
                };
            if op == "commit" {
                self.changed(account, body["op"].as_str().ok_or(Error(400))?);
            }
            return match reply {
                sync::Reply::Json(v) => {
                    if let Some(b) = v["box"].as_str() {
                        quota::sync(&self.store.db, self.limits, account, b.len())?;
                    }
                    Ok(Reply::Json(v))
                }
                sync::Reply::Binary(b) => {
                    quota::sync(&self.store.db, self.limits, account, b.len())?;
                    Ok(Reply::Binary(b))
                }
            };
        }
        if action == "status" {
            if sync::declare(&self.store.db, &d, body)?
                && !account.is_empty()
                && (d["manager"] == 1 || d["keyBox"].is_string())
            {
                self.room(account).status.send_replace(version());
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
        let value = if matches!(action, "remove" | "revoke" | "start") {
            self.access(|s| {
                let result = s.store.dispatch_in_transaction(&d, action, body)?;
                if action == "start" {
                    s.store.db.execute(
                        "INSERT OR IGNORE INTO identities(external,account) VALUES(?1,?1)",
                        params![account],
                    )?;
                } else {
                    s.invalidate(account, action, body)?;
                }
                Ok(result)
            })?
        } else {
            self.store.dispatch(&d, action, body)?
        };
        if action != "redeem" && !(action == "recover" && body.get("key").is_none()) {
            self.changed(account, action);
        }
        if let Some(b) = value["box"].as_str() {
            quota::sync(&self.store.db, self.limits, account, b.len())?;
        }
        Ok(Reply::Json(value))
    }
}

fn validate_wait(body: &Value) -> Result<()> {
    ensure(
        body.get("wait").is_none_or(Value::is_boolean)
            && body
                .get("version")
                .is_none_or(|v| v.as_str().is_some_and(|s| s.len() <= 40)),
        400,
    )
}

// SPDX-License-Identifier: MPL-2.0
//! Control connection generations own channels. No binding survives either end.
use crate::legacy::Pair;
use crate::{
    digest,
    directory::{Reply, Room, State},
    error::{Error, Result, ensure},
    now, random,
    relay::{Lease, Outbox, Port, Session, live},
    store::Store,
    valid_id,
    web::Web,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};

const LEASE_MS: i64 = 15_000;

enum Kind {
    Device(String),
    Web(String),
    Relay(u64),
}

struct Ticket {
    account: String,
    device: String,
    kind: Kind,
    expires: i64,
}

#[derive(Default)]
pub struct Tickets {
    items: HashMap<String, Ticket>,
    expiry: VecDeque<(i64, String)>,
    counts: HashMap<String, usize>,
}

impl Tickets {
    fn issue(&mut self, account: &str, device: &str, kind: Kind) -> Result<String> {
        self.expire(now());
        ensure(self.expiry.len() < 32_768, 429)?;
        let count = self.counts.entry(account.to_owned()).or_default();
        ensure(*count < 128, 429)?;
        *count += 1;
        let token = random();
        let hash = digest(&token);
        let expires = now() + 15_000;
        self.items.insert(
            hash.clone(),
            Ticket {
                account: account.to_owned(),
                device: device.to_owned(),
                kind,
                expires,
            },
        );
        self.expiry.push_back((expires, hash));
        Ok(token)
    }
    fn take(&mut self, key: &str) -> Option<Ticket> {
        let ticket = self.items.remove(key)?;
        let count = self.counts.get_mut(&ticket.account).unwrap();
        *count -= 1;
        if *count == 0 {
            self.counts.remove(&ticket.account);
        }
        Some(ticket)
    }
    pub fn expire(&mut self, time: i64) {
        while self
            .expiry
            .front()
            .is_some_and(|(expiry, _)| *expiry <= time)
        {
            let (_, key) = self.expiry.pop_front().unwrap();
            self.take(&key);
        }
    }
}

pub struct Endpoint {
    pub out: Outbox,
    device: String,
    services: Vec<String>,
    web: bool,
    expires: i64,
    relay: Option<Port>,
    subscriptions: HashMap<String, (String, String)>,
    watched: Vec<String>,
}

impl Endpoint {
    pub fn serves(&self, device: &str, service: &str) -> bool {
        self.device == device && self.services.iter().any(|s| s == service) && self.out.open()
    }
}

pub struct Grant {
    pub account: String,
    pub host: String,
    pub device: String,
    pub service: String,
    pub side: &'static str,
    pub expires: i64,
}

pub struct Channel {
    pub route: String,
    host: u64,
    device: u64,
    nonce: String,
    lease: Lease,
    accepted: bool,
    limited_until: i64,
}

impl Channel {
    fn peer(&self, id: u64) -> Result<u64> {
        if self.host == id {
            Ok(self.device)
        } else if self.device == id {
            Ok(self.host)
        } else {
            Err(Error(403))
        }
    }
}

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or(Error(400))
}
fn channel(v: &Value) -> Result<u32> {
    v["channel"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(Error(400))
}

impl State {
    pub fn attach(
        &mut self,
        account: &str,
        device: &str,
        auth: Option<String>,
        web: Option<String>,
    ) -> Result<Reply> {
        let kind = match (auth, web) {
            (Some(hash), None) => Kind::Device(hash),
            (None, Some(session)) => Kind::Web(session),
            _ => return Err(Error(403)),
        };
        let ticket = self.tickets.issue(account, device, kind)?;
        Ok(Reply::Json(
            json!({"wire":2,"ticket":ticket,"instance":self.instance,
            "relay":format!("{}/v2/relay",self.origin.replacen("http","ws",1))}),
        ))
    }

    pub fn authorize(&self, id: &str, token: &str, with_tet: Option<&str>) -> Result<Grant> {
        ensure(valid_id(id) && valid_id(token), 403)?;
        let hash = digest(token);
        if let Some((route, identity)) = self.web.route(id) {
            ensure(with_tet.is_none(), 403)?;
            return Ok(Grant {
                account: identity.account.clone(),
                host: route.host.clone(),
                device: route.device.clone(),
                service: route.service.clone(),
                side: route.side(&hash)?,
                expires: identity.expires,
            });
        }
        let side = self
            .store
            .authorize(id, Some(&hash), with_tet, None, self.portal)?
            .ok_or(Error(403))?;
        let (account, host, device, service) = self
            .store
            .db
            .prepare_cached(
                "SELECT h.account,r.host,r.device,r.service
             FROM routes r JOIN devices h ON h.id=r.host WHERE r.id=?",
            )?
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(Grant {
            account,
            host,
            device,
            service,
            side,
            expires: i64::MAX,
        })
    }

    pub fn connect(&mut self, first: &Value, out: Outbox, relay: bool) -> Result<Session> {
        ensure(first["wire"] == 2, 400)?;
        let ticket = self
            .tickets
            .take(&digest(string(first, "ticket")?))
            .ok_or(Error(403))?;
        ensure(
            ticket.expires > now() && relay == matches!(ticket.kind, Kind::Relay(_)),
            403,
        )?;
        let account = ticket.account;
        let device = ticket.device;
        let services: Vec<String> = if first.get("services").is_some() {
            serde_json::from_value(first["services"].clone())?
        } else {
            Vec::new()
        };
        let (web, operator, expires) = match ticket.kind {
            Kind::Device(auth) => {
                let d = self.device(&auth)?;
                ensure(
                    d["account"] == account && d["id"] == device && d["expires"].is_null(),
                    403,
                )?;
                if !services.is_empty() {
                    let allowed: Vec<String> = serde_json::from_str(string(&d, "services")?)?;
                    ensure(
                        d["operator"] == 1
                            && services.len() <= 3
                            && services.iter().all(|s| allowed.contains(s)),
                        403,
                    )?;
                }
                (false, d["operator"] == 1, i64::MAX)
            }
            Kind::Web(session) => {
                let id = &self.web.tab(&device)?.identity;
                ensure(
                    id.session == session && id.account == account && services.is_empty(),
                    403,
                )?;
                (true, false, id.expires)
            }
            Kind::Relay(owner) => {
                let room = self.rooms.get_mut(&account).ok_or(Error(410))?;
                let ep = room.clients.get_mut(&owner).ok_or(Error(410))?;
                ensure(
                    ep.device == device && ep.expires > now() && ep.out.open(),
                    403,
                )?;
                let port = Port::new(out, room.budget.clone());
                if let Some(old) = ep.relay.replace(port.clone()) {
                    old.out.close(4000);
                }
                port.out.event(json!({"type":"ready"}));
                for (id, c) in &room.channels {
                    if c.accepted && c.peer(owner).is_ok() {
                        room.connect_data(*id);
                    }
                }
                return Ok(Session::Data {
                    account,
                    owner,
                    port,
                });
            }
        };
        // Resolve demand before installing the endpoint. A database error
        // must never leave a registered operator without a socket owner.
        let hosting = !services.is_empty();
        let waiting = self
            .room(&account)
            .legacy
            .iter()
            .filter(|(_, pair)| pair.waits())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut visible = Vec::new();
        if hosting {
            for route in waiting {
                let info = self
                    .web
                    .route(&route)
                    .map(|(r, _)| (r.host.clone(), r.service.clone()));
                let info = if info.is_some() {
                    info
                } else {
                    self.store
                        .db
                        .query_row(
                            "SELECT host, service FROM routes WHERE id=? AND pending=0",
                            [&route],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?
                };
                if info.is_some_and(|(h, s)| h == device && services.contains(&s)) {
                    visible.push(route);
                }
            }
        }
        let room = self.room(&account);
        let duplicate = room
            .clients
            .iter()
            .filter(|(_, ep)| {
                ep.device == device
                    && ep.web == web
                    && ((services.is_empty() && ep.services.is_empty())
                        || ep.services.iter().any(|s| services.contains(s)))
            })
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in duplicate {
            room.disconnect(id, 4000);
        }
        ensure(room.clients.len() < 128, 429)?;
        let id = out.id;
        room.clients.insert(
            id,
            Endpoint {
                out: out.clone(),
                device,
                web,
                services,
                expires,
                relay: None,
                subscriptions: HashMap::new(),
                watched: Vec::new(),
            },
        );
        if hosting {
            room.bump(true);
        }
        let events = if web {
            room.web_version.subscribe()
        } else {
            room.directory(operator).subscribe()
        };
        out.event(
            json!({"type":"ready","wire":2,"version":*events.borrow(),"legacy":visible,
            "leaseMs":LEASE_MS,"maxFrame":65536}),
        );
        if hosting {
            room.update_watches();
        }
        Ok(Session::Control {
            account,
            events: Some(events),
        })
    }

    pub fn control(&mut self, account: &str, id: u64, v: &Value) -> Result<()> {
        let kind = string(v, "type")?;
        if kind == "signal" {
            let room = self.rooms.get_mut(account).ok_or(Error(410))?;
            ensure(
                room.signals
                    .take(string(v, "data")?.len() + 64, 128 * 1024, 512 * 1024),
                429,
            )?;
        }
        let room = self.rooms.get(account).ok_or(Error(410))?;
        let ep = room.clients.get(&id).ok_or(Error(410))?;
        ensure(ep.expires > now() && ep.out.open(), 403)?;
        match kind {
            "ticket" => {
                let token = self.tickets.issue(account, &ep.device, Kind::Relay(id))?;
                ep.out.event(json!({"type":"ticket","ticket":token}));
            }
            "subscribe" => {
                let ids = v["ids"].as_array().ok_or(Error(400))?;
                ensure(ids.len() <= 96, 400)?;
                let mut subscriptions = HashMap::new();
                for key in ids {
                    let route = key.as_str().filter(|s| valid_id(s)).ok_or(Error(400))?;
                    let target = if ep.web {
                        self.web
                            .route(route)
                            .filter(|(r, t)| r.device == ep.device && t.account == account)
                            .map(|(r, _)| (r.host.clone(), r.service.clone()))
                    } else {
                        self.store
                            .db
                            .prepare_cached(
                                "SELECT host,service FROM routes
                            WHERE id=? AND device=? AND pending=0 AND service IN ('host','tet')",
                            )?
                            .query_row(params![route, ep.device], |row| {
                                Ok((row.get(0)?, row.get(1)?))
                            })
                            .optional()?
                    };
                    if let Some(target) = target {
                        subscriptions.insert(route.to_owned(), target);
                    }
                }
                let room = self.rooms.get_mut(account).unwrap();
                room.clients.get_mut(&id).unwrap().subscriptions = subscriptions;
                room.update_watches();
            }
            "hint" => {
                let service = string(v, "service")?;
                ensure(ep.serves(&ep.device, service), 403)?;
                for client in room.clients.values() {
                    for (route, (host, kind)) in &client.subscriptions {
                        if host == &ep.device && kind == service {
                            client.out.event(json!({"type":"hint","id":route}));
                        }
                    }
                }
            }
            "open" | "accept" => {
                let route = string(v, "id")?;
                let token = string(v, "token")?;
                let nonce = string(v, "nonce")?;
                ensure(valid_id(nonce) && valid_id(route), 400)?;
                if kind == "accept" {
                    let Some(c) = room.channels.get(&channel(v)?) else {
                        return Ok(());
                    };
                    ensure(c.host == id && c.route == route && !c.accepted, 403)?;
                }
                let supported = v["wire"] == 2
                    && v.get("required").is_none_or(|features| {
                        features
                            .as_array()
                            .is_some_and(|a| a.iter().all(|f| f == "binary"))
                    });
                if !supported && kind == "open" {
                    ep.out.event(json!({"type":"refused","id":route,"request":nonce,"reason":"upgrade_required"}));
                    return Ok(());
                }
                if !supported {
                    self.rooms.get_mut(account).unwrap().close_channel(
                        channel(v)?,
                        4000,
                        "upgrade_required",
                    );
                    return Ok(());
                }
                let grant = match self.authorize(route, token, None) {
                    Err(Error(403)) if kind == "open" => {
                        ep.out.event(
                            json!({"type":"refused","id":route,"request":nonce,"reason":"revoked"}),
                        );
                        return Ok(());
                    }
                    result => result?,
                };
                ensure(grant.account == account, 403)?;
                let room = self.rooms.get_mut(account).unwrap();
                if kind == "open" {
                    room.open(id, route, nonce, &grant)?;
                    self.busy.insert(account.to_owned());
                } else {
                    room.accept(id, channel(v)?, route, nonce, &grant)?;
                }
            }
            "lease" => {
                let challenge = string(v, "challenge")?;
                ensure(!challenge.is_empty() && challenge.len() <= 64, 400)?;
                let requested = v["channels"].as_array().ok_or(Error(400))?;
                ensure(requested.len() <= 512, 400)?;
                let mut granted = Vec::new();
                for n in requested {
                    let Some(key) = n.as_u64().and_then(|v| u32::try_from(v).ok()) else {
                        return Err(Error(400));
                    };
                    let Some(c) = room.channels.get(&key) else {
                        continue;
                    };
                    if c.host != id || !c.accepted || !live(&c.lease) {
                        continue;
                    }
                    let peer = &room.clients[&c.device];
                    if peer.out.open() && peer.expires > now() {
                        c.lease
                            .store((now() + LEASE_MS).min(peer.expires), Ordering::Release);
                        granted.push(key);
                    }
                }
                ep.out
                    .event(json!({"type":"lease","challenge":challenge,"channels":granted}));
            }
            "signal" | "close" | "relay" => {
                let key = channel(v)?;
                let Some(c) = room.channels.get(&key) else {
                    return Ok(());
                };
                let other = c.peer(id)?;
                if kind == "close" {
                    self.rooms.get_mut(account).unwrap().end_channel(key, 4000);
                } else if c.accepted && live(&c.lease) {
                    let peer = &room.clients[&other];
                    if kind == "signal" {
                        let data = string(v, "data")?;
                        ensure(data.len() <= 48 * 1024 && data.is_ascii(), 400)?;
                        peer.out
                            .event(json!({"type":"signal","channel":key,"data":data}));
                    } else if c.limited_until > now() {
                        ep.out.event(
                            json!({"type":"relay_limited","channel":key,"retryAt":c.limited_until}),
                        );
                    } else {
                        if peer.relay.is_none() {
                            peer.out.event(json!({"type":"relay","channel":key}));
                        } else if ep.relay.is_some() {
                            room.connect_data(key);
                        }
                    }
                }
            }
            _ => return Err(Error(400)),
        }
        Ok(())
    }
}

impl Room {
    // The operator sees only the services with at least one current watcher.
    // The directory, never the operator, chooses the recipients of each hint.
    fn update_watches(&mut self) {
        let mut wanted: HashMap<String, Vec<String>> = HashMap::new();
        for endpoint in self.clients.values() {
            for (host, service) in endpoint.subscriptions.values() {
                let list = wanted.entry(host.clone()).or_default();
                if !list.contains(service) {
                    list.push(service.clone());
                }
            }
        }
        for ep in self
            .clients
            .values_mut()
            .filter(|ep| !ep.services.is_empty())
        {
            let services = ep
                .services
                .iter()
                .filter(|s| wanted.get(&ep.device).is_some_and(|v| v.contains(s)))
                .cloned()
                .collect::<Vec<_>>();
            if services != ep.watched {
                ep.out.event(json!({"type":"watch","services":services}));
                ep.watched = services;
            }
        }
    }

    fn open(&mut self, id: u64, route: &str, nonce: &str, g: &Grant) -> Result<()> {
        let client = &self.clients[&id];
        ensure(
            g.side == "device"
                && client.device == g.device
                && client.web == (g.expires != i64::MAX),
            403,
        )?;
        let refuse = |reason: &str| {
            client
                .out
                .event(json!({"type":"refused","id":route,"request":nonce,"reason":reason}));
            Ok(())
        };
        if let Some((key, c)) = self.channels.iter().find(|(_, c)| c.route == route) {
            if c.device == id && c.nonce == nonce {
                client
                    .out
                    .event(json!({"type":"pending","id":route,"request":nonce,"channel":key}));
                return Ok(());
            }
            return refuse("busy");
        }
        let Some((&host, operator)) = self
            .clients
            .iter()
            .find(|(_, e)| e.serves(&g.host, &g.service))
        else {
            return refuse(if self.legacy.get(route).is_some_and(Pair::listening) {
                "legacy"
            } else {
                "offline"
            });
        };
        if self.legacy.contains_key(route) {
            return refuse("busy");
        }
        if self.channels.len() >= 512
            || self.channels.values().filter(|c| c.device == id).count() >= 96
            || !self.opens.take(1, 24, 96)
        {
            return refuse("overloaded");
        }
        let key = self.next_channel;
        self.next_channel = key.checked_add(1).ok_or(Error(503))?;
        self.channels.insert(
            key,
            Channel {
                route: route.to_owned(),
                host,
                device: id,
                nonce: nonce.to_owned(),
                lease: Arc::new(AtomicI64::new((now() + LEASE_MS).min(g.expires))),
                accepted: false,
                limited_until: 0,
            },
        );
        client
            .out
            .event(json!({"type":"pending","id":route,"request":nonce,"channel":key}));
        operator
            .out
            .event(json!({"type":"open","id":route,"channel":key}));
        Ok(())
    }

    fn accept(&mut self, id: u64, key: u32, route: &str, nonce: &str, g: &Grant) -> Result<()> {
        let Some(c) = self.channels.get_mut(&key) else {
            return Ok(());
        };
        ensure(
            g.side == "host"
                && c.host == id
                && c.route == route
                && self.clients[&id].serves(&g.host, &g.service)
                && self.clients[&c.device].device == g.device
                && !c.accepted
                && nonce != c.nonce,
            403,
        )?;
        if !live(&c.lease) || !self.clients[&c.device].out.open() {
            self.end_channel(key, 4000);
            return Ok(());
        }
        c.accepted = true;
        c.lease
            .store((now() + LEASE_MS).min(g.expires), Ordering::Release);
        for (target, peer) in [(id, c.nonce.as_str()), (c.device, nonce)] {
            self.clients[&target]
                .out
                .event(json!({"type":"connected","id":route,"channel":key,"nonce":peer}));
        }
        self.connect_data(key);
        Ok(())
    }

    fn connect_data(&self, key: u32) {
        let c = &self.channels[&key];
        if !live(&c.lease) || c.limited_until > now() {
            return;
        }
        let a = &self.clients[&c.host];
        let b = &self.clients[&c.device];
        if let (Some(left), Some(right)) = (&a.relay, &b.relay) {
            if !left.bind(key, right, c.lease.clone()) {
                return;
            }
            right.bind(key, left, c.lease.clone());
            for ep in [a, b] {
                ep.out.event(json!({"type":"relayed","channel":key}));
            }
        }
    }

    pub fn relay_error(&mut self, owner: u64, key: u32, e: Error) {
        let Some(c) = self.channels.get_mut(&key) else {
            return;
        };
        if c.peer(owner).is_err() {
            return;
        }
        if e.0 == 429 {
            c.limited_until = (now() / 86_400_000 + 1) * 86_400_000;
            for id in [c.host, c.device] {
                let ep = &self.clients[&id];
                if let Some(port) = &ep.relay {
                    port.unbind(key);
                }
                ep.out
                    .event(json!({"type":"relay_limited","channel":key,"retryAt":c.limited_until}));
            }
        } else {
            self.end_channel(key, 4008);
        }
    }

    pub fn drop_relay(&mut self, id: u64, socket: u64) {
        let Some(endpoint) = self.clients.get_mut(&id) else {
            return;
        };
        if endpoint.relay.as_ref().is_none_or(|p| p.out.id != socket) {
            return;
        }
        endpoint.relay = None;
        for (key, c) in &self.channels {
            if let Ok(other) = c.peer(id) {
                let peer = &self.clients[&other];
                if let Some(port) = &peer.relay {
                    port.unbind(*key);
                }
                peer.out.event(json!({"type":"unrelayed","channel":key}));
            }
        }
    }

    fn end_channel(&mut self, key: u32, code: u16) {
        let reason = match code {
            4003 => "revoked",
            4008 => "overloaded",
            _ => "offline",
        };
        self.close_channel(key, code, reason);
    }

    fn close_channel(&mut self, key: u32, code: u16, reason: &str) {
        if let Some(c) = self.channels.remove(&key) {
            c.lease.store(0, Ordering::Release);
            for id in [c.host, c.device] {
                if let Some(ep) = self.clients.get(&id) {
                    if let Some(port) = &ep.relay {
                        port.unbind(key);
                    }
                    ep.out
                        .event(json!({"type":"closed","channel":key,"code":code,"reason":reason}));
                }
            }
        }
    }

    pub fn end_route(&mut self, route: &str, code: u16) {
        self.end_legacy(route, code);
        for ep in self.clients.values_mut() {
            ep.subscriptions.remove(route);
        }
        self.update_watches();
        if let Some(key) = self
            .channels
            .iter()
            .find(|(_, c)| c.route == route)
            .map(|(&k, _)| k)
        {
            self.end_channel(key, code);
        }
    }

    pub fn disconnect(&mut self, id: u64, code: u16) {
        if let Some(ep) = self.clients.remove(&id) {
            ep.out.close(code);
            if let Some(port) = ep.relay {
                port.out.close(code);
            }
            let keys = self
                .channels
                .iter()
                .filter(|(_, c)| c.peer(id).is_ok())
                .map(|(&k, _)| k)
                .collect::<Vec<_>>();
            for key in keys {
                self.end_channel(key, code);
            }
            if !ep.services.is_empty() {
                self.bump(true);
            }
            if !ep.subscriptions.is_empty() {
                self.update_watches();
            }
        }
    }

    pub fn disconnect_tab(&mut self, device: &str, code: u16) {
        let ids = self
            .clients
            .iter()
            .filter(|(_, ep)| ep.device == device && ep.web)
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in ids {
            self.disconnect(id, code);
        }
    }

    pub fn expire_channels(&mut self) {
        let keys = self
            .channels
            .iter()
            .filter(|(_, ch)| !live(&ch.lease))
            .map(|(&k, _)| k)
            .collect::<Vec<_>>();
        for key in keys {
            self.close_channel(key, 4000, "expired");
        }
    }

    pub fn renew_tab(&mut self, device: &str, expires: i64, web: &Web) {
        for ep in self
            .clients
            .values_mut()
            .filter(|e| e.web && e.device == device)
        {
            ep.expires = expires;
        }
        for (id, pair) in &self.legacy {
            if let Some((route, _)) = web.route(id)
                && route.device == device
            {
                pair.renew(expires);
            }
        }
    }

    pub fn reconcile(&mut self, store: &Store, web: &Web) -> Result<()> {
        let mut lost = Vec::new();
        for (&id, ep) in &self.clients {
            if !ep.web
                && !store.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND expires IS NULL)",
                    [&ep.device],
                    |r| r.get::<_, bool>(0),
                )?
            {
                lost.push(id);
            }
        }
        for id in lost {
            self.disconnect(id, 4003);
        }
        let mut retire = Vec::new();
        for route in self
            .legacy
            .keys()
            .chain(self.channels.values().map(|c| &c.route))
            .chain(self.clients.values().flat_map(|ep| ep.subscriptions.keys()))
        {
            if web.route(route).is_some() {
                continue;
            }
            if store.authorize(route, None, None, None, false)?.is_none() {
                retire.push((route.clone(), 4003));
            } else if let Some(tet) = self.legacy.get(route).and_then(Pair::with_tet)
                && store
                    .authorize(route, None, Some(tet), None, false)?
                    .is_none()
            {
                retire.push((route.clone(), 4000));
            }
        }
        for (key, code) in retire {
            self.end_route(&key, code);
        }
        Ok(())
    }
}

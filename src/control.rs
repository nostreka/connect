// SPDX-License-Identifier: MPL-2.0
//! Control endpoints own channels. A recipient that loses its connection keeps
//! them for a while and takes them back with its secret. Everyone else starts over.
use crate::guests::{self, Link};
use crate::legacy::Pair;
use crate::{
    digest,
    directory::{Reply, Room, State, quiet},
    error::{Error, Result, ensure},
    now,
    push::Notice,
    quota::Rate,
    random,
    relay::{Lease, Outbox, Port, Session, live},
    store::Store,
    valid_id,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};

const LEASE_MS: i64 = 15_000;
// How long a peer that lost its connection keeps its channels.
const AWAY_MS: i64 = 180_000;

enum Kind {
    Device(String),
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

// Guests must not use up the tickets of the account whose link they opened.
fn payer(account: &str, device: &str) -> String {
    let guests = if device.starts_with("guest/") {
        "/guests"
    } else {
        ""
    };
    format!("{account}{guests}")
}

impl Tickets {
    fn issue(&mut self, account: &str, device: &str, kind: Kind, limit: usize) -> Result<String> {
        self.expire(now());
        let payer = payer(account, device);
        ensure(self.expiry.len() < 32_768, 429)?;
        let count = self.counts.entry(payer).or_default();
        ensure(*count < limit, 429)?;
        *count += 1;
        let token = random();
        let hash = digest(&token);
        let expires = now() + 30_000;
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
        let payer = payer(&ticket.account, &ticket.device);
        let count = self.counts.get_mut(&payer).unwrap();
        *count -= 1;
        if *count == 0 {
            self.counts.remove(&payer);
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
    relay: Option<Port>,
    subscriptions: HashMap<String, (String, String)>,
    watched: Vec<String>,
    // Keep the original hello even when this credential cannot run parallel tabs.
    requested_web: bool,
    peer: bool,
    session_manage: bool,
    browser_sessions: bool,
    // Both ends of a channel must know how to wait out a lost connection.
    resumes: bool,
    // Lets the next socket of the same recipient take over this endpoint.
    secret: String,
    // Set while the connection is lost: when the endpoint is given up.
    away: Option<i64>,
    // The next control socket brought its own relay socket along.
    moved: bool,
    // What this operator serves to guests, by the digest of the link's token.
    pub links: HashMap<String, Link>,
    // Set for a person who came with a link: the digest of its token.
    pub guest: Option<String>,
    // One of several tabs of a remembered web recipient. Tabs never replace
    // each other and may hold their own channels on the same grant.
    web: bool,
}

impl Endpoint {
    fn present(&self) -> bool {
        self.out.open() || self.away.is_some_and(|until| until > now())
    }

    pub fn serves(&self, device: &str, service: &str) -> bool {
        if self.device != device || !self.out.open() {
            return false;
        }
        match service {
            // A Tet endpoint hosts both protocols. Each channel still needs
            // its own distinct route, proof and encrypted service binding.
            "guidance" => self.services.iter().any(|s| s == "tet"),
            // Host management targets any operator running Seszat (`host` or `tet`).
            // Each channel still needs its own distinct route, proof and encrypted binding.
            "manage" => self.services.iter().any(|s| s == "host" || s == "tet"),
            "share" => !self.links.is_empty(),
            // Presence includes older hosts so an open can report upgrade_required.
            "peer" => !self.requested_web && self.services.iter().any(|s| s == "host"),
            _ => self.services.iter().any(|s| s == service),
        }
    }
}

pub struct Grant {
    pub session_manage: bool,
    pub browser_session: bool,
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
    expires: i64,
    accepted: bool,
    limited_until: i64,
    guest: bool,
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
    pub fn attach(&mut self, account: &str, device: &str, auth: String) -> Result<Reply> {
        let limit = self.tier(account)?.tickets;
        let ticket = self
            .tickets
            .issue(account, device, Kind::Device(auth), limit)?;
        Ok(Reply::Json(
            json!({"wire":2,"ticket":ticket,"instance":self.instance,
            "relay":format!("{}/v2/relay",self.origin.replacen("http","ws",1))}),
        ))
    }

    pub fn publisher(&mut self, hello: &Value) -> Result<crate::links::Publisher> {
        ensure(hello["wire"] == 2, 400)?;
        let ticket = self
            .tickets
            .take(&digest(string(hello, "ticket")?))
            .ok_or(Error(403))?;
        let Kind::Device(auth) = ticket.kind else {
            return Err(Error(403));
        };
        ensure(ticket.expires > now(), 403)?;
        self.may_publish(&auth, &ticket.account)?;
        Ok(crate::links::Publisher {
            tier: self.tier(&ticket.account)?,
            payer: self.store.login(&ticket.account)?,
            account: ticket.account,
            device: ticket.device,
            auth,
        })
    }

    pub fn may_publish(&self, auth: &str, account: &str) -> Result<()> {
        let d = self.device(auth)?;
        ensure(
            d["account"] == account
                && d["operator"] == 1
                && d["expires"].is_null()
                && self.tier(account)?.web_links > 0,
            403,
        )
    }

    pub fn authorize(&self, id: &str, token: &str, with_tet: Option<&str>) -> Result<Grant> {
        ensure(valid_id(id) && valid_id(token), 403)?;
        let hash = digest(token);
        let side = self
            .store
            .authorize(id, Some(&hash), with_tet)?
            .ok_or(Error(403))?;
        let (account, host, device, service, expires, session_manage, browser_session) = self
            .store
            .db
            .prepare_cached(
                "SELECT h.account,r.host,r.device,r.service,coalesce(d.temporaryUntil,r.temporaryUntil),r.sessionManage,r.browserSession
             FROM routes r JOIN devices h ON h.id=r.host JOIN devices d ON d.id=r.device WHERE r.id=?",
            )?
            .query_row([id], |r| {
                let expires: Option<i64> = r.get(4)?;
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, expires, r.get(5)?, r.get(6)?))
            })?;
        Ok(Grant {
            session_manage,
            browser_session,
            account,
            host,
            device,
            service,
            expires: expires.unwrap_or(i64::MAX),
            side,
        })
    }

    pub fn connect(&mut self, first: &Value, out: Outbox, relay: bool) -> Result<Session> {
        ensure(first["wire"] == 2, 400)?;
        if first.get("resume").is_some_and(Value::is_string) {
            if !relay {
                return self.resume(first, out);
            }
            let (account, owner) = self.away(first)?;
            let endpoint = self
                .rooms
                .get_mut(&account)
                .unwrap()
                .clients
                .get_mut(&owner);
            endpoint.unwrap().moved = true;
            return self.join_relay(account, owner, out);
        }
        if first.get("link").is_some() {
            ensure(!relay, 400)?;
            return self.connect_guest(first, out);
        }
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
        let requested_web = match first.get("web") {
            Some(flag) => flag.as_bool().ok_or(Error(400))?,
            None => false,
        };
        let (quiet, web) = match ticket.kind {
            Kind::Device(auth) => {
                let d = self.device(&auth)?;
                ensure(
                    d["account"] == account && d["id"] == device && d["expires"].is_null(),
                    403,
                )?;
                if !services.is_empty() {
                    let allowed: Vec<String> = serde_json::from_str(string(&d, "services")?)?;
                    let mut seen = HashSet::with_capacity(services.len());
                    ensure(
                        d["operator"] == 1
                            && !(requested_web && services.iter().any(|s| s == "browser"))
                            && services.len() <= crate::store::SERVICES.len()
                            && services
                                .iter()
                                .all(|s| seen.insert(s.as_str()) && allowed.contains(s)),
                        403,
                    )?;
                }
                // The hello only asks for tabs. The directory grants them to a
                // remembered plain recipient: never an operator (route hosts are
                // operators), manager, sidebar or temporary tab.
                let web = requested_web
                    && services.is_empty()
                    && d["operator"] == 0
                    && d["manager"] == 0
                    && d["keyBox"].is_null()
                    && self.store.db.query_row(
                        "SELECT temporaryUntil IS NULL FROM devices WHERE id=?",
                        [&device],
                        |r| r.get(0),
                    )?;
                (quiet(&d), web)
            }
            Kind::Relay(owner) => {
                let room = self.rooms.get(&account).ok_or(Error(410))?;
                let ep = room.clients.get(&owner).ok_or(Error(410))?;
                ensure(ep.device == device && ep.out.open(), 403)?;
                return self.join_relay(account, owner, out);
            }
        };
        // Resolve demand before installing the endpoint. A database error
        // must never leave a registered operator without a socket owner.
        let hosting = !services.is_empty();
        let waiting = self
            .room(&account)?
            .legacy
            .iter()
            .filter(|(_, pair)| pair.waits())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut visible = Vec::new();
        if hosting {
            for route in waiting {
                let info: Option<(String, String)> = self
                    .store
                    .db
                    .query_row(
                        "SELECT host, service FROM routes WHERE id=? AND pending=0",
                        [&route],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if info.is_some_and(|(h, s)| h == device && services.contains(&s)) {
                    visible.push(route);
                }
            }
        }
        let room = self.room(&account)?;
        let duplicate = room
            .clients
            .iter()
            .filter(|(_, ep)| {
                ep.device == device
                    && !(web && ep.web)
                    && ((services.is_empty() && ep.services.is_empty())
                        || ep.services.iter().any(|s| services.contains(s)))
            })
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in duplicate {
            room.disconnect(id, 4000);
        }
        // Tabs of one recipient must leave room for the account's hosts.
        ensure(
            room.clients.len() < room.tier.control_clients
                && room
                    .clients
                    .values()
                    .filter(|ep| ep.device == device)
                    .count()
                    < 16,
            429,
        )?;
        let id = out.id;
        let secret = random();
        let resumes = first["resumes"] == 1;
        room.clients.insert(
            id,
            Endpoint {
                out: out.clone(),
                device,
                services,
                relay: None,
                subscriptions: HashMap::new(),
                watched: Vec::new(),
                requested_web,
                peer: first["peer"] == 1,
                session_manage: first["sessionManage"] == 1,
                browser_sessions: first["browserSessions"] == 1,
                resumes,
                secret: secret.clone(),
                away: None,
                moved: false,
                links: HashMap::new(),
                guest: None,
                web,
            },
        );
        if hosting {
            room.bump();
        }
        let events = room.directory(quiet).subscribe();
        let mut ready = json!({"type":"ready","wire":2,"version":*events.borrow(),"legacy":visible,
            "leaseMs":LEASE_MS,"maxFrame":65536});
        if resumes && !hosting {
            ready["resume"] = json!(format!("{account}.{secret}"));
            ready["resumeMs"] = json!(AWAY_MS);
        }
        if hosting {
            ready["links"] = json!(1);
        }
        self.offer_relay(first, &account, id, &mut ready);
        // Peers drop a connection that starts with anything else.
        out.event(ready);
        if hosting {
            self.room(&account)?.update_watches();
        }
        Ok(Session::Control {
            account,
            owner: id,
            events: Some(events),
        })
    }

    // The token in the link is the whole credential. It opens one channel to the
    // operator that announced it, and nothing of the account.
    fn connect_guest(&mut self, first: &Value, out: Outbox) -> Result<Session> {
        let auth = digest(string(first, "link")?);
        let (_, account, _) = self.link(&auth).ok_or(Error(403))?;
        let account = account.to_owned();
        let stun = match &self.stun {
            Some(stun) if !self.store.stun_off(&account)? => Some(stun.clone()),
            _ => None,
        };
        let room = self.room(&account)?;
        ensure(
            room.clients.len() < room.tier.control_clients
                && room.clients.values().filter(|e| e.guest.is_some()).count() < guests::GUESTS,
            429,
        )?;
        let id = out.id;
        let secret = random();
        let resumes = first["resumes"] == 1;
        room.clients.insert(
            id,
            Endpoint {
                out: out.clone(),
                device: format!("guest/{}", random()),
                services: Vec::new(),
                relay: None,
                subscriptions: HashMap::new(),
                watched: Vec::new(),
                requested_web: true,
                peer: false,
                session_manage: false,
                browser_sessions: false,
                resumes,
                secret: secret.clone(),
                away: None,
                moved: false,
                links: HashMap::new(),
                guest: Some(auth),
                web: true,
            },
        );
        let events = room.guests.subscribe();
        let mut ready =
            json!({"type":"ready","wire":2,"version":"","leaseMs":LEASE_MS,"maxFrame":65536});
        if let Some(stun) = stun {
            ready["stun"] = json!(stun);
        }
        if resumes {
            ready["resume"] = json!(format!("{account}.{secret}"));
            ready["resumeMs"] = json!(AWAY_MS);
        }
        self.offer_relay(first, &account, id, &mut ready);
        out.event(ready);
        self.busy.insert(account.clone());
        Ok(Session::Control {
            account,
            owner: id,
            events: Some(events),
        })
    }

    fn guest_grant(&self, room: &str, id: u64, route: &str, token: &str) -> Result<Grant> {
        let auth = digest(token);
        let (link, account, owner) = self.link(&auth).ok_or(Error(403))?;
        let clients = &self.rooms[room].clients;
        let ep = &clients[&id];
        let side = if id == owner { "host" } else { "device" };
        ensure(
            link.id == route
                && account == room
                && (side == "host" || ep.guest.as_ref() == Some(&auth)),
            403,
        )?;
        Ok(Grant {
            session_manage: false,
            browser_session: false,
            account: room.to_owned(),
            host: clients[&owner].device.clone(),
            device: ep.device.clone(),
            service: "share".to_owned(),
            side,
            expires: link.expires,
        })
    }

    fn join_relay(&mut self, account: String, owner: u64, out: Outbox) -> Result<Session> {
        let room = self.rooms.get_mut(&account).ok_or(Error(410))?;
        room.leave_relay(owner);
        let port = Port::new(out);
        room.clients.get_mut(&owner).ok_or(Error(410))?.relay = Some(port.clone());
        port.out.event(json!({"type":"ready"}));
        for (id, c) in &room.channels {
            if c.accepted && c.peer(owner).is_ok() {
                room.connect_data(*id);
            }
        }
        Ok(Session::Data {
            account,
            owner,
            port,
        })
    }

    // Spares a round trip: the peer already said it will want the relay. Without
    // a ticket it asks again, so a used-up limit must not fail the connection.
    fn offer_relay(&mut self, first: &Value, account: &str, id: u64, ready: &mut Value) {
        if first["relay"] != 1 {
            return;
        }
        let room = &self.rooms[account];
        let device = &room.clients[&id].device;
        if let Ok(ticket) = self
            .tickets
            .issue(account, device, Kind::Relay(id), room.tier.tickets)
        {
            ready["relayTicket"] = json!(ticket);
        }
    }

    fn away(&self, first: &Value) -> Result<(String, u64)> {
        let (account, secret) = string(first, "resume")?.split_once('.').ok_or(Error(403))?;
        let (&id, _) = self
            .rooms
            .get(account)
            .and_then(|room| {
                room.clients.iter().find(|(_, ep)| {
                    ep.secret == secret && ep.resumes && ep.services.is_empty() && ep.present()
                })
            })
            .ok_or(Error(403))?;
        Ok((account.to_owned(), id))
    }

    // The directory kept enforcing every grant while the recipient was away, so
    // its channels continue exactly as they are. Unknown secrets start over.
    fn resume(&mut self, first: &Value, out: Outbox) -> Result<Session> {
        let (account, id) = self.away(first)?;
        // Nothing may fail once the endpoint has moved, or no socket would own it.
        let endpoint = &self.rooms[&account].clients[&id];
        let guest = endpoint.guest.is_some();
        let quiet = !guest
            && self.store.db.query_row(
                "SELECT operator OR sessionLastUsed IS NOT NULL FROM devices WHERE id=?",
                [&endpoint.device],
                |r| r.get(0),
            )?;
        let room = self.rooms.get_mut(&account).unwrap();
        let endpoint = room.clients.get_mut(&id).unwrap();
        // The new relay socket can arrive first. One from before the loss is gone.
        if endpoint.away.take().is_none() && !endpoint.moved {
            room.leave_relay(id);
        }
        let endpoint = room.clients.get_mut(&id).unwrap();
        endpoint.moved = false;
        std::mem::replace(&mut endpoint.out, out.clone()).close(4000);
        let channels = room
            .channels
            .iter()
            .filter(|(_, c)| c.device == id)
            .map(|(&key, _)| key)
            .collect::<Vec<_>>();
        let room = &self.rooms[&account];
        let feed = if guest {
            &room.guests
        } else {
            room.directory(quiet)
        };
        let events = feed.subscribe();
        let mut ready = json!({"type":"ready","wire":2,"version":*events.borrow(),"channels":channels,
            "leaseMs":LEASE_MS,"maxFrame":65536,"resumeMs":AWAY_MS});
        let room = &self.rooms[&account];
        let relayed = room.clients[&id].relay.is_some();
        if !relayed {
            self.offer_relay(first, &account, id, &mut ready);
        }
        out.event(ready);
        let room = &self.rooms[&account];
        for key in channels {
            let c = &room.channels[&key];
            if relayed
                && c.accepted
                && c.limited_until <= now()
                && room.clients[&c.host].relay.is_some()
            {
                out.event(json!({"type":"relayed","channel":key}));
            }
        }
        Ok(Session::Control {
            account,
            owner: id,
            events: Some(events),
        })
    }

    // A queued delivery goes out only while its operator is connected and its
    // route and exact token registration are still live.
    pub fn deliverable(
        &self,
        account: &str,
        host: &str,
        device: &str,
        registration: i64,
    ) -> Result<bool> {
        let connected = self.rooms.get(account).is_some_and(|room| {
            room.clients
                .values()
                .any(|ep| ep.device == host && ep.out.open() && !ep.services.is_empty())
        });
        Ok(connected
            && self
                .store
                .push_target(host, device)?
                .is_some_and(|target| target.id == registration))
    }

    pub fn control(&mut self, account: &str, id: u64, socket: u64, v: &Value) -> Result<()> {
        let kind = string(v, "type")?;
        if kind == "signal" {
            let room = self.rooms.get_mut(account).ok_or(Error(410))?;
            let guest = room.clients.get(&id).is_some_and(|ep| ep.guest.is_some());
            let signals = if guest {
                &mut room.guest_signals
            } else {
                &mut room.signals
            };
            ensure(
                signals.take(
                    string(v, "data")?.len() + 64,
                    room.tier.signals_rate,
                    room.tier.signals_burst,
                ),
                429,
            )?;
        }
        let room = self.rooms.get(account).ok_or(Error(410))?;
        let ep = room.clients.get(&id).ok_or(Error(410))?;
        ensure(ep.out.open() && ep.out.id == socket, 410)?;
        ensure(ep.may(kind), 403)?;
        match kind {
            "ticket" => {
                let token =
                    self.tickets
                        .issue(account, &ep.device, Kind::Relay(id), room.tier.tickets)?;
                ep.out.event(json!({"type":"ticket","ticket":token}));
            }
            "subscribe" => {
                let ids = v["ids"].as_array().ok_or(Error(400))?;
                ensure(ids.len() <= room.tier.channels_per_device, 400)?;
                let mut subscriptions = HashMap::new();
                for key in ids {
                    let route = key.as_str().filter(|s| valid_id(s)).ok_or(Error(400))?;
                    let target = self
                        .store
                        .db
                        .prepare_cached(
                            "SELECT host,service FROM routes
                            WHERE id=? AND device=? AND pending=0 AND
                            (service IN ('host','tet','storage') OR (service='browser' AND (browserSession=1 OR NOT ?)))",
                        )?
                        .query_row(params![route, ep.device, ep.requested_web], |row| {
                            Ok((row.get(0)?, row.get(1)?))
                        })
                        .optional()?;
                    if let Some(target) = target {
                        subscriptions.insert(route.to_owned(), target);
                    }
                }
                let room = self.rooms.get_mut(account).unwrap();
                room.clients.get_mut(&id).unwrap().subscriptions = subscriptions;
                room.update_watches();
            }
            "links" => {
                ensure(!ep.services.is_empty(), 403)?;
                self.announce(account, id, v)?;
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
                let guest = ep.guest.is_some()
                    || kind == "accept" && room.channels.get(&channel(v)?).is_some_and(|c| c.guest);
                let grant = if guest {
                    self.guest_grant(account, id, route, token)
                } else {
                    self.authorize(route, token, None)
                };
                let grant = match grant {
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
                    let background = match v.get("background") {
                        None => false,
                        Some(flag) => flag.as_bool().ok_or(Error(400))?,
                    };
                    room.open(id, route, nonce, &grant, &self.store, background)?;
                    self.busy.insert(account.to_owned());
                } else {
                    room.accept(id, channel(v)?, route, nonce, &grant)?;
                }
            }
            "lease" => {
                let challenge = string(v, "challenge")?;
                ensure(!challenge.is_empty() && challenge.len() <= 64, 400)?;
                let requested = v["channels"].as_array().ok_or(Error(400))?;
                ensure(requested.len() <= room.tier.channels, 400)?;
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
                    if peer.present() {
                        c.lease
                            .store((now() + LEASE_MS).min(c.expires), Ordering::Release);
                        granted.push(key);
                    }
                }
                ep.out
                    .event(json!({"type":"lease","challenge":challenge,"channels":granted}));
            }
            // An operator announces events to recipients of its own host or Tet routes.
            "notify" => {
                ensure(!ep.services.is_empty(), 403)?;
                let notice = Notice::parse(v, room.tier.devices as usize)?;
                let host = ep.device.clone();
                let room = self.rooms.get_mut(account).unwrap();
                // Up to 30 notifications at once, then one every two seconds per operator.
                if !room
                    .notices
                    .entry(host.clone())
                    .or_insert_with(|| Rate::new(60))
                    .take(2, 1, 60)
                {
                    return Ok(());
                }
                let Some(queue) = &self.push else {
                    eprintln!("Dropped a notification because APNs is not configured");
                    return Ok(());
                };
                for (device, sealed) in &notice.recipients {
                    if let Some(target) = self.store.push_target(&host, device)?
                        && queue
                            .try_send(notice.delivery(account, &host, device, target, sealed))
                            .is_err()
                    {
                        eprintln!("Dropped a notification because the APNs queue is full");
                    }
                }
            }
            // A foreground request may reuse a direct, encrypted channel.
            // Only its authenticated recipient can report this use.
            "use" => {
                if let Some(c) = room.channels.get(&channel(v)?)
                    && c.device == id
                    && c.accepted
                    && live(&c.lease)
                {
                    self.store.record_use(&ep.device)?;
                }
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

    fn open(
        &mut self,
        id: u64,
        route: &str,
        nonce: &str,
        g: &Grant,
        store: &Store,
        background: bool,
    ) -> Result<()> {
        let client = &self.clients[&id];
        ensure(
            g.side == "device"
                && client.device == g.device
                && (g.service != "peer" || (client.peer && client.serves(&g.device, "peer")))
                && (g.service != "browser"
                    || !client.requested_web
                    || (client.web && g.browser_session))
                && (g.service != "manage"
                    || !client.requested_web
                    || (client.web && g.session_manage)),
            403,
        )?;
        let refuse = |reason: &str| {
            client
                .out
                .event(json!({"type":"refused","id":route,"request":nonce,"reason":reason}));
            Ok(())
        };
        if let Some((key, c)) = self
            .channels
            .iter()
            .find(|(_, c)| c.route == route && c.device == id)
        {
            if c.nonce == nonce {
                client
                    .out
                    .event(json!({"type":"pending","id":route,"request":nonce,"channel":key}));
                return Ok(());
            }
            return refuse("busy");
        }
        // Other tabs of the same recipient keep their own channels on this grant.
        if self
            .channels
            .values()
            .any(|c| c.route == route && !(client.web && self.clients[&c.device].web))
        {
            return refuse("busy");
        }
        let target = if g.service == "manage" {
            self.clients
                .iter()
                .find(|(_, e)| e.serves(&g.host, "host"))
                .or_else(|| self.clients.iter().find(|(_, e)| e.serves(&g.host, "tet")))
        } else {
            self.clients
                .iter()
                .find(|(_, e)| e.serves(&g.host, &g.service))
        };
        let Some((&host, operator)) = target else {
            return refuse(if self.legacy.get(route).is_some_and(Pair::listening) {
                "legacy"
            } else {
                "offline"
            });
        };
        if (g.service == "peer" && !operator.peer)
            || (g.session_manage && (!client.session_manage || !operator.session_manage))
            || (g.browser_session && (!client.browser_sessions || !operator.browser_sessions))
        {
            return refuse("upgrade_required");
        }
        if self.legacy.contains_key(route) {
            return refuse("busy");
        }
        if self.channels.len() >= self.tier.channels
            || self
                .channels
                .values()
                .filter(|c| self.clients[&c.device].device == client.device)
                .count()
                >= self.tier.channels_per_device
            || !if client.guest.is_some() {
                self.guest_opens.take(1, 4, guests::GUESTS)
            } else {
                self.opens
                    .take(1, self.tier.opens_rate, self.tier.opens_burst)
            }
        {
            return refuse("overloaded");
        }
        let key = self.next_channel;
        if !background && client.guest.is_none() {
            store.record_use(&client.device)?;
        }
        self.next_channel = key.checked_add(1).ok_or(Error(503))?;
        self.channels.insert(
            key,
            Channel {
                route: route.to_owned(),
                host,
                device: id,
                nonce: nonce.to_owned(),
                lease: Arc::new(AtomicI64::new((now() + LEASE_MS).min(g.expires))),
                expires: g.expires,
                accepted: false,
                limited_until: 0,
                guest: client.guest.is_some(),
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
                && (c.guest || self.clients[&c.device].device == g.device)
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
            .store((now() + LEASE_MS).min(c.expires), Ordering::Release);
        let resumes = self.clients[&id].resumes && self.clients[&c.device].resumes;
        for (target, peer) in [(id, c.nonce.as_str()), (c.device, nonce)] {
            self.clients[&target].out.event(
                json!({"type":"connected","id":route,"channel":key,"nonce":peer,"resumes":resumes}),
            );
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
            let budget = if c.guest {
                &self.guest_budget
            } else {
                &self.budget
            };
            if !left.bind(key, right, c.lease.clone(), budget) {
                return;
            }
            right.bind(key, left, c.lease.clone(), budget);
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
        self.leave_relay(id);
    }

    fn leave_relay(&mut self, id: u64) {
        let Some(port) = self.clients.get_mut(&id).and_then(|ep| ep.relay.take()) else {
            return;
        };
        port.out.close(4000);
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
        let keys = self
            .channels
            .iter()
            .filter(|(_, c)| c.route == route)
            .map(|(&k, _)| k)
            .collect::<Vec<_>>();
        for key in keys {
            self.end_channel(key, code);
        }
    }

    // A lost connection says nothing about the recipient's grants. Keep the
    // channels whose host can wait, and let the lease checks end them on revocation.
    pub fn lose(&mut self, id: u64) {
        let Some(ep) = self.clients.get_mut(&id) else {
            return;
        };
        ep.moved = false;
        if !ep.resumes || !ep.services.is_empty() {
            return self.disconnect(id, 4000);
        }
        ep.out.close(4000);
        ep.away = Some(now() + AWAY_MS);
        self.leave_relay(id);
        let ended = self
            .channels
            .iter()
            .filter(|(_, c)| c.device == id && !(c.accepted && self.clients[&c.host].resumes))
            .map(|(&k, _)| k)
            .collect::<Vec<_>>();
        for key in ended {
            self.end_channel(key, 4000);
        }
    }

    pub fn expire_away(&mut self) {
        let gone = self
            .clients
            .iter()
            .filter(|(_, ep)| ep.away.is_some() && !ep.present())
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in gone {
            self.disconnect(id, 4000);
        }
    }

    pub fn waiting(&self) -> bool {
        !self.channels.is_empty() || self.clients.values().any(|ep| ep.away.is_some())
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
                self.bump();
            }
            if !ep.subscriptions.is_empty() {
                self.update_watches();
            }
        }
    }

    // Recipients with an open control socket. They may send no other request for days.
    pub fn recipients(&self) -> impl Iterator<Item = &str> {
        self.clients
            .values()
            .filter(|ep| ep.services.is_empty() && ep.guest.is_none() && ep.out.open())
            .map(|ep| ep.device.as_str())
    }

    pub fn online(&self, device: &str) -> bool {
        self.clients
            .values()
            .any(|ep| ep.device == device && ep.out.open())
            || self.legacy.values().any(|pair| pair.online(device))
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

    // A moved computer keeps its credential but belongs to another room.
    pub fn leave(&mut self, devices: &[String]) {
        let clients = self.clients.iter();
        let gone: Vec<u64> = clients
            .filter(|(_, ep)| ep.guest.is_none() && devices.contains(&ep.device))
            .map(|(&id, _)| id)
            .collect();
        for id in gone {
            self.disconnect(id, 4000);
        }
    }

    pub fn reconcile(&mut self, store: &Store) -> Result<()> {
        let mut lost = Vec::new();
        // Links are not in the directory. `expire_links` ends their visits.
        for (&id, ep) in self.clients.iter().filter(|(_, ep)| ep.guest.is_none()) {
            if !store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND expires IS NULL AND blocked=0)",
                [&ep.device],
                |r| r.get::<_, bool>(0),
            )? {
                lost.push(id);
            }
        }
        for id in lost {
            self.disconnect(id, 4003);
        }
        let mut retire = Vec::new();
        // Tabs share routes. Check each route once.
        let routes = self
            .legacy
            .keys()
            .chain(
                self.channels
                    .values()
                    .filter(|c| !c.guest)
                    .map(|c| &c.route),
            )
            .chain(self.clients.values().flat_map(|ep| ep.subscriptions.keys()))
            .collect::<HashSet<_>>();
        for route in routes {
            if route.starts_with("person/") {
                if store.person_pair(route, None)?.is_none() {
                    retire.push((route.clone(), 4003));
                }
            } else if store.authorize(route, None, None)?.is_none() {
                retire.push((route.clone(), 4003));
            } else if let Some(tet) = self.legacy.get(route).and_then(Pair::with_tet)
                && store.authorize(route, None, Some(tet))?.is_none()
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

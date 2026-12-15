// SPDX-License-Identifier: MPL-2.0
//! Published /v1/relay. Each side has its own secret, including when a v2
//! operator connects on demand to a waiting legacy client.
use crate::{
    directory::{Room, State},
    error::{Error, Result, ensure},
    now,
    relay::{Lease, Outbox, Port, Session},
    valid_id,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hello {
    id: String,
    token: String,
    nonce: String,
    with_tet: Option<String>,
    #[serde(default)]
    bind_host: bool,
}

struct Side {
    nonce: String,
    port: Port,
    bind: bool,
}

pub struct Pair {
    host: Option<Side>,
    device: Option<Side>,
    identity: Option<String>,
    bound: Option<String>,
    with_tet: Option<String>,
    lease: Lease,
}

impl Pair {
    pub fn listening(&self) -> bool {
        self.host.is_some()
    }
    pub fn waits(&self) -> bool {
        self.device.is_some() && self.host.is_none()
    }
    pub fn with_tet(&self) -> Option<&str> {
        self.with_tet.as_deref()
    }
    fn paired(&self) -> bool {
        self.host.is_some() && self.device.is_some()
    }
    pub fn renew(&self, expiry: i64) {
        self.lease.store(expiry, Ordering::Release);
    }
}

impl State {
    pub fn legacy(&mut self, body: &Value, out: Outbox) -> Result<Session> {
        let hello: Hello = serde_json::from_value(body.clone())?;
        ensure(
            valid_id(&hello.nonce) && hello.with_tet.as_deref().is_none_or(valid_id),
            400,
        )?;
        let grant = self.authorize(&hello.id, &hello.token, hello.with_tet.as_deref())?;
        let is_host = grant.side == "host";
        ensure(is_host || hello.with_tet.is_none(), 403)?;
        let room = self.room(&grant.account);
        ensure(!room.channels.values().any(|c| c.route == hello.id), 409)?;
        ensure(
            room.opens.take(1, 24, 96)
                && (room.legacy.len() < 512 || room.legacy.contains_key(&hello.id)),
            429,
        )?;
        let pair = room.legacy.entry(hello.id.clone()).or_insert_with(|| Pair {
            host: None,
            device: None,
            identity: None,
            bound: None,
            with_tet: None,
            lease: Arc::new(AtomicI64::new(grant.expires)),
        });
        let port = Port::new(out, room.budget.clone());
        let target = if is_host {
            &mut pair.host
        } else {
            &mut pair.device
        };
        ensure(target.is_none(), 409)?;
        *target = Some(Side {
            nonce: hello.nonce,
            bind: is_host && hello.bind_host,
            port: port.clone(),
        });
        if is_host {
            pair.with_tet = hello.with_tet;
        }
        if let (Some(host), Some(device)) = (&pair.host, &pair.device) {
            for (here, peer) in [(host, device), (device, host)] {
                here.port.bind(0, &peer.port, pair.lease.clone());
                let prefix = if here.bind { "bind:" } else { "" };
                here.port.out.text(format!("{}{}", prefix, peer.nonce));
            }
        } else if !is_host {
            for ep in room
                .clients
                .values()
                .filter(|ep| ep.serves(&grant.host, &grant.service))
            {
                ep.out.event(json!({"type":"legacy","id":hello.id}));
            }
        }
        if is_host {
            room.bump(true);
        }
        Ok(Session::Legacy {
            account: grant.account,
            route: hello.id,
            port,
        })
    }

    pub fn bind_legacy(&mut self, account: &str, route: &str, id: u64, text: &str) -> Result<()> {
        let room = self.rooms.get_mut(account).ok_or(Error(410))?;
        let (role, tag) = text.split_once(':').ok_or(Error(403))?;
        ensure(valid_id(tag), 403)?;
        let pair = room.legacy.get(route).ok_or(Error(410))?;
        ensure(
            pair.paired()
                && pair.identity.is_none()
                && pair.bound.is_none()
                && pair
                    .host
                    .as_ref()
                    .is_some_and(|s| s.bind && s.port.out.id == id)
                && pair.lease.load(Ordering::Acquire) > now(),
            403,
        )?;
        let reply = match role {
            "host" => {
                room.legacy.get_mut(route).unwrap().identity = Some(tag.to_owned());
                route.to_owned()
            }
            "tet" => {
                let mut matches = Vec::new();
                for (other, candidate) in &room.legacy {
                    if candidate.paired()
                        && candidate.identity.as_deref() == Some(tag)
                        && self
                            .store
                            .authorize(route, None, None, Some(other), self.portal)?
                            .is_some()
                    {
                        matches.push(other.clone());
                    }
                }
                ensure(matches.len() == 1, 410)?;
                let target = matches.pop().unwrap();
                room.legacy.get_mut(route).unwrap().bound = Some(target.clone());
                target
            }
            _ => return Err(Error(403)),
        };
        room.legacy[route]
            .host
            .as_ref()
            .unwrap()
            .port
            .out
            .text(reply);
        Ok(())
    }
}

impl Room {
    pub fn leave_legacy(&mut self, route: &str, id: u64) {
        if let Some(pair) = self.legacy.get(route)
            && pair
                .host
                .iter()
                .chain(pair.device.iter())
                .any(|s| s.port.out.id == id)
        {
            self.end_legacy(route, 4000);
        }
    }

    pub fn end_legacy(&mut self, route: &str, code: u16) {
        if let Some(pair) = self.legacy.remove(route) {
            pair.lease.store(0, Ordering::Release);
            let host = pair.host.is_some();
            for side in pair.host.into_iter().chain(pair.device) {
                side.port.out.close(code);
            }
            if host {
                self.bump(true);
            }
        }
        let linked = self
            .legacy
            .iter()
            .filter(|(_, pair)| {
                pair.bound.as_deref() == Some(route)
                    || (code == 4003 && pair.with_tet.as_deref() == Some(route))
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for id in linked {
            self.end_legacy(&id, 4000);
        }
    }
}

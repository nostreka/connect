// SPDX-License-Identifier: MPL-2.0
//! Published /v1/relay. Each side has its own secret, including when a v2
//! operator connects on demand to a waiting legacy client.
use crate::{
    directory::{Room, State},
    error::{Error, Result, ensure},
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Hello {
    id: String,
    token: String,
    nonce: String,
    with_tet: Option<String>,
}

struct Side {
    nonce: String,
    port: Port,
    device: String,
}

pub struct Pair {
    host: Option<Side>,
    device: Option<Side>,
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
    pub fn online(&self, device: &str) -> bool {
        self.host
            .iter()
            .chain(self.device.iter())
            .any(|side| side.device == device && side.port.out.open())
    }
}

impl State {
    pub fn legacy(&mut self, body: &Value, out: Outbox) -> Result<Session> {
        let hello: Hello = serde_json::from_value(body.clone())?;
        ensure(
            valid_id(&hello.nonce) && hello.with_tet.as_deref().is_none_or(valid_id),
            400,
        )?;
        let grant = if hello.id.starts_with("person/") {
            ensure(hello.with_tet.is_none() && valid_id(&hello.token), 403)?;
            self.store
                .person_pair(&hello.id, Some(&hello.token))?
                .ok_or(Error(403))?
        } else {
            self.authorize(&hello.id, &hello.token, hello.with_tet.as_deref())?
        };
        let is_host = grant.side == "host";
        ensure(
            !matches!(grant.service.as_str(), "manage" | "browser" | "peer")
                && (is_host || hello.with_tet.is_none()),
            403,
        )?;
        let room = self.room(&grant.account)?;
        ensure(!room.channels.values().any(|c| c.route == hello.id), 409)?;
        ensure(
            room.opens
                .take(1, room.tier.opens_rate, room.tier.opens_burst)
                && (room.legacy.len() < room.tier.legacy_pairs
                    || room.legacy.contains_key(&hello.id)),
            429,
        )?;
        if let Some(pair) = room.legacy.get(&hello.id) {
            ensure(
                if is_host {
                    pair.host.is_none()
                } else {
                    pair.device.is_none()
                },
                409,
            )?;
        }
        if !is_host && grant.service != "person" {
            self.store.record_use(&grant.device)?;
        }
        let room = self.rooms.get_mut(&grant.account).unwrap();
        let pair = room.legacy.entry(hello.id.clone()).or_insert_with(|| Pair {
            host: None,
            device: None,
            with_tet: None,
            lease: Arc::new(AtomicI64::new(grant.expires)),
        });
        let port = Port::new(out);
        let target = if is_host {
            &mut pair.host
        } else {
            &mut pair.device
        };
        *target = Some(Side {
            nonce: hello.nonce,
            device: if is_host {
                grant.host.clone()
            } else {
                grant.device
            },
            port: port.clone(),
        });
        if is_host {
            pair.with_tet = hello.with_tet;
        }
        if let (Some(host), Some(device)) = (&pair.host, &pair.device) {
            for (here, peer) in [(host, device), (device, host)] {
                here.port
                    .bind(0, &peer.port, pair.lease.clone(), &room.budget);
                here.port.out.text(peer.nonce.clone());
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
            room.bump();
        }
        Ok(Session::Legacy {
            account: grant.account,
            route: hello.id,
            port,
        })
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
                self.bump();
            }
        }
        let linked = self
            .legacy
            .iter()
            .filter(|(_, pair)| code == 4003 && pair.with_tet.as_deref() == Some(route))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for id in linked {
            self.end_legacy(&id, 4000);
        }
    }
}

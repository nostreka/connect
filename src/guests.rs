// SPDX-License-Identifier: MPL-2.0
//! Links to files that an operator serves to people without an account. The
//! operator owns the list and announces it on its control socket. It lives only
//! as long as that socket, so the directory stores nothing and a withdrawal is
//! immediate. A guest opens an encrypted v2 channel. Connect never gets its key.
use crate::{
    control::Endpoint,
    directory::State,
    error::{Error, Result, ensure},
    now, valid_id,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const PER_OPERATOR: usize = 256;
/// People using links of one account at the same time.
pub const GUESTS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Announced {
    id: String,
    // The digest of the token in the link, never the token.
    auth: String,
    expires: i64,
}

pub struct Link {
    pub id: String,
    pub expires: i64,
}

/// The account and endpoint that serve a link, by the digest of its token.
#[derive(Default)]
pub struct Links(HashMap<String, (String, u64)>);

impl State {
    pub fn link(&self, auth: &str) -> Option<(&Link, &str, u64)> {
        let (account, owner) = self.links.0.get(auth)?;
        let endpoint = self.rooms.get(account)?.clients.get(owner)?;
        let link = endpoint.links.get(auth)?;
        (endpoint.out.open() && link.expires > now()).then_some((link, account, *owner))
    }

    /// Each list replaces the previous one.
    pub fn announce(&mut self, account: &str, owner: u64, v: &Value) -> Result<()> {
        let list: Vec<Announced> = serde_json::from_value(v["links"].clone())?;
        let mut ids = HashSet::with_capacity(list.len());
        ensure(
            list.len() <= PER_OPERATOR
                && list
                    .iter()
                    .all(|l| valid_id(&l.id) && valid_id(&l.auth) && ids.insert(l.id.as_str())),
            400,
        )?;
        let mut links = HashMap::with_capacity(list.len());
        for Announced { id, auth, expires } in list {
            // Another operator already serves this token. Its link stays.
            if self.link(&auth).is_none_or(|(_, _, other)| other == owner) {
                links.insert(auth, Link { id, expires });
            }
        }
        for auth in links.keys() {
            let place = (account.to_owned(), owner);
            self.links.0.insert(auth.clone(), place);
        }
        let room = self.rooms.get_mut(account).ok_or(Error(410))?;
        let endpoint = room.clients.get_mut(&owner).ok_or(Error(410))?;
        let previous = std::mem::replace(&mut endpoint.links, links);
        let gone = previous
            .into_iter()
            .filter(|(auth, old)| endpoint.links.get(auth).is_none_or(|l| l.id != old.id))
            .map(|(_, old)| old.id)
            .collect::<Vec<_>>();
        for id in gone {
            room.end_route(&id, 4003);
        }
        self.expire_links();
        Ok(())
    }

    /// Ends the visits of links that no longer exist and forgets their tokens.
    pub fn expire_links(&mut self) {
        let dead = self
            .links
            .0
            .keys()
            .filter(|auth| self.link(auth).is_none())
            .cloned()
            .collect::<Vec<_>>();
        for auth in dead {
            self.links.0.remove(&auth);
        }
        let links = &self.links.0;
        for room in self.rooms.values_mut() {
            let gone = room
                .clients
                .iter()
                .filter(|(_, ep)| ep.guest.as_ref().is_some_and(|g| !links.contains_key(g)))
                .map(|(&id, _)| id)
                .collect::<Vec<_>>();
            for id in gone {
                room.disconnect(id, 4003);
            }
        }
    }
}

impl Endpoint {
    /// A guest gets one channel to the operator of the link and nothing else.
    pub fn may(&self, kind: &str) -> bool {
        self.guest.is_none()
            || matches!(
                kind,
                "ticket" | "open" | "signal" | "close" | "relay" | "lease"
            )
    }
}

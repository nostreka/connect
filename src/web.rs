// SPDX-License-Identifier: MPL-2.0
//! Ephemeral tab credentials are scoped to a surviving manager-approved web route.
use crate::{
    clerk::Identity,
    digest,
    error::{Error, Result, ensure},
    now, random,
    store::device_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};

pub struct Route {
    pub source: String,
    pub host: String,
    pub device: String,
    pub service: String,
    peer_key: String,
    host_token: String,
    device_token: String,
}

impl Route {
    pub fn side(&self, hash: &str) -> Result<&'static str> {
        if hash == digest(&self.host_token) {
            Ok("host")
        } else if hash == digest(&self.device_token) {
            Ok("device")
        } else {
            Err(Error(403))
        }
    }
}

pub struct Tab {
    pub identity: Identity,
    key: String,
    routes: Vec<String>,
}

#[derive(Default)]
pub struct Web {
    tabs: HashMap<String, Tab>,
    accounts: HashMap<String, HashSet<String>>,
    routes: HashMap<String, Route>,
    expiry: BTreeSet<(i64, String)>,
}

pub struct Removal {
    pub account: String,
    pub device: String,
    pub routes: Vec<String>,
}

impl Web {
    pub fn tab(&self, id: &str) -> Result<&Tab> {
        self.tabs
            .get(id)
            .filter(|tab| tab.identity.expires > now())
            .ok_or(Error(401))
    }

    pub fn route(&self, id: &str) -> Option<(&Route, &Identity)> {
        let r = self.routes.get(id)?;
        Some((r, &self.tab(&r.device).ok()?.identity))
    }

    pub fn open(
        &mut self,
        identity: &Identity,
        key: &str,
        renew: bool,
        grants: Vec<Value>,
    ) -> Result<(Value, bool)> {
        let id = device_id(key)?;
        let account = &identity.account;
        let mut changed = false;
        if let Some(tab) = self.tabs.get(&id) {
            ensure(
                tab.identity.account == *account
                    && tab.identity.session == identity.session
                    && tab.key == key,
                403,
            )?;
            ensure(tab.identity.expires > now(), 401)?;
            self.expiry.remove(&(tab.identity.expires, id.clone()));
        } else {
            ensure(!renew, 401)?;
            ensure(
                self.tabs.len() < 10_000 && self.accounts.get(account).is_none_or(|a| a.len() < 32),
                429,
            )?;
            self.accounts
                .entry(account.clone())
                .or_default()
                .insert(id.clone());
            self.tabs.insert(
                id.clone(),
                Tab {
                    identity: identity.clone(),
                    key: key.to_owned(),
                    routes: Vec::new(),
                },
            );
            changed = true;
        }
        let tab = self.tabs.get_mut(&id).unwrap();
        // An older concurrent refresh must not shorten a newer verified lease.
        if identity.expires > tab.identity.expires {
            tab.identity = identity.clone();
            changed = true;
        }
        self.expiry.insert((tab.identity.expires, id.clone()));
        // Lost grants are removed synchronously on the directory writer before this call.
        for grant in grants {
            let host = grant["host"].as_str().ok_or(Error(500))?;
            let service = grant["service"].as_str().ok_or(Error(500))?;
            if tab
                .routes
                .iter()
                .any(|key| self.routes[key].host == host && self.routes[key].service == service)
            {
                continue;
            }
            let route = random();
            self.routes.insert(
                route.clone(),
                Route {
                    source: grant["source"].as_str().ok_or(Error(500))?.into(),
                    host: host.into(),
                    device: id.clone(),
                    service: service.into(),
                    peer_key: grant["publicKey"].as_str().ok_or(Error(500))?.into(),
                    host_token: random(),
                    device_token: random(),
                },
            );
            tab.routes.push(route);
            changed = true;
        }
        let routes = tab
            .routes
            .iter()
            .map(|key| {
                let r = &self.routes[key];
                json!({
                    "id": key, "host": r.host, "device": id, "service": r.service,
                    "grant": digest(&r.source), "publicKey": r.peer_key, "token": r.device_token
                })
            })
            .collect::<Vec<_>>();
        Ok((
            json!({"account":account,"session":identity.session,"expires":tab.identity.expires,"routes":routes}),
            changed,
        ))
    }

    pub fn for_operator(&self, account: &str, host: &str, grants: &[Value]) -> Vec<Value> {
        let mut result = Vec::new();
        let sources = grants
            .iter()
            .filter(|g| g["pending"] == false)
            .filter_map(|g| g["id"].as_str())
            .collect::<HashSet<_>>();
        for device in self.accounts.get(account).into_iter().flatten() {
            let Ok(tab) = self.tab(device) else { continue };
            for key in &tab.routes {
                let r = &self.routes[key];
                if r.host == host && sources.contains(r.source.as_str()) {
                    result.push(
                        json!({"id":key,"source":r.source,"service":r.service,"token":r.host_token,
                        "device":device,"publicKey":tab.key,"expires":tab.identity.expires,
                        "login":digest(format!("{}\0{}",r.source,tab.identity.session))}),
                    );
                }
            }
        }
        result
    }

    pub fn retain(&mut self, account: &str, sources: &HashSet<&str>) -> Vec<String> {
        let mut dropped = Vec::new();
        for device in self.accounts.get(account).into_iter().flatten() {
            self.tabs.get_mut(device).unwrap().routes.retain(|key| {
                if sources.contains(self.routes[key].source.as_str()) {
                    return true;
                }
                self.routes.remove(key);
                dropped.push(key.clone());
                false
            });
        }
        dropped
    }

    fn remove(&mut self, id: String) -> Removal {
        let tab = self.tabs.remove(&id).unwrap();
        let account = tab.identity.account;
        self.expiry.remove(&(tab.identity.expires, id.clone()));
        if let Some(ids) = self.accounts.get_mut(&account) {
            ids.remove(&id);
            if ids.is_empty() {
                self.accounts.remove(&account);
            }
        }
        for r in &tab.routes {
            self.routes.remove(r);
        }
        Removal {
            account,
            device: id,
            routes: tab.routes,
        }
    }

    pub fn release(&mut self, identity: &Identity, key: Option<&str>) -> Result<Vec<Removal>> {
        let device = key.map(device_id).transpose()?;
        let ids = self
            .accounts
            .get(&identity.account)
            .into_iter()
            .flatten()
            .filter(|id| {
                device.as_ref().is_none_or(|k| k == *id)
                    && self.tabs[*id].identity.session == identity.session
            })
            .cloned()
            .collect::<Vec<_>>();
        Ok(ids.into_iter().map(|id| self.remove(id)).collect())
    }

    pub fn expired(&mut self, time: i64) -> Vec<Removal> {
        let mut items = Vec::new();
        while self
            .expiry
            .first()
            .is_some_and(|(expiry, _)| *expiry <= time)
        {
            let (_, id) = self.expiry.pop_first().unwrap();
            items.push(self.remove(id));
        }
        items
    }
}

// SPDX-License-Identifier: MPL-2.0
//! A computer moves to the new Fleet of its sign-in account after somebody
//! enters the code from the new device there. Connect only passes the messages
//! of that exchange. It never learns the code, and it changes the owner only
//! when both sides have agreed with their own credentials.
use crate::{
    directory::State,
    error::{Error, Result, ensure},
    now, random, valid_id,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

const LIFETIME_MS: i64 = 10 * 60 * 1000;
const PER_FLEET: usize = 16;

pub struct Move {
    login: String,
    target: String,
    starter: String,
    messages: HashMap<&'static str, String>,
    // The computers that agreed, each with its own credential, and the owner they named.
    agreed: HashSet<String>,
    owner: Option<String>,
    done: bool,
    expires: i64,
}

#[derive(Default)]
pub struct Moves(HashMap<String, Move>);

impl Moves {
    pub fn expire(&mut self, time: i64) {
        self.0.retain(|_, m| m.expires > time);
    }
}

fn text(body: &Value, key: &str) -> Result<String> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 32 * 1024)
        .map(str::to_owned)
        .ok_or(Error(400))
}

impl State {
    pub fn move_action(&mut self, d: &Value, body: &Value) -> Result<Value> {
        let time = now();
        self.moves.expire(time);
        let device = d["id"].as_str().ok_or(Error(403))?;
        let account = d["account"].as_str().ok_or(Error(403))?;
        ensure(
            d["expires"].is_null() && d["session"] == false && d["blocked"].is_null(),
            403,
        )?;
        let login = self.store.login(account)?;
        let target = self.store.current_fleet(&login)?;
        let op = body["op"].as_str().ok_or(Error(400))?;
        if op == "open" {
            ensure(account != target, 409)?;
            let waiting = self.moves.0.values().filter(|m| m.target == target);
            ensure(waiting.count() < PER_FLEET, 429)?;
            let id = random();
            let entry = Move {
                login,
                target,
                starter: device.to_owned(),
                messages: HashMap::from([("request", text(body, "request")?)]),
                agreed: HashSet::new(),
                owner: None,
                done: false,
                expires: time + LIFETIME_MS,
            };
            self.moves.0.insert(id.clone(), entry);
            return Ok(json!({"id": id}));
        }
        let manages = d["manager"] == 1 && account == target;
        if op == "list" {
            ensure(manages, 403)?;
            let rows = self.moves.0.iter();
            let rows = rows.filter(|(_, m)| m.target == target && !m.done);
            let rows: Vec<_> = rows
                .map(|(id, m)| {
                    json!({"id": id, "device": m.starter, "request": m.messages["request"],
                    "answered": m.messages.contains_key("answer"), "confirm": m.messages.get("confirm")})
                })
                .collect();
            return Ok(json!({"moves": rows}));
        }
        let id = body["id"]
            .as_str()
            .filter(|s| valid_id(s))
            .ok_or(Error(400))?;
        let entry = self.moves.0.get_mut(id).ok_or(Error(404))?;
        ensure(entry.login == login, 404)?;
        let starter = entry.starter == device;
        // A restored Fleet or a newer one ends every move to the previous target.
        let open = entry.target == target;
        match op {
            "get" => {
                ensure(starter, 403)?;
                Ok(
                    json!({"answer": entry.messages.get("answer"), "result": entry.messages.get("result"),
                    "done": entry.done}),
                )
            }
            "answer" | "confirm" => {
                ensure(open && if op == "answer" { manages } else { starter }, 403)?;
                let key = if op == "answer" { "answer" } else { "confirm" };
                ensure(
                    !entry.messages.contains_key(key)
                        && (op == "answer" || entry.messages.contains_key("answer")),
                    409,
                )?;
                entry.messages.insert(key, text(body, key)?);
                Ok(Value::Null)
            }
            "agree" => {
                ensure(open && d["operator"] == 1 && account != target, 403)?;
                let owner = body["owner"]
                    .as_str()
                    .filter(|s| valid_id(s))
                    .ok_or(Error(400))?;
                ensure(entry.owner.as_deref().is_none_or(|o| o == owner), 409)?;
                entry.owner = Some(owner.to_owned());
                entry.agreed.insert(device.to_owned());
                Ok(Value::Null)
            }
            "finish" => {
                ensure(open && manages && !entry.done, 403)?;
                let devices: Vec<String> = serde_json::from_value(body["devices"].clone())?;
                ensure(
                    entry.owner.as_deref() == Some(device)
                        && !devices.is_empty()
                        && devices.iter().all(|id| entry.agreed.contains(id)),
                    409,
                )?;
                let result = text(body, "result")?;
                self.move_devices(&devices, device, &target)?;
                let entry = self.moves.0.get_mut(id).ok_or(Error(404))?;
                entry.messages.insert("result", result);
                entry.done = true;
                Ok(Value::Null)
            }
            "end" => {
                ensure(starter || manages, 403)?;
                self.moves.0.remove(id);
                Ok(Value::Null)
            }
            _ => Err(Error(400)),
        }
    }
}

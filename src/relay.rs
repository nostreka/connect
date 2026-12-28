// SPDX-License-Identifier: MPL-2.0
//! Sockets exchange bounded ciphertext without a trip through the directory.
// A binding exists only while both endpoints and the grant are live.
use crate::{
    directory::Directory,
    error::{Error, Result, ensure},
    now,
    quota::{Budget, MIB, Rate},
};
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::{Instant, timeout},
};

const FRAME: usize = 64 * 1024;
const STALL: Duration = Duration::from_secs(15);
// A recipient opens its relay socket ahead of the ticket, over links with seconds of delay.
const HELLO: Duration = Duration::from_secs(20);
pub type Lease = Arc<AtomicI64>;

pub fn live(lease: &Lease) -> bool {
    lease.load(Ordering::Acquire) > now()
}

struct Packet {
    message: Message,
    lease: Option<Lease>,
    _space: Vec<OwnedSemaphorePermit>,
}

#[derive(Clone)]
pub struct Outbox {
    pub id: u64,
    stop: watch::Sender<u16>,
    quick: mpsc::Sender<Packet>,
    bulk: mpsc::Sender<Packet>,
    space: Arc<Semaphore>,
}

struct Inbox {
    stop: watch::Receiver<u16>,
    quick: mpsc::Receiver<Packet>,
    bulk: mpsc::Receiver<Packet>,
}

impl Outbox {
    fn new(control: bool) -> (Self, Inbox) {
        let (stop, closed) = watch::channel(0);
        let (quick, first) = mpsc::channel(64);
        let (bulk, second) = mpsc::channel(64);
        (
            Self {
                id: rand::random(),
                stop,
                quick,
                bulk,
                space: Arc::new(Semaphore::new(if control { 128 * 1024 } else { MIB })),
            },
            Inbox {
                stop: closed,
                quick: first,
                bulk: second,
            },
        )
    }
    pub fn close(&self, code: u16) {
        self.stop.send_replace(code);
    }
    pub fn open(&self) -> bool {
        *self.stop.borrow() == 0 && !self.quick.is_closed()
    }
    pub fn event(&self, v: impl Serialize) {
        self.text(serde_json::to_string(&v).unwrap());
    }
    pub fn text(&self, value: String) {
        let Ok(space) = self
            .space
            .clone()
            .try_acquire_many_owned(value.len() as u32)
        else {
            return self.close(4008);
        };
        let packet = Packet {
            message: Message::Text(value.into()),
            lease: None,
            _space: vec![space],
        };
        if self.quick.try_send(packet).is_err() {
            self.close(4008);
        }
    }
}

#[derive(Clone)]
struct Binding {
    to: Outbox,
    lease: Lease,
    budget: Arc<Budget>,
    space: Arc<Semaphore>,
    stalled: Arc<AtomicI64>,
}

impl Binding {
    // v2 peers retain a bounded window. Withhold an ACK by dropping an
    // unqueued frame so only this stream retries, never the entire socket.
    fn congestion(&self) -> Result<()> {
        let since = self
            .stalled
            .compare_exchange(0, now(), Ordering::Relaxed, Ordering::Relaxed);
        ensure(
            since.is_ok() || now() - since.unwrap_err() < STALL.as_millis() as i64,
            503,
        )
    }
}

#[derive(Clone)]
pub struct Port {
    pub out: Outbox,
    channels: Arc<Mutex<HashMap<u32, Binding>>>,
}

impl Port {
    pub fn new(out: Outbox) -> Self {
        Self {
            out,
            channels: Default::default(),
        }
    }

    pub fn bind(&self, id: u32, peer: &Port, lease: Lease, budget: &Arc<Budget>) -> bool {
        let mut channels = self.channels.lock().unwrap();
        if channels.get(&id).is_some_and(|b| b.to.id == peer.out.id) {
            return false;
        }
        channels.insert(
            id,
            Binding {
                to: peer.out.clone(),
                lease,
                budget: budget.clone(),
                space: Arc::new(Semaphore::new(256 * 1024)),
                stalled: Arc::new(AtomicI64::new(0)),
            },
        );
        true
    }
    pub fn unbind(&self, id: u32) {
        self.channels.lock().unwrap().remove(&id);
    }

    async fn forward(
        &self,
        dir: &Directory,
        shared: &Arc<Semaphore>,
        id: u32,
        bytes: Bytes,
    ) -> Result<()> {
        let binding = self
            .channels
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or(Error(404))?;
        ensure(live(&binding.lease) && binding.to.open(), 410)?;
        let priority = id != 0 && bytes[4] == 0;
        let n = bytes.len() as u32;
        let mut space = Vec::with_capacity(3);
        // Keep room for interactive frames. Both classes use the hard limits.
        for (guard, reserve) in [
            (&binding.space, 32 * 1024),
            (&binding.to.space, 128 * 1024),
            (shared, 4 * MIB),
        ] {
            let permit = if id == 0 {
                guard
                    .clone()
                    .acquire_many_owned(n)
                    .await
                    .map_err(|_| Error(410))?
            } else {
                let extra = if priority { 0 } else { reserve };
                let Ok(mut slots) = guard.clone().try_acquire_many_owned(n + extra as u32) else {
                    return binding.congestion();
                };
                slots.split(n as usize).unwrap()
            };
            space.push(permit);
        }
        let queue = if priority {
            &binding.to.quick
        } else {
            &binding.to.bulk
        };
        let destination = if id == 0 {
            queue.reserve().await.map_err(|_| Error(410))?
        } else {
            let Ok(slot) = queue.try_reserve() else {
                return binding.congestion();
            };
            slot
        };
        binding.budget.charge(dir, bytes.len()).await?;
        ensure(
            live(&binding.lease) && binding.to.open() && self.out.open(),
            410,
        )?;
        binding.stalled.store(0, Ordering::Relaxed);
        destination.send(Packet {
            message: Message::Binary(bytes),
            lease: Some(binding.lease),
            _space: space,
        });
        Ok(())
    }
}

pub enum Session {
    Control {
        account: String,
        // Outlives the socket when the recipient takes its endpoint back.
        owner: u64,
        events: Option<watch::Receiver<String>>,
    },
    Data {
        account: String,
        owner: u64,
        port: Port,
    },
    Legacy {
        account: String,
        route: String,
        port: Port,
    },
}

impl Session {
    fn unregister(self, id: u64, code: u16, state: &mut crate::directory::State) {
        match self {
            Self::Control { account, owner, .. } => {
                if let Some(room) = state.rooms.get_mut(&account)
                    && room.clients.get(&owner).is_some_and(|ep| ep.out.id == id)
                {
                    // A goodbye or a refused message gives up the channels, a lost connection does not.
                    if matches!(code, 1000 | 4003) {
                        room.disconnect(owner, 4000);
                    } else {
                        room.lose(owner);
                        state.busy.insert(account);
                    }
                }
            }
            Self::Data { account, owner, .. } => {
                if let Some(room) = state.rooms.get_mut(&account) {
                    room.drop_relay(owner, id);
                }
            }
            Self::Legacy { account, route, .. } => {
                if let Some(room) = state.rooms.get_mut(&account) {
                    room.leave_legacy(&route, id);
                }
            }
        }
    }

    async fn input(
        &self,
        msg: Message,
        dir: &Directory,
        shared: &Arc<Semaphore>,
        out: &Outbox,
    ) -> Result<()> {
        match (self, msg) {
            (Self::Control { account, owner, .. }, Message::Text(text)) => {
                let value: Value = serde_json::from_str(&text)?;
                let key = account.clone();
                let (id, socket) = (*owner, out.id);
                dir.call(move |state| state.control(&key, id, socket, &value))
                    .await
            }
            (Self::Legacy { port, .. }, Message::Binary(b)) => {
                timeout(STALL, port.forward(dir, shared, 0, b))
                    .await
                    .map_err(|_| Error(503))?
            }
            (
                Self::Data {
                    account,
                    owner,
                    port,
                },
                Message::Binary(b),
            ) if b.len() >= 5 + 28 && b[4] <= 1 => {
                let code = u32::from_be_bytes(b[0..4].try_into().unwrap());
                match port.forward(dir, shared, code, b).await {
                    Ok(()) | Err(Error(404 | 410)) => Ok(()), // a close can race in-flight frames
                    Err(e) => {
                        let owner = *owner;
                        let key = account.clone();
                        dir.call(move |state| {
                            let room = state.rooms.get_mut(&key).ok_or(Error(410))?;
                            room.relay_error(owner, code, e);
                            Ok(())
                        })
                        .await
                    }
                }
            }
            _ => Err(Error(400)),
        }
    }
}

async fn connected(first: &str, dir: &Directory, kind: &str, out: Outbox) -> Result<Session> {
    ensure(first.len() <= 512, 400)?;
    let v: Value = serde_json::from_str(first)?;
    match kind {
        "legacy" => dir.call(move |state| state.legacy(&v, out)).await,
        "control" => dir.call(move |state| state.connect(&v, out, false)).await,
        "relay" => dir.call(move |state| state.connect(&v, out, true)).await,
        _ => Err(Error(404)),
    }
}

async fn serve(
    socket: &mut WebSocket,
    mut session: Session,
    dir: Directory,
    shared: Arc<Semaphore>,
    out: Outbox,
    mut inbox: Inbox,
    restart: &mut watch::Receiver<bool>,
) -> u16 {
    let (mut writer, mut reader) = socket.split();
    let mut events = match &mut session {
        // Move the subscription to the send loop. Cloning it would charge
        // every control connection twice against the account's poll limit.
        Session::Control { events, .. } => events.take(),
        _ => None,
    };
    let mut incoming = Rate::new(256);
    let mut signal = Rate::new(256 * 1024);
    let heartbeat = if events.is_some() { 30 } else { 15 };
    let (alive, mut pong) = watch::channel(true);
    let read = async {
        while let Some(Ok(message)) = reader.next().await {
            if matches!(message, Message::Pong(_)) {
                alive.send_replace(true);
                continue;
            }
            if matches!(message, Message::Ping(_)) {
                continue;
            }
            if let Message::Close(frame) = message {
                // A peer moving to a new connection may still reach us on the old one.
                return if frame.is_some_and(|f| f.code == 4001) {
                    4001
                } else {
                    1000
                };
            }
            if let Message::Text(ref text) = message
                && (!incoming.take(1, 64, 256) || !signal.take(text.len(), 64 * 1024, 256 * 1024))
            {
                return 4008;
            }
            if let Err(e) = session.input(message, &dir, &shared, &out).await {
                return match e.0 {
                    401 | 403 => 4003,
                    409 => 4009,
                    429 | 503 => 4008,
                    _ => 4000,
                };
            }
        }
        4000
    };
    let send = async {
        let first = Instant::now() + Duration::from_secs(rand::random_range(1..=heartbeat));
        let mut ping = tokio::time::interval_at(first, Duration::from_secs(heartbeat));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut check = false;
        let mut sequence = 0u64;
        let mut quick_count = 0usize;
        // A directory change can arrive while the socket upgrade is yielding.
        // The generation's acknowledgement must always be the first message.
        if events.is_some() {
            let Some(ready) = inbox.quick.recv().await else {
                return 4000;
            };
            if !matches!(timeout(STALL, writer.send(ready.message)).await, Ok(Ok(()))) {
                return 4008;
            }
        }
        loop {
            let packet = tokio::select! {
                biased;
                _ = ping.tick() => {
                    if check && !pong.has_changed().unwrap_or(false) {
                        break;
                    }
                    pong.borrow_and_update();
                    check = true;
                    let ping = writer.send(Message::Ping(Bytes::new()));
                    if !matches!(timeout(STALL, ping).await, Ok(Ok(()))) {
                        break;
                    }
                    continue;
                }
                updated = async { events.as_mut().unwrap().changed().await }, if events.is_some() => {
                    if updated.is_err() { break; }
                    sequence += 1;
                    let version = events.as_mut().unwrap().borrow_and_update().clone();
                    let text = serde_json::json!({
                        "type": "changed", "sequence": sequence, "version": version
                    }).to_string();
                    let send = writer.send(Message::Text(text.into()));
                    if !matches!(timeout(STALL, send).await, Ok(Ok(()))) {
                        break;
                    }
                    continue;
                }
                Some(p) = inbox.quick.recv(), if quick_count < 8 || inbox.bulk.is_empty() => {
                    quick_count += 1;
                    p
                }
                Some(p) = inbox.bulk.recv() => {
                    quick_count = 0;
                    p
                }
            };
            if packet.lease.as_ref().is_some_and(|lease| !live(lease)) {
                continue;
            }
            if !matches!(
                timeout(STALL, writer.send(packet.message)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
        4000
    };
    let code = tokio::select! {
        biased;
        _ = restart.changed() => 1012,
        _ = inbox.stop.changed() => *inbox.stop.borrow(),
        code = read => code,
        code = send => code,
    };
    out.close(code);
    let id = out.id;
    dir.cleanup(move |state| session.unregister(id, code, state))
        .await;
    code
}

pub async fn run(
    mut socket: WebSocket,
    dir: Directory,
    kind: &str,
    shared: Arc<Semaphore>,
    permit: OwnedSemaphorePermit,
    mut restart: watch::Receiver<bool>,
) {
    let (out, inbox) = Outbox::new(kind == "control");
    // Only interrupt the first read. Once registration starts we must take
    // ownership of the session so disconnect can unregister it.
    let auth = tokio::select! {
        biased;
        _ = restart.changed() => None,
        first = timeout(HELLO, socket.recv()) => {
            Some(match first {
                Ok(Some(Ok(Message::Text(text)))) => connected(&text, &dir, kind, out.clone()).await,
                Err(_) => Err(Error(408)),
                _ => Err(Error(400)),
            })
        }
    };
    drop(permit);
    let code = match auth {
        None => 1012,
        Some(Ok(session)) => {
            serve(&mut socket, session, dir, shared, out, inbox, &mut restart).await
        }
        // A late hello is a slow link, not a refusal.
        Some(Err(Error(408))) => 4000,
        Some(Err(Error(409))) => 4009,
        Some(Err(Error(429 | 503))) => 4008,
        _ => 4003,
    };
    // Tungstenite queues the reply to a peer-initiated close itself. Sending
    // a second Close drops that reply and reports 1006 to the reconnecting peer.
    if matches!(code, 1000 | 4001) {
        let _ = timeout(Duration::from_secs(1), socket.flush()).await;
        return;
    }
    let _ = timeout(
        Duration::from_secs(1),
        socket.send(Message::Close(Some(CloseFrame {
            code,
            reason: "".into(),
        }))),
    )
    .await;
}

pub const MAX_FRAME: usize = FRAME;

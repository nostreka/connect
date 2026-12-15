// SPDX-License-Identifier: MPL-2.0
//! Sockets exchange bounded ciphertext without a trip through the directory.
// A binding exists only while both controls and the grant are live.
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
    pub budget: Arc<Budget>,
    channels: Arc<Mutex<HashMap<u32, Binding>>>,
}

impl Port {
    pub fn new(out: Outbox, budget: Arc<Budget>) -> Self {
        Self {
            out,
            budget,
            channels: Default::default(),
        }
    }

    pub fn bind(&self, id: u32, peer: &Port, lease: Lease) -> bool {
        let mut channels = self.channels.lock().unwrap();
        if channels.get(&id).is_some_and(|b| b.to.id == peer.out.id) {
            return false;
        }
        channels.insert(
            id,
            Binding {
                to: peer.out.clone(),
                lease,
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
        self.budget.charge(dir, bytes.len()).await?;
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
    fn unregister(self, id: u64, state: &mut crate::directory::State) {
        match self {
            Self::Control { account, .. } => {
                if let Some(room) = state.rooms.get_mut(&account) {
                    room.disconnect(id, 4000);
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
            (Self::Control { account, .. }, Message::Text(text)) => {
                let value: Value = serde_json::from_str(&text)?;
                let key = account.clone();
                let id = out.id;
                dir.call(move |state| state.control(&key, id, &value)).await
            }
            (Self::Legacy { account, route, .. }, Message::Text(text)) if text.len() <= 50 => {
                let key = account.clone();
                let route = route.clone();
                let id = out.id;
                dir.call(move |state| state.bind_legacy(&key, &route, id, &text))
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

async fn connected(
    socket: &mut WebSocket,
    dir: &Directory,
    kind: &str,
    out: Outbox,
) -> Result<Session> {
    // Once the directory accepts a registration, always take ownership of
    // the session so disconnect can unregister it, even under writer load.
    let Ok(Some(Ok(Message::Text(first)))) = timeout(Duration::from_secs(5), socket.recv()).await
    else {
        return Err(Error(400));
    };
    ensure(first.len() <= 512, 400)?;
    let v: Value = serde_json::from_str(&first)?;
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
            if matches!(message, Message::Close(_)) {
                return 1000;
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
        _ = inbox.stop.changed() => *inbox.stop.borrow(),
        code = read => code,
        code = send => code,
    };
    out.close(code);
    let id = out.id;
    dir.cleanup(move |state| session.unregister(id, state))
        .await;
    code
}

pub async fn run(
    mut socket: WebSocket,
    dir: Directory,
    kind: &str,
    shared: Arc<Semaphore>,
    permit: OwnedSemaphorePermit,
) {
    let (out, inbox) = Outbox::new(kind == "control");
    let auth = connected(&mut socket, &dir, kind, out.clone()).await;
    drop(permit);
    let code = match auth {
        Ok(session) => serve(&mut socket, session, dir, shared, out, inbox).await,
        Err(Error(409)) => 4009,
        Err(Error(429 | 503)) => 4008,
        _ => 4003,
    };
    // Tungstenite queues the reply to a peer-initiated close itself. Sending
    // a second Close drops that reply and reports 1006 to the reconnecting peer.
    if code == 1000 {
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

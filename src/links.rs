// SPDX-License-Identifier: MPL-2.0
//! Temporary public addresses of a local web server. Each link has its own
//! subdomain. Its host dials out, once per upstream connection, so no port
//! opens there. Unlike a channel, Connect can read this traffic.
use crate::{
    directory::Directory,
    error::{Error, Result, ensure},
    now,
    quota::{Budget, Rate, Tier},
    random,
};
use axum::{
    body::Body,
    extract::ws::{CloseFrame, Message, WebSocket},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use hyper::{
    body::Incoming,
    client::conn::http1::SendRequest,
    upgrade::{OnUpgrade, Upgraded},
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    time::timeout,
};

const HELLO: Duration = Duration::from_secs(20);
const DIAL: Duration = Duration::from_secs(10);
const CHECK: Duration = Duration::from_secs(15);
const MAX_LIFE: i64 = 25 * 60 * 60 * 1000;
const REQUESTS: usize = 64;
const PROTOCOL: &str = "nostreka-link";
// The computer is there but nothing listens on the port.
const OFFLINE: &str = "x-nostreka-link";
const CHUNK: usize = 32 * 1024;

/// What an approved computer may publish, from its account tier.
pub struct Publisher {
    pub account: String,
    pub payer: String,
    pub device: String,
    pub auth: String,
    pub tier: Tier,
}

struct Host {
    device: String,
    calls: mpsc::Sender<String>,
    budget: Arc<Budget>,
}

struct Link {
    label: String,
    host: Arc<Host>,
    expires: i64,
    stop: watch::Sender<bool>,
    // Counts requests in flight. Kept connections are never more than that.
    slots: Arc<Semaphore>,
    requests: Mutex<Rate>,
    idle: Mutex<Vec<SendRequest<Body>>>,
}

pub struct Links {
    domain: String,
    dir: Directory,
    active: Mutex<HashMap<String, Arc<Link>>>,
    dialed: Mutex<HashMap<String, oneshot::Sender<Upgraded>>>,
    requests: Mutex<Rate>,
    pub sockets: Arc<Semaphore>,
}

pub fn valid_domain(value: &str) -> bool {
    value.len() <= 200
        && value.split('.').count() >= 2
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

// The label is the whole secret: 26 base32 characters carry 130 bits.
fn valid_label(value: &str) -> bool {
    value.len() == 26
        && value
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

impl Links {
    pub fn new(domain: String, dir: Directory) -> Self {
        Self {
            domain,
            dir,
            active: Default::default(),
            dialed: Default::default(),
            requests: Mutex::new(Rate::new(8000)),
            sockets: Arc::new(Semaphore::new(4096)),
        }
    }

    pub fn label(&self, headers: &HeaderMap) -> Option<String> {
        let host = headers.get(header::HOST)?.to_str().ok()?;
        let label = host.strip_suffix(&self.domain)?.strip_suffix('.')?;
        Some(label.to_owned())
    }

    fn find(&self, label: &str) -> Option<Arc<Link>> {
        let link = self.active.lock().unwrap().get(label)?.clone();
        (link.expires > now()).then_some(link)
    }

    // One visitor request over an upstream connection, new or kept alive.
    pub async fn visit(self: &Arc<Self>, label: &str, req: hyper::Request<Incoming>) -> Response {
        let polish = req
            .headers()
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("pl"));
        if !self.requests.lock().unwrap().take(1, 4000, 8000) {
            return Error(429).into_response();
        }
        let Some(link) = self.find(label) else {
            return notice(StatusCode::NOT_FOUND, polish);
        };
        if !link.requests.lock().unwrap().take(1, 500, 4000) {
            return Error(429).into_response();
        }
        match self.forward(&link, req).await {
            Ok(response) if response.headers().contains_key(OFFLINE) => {
                notice(StatusCode::BAD_GATEWAY, polish)
            }
            Ok(response) => response,
            Err(Error(429)) => Error(429).into_response(),
            Err(_) => notice(StatusCode::BAD_GATEWAY, polish),
        }
    }

    async fn forward(
        self: &Arc<Self>,
        link: &Arc<Link>,
        req: hyper::Request<Incoming>,
    ) -> Result<Response> {
        let slot = timeout(DIAL, link.slots.clone().acquire_owned())
            .await
            .map_err(|_| Error(429))?
            .map_err(|_| Error(502))?;
        let (mut parts, body) = req.into_parts();
        let upgrade = upgrades(&parts);
        let visitor = parts.extensions.remove::<OnUpgrade>();
        clean(&mut parts.headers, upgrade);
        parts
            .headers
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let mut req = hyper::Request::from_parts(parts, Body::new(body));
        // A kept connection can close just as it is picked. The request comes
        // back unsent then and goes out on another one.
        let (mut response, sender) = loop {
            let kept = {
                let mut idle = link.idle.lock().unwrap();
                idle.retain(|s| !s.is_closed());
                idle.pop()
            };
            let reused = kept.is_some();
            let mut sender = match kept {
                Some(sender) => sender,
                None => self.connect(link).await?,
            };
            match sender.try_send_request(req).await {
                Ok(response) => break (response, sender),
                Err(mut error) => match error.take_message() {
                    Some(unsent) if reused => req = unsent,
                    _ => return Err(Error(502)),
                },
            }
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let visitor = visitor.filter(|_| upgrade).ok_or(Error(502))?;
            let upstream = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let _slot = slot;
                if let (Ok(a), Ok(b)) = tokio::join!(visitor, upstream) {
                    let (mut a, mut b) = (TokioIo::new(a), TokioIo::new(b));
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        } else {
            let link = link.clone();
            tokio::spawn(async move {
                let mut sender = sender;
                // Ready again once the visitor has read the whole response.
                if sender.ready().await.is_ok() && !*link.stop.borrow() {
                    link.idle.lock().unwrap().push(sender);
                }
                drop(slot);
            });
        }
        let (mut parts, body) = response.into_parts();
        let switching = parts.status == StatusCode::SWITCHING_PROTOCOLS;
        clean(&mut parts.headers, switching);
        host_only_cookies(&mut parts.headers);
        parts
            .headers
            .insert("x-robots-tag", HeaderValue::from_static("noindex"));
        Ok(Response::from_parts(parts, Body::new(body)))
    }

    async fn connect(self: &Arc<Self>, link: &Arc<Link>) -> Result<SendRequest<Body>> {
        let ticket = random();
        let (send, receive) = oneshot::channel();
        self.dialed.lock().unwrap().insert(ticket.clone(), send);
        let call = json!({"type":"visit","label":link.label,"ticket":ticket}).to_string();
        let mut stop = link.stop.subscribe();
        let socket = if *stop.borrow() || link.host.calls.try_send(call).is_err() {
            None
        } else {
            tokio::select! {
                socket = timeout(DIAL, receive) => socket.ok().and_then(|s| s.ok()),
                _ = stop.changed() => None,
            }
        };
        self.dialed.lock().unwrap().remove(&ticket);
        let socket = socket.ok_or(Error(502))?;
        let (near, far) = tokio::io::duplex(2 * CHUNK);
        let (dir, budget) = (self.dir.clone(), link.host.budget.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = pump(socket, far, &dir, &budget) => {},
                _ = stop.wait_for(|stopped| *stopped) => {},
            }
        });
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near))
            .await
            .map_err(|_| Error(502))?;
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        Ok(sender)
    }

    // The computer answers a visit with a connection of its own.
    pub fn dialed(&self, parts: &mut Parts) -> Result<Response> {
        ensure(
            parts
                .headers
                .get(header::UPGRADE)
                .is_some_and(|v| v == PROTOCOL),
            400,
        )?;
        let ticket = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
            .ok_or(Error(401))?;
        let waiting = self.dialed.lock().unwrap().remove(ticket);
        let waiting = waiting.ok_or(Error(404))?;
        let upgrade = parts.extensions.remove::<OnUpgrade>().ok_or(Error(400))?;
        tokio::spawn(async move {
            if let Ok(socket) = upgrade.await {
                let _ = waiting.send(socket);
            }
        });
        let headers = [("connection", "upgrade"), ("upgrade", PROTOCOL)];
        Ok((StatusCode::SWITCHING_PROTOCOLS, headers).into_response())
    }

    pub async fn publish(&self, mut socket: WebSocket, mut restart: watch::Receiver<bool>) {
        let code = tokio::select! {
            biased;
            _ = restart.changed() => 1012,
            code = self.publisher(&mut socket) => code,
        };
        let close = CloseFrame {
            code,
            reason: "".into(),
        };
        let _ = timeout(
            Duration::from_secs(1),
            socket.send(Message::Close(Some(close))),
        )
        .await;
    }

    async fn publisher(&self, socket: &mut WebSocket) -> u16 {
        let first = match timeout(HELLO, socket.recv()).await {
            Ok(Some(Ok(Message::Text(text)))) => text,
            _ => return 4000,
        };
        let publisher = match serde_json::from_str::<Value>(&first) {
            Ok(hello) => self.dir.call(move |s| s.publisher(&hello)).await,
            Err(_) => return 4003,
        };
        let publisher = match publisher {
            Ok(publisher) => publisher,
            Err(Error(429 | 503)) => return 4008,
            Err(_) => return 4003,
        };
        let (calls, mut outgoing) = mpsc::channel(256);
        let host = Arc::new(Host {
            device: publisher.device.clone(),
            calls,
            budget: Arc::new(Budget::new(&publisher.payer, publisher.tier)),
        });
        let code = self
            .serve(socket, &publisher, &host, &mut outgoing, &first)
            .await;
        let _ = self.replace(&host, Vec::new());
        let budget = host.budget.clone();
        self.dir
            .cleanup(move |s| {
                let _ = budget.release(&s.store.db);
            })
            .await;
        code
    }

    async fn serve(
        &self,
        socket: &mut WebSocket,
        publisher: &Publisher,
        host: &Arc<Host>,
        outgoing: &mut mpsc::Receiver<String>,
        first: &str,
    ) -> u16 {
        let mut check = tokio::time::interval(CHECK);
        check.tick().await;
        let mut heard = true;
        let mut changes = Rate::new(32);
        let mut list = Some(first.to_owned());
        loop {
            if let Some(text) = list.take() {
                let ready = changes.take(1, 4, 32)
                    && parse(&text, publisher.tier.web_links)
                        .and_then(|links| self.replace(host, links))
                        .is_ok();
                let reply = json!({"type":"ready","host":self.domain}).to_string();
                if !ready || !sent(socket, Message::Text(reply.into())).await {
                    return 4000;
                }
            }
            tokio::select! {
                message = socket.recv() => match message {
                    Some(Ok(Message::Text(text))) => list = Some(text.to_string()),
                    Some(Ok(Message::Pong(_) | Message::Ping(_))) => heard = true,
                    _ => return 1000,
                },
                Some(call) = outgoing.recv() => {
                    if !sent(socket, Message::Text(call.into())).await {
                        return 4000;
                    }
                }
                _ = check.tick() => {
                    let (auth, account) = (publisher.auth.clone(), publisher.account.clone());
                    let current = self.dir.wait_call(move |s| s.may_publish(&auth, &account)).await;
                    if matches!(current, Err(Error(401 | 403))) {
                        return 4003;
                    }
                    if !std::mem::take(&mut heard)
                        || !sent(socket, Message::Ping(Bytes::new())).await
                    {
                        return 4000;
                    }
                }
            }
        }
    }

    // The list is complete each time. Whatever it leaves out ends with its connections.
    fn replace(&self, host: &Arc<Host>, wanted: Vec<(String, i64)>) -> Result<()> {
        let mut active = self.active.lock().unwrap();
        for (label, _) in &wanted {
            ensure(
                active
                    .get(label)
                    .is_none_or(|l| l.host.device == host.device),
                409,
            )?;
        }
        let ends = |link: &Arc<Link>| {
            Arc::ptr_eq(&link.host, host)
                && !wanted
                    .iter()
                    .any(|(l, e)| *l == link.label && *e == link.expires)
        };
        active.retain(|_, link| {
            let keep = !ends(link);
            if !keep {
                link.stop.send_replace(true);
            }
            keep
        });
        for (label, expires) in wanted {
            if active
                .get(&label)
                .is_some_and(|l| Arc::ptr_eq(&l.host, host))
            {
                continue;
            }
            let link = Arc::new(Link {
                label: label.clone(),
                host: host.clone(),
                expires,
                stop: watch::Sender::new(false),
                slots: Arc::new(Semaphore::new(REQUESTS)),
                requests: Mutex::new(Rate::new(4000)),
                idle: Default::default(),
            });
            let ended = Arc::downgrade(&link);
            tokio::spawn(async move {
                let left = (expires - now()).max(0) as u64;
                tokio::time::sleep(Duration::from_millis(left)).await;
                if let Some(link) = ended.upgrade() {
                    link.stop.send_replace(true);
                }
            });
            // The same computer came back on a new connection.
            if let Some(old) = active.insert(label, link) {
                old.stop.send_replace(true);
            }
        }
        Ok(())
    }
}

async fn sent(socket: &mut WebSocket, message: Message) -> bool {
    matches!(timeout(CHECK, socket.send(message)).await, Ok(Ok(())))
}

fn parse(text: &str, limit: usize) -> Result<Vec<(String, i64)>> {
    let value: Value = serde_json::from_str(text)?;
    let links = value["links"].as_array().ok_or(Error(400))?;
    ensure(links.len() <= limit, 403)?;
    let mut list: Vec<(String, i64)> = Vec::with_capacity(links.len());
    for link in links {
        let label = link["label"].as_str().filter(|l| valid_label(l));
        let label = label.ok_or(Error(400))?.to_owned();
        let expires = link["expires"].as_i64().ok_or(Error(400))?;
        ensure(expires <= now() + MAX_LIFE, 400)?;
        ensure(list.iter().all(|(l, _)| *l != label), 400)?;
        list.push((label, expires));
    }
    Ok(list)
}

async fn pump(socket: Upgraded, far: DuplexStream, dir: &Directory, budget: &Budget) {
    let (host_reader, host_writer) = tokio::io::split(TokioIo::new(socket));
    let (reader, writer) = tokio::io::split(far);
    tokio::select! {
        _ = carry(host_reader, writer, dir, budget) => {},
        _ = carry(reader, host_writer, dir, budget) => {},
    }
}

async fn carry(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    dir: &Directory,
    budget: &Budget,
) {
    let mut buffer = vec![0; CHUNK];
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        if budget.charge(dir, n).await.is_err()
            || to.write_all(&buffer[..n]).await.is_err()
            || to.flush().await.is_err()
        {
            break;
        }
    }
}

fn upgrades(parts: &Parts) -> bool {
    parts
        .headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn clean(headers: &mut HeaderMap, upgrade: bool) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    for name in listed {
        if !(upgrade && name == header::UPGRADE) {
            headers.remove(name);
        }
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "forwarded",
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(header::UPGRADE);
    }
}

// Links are siblings under one domain. A cookie for the whole domain would
// reach the pages behind other links.
fn host_only_cookies(headers: &mut HeaderMap) {
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| {
            let kept: Vec<_> = std::str::from_utf8(v.as_bytes())
                .ok()?
                .split(';')
                .filter(|part| {
                    let name = part.split('=').next().unwrap_or("").trim();
                    !name.eq_ignore_ascii_case("domain")
                })
                .collect();
            HeaderValue::from_bytes(kept.join(";").as_bytes()).ok()
        })
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
}

fn notice(status: StatusCode, polish: bool) -> Response {
    let gone = status == StatusCode::NOT_FOUND;
    let (lang, title, text) = match (polish, gone) {
        (true, true) => (
            "pl",
            "Ten link nie działa",
            "Mógł wygasnąć albo zostać wyłączony. Komputer z tą stroną może też być offline.",
        ),
        (true, false) => (
            "pl",
            "Strona nie odpowiada",
            "Link jest ważny, ale serwer strony nie działa. Spróbuj ponownie za chwilę.",
        ),
        (false, true) => (
            "en",
            "This link doesn’t work",
            "It may have expired or been turned off. The computer with this page may also be offline.",
        ),
        (false, false) => (
            "en",
            "The page isn’t responding",
            "The link is valid, but the server behind it isn’t running. Try again in a moment.",
        ),
    };
    let page = format!(
        "<!doctype html><html lang={lang}><meta charset=utf-8>\
<meta name=viewport content=\"width=device-width\"><meta name=color-scheme content=\"light dark\">\
<title>{title}</title><style>body{{font:17px/1.5 system-ui;max-width:30rem;margin:20vh auto;\
padding:0 1.5rem}}h1{{font-size:1.4rem}}</style><h1>{title}</h1><p>{text}"
    );
    (
        status,
        [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
            ("x-robots-tag", "noindex"),
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
        ],
        page,
    )
        .into_response()
}

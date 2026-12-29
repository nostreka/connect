// SPDX-License-Identifier: MPL-2.0
use crate::{
    BASE64,
    assets::Assets,
    clerk::Clerk,
    digest,
    directory::{Directory, Reply, Request},
    error::{Error, Result, ensure},
    links::Links,
    quota::{MIB, Rate},
    relay, valid_id,
};
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{FromRequestParts, WebSocketUpgrade},
    http::{HeaderMap, Method, StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use base64::Engine;
use bytes::Bytes;
use hyper::{
    body::{Body as _, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::timeout,
};

const OCTET: &str = "application/octet-stream";
const SMALL: usize = 70 * 1024;

// Only a configured immediate proxy may provide a client address. Never accept
// an arbitrary public X-Forwarded-For chain as the source for rate limiting.
struct Sources {
    proxy: Option<IpAddr>,
    general: Rate,
    enroll: Rate,
    assets: Rate,
    peers: HashMap<IpAddr, (Rate, Rate)>,
    swept: std::time::Instant,
}

impl Sources {
    fn admit(&mut self, peer: IpAddr, parts: &Parts) -> Result<()> {
        let ip = if self.proxy == Some(peer) {
            header(&parts.headers, "x-real-ip")
                .parse()
                .map_err(|_| Error(400))?
        } else {
            peer
        };
        let enrollment = matches!(parts.uri.path(), "/v1/link" | "/v1/identify");
        ensure(self.general.take(1, 8_000, 16_000), 429)?;
        if enrollment {
            ensure(self.enroll.take(1, 100, 200), 429)?;
        }
        if self.peers.len() >= 32_768 && !self.peers.contains_key(&ip) {
            ensure(self.swept.elapsed().as_secs() >= 1, 429)?;
            self.swept = std::time::Instant::now();
            self.peers.retain(|_, (general, _)| general.idle() < 60);
            ensure(self.peers.len() < 32_768, 429)?;
        }
        let (general, signups) = self
            .peers
            .entry(ip)
            .or_insert_with(|| (Rate::new(1024), Rate::new(64)));
        ensure(
            general.take(1, 512, 1024) && (!enrollment || signups.take(1, 8, 64)),
            429,
        )
    }
}

pub struct App {
    origin: String,
    host: String,
    clerk: Clerk,
    dir: Directory,
    assets: Assets,
    sources: Mutex<Sources>,
    handshake: Arc<Semaphore>,
    legacy: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    pub restart: watch::Sender<bool>,
    relay_space: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    access: Arc<Semaphore>,
    rotation: Arc<Semaphore>,
    polls: Arc<Semaphore>,
    large: Arc<Semaphore>,
    blocks: Arc<Semaphore>,
    max_commit_body: usize,
    max_json_tokens: usize,
    pub links: Option<Arc<Links>>,
}

impl App {
    pub fn new(
        origin: String,
        proxy: Option<IpAddr>,
        clerk: Clerk,
        dir: Directory,
        assets: Assets,
        max_commit_body: usize,
        max_json_tokens: usize,
    ) -> Self {
        let host = origin.split_once("://").unwrap().1.to_owned();
        Self {
            origin,
            host,
            clerk,
            dir,
            assets,
            sources: Mutex::new(Sources {
                proxy,
                swept: std::time::Instant::now(),
                peers: HashMap::new(),
                general: Rate::new(16_000),
                enroll: Rate::new(200),
                assets: Rate::new(64 * MIB),
            }),
            handshake: Arc::new(Semaphore::new(512)),
            legacy: Arc::new(Semaphore::new(1024)),
            restart: watch::Sender::new(false),
            sockets: Arc::new(Semaphore::new(16_384)),
            relay_space: Arc::new(Semaphore::new(64 * MIB)),
            requests: Arc::new(Semaphore::new(512)),
            access: Arc::new(Semaphore::new(32)),
            rotation: Arc::new(Semaphore::new(1)),
            polls: Arc::new(Semaphore::new(16_384)),
            large: Arc::new(Semaphore::new(4)),
            blocks: Arc::new(Semaphore::new(32)),
            max_commit_body,
            max_json_tokens,
            links: None,
        }
    }

    async fn handle(&self, peer: IpAddr, req: hyper::Request<Incoming>) -> Result<Response> {
        let (mut parts, body) = req.into_parts();
        let path = parts.uri.path();
        if parts.method == Method::GET && path == "/healthz" {
            return Ok(Json(json!({"ok":true})).into_response());
        }
        ensure(header(&parts.headers, "host") == self.host, 421)?;
        self.sources.lock().unwrap().admit(peer, &parts)?;
        ensure(parts.headers.get_all("origin").iter().count() <= 1, 403)?;
        if parts.method == Method::GET {
            ensure(!parts.headers.contains_key("service-worker"), 403)?;
            if let Some(links) = &self.links
                && path == "/v2/links/visit"
            {
                return links.dialed(&mut parts);
            }
            let kind = match path {
                "/v1/relay" => "legacy",
                "/v2/control" => "control",
                "/v2/relay" => "relay",
                "/v2/links" if self.links.is_some() => "links",
                _ => {
                    let response = self.assets.get(path, &parts.headers)?;
                    // Keep the small sign-in and configuration documents available
                    // even if downloads of compressed application assets saturate.
                    let bytes = response.body().size_hint().exact().unwrap_or(0) as usize;
                    if bytes > 8192 {
                        ensure(
                            self.sources
                                .lock()
                                .unwrap()
                                .assets
                                .take(bytes, 32 * MIB, 64 * MIB),
                            429,
                        )?;
                    }
                    return Ok(response);
                }
            };
            ensure(parts.uri.query().is_none(), 404)?;
            ensure(
                !parts.headers.contains_key("origin")
                    || header(&parts.headers, "origin") == self.origin,
                403,
            )?;
            let restart = self.restart.subscribe();
            ensure(!*restart.borrow(), 503)?;
            let links = self.links.as_ref().filter(|_| kind == "links");
            let slot = acquire(links.map_or(&self.sockets, |l| &l.sockets))?;
            let old = if kind == "legacy" {
                Some(acquire(&self.legacy)?)
            } else {
                None
            };
            let pending = acquire(&self.handshake)?;
            let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
                .await
                .map_err(|_| Error(400))?;
            let dir = self.dir.clone();
            let space = self.relay_space.clone();
            let links = links.cloned();
            return Ok(upgrade
                .read_buffer_size(2048)
                .write_buffer_size(0)
                .max_write_buffer_size(2 * relay::MAX_FRAME)
                .max_message_size(relay::MAX_FRAME)
                .max_frame_size(relay::MAX_FRAME)
                .on_upgrade(move |socket| async move {
                    let _slots = (slot, old);
                    if let Some(links) = links {
                        drop(pending);
                        return links.publish(socket, restart).await;
                    }
                    relay::run(socket, dir, kind, space, pending, restart).await;
                }));
        }
        let push = path == "/v1/push";
        ensure(
            parts.uri.query().is_none()
                && if push {
                    matches!(parts.method, Method::PUT | Method::DELETE)
                } else {
                    parts.method == Method::POST
                },
            404,
        )?;
        let action = match path {
            "/v1/push" if parts.method == Method::PUT => "push",
            "/v1/push" => "push/delete",
            "/v1/web" | "/v1/renew" | "/v1/leave" | "/v1/check" | "/v1/hosts" | "/v1/open"
            | "/v1/redeem" | "/v1/recover" | "/v1/recovery" | "/v1/accept" => {
                return Err(Error(410));
            }
            "/v1/owner-block" => "owner-block",
            "/v2/attach" => "attach",
            "/v2/sync/stage" | "/v2/sync/commit" | "/v2/sync/head" | "/v2/sync/block" => &path[4..],
            _ => path
                .strip_prefix("/v1/")
                .filter(|s| {
                    !s.is_empty() && *s != "attach" && s.bytes().all(|b| b.is_ascii_lowercase())
                })
                .ok_or(Error(404))?,
        };
        let access = matches!(
            action,
            "revoke" | "remove" | "block" | "owner-block" | "logout" | "browser"
        );
        let request = acquire(if access { &self.access } else { &self.requests })?;
        let (req, mut space) = self.parse(action, &parts.headers, Body::new(body)).await?;
        drop(parts);
        let req = Arc::new(req);
        let mut reply = self.dir.request(req.clone(), true).await?;
        drop(request);
        if let Reply::Wait(mut changes, ms) = reply {
            drop(space.take());
            let _slot = acquire(&self.polls)?;
            match timeout(Duration::from_millis(ms as u64), changes.changed()).await {
                Err(_) => return Ok(StatusCode::NO_CONTENT.into_response()),
                Ok(Err(_)) => return Err(Error(503)),
                Ok(Ok(())) => {}
            }
            if req.action == "read" {
                space = Some(acquire(&self.large)?);
            }
            reply = self.dir.request(req.clone(), false).await?;
        }
        // Keep the bulk permit until hyper drops the last outgoing buffer,
        // including a slow reader which has stopped accepting bytes.
        respond(reply, req.binary, space).await
    }

    async fn parse(
        &self,
        action: &str,
        h: &HeaderMap,
        body: Body,
    ) -> Result<(Request, Option<OwnedSemaphorePermit>)> {
        let signed = action == "owner-block";
        let session = matches!(
            action,
            "fleet" | "block" | "identify" | "logout" | "signoutothers"
        );
        let (auth, identity) = if signed {
            (String::new(), None)
        } else {
            let token = header(h, "authorization")
                .strip_prefix("Bearer ")
                .filter(|s| !s.is_empty() && s.len() <= 16 * 1024)
                .ok_or(Error(401))?;
            let identity = if session {
                ensure(header(h, "origin") == self.origin, 403)?;
                Some(self.clerk.verify(token).await?)
            } else {
                ensure(valid_id(token), 401)?;
                None
            };
            (digest(token), identity)
        };
        let media = header(h, "content-type")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let raw = action == "sync/stage" || action == "write" && media == OCTET;
        let limit = match action {
            "push/delete" => 0,
            "sync/stage" => 512 * 1024 + 43,
            "sync/commit" => self.max_commit_body,
            // A sleeping long poll retains its parsed request for up to 20s.
            "read" | "status" | "updates" | "fleet" | "block" | "owner-block" | "sync/head"
            | "sync/block" | "push" => 1024,
            "write" if raw => 12 * MIB,
            "browser" => 2 * MIB,
            "adopt" => MIB,
            "start" | "write" | "remove" | "approve" => 16 * MIB + 512 * 1024,
            _ => SMALL,
        };
        if !session && limit > SMALL {
            let hash = auth.clone();
            let reader = action == "write" && raw;
            let browser = action == "browser";
            self.dir
                .enqueue(action == "remove" || browser, move |state| {
                    let d = state.device(&hash)?;
                    if browser {
                        ensure(d["expires"].is_null() && d["manager"] == 1, 403)?;
                    }
                    if reader {
                        ensure(
                            d["expires"].is_null()
                                && d["account"].is_string()
                                && d["keyBox"].is_string(),
                            403,
                        )?;
                    }
                    Ok(())
                })
                .await?;
        }
        // A removal carries no body.
        ensure(
            action == "push/delete" || media == if raw { OCTET } else { "application/json" },
            415,
        )?;
        if let Some(size) = h.get("content-length") {
            ensure(
                size.to_str()
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .is_some_and(|s| s <= limit),
                413,
            )?;
        }
        let space = if action.starts_with("sync/") {
            Some(acquire(&self.blocks)?)
        } else if action == "remove" {
            Some(acquire(&self.rotation)?)
        } else if limit > SMALL || action == "read" {
            Some(acquire(&self.large)?)
        } else {
            None
        };
        let data = timeout(Duration::from_secs(15), to_bytes(body, limit))
            .await
            .map_err(|_| Error(408))?
            .map_err(|_| Error(413))?;
        let (body, bytes) = if raw {
            let fields = if action == "write" {
                let v = header(h, "x-connect-revision");
                ensure(v.bytes().all(|b| b.is_ascii_digit()), 400)?;
                json!({"revision":v.parse::<i64>().map_err(|_|Error(400))?})
            } else {
                json!({})
            };
            (fields, Some(data))
        } else if action == "push/delete" {
            (json!({}), None)
        } else {
            let max_tokens = self.max_json_tokens;
            let value: Value = if data.len() > SMALL {
                tokio::task::spawn_blocking(move || parse_json(&data, max_tokens))
                    .await
                    .map_err(|_| Error(503))??
            } else {
                parse_json(&data, max_tokens)?
            };
            ensure(value.is_object(), 400)?;
            (value, None)
        };
        let owner_block = if signed {
            Some(crate::store::verify_owner_block(&body)?)
        } else {
            None
        };
        let binary = header(h, "accept").split(',').any(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(OCTET)
        });
        Ok((
            Request {
                action: action.to_owned(),
                auth,
                identity,
                owner_block,
                body,
                bytes,
                binary,
            },
            space,
        ))
    }
}

fn acquire(pool: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
    pool.clone().try_acquire_owned().map_err(|_| Error(503))
}

fn parse_json(bytes: &[u8], max_tokens: usize) -> Result<Value> {
    // Large fields are opaque base64url strings. Cap structure separately so
    // a large array of tiny JSON values cannot amplify the body limit in RAM.
    ensure(
        bytes
            .iter()
            .filter(|b| matches!(b, b'[' | b'{' | b','))
            .nth(max_tokens)
            .is_none(),
        413,
    )?;
    Ok(serde_json::from_slice(bytes)?)
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .and_then(|s| s.to_str().ok())
        .unwrap_or_default()
}

struct Reserved(Vec<u8>, OwnedSemaphorePermit);
impl AsRef<[u8]> for Reserved {
    fn as_ref(&self) -> &[u8] {
        let _ = &self.1;
        &self.0
    }
}

async fn respond(
    reply: Reply,
    binary: bool,
    space: Option<OwnedSemaphorePermit>,
) -> Result<Response> {
    let send = |data: Vec<u8>, mime: &'static str| {
        let bytes = if let Some(slot) = space {
            Bytes::from_owner(Reserved(data, slot))
        } else {
            Bytes::from(data)
        };
        ([("content-type", mime)], bytes).into_response()
    };
    Ok(match reply {
        Reply::Json(v) if v.is_null() => StatusCode::NO_CONTENT.into_response(),
        Reply::Json(v) => send(serde_json::to_vec(&v)?, "application/json"),
        Reply::Created(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Reply::Revoked(instance) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code":"revoked", "instance":instance})),
        )
            .into_response(),
        Reply::Binary(b) => send(b, OCTET),
        Reply::Snapshot(b, revision, epoch, sender, key) if binary => {
            let mut response = send(b, OCTET);
            for (name, value) in [
                ("x-connect-revision", revision.to_string()),
                ("x-connect-epoch", epoch.to_string()),
                ("x-connect-key-sender", sender),
                ("x-connect-key-box", key),
            ] {
                response
                    .headers_mut()
                    .insert(name, value.parse().map_err(|_| Error(500))?);
            }
            response
        }
        Reply::Snapshot(b, revision, epoch, sender, key) => {
            let data = tokio::task::spawn_blocking(move || {
                serde_json::to_vec(&json!({
                    "revision": revision, "epoch": epoch,
                    "key": {"sender": sender, "box": key}, "box": BASE64.encode(b)
                }))
            })
            .await
            .map_err(|_| Error(503))??;
            send(data, "application/json")
        }
        Reply::Wait(..) => return Err(Error(503)),
    })
}

pub async fn serve(listener: TcpListener, app: App) -> io::Result<()> {
    let app = Arc::new(app);
    let pool = Arc::new(Semaphore::new(20_480));
    loop {
        let slot = pool.clone().acquire_owned().await.unwrap();
        // A reset during accept or transient descriptor pressure must not
        // disconnect authenticated peers that are already being served.
        let Ok((socket, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if socket.set_nodelay(true).is_err() {
            continue;
        }
        let app = app.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let handler = service_fn(move |req: hyper::Request<Incoming>| {
                let app = app.clone();
                async move {
                    // Pages behind links keep their own headers. They share nothing with this origin.
                    if let Some(links) = &app.links
                        && let Some(label) = links.label(req.headers())
                    {
                        return Ok(links.visit(&label, req).await);
                    }
                    let preview = req.uri().path() == "/app/preview.html";
                    let mut res = app
                        .handle(peer.ip(), req)
                        .await
                        .unwrap_or_else(Error::into_response);
                    let h = res.headers_mut();
                    h.entry("cache-control")
                        .or_insert("no-store".parse().unwrap());
                    h.entry("referrer-policy")
                        .or_insert("no-referrer".parse().unwrap());
                    h.insert("x-content-type-options", "nosniff".parse().unwrap());
                    if !preview {
                        h.entry("x-frame-options")
                            .or_insert("DENY".parse().unwrap());
                    }
                    Ok::<_, Infallible>(res)
                }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .max_buf_size(32 * 1024)
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(socket), handler)
                .with_upgrades()
                .await;
        });
    }
}

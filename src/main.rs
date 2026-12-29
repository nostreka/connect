// SPDX-License-Identifier: MPL-2.0
mod assets;
mod clerk;
mod control;
mod directory;
mod error;
mod guests;
mod http;
mod legacy;
mod links;
mod moves;
mod push;
mod quota;
mod relay;
mod store;
mod stun;
mod sync;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub fn digest(value: impl AsRef<[u8]>) -> String {
    BASE64.encode(Sha256::digest(value.as_ref()))
}

pub fn random() -> String {
    BASE64.encode(rand::random::<[u8; 32]>())
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 43 && BASE64.decode(value).is_ok()
}

use crate::{
    directory::{Directory, State},
    quota::{Limits, MIB},
};
use serde_json::json;
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::{TcpListener, UdpSocket};

fn option(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn optional_allowance(name: &str) -> io::Result<Option<i64>> {
    let Some(value) = option(name) else {
        return Ok(None);
    };
    value
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .and_then(|n| n.checked_mul(MIB as i64))
        .map(Some)
        .ok_or_else(|| invalid(&format!("{name} must be a non-negative number of MiB")))
}

fn allowance(name: &str, default: i64) -> io::Result<i64> {
    Ok(optional_allowance(name)?.unwrap_or(default * MIB as i64))
}

fn load_tiers(path: &str) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut text = String::new();
    file.take(MIB as u64 + 1).read_to_string(&mut text)?;
    if text.len() > MIB {
        return Err(invalid("CONNECT_TIERS_FILE exceeds 1 MiB"));
    }
    Ok(text)
}

fn valid_stun(value: &str) -> bool {
    let Some(server) = value.strip_prefix("stun:") else {
        return false;
    };
    let (host, port) = server
        .split_once(':')
        .map_or((server, None), |(host, port)| (host, Some(port)));
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
}

fn port() -> io::Result<u16> {
    option("PORT")
        .unwrap_or_else(|| "8765".into())
        .parse()
        .map_err(|_| invalid("Invalid PORT"))
}

fn private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .write(true)
        .read(true)
        .create(true)
        .truncate(false)
        .open(path)
}

fn lock_directory(dir: &Path) -> io::Result<fs::File> {
    let lock = private_file(&dir.join("connect.lock"))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("The Connect database is already in use"))?;
    Ok(lock)
}

fn delete_account() -> io::Result<()> {
    let dir =
        PathBuf::from(option("CONNECT_DATA_DIR").ok_or_else(|| invalid("Set CONNECT_DATA_DIR"))?);
    let origin = option("CONNECT_ORIGIN").ok_or_else(|| invalid("Set CONNECT_ORIGIN"))?;
    let issuer = clerk::issuer(&option("CLERK_PUBLISHABLE_KEY").unwrap_or_default())
        .ok_or_else(|| invalid("Set CLERK_PUBLISHABLE_KEY"))?;
    let _lock = lock_directory(&dir)?;
    let mut line = String::new();
    io::stdin().take(1025).read_to_string(&mut line)?;
    let subject = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(&line);
    if line.len() > 1024 || subject.is_empty() || subject.contains(char::is_whitespace) {
        return Err(invalid("Expected the exact Clerk user ID on stdin"));
    }
    store::delete_account(
        &dir.join("connect.sqlite"),
        &origin,
        &clerk::account_id(&issuer, subject),
    )
    .map_err(|e| match e.0 {
        404 => invalid("No matching Connect account or pending device"),
        409 => invalid("Check the original Connect origin and data directory"),
        _ => io::Error::other("Cannot confirm erasure and WAL truncation. Keep Connect stopped."),
    })
}

async fn start(
    listener: TcpListener,
    origin: String,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    if !store::valid_origin(&origin) {
        return Err(invalid(
            "Set CONNECT_ORIGIN to an HTTPS or HTTP loopback origin without a trailing slash",
        ));
    }
    let key = option("CLERK_PUBLISHABLE_KEY").unwrap_or_default();
    let issuer = clerk::issuer(&key).ok_or_else(|| invalid("Invalid CLERK_PUBLISHABLE_KEY"))?;
    let clerk = clerk::Clerk::new(&issuer, &origin, option("CLERK_AUDIENCE").as_deref());
    #[cfg(test)]
    let clerk = {
        let mut c = clerk;
        c.fixture(serde_json::from_str(&env::var("CONNECT_TEST_JWKS").unwrap()).unwrap());
        c
    };
    let allowed =
        env::var_os("CONNECT_ALLOWED_ACCOUNT_ID").map(|v| v.to_string_lossy().to_string());
    if allowed.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(invalid("Invalid CONNECT_ALLOWED_ACCOUNT_ID"));
    }
    let mut stun = option("CONNECT_STUN");
    if stun.as_deref().is_some_and(|s| !valid_stun(s)) {
        return Err(invalid("Invalid CONNECT_STUN"));
    }
    let mut stun_socket = None;
    if let Some(value) = option("CONNECT_STUN_PORT") {
        let port = value.parse::<u16>().ok().filter(|n| *n > 0);
        let port = port.ok_or_else(|| invalid("Invalid CONNECT_STUN_PORT"))?;
        stun_socket = Some(UdpSocket::bind((listener.local_addr()?.ip(), port)).await?);
        if stun.is_none() {
            let origin = url::Url::parse(&origin).map_err(io::Error::other)?;
            let own = format!("stun:{}:{port}", origin.host_str().unwrap_or_default());
            stun = Some(own).filter(|s| valid_stun(s));
        }
        if stun.is_none() {
            return Err(invalid(
                "Set CONNECT_STUN to the public address of CONNECT_STUN_PORT",
            ));
        }
    }
    let proxy = option("CONNECT_PROXY_IP")
        .map(|v| v.parse::<IpAddr>())
        .transpose()
        .map_err(|_| invalid("Invalid CONNECT_PROXY_IP"))?;
    let tiers_json = option("CONNECT_TIERS_FILE")
        .map(|p| load_tiers(&p))
        .transpose()?;
    let limits = Limits::parse(
        optional_allowance("CONNECT_RELAY_MIB")?,
        optional_allowance("CONNECT_SYNC_MIB")?,
        allowance("CONNECT_RELAY_TOTAL_MIB", 102400)?,
        allowance("CONNECT_SYNC_TOTAL_MIB", 51200)?,
        tiers_json.as_deref(),
    )?;
    let max_live_blocks = limits.max_sync_live_blocks();
    let max_devices = limits.max_devices();
    let max_commit_body = (2 * MIB).max(
        MIB.saturating_add(max_live_blocks.saturating_mul(48))
            .saturating_add(max_devices.saturating_mul(1024)),
    );
    let max_json_tokens = 4096usize.max(
        max_live_blocks
            .saturating_add(max_devices.saturating_mul(8))
            .saturating_add(1024),
    );
    let dir = PathBuf::from(option("CONNECT_DATA_DIR").unwrap_or_else(|| "data".into()));
    let mut folder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
    folder.recursive(true).create(&dir)?;
    let path = dir.join("connect.sqlite");
    let _lock = lock_directory(&dir)?;
    private_file(&path)?;
    let links = option("CONNECT_LINKS_DOMAIN");
    if links.as_deref().is_some_and(|domain| {
        let host = origin.split_once("://").unwrap().1;
        !links::valid_domain(domain) || host == domain || host.ends_with(&format!(".{domain}"))
    }) {
        return Err(invalid(
            "Set CONNECT_LINKS_DOMAIN to a host name that does not contain CONNECT_ORIGIN",
        ));
    }
    let portal = option("CONNECT_AI_DIR").map(PathBuf::from);
    let apns = push::Apns::from_env()?;
    let mut state =
        State::open(&path, origin.clone(), stun, allowed.clone(), limits).map_err(|e| {
            if e.0 == 409 {
                invalid("Check CONNECT_ORIGIN against the original trusted origin")
            } else {
                io::Error::other("Cannot open the Connect directory")
            }
        })?;
    let mut config = json!({"issuer":issuer,"publishableKey":key,"wire":2,"fleet":1,"instance":state.instance,
        "salt":state.salt,"maxFrame":relay::MAX_FRAME,"features":["control","binary","sync2"]});
    if portal.is_some() {
        config["app"] = json!(true);
    }
    if allowed.is_some() {
        config["restricted"] = json!(true);
    }
    let assets = assets::Assets::load(portal.as_deref(), &origin, &issuer, &config)?;
    let (queue, deliveries) = tokio::sync::mpsc::channel(1024);
    state.push = apns.is_some().then_some(queue);
    let directory = Directory::spawn(state, &path)
        .map_err(|_| io::Error::other("Cannot start directory workers"))?;
    if let Some(socket) = stun_socket {
        tokio::spawn(stun::serve(socket));
    }
    if let Some(apns) = apns {
        tokio::spawn(push::run(apns, deliveries, directory.clone()));
    }
    let mut app = http::App::new(
        origin.clone(),
        proxy,
        clerk,
        directory.clone(),
        assets,
        max_commit_body,
        max_json_tokens,
    );
    app.links = links.map(|domain| Arc::new(links::Links::new(domain, directory.clone())));
    #[cfg(test)]
    println!("READY {origin}");
    #[cfg(not(test))]
    println!(
        "Connect listening on port {}",
        listener.local_addr()?.port()
    );
    let restart = app.restart.clone();
    tokio::select! {
        result = http::serve(listener, app) => result,
        _ = stop => {
            // Each upgrade holds a receiver through unregister and the final close frame.
            restart.send_replace(true);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), restart.closed()).await;
            directory.wait_call(|s| {
                s.release();
                Ok(())
            }).await.map_err(|_| io::Error::other("Directory is busy"))?;
            Ok(())
        }
    }
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args == ["--delete-account"] {
        return delete_account();
    }
    if !args.is_empty() && args != ["--healthcheck"] {
        return Err(invalid(
            "Usage: nostreka-connect [--healthcheck | --delete-account]",
        ));
    }
    let port = port()?;
    if !args.is_empty() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .map_err(io::Error::other)?;
        let result = client
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            .map_err(io::Error::other)?;
        if !result.status().is_success() {
            return Err(io::Error::other("Health check failed"));
        }
        return Ok(());
    }
    let origin = option("CONNECT_ORIGIN").unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
    let bind = option("CONNECT_BIND").unwrap_or_else(|| "127.0.0.1".into());
    if port == 0 || !(bind == "127.0.0.1" || bind == "0.0.0.0" && origin.starts_with("https://")) {
        return Err(invalid("Use loopback or configure a private HTTPS proxy"));
    }
    let listener = TcpListener::bind((bind.as_str(), port)).await?;
    start(listener, origin, shutdown()).await
}

// The separate test target listens only on loopback and exits with its parent.
#[cfg(test)]
#[tokio::test]
#[ignore = "started by test/server.mjs"]
async fn fixture() {
    if option("CONNECT_TEST_JWKS").is_none() {
        return;
    }
    let listener = TcpListener::bind(("127.0.0.1", port().unwrap()))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    start(listener, origin, async {
        let _ = tokio::task::spawn_blocking(|| io::stdin().read_line(&mut String::new())).await;
    })
    .await
    .unwrap()
}

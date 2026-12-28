// SPDX-License-Identifier: MPL-2.0
use crate::{
    digest,
    error::{Error, Result},
};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::Path,
};

fn is_hashed(name: &str, ext: &str) -> bool {
    name.strip_suffix(ext)
        .and_then(|n| n.rsplit_once('-'))
        .is_some_and(|(prefix, hash)| {
            !prefix.is_empty() && hash.len() == 8 && hash.bytes().all(|c| c.is_ascii_alphanumeric())
        })
}

struct Asset {
    mime: &'static str,
    bytes: Bytes,
    br: Option<Bytes>,
    gzip: Option<Bytes>,
    cache: &'static str,
    etag: Option<String>,
    portal: bool,
}

impl Asset {
    fn new(name: &str, bytes: impl Into<Bytes>, portal: bool) -> Self {
        let bytes = bytes.into();
        let mime = match name.rsplit('.').next().unwrap() {
            "js" | "mjs" => "text/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "svg" => "image/svg+xml",
            "ttf" => "font/ttf",
            "woff2" => "font/woff2",
            "json" => "application/json",
            "txt" => "text/plain; charset=utf-8",
            _ => "text/html; charset=utf-8",
        };
        let (br, gzip) = if !mime.ends_with("woff2") && bytes.len() >= 256 {
            let mut writer = brotli::CompressorWriter::new(Vec::new(), 4096, 6, 22);
            writer.write_all(&bytes).unwrap();
            let br = writer.into_inner();
            let mut gzip = GzEncoder::new(Vec::new(), Compression::best());
            gzip.write_all(&bytes).unwrap();
            let gzip = gzip.finish().unwrap();
            (
                (br.len() < bytes.len()).then(|| br.into()),
                (gzip.len() < bytes.len()).then(|| gzip.into()),
            )
        } else {
            (None, None)
        };
        let cache = if mime.starts_with("text/html") || mime == "application/json" {
            "no-store"
        } else if is_hashed(name, ".woff2") || is_hashed(name, ".js") {
            "public, max-age=31536000, immutable"
        } else {
            "public, max-age=0, must-revalidate"
        };
        let etag = (cache != "no-store").then(|| format!("\"{}\"", &digest(&bytes)[..16]));
        Self {
            mime,
            bytes,
            br,
            gzip,
            cache,
            etag,
            portal,
        }
    }

    fn send(&self, headers: &HeaderMap) -> Response {
        let encoding = headers
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let accepts = |kind: &str| {
            encoding.split(',').any(|entry| {
                let mut fields = entry.split(';').map(str::trim);
                fields.next().is_some_and(|k| k.eq_ignore_ascii_case(kind))
                    && fields
                        .filter_map(|v| v.strip_prefix("q="))
                        .all(|q| q.parse::<f32>().is_ok_and(|n| n > 0.))
            })
        };
        let cached = self.etag.as_ref().is_some_and(|tag| {
            headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|tags| {
                    tags.split(',')
                        .map(str::trim)
                        .any(|s| s == "*" || s.trim_start_matches("W/") == tag)
                })
        });
        let mut response = if cached {
            StatusCode::NOT_MODIFIED.into_response()
        } else if let Some(b) = self.br.as_ref().filter(|_| accepts("br")) {
            ([("content-encoding", "br")], b.clone()).into_response()
        } else if let Some(b) = self.gzip.as_ref().filter(|_| accepts("gzip")) {
            ([("content-encoding", "gzip")], b.clone()).into_response()
        } else {
            self.bytes.clone().into_response()
        };
        let h = response.headers_mut();
        h.insert("content-type", self.mime.parse().unwrap());
        h.insert("cache-control", self.cache.parse().unwrap());
        if self.br.is_some() || self.gzip.is_some() {
            h.insert("vary", "Accept-Encoding".parse().unwrap());
        }
        if let Some(etag) = &self.etag {
            h.insert("etag", etag.parse().unwrap());
        }
        response
    }
}

pub struct Assets {
    files: HashMap<String, Asset>,
    issuer: String,
    socket: String,
    origin: String,
}

impl Assets {
    pub fn load(
        dir: Option<&Path>,
        origin: &str,
        issuer: &str,
        config: &serde_json::Value,
    ) -> io::Result<Self> {
        let mut files = HashMap::new();
        macro_rules! embed {
            ($name:literal,$portal:expr) => {
                files.insert(
                    concat!("/", $name).to_owned(),
                    Asset::new(
                        $name,
                        Bytes::from_static(include_bytes!(concat!("../web/", $name))),
                        $portal,
                    ),
                );
            };
        }
        embed!("login.js", false);
        embed!("connect.css", false);
        embed!("nostreka.svg", false);
        embed!("nostreka-small.svg", false);
        embed!("SchibstedGrotesk-Variable.ttf", false);
        embed!("OFL.txt", false);
        let notices = format!(
            "Nostreka Connect · Mozilla Public License 2.0\nhttps://github.com/nostreka/connect/releases/tag/v{}\n\nSee connect.tar.gz for the client and server, THIRD_PARTY_NOTICES for Rust licenses, rust-sources.tar.gz and system-sources.tar for dependency sources.\n\n{}\n\nSchibsted Grotesk\n{}",
            env!("CARGO_PKG_VERSION"),
            include_str!("../LICENSE"),
            include_str!("../web/OFL.txt")
        );
        files.insert(
            "/NOTICES.txt".into(),
            Asset::new("NOTICES.txt", notices, false),
        );
        // The operator and terms at ai.nos.re do not apply to self-hosted instances.
        let service = if origin == "https://ai.nos.re" {
            embed!("terms.pl.html", false);
            embed!("terms.en.html", false);
            embed!("privacy.pl.html", false);
            embed!("privacy.en.html", false);
            r#"<meta name="public-service" content="2">"#
        } else {
            ""
        };
        let config = config.to_string();
        let attr = config
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let meta = format!(r#"<meta name="connect-config" content="{attr}">"#);
        let login = include_str!("../web/index.html")
            .replace("</head>", &format!("{meta}{service}</head>"));
        files.insert("/config".into(), Asset::new("config.json", config, false));
        files.insert("/sign-in".into(), Asset::new("index.html", login, false));
        if let Some(root) = dir {
            let page = fs::read_to_string(root.join("web/page/index.html"))?;
            if !page.contains(r#"<meta name="connect-api" content="5">"#) {
                return Err(io::Error::other(
                    "CONNECT_AI_DIR needs a Nostreka AI web package with Connect API 5",
                ));
            }
            files.insert(
                "/app/NOTICES.txt".into(),
                Asset::new("NOTICES.txt", fs::read(root.join("client/NOTICES"))?, true),
            );
            let mut add = |folder: &str, file: &str| -> io::Result<()> {
                let bytes = fs::read(root.join(folder).join(file))?;
                files.insert(format!("/app/{file}"), Asset::new(file, bytes, true));
                Ok(())
            };
            for file in [
                "app.js",
                "ui.js",
                "integration.js",
                "view.css",
                "preview.html",
                "tet-small.svg",
            ] {
                add("client/view", file)?;
            }
            // The Browser viewer. Packages from before web sessions could open
            // Browser tabs do not contain it.
            for file in ["gecko.html", "browser.js"] {
                if root.join("client/view").join(file).exists() {
                    add("client/view", file)?;
                }
            }
            // The page for people who come with a link to a file.
            for file in ["link.js", "link.css"] {
                if root.join("web/page").join(file).exists() {
                    add("web/page", file)?;
                }
            }
            for entry in fs::read_dir(root.join("client/view"))? {
                let name = entry?.file_name();
                if let Some(file) = name
                    .to_str()
                    .filter(|n| n.ends_with(".woff2") || is_hashed(n, ".js"))
                {
                    add("client/view", file)?;
                }
            }
            for file in [
                "web.js",
                "web.css",
                "bridge.js",
                "portal.js",
                "exchange.js",
                "device.js",
                "profile.js",
                "nostreka.svg",
            ] {
                add("web/page", file)?;
            }
            for file in ["transport.mjs", "control.mjs", "channel.mjs"] {
                add("shared", file)?;
            }
            if let Ok(page) = fs::read(root.join("web/page/link.html")) {
                files.insert("/link".into(), Asset::new("link.html", page, true));
            }
            let module = fs::read(root.join("overlay/src/zen/urlbar/NostrekaConnect.sys.mjs"))?;
            files.insert(
                "/app/connect.mjs".into(),
                Asset::new("connect.mjs", module, true),
            );
            let page = page.replace(
                "</head>",
                &format!(r#"<meta name="portal" content="connect">{service}</head>"#),
            );
            files.insert("/app/".into(), Asset::new("index.html", page, true));
        }
        Ok(Self {
            files,
            issuer: issuer.to_owned(),
            socket: origin.replacen("http", "ws", 1),
            origin: origin.to_owned(),
        })
    }

    pub fn get(&self, path: &str, headers: &HeaderMap) -> Result<Response> {
        if path == "/" && self.files.contains_key("/app/") {
            return Ok((
                StatusCode::FOUND,
                [("location", "/app/"), ("cache-control", "no-store")],
            )
                .into_response());
        }
        let key = match path {
            "/" | "/login" | "/sign-up" => "/sign-in",
            _ => path,
        };
        let asset = self.files.get(key).ok_or(Error(404))?;
        let mut response = asset.send(headers);
        let h = response.headers_mut();
        let policy = if asset.portal {
            h.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
            h.insert(
                "cross-origin-resource-policy",
                "same-origin".parse().unwrap(),
            );
            let origin = &self.origin;
            if path == "/app/preview.html" {
                // Only the opaque preview sandbox can execute inline scripts.
                "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; worker-src blob:; frame-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'".to_string()
            } else if path == "/app/gecko.html" {
                "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'".to_string()
            } else {
                let ws = &self.socket;
                format!(
                    "default-src 'none'; script-src {origin}/app/; style-src 'self'; font-src 'self'; connect-src 'self' {ws}/v2/control {ws}/v2/relay; img-src 'self' blob: data:; frame-src blob: {origin}/app/preview.html {origin}/app/gecko.html; worker-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
                )
            }
        } else {
            if asset.mime.starts_with("text/html") {
                h.insert("referrer-policy", "strict-origin".parse().unwrap());
                h.insert(
                    "cross-origin-opener-policy",
                    "same-origin-allow-popups".parse().unwrap(),
                );
            }
            let issuer = &self.issuer;
            format!(
                "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self' {issuer} https://challenges.cloudflare.com https://cdn.protect.clerk.com; connect-src 'self' {issuer} https://*.protect.clerk.com:*; font-src 'self' data:; img-src 'self' data: https://img.clerk.com {issuer}; style-src 'self' 'unsafe-inline'; worker-src 'none'; form-action 'self' {issuer}; frame-src 'self' {issuer} https://challenges.cloudflare.com"
            )
        };
        h.insert(
            "content-security-policy",
            policy.parse().map_err(|_| Error(500))?,
        );
        Ok(response)
    }
}

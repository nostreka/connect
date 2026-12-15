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
        } else if name
            .strip_suffix(".woff2")
            .and_then(|n| n.rsplit_once('-'))
            .is_some_and(|(_, h)| h.len() == 8 && h.bytes().all(|c| c.is_ascii_alphanumeric()))
        {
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
    pub portal: bool,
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
        let config = config.to_string();
        let attr = config
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let meta = format!(r#"<meta name="connect-config" content="{attr}">"#);
        let login = include_str!("../web/index.html").replace("</head>", &format!("{meta}</head>"));
        files.insert("/config".into(), Asset::new("config.json", config, false));
        files.insert("/sign-in".into(), Asset::new("index.html", login, false));
        if let Some(root) = dir {
            let mut add = |folder: &str, file: &str| -> io::Result<()> {
                let bytes = fs::read(root.join(folder).join(file))?;
                files.insert(format!("/{file}"), Asset::new(file, bytes, true));
                Ok(())
            };
            for file in [
                "app.js",
                "ui.js",
                "view.css",
                "preview.html",
                "tet-small.svg",
            ] {
                add("client/view", file)?;
            }
            for entry in fs::read_dir(root.join("client/view"))? {
                let name = entry?.file_name();
                if let Some(file) = name.to_str().filter(|n| n.ends_with(".woff2")) {
                    add("client/view", file)?;
                }
            }
            for file in ["web.js", "web.css", "bridge.js", "portal.js"] {
                add("web/page", file)?;
            }
            add("shared", "transport.mjs")?;
            add("overlay/src/zen/urlbar", "NostrekaConnect.sys.mjs")?;
            // Older API 2 bundles only use the original transport.
            for (folder, file) in [
                ("web/page", "exchange.js"),
                ("shared", "control.mjs"),
                ("shared", "channel.mjs"),
            ] {
                if root.join(folder).join(file).try_exists()? {
                    add(folder, file)?;
                }
            }
            embed!("device.js", true);
            let page = fs::read_to_string(root.join("web/page/index.html"))?;
            if !page.contains(r#"<meta name="connect-api" content="2">"#) {
                return Err(io::Error::other(
                    "CONNECT_AI_DIR needs a Nostreka AI web package with Connect API 2",
                ));
            }
            let page = page
                .replace(
                    "</head>",
                    r#"<meta name="portal" content="connect"></head>"#,
                )
                .replace("Opening the host…", "Opening Nostreka AI…");
            files.insert("/".to_owned(), Asset::new("index.html", page, true));
            files.insert("/session".to_owned(),Asset::new("index.html",
                format!(r#"<!doctype html><meta charset="utf-8">{meta}<script defer src="/login.js"></script>"#),false));
        }
        Ok(Self {
            files,
            issuer: issuer.to_owned(),
            socket: origin.replacen("http", "ws", 1),
            portal: dir.is_some(),
        })
    }

    pub fn get(&self, path: &str, headers: &HeaderMap) -> Result<Response> {
        let key = match path {
            "/" if !self.portal => "/sign-in",
            "/login" | "/web-access" if self.portal => "/sign-in",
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
            if path == "/preview.html" {
                "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; worker-src blob:; frame-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'".to_string()
            } else {
                let ws = &self.socket;
                format!(
                    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self' {ws}/v1/relay {ws}/v2/control {ws}/v2/relay; img-src 'self' blob: data:; frame-src blob: 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
                )
            }
        } else {
            if asset.mime.starts_with("text/html") {
                h.insert("referrer-policy", "strict-origin".parse().unwrap());
            }
            let ancestor = if path == "/session" {
                h.insert("x-frame-options", "SAMEORIGIN".parse().unwrap());
                "'self'"
            } else {
                "'none'"
            };
            let issuer = &self.issuer;
            let forms = if path == "/" {
                " https://*:*/connect http://localhost:*/connect http://127.0.0.1:*/connect"
            } else {
                ""
            };
            format!(
                "default-src 'none'; base-uri 'none'; frame-ancestors {ancestor}; script-src 'self' {issuer} https://challenges.cloudflare.com https://cdn.protect.clerk.com; connect-src 'self' {issuer} https://*.protect.clerk.com:*; font-src 'self' data:; img-src 'self' data: https://img.clerk.com {issuer}; style-src 'self' 'unsafe-inline'; worker-src 'self' blob:; form-action 'self' {issuer}{forms}; frame-src 'self' {issuer} https://challenges.cloudflare.com"
            )
        };
        h.insert(
            "content-security-policy",
            policy.parse().map_err(|_| Error(500))?,
        );
        Ok(response)
    }
}

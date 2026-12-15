// SPDX-License-Identifier: MPL-2.0
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const compressible = type => type.startsWith("text/") || type === "image/svg+xml" || type === "font/ttf";

export function prepareAsset(bytes, type, { immutable = false, cache = !type.startsWith("text/html") } = {}) {
  const raw = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  let br, gz;
  if (compressible(type) && raw.length >= 256) {
    const b = brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 6 } });
    if (b.length < raw.length) br = b;
    const g = gzipSync(raw, { level: 9 });
    if (g.length < raw.length) gz = g;
  }
  return {
    type, bytes: raw, br, gz,
    etag: cache ? '"' + createHash("sha256").update(raw).digest("base64url").slice(0, 16) + '"' : null,
    cacheControl: !cache ? "no-store" : immutable ? "public, max-age=31536000, immutable" : "public, max-age=0, must-revalidate",
  };
}

function accepts(header, encoding) {
  if (!header) return false;
  for (const part of header.split(",")) {
    const [name, ...params] = part.trim().toLowerCase().split(";");
    if (name.trim() !== encoding) continue;
    const q = params.map(p => p.trim()).find(p => p.startsWith("q="));
    if (!q || Number(q.slice(2)) > 0) return true;
  }
  return false;
}

function etagMatches(header, etag) {
  if (!header || !etag) return false;
  if (header === "*" || header === etag) return true;
  return header.split(",").some(part => part.trim().replace(/^W\//, "") === etag);
}

export function sendAsset(req, res, asset) {
  const vary = !!(asset.br || asset.gz);
  res.setHeader("Cache-Control", asset.cacheControl);
  if (vary) res.setHeader("Vary", "Accept-Encoding");
  if (asset.etag) {
    res.setHeader("ETag", asset.etag);
    if (etagMatches(req.headers["if-none-match"], asset.etag)) {
      res.writeHead(304);
      return res.end();
    }
  }
  const ae = req.headers["accept-encoding"];
  let body = asset.bytes, encoding;
  if (asset.br && accepts(ae, "br")) { body = asset.br; encoding = "br"; }
  else if (asset.gz && accepts(ae, "gzip")) { body = asset.gz; encoding = "gzip"; }
  res.writeHead(200, {
    "Content-Type": asset.type,
    "Content-Length": body.length,
    ...(encoding && { "Content-Encoding": encoding }),
  });
  res.end(body);
}

// Serve only the packaged conversation UI and its two browser-safe Connect modules.
export function portal(dir, origin) {
  const files = new Map();
  const types = {
    js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8",
    css: "text/css; charset=utf-8", html: "text/html; charset=utf-8",
    woff2: "font/woff2", svg: "image/svg+xml",
  };
  function add(folder, name) {
    const bytes = readFileSync(join(dir, folder, name));
    const type = types[name.split(".").at(-1)];
    files.set("/" + name, prepareAsset(bytes, type, { immutable: /-[A-Z0-9]{8}\.woff2$/i.test(name) }));
  }
  for (const name of ["app.js", "ui.js", "view.css", "preview.html", "tet-small.svg", ...readdirSync(join(dir, "client/view"))
    .filter(name => name.endsWith(".woff2"))]) add("client/view", name);
  for (const name of ["web.js", "web.css", "bridge.js", "portal.js"]) add("web/page", name);
  add("shared", "transport.mjs");
  add("overlay/src/zen/urlbar", "NostrekaConnect.sys.mjs");
  files.set("/device.js", prepareAsset(readFileSync(new URL("./web/device.js", import.meta.url)), types.js));
  const page = readFileSync(join(dir, "web/page/index.html"), "utf8")
    .replace("</head>", '<meta name="portal" content="connect"></head>')
    .replace("Opening the host…", "Opening Nostreka AI…");
  if (!page.includes('<meta name="connect-api" content="2">')) {
    throw new Error("CONNECT_AI_DIR needs a Nostreka AI web package with Connect API 2.");
  }
  files.set("/", prepareAsset(page, types.html));

  const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; " +
    "connect-src 'self' " + origin.replace(/^http/, "ws") + "/v1/relay; img-src 'self' blob: data:; " +
    "frame-src blob: 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
  // Keep the result preview in an opaque sandbox, as in the private web app.
  const preview = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' blob:; " +
    "style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; worker-src blob:; " +
    "frame-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";
  return (path, req, res) => {
    const asset = files.get(path);
    if (!asset) return false;
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    if (path === "/preview.html") res.removeHeader("X-Frame-Options");
    res.setHeader("Content-Security-Policy", path === "/preview.html" ? preview : policy);
    sendAsset(req, res, asset);
    return true;
  };
}

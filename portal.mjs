// SPDX-License-Identifier: MPL-2.0
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

// Serve only the packaged conversation UI and its two browser-safe Connect modules.
export function portal(dir, origin) {
  const files = new Map();
  const types = { js: "text/javascript", mjs: "text/javascript", css: "text/css", html: "text/html", woff2: "font/woff2",
    svg: "image/svg+xml" };
  function add(folder, name) {
    const bytes = readFileSync(join(dir, folder, name));
    const type = types[name.split(".").at(-1)];
    files.set("/" + name, { bytes, type });
  }
  for (const name of ["app.js", "ui.js", "view.css", "preview.html", "tet-small.svg", ...readdirSync(join(dir, "client/view"))
    .filter(name => name.endsWith(".woff2"))]) add("client/view", name);
  for (const name of ["web.js", "web.css", "bridge.js", "portal.js"]) add("web/page", name);
  add("shared", "transport.mjs");
  add("overlay/src/zen/urlbar", "NostrekaConnect.sys.mjs");
  files.set("/device.js", { type: "text/javascript", bytes: readFileSync(new URL("./web/device.js", import.meta.url)) });
  const page = readFileSync(join(dir, "web/page/index.html"), "utf8")
    .replace("</head>", '<meta name="portal" content="connect"></head>')
    .replace("Opening the host…", "Opening Nostreka AI…");
  if (!page.includes('<meta name="connect-api" content="2">')) {
    throw new Error("CONNECT_AI_DIR needs a Nostreka AI web package with Connect API 2.");
  }
  files.set("/", { type: "text/html", bytes: Buffer.from(page) });

  const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; " +
    "connect-src 'self' " + origin.replace(/^http/, "ws") + "/v1/relay; img-src 'self' blob: data:; " +
    "frame-src blob: 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
  // Keep the result preview in an opaque sandbox, as in the private web app.
  const preview = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' blob:; " +
    "style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; worker-src blob:; " +
    "frame-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";
  return (path, res) => {
    const asset = files.get(path);
    if (!asset) return false;
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    if (path === "/preview.html") res.removeHeader("X-Frame-Options");
    res.setHeader("Content-Security-Policy", path === "/preview.html" ? preview : policy);
    res.writeHead(200, { "Content-Type": asset.type });
    res.end(asset.bytes);
    return true;
  };
}

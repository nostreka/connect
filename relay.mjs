// SPDX-License-Identifier: MPL-2.0
import { WebSocketServer } from "ws";
import { digest, validId } from "./store.mjs";

// One connection per end of a grant. Only the first frame contains a
// credential. Neither signaling nor the application protocol is visible here.
export function relay(server, origin, authorize, { stallTimeout = 15_000 } = {}) {
  const expectedHost = new URL(origin).host;
  const highWater = 512 * 1024;
  const lowWater = 256 * 1024;
  const hardLimit = 4 * 1024 * 1024;
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024, perMessageDeflate: false });
  const pairs = new Map();
  const webIdentities = new Map(), boundToHost = new Map(), boundWithTet = new Map();
  function addIndex(map, key, id) {
    let set = map.get(key);
    if (!set) map.set(key, set = new Set());
    set.add(id);
  }
  function delIndex(map, key, id) {
    const set = map.get(key);
    if (!set) return;
    set.delete(id);
    if (!set.size) map.delete(key);
  }
  server.on("upgrade", (req, socket, head) => {
    if (req.url !== "/v1/relay" || req.headers.host !== expectedHost ||
        (req.headers.origin && req.headers.origin !== origin) || sockets.clients.size >= 1024) {
      return socket.destroy();
    }
    sockets.handleUpgrade(req, socket, head, ws => {
      const timer = setTimeout(() => ws.terminate(), 5000);
      let pair, id;
      ws.alive = true;
      ws.on("pong", () => { ws.alive = true; });
      ws.on("error", () => ws.terminate());
      ws.on("close", () => {
        clearTimeout(timer);
        if (pair && pairs.get(id) === pair) end(id, 4000);
      });
      ws.once("message", (frame, binary) => {
        try {
          if (binary || frame.length > 512) throw new Error();
          const request = JSON.parse(frame);
          id = request.id;
          if (![id, request.token, request.nonce].every(validId)) throw new Error();
          const { withTet } = request;
          if (withTet !== undefined && !validId(withTet)) throw new Error();
          const side = authorize(id, digest(request.token), withTet);
          if (withTet && side !== "host") return ws.close(4003);
          if (!side) return ws.close(4003);
          ws.withTet = withTet;
          ws.bindHost = side === "host" && request.bindHost === true;
          clearTimeout(timer);
          if (pairs.get(id)?.[side]) return ws.close(4009);
          pair = pairs.get(id) ?? {};
          pairs.set(id, pair);
          pair[side] = ws;
          if (withTet) addIndex(boundWithTet, withTet, id);
          ws.nonce = request.nonce;
          const other = side === "host" ? "device" : "host";
          if (pair[other]) {
            for (const [source, target] of [[ws, pair[other]], [pair[other], ws]]) {
              target.send((target.bindHost ? "bind:" : "") + source.nonce);
            }
          }
          // A burst can carry a large file. Bound sustained relay use per endpoint.
          let credit = 16 * 1024 * 1024, last = Date.now();
          ws.on("message", (bytes, binary) => {
            if (pairs.get(id) !== pair) return;
            // A standalone home only serves a browser while its matching host
            // session is live. Only the operators can attest to the identity.
            if (!binary && ws.bindHost && !ws.webIdentity && !ws.webHost && peerConnected(pair)) {
              const [role, tag, extra] = bytes.toString().split(":");
              if (!validId(tag) || extra !== undefined) return end(id, 4003);
              if (role === "host") {
                ws.webIdentity = tag;
                addIndex(webIdentities, tag, id);
                return ws.send(id);
              }
              if (role !== "tet") return end(id, 4003);
              const matches = [];
              for (const key of webIdentities.get(tag) ?? []) {
                const p = pairs.get(key);
                if (p?.host?.webIdentity === tag && peerConnected(p) && authorize(id, null, null, key)) matches.push(key);
              }
              if (matches.length !== 1) return end(id, 4000);
              ws.webHost = matches[0];
              addIndex(boundToHost, ws.webHost, id);
              return ws.send(ws.webHost);
            }
            const now = Date.now();
            credit = Math.min(16 * 1024 * 1024, credit + (now - last) * 4096) - bytes.length - 256;
            last = now;
            const peer = pair[other];
            if (!binary || !peer || credit < 0 || peer.bufferedAmount > hardLimit) return end(id, 4008);
            if (peer.bufferedAmount + bytes.length > highWater) {
              if (!ws.stallTimer) {
                ws.pause();
                ws.stallTimer = setTimeout(() => {
                  ws.stallTimer = null;
                  if (pairs.get(id) === pair) end(id, 4008);
                }, stallTimeout);
              }
              peer.send(bytes, { binary: true }, () => {
                if (ws.stallTimer && peer.bufferedAmount <= lowWater) {
                  clearTimeout(ws.stallTimer);
                  ws.stallTimer = null;
                  if (ws.readyState === 1) ws.resume();
                }
              });
            } else {
              peer.send(bytes, { binary: true });
            }
          });
        } catch { ws.close(4003); }
      });
    });
  });
  function peerConnected(pair) {
    return pair.host?.readyState === 1 && pair.device?.readyState === 1;
  }
  function end(id, code) {
    const pair = pairs.get(id);
    if (pair) {
      pairs.delete(id);
      if (pair.host?.webIdentity) delIndex(webIdentities, pair.host.webIdentity, id);
      if (pair.host?.webHost) delIndex(boundToHost, pair.host.webHost, id);
      if (pair.host?.withTet) delIndex(boundWithTet, pair.host.withTet, id);
      for (const ws of Object.values(pair)) {
        if (ws.stallTimer) { clearTimeout(ws.stallTimer); ws.stallTimer = null; }
        if (ws.isPaused) ws.resume();
        if (code === 4008 && ws.bufferedAmount > highWater) ws.terminate();
        else ws.close(code);
      }
    }
    const hosted = boundToHost.get(id);
    if (hosted) {
      boundToHost.delete(id);
      for (const key of [...hosted]) end(key, 4000);
    }
  }
  const heartbeat = setInterval(() => {
    for (const ws of sockets.clients) {
      if (ws.isPaused) { ws.alive = true; continue; }
      if (!ws.alive) ws.terminate();
      else { ws.alive = false; ws.ping(); }
    }
  }, 15_000).unref();
  server.on("close", () => { clearInterval(heartbeat); sockets.close(); });
  return {
    close(ids, code = 4003) {
      for (const id of ids) {
        end(id, code);
        if (code === 4003) {
          const paired = boundWithTet.get(id);
          if (paired) {
            boundWithTet.delete(id);
            for (const key of [...paired]) end(key, 4000);
          }
        }
      }
    },
    invalidate() {
      for (const [id, pair] of [...pairs]) {
        if (!authorize(id)) end(id, 4003);
        else if (pair.host?.withTet && !authorize(id, null, pair.host.withTet)) end(id, 4000);
      }
    },
    online(id) { return pairs.get(id)?.host?.readyState === 1; },
  };
}

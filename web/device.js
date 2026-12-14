// SPDX-License-Identifier: MPL-2.0
import { webSecret } from "./transport.mjs";

// A tab has no device bearer, sidebar key or persistent private key. Clerk
// stays in the login document. Only this tab can derive its conversation keys.
async function tabKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const raw = await crypto.subtle.exportKey("raw", pair.publicKey);
  const publicKey = btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  return { publicKey, privateKey: pair.privateKey };
}

export async function device(token, signal, onEnd, onSuspend = onEnd) {
  let key = await tabKey();
  let session, expiry, suspended = false, ended = false;
  let revision = 1, verified = 0;
  async function post(action, bearer, keepalive = false) {
    const body = action === "logout" ? {} : { publicKey: key.publicKey };
    if (action === "web" && session) body.session = session.session;
    const response = await fetch("/v1/" + action, {
      method: "POST", cache: "no-store", credentials: "omit", redirect: "error", keepalive,
      signal: keepalive ? undefined : AbortSignal.any([signal, AbortSignal.timeout(15000)]),
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bearer },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Object.assign(new Error("Cannot verify this session."), { status: response.status });
    if (response.status === 200) return response.json();
  }
  function end() {
    if (ended || signal.aborted) return;
    ended = true;
    onEnd();
  }
  function suspend() {
    if (suspended || ended || signal.aborted) return;
    suspended = true;
    revision++;
    clearTimeout(expiry);
    onSuspend();
    if (key && session.expires > Date.now()) void post("leave", token, true).catch(() => {});
    key = null;
  }
  function accept(value, bearer) {
    signal.throwIfAborted();
    // Leave the newly opened tab with its own bearer if a grant disappeared.
    token = bearer;
    if (ended || !(value.expires > Date.now()) || (session &&
        (value.account !== session.account || value.session !== session.session)) ||
        (suspended && session.routes.some(old => !value.routes.some(r => r.grant === old.grant)))) {
      end();
      throw Object.assign(new Error("Session changed."), { status: 401 });
    }
    suspended = false;
    session = value;
    clearTimeout(expiry);
    expiry = setTimeout(suspend, value.expires - Date.now());
    return { status: "connected", ...value };
  }

  const frame = document.createElement("iframe");
  frame.hidden = true;
  frame.src = "/session";
  const ready = Promise.withResolvers();
  // Use the exact same-origin frame element. Safari can report a different
  // WindowProxy as the source of a message from a hidden frame.
  frame.addEventListener("connect-ready", event => ready.resolve(event.detail), { signal, once: true });
  frame.addEventListener("connect-ended", end, { signal });
  signal.addEventListener("abort", () => {
    clearTimeout(expiry);
    frame.remove();
    if (session && key) void post("leave", token, true).catch(() => {});
  }, { once: true });
  signal.throwIfAborted();
  document.body.append(frame);
  async function current() {
    const timeout = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
    const cancelled = new Promise((_, reject) => {
      timeout.addEventListener("abort", () => reject(timeout.reason), { once: true });
    });
    const getToken = await Promise.race([ready.promise, cancelled]);
    return Promise.race([getToken(), cancelled]);
  }
  document.addEventListener("visibilitychange", () => { revision++; }, { signal, capture: true });
  const initial = accept(await post("web", token), token);
  async function check() {
    signal.throwIfAborted();
    if (ended) throw Object.assign(new Error("Session ended."), { status: 401 });
    if (session.expires <= Date.now()) suspend();
    const version = revision;
    const resume = suspended;
    const verify = resume || version !== verified || session.expires - Date.now() < 25000;
    const bearer = verify ? await current() : token;
    if (!key) key = await tabKey();
    signal.throwIfAborted();
    if (version !== revision || ended) throw new Error("Session check superseded.");
    let value;
    try {
      value = await post(resume ? "web" : "renew", bearer);
    } catch (error) {
      // A server restart forgets live tabs. Reopen only after checking Clerk again.
      if (error.status === 401 && !resume) {
        suspend();
        throw new Error("Session needs revalidation.");
      }
      if (error.status === 401 || error.status === 403) end();
      throw error;
    }
    if (!resume && session.expires <= Date.now()) suspend();
    if (version !== revision || ended) throw new Error("Session check superseded.");
    const status = accept(value, bearer);
    // A failed refresh or a newer visibility event must keep the tab covered.
    verified = version;
    return status;
  }
  let pending = Promise.resolve();
  return {
    id: initial.account,
    get expires() { return session.expires; },
    suspend,
    status() {
      pending = pending.then(check, check);
      return pending;
    },
    async routes(status) {
      return Promise.all(status.routes.map(async route => ({ ...route,
        side: "device", origin: location.origin, stun: status.stun,
        secret: await webSecret(key.privateKey, route.publicKey, route),
      })));
    },
    logout() { void post("logout", token, true).catch(() => {}); },
  };
}

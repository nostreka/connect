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
  const secrets = new Map();
  let session, expiry, inFlight, suspended = false, ended = false;
  let revision = 1, verified = 0;
  async function post(action, bearer, keepalive = false, extra, requestSignal) {
    const body = action === "logout" ? {} : { publicKey: key.publicKey, ...extra };
    if (action === "web" && session) body.session = session.session;
    const timeout = extra?.wait ? 30000 : 15000;
    const signals = [signal, AbortSignal.timeout(timeout), ...(requestSignal ? [requestSignal] : [])];
    const response = await fetch((action === "attach" ? "/v2/" : "/v1/") + action, {
      method: "POST", cache: "no-store", credentials: "omit", redirect: "error", keepalive,
      signal: keepalive ? undefined : AbortSignal.any(signals),
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bearer },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const error = new Error("Cannot verify this session.");
      // The portal redirects on 401. Clerk just issued this token, so let the user retry instead.
      if (response.status === 401 && action === "web" && !session) throw error;
      throw Object.assign(error, { status: response.status });
    }
    if (response.status === 200) return response.json();
    return null;
  }
  function end() {
    if (ended || signal.aborted) return;
    ended = true;
    inFlight?.abort();
    secrets.clear();
    onEnd();
  }
  function suspend() {
    if (suspended || ended || signal.aborted) return;
    suspended = true;
    revision++;
    inFlight?.abort();
    clearTimeout(expiry);
    onSuspend();
    if (key && session.expires > Date.now()) void post("leave", token, true).catch(() => {});
    key = null;
    secrets.clear();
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
    secrets.clear();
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
  document.addEventListener("visibilitychange", () => { revision++; inFlight?.abort(); }, { signal, capture: true });
  const initial = accept(await post("web", token), token);
  async function check(wait = false) {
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
    const longPoll = !resume && !verify && wait === true && !!session.version && session.expires - Date.now() > 26000;
    const controller = longPoll ? new AbortController() : null;
    if (controller) inFlight = controller;
    let value;
    try {
      value = await post(resume ? "web" : "renew", bearer, false,
        longPoll ? { version: session.version, wait: true } : undefined, controller?.signal);
    } catch (error) {
      // A server restart forgets live tabs. Reopen only after checking Clerk again.
      if (error.status === 401 && !resume) {
        suspend();
        throw new Error("Session needs revalidation.");
      }
      if (error.status === 401 || error.status === 403) end();
      throw error;
    } finally {
      if (inFlight === controller) inFlight = null;
    }
    if (!resume && session.expires <= Date.now()) suspend();
    if (version !== revision || ended) throw new Error("Session check superseded.");
    if (value === null) {
      verified = version;
      return { status: "connected", ...session, unchanged: true };
    }
    const status = accept(value, bearer);
    // A failed refresh or a newer visibility event must keep the tab covered.
    verified = version;
    return status;
  }
  let pending = Promise.resolve();
  return {
    id: initial.account,
    get session() { return session.session; },
    attach: () => post("attach", token),
    get expires() { return session.expires; },
    suspend,
    status(wait = false) {
      if (!wait) inFlight?.abort();
      const run = () => check(wait);
      pending = pending.then(run, run);
      return pending;
    },
    async routes(status) {
      const currentKey = key;
      const activeIds = new Set(status.routes.map(route => route.id));
      for (const id of secrets.keys()) if (!activeIds.has(id)) secrets.delete(id);
      return Promise.all(status.routes.map(async route => {
        const tag = `${currentKey.publicKey}:${route.publicKey}:${route.host}:${route.device}:${route.service}`;
        let cached = secrets.get(route.id);
        if (!cached || cached.tag !== tag) {
          cached = { tag, secret: await webSecret(currentKey.privateKey, route.publicKey, route) };
          if (key === currentKey && !suspended && !ended) secrets.set(route.id, cached);
        }
        return { ...route, side: "device", origin: location.origin, stun: status.stun, secret: cached.secret };
      }));
    },
    logout() { void post("logout", token, true).catch(() => {}); },
  };
}

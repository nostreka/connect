// SPDX-License-Identifier: MPL-2.0
import { randomBytes } from "node:crypto";
import { deviceId, digest, requireThat } from "./store.mjs";

const random = () => randomBytes(32).toString("base64url");

// An authenticated tab can borrow an existing web grant, never create a
// device. Only the two endpoints have the ECDH keys for the tab's channels.
export function webSessions(store) {
  const tabs = new Map(), routes = new Map(), ended = new Map();

  function remove(tab) {
    tabs.delete(tab.id);
    for (const id of tab.routes.keys()) routes.delete(id);
  }

  function sweep(now = Date.now()) {
    const before = tabs.size;
    for (const tab of tabs.values()) if (tab.expires <= now) remove(tab);
    for (const [id, until] of ended) if (until <= now) ended.delete(id);
    return tabs.size !== before;
  }

  function logout({ session }) {
    sweep();
    // Refuse a late refresh with the same signed session after sign-out.
    ended.set(session, Date.now() + 305_000);
    for (const tab of tabs.values()) if (tab.session === session) remove(tab);
  }

  function open({ account, session, expires }, publicKey, renew = false) {
    requireThat(!ended.has(session) && expires > Date.now(), 401);
    const id = deviceId(publicKey);
    let tab = tabs.get(id);
    // A delayed renewal must not create another channel after expiry or leave.
    if (renew) requireThat(tab && tab.expires > Date.now(), 401);
    if (tab) requireThat(tab.account === account && tab.session === session && tab.expires > Date.now(), 403);
    else {
      requireThat(tabs.size < 1000 && [...tabs.values()].filter(t => t.account === account).length < 32, 429);
      tab = { id, account, session, publicKey, routes: new Map() };
      tabs.set(id, tab);
    }
    tab.expires = expires;
    const services = store.webGrants(account);
    for (const [key, r] of tab.routes) {
      if (services.some(s => s.source === r.source)) continue;
      routes.delete(key);
      tab.routes.delete(key);
    }
    for (const { source, host, service, publicKey: peer } of services) {
      if ([...tab.routes.values()].some(r => r.host === host && r.service === service)) continue;
      const route = { id: random(), host, service, source, peer, tab, hostToken: random(), deviceToken: random() };
      tab.routes.set(route.id, route);
      routes.set(route.id, route);
    }
    return { account, session, expires, routes: [...tab.routes.values()].map(({ id, host, service, source, peer, deviceToken }) =>
      ({ id, host, device: tab.id, service, grant: digest(source), publicKey: peer, token: deviceToken })) };
  }

  function release({ account, session }, publicKey) {
    const tab = tabs.get(deviceId(publicKey));
    if (tab && tab.account === account && tab.session === session) remove(tab);
  }

  function forOperator(host, account, grants) {
    const result = [];
    for (const r of routes.values()) {
      const { tab } = r;
      if (r.host !== host || tab.account !== account || tab.expires <= Date.now() ||
          !grants.some(g => g.id === r.source && !g.pending)) continue;
      result.push({ id: r.id, source: r.source, service: r.service, token: r.hostToken,
        device: tab.id, publicKey: tab.publicKey, expires: tab.expires });
    }
    return result;
  }

  function authorize(id, hash, withTet, webHost) {
    const r = routes.get(id);
    if (!r) return store.authorize(id, hash, withTet, webHost, true);
    if (withTet || webHost || r.tab.expires <= Date.now() || !store.webGrants(r.tab.account).some(grant =>
      grant.source === r.source && grant.host === r.host && grant.service === r.service)) return;
    if (!hash) return true;
    if (digest(r.hostToken) === hash) return "host";
    if (digest(r.deviceToken) === hash) return "device";
  }

  return { open, release, logout, forOperator, authorize, sweep };
}

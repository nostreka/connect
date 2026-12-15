// SPDX-License-Identifier: MPL-2.0
import { randomBytes } from "node:crypto";
import { deviceId, digest, requireThat } from "./store.mjs";

const random = () => randomBytes(32).toString("base64url");

// An authenticated tab can borrow an existing web grant, never create a
// device. Only the two endpoints have the ECDH keys for the tab's channels.
export function webSessions(store, onChange) {
  const tabs = new Map(), byAccount = new Map();
  const routes = new Map(), byHost = new Map(), bySource = new Map();
  const ended = new Map();
  for (const row of store.loadEndedSessions?.() ?? []) ended.set(row.session, row.until);

  function indexAdd(map, key, value) {
    let set = map.get(key);
    if (!set) map.set(key, set = new Set());
    set.add(value);
  }
  function indexDel(map, key, value) {
    const set = map.get(key);
    if (!set) return;
    set.delete(value);
    if (!set.size) map.delete(key);
  }

  function dropRoute(route, dropped) {
    routes.delete(route.id);
    route.tab.routes.delete(route.id);
    indexDel(byHost, route.host, route);
    indexDel(bySource, route.source, route);
    dropped?.push(route.id);
  }

  function remove(tab, dropped) {
    tabs.delete(tab.id);
    indexDel(byAccount, tab.account, tab);
    for (const route of [...tab.routes.values()]) dropRoute(route, dropped);
  }

  function sweep(now = Date.now()) {
    const dropped = [], changed = new Set();
    for (const tab of [...tabs.values()]) {
      if (tab.expires <= now) {
        changed.add(tab.account);
        remove(tab, dropped);
      }
    }
    let pruned = false;
    for (const [id, until] of ended) {
      if (until <= now) { ended.delete(id); pruned = true; }
    }
    if (pruned) store.pruneEndedSessions?.(now);
    for (const account of changed) onChange?.(account);
    return dropped;
  }

  function logout({ account, session }) {
    const now = Date.now(), until = now + 305_000;
    const dropped = sweep(now);
    // Refuse a late refresh with the same signed session after sign-out.
    ended.set(session, until);
    store.endSession?.(session, until, now);
    const changed = new Set(account ? [account] : []);
    for (const tab of [...tabs.values()]) {
      if (tab.session === session) {
        changed.add(tab.account);
        remove(tab, dropped);
      }
    }
    for (const acct of changed) onChange?.(acct, session);
    return dropped;
  }

  function revokeSource(source) {
    const set = bySource.get(source);
    if (!set) return [];
    const dropped = [];
    for (const route of [...set]) dropRoute(route, dropped);
    return dropped;
  }

  function resolveTab(publicKey) {
    const existing = typeof publicKey === "string" && publicKey.length === 87 ? tabs.get(digest(publicKey)) : undefined;
    if (existing && existing.publicKey === publicKey) return { id: existing.id, tab: existing };
    const id = deviceId(publicKey);
    return { id, tab: tabs.get(id) };
  }

  function open({ account, session, expires }, publicKey, renew = false) {
    const now = Date.now();
    requireThat(!ended.has(session) && expires > now, 401);
    let { id, tab } = resolveTab(publicKey);
    // A delayed renewal must not create another channel after expiry or leave.
    if (renew) requireThat(tab && tab.expires > now, 401);
    let changed = false;
    if (tab) {
      requireThat(tab.account === account && tab.session === session && tab.expires > now, 403);
      if (expires > tab.expires) changed = true;
    } else {
      requireThat(tabs.size < 1000 && (byAccount.get(account)?.size ?? 0) < 32, 429);
      tab = { id, account, session, publicKey, routes: new Map() };
      tabs.set(id, tab);
      indexAdd(byAccount, account, tab);
      changed = true;
    }
    tab.expires = expires;
    const services = store.webGrants(account);
    const validSources = new Set(services.map(s => s.source));
    for (const r of [...tab.routes.values()]) {
      if (!validSources.has(r.source)) { dropRoute(r); changed = true; }
    }
    const covered = new Set();
    for (const r of tab.routes.values()) covered.add(r.host + "\0" + r.service);
    for (const { source, host, service, publicKey: peer } of services) {
      const slot = host + "\0" + service;
      if (covered.has(slot)) continue;
      covered.add(slot);
      const hostToken = random(), deviceToken = random();
      const route = {
        id: random(), host, service, source, grant: digest(source), peer, tab,
        hostToken, deviceToken, hostAuth: digest(hostToken), deviceAuth: digest(deviceToken),
      };
      tab.routes.set(route.id, route);
      routes.set(route.id, route);
      indexAdd(byHost, host, route);
      indexAdd(bySource, source, route);
      changed = true;
    }
    if (changed) onChange?.(account);
    return { account, session, expires, routes: [...tab.routes.values()].map(({ id, host, service, grant, peer, deviceToken }) =>
      ({ id, host, device: tab.id, service, grant, publicKey: peer, token: deviceToken })) };
  }

  function release({ account, session }, publicKey) {
    const { tab } = resolveTab(publicKey);
    const dropped = [];
    if (tab && tab.account === account && tab.session === session) {
      remove(tab, dropped);
      onChange?.(account);
    }
    return dropped;
  }

  function forOperator(host, account, grants) {
    const set = byHost.get(host);
    if (!set) return [];
    const activeGrants = new Set();
    for (const g of grants) if (!g.pending) activeGrants.add(g.id);
    if (!activeGrants.size) return [];
    const now = Date.now();
    const result = [];
    for (const r of set) {
      const { tab } = r;
      if (tab.account !== account || tab.expires <= now || !activeGrants.has(r.source)) continue;
      result.push({ id: r.id, source: r.source, service: r.service, token: r.hostToken,
        device: tab.id, publicKey: tab.publicKey, expires: tab.expires });
    }
    return result;
  }

  function authorize(id, hash, withTet, webHost) {
    const r = routes.get(id);
    if (!r) return store.authorize(id, hash, withTet, webHost, true);
    if (withTet || webHost || r.tab.expires <= Date.now() ||
        !store.hasWebGrant(r.source, r.tab.account, r.host, r.service)) return;
    if (!hash) return true;
    if (r.hostAuth === hash) return "host";
    if (r.deviceAuth === hash) return "device";
  }

  return { open, release, logout, revokeSource, forOperator, authorize, sweep, hasActive: () => tabs.size > 0 };
}

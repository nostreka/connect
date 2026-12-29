// SPDX-License-Identifier: MPL-2.0
"use strict";

const get = id => document.getElementById(id);
const service = document.querySelector('meta[name="public-service"]')?.content;
const pl = navigator.language.startsWith("pl");
const t = (en, polish) => pl ? polish : en;
const lang = pl ? "pl" : "en";
const pairing = location.pathname === "/sign-in";
const manage = pairing && new URLSearchParams(location.search).has("manage");
// Only the app in this tab can prepare an automatic return. Pairing links,
// including terminal approvals, still require a separate confirmation.
const fromApp = location.pathname === "/login" && location.search === "?app" && !location.hash;
const browserSlot = "nostreka.browser";
const appSlot = "nostreka.sign-in";
const slot = fromApp ? appSlot : manage ? "connect-manager-request" : "connect-request";
const id = fromApp ? sessionStorage.getItem(appSlot) :
  pairing && (location.hash ? location.hash.slice(1) : sessionStorage.getItem(slot));

// An unlocked Fleet names the devices to block by their public IDs. Keep them
// through Clerk's redirect. The names never leave that Fleet.
const blockSlot = "connect-block";
const securing = location.pathname === "/login" && location.hash === "#password";
const passwordSlot = "connect-password";
if (securing) sessionStorage.setItem(passwordSlot, "1");
else if (location.pathname !== "/login" || fromApp) sessionStorage.removeItem(passwordSlot);
const blocking = /^#block=([\w-]{43}(?:\.[\w-]{43}){0,31})$/;
if (location.pathname === "/login" && blocking.test(location.hash)) {
  sessionStorage.setItem(blockSlot, location.hash.match(blocking)[1]);
} else if (location.pathname !== "/login" || fromApp) {
  sessionStorage.removeItem(blockSlot);
}

get("licenses").textContent = t("Licenses and source", "Licencje i kod źródłowy");
if (service) {
  document.documentElement.lang = lang;
  const link = (textContent, href) => Object.assign(document.createElement("a"), {
    textContent, href, target: "_blank", rel: "noopener noreferrer",
  });
  const terms = "/terms." + lang + ".html";
  get("licenses").before(
    link(t("Terms", "Regulamin"), terms),
    link(t("Privacy", "Prywatność"), "/privacy." + lang + ".html"),
    link(t("Contact", "Kontakt"), "mailto:hello@nostreka.com"),
  );
  get("registration").append(t("By creating an account, I confirm that I am at least 18 and accept the ",
    "Zakładając konto, potwierdzam, że mam ukończone 18 lat i akceptuję "), link(t("terms", "regulamin"), terms), ".");
}

// Persist only the public-key fingerprint across Clerk's redirect. The device
// credential and the private key never enter the page or its URLs.
sessionStorage.removeItem("connect-session");
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
window.addEventListener("hashchange", () => {
  if (/^#[\w-]{43}$/.test(location.hash) || blocking.test(location.hash) || location.hash === "#password") location.reload();
});
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
if (fromApp && !/^[\w-]{43}$/.test(id ?? "")) {
  location.replace("/app/");
} else if (pairing && !/^[\w-]{43}$/.test(id ?? "")) {
  sessionStorage.removeItem(slot);
  show("Connect a computer", "In Nostreka, open Tools → Fleet and choose Sign in on the computer you want to connect.");
  get("cancel").textContent = "Manage devices";
  get("cancel").hidden = false;
} else {
  if (pairing) {
    sessionStorage.removeItem(manage ? "connect-request" : "connect-manager-request");
    sessionStorage.setItem(slot, id);
    get("cancel").hidden = false;
    get("cancel").onclick = () => sessionStorage.removeItem(slot);
  } else if (fromApp) {
    get("cancel").href = "/app/";
    get("cancel").textContent = t("Cancel", "Anuluj");
    get("cancel").hidden = false;
    get("cancel").onclick = () => sessionStorage.removeItem(appSlot);
  } else {
    sessionStorage.removeItem(slot);
    sessionStorage.removeItem("connect-manager-request");
  }
  signIn().catch(() => {
    show("Sign-in is unavailable", "Reload this page to try again. Your tabs and host access haven’t changed.");
  });
}

function show(title, detail) {
  get("title").textContent = title;
  get("detail").textContent = detail;
  get("message").hidden = false;
}

function load(url, publishableKey) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.crossOrigin = "anonymous";
    script.src = url;
    if (publishableKey) script.dataset.clerkPublishableKey = publishableKey;
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
}

async function signIn() {
  const inline = document.querySelector('meta[name="connect-config"]')?.content;
  const { issuer, publishableKey, restricted, app } = inline
    ? JSON.parse(inline) : await (await fetch("/config", { redirect: "error" })).json();
  await Promise.all([
    load(issuer + "/npm/@clerk/ui@1.47.5/dist/ui.browser.js"),
    load(issuer + "/npm/@clerk/clerk-js@6.50.4/dist/clerk.browser.js", publishableKey),
  ]);
  const clerk = window.Clerk;
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  const appearance = { elements: {
    rootBox: { width: "100%" }, cardBox: { width: "100%" },
    card: { paddingInline: "clamp(16px, 6vw, 38px)" },
  }, variables: {
    colorPrimary: dark ? "#f3f6fb" : "#171c24",
    colorPrimaryForeground: dark ? "#171c24" : "#ffffff",
    colorBackground: dark ? "#191e27" : "#ffffff",
    colorForeground: dark ? "#f3f6fb" : "#171c24",
    colorMutedForeground: dark ? "#b9c4d2" : "#5c697d",
    colorInput: dark ? "#12151b" : "#ffffff",
    colorInputForeground: dark ? "#f3f6fb" : "#171c24",
    colorNeutral: dark ? "#ffffff" : "#171c24",
    borderRadius: "0.68rem", fontFamily: "system-ui, sans-serif",
  } };
  const returnTo = location.origin + location.pathname + (fromApp ? "?app" : manage ? "?manage" : "");
  await clerk.load({ ui: { ClerkUI: window.__internal_ClerkUICtor }, appearance,
    signInForceRedirectUrl: returnTo, signUpForceRedirectUrl: returnTo,
    afterSignOutUrl: location.origin + "/", telemetry: { disabled: true } });
  get("footnote").hidden = !pairing;
  if (!clerk.session) {
    clerk.addListener(({ session }) => {
      if (session?.status === "active") location.replace(returnTo);
    });
    const signingUp = location.pathname === "/sign-up" && !restricted;
    if (pairing || fromApp || signingUp) get("message").hidden = true;
    else show("Manage devices", "Sign in to list or block devices. Open Nostreka separately to unlock conversations.");
    if (signingUp) {
      clerk.mountSignUp(get("auth"), { routing: "virtual", forceRedirectUrl: returnTo });
    } else {
      clerk.mountSignIn(get("auth"), { routing: "virtual", forceRedirectUrl: returnTo,
        signUpForceRedirectUrl: returnTo, withSignUp: !restricted });
    }
    return;
  }
  const session = clerk.session;
  const signOut = get("sign-out");
  clerk.addListener(({ session: active }) => {
    if (!signOut.disabled && active?.id !== session.id) {
      lockTabs(true);
      location.replace("/");
    }
  });
  get("account").hidden = false;
  signOut.onclick = async () => {
    lockTabs(true);
    sessionStorage.removeItem(slot);
    sessionStorage.removeItem(blockSlot);
    sessionStorage.removeItem(passwordSlot);
    get("app").hidden = true;
    get("devices").replaceChildren();
    get("continue").hidden = get("cancel").hidden = true;
    signOut.disabled = true;
    show("Signing out…", "");
    try {
      await post(session, "logout", {}).catch(() => {});
      await clerk.signOut();
    } catch {
      show("Couldn’t sign out", "Check your connection and try again.");
      signOut.disabled = false;
    }
  };
  if (fromApp) {
    if (!app || sessionStorage.getItem(appSlot) !== id) return location.replace("/");
    show(t("Opening Nostreka AI…", "Otwieranie Nostreki AI…"), "");
    const response = await post(session, "identify", { id });
    if (signOut.disabled || clerk.session?.id !== session.id || sessionStorage.getItem(appSlot) !== id) return;
    if (response.status === 204) return location.replace("/app/");
    if (response.status === 403 && restricted) {
      show(t("Access restricted", "Dostęp ograniczony"),
        t("Sign out and use the account invited to this server.", "Wyloguj się i użyj konta z zaproszeniem na ten serwer."));
      return;
    }
    if (![409, 410].includes(response.status)) throw new Error();
    sessionStorage.removeItem(appSlot);
    get("cancel").textContent = t("Start again", "Zacznij ponownie");
    show(t("Sign-in expired", "Logowanie wygasło"),
      t("Start again in this tab.", "Zacznij ponownie w tej karcie."));
    return;
  }
  if (!pairing) {
    get("app").hidden = !app;
    if (sessionStorage.getItem(passwordSlot)) return secureAccount(clerk, session);
    return listDevices(session);
  }

  const button = get("continue");
  if (manage) {
    show("Confirm your terminal", "Continue only if you ran connect manage yourself and the full device ID matches your private terminal.");
    button.before(Object.assign(document.createElement("p"), { textContent: id }));
    button.textContent = "The device IDs match";
  } else {
    show("Finish signing in", "Continue only if you started this request in your own app, tab or terminal.");
  }
  button.hidden = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    get("cancel").hidden = true;
    signOut.disabled = true;
    try {
      const response = await post(session, "identify", { id });
      if ([410, 409].includes(response.status)) {
        show("Start a new request", manage ? "Run connect manage in your private terminal and open the new link." :
          "This request has expired or was already used. Open Fleet to try again.");
      } else if (response.status === 403 && restricted) {
        show("Access restricted", "Sign out and use the account invited to this server.");
      } else if (response.status === 204) {
        show("Signed in", "Close this tab and return to the tab, app or terminal where you started this request.");
      } else {
        throw new Error();
      }
      sessionStorage.removeItem(slot);
      button.hidden = true;
      get("footnote").hidden = true;
    } catch {
      show("Couldn’t finish sign-in", "Check your connection and try again.");
      button.disabled = false;
      get("cancel").hidden = false;
    } finally {
      signOut.disabled = false;
    }
  });
}

// Someone else may be signed in to this account. Clerk ends their sessions and
// Connect the sign-in requests they have started. This session stays.
async function endOthers(clerk, session) {
  const others = (await clerk.user.getSessions()).filter(s => s.id !== session.id && s.status === "active");
  await Promise.all(others.map(s => s.revoke()));
  const response = await post(session, "signoutothers", {});
  if (response.status !== 204) throw new Error();
}

function secureAccount(clerk, session) {
  const button = get("continue");
  const signOut = get("sign-out");
  show(t("Change your account password", "Zmień hasło do konta"),
    t("Then everyone else signed in to this account gets signed out.", "Potem wylogujemy wszystkie inne osoby zalogowane na to konto."));
  clerk.mountUserProfile(get("auth"), { routing: "virtual" });
  button.textContent = t("Sign out everyone else", "Wyloguj wszystkich innych");
  button.hidden = false;
  const finish = async () => {
    if (button.disabled) return;
    button.disabled = signOut.disabled = true;
    try {
      await endOthers(clerk, session);
      sessionStorage.removeItem(passwordSlot);
      show(t("Everyone else is signed out", "Wszyscy inni zostali wylogowani"),
        t("Close this tab and return to Fleet.", "Zamknij tę kartę i wróć do Floty."));
    } catch {
      show(t("Couldn’t sign out the others", "Nie udało się wylogować innych"),
        t("Check your connection and try again.", "Sprawdź połączenie i spróbuj ponownie."));
    } finally {
      button.disabled = signOut.disabled = false;
    }
  };
  button.onclick = finish;
  const saved = user => String(user?.passwordEnabled) + (user?.updatedAt?.getTime() ?? 0);
  let before = saved(clerk.user);
  clerk.addListener(({ user }) => {
    if (!user || saved(user) === before) return;
    before = saved(user);
    void finish();
  });
}

function lockTabs(remove = false) {
  sessionStorage.removeItem(appSlot);
  const current = localStorage.getItem(browserSlot);
  localStorage.removeItem(browserSlot);
  // Only the app can remove a device with its own credential. Hand it
  // the public ID on return from sign-out, even if no app tab was open.
  if (remove && current) localStorage.setItem("nostreka.sign-out", current);
  if (!localStorage.getItem("nostreka.sign-out")) indexedDB.deleteDatabase("nostreka.devices");
  if (typeof BroadcastChannel === "undefined") return;
  const tabs = new BroadcastChannel("nostreka.sign-out");
  tabs.postMessage("lock");
  tabs.close();
}

async function post(session, action, body) {
  const token = await session.getToken();
  if (!token) throw new Error();
  return fetch("/v1/" + action, {
    method: "POST", redirect: "error", credentials: "omit",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify(body),
  });
}

// Finish the choice made in Fleet. One request per device, so a lost answer
// leaves the others blocked and only the rest to try again.
function blockChosen(session, chosen, devices) {
  const list = get("devices");
  const button = get("continue");
  const back = get("cancel");
  const signOut = get("sign-out");
  const known = chosen.map(id => devices.find(d => d.id === id));
  const states = new Map();
  back.textContent = t("All devices", "Wszystkie urządzenia");
  back.hidden = false;
  list.className = "chosen";
  list.replaceChildren(...chosen.map((id, i) => {
    const item = document.createElement("li");
    const label = document.createElement("strong");
    const state = document.createElement("span");
    label.textContent = id;
    state.textContent = !known[i] ? t("Not on this account", "Nie ma go na tym koncie")
      : known[i].blocked ? t("Blocked in Connect", "Zablokowane w Connect") : known[i].online ? "Online" : "Offline";
    states.set(id, state);
    item.append(label, state);
    return item;
  }));
  list.hidden = false;
  const left = new Set(known.filter(d => d && !d.blocked).map(d => d.id));
  const missing = known.includes(undefined) ? t(" The devices marked below aren’t on this account, so this doesn’t block them.",
    " Urządzeń oznaczonych poniżej nie ma na tym koncie, więc ta blokada ich nie obejmie.") : "";
  const done = () => show(t("Blocked in Connect", "Zablokowane w Connect"),
    t("Connect now refuses these devices. Hosts still have to confirm. Offline hosts do that when they reconnect. Fleet shows which ones are left.",
      "Connect odrzuca już te urządzenia. Hosty muszą to jeszcze potwierdzić, a te offline zrobią to po połączeniu. Flota pokaże, na które czekasz.") + missing);
  if (!known.some(Boolean)) {
    show(t("Check the account", "Sprawdź konto"),
      t("These devices aren’t on this account. Sign out and use the account your Fleet belongs to.",
        "Tych urządzeń nie ma na tym koncie. Wyloguj się i użyj konta, do którego należy Twoja Flota."));
  } else if (!left.size) return done();
  else show(left.size > 1 ? t("Block these devices?", "Zablokować te urządzenia?") : t("Block this device?", "Zablokować to urządzenie?"),
    t("Compare the IDs with the ones in Fleet. You can’t undo a block. Blocking your last manager can lock you out.",
      "Porównaj identyfikatory z tymi we Flocie. Blokady nie można cofnąć. Zablokowanie ostatniego urządzenia zarządzającego może odciąć Ci dostęp do zarządzania.") + missing);
  if (!left.size) return;
  button.textContent = t("Block", "Zablokuj");
  button.hidden = false;
  button.onclick = async () => {
    button.disabled = signOut.disabled = true;
    back.hidden = true;
    for (const id of left) {
      try {
        const response = await post(session, "block", { id });
        if (response.status !== 204) throw new Error();
        if (id === localStorage.getItem(browserSlot)) lockTabs();
        left.delete(id);
        states.get(id).textContent = t("Blocked in Connect", "Zablokowane w Connect");
      } catch {
        states.get(id).textContent = t("Not confirmed", "Brak potwierdzenia");
      }
    }
    button.disabled = signOut.disabled = false;
    back.hidden = false;
    if (left.size) {
      show(t("Couldn’t confirm every block", "Nie wszystkie blokady potwierdzono"),
        t("Check your connection and try again.", "Sprawdź połączenie i spróbuj ponownie."));
      return;
    }
    button.hidden = true;
    done();
  };
}

const kindName = kind => ({ host: t("Computer with agents", "Komputer z agentami"), storage: t("Storage", "Dysk"),
  "browser-host": t("Remote browser", "Zdalna przeglądarka"), browser: t("Nostreka on a computer", "Nostreka na komputerze"),
  session: t("Phone or web browser", "Telefon lub przeglądarka") })[kind];

async function listDevices(session) {
  const list = get("devices");
  const signOut = get("sign-out");
  show("Your devices", "Loading devices…");
  const response = await post(session, "fleet", {});
  if (!response.ok) throw new Error();
  const { devices } = await response.json();
  if (signOut.disabled || window.Clerk.session?.id !== session.id) return;
  const current = localStorage.getItem(browserSlot);
  if (current && !devices.some(d => d.id === current && !d.blocked)) lockTabs(true);
  const chosen = sessionStorage.getItem(blockSlot)?.split(".");
  sessionStorage.removeItem(blockSlot);
  if (chosen) return blockChosen(session, [...new Set(chosen)], devices);
  show(devices.length ? "Your devices" : "No devices yet",
    "Open Nostreka to unlock conversations. Keep your passphrase private.");
  list.replaceChildren();
  for (const { id, blocked, online, kind, lastUsed, old } of devices) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    const label = document.createElement("strong");
    const state = document.createElement("span");
    label.textContent = id;
    state.textContent = [kindName(kind), blocked ? t("Blocked", "Zablokowane") : id === current ? t("This browser", "Ta przeglądarka")
      : online ? "Online" : lastUsed ? t("Last seen ", "Ostatnio ") + new Date(lastUsed).toLocaleDateString(lang) : "Offline",
      old && t("Old Fleet", "Stara Flota")].filter(Boolean).join(", ");
    button.type = "button";
    button.disabled = blocked;
    button.setAttribute("aria-label", (blocked ? "Blocked " : "Block ") + id);
    button.onclick = async () => {
      if (!confirm("Block device " + id + "? Connect will deny access. Hosts must receive the block before they can enforce it. Blocking your last manager can lock you out.")) return;
      button.disabled = true;
      try {
        const response = await post(session, "block", { id });
        if (response.status !== 204) throw new Error();
        if (id === localStorage.getItem(browserSlot)) lockTabs();
        state.textContent = "Block requested";
        button.setAttribute("aria-label", "Blocked " + id);
      } catch {
        button.disabled = false;
        show("Couldn’t confirm the block", "Reload this page to check the device.");
      }
    };
    button.append(label, state);
    item.append(button);
    list.append(item);
  }
  list.hidden = false;
}

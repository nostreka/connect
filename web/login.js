// SPDX-License-Identifier: MPL-2.0
"use strict";

const get = id => document.getElementById(id);
const service = document.querySelector('meta[name="public-service"]')?.content;
const pl = navigator.language.startsWith("pl");
const t = (en, polish) => pl ? polish : en;
const lang = pl ? "pl" : "en";
const acceptance = "connect-terms";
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

get("licenses").textContent = t("Licenses and source", "Licencje i kod źródłowy");
if (service) {
  for (const [label, href] of [
    [t("Terms", "Regulamin"), "/terms." + lang + ".html"],
    [t("Privacy", "Prywatność"), "/privacy." + lang + ".html"],
    [t("Contact", "Kontakt"), "mailto:hello@nostreka.com"],
  ]) {
    const link = document.createElement("a");
    Object.assign(link, { textContent: label, href, target: "_blank", rel: "noopener noreferrer" });
    get("licenses").before(link);
  }
}

// Persist only the public-key fingerprint across Clerk's redirect. The device
// credential and the private key never enter the page or its URLs.
sessionStorage.removeItem("connect-session");
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
window.addEventListener("hashchange", () => {
  if (/^#[\w-]{43}$/.test(location.hash)) location.reload();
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
  begin().catch(() => {
    show("Sign-in is unavailable", "Reload this page to try again. Your tabs and host access haven’t changed.");
  });
}

async function begin() {
  if (service && sessionStorage.getItem(acceptance) !== service) {
    document.documentElement.lang = lang;
    show(t("Before you sign in", "Zanim się zalogujesz"),
      t("Kacper Bąk operates this free alpha. Clerk handles sign-in and checks for abuse using cookies and device data. Access to conversations requires a separate encryption passphrase.",
        "Bezpłatną wersję alfa prowadzi Kacper Bąk. Clerk obsługuje logowanie i wykrywa nadużycia, korzystając z plików cookie i danych urządzenia. Dostęp do rozmów wymaga osobnej frazy szyfrującej."));
    get("age").textContent = t("I am at least 18 years old.", "Mam ukończone 18 lat.");
    get("accept").textContent = t("Accept the terms and continue", "Akceptuję regulamin i przechodzę dalej");
    const form = get("welcome");
    get("adult").checked = false;
    form.hidden = false;
    await new Promise(resolve => form.addEventListener("submit", event => {
      event.preventDefault();
      resolve();
    }, { once: true }));
    form.hidden = true;
    sessionStorage.setItem(acceptance, service);
    show(t("Signing in…", "Logowanie…"), "");
  }
  await signIn();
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
    if (pairing || fromApp) get("message").hidden = true;
    else show("Manage devices", "Sign in to list or block devices. Open Nostreka separately to unlock conversations.");
    if (location.pathname === "/sign-up" && !restricted) {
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
      sessionStorage.removeItem(acceptance);
      lockTabs(true);
      location.replace("/");
    }
  });
  get("account").hidden = false;
  signOut.onclick = async () => {
    lockTabs(true);
    sessionStorage.removeItem(acceptance);
    sessionStorage.removeItem(slot);
    get("app").hidden = true;
    get("devices").replaceChildren();
    get("continue").hidden = true;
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
  show(devices.length ? "Your devices" : "No devices yet",
    "Open Nostreka to unlock conversations. Keep your passphrase private.");
  list.replaceChildren();
  for (const { id, blocked, online } of devices) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    const label = document.createElement("strong");
    const state = document.createElement("span");
    label.textContent = id;
    state.textContent = blocked ? "Block requested" : id === current ? t("This browser", "Ta przeglądarka")
      : online ? "Online" : "Offline";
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

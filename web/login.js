// SPDX-License-Identifier: MPL-2.0
"use strict";

const get = id => document.getElementById(id);
const pairing = location.pathname === "/sign-in";
const portal = location.pathname === "/login";
const refresh = location.pathname === "/session";
const access = location.pathname === "/web-access";
const manage = pairing && new URLSearchParams(location.search).has("manage");
const slot = manage ? "connect-manager-request" : "connect-request";
const id = pairing && (location.hash ? location.hash.slice(1) : sessionStorage.getItem(slot));

// Persist only the public-key fingerprint across Clerk's redirect. The device
// credential and the private key never enter the page or its URLs.
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
window.addEventListener("hashchange", () => {
  if (/^#[\w-]{43}$/.test(location.hash)) location.reload();
});
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
if (pairing && !/^[\w-]{43}$/.test(id ?? "")) {
  sessionStorage.removeItem(slot);
  show("Connect a computer", "In Nostreka, open Tools → Connected computers and choose Sign in on the computer you want to connect.");
  get("cancel").textContent = "Go to hosts";
  get("cancel").hidden = false;
} else {
  if (pairing) {
    sessionStorage.removeItem(manage ? "connect-request" : "connect-manager-request");
    sessionStorage.setItem(slot, id);
    get("cancel").hidden = false;
    get("cancel").onclick = () => sessionStorage.removeItem(slot);
  } else if (!refresh) {
    sessionStorage.removeItem(slot);
    sessionStorage.removeItem("connect-manager-request");
  }
  signIn().catch(() => {
    if (refresh) return window.frameElement?.dispatchEvent(new Event("connect-ended"));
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
  const { issuer, publishableKey, portal: enabled, restricted } = inline
    ? JSON.parse(inline) : await (await fetch("/config", { redirect: "error" })).json();
  if (portal && !enabled) return location.replace("/");
  if (refresh) {
    const frame = window.frameElement;
    if (!frame) return location.replace("/login");
    await load(issuer + "/npm/@clerk/clerk-js@6.50.4/dist/clerk.browser.js", publishableKey);
    const clerk = window.Clerk;
    await clerk.load({ telemetry: { disabled: true } });
    const session = clerk.session;
    const end = () => frame.dispatchEvent(new Event("connect-ended"));
    if (!session) return end();
    clerk.addListener(({ session: active }) => { if (active?.id !== session.id) end(); });
    async function getToken() {
      const token = await session.getToken({ skipCache: true });
      if (!token || clerk.session?.id !== session.id) {
        end();
        throw new Error("Session ended.");
      }
      return token;
    }
    return frame.dispatchEvent(new CustomEvent("connect-ready", { detail: getToken }));
  }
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
  const returnTo = location.origin + location.pathname + (manage ? "?manage" : "");
  await clerk.load({ ui: { ClerkUI: window.__internal_ClerkUICtor }, appearance,
    signInForceRedirectUrl: returnTo, signUpForceRedirectUrl: returnTo,
    afterSignOutUrl: location.origin + "/", telemetry: { disabled: true } });
  get("footnote").hidden = !pairing;
  const signOutRequested = portal && sessionStorage.getItem("connect-sign-out");
  if (portal) sessionStorage.removeItem("connect-sign-out");
  if (!clerk.session) {
    clerk.addListener(({ session }) => {
      if (session?.status === "active") location.replace(returnTo);
    });
    if (pairing) get("message").hidden = true;
    else if (access) show("Set up web access", "Sign in to request access for this account.");
    else if (portal) show("Open Nostreka AI", "Sign in to continue your conversations.");
    else show("Open a host", "Sign in to see your approved hosts on the private network.");
    clerk.mountSignIn(get("auth"), { routing: "virtual", forceRedirectUrl: returnTo,
      signUpForceRedirectUrl: returnTo, withSignUp: !restricted });
    return;
  }
  const session = clerk.session;
  const signOut = get("sign-out");
  clerk.addListener(({ session: active }) => {
    if (active?.id !== session.id) location.replace("/");
  });
  get("account").hidden = false;
  get("who").textContent = clerk.user.primaryEmailAddress?.emailAddress ||
    clerk.user.fullName || clerk.user.username || "Signed in";
  signOut.onclick = async () => {
    sessionStorage.removeItem(slot);
    get("hosts").replaceChildren();
    get("continue").hidden = true;
    signOut.disabled = true;
    show("Signing out…", "");
    try {
      if (enabled) {
        const tabs = new BroadcastChannel("nostreka.sign-out");
        tabs.postMessage("sign-out");
        tabs.close();
      }
      if (enabled) await post(session, "logout", {}).catch(() => {});
      await clerk.signOut();
    } catch {
      show("Couldn’t sign out", "Check your connection and try again.");
      signOut.disabled = false;
    }
  };
  if (portal) {
    if (signOutRequested) return signOut.onclick();
    // The destination consumes this once and verifies the account session on
    // the server. No Clerk code runs in the conversation document.
    const token = await session.getToken({ skipCache: true });
    if (!token || clerk.session?.id !== session.id || signOut.disabled) throw new Error();
    sessionStorage.setItem("connect-session", token);
    return location.replace("/");
  }
  if (access) {
    show("Enable web access for this account?",
      "Any browser signed in to this account will be able to use the services your manager approves. Only continue during setup.");
    const button = get("continue");
    button.textContent = "Request web access";
    button.hidden = false;
    button.onclick = async () => {
      button.disabled = true;
      try {
        const { Connect } = await import("/NostrekaConnect.sys.mjs");
        const request = await Connect.begin(location.origin, "Web access", undefined, { web: true });
        const response = await post(session, "identify", { id: request.id });
        if (!response.ok || clerk.session?.id !== session.id) throw new Error();
        show("Approve Web access in Devices or your manager terminal",
          "Compare these words and digits. Select only the services you want to share with signed-in browsers.");
        button.before(Object.assign(document.createElement("p"), { textContent: request.signIn.phrase }));
        button.textContent = "Open Nostreka AI";
        button.onclick = () => location.replace("/login");
      } catch {
        show("Couldn’t request access", "Check your account and try again.");
      } finally { button.disabled = false; }
    };
    return;
  }
  if (!pairing) return listHosts(session);

  const button = get("continue");
  if (manage) {
    if (!enabled) return show("Portal unavailable", "Use a Connect server with the web portal enabled.");
    const { phrase } = await import("/NostrekaConnect.sys.mjs");
    show("Trust your private terminal?",
      "Only continue if you ran connect manage yourself. The terminal will manage access to this new account. Check all four words and five digits against your terminal.");
    button.before(Object.assign(document.createElement("p"), { textContent: phrase(id) }));
    button.textContent = "The words and digits match";
  } else {
    show("Finish signing in", "Continue only if you started this request in Connected computers or your own terminal.");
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
          "This request has expired or was already used. Open Connected computers to try again.");
      } else if (response.status === 403 && restricted) {
        show("Access restricted", "Sign out and use the account invited to this server.");
      } else if (response.status === 204) {
        if (manage) {
          sessionStorage.removeItem(slot);
          return location.replace("/login");
        }
        show("Approve the request", "Open Connected computers → Devices or your manager terminal. Compare the words and digits, approve the request, then return to the computer you are pairing.");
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

async function post(session, action, body) {
  const token = await session.getToken();
  if (!token) throw new Error();
  return fetch("/v1/" + action, {
    method: "POST", redirect: "error", credentials: "omit",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify(body),
  });
}

async function listHosts(session) {
  show("Your hosts", "Loading approved hosts…");
  try {
    const response = await post(session, "hosts", {});
    if (!response.ok) throw new Error();
    const { hosts } = await response.json();
    if (get("sign-out").disabled) return;
    if (!hosts.length) {
      show("No hosts yet", "Approve a host with a web address in Connected computers, then reload this page.");
      return;
    }
    show("Open a host", "Connect to your private network first. Each host checks your access.");
    const list = get("hosts");
    for (const { id, name, webOrigin } of hosts) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      const label = document.createElement("strong");
      const address = document.createElement("span");
      label.textContent = name;
      for (const part of webOrigin.split(/(?<=\.)/)) address.append(part, document.createElement("wbr"));
      button.type = "button";
      button.setAttribute("aria-label", name + " · " + webOrigin);
      button.onclick = () => openHost(session, id, webOrigin);
      button.append(label, address);
      item.append(button);
      list.append(item);
    }
    list.hidden = false;
  } catch {
    if (!get("sign-out").disabled) show("Couldn’t load hosts", "Check your connection and reload this page to try again.");
  }
}

async function openHost(session, id, webOrigin) {
  const signOut = get("sign-out");
  if (signOut.disabled) return;
  signOut.disabled = true;
  try {
    const response = await post(session, "open", { id });
    if (!response.ok) throw new Error();
    const result = await response.json();
    if (result.webOrigin !== webOrigin || new URL(webOrigin).origin !== webOrigin ||
        typeof result.ticket !== "string" || !/^[\w-]{43}$/.test(result.ticket)) throw new Error();
    const form = document.createElement("form");
    form.hidden = true;
    form.method = "post";
    form.action = webOrigin + "/connect";
    const field = document.createElement("input");
    field.type = "hidden";
    field.name = "ticket";
    field.value = result.ticket;
    form.append(field);
    document.body.append(form);
    form.submit();
    form.remove();
  } catch {
    show("Couldn’t open host", "Check your connection and reload this page to try again.");
  } finally {
    signOut.disabled = false;
  }
}

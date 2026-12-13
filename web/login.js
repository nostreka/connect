// SPDX-License-Identifier: MPL-2.0
"use strict";

const get = id => document.getElementById(id);
const slot = "connect-request";
const id = location.hash ? location.hash.slice(1) : sessionStorage.getItem(slot);
const valid = /^[\w-]{43}$/.test(id ?? "");

// Persist only the public-key fingerprint across Clerk's redirect. The device
// credential and the private key never enter the page or its URLs.
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
window.addEventListener("hashchange", () => {
  if (/^#[\w-]{43}$/.test(location.hash)) location.reload();
});
if (location.pathname === "/sign-in" && valid) {
  sessionStorage.setItem(slot, id);
  show("Signing in…", "Opening a secure sign-in for this computer.");
  signIn().catch(() => {
    show("Sign-in is unavailable", "Reload this page to try again. Your tabs and host access haven’t changed.");
  });
} else {
  get("origin").textContent = location.origin;
  get("origin").hidden = false;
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
  const { issuer, publishableKey } = await (await fetch("/config", { redirect: "error" })).json();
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
  const returnTo = location.origin + "/sign-in";
  await clerk.load({ ui: { ClerkUI: window.__internal_ClerkUICtor }, appearance,
    signInForceRedirectUrl: returnTo, signUpForceRedirectUrl: returnTo,
    afterSignOutUrl: returnTo, telemetry: { disabled: true } });
  get("footnote").hidden = false;
  if (!clerk.session) {
    clerk.addListener(({ session }) => {
      if (session?.status === "active") location.replace(returnTo);
    });
    get("message").hidden = true;
    clerk.mountSignIn(get("auth"), { routing: "virtual", forceRedirectUrl: returnTo,
      signUpForceRedirectUrl: returnTo, withSignUp: true });
    return;
  }
  show("Finish signing in", "Continue only if you started this request in Connected computers.");
  get("confirm").hidden = false;
  get("who").textContent = clerk.user.primaryEmailAddress?.emailAddress ||
    clerk.user.fullName || clerk.user.username || "Signed in";
  clerk.mountUserButton(get("user"));
  const button = get("continue");
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const token = await clerk.session.getToken();
      if (!token) throw new Error();
      const response = await fetch("/v1/identify", {
        method: "POST", redirect: "error", credentials: "omit",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
        body: JSON.stringify({ id }),
      });
      if ([410, 409].includes(response.status)) {
        show("Start a new request", "This request has expired or was already used. Open Connected computers to try again.");
      } else if (response.status === 204) {
        show("You’re signed in", "Return to Connected computers in Nostreka to finish pairing. You can close this tab.");
      } else {
        throw new Error();
      }
      sessionStorage.removeItem(slot);
      clerk.unmountUserButton(get("user"));
      get("confirm").hidden = true;
      get("footnote").hidden = true;
    } catch {
      show("Couldn’t finish sign-in", "Check your connection and try again.");
      button.disabled = false;
    }
  });
}

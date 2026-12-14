// SPDX-License-Identifier: MPL-2.0
import { Connect } from "./NostrekaConnect.sys.mjs";

// The web device belongs to this origin and browser profile. Keep the credential
// sealed at rest and check its public fingerprint before unlocking it.
async function storage() {
  const request = indexedDB.open("nostreka.connect", 1);
  request.onupgradeneeded = () => request.result.createObjectStore("device");
  const db = await new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return (operation, mode = "readonly") => new Promise((resolve, reject) => {
    const tx = db.transaction("device", mode);
    const result = operation(tx.objectStore("device"));
    tx.oncomplete = () => resolve(result.result);
    tx.onabort = () => reject(tx.error);
  });
}

async function verify(action, id, token, signal) {
  const response = await fetch("/v1/" + action, {
    method: "POST", cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "same-origin",
    signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify({ id }),
  });
  if (response.status !== 204) throw Object.assign(new Error("Cannot verify this browser."), { status: response.status });
}

export const check = (id, token, signal) => verify("check", id, token, signal);

export async function device(token, signal) {
  const store = await storage();
  const saved = await store(s => s.get("web"));
  const text = new TextEncoder();
  if (saved) {
    const { id, key, iv, box } = saved;
    try {
      await check(id, token, signal);
    } catch (error) {
      if (error.status === 410) await store(s => s.delete("web"), "readwrite");
      throw error;
    }
    const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: text.encode(id) }, key, box);
    const client = await Connect.restore(JSON.parse(new TextDecoder().decode(bytes)));
    if (client.id !== id || client.origin !== location.origin) throw new Error();
    return client;
  }

  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const client = await Connect.begin(location.origin, "Nostreka AI · Web", signal, { web: true });
  const { id } = client;
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const box = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: text.encode(id) },
      key, text.encode(JSON.stringify(client.credentials())));
    await verify("identify", id, token, signal);
    await store(s => s.add({ id, key, iv, box }, "web"), "readwrite");
    return client;
  } catch (error) {
    await client.cancel().catch(() => {});
    throw error;
  }
}

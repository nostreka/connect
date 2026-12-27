// SPDX-License-Identifier: MPL-2.0
// Only the test target accepts a public JWKS fixture. All requests, including
// browser requests, still pass through the normal signature and session checks.
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const issuer = "https://issuer.example.org";
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwks = { keys: [{ ...publicKey.export({ format: "jwk" }), alg: "RS256", use: "sig", kid: "fixture" }] };
const account = createHash("sha256").update(issuer + "\0member").digest("base64url");
const publishableKey = "pk_test_" + Buffer.from("issuer.example.org$").toString("base64url");
const binaries = new Map();

function binary(mode) {
  if (!binaries.has(mode)) {
    const output = execFileSync("cargo", [mode, "--locked", "--bin", "nostreka-connect", ...(mode === "test" ? ["--no-run"] : []),
      "--message-format=json", "-j4"], { cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
    const executable = output.trim().split("\n").map(line => JSON.parse(line)).find(x => x.executable)?.executable;
    if (!executable) throw new Error("Missing test binary");
    binaries.set(mode, executable);
  }
  return binaries.get(mode);
}

// A Cargo build can wait behind another command's lock. Do that outside the protocol timeouts.
export function buildBinaries() {
  binary("test");
  binary("build");
}

export function erase({ origin, data }, subject) {
  return spawnSync(binary("build"), ["--delete-account"], {
    env: { CONNECT_ORIGIN: origin, CONNECT_DATA_DIR: data, CLERK_PUBLISHABLE_KEY: publishableKey },
    input: subject + "\n", encoding: "utf8", timeout: 10000,
  });
}

export async function start(t, { data, aiDir, allowedAccount, audience, limits = {}, port = 0, removed = new Set() } = {}) {
  const temp = !data;
  data ??= mkdtempSync(join(tmpdir(), "connect-test-"));
  const child = spawn(binary("test"), ["fixture", "--exact", "--ignored", "--nocapture"], {
    cwd: root,
    env: {
      CONNECT_TEST_JWKS: JSON.stringify(jwks),
      CLERK_PUBLISHABLE_KEY: publishableKey,
      CONNECT_DATA_DIR: data, PORT: String(port), CONNECT_AI_DIR: aiDir,
      CONNECT_ALLOWED_ACCOUNT_ID: allowedAccount, CLERK_AUDIENCE: audience, ...limits,
    },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const done = once(child, "exit");
  let stopping;
  const stop = () => stopping ??= (async () => {
    child.stdin.end();
    const [code] = await done;
    if (code !== 0) throw new Error("Connect fixture failed");
  })();
  t.after(async () => {
    try { await stop(); } finally { if (temp) rmSync(data, { recursive: true, force: true }); }
  });
  const lines = createInterface({ input: child.stdout });
  for await (const line of lines) {
    if (!line.startsWith("READY ")) continue;
    const origin = line.slice(6);
    function token(claims = {}) {
      if (removed.has(claims.sub ?? "member")) throw new Error("User removed from fixture issuer");
      const now = Math.floor(Date.now() / 1000);
      // Clerk includes a numeric oiat header. String-only parsers rejected every session.
      const input = encode({ alg: "RS256", kid: "fixture", oiat: now }) + "." + encode({
        iss: issuer, azp: origin, sub: "member", sid: "session", iat: now, nbf: now, exp: now + 240,
        ...(audience && { aud: audience }), ...claims,
      });
      return input + "." + sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url");
    }
    return { origin, data, stop, token, account };
  }
  throw new Error("Connect exited before listening");
}

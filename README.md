# Nostreka Connect

Connect pairs devices, stores encrypted browser data and connects approved clients to their Seszat hosts and Tet. The host keeps the original conversations and enforces access. Each endpoint makes an outbound connection to Connect. No inbound port or certificate is needed on a paired computer.

## Run one instance

Run the Rust binary on one host with local storage, or use the [release image](#run-the-release-image). The build uses Rust 1.98, Cargo and a C compiler for bundled SQLite. The HTTP and WebSocket contract tests also use Node.js 24.13.1 or later with no npm packages.

Create an application in Clerk. Set `CLERK_PUBLISHABLE_KEY` to the application's publishable key in the server environment. A Clerk secret key is unnecessary. For local work, use a Development application.

```sh
cargo test --locked
node --test test/*.test.mjs
cargo run --release --locked
```

Open `http://127.0.0.1:8765` from the same computer. Start enrollment from **Tools → Connected computers** in Nostreka. The default `/` shows the private host picker. Set `CONNECT_AI_DIR` to serve the integrated web client instead.

The service listens on IPv4 loopback by default. A liveness probe can request `GET /healthz`.

- `PORT` defaults to `8765`.
- `CONNECT_BIND` defaults to `127.0.0.1`. Set it to `0.0.0.0` only inside a private container network behind an HTTPS reverse proxy. Publish the proxy alone.
- `CONNECT_ORIGIN` defaults to `http://127.0.0.1` with that port. Set it to the exact browser-facing origin, without a trailing slash. Only loopback can use HTTP.
- `CONNECT_DATA_DIR` defaults to `data` under the working directory. Use a private, persistent directory on local storage. Run a single process per database.
- `CLERK_AUDIENCE` adds an audience check when your Clerk session tokens include one. Connect always verifies the signature, issuer, authorized party, session, subject and lifetime.
- `CONNECT_ALLOWED_ACCOUNT_ID` restricts the whole instance to one existing Clerk account. Use the unpadded base64url SHA-256 digest of the exact issuer, a NUL byte and the subject in UTF-8. An empty or malformed value prevents startup. Omitting it allows any valid account from the configured issuer, so require this variable in your deployment for a restricted instance.
- `CONNECT_PROXY_IP` names a single trusted immediate reverse proxy by IP. Have it **overwrite** `X-Real-IP` with the actual client IP. Connect rejects missing or malformed values from that proxy and ignores client-supplied forwarding headers from all other sources. Without this setting all requests from a proxy share its source limits.
- `CONNECT_STUN` is an optional STUN server you operate or trust, for example `stun:stun.example.org:3478`. Without it, peers can still try reachable local addresses and use the encrypted relay.
- `CONNECT_AI_DIR` is optional. Point it at a compatible, extracted [Nostreka AI](https://github.com/nostreka/nostreka) package containing the web assets, transport and Connect client. The portal serves only its allowlisted assets. Clerk runs in a separate login document on the same origin. Treat all scripts on this origin as trusted.

For multiple computers, use an HTTPS reverse proxy. Preserve the external Host, Origin and Authorization headers, paths and WebSocket upgrades on `/v1/relay`, `/v2/control` and `/v2/relay`. Forward the complete `/v2/` prefix, including binary HTTPS requests. Keep `Referrer-Policy: strict-origin` on the sign-in pages. Allow 17 MiB request bodies for a 16 MiB encoded encrypted snapshot plus metadata, at least 30 seconds for long polling and more than 60 seconds of idle time on WebSockets. Allow enough open files for both client and upstream sockets at the proxy. The server caps upgraded sockets at 16,384, including up to 1,024 legacy sockets. Keep credentials, tickets, account IDs and request and response bodies out of logs. Anyone who can reach the listener can start enrollment. Restrict access, rate-limit requests and review Clerk production settings before exposing an instance.

## Upgrade from 0.1.1

1. Preserve the exact canonical origin, Clerk issuer and account restriction. Existing clients use the origin bytes in key derivation. An instance records its original origin and a random installation ID. Moving to a new origin is a new enrollment.
2. Drain traffic at the proxy, finish pending writes, stop the old writer and take a consistent SQLite backup including committed WAL data. Keep the data directory private and writable by UID 1000 in the image. Never run two writers against the same directory.
3. Start this server on that directory. The schema upgrade is transactional. It retains credential hashes, approval chains, pending removals, key envelopes, ciphertext, revisions and epochs. Installations upgrading from in-memory logout tracking require a fresh Clerk token issued after the cutover. Reload the portal. Native devices keep their enrollment.
4. Upgrade operators, then the portal bundle and native clients. The published `/v1` API and relay remain available for mixed installations. A v2 operator joins a waiting v1 peer on demand. A v2 client uses the old wire only on a legacy server or an explicitly advertised legacy route.
5. Sync converts separately for each account when all enrolled managers and readers have declared format 2, including devices that are now offline. A manager with sidebar access verifies the current state and publishes one new revision. Concurrent changes reject the conversion with `409`. Once converted, obsolete readers and writers receive `426` for incompatible sync operations. Their unrelated host access stays available. **Do not start a legacy server on a converted database.**

## Limits for a public installation

The server accepts up to 1 KiB of JSON for `read`, `status` and `renew`. A new long poll gets `429` if its account already has 256 subscriptions across control sockets and long polls. The installation accepts up to 16,384 sleeping polls.

The following settings are integer MiB per UTC day. Set a limit to zero to disable that traffic. The first exhausted account or server limit applies. These are engineering defaults for a self-hosted instance, not a billing plan.

| Environment variable | Default MiB | Charged traffic |
| --- | ---: | --- |
| `CONNECT_RELAY_MIB` | 1024 | Relay per account, both directions combined |
| `CONNECT_RELAY_TOTAL_MIB` | 102400 | Relay across the installation |
| `CONNECT_SYNC_MIB` | 512 | Encrypted sync downloads per account |
| `CONNECT_SYNC_TOTAL_MIB` | 51200 | Encrypted sync downloads across the installation |

Connect reserves relay bytes in SQLite in chunks up to 256 KiB and returns unused credit when an idle account is released or on a clean shutdown. An abrupt stop may overcount the last reservation. Downloads are charged by payload size. Retransmissions count again. Direct WebRTC traffic, static assets, signaling, TLS and proxy overhead are outside these counters. Compare them with actual network usage. Source and request limits still apply. Reserve disk space for WAL, staging and backups.

Downloads of public assets larger than 8 KiB share a 32 MiB/s limit with a 64 MiB burst, measured after content encoding. The relay paces traffic at 4 MiB/s per account and 64 MiB/s in total, with an initial burst. A frame including its header fits in 64 KiB. Queue limits are 256 KiB per channel direction, 1 MiB per data socket and 64 MiB globally. Control sockets have their own 128 KiB queue. A `relay_limited` event carries the next UTC reset time. Direct setup, sign-out and access changes remain available. A sync limit returns `429`. Overload returns `503`. Retry with backoff and keep local changes.

## Run the release image

The Linux amd64 image runs as UID and GID 1000. Each versioned GitHub release includes `connect.tar.gz`, `connect-linux-amd64.oci.tar.gz`, `image.txt` with the full GHCR image reference pinned by digest and `SHA256SUMS`.

If you cannot pull from GHCR, download just `connect-linux-amd64.oci.tar.gz` and `SHA256SUMS` from the same [public GitHub release](https://github.com/nostreka/connect/releases). Verify and load the archive locally without a registry login.

```sh
sha256sum --check --ignore-missing SHA256SUMS
docker load -i connect-linux-amd64.oci.tar.gz
```

Use the loaded version tag. If you have registry access, you can instead pull the exact image named in `image.txt`. Supply `CONNECT_ORIGIN` and `CLERK_PUBLISHABLE_KEY` through the environment. Mount a private writable volume at `/data`. On a private container network shared with the HTTPS proxy, run the following command with the actual release tag.

```sh
docker run --name connect --network proxy --read-only \
  --env CONNECT_ORIGIN --env CLERK_PUBLISHABLE_KEY \
  --mount type=volume,src=connect-data,dst=/data \
  ghcr.io/nostreka/connect:vX.Y.Z
```

The image includes the private host picker and runs without a Nostreka package. For the integrated portal, verify the Linux host archive from a compatible [Nostreka release](https://github.com/nostreka/nostreka/releases), then extract it separately. Add these options before the image name, using the absolute path to the extracted `nostreka-ai` directory.

```sh
--env CONNECT_AI_DIR=/opt/nostreka-ai \
--mount type=bind,src=/srv/nostreka-ai,dst=/opt/nostreka-ai,readonly
```

Keep the archive’s directory and file permissions (0755 and 0644 for web assets). Connect checks the `connect-api` marker in `web/page/index.html` for version `2` at startup. It serves only selected files from `web/page`, `client/view`, `shared` and `overlay`. It does not execute the host package. Never mount a live home directory or expose a Seszat endpoint.

## Trust a computer

1. Name the first computer and sign in. Check your account and confirm the request you started. Choose whether to share a sidebar. The first computer manages the account even with sidebar sharing off. To enable it later, choose **Share this sidebar…** on that computer.
2. On the next computer, start another request using the same account. On a trusted computer, compare all four words and five digits with the new computer. Device names can repeat.
3. Choose device management, sidebar sharing and each service separately. The account alone does not grant data access. A web device cannot manage devices or read the sidebar.
4. On a headless host, run `nostreka-ai connect pair --origin https://connect.example.org`. Follow the sign-in link on a trusted device, approve only the requested services and verify the approving computer on the host. An operator can offer services without access to the sidebar or device management.

Requests and encrypted deliveries expire in ten minutes. An invitation from a host can expire sooner. An account can have up to 32 devices, including pending requests.

## Connect to a service

A manager grants one device access to a specific host, Tet home or host’s tools. Each endpoint receives a separately encrypted envelope. A tools grant lets the selected Tet home submit work and manage its own jobs on that computer. It does not open a general SDK connection.

Each v2 endpoint exchanges its credential at `POST /v2/attach` for a 15-second single-use ticket. The first message on `/v2/control` presents that ticket. Directory notifications invalidate the recipient's filtered snapshot. The client fetches the latest authorized state on a new connection or a change. Subscribed operators can signal a change without sending a title, message or search query to Connect.

Opening a route requires a proof from each side. The endpoints bind both nonces, roles, service, version, route and channel to fresh directional AES-GCM keys. Encrypted signaling negotiates an ordered WebRTC data channel. An optional `/v2/relay` socket uses a separate ticket and multiplexes ciphertext for active channels. Files and interactive traffic have separate acknowledgement windows. A path change retransmits unacknowledged ciphertext under the same channel keys. A fresh channel cannot replay an application command. If the response to a send is lost, check its outcome at the original host.

A revocation cancels the affected channels. A disconnected operator stops dispatching immediately. During a silent control partition, a 15-second lease limits stale access even when WebRTC still works. Operators request renewals every five seconds only while channels are active. Legacy connections keep their original socket lifetime and heartbeat rules. Direct peers may learn each other's network addresses. Connect sees timing, sizes and the service relationship.

For the integrated web client, open `/web-access` once during setup. Choose **Request web access**. Compare the words and digits on your manager and approve **Web access** only for the intended services. Grant **Tet** for the contact and its attachments, and **Conversations and agents** separately on each work host. A tools grant does not open threads. Before switching Tet homes, disconnect all Tet and tools grants for the old home.

After approval, any browser signed in to that Clerk account can open `/` without a manager online. The browser never inherits management, sync or native grants. Connect verifies the account session and introduces a fresh P-256 key for each tab. Operators check the manager’s encrypted grant and the local identity. The tab and operator derive per-service encryption keys. This makes the portal and its Clerk issuer trusted for web authentication.

Sign out to end the current Clerk session across its tabs. A lost connection to Clerk cannot extend a tab beyond its last verified token. Connect checks signed tokens locally, so an external sign-out can take until token expiry (at most five minutes). Remove every web grant for a service to disable it across browsers. Other services keep their own grants.

For a new account without the desktop app, run `nostreka-ai connect manage --origin https://connect.example.org` in a private owner terminal outside the work host account. Follow the [terminal setup instructions](https://github.com/nostreka/nostreka/blob/main/connect/OWNER.md#start-without-the-desktop-app). The operator and the browser remain separate from this manager.

For a fresh deployment at another origin, use a separate data directory and browser profile. Sign in, trust the first computer, then pair the operators and approve web access on that instance. The old device approvals and encrypted data stay on the original instance.

## Private host picker

Sign in to Connect with Clerk on your private network. Check the address under the host name before choosing it. The browser sends the host a one-time sign-in ticket. The host still requires an approved device before showing conversations. You can also visit the host directly. Signing in to Connect does not enroll this browser, share the sidebar or sign you out of a host.

Publishing a web address is optional. When enrolling an operator, include `operator: true` and `webOrigin` in `POST /v1/link` to opt in. Use the private web app's canonical HTTPS origin, for example `https://workstation.example.org`, without credentials, a trailing slash, path, query or fragment. For local HTTP development, use `localhost` or `127.0.0.1`. Never publish the underlying engine address.

Check the destination on the trusted computer before approving the operator. Each device in `POST /v1/status` includes its `webOrigin`, or `null` if unpublished. To change or withdraw an address, remove the operator and enroll it again.

The picker lists approved operators with a web address on the signed-in account, including an operator explicitly initialized as the first manager through `POST /v1/start`. Pending requests never appear.

### Host sign-in protocol

1. With the Clerk session bearer and the exact Connect `Origin`, send `{}` to `POST /v1/hosts` for `{hosts: [{id, name, webOrigin}]}`. Send `{id}` to `POST /v1/open` with the same authentication for `{ticket, webOrigin}`. The ID is the operator's public key fingerprint. Connect chooses the destination from the enrollment.
2. The picker checks the returned origin against the selected host and submits only `ticket` to `webOrigin + "/connect"` as an `application/x-www-form-urlencoded` POST in the same window. Require the exact Connect `Origin` at the host. Never put the ticket in a URL.
3. From the host, send `{ticket, webOrigin}` as JSON to `POST /v1/redeem` with the enrolled operator's bearer and its configured origin. Connect rechecks membership and the exact operator, account and origin, consumes the ticket once and returns `{accountId}`. Map it to the local account and enforce device approval. Return a page or a 303 to a local path. Never forward the POST.

Only a connected operator receives its own top-level `accountId` in `POST /v1/status`. It matches the redeemed account ID, the unpadded base64url SHA-256 digest of the verified Clerk issuer, a NUL byte and the subject in UTF-8. Treat it as an identifier, never as proof of sign-in.

Tickets contain 32 random bytes encoded as unpadded base64url. Connect keeps only their SHA-256 digests and bindings in memory, up to 1,000 outstanding tickets per instance. Tickets expire after 60 seconds and become invalid on operator removal or Connect restart. Choose the host again to get a new ticket.

## Data and removal

Clerk identifies an account at enrollment, when listing or opening hosts and during portal refresh. Connect stores a hash of the issuer and subject, public keys, device names, optional web origins, approval relationships, device credential hashes, revision numbers, encrypted payloads and expiry times. Names and web origins are readable by Connect. The operator and the network can observe connection metadata. The native clients use P-256 ECDH and HKDF-SHA-256 to protect invitations and distribute the AES-256-GCM sidebar key. Only approved readers receive that key. The server sees neither the user's conversations nor the contents of the sidebar.

The original sync format stores a single encrypted snapshot. Format 2 stores a sealed manifest and opaque immutable blocks up to 512 KiB each. Clients stage changes through `/v2/sync/stage` and publish the full reference set through `/v2/sync/commit` against the current revision and key epoch. Readers use `/v2/sync/head` and `/v2/sync/block`. The server limits live data to 32 MiB and 1,024 blocks per account. Including staged and retired blocks, the ceilings are 128 MiB and 4,096 blocks per account and one million blocks per installation. The installation also limits the combined size of blocks, manifests and legacy snapshots to 16 GiB. Allow additional disk space for SQLite metadata and the WAL. Unreferenced data is eligible for cleanup after five minutes. Collection names and contents remain encrypted.

Removing a device invalidates its directory credential and discards undelivered invitations. Removing a sidebar reader rotates the key for future updates. Revocation closes the relay connection, ends direct transport and prevents reconnection even while a host is offline. The host acknowledges the removal when it returns. Older direct invitations and independent sessions require revocation on the granting service. Removal cannot erase copies a device already received.

A manager with sidebar access can create a single-use recovery key. Store it separately. A new device must sign in to the same account and present the key to recover management and sync. Recovery grants no host sessions. Remove lost devices and create a fresh key after recovery. Replacing the key or removing its creator invalidates the previous key. Without a trusted reader or a valid key, Connect cannot recover encrypted data.

Restore a stale backup in isolation. It can reintroduce revoked devices, spent recovery proofs and old usage limits. Reconcile membership, grants, key epochs, recovery and allowances against independent current records before admitting clients. If that evidence is unavailable, keep the restored credentials offline and establish fresh trust.

Code is licensed under MPL-2.0. See [trademarks](TRADEMARK.md) and the [font license](web/OFL.txt).

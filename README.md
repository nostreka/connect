# Nostreka Connect

Connect pairs devices, stores encrypted browser data and connects approved clients to their Seszat hosts and Tet. The host keeps the original conversations and enforces access. Each endpoint makes an outbound connection to Connect. No inbound port or certificate is needed on a paired computer.

## Run one instance

Use Node.js 24.13.1 or later and an application in Clerk. Set `CLERK_PUBLISHABLE_KEY` to the application's publishable key in the server environment. A Clerk secret key is unnecessary. For local work, use a Development application.

```sh
npm ci --ignore-scripts
npm test
npm start
```

Open `http://127.0.0.1:8765` from the same computer. Start enrollment from **Tools → Connected computers** in Nostreka. The default `/` shows the private host picker. Set `CONNECT_AI_DIR` to serve the integrated web client instead.

The service listens on IPv4 loopback by default. A liveness probe can request `GET /healthz`.

- `PORT` defaults to `8765`.
- `CONNECT_BIND` defaults to `127.0.0.1`. Set it to `0.0.0.0` only inside a private container network behind an HTTPS reverse proxy. Publish the proxy alone.
- `CONNECT_ORIGIN` defaults to `http://127.0.0.1` with that port. Set it to the exact browser-facing origin, without a trailing slash. Only loopback can use HTTP.
- `CONNECT_DATA_DIR` defaults to `data` under the working directory. Use a private, persistent directory on local storage. Run a single process per database.
- `CLERK_AUDIENCE` adds an audience check when your Clerk session tokens include one. Connect always verifies the signature, issuer, authorized party, session, subject and lifetime.
- `CONNECT_ALLOWED_ACCOUNT_ID` restricts the whole instance to one existing Clerk account. Use the unpadded base64url SHA-256 digest of the exact issuer, a NUL byte and the subject in UTF-8. An empty or malformed value prevents startup. Omitting it allows any valid account from the configured issuer, so require this variable in your deployment for a restricted instance.
- `CONNECT_STUN` is an optional STUN server you operate or trust, for example `stun:stun.example.org:3478`. Without it, peers can still try reachable local addresses and use the encrypted relay.
- `CONNECT_AI_DIR` is optional. Point it at a compatible, extracted [Nostreka AI](https://github.com/nostreka/nostreka) package containing the web assets, transport and Connect client. The portal serves only its allowlisted assets. Clerk runs in a separate login document on the same origin. Treat all scripts on this origin as trusted.

For multiple computers, use an HTTPS reverse proxy. Preserve the external Host, Origin and Authorization headers, paths and WebSocket upgrade on `/v1/relay`. Keep `Referrer-Policy: strict-origin` on the sign-in pages. Allow 17 MiB request bodies for a 16 MiB encoded encrypted snapshot plus metadata, a timeout above 20 seconds for long polling and long-lived WebSockets. Keep credentials, tickets, account IDs and request and response bodies out of logs. Anyone who can reach the listener can start enrollment. Restrict access, rate-limit requests and review Clerk production settings before exposing an instance.

When upgrading, retain the origin, Clerk issuer and persistent database. Back up the database consistently. Stop the old process before starting the new one. Upgrade each operator, including the Tet service, to support Connect API 2. Existing pairings and web grants stay in place. Old web tabs lose access and must reload. Review existing web grants before upgrading because they now authorize the account across browsers.

## Run the release image

The Linux amd64 image runs as `node` (UID 1000). Each versioned GitHub release includes `connect.tar.gz`, `connect-linux-amd64.oci.tar.gz`, `image.txt` with the full GHCR image reference pinned by digest and `SHA256SUMS`.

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

The clients authenticate to `/v1/relay` with separate credentials and use a shared grant secret to establish fresh, directional AES-GCM keys. Encrypted signaling negotiates an ordered WebRTC data channel. The encrypted WebSocket path carries data when direct communication fails. The relay stays connected for acknowledgements and revocation. A reconnect establishes a fresh session and never resubmits work. The peers can learn one another’s network addresses. Connect sees the device and service relationship, timing and traffic volume.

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

Removing a device invalidates its directory credential and discards undelivered invitations. Removing a sidebar reader rotates the key for future updates. Revocation closes the relay connection, ends direct transport and prevents reconnection even while a host is offline. The host acknowledges the removal when it returns. Older direct invitations and independent sessions require revocation on the granting service. Removal cannot erase copies a device already received.

A manager with sidebar access can create a single-use recovery key. Store it separately. A new device must sign in to the same account and present the key to recover management and sync. Recovery grants no host sessions. Remove lost devices and create a fresh key after recovery. Replacing the key or removing its creator invalidates the previous key. Without a trusted reader or a valid key, Connect cannot recover encrypted data.

Preserve the SQLite database together with its write-ahead log when making a consistent backup. Restoring an old database can restore earlier device membership. Check the trusted devices and each service’s grants before reconnecting clients.

Code is licensed under MPL-2.0. See [trademarks](TRADEMARK.md) and the [font license](web/OFL.txt).

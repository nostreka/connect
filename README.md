# Nostreka Connect

Connect pairs computers, keeps an encrypted copy of their shared sidebar and carries encrypted invitations to Seszat and Tet. It does not proxy agent work. Computers need a direct route to each service, such as private HTTPS over a VPN.

## Run one instance

Use Node.js 24.13.1 or later and an application in Clerk. Set `CLERK_PUBLISHABLE_KEY` to the application's publishable key in the server environment. A Clerk secret key is unnecessary. For local work, use a Development application.

```sh
npm ci --ignore-scripts
npm test
npm start
```

Open `http://127.0.0.1:8765` from the same computer. Sign in at `/` to choose a host. Start computer enrollment separately from **Tools → Connected computers** in Nostreka.

The service listens on IPv4 loopback by default. A liveness probe can request `GET /healthz`.

- `PORT` defaults to `8765`.
- `CONNECT_BIND` defaults to `127.0.0.1`. Set it to `0.0.0.0` only inside a private container network behind an HTTPS reverse proxy. Publish the proxy alone.
- `CONNECT_ORIGIN` defaults to `http://127.0.0.1` with that port. Set it to the exact browser-facing origin, without a trailing slash. Only loopback can use HTTP.
- `CONNECT_DATA_DIR` defaults to `data` under the working directory. Use a private, persistent directory on local storage. Run a single process per database.
- `CLERK_AUDIENCE` adds an audience check when your Clerk session tokens include one. Connect always verifies the signature, issuer, authorized party, session, subject and lifetime.

For multiple computers, use a private HTTPS reverse proxy. Preserve the external Host header, the Origin and Authorization headers and the full path. Keep the picker's `Referrer-Policy: strict-origin` so the host receives the Connect origin on form submission. Allow request bodies up to 5 MiB and a response timeout above 20 seconds for long polling. Keep credentials, tickets, account IDs and request and response bodies out of logs. Restrict access to your network. Enrollment requests are public to anyone who can reach the listener. Before wider distribution, provide rate limits and review Clerk production settings.

## Trust a computer

1. Name the first computer and sign in. Check your account and confirm the request you started. Choose whether to share a sidebar. The first computer manages the account even with sidebar sharing off. To enable it later, choose **Share this sidebar…** on that computer.
2. On the next computer, start another request using the same account. On a trusted computer, compare all four words and five digits with the new computer. Device names can repeat.
3. Choose whether to share the sidebar, a reachable personal host or both. Sharing the sidebar also grants device management. Each service checks its own authorization.
4. To receive a service from a headless machine, enroll the local operator in the Nostreka distribution. Trust its request on the receiving computer, then approve that computer at the service. An operator approved this way can offer services only to the computer that approved it. It cannot manage devices or read the sidebar.

Requests and encrypted deliveries expire in ten minutes. An invitation from a host can expire sooner. An account can have up to 32 devices, including pending requests.

## Open a host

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

Clerk identifies an account at enrollment and when listing or opening hosts. Connect stores a hash of the issuer and subject, public keys, device names, optional web origins, approval relationships, device credential hashes, revision numbers, encrypted payloads and expiry times. Names and web origins are readable by Connect. The operator and the network can observe connection metadata. The native clients use P-256 ECDH and HKDF-SHA-256 to protect invitations and distribute the AES-256-GCM sidebar key. Only approved readers receive that key. The server sees neither the user's conversations nor the contents of the sidebar.

Removing a device invalidates its directory credential and discards undelivered invitations. Removing a sidebar reader rotates the key for future updates. Revoking a service session also requires the granting machine to reconcile its grants. Keep the local operator running on headless services. An offline grant can remain usable until reconciliation. Removal cannot erase copies a device already received.

Keep an enrolled manager available. There is no recovery key or server-side decryption. Preserve the SQLite database together with its write-ahead log when making a consistent backup. Restoring an old database can restore earlier device membership. Check the trusted devices and each service's grants before reconnecting clients.

Code is licensed under MPL-2.0. See [trademarks](TRADEMARK.md) and the [font license](web/OFL.txt).

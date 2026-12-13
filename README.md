# Nostreka Connect

Connect pairs computers, keeps an encrypted copy of their shared sidebar and carries encrypted invitations to Seszat and Tet. It does not proxy agent work. Computers need a direct route to each service, such as private HTTPS over a VPN.

## Run one instance

Use Node.js 24.13.1 or later and an application in Clerk. Set `CLERK_PUBLISHABLE_KEY` to the application's publishable key in the server environment. A Clerk secret key is unnecessary. For local work, use a Development application.

```sh
npm ci --ignore-scripts
npm test
npm start
```

Open `http://127.0.0.1:8765` from the same computer. Start enrollment from **Tools → Connected computers** in Nostreka. Visiting the home page by itself does not enroll a computer.

The service listens on IPv4 loopback. The following variables configure the process.

- `PORT` defaults to `8765`.
- `CONNECT_ORIGIN` defaults to `http://127.0.0.1` with that port. Set it to the exact browser-facing origin, without a trailing slash. Only loopback can use HTTP.
- `CONNECT_DATA_DIR` defaults to `data` under the working directory. Use a private, persistent directory on local storage. Run a single process per database.
- `CLERK_AUDIENCE` adds an audience check when your Clerk session tokens include one. Connect always verifies the signature, issuer, authorized party, session, subject and lifetime.

For multiple computers, use a private HTTPS reverse proxy. Preserve the external Host header, the Origin and Authorization headers and the full path. Allow request bodies up to 5 MiB and a response timeout above 20 seconds for long polling. Keep authorization headers and request bodies out of logs. Restrict access to your network. Enrollment requests are public to anyone who can reach the listener. Before wider distribution, provide rate limits and review Clerk production settings.

## Trust a computer

1. Name the first computer and sign in. Check your account and confirm the request you started. Choose whether to share a sidebar. The first computer manages the account even with sidebar sharing off. To enable it later, choose **Share this sidebar…** on that computer.
2. On the next computer, start another request using the same account. On a trusted computer, compare all four words and five digits with the new computer. Device names can repeat.
3. Choose whether to share the sidebar, a reachable personal host or both. Sharing the sidebar also grants device management. Each service checks its own authorization. Shared hosts require a separate login for each person.
4. To receive a service from a headless machine, enroll the local operator in the Nostreka distribution. Trust its request on the receiving computer, then approve that computer at the service. An operator approved this way can offer services only to the computer that approved it. It cannot manage devices or read the sidebar.

Requests and encrypted deliveries expire in ten minutes. An invitation from a host can expire sooner. An account can have up to 32 devices, including pending requests.

## Data and removal

Clerk identifies an account at enrollment. Connect stores a hash of the issuer and subject, public keys, device names, approval relationships, device credential hashes, revision numbers, encrypted payloads and expiry times. The operator and the network can observe connection metadata. The native clients use P-256 ECDH and HKDF-SHA-256 to protect invitations and distribute the AES-256-GCM sidebar key. Only approved readers receive that key. The server sees neither the user's conversations nor the contents of the sidebar.

Removing a device invalidates its directory credential and discards undelivered invitations. Removing a sidebar reader rotates the key for future updates. Revoking a service session also requires the granting machine to reconcile its grants. Keep the local operator running on headless services. An offline grant can remain usable until reconciliation. Removal cannot erase copies a device already received.

Keep an enrolled manager available. There is no recovery key or server-side decryption. Preserve the SQLite database together with its write-ahead log when making a consistent backup. Restoring an old database can restore earlier device membership. Check the trusted devices and each service's grants before reconnecting clients.

Code is licensed under MPL-2.0. See [trademarks](TRADEMARK.md) and the [font license](web/OFL.txt).

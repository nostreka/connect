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

Open `http://127.0.0.1:8765` from the same computer. Start enrollment from **Tools → Fleet** in Nostreka. Sign in at `/login` to list or block devices. With `CONNECT_AI_DIR` set, `/` opens the trusted web client at `/app/`. Otherwise `/` opens device management.

The service listens on IPv4 loopback by default. A liveness probe can request `GET /healthz`.

- `PORT` defaults to `8765`.
- `CONNECT_BIND` defaults to `127.0.0.1`. Set it to `0.0.0.0` only inside a private container network behind an HTTPS reverse proxy. Publish the proxy alone.
- `CONNECT_ORIGIN` defaults to `http://127.0.0.1` with that port. Set it to the exact browser-facing origin, without a trailing slash. Only loopback can use HTTP.
- `CONNECT_DATA_DIR` defaults to `data` under the working directory. Use a private, persistent directory on local storage. Run a single process per database.
- `CLERK_AUDIENCE` adds an audience check when your Clerk session tokens include one. Connect always verifies the signature, issuer, authorized party, session, subject and lifetime.
- `CONNECT_ALLOWED_ACCOUNT_ID` restricts the whole instance to one existing Clerk account. Use the unpadded base64url SHA-256 digest of the exact issuer, a NUL byte and the subject in UTF-8. An empty or malformed value prevents startup. Omitting it allows any valid account from the configured issuer, so require this variable in your deployment for a restricted instance.
- `CONNECT_PROXY_IP` names a single trusted immediate reverse proxy by IP. Have it **overwrite** `X-Real-IP` with the actual client IP. Connect rejects missing or malformed values from that proxy and ignores client-supplied forwarding headers from all other sources. Without this setting all requests from a proxy share its source limits.
- `CONNECT_TIERS_FILE` is an optional path to a JSON file (at most 1 MiB) defining named per-account limit tiers (`tiers`) and static account-to-tier overrides (`accounts`, keyed by the same account ID digest as `CONNECT_ALLOWED_ACCOUNT_ID`). See [Account tiers](#account-tiers).
- `CONNECT_STUN_PORT` turns on the built-in STUN service on this UDP port, usually `3478`. It tells a device its public address, so computers behind a router can connect directly. It stores nothing and carries no conversation traffic. It listens on `CONNECT_BIND`. Publish the port without a proxy that hides the sender's address.
- `CONNECT_STUN` is the STUN address clients use, for example `stun:stun.example.org:3478`. With `CONNECT_STUN_PORT` it defaults to the host name in `CONNECT_ORIGIN`. Set it when the port is published at another address. In Docker without IPv6, use the server's IPv4 address, because requests over IPv6 arrive from Docker's own proxy. Set it alone to use another server you operate or trust. Without either, peers can still try reachable local addresses and use the encrypted relay. Each account can turn STUN off for all its devices under **Fleet** in the Nostreka browser.
- `CONNECT_APNS_KEY_FILE`, `CONNECT_APNS_KEY_ID` and `CONNECT_APNS_TEAM_ID` turn on [phone notifications](#notify-a-phone). Set all three or none.
- `CONNECT_LINKS_DOMAIN` turns on [links to a local web server](#links-to-a-local-web-server) under this domain, for example `link.example.org`. It takes effect for accounts whose tier sets `webLinks`.
- `CONNECT_AI_DIR` is optional. Point it at a compatible, extracted [Nostreka AI](https://github.com/nostreka/nostreka) package containing the web assets, transport and Connect client. Connect reads a fixed set of assets from that directory at startup. The browser runs Clerk on the management and sign-in pages. The separate `/app/` document runs scripts from the static package. Scripts on this origin can use saved browser credentials. Anyone who can replace the web client can read secrets entered there. Protect the package, server and origin accordingly.

For multiple computers, use an HTTPS reverse proxy. Preserve the external Host, Origin and Authorization headers, paths and WebSocket upgrades on `/v1/relay`, `/v2/control`, `/v2/relay` and `/v2/links`. `/v2/links/visit` upgrades to `nostreka-link`, so let the proxy pass other protocols too. Forward the complete `/v2/` prefix, including binary HTTPS requests. Keep `Referrer-Policy: strict-origin` on the sign-in pages. Allow 17 MiB request bodies for a 16 MiB encoded encrypted snapshot plus metadata, at least 30 seconds for long polling and more than 60 seconds of idle time on WebSockets. Allow enough open files for both client and upstream sockets at the proxy. The server caps upgraded sockets at 16,384, including up to 1,024 legacy sockets. Keep credentials, tickets, account IDs and request and response bodies out of logs. Anyone who can reach the listener can start enrollment. Restrict access, rate-limit requests and review Clerk production settings before exposing an instance.

The public service at `https://ai.nos.re` links to its terms and privacy notice on the sign-in and pairing pages. By creating an account, users confirm they are at least 18 and accept the terms. Other installations provide their own service information. Connect serves its licenses and a link to the matching sources at `/NOTICES.txt`.

## Host links

`POST /v1/status` advertises `peer: 1`. A manager can grant `service: "peer"` between two distinct, approved operators of the same account that both offer `host`. The usual route names the caller as `device` and the receiver as `host`. The reverse direction needs its own grant. Existing host registrations stay valid.

Both operators include `peer: 1` alongside `services: ["host", …]` in their native `/v2/control` hello. A caller opening a peer route to an online host without that capability receives `upgrade_required`. Web and legacy transports cannot use these routes. The host checks the encrypted grant and the local owner before serving a link.

## Links to a local web server

An approved computer can publish a local web server at `https://<label>.<CONNECT_LINKS_DOMAIN>` for anyone who has the address. The 26-character label is the only secret. **Connect can read this traffic**, unlike everything else it relays. It keeps the links in memory only and never logs them.

Set `CONNECT_LINKS_DOMAIN` and give the accounts that may publish a tier with `webLinks`, the number of links one computer can have at once (0 by default, at most 64). Whoever may publish puts pages on your domain, so keep it off for accounts you don't know. Use a domain that shares no parent with a service that relies on cookies, because these pages can set cookies for the parent domain. Point a wildcard DNS record at the proxy and serve it with one wildcard certificate. A certificate for each name would put the labels in public certificate logs. Keep request hosts out of the proxy's logs.

The computer takes a ticket from `POST /v2/attach` and sends `{"wire":2,"ticket","links":[{"label","expires"}]}` as the first message on `/v2/links`. Connect answers `{"type":"ready","host"}`. Every later `{"links":[…]}` replaces the list. A link ends with all its connections when it leaves the list, reaches `expires` or its computer disconnects. Connect checks the computer's approval and tier every 15 seconds. It asks for an upstream connection with `{"type":"visit","label","ticket"}`. The computer answers with `GET /v2/links/visit`, `Authorization: Bearer <ticket>` and `Upgrade: nostreka-link`. After `101` that connection carries plain HTTP/1.1 requests to the computer. Traffic counts toward the account's relay limits.

## Questions between Tet homes

Each owner uses Fleet on a trusted device to approve the other home’s full public ID. `POST /v1/person` stores one consent from the manager that verified the local Tet operator. An account can keep up to its device limit in consents, all for its one home. A single consent stays private to its account. Only reciprocal consents between different accounts expose the peer’s public key to the homes. A restricted installation does not accept these grants.

Each manager seals its relay credential and the chosen peer identity to its own home. The homes verify their pinned managers and peer keys and encrypt questions and answers end to end. Connect sees identifiers, public keys, timing and traffic sizes. It cannot verify the content of encrypted frames. The receiving Tet accepts only the person protocol. There is no cross-account service route, device enrollment, directory listing or history endpoint.

`/v1/relay` pairs the two independent proofs under `person/<left consent>/<right consent>` in ascending home ID order. Existing relay limits and accounting apply to the first home’s account. Either manager can call `POST /v1/revoke` with `service` set to `person` and its local consent ID. Withdrawal, blocking or removing an endpoint or its issuer drops both consents and closes the relay before commit. Restoring access requires both owners to approve again.

A manager reads its account’s consents in `people` from `POST /v1/status`. The row a manager issued also carries its own sealed `box`, so an unlocked owner can recognize the contact by its private name. `other` is `null` until the other owner consents.

## Links for people without an account

An operator can serve a file or an upload folder to anyone who has its link. Its `ready` message on `/v2/control` carries `links: 1` when the server supports this. The operator then sends `{type: "links", links: [{id, auth, expires}]}` with up to 256 entries. `id` is a random 43-character ID, `auth` is the digest of the token in the link and `expires` is in Unix milliseconds. Each list replaces the previous one. Connect keeps it in memory for as long as that control socket is open and stores nothing. The operator owns the deadlines and withdrawals, and announces its list again after reconnecting.

A guest opens `/v2/control` with `{wire: 2, link: <token>}` instead of a ticket. The optional `resumes` and `relay` fields work as for other recipients. The guest can then open one route, the `id` of that link with the same token, to the operator that announced it. Both ends use `share` as the service and derive the channel keys from a secret that Connect never receives. A guest cannot list devices, subscribe to hints or reach any other route. Its `ready` message says nothing about the account except the STUN address, when the account allows direct connections. A guest connected directly can learn the operator's network address, and the operator the guest's.

A link that is missing from the next list, has expired or has lost its operator closes its guests with `4003`. An unknown token gets the same code, so a guest cannot tell these cases apart. Up to 32 guests per account can be connected at once. They have their own limits for opening channels, signaling and tickets, and can use at most half of the account's daily relay allowance.

The page for guests is served at `/link` when the web package contains it. Keep the secret in the URL fragment, which browsers do not send to the server.

## Upgrade from 0.2.2

Keep the existing origin, issuer and data directory. Update the host and Tet operators before enabling the matching API 5 website. Connect adds an expiry field for temporary editing permissions. Fleet vaults, paired devices, existing grants and encrypted sync data remain in place.

## Upgrade from 0.2.1 or earlier

1. Preserve the canonical origin, Clerk issuer and account restriction. Existing clients use the origin bytes in key derivation. An instance records its original origin and a random installation ID.
2. Drain traffic, stop the old writer and take a consistent private backup including committed WAL data. Old backups can contain readable device labels and host addresses. Stop old host sessions, including direct connections. Keep sleeping hosts offline until they enforce the new authorization.
3. Start the new server on the same directory. Before serving, it transactionally revokes **all existing service routes**, removes Web devices and pending enrollments, and drops stored device names, web origins, direct invitations, recovery keys and proofs. This also invalidates pending format 2 recovery attempts. It keeps native credentials, managers, encrypted sidebar snapshots, manifests, blocks, reader key envelopes, revisions and epochs. Operators receive pending revocations and retire them. Restarting preserves newly issued grants. Never run the old server on the upgraded database.
4. Use a retained manager to initialize the encrypted vault. Complete owner-key enrollment on each trusted host outside Fleet. Grant each recipient and service explicitly. Clients can check `fleet: 1` on `/config` and every `/v1/status` response before continuing. Sign-in alone cannot replace a manager, create a vault for an existing account or restore an old service grant.
5. Sync converts separately for each account when all enrolled managers and readers have declared format 2, including devices that are now offline. A manager with sidebar access verifies the current state and publishes one new revision. Concurrent changes reject the conversion with `409`. Once converted, obsolete readers and writers receive `426` for incompatible sync operations. Their unrelated host access stays available. **Do not start a legacy server on a converted database.**

## Limits for a public installation

A `status` answer carries `directory`, a token for its `devices`, `routes`, `contactOnly` and `people` and for the options that selected them. Send it back with the next `status`. If none of it changed, Connect leaves these fields out and adds `unchanged: 1`. `lastUsed` alone does not count as a change, so leave the token out to read it. A sidebar edit changes the `version` of its readers only. Operators, web tabs and phones keep sleeping.

The server accepts up to 1 KiB of JSON for `read`, `status`, `updates`, `fleet` and `block`. A new long poll gets `429` if its account already has 256 subscriptions across control sockets and long polls. The installation accepts up to 16,384 sleeping polls.

The following settings are integer MiB per UTC day. Set a limit to zero to disable that traffic. The first exhausted account or server limit applies. These are engineering defaults for a self-hosted instance, not a billing plan.

| Environment variable | Default MiB | Charged traffic |
| --- | ---: | --- |
| `CONNECT_RELAY_MIB` | 1024 | Relay per account, both directions combined |
| `CONNECT_RELAY_TOTAL_MIB` | 102400 | Relay across the installation |
| `CONNECT_SYNC_MIB` | 512 | Encrypted sync downloads per account |
| `CONNECT_SYNC_TOTAL_MIB` | 51200 | Encrypted sync downloads across the installation |

Connect reserves relay bytes in SQLite in chunks up to 256 KiB and returns unused credit when an idle account is released or on a clean shutdown. An abrupt stop may overcount the last reservation. Downloads are charged by payload size. Retransmissions count again. Direct WebRTC traffic, static assets, signaling, TLS and proxy overhead are outside these counters. Compare them with actual network usage. Source and request limits still apply. Reserve disk space for WAL, staging and backups.

Downloads of public assets larger than 8 KiB share a 32 MiB/s limit with a 64 MiB burst, measured after content encoding. The relay paces traffic at 4 MiB/s per account and 64 MiB/s in total, with an initial burst. A frame including its header fits in 64 KiB. Queue limits are 256 KiB per channel direction, 1 MiB per data socket and 64 MiB globally. Control sockets have their own 128 KiB queue. A `relay_limited` event carries the next UTC reset time. Direct setup, sign-out and access changes remain available. A sync limit returns `429`. Overload returns `503`. Retry with backoff and keep local changes.

### Account tiers

Set `CONNECT_TIERS_FILE` to override per-account limits by tier while keeping installation-wide ceilings (`CONNECT_RELAY_TOTAL_MIB`, `CONNECT_SYNC_TOTAL_MIB`, the 64 MiB/s global relay rate, global memory/socket pools and the 16 GiB / 1M block sync ceiling) in place.

```json
{
  "tiers": {
    "owner": {
      "relayMib": 51200,
      "syncMib": 10240,
      "relayRateMib": 32,
      "relayBurstMib": 32,
      "devices": 256,
      "guidanceRoutes": 1024,
      "syncLiveMib": 128,
      "syncLiveBlocks": 4096,
      "syncTotalMib": 512,
      "syncTotalBlocks": 16384,
      "controlClients": 512,
      "channels": 2048,
      "channelsPerDevice": 512,
      "legacyPairs": 1024,
      "subscriptions": 1024,
      "tickets": 512,
      "requestsPerSec": 512,
      "requestsBurst": 1024,
      "opensPerSec": 128,
      "opensBurst": 512,
      "signalsKibPerSec": 1024,
      "signalsBurstKib": 4096,
      "webLinks": 16
    }
  },
  "accounts": {
    "<account-id>": "owner"
  }
}
```

Any omitted field in a named tier inherits from `default` (built-in defaults overlaid by `tiers.default`, then by explicit `CONNECT_RELAY_MIB` / `CONNECT_SYNC_MIB`). When resolving an account's tier, static assignments in `accounts` take precedence over rows in the SQLite `account_tiers` table; unknown stored tier names fall back to `default`. Offline account erasure removes the account's `account_tiers` row, and `test/recovery.mjs` preserves `account_tiers` with the rest of the control state.

## Image sources and notices

For builds made with this recipe, keep the source files alongside the OCI archive. For a published registry image, match its digest in `image.txt` on the [release page](https://github.com/nostreka/connect/releases). Use the files from that same release. When distributing a local build, supply its own bundles. Preserve the sources for older images when publishing a new version.

`/app/THIRD_PARTY_NOTICES` includes the license texts from the active Rust dependency graph. Build-only dependencies are marked separately. The Rust distribution supplies `COPYRIGHT-library.html` and `licenses/`. The matching `rust-sources.tar.gz` contains these files, the compiler's library sources in `rust-src.tar.xz`, and a Cargo vendor directory with the full lockfile closure, including other targets. The application and build scripts are in `connect.tar.gz`. With the image's Rust toolchain and a C compiler, rebuild from the two archives offline.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf connect.tar.gz
tar -xzf rust-sources.tar.gz -C connect
cd connect && cargo build --frozen --release
```

`system-packages.tsv` lists the Debian binary package, version, architecture, source package and source version for the runtime image. The same file is in `/usr/share/doc/nostreka-connect/`. See `/usr/share/doc/*/copyright` for license terms. The compiler image is a separate build input. To inspect the exact distribution sources, including patches and packaging rules, extract `system-sources.tar`, run `sha256sum -c SHA256SUMS` inside `sources/` and use `dpkg-source -x` with the matching `.dsc`. In an appropriate Debian build environment with the declared build dependencies, run `dpkg-buildpackage -b -us -uc` inside the extracted source tree. You can rebuild the container with a compatible base or use a derived image to replace the shared libraries.

To generate the bundles locally on Linux amd64, run `docker build -t connect:test .` followed by `bash .github/release-sources.sh connect:test target/sources`. The script uses isolated APT indexes and downloads sources without installing packages. When updating the Debian base, check the matching signed snapshot in `.github/system-sources.sh`.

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

The image includes management and sign-in pages. For `/app/`, verify the Linux host archive from a compatible [Nostreka release](https://github.com/nostreka/nostreka/releases), then extract it separately. Add these options before the image name, using the absolute path to the extracted `nostreka-ai` directory.

```sh
--env CONNECT_AI_DIR=/opt/nostreka-ai \
--mount type=bind,src=/srv/nostreka-ai,dst=/opt/nostreka-ai,readonly
```

Keep the archive’s directory and file permissions (0755 and 0644 for web assets). Connect checks the `connect-api` marker in `web/page/index.html` for version `5` at startup. It serves `client/NOTICES` at `/app/NOTICES.txt` and selected files from `web/page`, `client/view`, `shared` and `overlay`. It does not execute the host package. Never mount a live home directory or expose a Seszat endpoint.

## Manage devices and unlock

- Sign in at `/login` to see full device IDs and their connection and block state. With a Clerk session bearer and the exact Connect `Origin`, send `{}` to `POST /v1/fleet` for `{devices: [{id, blocked, online}]}`. Online means an active control or legacy relay socket. Send `{id}` to `POST /v1/block` to record a block request and deny Connect access. The directory cannot confirm host-side enforcement. Each host has to receive and persist the block. Blocking the last manager can lock you out. An unlocked Fleet can open `/login#block=<id>.<id>` to preselect devices. The page asks for confirmation, sends one request per ID and never receives private names. A manager kept only in the vault is not a computer, so this list omits it and `/v1/block` returns `404` for it.
- Start enrollment in the client. A device registers its public key with `POST /v1/link`. Omit `name` or send at least eight characters of its exact fingerprint prefix. Connect derives IDs and display prefixes. Use the full fingerprint for every action. `/sign-in#<id>` confirms the request through `POST /v1/identify`. For terminal setup, compare the full ID at `/sign-in?manage#<id>` with your private terminal.
- For web access, start at `/app/`. The app seals the pending device credential in IndexedDB and stores its public ID in tab session storage. Only `/login?app` uses that tab's pending ID for automatic identification and return to `/app/`. Unlock Fleet locally. **Remember** lets tabs of this browser profile reuse the encrypted receiver credential. **Don't remember** keeps access in the current tab across reloads, until the tab or browser closes. Keep the passphrase, vault key, manager credentials and sidebar keys out of both profiles. If site data is lost or logout cannot reach Connect, use an unlocked manager to remove the old pairing.
- The first device starts a new account with `POST /v1/start`. Existing accounts keep their ownership even if every manager is blocked. Set a passphrase locally in a trusted client. **There is no recovery code.** Only a phone that holds the [owner’s key behind its biometrics](#a-phone-that-holds-the-owners-key) can set a new passphrase without the current one. Keep access to an approved manager and a sidebar reader.
- A manager can hand its computer over to a new key so that its own credential stays only in the encrypted vault. Link the new key with `POST /v1/link`, then send `{id, routes}` as the manager to `POST /v1/adopt`. In one transaction this attaches the pending device to the account without another sign-in, approves it as an installed client with those routes and marks the caller. `routes` can be empty. If the answer gets lost, check `/v1/status` with the new credential. Its row in `/v1/status` then has `vaulted: true` and it no longer counts toward the device limit. It keeps its management rights.
- With the device bearer after identification, `POST /v1/vault` with `{}` returns `{box: string | null}` for that account, including while approval is pending. Operators get `403`, because agents run there and a copy would let them guess the passphrase offline. A connected manager can create the vault by sending `{box}` once. The box is opaque unpadded base64url, at most 64 KiB encoded. Creation returns `204`. To extend the host list, the unlocked client authenticates the vault, verifies the new host locally and encrypts the full list again. A manager sends `{box, previous}` with the unpadded base64url SHA-256 digest of the previous encoded box. A stale digest or a second create returns `409`. The client must unlock the current vault before retrying.
- The first 32 bytes of the decoded box are the salt of the passphrase. To change the passphrase, a manager picks a new random salt and sends `{box, previous, rekey: true}`, with `generation` when needed. An unchanged salt returns `400`. From the first change on, `/v1/vault` without `rekey` and every `/v1/browser` accept only the current salt and return `409` for another one. Otherwise a client that opened Fleet before the change could overwrite the vault under the old key, and no passphrase would open it. A server without this check rejects `rekey` with `400`. After the first change, do not go back to such a version.
- A manager grants management, sidebar sharing and services separately. Only a manager with the sidebar key can add a reader. An installed browser can also receive this key later from its original approver. When `status.syncAvailable` is true, the approver can submit `approve` with the device ID, key envelope and updated encrypted snapshot at the current revision and epoch. This preserves existing roles and routes. The receiving browser confirms the merge locally. Enrollment requests expire in ten minutes. An account can have up to 32 devices, including pending and blocked entries.

### A phone that holds the owner’s key

A phone can keep the vault keys behind its biometrics. Connect never receives them. It knows only that the phone has them:

- After saving the keys the phone sends `{biometry: "face-id" | "biometric", salt}` to `POST /v1/phonekey`, with the salt of the vault they open. Another salt returns `409`. `{enabled: false}` withdraws it. Its row in `/v1/status` then has `phoneKey` until the passphrase changes or the phone is blocked.
- To admit a device whose code it scanned, the phone sends `approve` as the manager with `fleetBox`, an envelope of up to 64 KiB sealed for that device, and `actorId`, its own device ID. The new device reads `fleetBox: {box, sender}` from its status and clears it with `POST /v1/fleetbox` and `{}`. The code carries a random nonce that Connect never sees and that the envelope is bound to.
- `actorId` is also accepted beside `rekey: true` on `/v1/vault`. It must name an approved device of the account.

`fleetEvents` in the status lists `device-added` and `passphrase-changed` from the last 30 days, at most 20 per account. A device does not see what it did itself or what happened before it joined. A passphrase change is listed only with an `actorId`, because a computer asks for the current passphrase first.

### A new Fleet on the same sign-in account

Someone who lost the passphrase and every phone key can start over. Check that `POST /v1/status` advertises `newFleet: 1`. Each Fleet has its own row in `accounts`, so devices, vault, sync and consents stay apart. The `fleets` table names the sign-in account and which Fleet is current. Accounts that never replaced a Fleet have no row there. Tiers and daily allowances count once per sign-in account. A single-account installation admits every Fleet of that account. After the first new Fleet, do not go back to a version without this table.

- A pending device that has signed in sends `{fresh: true}` to `POST /v1/start`. It becomes the owner of an empty Fleet. New sign-ins join the current Fleet. The old one keeps its devices, grants and vault.
- Devices of a replaced Fleet get `replacement: {at, restored}` in their status, also operators. Clients and pending devices get `oldFleets: [{id, until}]`, the Fleets they can restore.
- `POST /v1/adopt` also accepts `session: true`, so a phone or a web tab can leave the owner's key in the vault. A vaulted owner of a replaced Fleet cannot adopt.
- For 30 days `POST /v1/vault` with `{fleet}` returns the vault of a replaced Fleet to any non-operator device of the same sign-in account. `POST /v1/restore` with `{fleet, publicKey, signature}` makes it current again. The old owner signs `["nostreka/fleet-restore/1", instance, fleet, device]` as JSON with ECDSA P-256 and SHA-256, where `device` is the caller. Restoring ends all pending sign-ins, leaves moved computers where they are and cannot be undone by any Fleet started later. Fleets older than the restored one can still be restored. After 30 days nothing is deleted, but the Fleet can no longer be restored.
- Starting more Fleets never removes one that has had a computer. Of the replaced Fleets that never had one, the eight newest stay.

A computer changes its Fleet through `POST /v1/move`. Connect keeps each exchange in memory for ten minutes and only passes its messages, up to 32 KiB each.

1. An approved device of a replaced Fleet sends `{op: "open", request}` and gets an `id`. The owner of the current Fleet reads `{op: "list"}` and sends `{op: "answer", id, answer}`. The device polls `{op: "get", id}` and sends `{op: "confirm", id, confirm}`.
2. Every operator that moves sends `{op: "agree", id, owner}` with its own credential.
3. The named owner sends `{op: "finish", id, devices, result}`. In one transaction Connect attaches those operators to the new Fleet and withdraws every grant from and to them. Either side can send `{op: "end", id}`.

The clients run CPace on P-256 over these messages, so a six-digit code authenticates both sides and Connect gets one guess per attempt. They bind the exchange to the owner key and to the full IDs of the computer. Connect cannot check that. It guarantees only that both credentials agreed.

`POST /v1/fleet` lists the devices of all Fleets of the sign-in account with `kind` (`host`, `storage`, `browser-host`, `browser` or `session`), `lastUsed` and `old: true` for a replaced Fleet. A pending device that has signed in gets the same rows as `blockDevices` when it sends `summary: 1` with `POST /v1/status`. Blocking still takes the sign-in itself. `POST /v1/signoutothers` with a Clerk session bearer and `{}` ends the pending devices and sessions that other sign-ins of the account started. `/login#password` calls it after a password change and revokes the other Clerk sessions.

## Coordinate host updates

Connect grants one update slot per account. The slot has no timeout. The host verifies and installs its release locally. Use the device bearer and `Content-Type: application/json` for both endpoints. Build numbers are integers from 0 to 9007199254740991, shared across platforms.

An approved operator can report its running build with `POST /v1/status` and `{"build":41}` alongside its usual status fields. Sending `{}` leaves the last report in place. A connected operator or manager receives `200` with an `updates` field in the usual status response. For example, an ordinary operator sees `"updates":{"busy":true,"failedBuilds":[40]}`. Managers and operators offering `tet` also see `"holder":{"id":"<device ID>","build":42,"online":true}`, `"failures":[{"build":40,"device":"<device ID>"}]` and `"builds":{"<device ID>":41}` inside `updates`. The holder is `null` when the slot is free, and `online` reflects whether that device currently holds an open connection in the directory. Each `failures` entry carries the reporting device ID (or `null` for records stored before reporters were kept). Once any approved operator on the account reports a build newer than a failed one, Connect forgets that failure: the release feed has moved past it, so no host can take it again. The map includes every approved, unblocked operator on the account, with `null` until its first report. Other devices receive no `updates` field.

An installed client without management rights can send `{"overview":true}` with `POST /v1/status` to read the whole account: every device and route, and the same `updates` as a manager. It receives sealed envelopes only for its own routes, and the request grants no authority. Operators, web and mobile sessions and temporary recipients keep their narrower view.

Only approved operators can send `POST /v1/updates`. Each successful request returns `204` without a body.

- `{"op":"take","build":42}` reserves the slot for the caller and target build. Retrying the same pair succeeds. Another holder, a different target while busy, or a previously failed build returns `409`.
- `{"op":"release","holder":"<device ID>","build":42}` frees the slot after confirmation.
- `{"op":"fail","holder":"<device ID>","build":42}` records the failed build for the account and frees the slot in one transaction.

Use the caller’s full device ID for `holder`. A release or failure with no matching reservation returns `409` and changes nothing, including on retries after a lost response. Blocking or removing the holder frees the slot. Slot changes and new build reports wake status polls. Use `{"wait":true,"version":"<last version>"}` to wait up to 20 seconds (`204` on timeout). If `updates` is missing, a paired host must wait for slot support before updating.

Malformed build or slot requests return `400`, invalid or blocked credentials `401`, and forbidden reports, slot actions or another device’s ID `403`. Both endpoints limit request bodies to 1 KiB (`413`).

## Connect to a service

A manager grants one device access to a specific host, Tet home, host’s tools or storage host. Use `POST /v1/approve` with `trustOperator: true` to approve a pending operator. Include `routes` when approving a device or send a single route to `POST /v1/grant` for an enrolled recipient. Both endpoints reject embedded `grant` invitations. Each endpoint of the route receives a separately encrypted envelope. A tools grant lets the selected Tet home submit work and manage its own jobs on that computer. It does not open a general SDK connection. A new `host` grant for the same device replaces the current one and closes its channels. Other duplicate grants, and any grant whose withdrawal the host has not yet retired, return `409`. A storage grant lets clients, the Tet home and paired operator hosts connect directly 1-hop to a storage host without granting coding execution (`host`/`tools`).

A `guidance` route terminates on the Tet operator but has a separate route ID, keys and revocation. A contact, conversation or tools grant cannot open it. Its two encrypted envelopes carry the private scope, including the Space, target instance and selected entries when applicable. Multiple grants per pair can coexist. Each envelope is limited to 8192 encoded bytes, with up to 128 guidance routes per account.

A `manage` route terminates on an operator offering `host` or `tet` and has its own ID, keys and revocation. Only the manager that approved the operator can grant it. Desktop grants work as before for that manager, another manager or an installed non-operator approved by the issuer. Web control sockets cannot use desktop grants. Legacy temporary approvals and `/v1/relay` cannot use either kind of management grant.

After a dedicated Tet joins an agent, its approved `tet`-only operator can send `{}` to `POST /v1/contactonly`. This permanently disables management on its own pairing and closes open management channels. The agent keeps its independent grants. Connected status responses list visible contact-only operator IDs in `contactOnly`. Send `contactOnly: 1` in the status request to omit their inactive management pins. Older sessions still receive their pinned envelopes as offline so they can resume. Connect refuses every management channel on these contacts, including grants submitted by older clients.

For [web and mobile sessions](#web-and-mobile-sessions), check that `POST /v1/status` advertises `sessionManage: 1`. After the owner enters the Fleet passphrase on this client, the manager can issue a separate `manage` route with `sessionManage: 1` in the route object, during approval or via `/v1/grant`. The recipient must be a live session approved by that manager on the same account. Resuming a saved session adds no grants.

Send `sessionManage: 1` in the status request to receive those rows, including pending withdrawals. Older parsers continue to receive their existing routes. Both endpoints also send `sessionManage: 1` in the v2 control hello. A web tab includes `web: true`. An online endpoint missing support causes `upgrade_required` on open. The capability only negotiates protocol support. The endpoints must authenticate the versioned session envelopes, including the recipient and web flag, against their pinned owner. The host checks its local environment owner and enforces recent passphrase entry for provider sign-ins.

Each v2 endpoint exchanges its credential at `POST /v2/attach` for a 30-second single-use ticket. The first message on `/v2/control` presents that ticket. A directory notification triggers a refresh. Previously verified channels stay usable within their current lease while the operator checks the new snapshot. A withdrawal closes the affected channels immediately. The client fetches the latest authorized state on a new connection or a change. Subscribed operators can signal a change without sending a title, message or search query to Connect.

A remembered browser sends `{ ticket, wire: 2, services: [], web: true }` to `/v2/control`. Concurrent sockets are available only to a permanent recipient without operator, manager or sidebar access. Each tab gets its own encrypted channel on the grant. The operator requires the web flag in the authenticated grant before accepting parallel channels. Other connections retain replacement semantics. Per device the limits are 16 control sockets and 96 channels. Revoking a route closes it in all tabs.

A recipient that sends `resumes: 1` in its hello survives a lost connection. Its `ready` message carries a `resume` secret, valid while the server process runs, and `resumeMs`, the 180 seconds Connect keeps the endpoint after its socket is gone. During that time the host's lease requests still succeed for its channels, and a withdrawal, block or expiry ends them as usual. A new `/v2/control` socket that opens with `{ wire: 2, resume }` takes the endpoint over, even while the old socket still looks open. Its `ready` lists the surviving `channels`. A new `/v2/relay` socket can present the same secret instead of a ticket and may arrive first. Connect refuses an unknown secret with close code `4003`, and the recipient then attaches again with a ticket. Close code `4001` on the old socket means the recipient is moving. Any other close from the client ends its channels at once. Only channels whose host also sent `resumes: 1` are kept, which both ends see as `resumes: true` in `connected`. With `relay: 1` in the hello, `ready` also includes a `relayTicket`, which saves the round trip of asking for one.

Opening a route requires a proof from each side. The endpoints bind both nonces, roles, service, version, route and channel to fresh directional AES-GCM keys. Encrypted signaling negotiates an ordered WebRTC data channel. An optional `/v2/relay` socket uses a separate ticket and multiplexes ciphertext for active channels. Files and interactive traffic have separate acknowledgement windows. A path change retransmits unacknowledged ciphertext under the same channel keys. A fresh channel cannot replay an application command. If the response to a send is lost, check its outcome at the original host.

A revocation cancels the affected channels. A disconnected operator stops dispatching immediately. During a silent control partition, a 15-second lease limits stale access even when WebRTC still works. Operators request renewals every five seconds only while channels are active. Legacy connections keep their original socket lifetime and heartbeat rules. Direct peers may learn each other's network addresses. Connect sees timing, sizes and the service relationship.

### Browser service

`POST /v1/status` advertises `browser: {version: 1, generation: 0}` before the first Browser transaction. The generation belongs to the account. Pair an operator offering only `["browser"]` with `trustOperator: true`. Browser uses v2 control, subscriptions and channels. The v1 relay cannot use this service. A web socket marked `web: true` can use only a [session's own Browser route](#browser-access-for-sessions).

The manager that approved the Browser operator can grant access within its account. An executor must be an operator approved by that manager and offering `host`. An owner must be an installed client, either a manager or a permanent non-operator approved by that manager. Temporary approvals are ineligible. An older web credential can lack a session marker, so the manager must explicitly attest the installed client by full device ID. Both peers must authenticate the route, peer IDs, generation, scope (`owner` or `executor`) and placement (`open` or `existing-only`) in the sealed envelopes. Connect cannot inspect these choices.

Send a manager-authenticated `POST /v1/browser` of up to 2 MiB with these fields.

- `previous` is the same ciphertext digest used by `/v1/vault`. The vault must already exist. Include `box` to replace it, or omit it to reconcile the current choice.
- `generation` is the value just read from `status.browser`. A stale digest or generation returns `409`. Read both again before retrying.
- `grants` is an array of routes with exactly `id`, `host`, `device`, `service` set to `browser`, `hostAuth`, `deviceAuth`, `hostBox` and `deviceBox`. Seal each box for the next generation. Each encoded box is 80–2048 bytes. To change placement without closing channels, reseal both boxes and keep the route ID, peers and auth digests. Managers receive both boxes on active Browser rows in status. Each endpoint receives its own `box`. The route's `generation` records its last assignment.
- `withdraw` is an array of active `{host, device}` pairs. Withdrawal closes channels and clears proofs and boxes. The operator acknowledges each pending ID via `/v1/retire`. A fresh ID and proofs can replace a withdrawn route in the same transaction. The account's device limit squared bounds active and pending Browser routes together.

Send empty arrays for unchanged lists. Success returns `200` with `{generation}` incremented once, even when the ciphertext stays the same. Blocking or removing a device with active Browser access also advances the generation. Generic `approve`, `grant` and `revoke` cannot change Browser routes. After the first transaction, ordinary vault replacements must include the current `generation` alongside `previous` and `box`. These writes preserve the generation. Older clients can still read the vault and use their other services. They cannot pair a new phone or web session with the Fleet passphrase, because that writes the vault. Update those clients before the first Browser transaction. After it, do not go back to a version before 0.2.13: that version may not start while a withdrawn Browser route waits for its operator.

### Browser access for sessions

Check that `POST /v1/status` advertises `browserSessions: 1`. A manager can then name one of its own live web or mobile sessions as the `device` of a grant in `POST /v1/browser`. The route has the same eight fields. Connect checks that the session is live and that this manager approved it. It cannot tell a web session from a phone. The manager seals that kind into both boxes, and Browser and the client must check it.

Connect returns these rows, including pending withdrawals, only to status requests with `browserSessions: 1`. A client that doesn't know them would reject its whole directory, and an older manager would withdraw them. Both endpoints also send `browserSessions: 1` in the v2 control hello, otherwise an open is refused with `upgrade_required`. A remembered web session opens its route from several tabs at once. Browser must require the web flag in the authenticated grant before accepting parallel channels.

After the first such grant, do not go back to a version before 0.2.17. It would return these rows to every client. Withdraw them first.

## Web and mobile sessions

For both remembered and tab-only access, the approving manager sends `POST /v1/approve` with `{id, session: true, routes}`. Initial routes may cover `host`, `tet`, `storage` and [session management](#connect-to-a-service), or be empty. Omit `temporary` and give these grants no fixed deadline. Installed clients and operators omit `session`. A session cannot become a manager, operator or sidebar reader. Only the approving request sets the marker. In `/v1/status`, session devices have `session: true` and `lastUsed` in Unix milliseconds. Installed browsers have `lastUsed` without `session`. It is the last hour in which the browser asked for `/v1/status` or kept its control socket open, and nothing expires because of it. It is absent until the first such contact and for operators. The signed-in `/v1/fleet` list stays unchanged.

Connect starts a 30-day idle period at approval. An authorized recipient opening a v2 channel or joining a v1 relay counts as use. Connect updates `lastUsed` at most once per hour per session, so expiry can occur up to an hour before 30 days since the last request. For automated navigation, status checks or reconnects, send `background: true` on v2 `open`. On a foreground content request over an existing channel, the recipient sends `{type: "use", channel}` on `/v2/control` with the numeric ID of its connected channel. There is no reply. Connect cannot inspect encrypted requests or observe direct WebRTC traffic. Status requests, hints, subscriptions and lease renewals never reset the clock. The test binary accepts `CONNECT_TEST_SESSION_IDLE_MS` for shortened trials.

Log out with `POST /v1/remove` and the session's full `{id}`, or cancel a pending enrollment with `POST /v1/cancel` and `{}`. Remote removal and idle expiry also close live sockets with `4003` and withdraw routes. The host sees `revoked` and must confirm each pending withdrawal with `/v1/retire`. A client that missed the close can check `/v1/status`. If the directory rejects a well-formed device credential as absent, blocked or expired, it returns HTTP `401` with `{"code":"revoked","instance":"…"}`. Clear saved access only for the explicit signal from the pinned instance. A bare `401` or `403` can be transient.

Upgrade Connect before clients. The first startup removes recipients with a legacy temporary approval and no live routes. Existing unmarked pairings remain unchanged because Connect cannot distinguish older remembered profiles from installed clients. Older clients sending `temporary: true` retain their 30-minute deadline.

Editing instructions for a Space requires a fresh unlock in the requesting tab. Only a manager can issue this `guidance` route via `POST /v1/grant`, with `tetRouteId` pointing to the same active contact, issuer, host and recipient. The edit key stays in that tab. The route expires after at most 30 minutes or with its parent, whichever comes first. This also applies when the parent is remembered. Revoking a contact withdraws its temporary edits. Revoking one edit leaves its contact intact.

## Notify a phone

Connect relays end-to-end encrypted notifications from a host or Tet operator to iOS clients through the Apple Push Notification service (APNs). Set `CONNECT_APNS_KEY_FILE` to the path of the `.p8` token-signing key, `CONNECT_APNS_KEY_ID` to its 10-character key ID and `CONNECT_APNS_TEAM_ID` to the 10-character Apple team ID. Keep the key file readable only by the service user. In the release image, mount it read-only, for example `--mount type=bind,src=/srv/connect/apns.p8,dst=/run/secrets/apns.p8,readonly`. Startup fails if only some of the three are set or the key is invalid. Without them, Connect accepts `notify` and drops it with a log line.

A paired device registers its APNs token with its own device bearer. `PUT /v1/push` with `{"token":"<hex>","environment":"production","bundleId":"<app bundle ID>"}` returns `204`. Use `development` for a sandbox token. A device holds one token, and a new registration replaces it. A token can move to another device of the same account. A device of another account gets `409` until the holder removes its token or its device. `DELETE /v1/push` without a body removes it. Connect also deletes the token when the device is removed or blocked, when its session expires and when APNs answers `410`.

A host or Tet operator sends `{"type":"notify","eventId":"…","kind":"question","conversation":"…","recipients":[{"device":"<device ID>","box":"…"}]}` on its `/v2/control` socket. `kind` is one of `question`, `approval`, `failed`, `finished`, `tet-message`, `tet-card` and `tet-reminder`. `eventId` has at most 64 URL-safe characters (letters, digits, `-`, `.`, `_` and `~`), the APNs limit for a collapse ID. `conversation` has at most 128 visible ASCII characters, without quotes or backslashes. Each `box` is opaque unpadded base64url of at most 3,584 characters, and the whole message must fit in one 64 KiB frame. A malformed message closes the socket like any other invalid control message. Connect delivers a box only to a recipient that holds a token and a live, unblocked `host` or `tet` route from the sending operator. It skips other recipients without a reply. Each operator can send 30 notifications at once, then one every two seconds. Connect drops the excess. Right before sending a queued notification, Connect checks again that the operator is connected and that the route and the exact token registration are still live.

Each APNs request goes to the token's environment over HTTP/2 with an ES256 provider token, `apns-topic` set to the token's bundle ID, `apns-push-type: alert` and `apns-collapse-id` set to `eventId`. The payload is `{"aps":{"alert":{"title":"Nostreka","body":"Nowe powiadomienie"},"mutable-content":1,"sound":"default","thread-id":"<conversation>"},"box":"<box>","kind":"<kind>","eventId":"<eventId>"}`, with the title `Tet` for the `tet-*` kinds. The payload repeats `eventId` because iOS does not show the collapse header to the notification service extension. The extension opens the box and replaces the generic copy. Connect attempts each request once. A `410` removes the token registration it answered, a `403` replaces the provider token for the next request, and other errors are logged with their status and APNs reason. Connect never reads, logs or stores a box. It sees which operator notifies which device and when, and Apple sees the timing, the topic and the encrypted payload.

## Data and removal

Connect stores a hash of the Clerk issuer and subject, which Fleets belong to it and when each started or was replaced, a hash of the sign-in session of a pending device, public keys, approval relationships, credential hashes, revision numbers, encrypted payloads and expiry times. It also stores when each session was last used and each installed browser last made contact, each host’s last reported release build, failed builds per account, the update slot holder and target build, and each device's APNs token, environment and app bundle ID. An enrolled operator receives its account identifier in its own status for local identity mapping. A directory record alone cannot prove authorization to a host. Clients and operators must authenticate grants independently. Check the recipient, account, service and current epoch before releasing keys or content.

The original sync format stores a single encrypted snapshot. Format 2 stores a sealed manifest and opaque immutable blocks up to 512 KiB each. Clients stage changes through `/v2/sync/stage` and publish the full reference set through `/v2/sync/commit` against the current revision and key epoch. Readers use `/v2/sync/head` and `/v2/sync/block`. The server limits live data to 32 MiB and 1,024 blocks per account. Including staged and retired blocks, the ceilings are 128 MiB and 4,096 blocks per account and one million blocks per installation. The installation also limits the combined size of blocks, manifests and legacy snapshots to 16 GiB. Allow additional disk space for SQLite metadata and the WAL. Unreferenced data is eligible for cleanup after five minutes. Collection names and contents remain encrypted.

Blocking immediately disables the credential, ends forwarding and revokes affected routes. A blocked reader stays in the roster with `blocked: true` and `sidebar: true` until rotation. New sidebar publications fail with `409` until a remaining reader removes the blocked reader and rotates to a new epoch. Exclude every blocked reader from the new key envelopes. Independent host sessions require revocation at the host. Blocking cannot erase copies a device already received.

### Erase one account offline

1. Verify the request and the exact Clerk user ID (`sub`) in the original issuer. Never request the passphrase. Close ingress and stop Connect, including upgraded connections. This disconnects **all** clients. Stop independent host sessions separately.
2. Revoke the user's sessions and delete the user in Clerk. Confirm that the issuer has stopped issuing tokens for that subject and any linked identities. Keep traffic closed if you cannot confirm this. Connect does not call Clerk administration APIs.
3. Run the same Connect version as the service user with its original `CONNECT_DATA_DIR`, `CONNECT_ORIGIN` and `CLERK_PUBLISHABLE_KEY`. Supply the verified ID as one line on standard input, then EOF. Keep it out of arguments, logs and shell history.

   ```sh
   nostreka-connect --delete-account
   ```

   The command requires exclusive access to an existing installation. It removes membership (including identified requests), login mappings, grants, the vault, host update state, sync data and account usage in one transaction, then truncates the WAL. Installation-wide usage remains charged. An account-specific denial hash expires after 305 seconds, covering already issued JWTs. Expired denials are collected while the service is running. An unknown subject or a failed checkpoint returns an error. Verify the result before restarting, as the deletion can already be committed if a checkpoint fails.
4. Update the independent recovery state before reopening. Check that the old devices cannot connect and unaffected devices can reconnect. Handle external logs, processors and retained backups separately. This operation cannot erase copies on hosts or other devices.

### Rehearse recovery in isolation

Keep the service offline throughout recovery. An old SQLite file can silently reauthorize a removed account, device or route. **Never start Connect on the snapshot.** Use a private, isolated directory and the original installation settings. Keep all other writers and clients out until you have checked the result.

The [fixture exercise](test/protocol.test.mjs) runs with `node --test --test-name-pattern="isolated recovery" test/protocol.test.mjs` and uses two synthetic accounts and a local issuer. The [helper](test/recovery.mjs) uses Node 24.13 and the SQLite online backup API. It runs outside the server image. These commands illustrate the exercise with private test files.

```sh
node test/recovery.mjs snapshot fixture/connect.sqlite snapshot.sqlite
node test/recovery.mjs capture current/connect.sqlite state.json
node test/recovery.mjs restore snapshot.sqlite state.json "$CURRENT_SHA256" new-directory
```

1. `snapshot` includes committed WAL data even with an active writer. Copying just the main file can lose committed rows. Protect the snapshot against disclosure and modification.
2. `capture` reads one consistent transaction from an **independent, trusted current database** after the last change. In the exercise the original fixture survives, so it supplies this state after a block, a revocation and an erasure. The sensitive record includes device and grant metadata, credential hashes, encrypted envelopes, the vault, host update state, APNs tokens, denials, usage and a digest over current sync data. Protect it separately. The command prints its SHA-256 digest.
3. Before recovery, authenticate both inputs and obtain `CURRENT_SHA256` from an independently trusted, up-to-date source. A checksum stored with the snapshot or recomputed from a supplied record cannot prove freshness. The exercise provides no off-site storage, encryption or freshness service. If the latest state cannot be established, **keep access closed**.
4. `restore` requires a new directory. It replaces the entire directory of permissions and usage counters with the confirmed state, drops deleted accounts, pending enrollments, temporary sessions and uncommitted or retired blocks, and preserves pending revocations for operators. It checks the installation, schema, current account set, epochs, revisions and ciphertext of all retained manifests, snapshots and live blocks. A missing or changed payload requires a matching snapshot. It checks SQLite integrity, foreign keys and storage totals and checkpoints the WAL before naming the result `connect.sqlite`.
5. In isolation, confirm denial of removed accounts, old sessions, blocked devices and revoked routes. Check current usage, the surviving device’s connection and its encrypted sync data. Reconcile independent host access separately. Restarting a directory cannot revoke an independent host session or erase a retained snapshot.

Code is licensed under MPL-2.0. See [trademarks](TRADEMARK.md) and the [font license](web/OFL.txt).

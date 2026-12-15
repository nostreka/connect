// SPDX-License-Identifier: MPL-2.0
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use p256::SecretKey;

use super::*;

fn opaque(size: usize) -> String {
    let mut bytes = vec![0u8; size];
    for chunk in bytes.chunks_mut(32) {
        let r: [u8; 32] = rand::random();
        chunk.copy_from_slice(&r[..chunk.len()]);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

fn gen_public_key() -> String {
    loop {
        let raw: [u8; 32] = rand::random();
        if let Ok(sk) = SecretKey::from_slice(&raw) {
            let point = sk.public_key().to_encoded_point(false);
            return URL_SAFE_NO_PAD.encode(point.as_bytes());
        }
    }
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "connect-store-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("connect.sqlite")
}

struct Dev {
    id: String,
    auth: String,
    public_key: String,
}

fn link_identified(store: &mut Store, account: &str, opts: Value, now_ms: i64) -> Dev {
    let auth = opaque(32);
    let public_key = opts
        .get("publicKey")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(gen_public_key);
    let mut body = json!({
        "name": "Computer",
        "publicKey": public_key,
    });
    if let Some(map) = opts.as_object() {
        for (k, v) in map {
            body[k] = v.clone();
        }
    }
    let linked = store.link_at(&auth, &body, now_ms).unwrap();
    let id = linked["id"].as_str().unwrap().to_owned();
    store.identify_at(&id, &digest(account), now_ms).unwrap();
    Dev {
        id,
        auth,
        public_key,
    }
}

fn call_at(store: &mut Store, dev: &Dev, action: &str, body: Value, now_ms: i64) -> Result<Value> {
    let d = store.device_at(&dev.auth, now_ms)?;
    store.dispatch_inner(&d, action, &body, now_ms, false)
}

fn call(store: &mut Store, dev: &Dev, action: &str, body: Value) -> Result<Value> {
    let d = store.device(&dev.auth)?;
    store.dispatch(&d, action, &body)
}

fn make_route(host: &str, device: &str, service: &str) -> Value {
    json!({
        "id": opaque(32),
        "host": host,
        "device": device,
        "service": service,
        "hostAuth": opaque(32),
        "deviceAuth": opaque(32),
        "hostBox": opaque(96),
        "deviceBox": opaque(96),
    })
}

// Catches regressions in P-256 fingerprint validation, canonical base64url,
// origin rules, device name sanitization and idempotent link handling.
#[test]
fn validation_fingerprints_origins_and_link_invariants() {
    let pk = gen_public_key();
    assert_eq!(device_id(&pk).unwrap(), digest(&pk));

    // Reject wrong length, non-canonical trailing bits, compressed/off-curve points.
    assert_eq!(device_id(&pk[..86]).unwrap_err().0, 400);
    let mut bad_trail = pk.as_bytes().to_vec();
    bad_trail[86] = b'B'; // len % 4 == 3 with non-zero trailing bits
    assert_eq!(
        device_id(std::str::from_utf8(&bad_trail).unwrap())
            .unwrap_err()
            .0,
        400
    );
    let mut off_curve = [0u8; 65];
    off_curve[0] = 4; // (0, 0) is not on P-256
    assert_eq!(
        device_id(&URL_SAFE_NO_PAD.encode(off_curve)).unwrap_err().0,
        400
    );
    let mut bad_prefix = URL_SAFE_NO_PAD.decode(&pk).unwrap();
    bad_prefix[0] = 2;
    assert_eq!(
        device_id(&URL_SAFE_NO_PAD.encode(&bad_prefix))
            .unwrap_err()
            .0,
        400
    );

    // valid_origin vs picker valid_host_origin
    assert!(valid_origin("https://host.example.org"));
    assert!(valid_origin("https://host.example.org:8443"));
    assert!(valid_origin("http://localhost:8765"));
    assert!(valid_origin("http://127.0.0.1"));
    assert!(valid_origin("http://[::1]:8765"));
    assert!(!valid_host_origin("http://[::1]:8765"));
    assert!(!valid_host_origin("https://[::ffff:7f00:1]"));
    for invalid in [
        "http://host.example.org",
        "https://host.example.org/",
        "https://host.example.org:443",
        "https://HOST.example.org",
        "https://user@host.example.org",
        "https://host.example.org?token",
        "https://host.example.org#fragment",
        "not a URL",
        "",
    ] {
        assert!(!valid_origin(invalid), "should reject origin: {invalid}");
    }

    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t0 = 1_700_000_000_000;
    let auth = opaque(32);

    // Reject control/format characters, leading/trailing spaces, empty or >60 UTF-16 units.
    for bad_name in [
        "",
        " Laptop",
        "Laptop ",
        "Lap\ntop",
        "Lap\x7ftop",
        "Lap\u{202E}top",
        "Lap\u{200B}top",
        "\u{FEFF}Laptop",
        &"a".repeat(61),
    ] {
        let err = store
            .link_at(&auth, &json!({ "name": bad_name, "publicKey": &pk }), t0)
            .unwrap_err();
        assert_eq!(err.0, 400, "should reject name: {bad_name:?}");
    }

    // Reject web+operator, services on non-operator, duplicate/unknown services, webOrigin null.
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Bad", "publicKey": &pk, "web": true, "operator": true }),
                t0
            )
            .unwrap_err()
            .0,
        400
    );
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Bad", "publicKey": &pk, "services": ["host"] }),
                t0
            )
            .unwrap_err()
            .0,
        400
    );
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Bad", "publicKey": &pk, "operator": true, "services": ["host", "host"] }),
                t0
            )
            .unwrap_err()
            .0,
        400
    );
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Bad", "publicKey": &pk, "operator": true, "webOrigin": null }),
                t0
            )
            .unwrap_err()
            .0,
        400
    );

    // Idempotent retry returns same expiry; changed parameters or reused auth return 409.
    let first = store
        .link_at(&auth, &json!({ "name": "Laptop", "publicKey": &pk }), t0)
        .unwrap();
    let retry = store
        .link_at(
            &auth,
            &json!({ "name": "Laptop", "publicKey": &pk }),
            t0 + 1000,
        )
        .unwrap();
    assert_eq!(first, retry);
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Other", "publicKey": &pk }),
                t0 + 1000
            )
            .unwrap_err()
            .0,
        409
    );
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "name": "Other", "publicKey": gen_public_key() }),
                t0 + 1000
            )
            .unwrap_err()
            .0,
        409
    );

    // After TTL expiry, link cleans up and allows fresh enrollment with same key.
    let expired_at = first["expires"].as_i64().unwrap();
    assert_eq!(store.device_at(&auth, expired_at).unwrap_err().0, 401);
    let fresh = store
        .link_at(
            &opaque(32),
            &json!({ "name": "Laptop", "publicKey": &pk }),
            expired_at,
        )
        .unwrap();
    assert_eq!(fresh["id"], first["id"]);
    assert!(fresh["expires"].as_i64().unwrap() > expired_at);
}

// Catches regressions upgrading a pre-services/web/webOrigin SQLite database and durable pragmas.
#[test]
fn upgrades_legacy_schema_and_sets_durable_pragmas() {
    let path = temp_db_path("legacy");
    let pk = gen_public_key();
    let id = device_id(&pk).unwrap();
    let auth = opaque(32);
    let account = digest("one");
    {
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "CREATE TABLE accounts (
               id TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0,
               epoch INTEGER NOT NULL DEFAULT 0, box TEXT
             );
             CREATE TABLE devices (
               id TEXT PRIMARY KEY, auth TEXT UNIQUE NOT NULL, publicKey TEXT NOT NULL,
               name TEXT NOT NULL, expires INTEGER, account TEXT, manager INTEGER NOT NULL DEFAULT 0,
               operator INTEGER NOT NULL DEFAULT 0, approvedBy TEXT, keyBox TEXT, keySender TEXT
             );",
        )
        .unwrap();
        raw.execute("INSERT INTO accounts(id) VALUES (?1)", [&account])
            .unwrap();
        raw.execute(
            "INSERT INTO devices(id, auth, publicKey, name, expires, account, manager) \
             VALUES (?1, ?2, ?3, 'Legacy', NULL, ?4, 1)",
            params![&id, &auth, &pk, &account],
        )
        .unwrap();
    }

    let store = Store::open(&path, None).unwrap();
    let fk: i64 = store
        .db
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    let jm: String = store
        .db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let sync: i64 = store
        .db
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    let sd: i64 = store
        .db
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fk, 1);
    assert_eq!(jm.to_lowercase(), "wal");
    assert_eq!(sync, 2); // FULL
    assert_eq!(sd, 1); // ON

    let dev = store.device(&auth).unwrap();
    assert_eq!(dev["id"], id);
    assert_eq!(dev["manager"], 1);
    assert_eq!(dev["operator"], 0);
    assert_eq!(dev["web"], 0);
    assert_eq!(dev["services"], "[]");
    assert!(dev["webOrigin"].is_null());

    drop(store);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// Catches regressions in per-service relay authorization, web grants, revocation,
// device removal triggers and host retirement.
#[test]
fn relay_access_web_grants_and_retirement_invariants() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({})).unwrap();

    let host = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host", "tet"] }),
        t,
    );
    let web = link_identified(&mut store, "one", json!({ "web": true }), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": host.id, "trustOperator": true }),
    )
    .unwrap();

    let read = make_route(&host.id, &web.id, "host");
    let tet = make_route(&host.id, &web.id, "tet");
    assert_eq!(
        call(&mut store, &owner, "grant", read.clone())
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call(&mut store, &web, "start", json!({})).unwrap_err().0,
        403
    );
    assert_eq!(
        store.check_web(&web.id, &digest("other")).unwrap_err().0,
        403
    );

    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": web.id, "routes": [read, tet] }),
    )
    .unwrap();
    store.check_web(&web.id, &digest("one")).unwrap();

    let read_id = read["id"].as_str().unwrap();
    let tet_id = tet["id"].as_str().unwrap();
    let read_host_auth = read["hostAuth"].as_str().unwrap();
    let read_dev_auth = read["deviceAuth"].as_str().unwrap();
    let tet_dev_auth = tet["deviceAuth"].as_str().unwrap();

    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), Some(tet_id), None, false)
            .unwrap(),
        Some("host")
    );
    assert_eq!(
        store
            .authorize(read_id, Some(read_dev_auth), None, None, false)
            .unwrap(),
        Some("device")
    );
    assert_eq!(
        store.authorize(read_id, None, None, None, false).unwrap(),
        Some("valid")
    );
    assert_eq!(
        store
            .authorize(read_id, Some(read_dev_auth), None, None, true)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .authorize(read_id, Some(tet_dev_auth), None, None, false)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .authorize(tet_id, None, None, Some(read_id), false)
            .unwrap(),
        Some("valid")
    );
    assert_eq!(store.web_grants(&digest("one")).unwrap().len(), 2);

    assert_eq!(
        call(&mut store, &web, "read", json!({ "revision": 0 }))
            .unwrap_err()
            .0,
        403
    );
    call(&mut store, &owner, "revoke", json!({ "id": tet_id })).unwrap();
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), Some(tet_id), None, false)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), None, None, false)
            .unwrap(),
        Some("host")
    );
    assert_eq!(store.web_grants(&digest("one")).unwrap().len(), 1);

    // Non-pending route cannot be retired; only host can retire pending routes.
    assert_eq!(
        call(&mut store, &host, "retire", json!({ "id": read_id }))
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call(&mut store, &owner, "retire", json!({ "id": tet_id }))
            .unwrap_err()
            .0,
        403
    );

    call(&mut store, &owner, "remove", json!({ "id": web.id })).unwrap();
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), None, None, false)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .authorize(read_id, Some(read_dev_auth), None, None, false)
            .unwrap(),
        None
    );
    assert_eq!(store.check_web(&web.id, &digest("one")).unwrap_err().0, 410);
    assert!(store.web_grants(&digest("one")).unwrap().is_empty());

    let host_routes = call(&mut store, &host, "status", json!({})).unwrap()["routes"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(host_routes.len(), 2);
    for route in host_routes {
        assert_eq!(route["pending"], true);
        assert!(route["box"].is_null());
        call(&mut store, &host, "retire", json!({ "id": route["id"] })).unwrap();
    }
    assert_eq!(
        call(&mut store, &host, "status", json!({})).unwrap()["routes"],
        json!([])
    );
}

// Catches regressions in the single active Tet home per account invariant across tet and tools routes.
#[test]
fn single_active_tet_home_per_account() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({})).unwrap();

    let home_a = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tet"] }),
        t,
    );
    let home_b = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tet"] }),
        t,
    );
    let exec_1 = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tools"] }),
        t,
    );
    let exec_2 = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tools"] }),
        t,
    );
    for op in [&home_a, &home_b, &exec_1, &exec_2] {
        call(
            &mut store,
            &owner,
            "approve",
            json!({ "id": op.id, "trustOperator": true }),
        )
        .unwrap();
    }
    let dev1 = link_identified(&mut store, "one", json!({ "web": true }), t);
    let dev2 = link_identified(&mut store, "one", json!({ "web": true }), t);
    let dev3 = link_identified(&mut store, "one", json!({ "web": true }), t);

    let tet1 = make_route(&home_a.id, &dev1.id, "tet");
    let tet2 = make_route(&home_a.id, &dev2.id, "tet");
    let tools1 = make_route(&exec_1.id, &home_a.id, "tools");
    let tools2 = make_route(&exec_2.id, &home_a.id, "tools");
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": dev1.id, "routes": [tet1] }),
    )
    .unwrap();
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": dev2.id, "routes": [tet2] }),
    )
    .unwrap();
    call(&mut store, &owner, "grant", tools1.clone()).unwrap();
    call(&mut store, &owner, "grant", tools2.clone()).unwrap();

    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&home_b.id, &dev1.id, "tet")
        )
        .unwrap_err()
        .0,
        409
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&exec_1.id, &home_b.id, "tools")
        )
        .unwrap_err()
        .0,
        409
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "approve",
            json!({ "id": dev3.id, "routes": [make_route(&home_b.id, &dev3.id, "tet")] })
        )
        .unwrap_err()
        .0,
        409
    );

    call(&mut store, &owner, "revoke", json!({ "id": tet1["id"] })).unwrap();
    call(&mut store, &owner, "revoke", json!({ "id": tet2["id"] })).unwrap();
    call(&mut store, &owner, "revoke", json!({ "id": tools1["id"] })).unwrap();
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&home_b.id, &dev1.id, "tet")
        )
        .unwrap_err()
        .0,
        409
    );

    call(&mut store, &owner, "revoke", json!({ "id": tools2["id"] })).unwrap();
    call(
        &mut store,
        &owner,
        "grant",
        make_route(&home_b.id, &dev1.id, "tet"),
    )
    .unwrap();
    call(
        &mut store,
        &owner,
        "grant",
        make_route(&exec_1.id, &home_b.id, "tools"),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&home_a.id, &dev2.id, "tet")
        )
        .unwrap_err()
        .0,
        409
    );
}

// Catches regressions in picker host listing, 60s single-use ticket redemption,
// origin matching and invalidation on removal (including key reuse).
#[test]
fn picker_hosts_and_60s_tickets() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t = 1_700_000_000_000;
    let account = digest("one");
    let origin = "https://host.example.org";

    let first = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "webOrigin": origin }),
        t,
    );
    let other = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "webOrigin": origin }),
        t,
    );
    let foreign = link_identified(
        &mut store,
        "two",
        json!({ "operator": true, "webOrigin": origin }),
        t,
    );

    assert_eq!(store.hosts(&account).unwrap(), json!([]));
    call_at(&mut store, &first, "start", json!({}), t).unwrap();
    call_at(&mut store, &foreign, "start", json!({}), t).unwrap();
    assert_eq!(
        call_at(&mut store, &first, "status", json!({}), t).unwrap()["accountId"],
        account
    );
    assert_eq!(
        store
            .open_host_at(&digest("two"), &first.id, t)
            .unwrap_err()
            .0,
        404
    );

    let issued = store.open_host_at(&account, &first.id, t).unwrap();
    assert_eq!(issued["webOrigin"], origin);
    assert_eq!(
        call_at(&mut store, &other, "redeem", issued.clone(), t)
            .unwrap_err()
            .0,
        403
    );
    call_at(
        &mut store,
        &first,
        "approve",
        json!({ "id": other.id, "trustOperator": true }),
        t,
    )
    .unwrap();
    assert_eq!(
        call_at(&mut store, &other, "redeem", issued.clone(), t)
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call_at(&mut store, &foreign, "redeem", issued.clone(), t)
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call_at(
            &mut store,
            &first,
            "redeem",
            json!({ "ticket": issued["ticket"], "webOrigin": "https://other.example.org" }),
            t
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call_at(
            &mut store,
            &first,
            "redeem",
            json!({ "ticket": issued["ticket"], "webOrigin": origin, "extra": 1 }),
            t
        )
        .unwrap_err()
        .0,
        400
    );
    assert_eq!(
        call_at(&mut store, &first, "redeem", issued.clone(), t).unwrap(),
        json!({ "accountId": account })
    );
    // Single-use: second redeem fails.
    assert_eq!(
        call_at(&mut store, &first, "redeem", issued, t)
            .unwrap_err()
            .0,
        403
    );

    // 60s expiry boundary.
    let exp_ticket = store.open_host_at(&account, &other.id, t).unwrap();
    assert_eq!(
        call_at(&mut store, &other, "redeem", exp_ticket, t + 60_000)
            .unwrap_err()
            .0,
        403
    );

    // Removal invalidates tickets even if the operator re-enrolls with the same public key.
    let ticket_before_remove = store.open_host_at(&account, &other.id, t).unwrap();
    call_at(&mut store, &first, "remove", json!({ "id": other.id }), t).unwrap();
    let replacement = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "webOrigin": origin, "publicKey": other.public_key }),
        t,
    );
    call_at(
        &mut store,
        &first,
        "approve",
        json!({ "id": replacement.id, "trustOperator": true }),
        t,
    )
    .unwrap();
    assert_eq!(
        call_at(&mut store, &replacement, "redeem", ticket_before_remove, t)
            .unwrap_err()
            .0,
        403
    );
}

// Catches regressions in trusted operator deliveries, start-twice sidebar setup and delivery cascade.
#[test]
fn trusted_operator_delivery_and_sidebar_start() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t = now();
    let browser = link_identified(&mut store, "one", json!({}), t);
    let server = link_identified(&mut store, "one", json!({ "operator": true }), t);
    let second = link_identified(&mut store, "one", json!({}), t);
    let foreign = link_identified(&mut store, "two", json!({ "operator": true }), t);

    call(&mut store, &browser, "start", json!({})).unwrap();
    assert_eq!(
        call(&mut store, &second, "start", json!({})).unwrap_err().0,
        409
    );
    let initial = json!({ "key": opaque(64), "box": opaque(32) });
    call(&mut store, &browser, "start", initial.clone()).unwrap();
    assert_eq!(
        call(&mut store, &browser, "start", initial.clone())
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &browser,
            "approve",
            json!({ "id": foreign.id, "trustOperator": true })
        )
        .unwrap_err()
        .0,
        404
    );

    let grant = json!({ "id": opaque(32), "box": opaque(64) });
    assert_eq!(
        call(
            &mut store,
            &server,
            "approve",
            json!({ "id": browser.id, "grant": grant })
        )
        .unwrap_err()
        .0,
        403
    );
    call(
        &mut store,
        &browser,
        "approve",
        json!({ "id": server.id, "trustOperator": true }),
    )
    .unwrap();
    assert_eq!(
        call(&mut store, &server, "read", json!({ "revision": 0 }))
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call(&mut store, &server, "start", initial).unwrap_err().0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &server,
            "approve",
            json!({ "id": second.id, "grant": grant })
        )
        .unwrap_err()
        .0,
        403
    );

    call(
        &mut store,
        &server,
        "approve",
        json!({ "id": browser.id, "grant": grant }),
    )
    .unwrap();
    assert_eq!(
        call(&mut store, &browser, "status", json!({})).unwrap()["grants"][0]["box"],
        grant["box"]
    );

    call(&mut store, &browser, "remove", json!({ "id": server.id })).unwrap();
    assert_eq!(
        call(
            &mut store,
            &server,
            "approve",
            json!({ "id": browser.id, "grant": grant })
        )
        .unwrap_err()
        .0,
        401
    );
    assert_eq!(
        call(&mut store, &browser, "status", json!({})).unwrap()["grants"],
        json!([])
    );
    assert_eq!(
        call(&mut store, &browser, "read", json!({ "revision": 0 })).unwrap()["revision"],
        1
    );
}

// Catches regressions in single-use encrypted recovery, brute-force lockout,
// rotation rewrap requirement and cascade deletion when creator is removed.
#[test]
fn encrypted_recovery_throttle_rewrap_and_creator_cascade() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let t0 = 1_700_000_000_000;

    let browser = link_identified(&mut store, "one", json!({}), t0);
    call_at(
        &mut store,
        &browser,
        "start",
        json!({ "key": opaque(64), "box": opaque(32) }),
        t0,
    )
    .unwrap();

    let create_recovery = |store: &mut Store,
                           dev: &Dev,
                           epoch: i64,
                           revision: i64,
                           prev: Value,
                           ts: i64|
     -> (String, String, String) {
        let proof = opaque(32);
        let pub_key = gen_public_key();
        let key = opaque(64);
        call_at(
            store,
            dev,
            "recovery",
            json!({
                "previous": prev,
                "proof": proof,
                "publicKey": pub_key,
                "privateKey": opaque(100),
                "key": key,
                "epoch": epoch,
                "revision": revision,
                "box": opaque(32),
            }),
            ts,
        )
        .unwrap();
        (proof, pub_key, key)
    };

    let (proof1, pub1, key1) = create_recovery(&mut store, &browser, 1, 1, Value::Null, t0);
    assert_eq!(
        call_at(
            &mut store,
            &browser,
            "recovery",
            json!({
                "previous": Value::Null,
                "proof": opaque(32),
                "publicKey": gen_public_key(),
                "privateKey": opaque(100),
                "key": opaque(64),
                "epoch": 1,
                "revision": 2,
                "box": opaque(32),
            }),
            t0
        )
        .unwrap_err()
        .0,
        409
    );

    let other_acct = link_identified(&mut store, "two", json!({}), t0);
    assert_eq!(
        call_at(
            &mut store,
            &other_acct,
            "recover",
            json!({ "proof": proof1 }),
            t0
        )
        .unwrap_err()
        .0,
        404
    );

    let replacement = link_identified(&mut store, "one", json!({}), t0);
    assert_eq!(
        call_at(&mut store, &replacement, "status", json!({}), t0).unwrap(),
        json!({ "status": "pending", "recovery": true })
    );
    assert_eq!(
        call_at(
            &mut store,
            &replacement,
            "recover",
            json!({ "proof": opaque(32) }),
            t0
        )
        .unwrap_err()
        .0,
        403
    );

    let found = call_at(
        &mut store,
        &replacement,
        "recover",
        json!({ "proof": proof1 }),
        t0,
    )
    .unwrap();
    assert_eq!(found["epoch"], 1);
    assert_eq!(found["revision"], 2);
    assert_eq!(found["key"]["box"], key1);
    assert_eq!(found["recovery"]["publicKey"], pub1);

    assert_eq!(
        call_at(
            &mut store,
            &replacement,
            "recover",
            json!({ "proof": proof1, "key": opaque(64), "epoch": 1, "revision": 1, "box": opaque(32) }),
            t0
        )
        .unwrap_err()
        .0,
        409
    );
    call_at(
        &mut store,
        &replacement,
        "recover",
        json!({ "proof": proof1, "key": opaque(64), "epoch": 1, "revision": 2, "box": opaque(32) }),
        t0,
    )
    .unwrap();
    let joined = call_at(&mut store, &replacement, "status", json!({}), t0).unwrap();
    assert_eq!(joined["manager"], true);
    assert_eq!(joined["recovery"], false);
    assert_eq!(joined["grants"], json!([]));
    assert_eq!(joined["routes"], json!([]));

    // Rotation must rewrap to recovery key when creator is not removed.
    let (proof2, pub2, _) = create_recovery(&mut store, &browser, 1, 3, Value::Null, t0);
    let rotation = json!({
        "id": replacement.id,
        "revision": 4,
        "box": opaque(32),
        "keys": [{ "id": browser.id, "box": opaque(64) }],
    });
    assert_eq!(
        call_at(&mut store, &browser, "remove", rotation.clone(), t0)
            .unwrap_err()
            .0,
        409
    );
    let rewrapped = opaque(64);
    let mut with_rec = rotation;
    with_rec["recovery"] = json!({ "id": digest(&pub2), "box": rewrapped });
    call_at(&mut store, &browser, "remove", with_rec, t0).unwrap();

    // 5 wrong proofs lock out for 1 hour (429), then allow recovery after cooldown.
    let late = link_identified(&mut store, "one", json!({}), t0);
    for _ in 0..5 {
        assert_eq!(
            call_at(
                &mut store,
                &late,
                "recover",
                json!({ "proof": opaque(32) }),
                t0
            )
            .unwrap_err()
            .0,
            403
        );
    }
    assert_eq!(
        call_at(&mut store, &late, "recover", json!({ "proof": proof2 }), t0)
            .unwrap_err()
            .0,
        429
    );
    // Keep pending link unexpired by opening a fresh link after lockout expires.
    let later = t0 + 61 * 60 * 1000;
    let late2 = link_identified(&mut store, "one", json!({}), later);
    let recovered = call_at(
        &mut store,
        &late2,
        "recover",
        json!({ "proof": proof2 }),
        later,
    )
    .unwrap();
    assert_eq!(recovered["key"]["box"], rewrapped);
    call_at(
        &mut store,
        &late2,
        "recover",
        json!({ "proof": proof2, "key": opaque(64), "epoch": 2, "revision": 5, "box": opaque(32) }),
        later,
    )
    .unwrap();
    let spent = link_identified(&mut store, "one", json!({}), later);
    assert_eq!(
        call_at(
            &mut store,
            &spent,
            "recover",
            json!({ "proof": proof2 }),
            later
        )
        .unwrap_err()
        .0,
        404
    );

    // Removing the device that created a recovery key deletes it through ON DELETE CASCADE.
    create_recovery(&mut store, &late2, 2, 6, Value::Null, later);
    call_at(
        &mut store,
        &browser,
        "remove",
        json!({
            "id": late2.id,
            "revision": 7,
            "box": opaque(32),
            "keys": [{ "id": browser.id, "box": opaque(64) }],
        }),
        later,
    )
    .unwrap();
    assert_eq!(
        call_at(&mut store, &browser, "status", json!({}), later).unwrap()["recovery"],
        false
    );
}

// Catches regressions in restricted-account enforcement, persisted session logouts,
// binary/TEXT snapshot interop and dispatch_in_transaction savepoint rollback.
#[test]
fn restrictions_ended_sessions_binary_snapshots_and_outer_tx() {
    let allowed = digest("member");
    let other = digest("other");
    let path = temp_db_path("persist");

    {
        let mut store = Store::open(&path, Some(allowed.clone())).unwrap();
        let t = now();
        let auth = opaque(32);
        let pk = gen_public_key();
        let id = store
            .link_at(&auth, &json!({ "name": "Laptop", "publicKey": pk }), t)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(store.identify_at(&id, &other, t).unwrap_err().0, 403);
        assert_eq!(store.hosts(&other).unwrap_err().0, 403);
        assert_eq!(store.open_host(&other, &id).unwrap_err().0, 403);
        assert_eq!(store.check_web(&id, &other).unwrap_err().0, 403);
        assert!(store.web_grants(&other).unwrap().is_empty());

        store.identify_at(&id, &allowed, t).unwrap();
        let d = store.device(&auth).unwrap();
        let init_raw = vec![0xABu8; 64];
        let init_b64 = URL_SAFE_NO_PAD.encode(&init_raw);
        store
            .dispatch(&d, "start", &json!({ "key": opaque(64), "box": init_b64 }))
            .unwrap();
        let d = store.device(&auth).unwrap();

        // TEXT -> read_binary
        let (rev, epoch, bytes) = store.read_binary(&d, 0).unwrap().unwrap();
        assert_eq!((rev, epoch, bytes), (1, 1, init_raw));
        assert!(store.read_binary(&d, 1).unwrap().is_none());

        // write_binary -> BLOB -> JSON read & read_binary + CAS conflict + size limits
        assert_eq!(store.write_binary(&d, 1, &[1u8; 29]).unwrap_err().0, 400);
        let payload = vec![0x5Cu8; 1024];
        store.write_binary(&d, 1, &payload).unwrap();
        assert_eq!(store.write_binary(&d, 1, &payload).unwrap_err().0, 409);
        assert_eq!(
            store.read_binary(&d, 0).unwrap().unwrap(),
            (2, 1, payload.clone())
        );
        let json_read = store
            .dispatch(&d, "read", &json!({ "revision": 0 }))
            .unwrap();
        assert_eq!(json_read["revision"], 2);
        assert_eq!(json_read["box"], URL_SAFE_NO_PAD.encode(&payload));

        // dispatch_in_transaction works inside an outer BEGIN IMMEDIATE and rolls back cleanly.
        store.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let next_box = opaque(64);
        assert_eq!(
            store
                .dispatch_in_transaction(&d, "write", &json!({ "revision": 2, "box": next_box }))
                .unwrap(),
            Value::Null
        );
        // Savepoint error inside outer transaction does not abort the outer transaction.
        assert_eq!(
            store
                .dispatch_in_transaction(&d, "write", &json!({ "revision": 2, "box": next_box }))
                .unwrap_err()
                .0,
            409
        );
        store.db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(store.read_binary(&d, 0).unwrap().unwrap().0, 2);

        // Outer commit persists dispatch_in_transaction mutation.
        store.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        store
            .dispatch_in_transaction(&d, "write", &json!({ "revision": 2, "box": next_box }))
            .unwrap();
        store.db.execute_batch("COMMIT").unwrap();
        assert_eq!(store.read_binary(&d, 0).unwrap().unwrap().0, 3);

        // Ended sessions persist across restart and expire on schedule.
        let sess = opaque(32);
        store.end_session(&sess, t + 60_000).unwrap();
        assert!(store.ended(&sess).unwrap());
        assert!(store.ended_at(&sess, t + 59_999).unwrap());
        assert!(!store.ended_at(&sess, t + 60_000).unwrap());
    }

    // Reopen persisted DB and verify ended_session survived.
    let store2 = Store::open(&path, Some(allowed)).unwrap();
    let count: i64 = store2
        .db
        .query_row("SELECT COUNT(*) FROM ended_sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);

    drop(store2);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// Catches regressions in removal invariants (last manager/reader, manager->operator cascade),
// cancel/accept, 32-device cap, status visibility filtering and BLOB recovery interop.
#[test]
fn removal_invariants_cancel_accept_device_cap_and_blob_recovery() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let account = digest("one");

    // Sign-in -> first -> connected status transitions via public link/identify wrappers.
    let auth_a = opaque(32);
    let pk_a = gen_public_key();
    let id_a = store
        .link(&auth_a, &json!({ "name": "ManagerA", "publicKey": pk_a }))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store.dispatch(&d_a, "status", &json!({})).unwrap(),
        json!({ "status": "sign-in" })
    );
    store.identify(&id_a, &account).unwrap();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store.dispatch(&d_a, "status", &json!({})).unwrap(),
        json!({ "status": "first" })
    );

    // Reject non-canonical base64url snapshot (len % 4 == 2 with non-zero trailing bits).
    let bad_snapshot = format!("{}B", "A".repeat(41));
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "start",
                &json!({ "key": opaque(64), "box": bad_snapshot })
            )
            .unwrap_err()
            .0,
        400
    );

    store
        .dispatch(
            &d_a,
            "start",
            &json!({ "key": opaque(64), "box": opaque(32) }),
        )
        .unwrap();
    // Connected device cannot cancel (409) or remove itself as last manager (409).
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store.dispatch(&d_a, "cancel", &json!({})).unwrap_err().0,
        409
    );
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "remove",
                &json!({ "id": id_a, "revision": 1, "box": opaque(32), "keys": [] })
            )
            .unwrap_err()
            .0,
        409
    );

    // Pending device can cancel itself.
    let auth_cancel = opaque(32);
    let id_cancel = store
        .link(
            &auth_cancel,
            &json!({ "name": "Temp", "publicKey": gen_public_key() }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_cancel, &account).unwrap();
    let d_cancel = store.device(&auth_cancel).unwrap();
    store.dispatch(&d_cancel, "cancel", &json!({})).unwrap();
    assert_eq!(store.device(&auth_cancel).unwrap_err().0, 401);

    // Add a second manager WITHOUT sidebar and verify last sidebar reader cannot be removed (409).
    let auth_b = opaque(32);
    let id_b = store
        .link(
            &auth_b,
            &json!({ "name": "ManagerB", "publicKey": gen_public_key() }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_b, &account).unwrap();
    let d_a = store.device(&auth_a).unwrap();
    store
        .dispatch(&d_a, "approve", &json!({ "id": id_b, "manager": true }))
        .unwrap();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "remove",
                &json!({ "id": id_a, "revision": 1, "box": opaque(32), "keys": [] })
            )
            .unwrap_err()
            .0,
        409
    );

    // ManagerB approves an operator with webOrigin and delivers a grant; removing ManagerB cascades operator & ticket.
    let auth_op = opaque(32);
    let id_op = store
        .link(
            &auth_op,
            &json!({ "name": "HostB", "publicKey": gen_public_key(), "operator": true, "webOrigin": "https://b.example.org" }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_op, &account).unwrap();
    let d_b = store.device(&auth_b).unwrap();
    store
        .dispatch(
            &d_b,
            "approve",
            &json!({ "id": id_op, "trustOperator": true }),
        )
        .unwrap();

    // Operator sees only itself and its approver in status().devices.
    let d_op = store.device(&auth_op).unwrap();
    let op_devices = store.dispatch(&d_op, "status", &json!({})).unwrap()["devices"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(op_devices.len(), 2);

    // Operator delivers grant to ManagerB, ManagerB accepts it.
    let deliv_id = opaque(32);
    store
        .dispatch(
            &d_op,
            "approve",
            &json!({ "id": id_b, "grant": { "id": deliv_id, "box": opaque(64) } }),
        )
        .unwrap();
    let d_b = store.device(&auth_b).unwrap();
    assert_eq!(
        store.dispatch(&d_b, "status", &json!({})).unwrap()["grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    store
        .dispatch(&d_b, "accept", &json!({ "id": deliv_id }))
        .unwrap();
    assert_eq!(
        store.dispatch(&d_b, "status", &json!({})).unwrap()["grants"],
        json!([])
    );

    // Issue picker ticket for HostB, then remove ManagerB: HostB and ticket must both vanish.
    let ticket_b = store.open_host(&account, &id_op).unwrap();
    store
        .dispatch(&d_a, "remove", &json!({ "id": id_b }))
        .unwrap();
    assert_eq!(store.device(&auth_op).unwrap_err().0, 401);
    assert_eq!(store.hosts(&account).unwrap(), json!([]));
    assert!(
        !store
            .tickets
            .contains_key(&digest(ticket_b["ticket"].as_str().unwrap()))
    );

    // Non-manager can remove itself.
    let auth_plain = opaque(32);
    let id_plain = store
        .link(
            &auth_plain,
            &json!({ "name": "Reader", "publicKey": gen_public_key() }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_plain, &account).unwrap();
    store
        .dispatch(
            &d_a,
            "approve",
            &json!({ "id": id_plain, "grant": { "id": opaque(32), "box": opaque(64) } }),
        )
        .unwrap();
    let d_plain = store.device(&auth_plain).unwrap();
    // Plain non-manager sees only itself in status().devices.
    assert_eq!(
        store.dispatch(&d_plain, "status", &json!({})).unwrap()["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .dispatch(&d_plain, "remove", &json!({ "id": id_a }))
            .unwrap_err()
            .0,
        403
    );
    store
        .dispatch(&d_plain, "remove", &json!({ "id": id_plain }))
        .unwrap();
    assert_eq!(store.device(&auth_plain).unwrap_err().0, 401);

    // Recovery phase 1 encodes a binary BLOB snapshot cleanly to canonical base64url.
    let proof = opaque(32);
    store
        .dispatch(
            &d_a,
            "recovery",
            &json!({
                "previous": Value::Null,
                "proof": proof,
                "publicKey": gen_public_key(),
                "privateKey": opaque(100),
                "key": opaque(64),
                "epoch": 1,
                "revision": 1,
                "box": opaque(32),
            }),
        )
        .unwrap();
    let blob = vec![0x42u8; 96];
    store.write_binary(&d_a, 2, &blob).unwrap();
    let auth_rec = opaque(32);
    let id_rec = store
        .link(
            &auth_rec,
            &json!({ "name": "Recovering", "publicKey": gen_public_key() }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_rec, &account).unwrap();
    let d_rec = store.device(&auth_rec).unwrap();
    let recovered = store
        .dispatch(&d_rec, "recover", &json!({ "proof": proof }))
        .unwrap();
    assert_eq!(recovered["revision"], 3);
    assert_eq!(recovered["box"], URL_SAFE_NO_PAD.encode(&blob));

    // Enforce 32-device cap per account (already have ManagerA + Recovering = 2 active).
    for _ in 0..30 {
        let id = store
            .link(
                &opaque(32),
                &json!({ "name": "Node", "publicKey": gen_public_key() }),
            )
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        store.identify(&id, &account).unwrap();
    }
    let overflow_id = store
        .link(
            &opaque(32),
            &json!({ "name": "Overflow", "publicKey": gen_public_key() }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(store.identify(&overflow_id, &account).unwrap_err().0, 429);
}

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
            let point = sk.public_key().to_sec1_point(false);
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
}

fn link_identified(store: &mut Store, account: &str, opts: Value, now_ms: i64) -> Dev {
    let auth = opaque(32);
    let public_key = opts
        .get("publicKey")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(gen_public_key);
    let mut body = json!({
        "name": &digest(&public_key)[..12],
        "publicKey": public_key,
    });
    if let Some(map) = opts.as_object() {
        for (k, v) in map {
            body[k] = v.clone();
        }
    }
    let linked = store.link_at(&auth, &body, now_ms).unwrap();
    let id = linked["id"].as_str().unwrap().to_owned();
    store
        .identify_at(&id, &digest(account), Tier::default().devices, now_ms)
        .unwrap();
    Dev { id, auth }
}

fn call(store: &mut Store, dev: &Dev, action: &str, body: Value) -> Result<Value> {
    let d = store.device(&dev.auth)?;
    store.dispatch(&d, action, &body, Tier::default())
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
// origin rules, fingerprint labels and idempotent link handling.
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

    assert!(valid_origin("https://host.example.org"));
    assert!(valid_origin("https://host.example.org:8443"));
    assert!(valid_origin("http://localhost:8765"));
    assert!(valid_origin("http://127.0.0.1"));
    assert!(valid_origin("http://[::1]:8765"));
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

    // Only the device fingerprint may appear as a label.
    for bad_name in [&digest(&pk)[..7], "My laptop"] {
        let err = store
            .link_at(&auth, &json!({ "name": bad_name, "publicKey": &pk }), t0)
            .unwrap_err();
        assert_eq!(err.0, 400, "should reject name: {bad_name:?}");
    }

    // Reject web+operator, services on non-operator, duplicate services, webOrigin null.
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "publicKey": &pk, "web": true, "operator": true }),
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
                &json!({ "publicKey": &pk, "services": ["host"] }),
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
                &json!({ "publicKey": &pk, "operator": true, "services": ["host", "host"] }),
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
                &json!({ "publicKey": &pk, "operator": true, "webOrigin": null }),
                t0
            )
            .unwrap_err()
            .0,
        400
    );

    // Idempotent retry returns same expiry; changed parameters or reused auth return 409.
    let first = store
        .link_at(&auth, &json!({ "publicKey": &pk }), t0)
        .unwrap();
    let retry = store
        .link_at(&auth, &json!({ "publicKey": &pk }), t0 + 1000)
        .unwrap();
    assert_eq!(first, retry);
    assert_eq!(
        store
            .link_at(
                &auth,
                &json!({ "operator": true, "publicKey": &pk }),
                t0 + 1000
            )
            .unwrap_err()
            .0,
        409
    );
    assert_eq!(
        store
            .link_at(&auth, &json!({ "publicKey": gen_public_key() }), t0 + 1000)
            .unwrap_err()
            .0,
        409
    );

    // After TTL expiry, link cleans up and allows fresh enrollment with same key.
    let expired_at = first["expires"].as_i64().unwrap();
    assert_eq!(store.device_at(&auth, expired_at).unwrap_err().0, 401);
    let fresh = store
        .link_at(&opaque(32), &json!({ "publicKey": &pk }), expired_at)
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

    let mut store = Store::open(&path, None).unwrap();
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
    assert_eq!(dev["services"], "[]");

    // The legacy NOT NULL name column must no longer prevent new enrollments.
    store
        .link(&opaque(32), &json!({ "publicKey": gen_public_key() }))
        .unwrap();

    drop(store);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// Catches regressions in per-service relay authorization, revocation,
// device removal triggers and host retirement.
#[test]
fn relay_access_native_grants_and_retirement_invariants() {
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
    let client = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": host.id, "trustOperator": true }),
    )
    .unwrap();

    let read = make_route(&host.id, &client.id, "host");
    let tet = make_route(&host.id, &client.id, "tet");
    assert_eq!(
        call(&mut store, &owner, "grant", read.clone())
            .unwrap_err()
            .0,
        403
    );
    assert_eq!(
        call(&mut store, &client, "start", json!({})).unwrap_err().0,
        409
    );
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": client.id, "routes": [read, tet] }),
    )
    .unwrap();

    let read_id = read["id"].as_str().unwrap();
    let tet_id = tet["id"].as_str().unwrap();
    let read_host_auth = read["hostAuth"].as_str().unwrap();
    let read_dev_auth = read["deviceAuth"].as_str().unwrap();
    let tet_dev_auth = tet["deviceAuth"].as_str().unwrap();

    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), Some(tet_id))
            .unwrap(),
        Some("host")
    );
    assert_eq!(
        store.authorize(read_id, Some(read_dev_auth), None).unwrap(),
        Some("device")
    );
    assert_eq!(store.authorize(read_id, None, None).unwrap(), Some("valid"));
    assert_eq!(
        store.authorize(read_id, Some(tet_dev_auth), None).unwrap(),
        None
    );
    assert_eq!(
        call(&mut store, &client, "read", json!({ "revision": 0 }))
            .unwrap_err()
            .0,
        403
    );
    call(&mut store, &owner, "revoke", json!({ "id": tet_id })).unwrap();
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), Some(tet_id))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), None)
            .unwrap(),
        Some("host")
    );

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

    call(&mut store, &owner, "remove", json!({ "id": client.id })).unwrap();
    assert_eq!(
        store
            .authorize(read_id, Some(read_host_auth), None)
            .unwrap(),
        None
    );
    assert_eq!(
        store.authorize(read_id, Some(read_dev_auth), None).unwrap(),
        None
    );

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
    let dev1 = link_identified(&mut store, "one", json!({}), t);
    let dev2 = link_identified(&mut store, "one", json!({}), t);
    let dev3 = link_identified(&mut store, "one", json!({}), t);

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

// A trusted operator cannot approve devices or send invitations back to its manager.
#[test]
fn operator_isolation_and_sidebar_start() {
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
    assert_eq!(
        call(
            &mut store,
            &browser,
            "approve",
            json!({ "id": second.id, "manager": true, "grant": grant })
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(&mut store, &second, "status", json!({})).unwrap(),
        json!({"status":"pending"})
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
        call(&mut store, &browser, "read", json!({ "revision": 0 })).unwrap()["revision"],
        1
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
            .link_at(&auth, &json!({ "publicKey": pk }), t)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let default_tier = Tier::default();
        assert_eq!(
            store
                .identify_at(&id, &other, default_tier.devices, t)
                .unwrap_err()
                .0,
            403
        );

        store
            .identify_at(&id, &allowed, default_tier.devices, t)
            .unwrap();
        let d = store.device(&auth).unwrap();
        let init_raw = vec![0xABu8; 64];
        let init_b64 = URL_SAFE_NO_PAD.encode(&init_raw);
        store
            .dispatch(
                &d,
                "start",
                &json!({ "key": opaque(64), "box": init_b64 }),
                default_tier,
            )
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
            .dispatch(&d, "read", &json!({ "revision": 0 }), default_tier)
            .unwrap();
        assert_eq!(json_read["revision"], 2);
        assert_eq!(json_read["box"], URL_SAFE_NO_PAD.encode(&payload));

        // dispatch_in_transaction works inside an outer BEGIN IMMEDIATE and rolls back cleanly.
        store.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let next_box = opaque(64);
        assert_eq!(
            store
                .dispatch_in_transaction(
                    &d,
                    "write",
                    &json!({ "revision": 2, "box": next_box }),
                    default_tier,
                )
                .unwrap(),
            Value::Null
        );
        // Savepoint error inside outer transaction does not abort the outer transaction.
        assert_eq!(
            store
                .dispatch_in_transaction(
                    &d,
                    "write",
                    &json!({ "revision": 2, "box": next_box }),
                    default_tier,
                )
                .unwrap_err()
                .0,
            409
        );
        store.db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(store.read_binary(&d, 0).unwrap().unwrap().0, 2);

        // Outer commit persists dispatch_in_transaction mutation.
        store.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        store
            .dispatch_in_transaction(
                &d,
                "write",
                &json!({ "revision": 2, "box": next_box }),
                default_tier,
            )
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
// cancellation, the 32-device cap and status visibility filtering.
#[test]
fn removal_invariants_cancel_and_device_cap() {
    let mut store = Store::open(Path::new(":memory:"), None).unwrap();
    let account = digest("one");
    let tier = Tier::default();

    // Sign-in -> first -> connected status transitions via public link/identify wrappers.
    let auth_a = opaque(32);
    let pk_a = gen_public_key();
    let id_a = store.link(&auth_a, &json!({ "publicKey": pk_a })).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store.dispatch(&d_a, "status", &json!({}), tier).unwrap(),
        json!({ "status": "sign-in" })
    );
    store.identify(&id_a, &account, tier.devices).unwrap();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store.dispatch(&d_a, "status", &json!({}), tier).unwrap(),
        json!({ "status": "first" })
    );

    // Reject non-canonical base64url snapshot (len % 4 == 2 with non-zero trailing bits).
    let bad_snapshot = format!("{}B", "A".repeat(41));
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "start",
                &json!({ "key": opaque(64), "box": bad_snapshot }),
                tier,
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
            tier,
        )
        .unwrap();
    // Connected device cannot cancel (409) or remove itself as last manager (409).
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store
            .dispatch(&d_a, "cancel", &json!({}), tier)
            .unwrap_err()
            .0,
        409
    );
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "remove",
                &json!({ "id": id_a, "revision": 1, "box": opaque(32), "keys": [] }),
                tier,
            )
            .unwrap_err()
            .0,
        409
    );

    // Pending device can cancel itself.
    let auth_cancel = opaque(32);
    let id_cancel = store
        .link(&auth_cancel, &json!({ "publicKey": gen_public_key() }))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_cancel, &account, tier.devices).unwrap();
    let d_cancel = store.device(&auth_cancel).unwrap();
    store
        .dispatch(&d_cancel, "cancel", &json!({}), tier)
        .unwrap();
    assert_eq!(store.device(&auth_cancel).unwrap_err().0, 401);

    // Add a second manager WITHOUT sidebar and verify last sidebar reader cannot be removed (409).
    let auth_b = opaque(32);
    let id_b = store
        .link(&auth_b, &json!({ "publicKey": gen_public_key() }))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_b, &account, tier.devices).unwrap();
    let d_a = store.device(&auth_a).unwrap();
    store
        .dispatch(
            &d_a,
            "approve",
            &json!({ "id": id_b, "manager": true }),
            tier,
        )
        .unwrap();
    let d_a = store.device(&auth_a).unwrap();
    assert_eq!(
        store
            .dispatch(
                &d_a,
                "remove",
                &json!({ "id": id_a, "revision": 1, "box": opaque(32), "keys": [] }),
                tier,
            )
            .unwrap_err()
            .0,
        409
    );

    // Manager B approves an operator.
    let auth_op = opaque(32);
    let id_op = store
        .link(
            &auth_op,
            &json!({ "publicKey": gen_public_key(), "operator": true, "services": ["host"] }),
        )
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_op, &account, tier.devices).unwrap();
    let d_b = store.device(&auth_b).unwrap();
    store
        .dispatch(
            &d_b,
            "approve",
            &json!({ "id": id_op, "trustOperator": true }),
            tier,
        )
        .unwrap();

    // Operator sees only itself and its approver in status().devices.
    let d_op = store.device(&auth_op).unwrap();
    let op_devices = store.dispatch(&d_op, "status", &json!({}), tier).unwrap()["devices"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(op_devices.len(), 2);

    // Non-manager can remove itself.
    let auth_plain = opaque(32);
    let id_plain = store
        .link(&auth_plain, &json!({ "publicKey": gen_public_key() }))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    store.identify(&id_plain, &account, tier.devices).unwrap();
    store
        .dispatch(
            &d_b,
            "approve",
            &json!({ "id": id_plain, "routes": [make_route(&id_op, &id_plain, "host")] }),
            tier,
        )
        .unwrap();
    let d_plain = store.device(&auth_plain).unwrap();
    // Plain non-manager sees only itself in status().devices.
    assert_eq!(
        store
            .dispatch(&d_plain, "status", &json!({}), tier)
            .unwrap()["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .dispatch(&d_plain, "remove", &json!({ "id": id_a }), tier)
            .unwrap_err()
            .0,
        403
    );
    store
        .dispatch(&d_plain, "remove", &json!({ "id": id_plain }), tier)
        .unwrap();
    assert_eq!(store.device(&auth_plain).unwrap_err().0, 401);

    // Removing Manager B also removes the approved operator.
    store
        .dispatch(&d_a, "remove", &json!({ "id": id_b }), tier)
        .unwrap();
    assert_eq!(store.device(&auth_op).unwrap_err().0, 401);

    // Only Manager A remains.
    for _ in 1..tier.devices {
        let id = store
            .link(&opaque(32), &json!({ "publicKey": gen_public_key() }))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        store.identify(&id, &account, tier.devices).unwrap();
    }
    let overflow_id = store
        .link(&opaque(32), &json!({ "publicKey": gen_public_key() }))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        store
            .identify(&overflow_id, &account, tier.devices)
            .unwrap_err()
            .0,
        429
    );
    // A higher tier device cap immediately admits the extra device.
    store
        .identify(&overflow_id, &account, tier.devices + 1)
        .unwrap();
}

// A second signup or a fresh session after losing every manager cannot claim an existing vault.
#[test]
fn vault_ownership_survives_account_reset() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let owner = link_identified(&mut store, "owner", json!({}), now());
    let other = link_identified(&mut store, "other", json!({}), now());
    let original = json!({"box": opaque(128)});
    let replacement = json!({"box": opaque(128)});
    for (dev, sealed) in [(&owner, &original), (&other, &replacement)] {
        call(&mut store, dev, "start", json!({}))?;
        let d = store.device(&dev.auth)?;
        assert_eq!(store.vault(&d, &json!({}))?, json!({"box":null}));
        store.vault(&d, sealed)?;
        assert_eq!(store.vault(&d, sealed).unwrap_err().0, 409);
    }
    assert_eq!(store.block(&digest("other"), &owner.id).unwrap_err().0, 404);
    store.block(&digest("owner"), &owner.id)?;
    assert_eq!(store.device(&owner.auth).unwrap_err().0, 401);
    let next = link_identified(&mut store, "owner", json!({}), now());
    assert_eq!(
        call(&mut store, &next, "start", json!({})).unwrap_err().0,
        409
    );
    let pending = store.device(&next.auth)?;
    assert_eq!(store.vault(&pending, &replacement).unwrap_err().0, 403);
    assert_eq!(store.vault(&pending, &json!({}))?, original);
    assert_eq!(
        store.vault(&store.device(&other.auth)?, &json!({}))?,
        replacement
    );
    Ok(())
}

// Catches regressions in first-class storage service grants across multiple storage hosts, clients, temporary tabs and operator peers.
#[test]
fn storage_service_grants_for_clients_and_operators() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({}))?;
    let other_mgr = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": other_mgr.id, "manager": true }),
    )?;

    let storage_a = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["storage"] }),
        t,
    );
    let storage_b = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["storage"] }),
        t,
    );
    let home = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tet", "storage"] }),
        t,
    );
    let worker = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host", "tools"] }),
        t,
    );
    let other_worker = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host"] }),
        t,
    );
    for op in [&storage_a, &storage_b, &home, &worker] {
        call(
            &mut store,
            &owner,
            "approve",
            json!({ "id": op.id, "trustOperator": true }),
        )?;
    }
    call(
        &mut store,
        &other_mgr,
        "approve",
        json!({ "id": other_worker.id, "trustOperator": true }),
    )?;

    let client = link_identified(&mut store, "one", json!({}), t);
    let temp = link_identified(&mut store, "one", json!({}), t);

    // Client and temporary web tab can receive storage routes from multiple storage hosts without triggering single-home conflicts.
    call(
        &mut store,
        &owner,
        "approve",
        json!({
            "id": client.id,
            "routes": [
                make_route(&storage_a.id, &client.id, "storage"),
                make_route(&storage_b.id, &client.id, "storage"),
                make_route(&home.id, &client.id, "storage"),
            ]
        }),
    )?;
    call(
        &mut store,
        &owner,
        "approve",
        json!({
            "id": temp.id,
            "temporary": true,
            "routes": [make_route(&storage_a.id, &temp.id, "storage")]
        }),
    )?;

    // Tet home and paired execution hosts approved by the same manager can connect 1-hop to storage hosts.
    call(
        &mut store,
        &owner,
        "grant",
        make_route(&storage_a.id, &home.id, "storage"),
    )?;
    call(
        &mut store,
        &owner,
        "grant",
        make_route(&storage_a.id, &worker.id, "storage"),
    )?;

    // Reject storage-only peer as client, operator approved by another manager, and non-storage host.
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&storage_a.id, &storage_b.id, "storage")
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&storage_a.id, &other_worker.id, "storage")
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&worker.id, &client.id, "storage")
        )
        .unwrap_err()
        .0,
        403
    );
    Ok(())
}

// Catches regressions in elevated host-management (`manage`) route grants, host eligibility, uniqueness, and rejection of temporary/operator/storage/cross-manager grants.
#[test]
fn manage_service_grants_and_boundaries() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({}))?;
    let other_mgr = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": other_mgr.id, "manager": true }),
    )?;

    let worker = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host", "tools"] }),
        t,
    );
    let home = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["tet"] }),
        t,
    );
    let storage = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["storage"] }),
        t,
    );
    for op in [&worker, &home, &storage] {
        call(
            &mut store,
            &owner,
            "approve",
            json!({ "id": op.id, "trustOperator": true }),
        )?;
    }

    let browser = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({
            "id": browser.id,
            "routes": [
                make_route(&worker.id, &browser.id, "host"),
                make_route(&home.id, &browser.id, "tet"),
            ]
        }),
    )?;
    let other_client = link_identified(&mut store, "one", json!({}), t);
    let other_op = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host"] }),
        t,
    );
    call(
        &mut store,
        &other_mgr,
        "approve",
        json!({ "id": other_op.id, "trustOperator": true }),
    )?;
    call(
        &mut store,
        &other_mgr,
        "approve",
        json!({ "id": other_client.id, "routes": [make_route(&other_op.id, &other_client.id, "host")] }),
    )?;

    // Existing host/tet operators accept separate `manage` grants alongside `host`/`tet` without re-pairing or single-home conflicts.
    let worker_manage = make_route(&worker.id, &browser.id, "manage");
    let home_manage = make_route(&home.id, &browser.id, "manage");
    let owner_manage = make_route(&worker.id, &owner.id, "manage");
    call(&mut store, &owner, "grant", worker_manage.clone())?;
    call(&mut store, &owner, "grant", home_manage.clone())?;
    call(&mut store, &owner, "grant", owner_manage)?;

    // Duplicate (host, device, manage) conflicts with 409.
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&worker.id, &browser.id, "manage")
        )
        .unwrap_err()
        .0,
        409
    );

    // Reject storage-only hosts, operator recipients, temporary approvals, tetRouteId, non-managers, and recipients approved by another manager.
    let temp = link_identified(&mut store, "one", json!({}), t);
    assert_eq!(
        call(
            &mut store,
            &owner,
            "approve",
            json!({
                "id": temp.id,
                "temporary": true,
                "routes": [make_route(&worker.id, &temp.id, "manage")]
            })
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&storage.id, &browser.id, "manage")
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&worker.id, &home.id, "manage")
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &owner,
            "grant",
            make_route(&worker.id, &other_client.id, "manage")
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(
        call(
            &mut store,
            &browser,
            "grant",
            make_route(&worker.id, &browser.id, "manage")
        )
        .unwrap_err()
        .0,
        400
    );
    let mut with_parent = make_route(&home.id, &browser.id, "manage");
    with_parent["tetRouteId"] = json!(opaque(32));
    assert_eq!(
        call(&mut store, &owner, "grant", with_parent)
            .unwrap_err()
            .0,
        400
    );

    for refused in [&owner, &browser, &worker, &storage] {
        assert_eq!(
            call(&mut store, refused, "contactonly", json!({}))
                .unwrap_err()
                .0,
            403
        );
    }
    let contact = home_manage["id"].as_str().unwrap();
    assert!(store.authorize(contact, None, None)?.is_some());
    for _ in 0..2 {
        call(&mut store, &home, "contactonly", json!({}))?;
        assert!(store.authorize(contact, None, None)?.is_none());
        assert!(
            store
                .authorize(worker_manage["id"].as_str().unwrap(), None, None)?
                .is_some()
        );
    }
    let modern = call(&mut store, &browser, "status", json!({"contactOnly":1}))?;
    assert_eq!(modern["contactOnly"], json!([home.id]));
    let list = modern["routes"].as_array().unwrap();
    assert!(
        list.iter()
            .any(|r| r["host"] == home.id && r["service"] == "tet")
    );
    assert!(!list.iter().any(|r| r["id"] == contact));
    let legacy = call(&mut store, &browser, "status", json!({}))?;
    assert!(
        legacy["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == contact && r["contactOnly"] == true)
    );
    let stale = make_route(&home.id, &owner.id, "manage");
    call(&mut store, &owner, "grant", stale.clone())?;
    assert!(
        store
            .authorize(stale["id"].as_str().unwrap(), None, None)?
            .is_none()
    );
    let operator = call(&mut store, &home, "status", json!({}))?;
    assert!(
        !operator["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["service"] == "manage")
    );

    // Revoking `manage` retires only the management route while preserving everyday `host` access.
    call(
        &mut store,
        &owner,
        "revoke",
        json!({ "id": worker_manage["id"] }),
    )?;
    let status = call(&mut store, &browser, "status", json!({}))?;
    let active_services: Vec<&str> = status["routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["host"] == worker.id && r["pending"] == false)
        .filter_map(|r| r["service"].as_str())
        .collect();
    assert_eq!(active_services, vec!["host"]);
    Ok(())
}

// Catches a push token that outlives its device, block or session, a token
// taken over from another account or kept by the older device of the same
// account, a late APNs 410 ending a newer registration, or a recipient reached
// without a live host or Tet route from an unblocked sending operator.
#[test]
fn push_tokens_follow_devices_and_live_routes() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({}))?;
    let host = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host", "tet"] }),
        t,
    );
    let other = link_identified(
        &mut store,
        "one",
        json!({ "operator": true, "services": ["host", "storage"] }),
        t,
    );
    for op in [&host, &other] {
        call(
            &mut store,
            &owner,
            "approve",
            json!({ "id": op.id, "trustOperator": true }),
        )?;
    }
    let route = make_route(&host.id, &owner.id, "host");
    call(&mut store, &owner, "grant", route.clone())?;
    call(
        &mut store,
        &owner,
        "grant",
        make_route(&other.id, &owner.id, "storage"),
    )?;
    let register = |store: &mut Store, dev: &Dev, body: Value| {
        let d = store.device(&dev.auth)?;
        store.register_push(&d, &body)
    };
    let held = |store: &Store, dev: &Dev| -> Result<i64> {
        Ok(store.db.query_row(
            "SELECT COUNT(*) FROM push_tokens WHERE device=?",
            [&dev.id],
            |r| r.get(0),
        )?)
    };
    let first = "AB".repeat(32);
    let body =
        json!({ "token": first, "environment": "production", "bundleId": "com.nostreka.ai" });
    for (key, value) in [
        ("token", json!("zz".repeat(32))),
        ("token", json!("ab")),
        ("environment", json!("sandbox")),
        ("bundleId", json!("com/nostreka")),
        ("extra", json!(true)),
    ] {
        let mut bad = body.clone();
        bad[key] = value;
        assert_eq!(register(&mut store, &owner, bad).unwrap_err().0, 400);
    }
    register(&mut store, &owner, body.clone())?;
    let target = store.push_target(&host.id, &owner.id)?.unwrap();
    assert_eq!(target.token, first.to_ascii_lowercase());
    assert!(target.production);
    assert_eq!(target.topic, "com.nostreka.ai");

    // A replacement keeps one row per device. A device taking over a token removes the older holder.
    let second = "cd".repeat(32);
    register(
        &mut store,
        &owner,
        json!({ "token": second, "environment": "development", "bundleId": "com.nostreka.dev" }),
    )?;
    let target = store.push_target(&host.id, &owner.id)?.unwrap();
    assert_eq!(
        (target.token.as_str(), target.production),
        (second.as_str(), false)
    );
    assert_eq!(held(&store, &owner)?, 1);
    let phone = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": phone.id, "session": true, "routes": [make_route(&host.id, &phone.id, "tet")] }),
    )?;
    register(
        &mut store,
        &phone,
        json!({ "token": second, "environment": "development", "bundleId": "com.nostreka.ai" }),
    )?;
    assert_eq!(held(&store, &owner)?, 0);
    register(&mut store, &owner, body.clone())?;

    // Only the route host may notify, and only over a host or Tet route, not storage.
    assert!(store.push_target(&other.id, &owner.id)?.is_none());
    assert!(store.push_target(&host.id, &phone.id)?.is_some());

    // Another account cannot take the token over, and the holder keeps it.
    let stranger = link_identified(&mut store, "two", json!({}), t);
    call(&mut store, &stranger, "start", json!({}))?;
    assert_eq!(
        register(&mut store, &stranger, body.clone()).unwrap_err().0,
        409
    );
    assert_eq!(
        store.push_target(&host.id, &owner.id)?.unwrap().token,
        first.to_ascii_lowercase()
    );

    // A late 410 ends only the registration it answered, not a newer one of the same token.
    let stale = store.push_target(&host.id, &owner.id)?.unwrap().id;
    register(
        &mut store,
        &owner,
        json!({ "token": first, "environment": "development", "bundleId": "com.nostreka.ai" }),
    )?;
    store.expire_push(stale)?;
    let fresh = store.push_target(&host.id, &owner.id)?.unwrap();
    assert!(fresh.id != stale && !fresh.production);
    store.expire_push(fresh.id)?;
    assert_eq!(held(&store, &owner)?, 0);
    register(&mut store, &owner, body.clone())?;

    // A pending route stops delivery and a block drops the token.
    call(&mut store, &owner, "revoke", json!({ "id": route["id"] }))?;
    assert!(store.push_target(&host.id, &owner.id)?.is_none());
    let tablet = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": tablet.id, "routes": [make_route(&host.id, &tablet.id, "host")] }),
    )?;
    register(
        &mut store,
        &tablet,
        json!({ "token": "ef".repeat(32), "environment": "production", "bundleId": "com.nostreka.ai" }),
    )?;
    store.block(&digest("one"), &tablet.id)?;
    assert!(store.push_target(&host.id, &tablet.id)?.is_none());
    assert_eq!(held(&store, &tablet)?, 0);

    // Removing the device or expiring its session deletes the token.
    let laptop = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": laptop.id, "routes": [make_route(&host.id, &laptop.id, "host")] }),
    )?;
    register(
        &mut store,
        &laptop,
        json!({ "token": "01".repeat(32), "environment": "production", "bundleId": "com.nostreka.ai" }),
    )?;
    call(&mut store, &owner, "remove", json!({ "id": laptop.id }))?;
    assert_eq!(held(&store, &laptop)?, 0);
    store.expire_access(t + 31 * 24 * 3_600_000)?;
    assert_eq!(held(&store, &phone)?, 0);
    assert_eq!(held(&store, &owner)?, 1);
    store.unregister_push(&store.device(&owner.auth)?)?;
    assert_eq!(held(&store, &owner)?, 0);
    register(&mut store, &stranger, body)?;
    Ok(())
}

fn gen_keypair() -> (p256::ecdsa::SigningKey, String) {
    loop {
        let raw: [u8; 32] = rand::random();
        if let Ok(sk) = SecretKey::from_slice(&raw) {
            let public_key =
                URL_SAFE_NO_PAD.encode(sk.public_key().to_sec1_point(false).as_bytes());
            return (p256::ecdsa::SigningKey::from(sk), public_key);
        }
    }
}

fn sign_owner_block(
    signing_key: &p256::ecdsa::SigningKey,
    public_key: &str,
    instance: &str,
    owner: &str,
    target: &str,
) -> Value {
    use p256::ecdsa::signature::Signer;
    let payload = serde_json::to_vec(&["nostreka/owner-block/1", instance, owner, target]).unwrap();
    let sig: Signature = signing_key.sign(&payload);
    json!({
        "instance": instance,
        "owner": owner,
        "target": target,
        "publicKey": public_key,
        "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    })
}

#[test]
fn verify_owner_block_checks_format_fingerprint_and_signature() -> Result<()> {
    use p256::ecdsa::signature::Signer;
    let (sk, pk) = gen_keypair();
    let owner = device_id(&pk)?;
    let instance = opaque(32);
    let target = opaque(32);

    // Valid signature verifies, including both low-S and high-S raw r||s signatures (WebCrypto does not normalize s).
    let payload = serde_json::to_vec(&["nostreka/owner-block/1", &instance, &owner, &target])?;
    let sig: Signature = sk.sign(&payload);
    let low_s = sig.normalize_s();
    let (r, s) = low_s.split_scalars();
    let high_s = Signature::from_scalars(*r, -*s).unwrap();
    for variant in [low_s, high_s] {
        let body = json!({
            "instance": instance,
            "owner": owner,
            "target": target,
            "publicKey": pk,
            "signature": URL_SAFE_NO_PAD.encode(variant.to_bytes()),
        });
        let verified = verify_owner_block(&body)?;
        assert_eq!(verified.owner, owner);
        assert_eq!(verified.target, target);
    }

    // Extra field, missing field, invalid IDs, fingerprint mismatch, malformed signature -> 400.
    let valid = sign_owner_block(&sk, &pk, &instance, &owner, &target);
    let mut extra = valid.clone();
    extra["extra"] = json!(true);
    assert_eq!(verify_owner_block(&extra).unwrap_err().0, 400);

    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("target");
    assert_eq!(verify_owner_block(&missing).unwrap_err().0, 400);

    let mut wrong_owner = valid.clone();
    wrong_owner["owner"] = json!(opaque(32));
    assert_eq!(verify_owner_block(&wrong_owner).unwrap_err().0, 400);

    let mut bad_sig_len = valid.clone();
    bad_sig_len["signature"] = json!(opaque(32));
    assert_eq!(verify_owner_block(&bad_sig_len).unwrap_err().0, 400);

    // Tampered target or wrong signing key -> 401.
    let mut tampered = valid.clone();
    tampered["target"] = json!(opaque(32));
    assert_eq!(verify_owner_block(&tampered).unwrap_err().0, 401);

    let (other_sk, _) = gen_keypair();
    let wrong_key = sign_owner_block(&other_sk, &pk, &instance, &owner, &target);
    assert_eq!(verify_owner_block(&wrong_key).unwrap_err().0, 401);
    Ok(())
}

#[test]
fn owner_block_account_requires_active_vaulted_manager() -> Result<()> {
    let db_path = temp_db_path("owner-block");
    let mut store = Store::open(&db_path, None)?;
    let t = now();
    let owner_pk = gen_public_key();
    let owner = link_identified(&mut store, "one", json!({ "publicKey": owner_pk }), t);
    // Pending owner is rejected.
    assert_eq!(
        store
            .owner_block_account(&owner.id, &owner_pk)
            .unwrap_err()
            .0,
        401
    );
    call(&mut store, &owner, "start", json!({}))?;
    // Active but non-vaulted manager is rejected.
    assert_eq!(
        store
            .owner_block_account(&owner.id, &owner_pk)
            .unwrap_err()
            .0,
        403
    );

    // Adopt moves owner key into vault (vaulted=1) and promotes a non-manager replacement.
    let comp_pk = gen_public_key();
    let computer = link_identified(&mut store, "one", json!({ "publicKey": comp_pk }), t);
    call(
        &mut store,
        &owner,
        "adopt",
        json!({ "id": computer.id, "routes": [] }),
    )?;
    assert_eq!(
        store.owner_block_account(&owner.id, &owner_pk)?,
        digest("one")
    );
    // Stored publicKey mismatch is rejected.
    assert_eq!(
        store
            .owner_block_account(&owner.id, &comp_pk)
            .unwrap_err()
            .0,
        401
    );
    // Non-manager active device is rejected.
    assert_eq!(
        store
            .owner_block_account(&computer.id, &comp_pk)
            .unwrap_err()
            .0,
        403
    );
    // Blocked device is rejected.
    store.block(&digest("one"), &computer.id)?;
    assert_eq!(
        store
            .owner_block_account(&computer.id, &comp_pk)
            .unwrap_err()
            .0,
        401
    );

    // Account restriction (CONNECT_ALLOWED_ACCOUNT_ID) is enforced.
    let restricted = Store::open(&db_path, Some(digest("other")))?;
    assert_eq!(
        restricted
            .owner_block_account(&owner.id, &owner_pk)
            .unwrap_err()
            .0,
        403
    );
    let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    Ok(())
}

#[test]
fn phone_key_tracks_vault_salt_and_clears_on_rekey_or_block() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({}))?;
    let phone = link_identified(&mut store, "one", json!({}), t);
    let desktop = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": phone.id, "session": true }),
    )?;
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": desktop.id, "fleetBox": URL_SAFE_NO_PAD.encode([7u8; 64]) }),
    )?;

    let mut vault1_bytes = vec![1u8; 64];
    vault1_bytes[..32].fill(11);
    let vault1 = URL_SAFE_NO_PAD.encode(&vault1_bytes);
    let salt1 = URL_SAFE_NO_PAD.encode(&vault1_bytes[..32]);
    let owner_dev = store.device(&owner.auth)?;
    store.vault(&owner_dev, &json!({ "box": vault1 }))?;

    let phone_dev = store.device(&phone.auth)?;
    // Wrong salt is rejected.
    let bad_salt = URL_SAFE_NO_PAD.encode([99u8; 32]);
    assert_eq!(
        store
            .set_phone_key(
                &phone_dev,
                &json!({ "biometry": "face-id", "salt": bad_salt })
            )
            .unwrap_err()
            .0,
        409
    );
    assert!(store.set_phone_key(&phone_dev, &json!({ "biometry": "face-id", "salt": salt1 }))?);

    // Desktop overview sees phoneKey on the phone.
    let desktop_status = call(&mut store, &desktop, "status", json!({ "overview": true }))?;
    let phone_row = desktop_status["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == phone.id)
        .unwrap();
    assert_eq!(phone_row["phoneKey"], "face-id");

    // Rekeying the vault with a new salt invalidates phoneKey automatically and records a fleetEvent.
    let mut vault2_bytes = vec![2u8; 64];
    vault2_bytes[..32].fill(22);
    let vault2 = URL_SAFE_NO_PAD.encode(&vault2_bytes);
    store.vault(
        &owner_dev,
        &json!({ "box": vault2, "previous": digest(&vault1), "rekey": true, "actorId": phone.id }),
    )?;
    let desktop_status = call(&mut store, &desktop, "status", json!({ "overview": true }))?;
    let phone_row = desktop_status["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == phone.id)
        .unwrap();
    assert!(phone_row.get("phoneKey").is_none());
    let events = desktop_status["fleetEvents"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "passphrase-changed" && e["actorId"] == phone.id)
    );

    // Re-enabling with new salt works, and blocking the phone removes phoneKey.
    let salt2 = URL_SAFE_NO_PAD.encode(&vault2_bytes[..32]);
    assert!(store.set_phone_key(
        &phone_dev,
        &json!({ "biometry": "biometric", "salt": salt2 })
    )?);
    store.block(&digest("one"), &phone.id)?;
    let desktop_status = call(&mut store, &desktop, "status", json!({ "overview": true }))?;
    let phone_row = desktop_status["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == phone.id)
        .unwrap();
    assert!(phone_row.get("phoneKey").is_none());
    Ok(())
}

#[test]
fn phone_approval_delivers_fleet_box_and_notifies_other_devices() -> Result<()> {
    let mut store = Store::open(Path::new(":memory:"), None)?;
    let t = now();
    let owner = link_identified(&mut store, "one", json!({}), t);
    call(&mut store, &owner, "start", json!({}))?;
    let phone = link_identified(&mut store, "one", json!({}), t);
    let desktop = link_identified(&mut store, "one", json!({}), t);
    let new_web = link_identified(&mut store, "one", json!({}), t);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": phone.id, "session": true }),
    )?;
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": desktop.id, "fleetBox": URL_SAFE_NO_PAD.encode([5u8; 64]) }),
    )?;

    let handoff = URL_SAFE_NO_PAD.encode([42u8; 64]);
    call(
        &mut store,
        &owner,
        "approve",
        json!({ "id": new_web.id, "session": true, "fleetBox": handoff, "actorId": phone.id }),
    )?;

    // The newly approved web device receives its fleetBox and can clear it.
    let web_status = call(&mut store, &new_web, "status", json!({}))?;
    assert_eq!(web_status["fleetBox"]["box"], handoff);
    assert_eq!(
        web_status["fleetBox"]["sender"],
        store.device(&owner.auth)?["publicKey"]
    );
    let web_dev = store.device(&new_web.auth)?;
    store.clear_fleet_box(&web_dev)?;
    let web_status = call(&mut store, &new_web, "status", json!({}))?;
    assert!(web_status.get("fleetBox").is_none());

    // Desktop sees the device-added event for new_web (acted by phone), while phone and new_web do not.
    let desktop_status = call(&mut store, &desktop, "status", json!({ "overview": true }))?;
    let events = desktop_status["fleetEvents"].as_array().unwrap();
    assert!(events.iter().any(|e| e["kind"] == "device-added"
        && e["deviceId"] == new_web.id
        && e["actorId"] == phone.id));

    let phone_status = call(&mut store, &phone, "status", json!({}))?;
    assert!(
        phone_status["fleetEvents"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|e| e["deviceId"] != new_web.id)
    );
    // It joined last, so nothing that happened before concerns it.
    assert!(web_status.get("fleetEvents").is_none());

    // A computer that changes the passphrase does not notify anyone, itself included.
    let owner_dev = store.device(&owner.auth)?;
    let vault = |byte: u8| URL_SAFE_NO_PAD.encode([byte; 64]);
    store.vault(&owner_dev, &json!({ "box": vault(1) }))?;
    store.vault(
        &owner_dev,
        &json!({ "box": vault(2), "previous": digest(&vault(1)), "rekey": true }),
    )?;
    let web_status = call(&mut store, &new_web, "status", json!({}))?;
    assert!(web_status.get("fleetEvents").is_none());
    Ok(())
}

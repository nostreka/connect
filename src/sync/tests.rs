// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::random;

// An offline manager or a missing block must not strand the account between formats.
#[test]
fn conversion_fences_legacy_clients_only_after_publication() -> Result<()> {
    let mut store = Store::open(":memory:".as_ref(), None)?;
    init(&store.db)?;
    let account = random();
    let old = random();
    store.db.execute(
        "INSERT INTO accounts(id,revision,epoch,box) VALUES(?,7,3,?)",
        [&account, &old],
    )?;
    let add = |reader: bool| -> Result<Value> {
        let auth = random();
        store.db.execute(
            "INSERT INTO devices(id,auth,publicKey,account,manager,keyBox,keySender)
            VALUES(?,?,?,?,1,?,?)",
            params![
                random(),
                auth,
                random(),
                account,
                reader.then(random),
                random()
            ],
        )?;
        store.device(&auth)
    };
    let writer = add(true)?;
    let manager = add(false)?;
    let mut status = json!({});
    declare(&store.db, &writer, &json!({"sync":2}))?;
    decorate(&store.db, &writer, &mut status)?;
    assert!(status["sync"]["convert"].is_null());
    declare(&store.db, &manager, &json!({"sync":2}))?;
    decorate(&store.db, &writer, &mut status)?;
    let id = random();
    let tier = Tier::default();
    let commit = json!({"op":"convert", "convert":status["sync"]["convert"],
                        "revision":7,"epoch":3,"live":[id],"box":random()});
    assert!(matches!(
        handle(&mut store, &writer, "commit", &commit, None, tier),
        Err(Error(409))
    ));
    guard(&store.db, &writer, "read", &json!({}))?;
    assert_eq!(
        store.dispatch(&writer, "read", &json!({"revision":0}), tier)?["box"],
        old
    );
    let upload = [id.as_bytes(), &[42; 48]].concat();
    handle(
        &mut store,
        &writer,
        "stage",
        &json!({}),
        Some(&upload),
        tier,
    )?;
    declare(&store.db, &manager, &json!({}))?;
    assert!(matches!(
        handle(&mut store, &writer, "commit", &commit, None, tier),
        Err(Error(409))
    ));
    declare(&store.db, &manager, &json!({"sync":2}))?;
    handle(&mut store, &writer, "commit", &commit, None, tier)?;
    for action in ["read", "write"] {
        assert_eq!(
            guard(&store.db, &writer, action, &json!({})).unwrap_err().0,
            426
        );
    }
    let Reply::Json(head) = handle(
        &mut store,
        &writer,
        "head",
        &json!({"revision":0}),
        None,
        tier,
    )?
    else {
        panic!()
    };
    assert_eq!(head["box"], commit["box"]);
    assert_eq!(head["revision"], 8);
    assert_eq!(head["epoch"], 3);
    let Reply::Binary(block) = handle(&mut store, &writer, "block", &json!({"id":id}), None, tier)?
    else {
        panic!()
    };
    assert_eq!(block, upload[43..]);
    // The global ceiling includes legacy snapshots, manifests and staged
    // blocks. Rejected growth leaves the counter and account unchanged.
    let used =
        |db: &Connection| db.query_row("SELECT bytes FROM sync_usage", [], |r| r.get::<_, i64>(0));
    assert_eq!(used(&store.db)?, 43 + 48);
    let limit = 16_384 * MIB;
    store.db.execute("UPDATE sync_usage SET bytes=?", [limit])?;
    let error = store
        .db
        .execute("UPDATE accounts SET box=zeroblob(44)", [])
        .unwrap_err();
    assert_eq!(Error::from(error).0, 429);
    assert_eq!(used(&store.db)?, limit);
    store
        .db
        .execute("UPDATE accounts SET box=zeroblob(23)", [])?;
    assert_eq!(used(&store.db)?, limit - 20);
    Ok(())
}

// A proof from the old protocol cannot turn a pending device into a reader after migration.
#[test]
fn retired_recovery_preserves_only_authorized_sync() -> Result<()> {
    let mut store = Store::open(":memory:".as_ref(), None)?;
    let account = random();
    let owner = random();
    let pending = random();
    let manifest = random();
    let block = random();
    init(&store.db)?;
    store
        .db
        .execute_batch("ALTER TABLE sync_support ADD COLUMN recovering INTEGER")?;
    store.db.execute(
        "INSERT INTO accounts(id,revision,epoch,box) VALUES(?,7,3,?)",
        [&account, &manifest],
    )?;
    for (id, manager) in [(&owner, true), (&pending, false)] {
        store.db.execute(
            "INSERT INTO devices(id,auth,publicKey,account,manager,keyBox,expires)
             VALUES(?1,?1,?2,?3,?4,?5,?6)",
            params![
                id,
                random(),
                account,
                manager,
                manager.then(random),
                (!manager).then(|| now() + 60000)
            ],
        )?;
        store.db.execute(
            "INSERT INTO sync_support VALUES(?,?)",
            params![id, (!manager).then_some(7)],
        )?;
    }
    store
        .db
        .execute("INSERT INTO sync_heads VALUES(?)", [&account])?;
    store.db.execute(
        "INSERT INTO sync_blocks(account,id,data) VALUES(?,?,zeroblob(48))",
        [&account, &block],
    )?;
    init(&store.db)?;
    assert_eq!(store.device(&pending).unwrap_err().0, 401);
    supported(&store.db, &owner)?;

    let writer = store.device(&owner)?;
    let id = random();
    store.db.execute(
        "INSERT INTO devices(id,auth,publicKey,account,expires) VALUES(?1,?1,?2,?3,?4)",
        params![id, random(), account, now() + 60000],
    )?;
    let device = store.device(&id)?;
    declare(&store.db, &device, &json!({"sync":2}))?;
    let upload = [random().as_bytes(), &[42; 48]].concat();
    let mut commit = json!({"op":"recover", "revision":7,"epoch":3,"live":[block],"box":random(),
                             "id":id, "key":"A".repeat(88)});
    let tier = Tier::default();
    for (action, body, data) in [
        ("head", json!({"proof":random()}), None),
        ("block", json!({"id":block}), None),
        ("stage", json!({}), Some(upload.as_slice())),
        ("commit", commit.clone(), None),
    ] {
        assert!(matches!(
            handle(&mut store, &device, action, &body, data, tier),
            Err(Error(403))
        ));
    }
    for op in ["recover", "recovery"] {
        commit["op"] = json!(op);
        assert!(matches!(
            handle(&mut store, &writer, "commit", &commit, None, tier),
            Err(Error(400))
        ));
    }
    let Reply::Json(head) = handle(
        &mut store,
        &writer,
        "head",
        &json!({"revision":0}),
        None,
        tier,
    )?
    else {
        panic!()
    };
    assert_eq!(head["box"], manifest);
    commit["op"] = json!("approve");
    let mut obsolete = commit.clone();
    obsolete["grant"] = json!({"id":random(), "box":random()});
    assert!(matches!(
        handle(&mut store, &writer, "commit", &obsolete, None, tier),
        Err(Error(403))
    ));
    handle(&mut store, &writer, "commit", &commit, None, tier)?;
    let reader = store.device(&id)?;
    let Reply::Json(head) = handle(
        &mut store,
        &reader,
        "head",
        &json!({"revision":0}),
        None,
        tier,
    )?
    else {
        panic!()
    };
    assert_eq!(head["key"]["box"], commit["key"]);
    assert_eq!(head["revision"], 8);
    assert_eq!(head["epoch"], 3);
    assert!(
        matches!(handle(&mut store, &reader, "block", &json!({"id":block}), None, tier)?, Reply::Binary(b) if b == [0; 48])
    );
    Ok(())
}

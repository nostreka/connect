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
            "INSERT INTO devices(id,auth,publicKey,name,account,manager,keyBox,keySender)
            VALUES(?,?,?,'fixture',?,1,?,?)",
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
    let commit = json!({"op":"convert", "convert":status["sync"]["convert"],
                        "revision":7,"epoch":3,"live":[id],"box":random()});
    assert!(matches!(
        handle(&mut store, &writer, "commit", &commit, None),
        Err(Error(409))
    ));
    guard(&store.db, &writer, "read", &json!({}))?;
    assert_eq!(
        store.dispatch(&writer, "read", &json!({"revision":0}))?["box"],
        old
    );
    let upload = [id.as_bytes(), &[42; 48]].concat();
    handle(&mut store, &writer, "stage", &json!({}), Some(&upload))?;
    declare(&store.db, &manager, &json!({}))?;
    assert!(matches!(
        handle(&mut store, &writer, "commit", &commit, None),
        Err(Error(409))
    ));
    declare(&store.db, &manager, &json!({"sync":2}))?;
    handle(&mut store, &writer, "commit", &commit, None)?;
    for action in ["read", "write", "recover", "recovery"] {
        assert_eq!(
            guard(&store.db, &writer, action, &json!({})).unwrap_err().0,
            426
        );
    }
    let Reply::Json(head) = handle(&mut store, &writer, "head", &json!({"revision":0}), None)?
    else {
        panic!()
    };
    assert_eq!(head["box"], commit["box"]);
    assert_eq!(head["revision"], 8);
    assert_eq!(head["epoch"], 3);
    let Reply::Binary(block) = handle(&mut store, &writer, "block", &json!({"id":id}), None)?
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

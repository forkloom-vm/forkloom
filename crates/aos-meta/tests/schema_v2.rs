//! Schema 2 keys timelines by owner. `data/meta-v0.2.0.json` holds the rows of a metadata
//! database written by the v0.2.0 code: alice's timeline `main` and bob's `dev`.

mod common;

use std::collections::BTreeMap;

use aos_meta::{FrameDurability, IdempotencyKey, ManagedObject, MetaError, ObjectKind};
use aos_types::FrameId;
use common::{Harness, boot_a};
use redb::{Database, ReadableTable, TableDefinition};
use serde_json::{Value, json};

type Rows = BTreeMap<String, BTreeMap<String, Value>>;

fn def(name: &str) -> TableDefinition<'_, &'static str, &'static [u8]> {
    TableDefinition::new(name)
}

fn v1_rows() -> Rows {
    serde_json::from_str(include_str!("data/meta-v0.2.0.json")).unwrap()
}

/// Lay out the pool and the database of `rows`, with every object in place.
fn write_pool(h: &Harness, rows: &Rows) -> (FrameId, FrameId) {
    std::fs::create_dir_all(&h.cfg.meta_dir).unwrap();
    std::fs::create_dir_all(h.objects_dir()).unwrap();
    let uuid = rows["system"]["pool_uuid"].as_str().unwrap();
    std::fs::write(h.cfg.pool_root.join("POOL_UUID"), format!("{uuid}\n")).unwrap();
    let db = Database::create(h.cfg.db_path()).unwrap();
    let tx = db.begin_write().unwrap();
    for (table, content) in rows {
        let mut t = tx.open_table(def(table)).unwrap();
        for (k, v) in content {
            let v = serde_json::to_vec(v).unwrap();
            t.insert(k.as_str(), v.as_slice()).unwrap();
        }
    }
    tx.commit().unwrap();
    let mut by_owner = BTreeMap::new();
    for (id, rec) in &rows["frames"] {
        let id: FrameId = id.parse().unwrap();
        let o = ManagedObject::new(id, ObjectKind::TreeSubvol);
        h.create_object(&o, FrameDurability::Durable);
        let owner = rec["state"]["Committed"]["owner"].as_str().unwrap();
        by_owner.insert(owner.to_owned(), id);
    }
    (by_owner["alice"], by_owner["bob"])
}

/// The keys of `timelines`, and the schema.
fn on_disk(h: &Harness) -> (Vec<String>, Value) {
    let db = Database::open(h.cfg.db_path()).unwrap();
    let tx = db.begin_read().unwrap();
    let t = tx.open_table(def("timelines")).unwrap();
    let keys = t
        .iter()
        .unwrap()
        .map(|r| r.unwrap().0.value().to_owned())
        .collect();
    let sys = tx.open_table(def("system")).unwrap();
    let schema = serde_json::from_slice(sys.get("schema").unwrap().unwrap().value()).unwrap();
    (keys, schema)
}

#[test]
fn a_v0_2_0_database_is_migrated_once() {
    let h = Harness::new("v1-migrate");
    let (alice, bob) = write_pool(&h, &v1_rows());
    for _ in 0..2 {
        let (e, _) = h.open(boot_a());
        assert_eq!(e.timeline_head("alice", "main").unwrap(), Some(alice));
        assert_eq!(e.timeline_head("bob", "dev").unwrap(), Some(bob));
        assert_eq!(e.timeline_head("bob", "main").unwrap(), None);
        drop(e);
        let keys = vec!["alice\u{1f}main".to_owned(), "bob\u{1f}dev".to_owned()];
        assert_eq!(on_disk(&h), (keys, json!(2)));
    }
    let (mut e, _) = h.open(boot_a());
    // A key used before the migration still replays, and the hold moves with the head.
    let key = IdempotencyKey::new("alice", "adv-1");
    let adv = e
        .advance_timeline_cas("main", "alice", None, alice, Some(&key))
        .unwrap();
    assert_eq!((adv.timeline.as_str(), adv.head), ("main", alice));
    assert_eq!(e.holds(alice).unwrap().len(), 1);
    assert_eq!(e.delete_timeline("main", "alice", None).unwrap(), alice);
    assert!(e.holds(alice).unwrap().is_empty());
}

/// Nothing is migrated before the pool passed its read-only checks: the old version can still
/// open what this one refused.
#[test]
fn a_refused_pool_keeps_schema_1() {
    let h = Harness::new("v1-refused");
    let (alice, _) = write_pool(&h, &v1_rows());
    let object = ManagedObject::new(alice, ObjectKind::TreeSubvol);
    std::fs::remove_dir_all(h.objects_dir().join(object.name())).unwrap();
    assert!(matches!(
        h.try_open(boot_a()),
        Err(MetaError::MissingCommittedObject { .. })
    ));
    let keys = vec!["dev".to_owned(), "main".to_owned()];
    assert_eq!(on_disk(&h), (keys, json!(1)));
}

#[test]
fn a_separator_in_an_old_name_or_owner_stops_the_migration() {
    for (key, owner) in [("a\u{1f}b", "alice"), ("main", "alice\u{1f}x")] {
        let h = Harness::new("v1-separator");
        let mut rows = v1_rows();
        let tl = rows.get_mut("timelines").unwrap();
        let mut rec = tl.remove("main").unwrap();
        rec["owner"] = json!(owner);
        tl.insert(key.to_owned(), rec);
        write_pool(&h, &rows);
        assert!(matches!(h.try_open(boot_a()), Err(MetaError::Codec(_))));
        let (keys, schema) = on_disk(&h);
        assert_eq!(schema, json!(1));
        assert!(keys.contains(&key.to_owned()) && keys.contains(&"dev".to_owned()));
    }
}

#[test]
fn any_other_schema_is_refused() {
    for schema in [0, 3] {
        let h = Harness::new("v-other");
        let mut rows = v1_rows();
        rows.get_mut("system")
            .unwrap()
            .insert("schema".to_owned(), json!(schema));
        write_pool(&h, &rows);
        assert!(matches!(
            h.try_open(boot_a()),
            Err(MetaError::UnsupportedSchema { found: Some(f), .. }) if f == schema
        ));
        assert_eq!(on_disk(&h).1, json!(schema));
    }
}

#[test]
fn two_owners_have_their_own_timeline_of_one_name() {
    let h = Harness::new("v2-same-name");
    let (alice, bob) = write_pool(&h, &v1_rows());
    let (mut e, _) = h.open(boot_a());
    e.advance_timeline_cas("main", "bob", None, bob, None)
        .unwrap();
    assert_eq!(e.timeline_head("alice", "main").unwrap(), Some(alice));
    assert_eq!(e.timeline_head("bob", "main").unwrap(), Some(bob));
    assert_eq!(e.delete_timeline("main", "alice", None).unwrap(), alice);
    assert_eq!(e.timeline_head("bob", "main").unwrap(), Some(bob));
    assert!(matches!(
        e.delete_timeline("main", "alice", None),
        Err(MetaError::TimelineNotFound(n)) if n == "main"
    ));
}

/// Set for the process that [`a_killed_migration_leaves_the_old_or_the_new_schema`] kills.
const VICTIM: &str = "FORKLOOM_TEST_MIGRATE_IN";

#[test]
fn a_killed_migration_leaves_the_old_or_the_new_schema() {
    const NAMES: usize = 400;
    if let Some(root) = std::env::var_os(VICTIM) {
        let root = std::path::Path::new(&root);
        let mut h = Harness::new("v1-victim");
        (h.cfg.meta_dir, h.cfg.pool_root) = (root.join("meta"), root.join("pool"));
        h.open(boot_a());
        return;
    }
    let mut rows = v1_rows();
    let head = rows["timelines"]["main"].clone();
    let frame = head["head"].as_str().unwrap().to_owned();
    for i in 0..NAMES {
        let name = format!("t{i:04}");
        rows.get_mut("holds").unwrap().insert(
            format!("{frame}/timeline:{name}"),
            json!({"TimelineHead": {"timeline_name": name}}),
        );
        rows.get_mut("timelines")
            .unwrap()
            .insert(name, head.clone());
    }
    let old: Vec<String> = rows["timelines"].keys().cloned().collect();
    let mut new: Vec<String> = rows["timelines"]
        .iter()
        .map(|(name, r)| format!("{}\u{1f}{name}", r["owner"].as_str().unwrap()))
        .collect();
    new.sort();

    let h = Harness::new("v1-killed");
    let (alice, bob) = write_pool(&h, &rows);
    let before = std::fs::read(h.cfg.db_path()).unwrap();
    let mut killed_with = [0, 0];
    // Later in each round, until the process ends before it is killed.
    for round in 0.. {
        assert!(round < 1000, "the migration never ends");
        std::fs::write(h.cfg.db_path(), &before).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_killed_migration_leaves_the_old_or_the_new_schema",
            ])
            .env(VICTIM, &h.root)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(4 * round));
        let ended = child.try_wait().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();

        let (keys, schema) = on_disk(&h);
        if schema == json!(1) {
            assert!(keys == old, "round {round}: schema 1 with other keys");
        } else {
            assert_eq!(schema, json!(2));
            assert!(keys == new, "round {round}: schema 2 with other keys");
        }
        if let Some(status) = ended {
            assert!(status.success());
            break;
        }
        killed_with[usize::from(schema == json!(2))] += 1;
        let (e, _) = h.open(boot_a());
        assert_eq!(e.timeline_head("alice", "t0399").unwrap(), Some(alice));
        assert_eq!(e.timeline_head("bob", "dev").unwrap(), Some(bob));
    }
    assert!(killed_with[0] > 0, "{killed_with:?}");
    if std::env::var_os("FORKLOOM_TEST_VERBOSE").is_some() {
        eprintln!("killed with the old and the new schema: {killed_with:?}");
    }
}

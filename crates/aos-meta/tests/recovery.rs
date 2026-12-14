//! R1 boot / pin renewal, R2 fencing and lost worlds, R6 quarantine and circuit breaker.

mod common;

use std::sync::atomic::Ordering;

use aos_meta::{
    Clock, CreateWorldRequest, FrameDurability, FrameState, Hold, MetaError, ObjectKind, PinSpec,
    WorldState,
};
use aos_types::{EpochId, FrameId};
use common::*;

const HOUR: u64 = 3600 * 1000;

#[test]
fn same_boot_restart_keeps_volatile_frames() {
    let h = Harness::new("r1-same-boot");
    let (mut e, _) = h.open(boot_a());
    let v = h.volatile(&mut e);
    let tmpfs_before = h.tmpfs_objects();
    assert_eq!(tmpfs_before.len(), 1);
    drop(e);

    let (e, s) = h.open(boot_a());
    assert!(!s.boot_changed);
    assert_eq!(s.volatile_expired, 0);
    assert!(matches!(
        e.frame(v).unwrap().unwrap().state,
        FrameState::Committed { .. }
    ));
    assert_eq!(h.tmpfs_objects(), tmpfs_before);
    assert_eq!(h.pool_objects().len(), 2, "disk + vmstate stay in the pool");
}

#[test]
fn boot_change_expires_every_volatile_frame_and_its_holds() {
    let h = Harness::new("r1-new-boot");
    let (mut e, _) = h.open(boot_a());
    let d = h.durable(&mut e);
    let v1 = h.volatile(&mut e);
    let v2 = h.volatile(&mut e);
    e.pin_frame(
        v1,
        &PinSpec {
            pin_id: "p".into(),
            owner: "alice".into(),
            lease_ttl_ms: HOUR,
        },
    )
    .unwrap();
    let w = e
        .create_world(
            &CreateWorldRequest {
                owner: "alice".into(),
                base_frame: v2,
                labels: labels(&[("job", "mcts")]),
                lease_ttl_ms: 10_000,
                driver: "namespace".into(),
            },
            None,
        )
        .unwrap();
    let durable_names = names(&e, d);
    drop(e);

    let (e, s) = h.open(boot_b());
    assert!(s.boot_changed);
    assert_eq!(s.volatile_expired, 2);
    assert_eq!(s.deleting_completed, 2);
    assert_eq!(s.worlds_marked_lost, 1);
    assert_eq!(s.pins_renewed_on_boot, 0, "the only pin sat on an expired volatile frame");
    assert!(e.frame(v1).unwrap().is_none());
    assert!(e.frame(v2).unwrap().is_none());
    assert!(e.holds(v1).unwrap().is_empty());
    assert!(h.tmpfs_objects().is_empty());
    assert_eq!(h.pool_objects(), durable_names.into_iter().collect());
    assert!(matches!(
        e.world(w.world_id).unwrap().unwrap().state,
        WorldState::Lost { .. }
    ));
    assert_eq!(e.current_boot(), boot_b());
}

#[test]
fn pins_survive_ten_hours_of_downtime_and_restart_from_recovery_time() {
    let h = Harness::new("r1-pin-downtime");
    let (mut e, _) = h.open(boot_a());
    let f = h.durable(&mut e);
    e.pin_frame(
        f,
        &PinSpec {
            pin_id: "eval-run".into(),
            owner: "alice".into(),
            lease_ttl_ms: HOUR,
        },
    )
    .unwrap();
    drop(e);

    h.clock.advance(10 * HOUR);
    let now = T0 + 10 * HOUR;
    let (mut e, s) = h.open(boot_a());
    assert_eq!(s.pins_renewed_on_boot, 1);
    match &e.holds(f).unwrap()[..] {
        [Hold::Pin { expires_at_ms, .. }] => assert_eq!(*expires_at_ms, now + HOUR),
        other => panic!("unexpected holds {other:?}"),
    }
    assert_eq!(e.collect_garbage(now).unwrap().pins_expired, 0);
    assert!(e.frame(f).unwrap().is_some());
    // The lease still runs out normally afterwards.
    h.clock.advance(HOUR);
    assert_eq!(e.collect_garbage(now + HOUR).unwrap().pins_expired, 1);
    assert!(e.holds(f).unwrap().is_empty());
}

#[test]
fn gateway_fence_failure_aborts_before_any_world_is_touched() {
    let h = Harness::new("r2-fence");
    let (mut e, _) = h.open(boot_a());
    let f = h.durable(&mut e);
    let w = e
        .create_world(
            &CreateWorldRequest {
                owner: "alice".into(),
                base_frame: f,
                labels: labels(&[("team", "rl")]),
                lease_ttl_ms: 10_000,
                driver: "namespace".into(),
            },
            None,
        )
        .unwrap();
    drop(e);

    h.ctl.fail_fence.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.try_open(boot_a()),
        Err(MetaError::Hook {
            stage: "fence_gateway",
            ..
        })
    ));
    let calls = h.ctl.calls();
    assert_eq!(calls.last().unwrap(), "fence:2");
    assert!(!calls.iter().any(|c| c == "kill:2"), "never kill before fencing succeeded");
    h.ctl.fail_fence.store(false, Ordering::SeqCst);

    h.ctl.fail_kill.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.try_open(boot_a()),
        Err(MetaError::Hook {
            stage: "kill_stale_epochs",
            ..
        })
    ));
    h.ctl.fail_kill.store(false, Ordering::SeqCst);

    let (e, s) = h.open(boot_a());
    assert_eq!(s.worlds_marked_lost, 1, "failed attempts must not have marked anything");
    let calls = h.ctl.calls();
    let tail: Vec<_> = calls[calls.len() - 2..].to_vec();
    assert_eq!(tail, vec![format!("fence:{}", s.new_epoch), format!("kill:{}", s.new_epoch)]);
    let rec = e.world(w.world_id).unwrap().unwrap();
    assert_eq!(
        rec.state,
        WorldState::Lost {
            origin_epoch: EpochId::FIRST,
            lost_in_epoch: s.new_epoch,
            lost_at_ms: T0,
        }
    );
}

#[test]
fn old_epoch_worlds_become_lost_release_holds_and_keep_a_tombstone() {
    let h = Harness::new("r2-lost");
    let (mut e, _) = h.open(boot_a());
    let f = h.durable(&mut e);
    let w = e
        .create_world(
            &CreateWorldRequest {
                owner: "alice".into(),
                base_frame: f,
                labels: labels(&[("team", "rl"), ("run", "7")]),
                lease_ttl_ms: 10_000,
                driver: "namespace".into(),
            },
            None,
        )
        .unwrap();
    assert_eq!(e.holds(f).unwrap().len(), 1);
    drop(e);

    let (mut e, s) = h.open(boot_a());
    assert_eq!(s.worlds_marked_lost, 1);
    assert!(e.holds(f).unwrap().is_empty(), "WorldBase hold released");
    let found = e
        .list_worlds_by_labels("alice", &labels(&[("run", "7")]))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].world_id, w.world_id);
    assert!(matches!(found[0].state, WorldState::Lost { .. }));
    assert!(matches!(
        e.renew_world_lease(w.world_id, "alice", w.fencing_token),
        Err(MetaError::WorldNotRunning(_))
    ));
    // Tombstones expire.
    let ttl = e.config().world_tombstone_ttl_ms;
    h.clock.advance(ttl - 1);
    assert_eq!(e.collect_garbage(T0 + ttl - 1).unwrap().tombstones_purged, 0);
    h.clock.advance(1);
    assert_eq!(e.collect_garbage(T0 + ttl).unwrap().tombstones_purged, 1);
    assert!(e.world(w.world_id).unwrap().is_none());
}

#[test]
fn few_orphans_are_quarantined_then_purged_after_the_grace_period() {
    let mut h = Harness::new("r6-quarantine");
    h.cfg.max_small_pool_orphans = 3;
    let (mut e, _) = h.open(boot_a());
    let f = h.durable(&mut e);
    let keep = names(&e, f);
    drop(e);

    let ghost = aos_meta::ManagedObject::new(FrameId::random(), ObjectKind::DiskImage).name();
    let ghost_dir = aos_meta::ManagedObject::new(FrameId::random(), ObjectKind::TreeSubvol).name();
    h.add_orphan(&ghost);
    std::fs::create_dir_all(h.objects_dir().join(&ghost_dir).join("usr")).unwrap();
    h.add_orphan("stray.tmp");

    let (mut e, s) = h.open(boot_a());
    assert_eq!(s.orphans_quarantined, 3);
    assert_eq!(s.objects_scanned, 5);
    assert_eq!(h.pool_objects(), keep.iter().cloned().collect());
    let q: std::collections::BTreeSet<String> = [&ghost, &ghost_dir, &"stray.tmp".to_owned()]
        .iter()
        .map(|n| format!("epoch-2/{n}"))
        .collect();
    assert_eq!(h.quarantine_entries(), q, "moved, not deleted");
    let recs = e.quarantine_records().unwrap();
    assert_eq!(recs.len(), 3);
    let grace = e.config().quarantine_grace_ms;
    assert!(recs.iter().all(|r| r.purge_after_ms == T0 + grace));

    h.clock.advance(grace - 1);
    assert_eq!(e.collect_garbage(T0 + grace - 1).unwrap().quarantine_purged, 0);
    assert_eq!(h.quarantine_entries().len(), 3);
    h.clock.advance(1);
    assert_eq!(e.collect_garbage(T0 + grace).unwrap().quarantine_purged, 3);
    assert!(h.quarantine_entries().is_empty());
    assert!(e.quarantine_records().unwrap().is_empty());
    assert_eq!(h.pool_objects(), keep.into_iter().collect(), "committed frame untouched");
}

#[test]
fn breaker_trips_on_absolute_orphan_count_and_touches_nothing() {
    let h = Harness::new("r6-breaker-abs");
    let (mut e, _) = h.open(boot_a());
    h.durable(&mut e);
    drop(e);
    for i in 0..60 {
        h.add_orphan(&format!("orphan-{i:02}"));
    }
    let before = h.pool_objects();
    match h.try_open(boot_a()) {
        Err(MetaError::OrphanCircuitBreakerTriggered {
            orphan_count,
            total_objects,
        }) => {
            assert_eq!(orphan_count, 60);
            assert_eq!(total_objects, 62);
        }
        other => panic!("expected breaker, got {other:?}"),
    }
    assert_eq!(h.pool_objects(), before);
    assert!(h.quarantine_entries().is_empty());
}

#[test]
fn breaker_trips_on_orphan_ratio_and_releases_once_within_limits() {
    let h = Harness::new("r6-breaker-ratio");
    let (mut e, _) = h.open(boot_a());
    for _ in 0..25 {
        h.commit_frame(&mut e, FrameDurability::Durable, None, &[ObjectKind::DiskImage]);
    }
    drop(e);
    for i in 0..5 {
        h.add_orphan(&format!("orphan-{i}"));
    }
    let before = h.pool_objects();
    assert!(matches!(
        h.try_open(boot_a()),
        Err(MetaError::OrphanCircuitBreakerTriggered {
            orphan_count: 5,
            total_objects: 30
        })
    ));
    assert_eq!(h.pool_objects(), before, "breaker must leave the scene untouched");
    assert!(h.quarantine_entries().is_empty());

    // Operator removes the suspicious entries: 2 / 27 = 7.4% is within limits.
    for i in 0..3 {
        std::fs::remove_file(h.objects_dir().join(format!("orphan-{i}"))).unwrap();
    }
    let (e, s) = h.open(boot_a());
    assert_eq!(s.orphans_quarantined, 2);
    assert_eq!(e.frames().unwrap().len(), 25);
    assert_eq!(h.pool_objects().len(), 25);
}

#[test]
fn one_undeletable_object_does_not_stop_the_rest_of_the_gc_pass() {
    let mut h = Harness::new("gc-isolate");
    h.cfg.max_small_pool_orphans = 3;
    let (e, _) = h.open(boot_a());
    drop(e);
    h.add_orphan("a-stuck.tmp");
    h.add_orphan("b-free.tmp");
    let (mut e, s) = h.open(boot_a());
    assert_eq!(s.orphans_quarantined, 2);

    // Two frames left `Deleting` by a failed delete; only the first one stays undeletable.
    let mut stuck = h.durable(&mut e);
    let mut free = h.durable(&mut e);
    if free.to_string() < stuck.to_string() {
        std::mem::swap(&mut stuck, &mut free);
    }
    let stuck_object = names(&e, stuck)[0].clone();
    h.ctl.fail_destroy.store(true, Ordering::SeqCst);
    for f in [stuck, free] {
        assert!(e.delete_frame(f, "alice", None).is_err());
    }
    h.ctl.fail_destroy.store(false, Ordering::SeqCst);
    let key = aos_meta::IdempotencyKey::new("alice", "old");
    let req = Harness::prepare_req("alice", FrameDurability::Durable, None, &[ObjectKind::DiskImage]);
    e.prepare_frame(&req, Some(&key)).unwrap();

    *h.ctl.fail_destroy_of.lock().unwrap() = Some(stuck_object);
    h.clock.advance(e.config().quarantine_grace_ms);
    let gc = e.collect_garbage(h.clock.now_ms()).expect("the pass itself must not fail");
    assert_eq!(gc.frames_deleted, 1);
    assert!(e.frame(free).unwrap().is_none());
    assert!(matches!(
        e.frame(stuck).unwrap().unwrap().state,
        aos_meta::FrameState::Deleting { .. }
    ));
    assert_eq!(gc.quarantine_purged, 2);
    assert_eq!(gc.idempotency_purged, 1);

    // It is retried, not forgotten.
    *h.ctl.fail_destroy_of.lock().unwrap() = None;
    assert_eq!(e.collect_garbage(h.clock.now_ms()).unwrap().frames_deleted, 1);
    assert!(e.frame(stuck).unwrap().is_none());
}

#[test]
fn one_unpurgeable_quarantine_entry_does_not_keep_the_others() {
    let mut h = Harness::new("gc-isolate-q");
    h.cfg.max_small_pool_orphans = 3;
    let (e, _) = h.open(boot_a());
    drop(e);
    for n in ["a-stuck.tmp", "b-free.tmp"] {
        h.add_orphan(n);
    }
    let (mut e, _) = h.open(boot_a());
    *h.ctl.fail_destroy_of.lock().unwrap() = Some("a-stuck.tmp".into());
    h.clock.advance(e.config().quarantine_grace_ms);
    let gc = e.collect_garbage(h.clock.now_ms()).expect("the pass itself must not fail");
    assert_eq!(gc.quarantine_purged, 1);
    let left = e.quarantine_records().unwrap();
    assert_eq!(left.len(), 1, "a failed purge keeps its record");
    assert_eq!(left[0].name, "a-stuck.tmp");
    assert_eq!(h.quarantine_entries().len(), 1);
}

#[test]
fn gc_batches_bound_deletions_and_get_past_undeletable_objects() {
    let h = Harness::new("gc-batch");
    let (mut e, _) = h.open(boot_a());
    let mut frames: Vec<_> = (0..5).map(|_| h.durable(&mut e)).collect();
    frames.sort_by_key(ToString::to_string);
    let stuck = names(&e, frames[0])[0].clone();
    h.ctl.fail_destroy.store(true, Ordering::SeqCst);
    for f in &frames {
        assert!(e.delete_frame(*f, "alice", None).is_err());
    }
    h.ctl.fail_destroy.store(false, Ordering::SeqCst);
    *h.ctl.fail_destroy_of.lock().unwrap() = Some(stuck);

    // A failed attempt uses up budget like a successful one, and within one pass the failing
    // object is not tried again.
    let mut pass = aos_meta::GcPass::default();
    let mut batches = Vec::new();
    loop {
        let r = e.collect_garbage_batch(2, &mut pass).unwrap();
        batches.push((r.frames_deleted, r.failures.len()));
        if !r.more {
            break;
        }
    }
    assert_eq!(batches, [(1, 1), (2, 0), (1, 0)], "4 of 5 frames, 2 attempts at a time");
    assert!(e.frame(frames[0]).unwrap().is_some());
    // The next pass tries it again.
    let r = e.collect_garbage_batch(2, &mut aos_meta::GcPass::default()).unwrap();
    assert_eq!((r.frames_deleted, r.failures.len(), r.more), (0, 1, false));
}

#[test]
fn gc_batch_of_zero_still_makes_progress() {
    let h = Harness::new("gc-batch-zero");
    let (mut e, _) = h.open(boot_a());
    let f = h.durable(&mut e);
    h.ctl.fail_destroy.store(true, Ordering::SeqCst);
    assert!(e.delete_frame(f, "alice", None).is_err());
    h.ctl.fail_destroy.store(false, Ordering::SeqCst);
    let r = e.collect_garbage_batch(0, &mut aos_meta::GcPass::default()).unwrap();
    assert_eq!((r.frames_deleted, r.more), (1, false));
}

/// The grace period also runs on the monotonic clock: a wall clock jumping ahead (NTP after a
/// cold boot, a WSL2 resume) must not purge what this run quarantined.
#[test]
fn a_wall_clock_jump_does_not_cut_the_quarantine_grace_period() {
    let h = Harness::new("r6-wall-jump");
    let (e, _) = h.open(boot_a());
    drop(e);
    h.add_orphan("stray.tmp");
    let (mut e, s) = h.open(boot_a());
    assert_eq!(s.orphans_quarantined, 1);
    let grace = e.config().quarantine_grace_ms;
    h.clock.set_wall(T0 + 3 * grace);
    assert_eq!(e.collect_garbage(h.clock.now_ms()).unwrap().quarantine_purged, 0);
    assert_eq!(h.quarantine_entries().len(), 1);
    h.clock.advance(grace);
    assert_eq!(e.collect_garbage(h.clock.now_ms()).unwrap().quarantine_purged, 1);
}

/// Quarantine left by an earlier run, or by a release without GC, is only purged once this run
/// has been up for `quarantine_min_uptime_ms`, however long ago its wall-clock deadline passed.
#[test]
fn quarantine_from_an_earlier_run_waits_for_the_minimum_uptime() {
    let h = Harness::new("r6-min-uptime");
    let (e, _) = h.open(boot_a());
    drop(e);
    h.add_orphan("stray.tmp");
    let (e, s) = h.open(boot_a());
    assert_eq!(s.orphans_quarantined, 1);
    drop(e);
    // Days of downtime.
    h.clock.set_wall(T0 + 72 * HOUR);
    let (mut e, _) = h.open(boot_a());
    let min_uptime = e.config().quarantine_min_uptime_ms;
    assert_eq!(min_uptime, HOUR);
    h.clock.advance(min_uptime - 1);
    assert_eq!(e.collect_garbage(h.clock.now_ms()).unwrap().quarantine_purged, 0);
    h.clock.advance(1);
    assert_eq!(e.collect_garbage(h.clock.now_ms()).unwrap().quarantine_purged, 1);
}

/// An idle pass changes nothing, so it must not commit (and fsync) anything either.
#[test]
fn an_idle_gc_pass_writes_nothing() {
    let h = Harness::new("gc-idle");
    let (mut e, _) = h.open(boot_a());
    h.durable(&mut e);
    e.collect_garbage(h.clock.now_ms()).unwrap();
    let db = e.config().db_path();
    let before = std::fs::metadata(&db).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    for _ in 0..3 {
        let r = e.collect_garbage(h.clock.now_ms()).unwrap();
        assert_eq!(r, aos_meta::GcReport::default());
    }
    assert_eq!(std::fs::metadata(&db).unwrap().modified().unwrap(), before);
}

#[test]
fn a_volatile_frame_whose_tmpfs_object_is_gone_is_deleted_with_its_pin() {
    let h = Harness::new("r1-volatile-missing");
    let (mut e, _) = h.open(boot_a());
    let keep = h.volatile(&mut e);
    let gone = h.volatile(&mut e);
    for f in [keep, gone] {
        e.pin_frame(
            f,
            &PinSpec {
                pin_id: "p".into(),
                owner: "alice".into(),
                lease_ttl_ms: HOUR,
            },
        )
        .unwrap();
    }
    let mem = e
        .frame(gone)
        .unwrap()
        .unwrap()
        .state
        .objects()
        .iter()
        .copied()
        .find(|o| o.kind == ObjectKind::MemImage)
        .unwrap();
    drop(e);
    // The tmpfs was mounted again within the boot: the memory object is gone.
    std::fs::remove_file(h.vol_objects().join(mem.name())).unwrap();

    let (mut e, s) = h.open(boot_a());
    assert!(!s.boot_changed);
    assert_eq!(s.volatile_missing, 1);
    assert_eq!(s.deleting_completed, 1);
    assert!(e.frame(gone).unwrap().is_none());
    assert!(e.holds(gone).unwrap().is_empty());
    assert_eq!(
        h.pool_objects().len(),
        2,
        "only the kept frame's disk + vmstate"
    );
    // R1 renewed the pin in memory before the step; that lease must be gone too.
    assert!(matches!(
        e.renew_pin_lease(gone, "p", "alice"),
        Err(MetaError::PinNotFound { .. })
    ));
    e.renew_pin_lease(keep, "p", "alice").unwrap();
    assert!(matches!(
        e.frame(keep).unwrap().unwrap().state,
        FrameState::Committed { .. }
    ));
}

#[test]
fn an_unavailable_tmpfs_deletes_no_frame_for_a_missing_object() {
    let h = Harness::new("r1-volatile-off");
    let (mut e, _) = h.open(boot_a());
    let v = h.volatile(&mut e);
    drop(e);
    for name in h.tmpfs_objects() {
        std::fs::remove_file(h.vol_objects().join(name)).unwrap();
    }
    std::fs::write(h.vol_objects().join("stray"), b"x").unwrap();
    h.ctl.volatile_off.store(true, Ordering::SeqCst);
    let (e, s) = h.open(boot_a());
    assert_eq!(s.volatile_missing, 0);
    assert_eq!(s.volatile_orphans_removed, 0);
    assert!(matches!(
        e.frame(v).unwrap().unwrap().state,
        FrameState::Committed { .. }
    ));
    assert!(
        h.vol_objects().join("stray").exists(),
        "R6 leaves an unavailable tmpfs alone"
    );
}

#[test]
fn tmpfs_leftovers_of_frames_deleted_while_it_was_off_do_not_trip_the_breaker() {
    // R-016-C2 / R-016-N2: three Volatile frames deleted while the tmpfs failed its checks
    // leave their memory objects behind; once it passes again they are deleted, not counted.
    let h = Harness::new("r6-volatile-leftovers");
    let (mut e, _) = h.open(boot_a());
    let frames: Vec<FrameId> = (0..3).map(|_| h.volatile(&mut e)).collect();
    let durable = h.durable(&mut e);
    drop(e);

    h.ctl.volatile_off.store(true, Ordering::SeqCst);
    let (mut e, _) = h.open(boot_a());
    for f in &frames {
        e.delete_frame(*f, "alice", None).unwrap();
    }
    assert_eq!(h.tmpfs_objects().len(), 3, "the off tmpfs was not touched");
    drop(e);

    // Junk the tmpfs should not hold, whatever its name.
    std::fs::write(h.vol_objects().join("not-a-managed-name"), b"x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::OsStr::from_bytes(b"bad-\xff-name");
        std::fs::write(h.vol_objects().join(raw), b"x").unwrap();
    }

    h.ctl.volatile_off.store(false, Ordering::SeqCst);
    let (e, s) = h.open(boot_a());
    let junk = if cfg!(unix) { 2 } else { 1 };
    assert_eq!(s.volatile_orphans_removed, 3 + junk);
    assert_eq!(s.orphans_quarantined, 0);
    assert!(h.tmpfs_objects().is_empty());
    assert!(e.frame(durable).unwrap().is_some());
}

#[test]
fn tmpfs_objects_do_not_dilute_the_pool_orphan_ratio() {
    // R-016-C2: 21 known pool objects + 3 orphans is 12.5 % and must trip the breaker, however
    // many objects the tmpfs holds.
    let h = Harness::new("r6-volatile-ratio");
    let (mut e, _) = h.open(boot_a());
    for _ in 0..10 {
        h.volatile(&mut e);
    }
    h.durable(&mut e);
    drop(e);
    assert_eq!(h.pool_objects().len(), 22);
    for i in 0..3 {
        std::fs::write(h.objects_dir().join(format!("stray-{i}")), b"x").unwrap();
    }
    assert!(matches!(
        h.try_open(boot_a()),
        Err(MetaError::OrphanCircuitBreakerTriggered {
            orphan_count: 3,
            total_objects: 25
        })
    ));
}

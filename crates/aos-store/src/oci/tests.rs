//! Pass-1 unit tests: tar parsing, path rules, merge semantics, layout checks and limits.
//! No root and no filesystem writes beyond an anonymous spool file.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

use super::*;

#[path = "../../tests/oci_fixture/mod.rs"]
mod fixture;
use fixture::{Hdr, Image, Layer, RawTar, archive, descriptor, gzip, pax_record, sha256_hex, spool};

const LIMITS: TarLimits = TarLimits {
    max_entries: 10_000,
    max_ext_bytes: 64 * 1024,
};

fn entries(tar: &[u8]) -> Result<Vec<TarEntry>> {
    let mut out = Vec::new();
    let mut scanned = 0;
    tarstream::for_each_entry(tar, LIMITS, &mut scanned, "t", |e, _| {
        out.push(e.clone());
        Ok(())
    })?;
    Ok(out)
}

fn rejected<T: std::fmt::Debug>(r: Result<T>, needle: &str) {
    match r {
        Ok(v) => panic!("expected rejection containing {needle:?}, got Ok({v:?})"),
        Err(e) => {
            let s = e.to_string();
            assert!(s.contains(needle), "error {s:?} does not mention {needle:?}");
        }
    }
}

/// Merge raw layer tars; returns the final listing and the skipped count.
fn merge(layers: &[Vec<u8>]) -> Result<(BTreeMap<String, String>, u64)> {
    let opts = OciImportOptions::default();
    let mut tree = MergeTree::new(TreeLimits {
        max_nodes: 1000,
        max_slots: 2000,
        max_name_bytes: 1 << 20,
    });
    let mut skipped = 0;
    for (i, l) in layers.iter().enumerate() {
        let ctx = format!("layer {i}");
        let mut scan = Vec::new();
        let mut scanned = 0;
        tarstream::for_each_entry(&l[..], LIMITS, &mut scanned, &ctx, |e, _| {
            let (s, b) = to_scan(e, &opts, &ctx)?;
            tree.charge_scan(b)?;
            scan.push(s);
            Ok(())
        })?;
        skipped += tree.apply_layer(i as u16, &scan, &ctx)?;
    }
    Ok((tree.describe(), skipped))
}

fn layer(f: impl FnOnce(&mut RawTar)) -> Vec<u8> {
    let mut t = RawTar::default();
    f(&mut t);
    t.finish()
}

// ---------------------------------------------------------------- tar parsing (F2)

#[test]
fn pax_uid_gid_override_the_ustar_fields() {
    let tar = layer(|t| {
        t.pax(&[("uid", "1000"), ("gid", "1001")]).file("a", b"x");
    });
    let e = &entries(&tar).unwrap()[0];
    assert_eq!((e.uid, e.gid), (1000, 1001));
}

#[test]
fn malformed_or_repeated_pax_values_are_rejected() {
    for (records, needle) in [
        (vec![pax_record("uid", b"abc")], "not a decimal"),
        (vec![pax_record("uid", b"-1")], "not a decimal"),
        ([pax_record("uid", b"1"), pax_record("uid", b"2")].to_vec(), "given twice"),
        (vec![pax_record("GNU.sparse.major", b"1")], "GNU.sparse"),
        (vec![b"3 a=b\n".to_vec()], "length"),
        (vec![b"99 path=x\n".to_vec()], "length"),
        (vec![b"10 path=x  ".to_vec()], "newline"),
    ] {
        let body: Vec<u8> = records.concat();
        let tar = layer(|t| {
            t.ext(b'x', &body).file("a", b"x");
        });
        rejected(entries(&tar), needle);
    }
}

#[test]
fn pax_records_are_split_by_length_not_by_newline() {
    let tar = layer(|t| {
        t.pax(&[("path", "dir/a\nb")]).file("ignored", b"x");
    });
    assert_eq!(entries(&tar).unwrap()[0].path, "dir/a\nb");
}

#[test]
fn pax_size_must_match_the_header() {
    let tar = layer(|t| {
        t.pax(&[("size", "2")]).file("a", b"x");
    });
    rejected(entries(&tar), "differs from header size");
}

#[test]
fn oversized_extension_headers_are_refused_before_reading() {
    // The header claims 1 GiB that is not there: the size check must fire first.
    let mut t = RawTar::default();
    let mut h = Hdr::new("././@x", b'x');
    h.size = 1 << 30;
    t.header(&h);
    rejected(entries(&t.finish()), "exceeds 65536");
    for flag in *b"LK" {
        let tar = layer(|t| {
            t.ext(flag, &vec![b'a'; 64 * 1024 + 1]).file("a", b"x");
        });
        rejected(entries(&tar), "exceeds");
    }
}

#[test]
fn extension_header_state_machine_is_strict() {
    let x = pax_record("path", b"p");
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (layer(|t| { t.ext(b'x', &x).ext(b'x', &x).file("a", b""); }), "two PAX"),
        (layer(|t| { t.ext(b'L', b"n\0").ext(b'L', b"n\0").file("a", b""); }), "two GNU long names"),
        (layer(|t| { t.ext(b'K', b"n\0").ext(b'K', b"n\0").symlink("a", "b"); }), "two GNU long link"),
        (layer(|t| { t.ext(b'L', b"n\0").ext(b'x', &x).file("a", b""); }), "both a PAX path"),
        (layer(|t| { t.file("a", b"").ext(b'x', &x); }), "end of the archive"),
        (layer(|t| { t.ext(b'K', b"t\0").file("a", b""); }), "not a link"),
    ];
    for (tar, needle) in cases {
        rejected(entries(&tar), needle);
    }
}

#[test]
fn gnu_long_names_drop_one_trailing_nul() {
    let long = format!("{}/file", "d".repeat(150));
    let mut payload = long.clone().into_bytes();
    payload.push(0);
    let tar = layer(|t| {
        t.ext(b'L', &payload).file("short", b"x");
    });
    assert_eq!(entries(&tar).unwrap()[0].path, long);
    let tar = layer(|t| {
        t.ext(b'L', b"a\0b\0").file("short", b"x");
    });
    rejected(entries(&tar), "inner NUL");
}

#[test]
fn global_sparse_and_sized_non_regular_entries_are_rejected() {
    rejected(entries(&layer(|t| { t.ext(b'g', &pax_record("path", b"x")).file("a", b""); })), "global");
    let mut h = Hdr::new("s", b'S');
    h.size = 0;
    rejected(entries(&layer(|t| { t.header(&h); })), "sparse");
    for flag in *b"521" {
        let mut h = Hdr::new("n", flag);
        h.size = 1;
        h.link = "t";
        let tar = layer(|t| {
            t.header(&h).data(b"x");
        });
        rejected(entries(&tar), "non-regular entry carries");
    }
}

// ---------------------------------------------------------------- paths (F8.3)

#[test]
fn entry_paths_are_normalized_or_rejected() {
    for (raw, dir, want) in [
        ("./a/b", false, "a/b"),
        ("././a", false, "a"),
        ("a/", true, "a"),
        ("./", true, ""),
        (".", true, ""),
        ("x/.git/config", false, "x/.git/config"),
        ("a\\b", false, "a\\b"),
    ] {
        assert_eq!(normalize_entry(raw, dir, false, "t").unwrap(), want, "{raw}");
    }
    for (raw, dir) in [
        ("/etc", false),
        ("a/../b", false),
        ("a//b", false),
        ("a/./b", false),
        ("a/", false),
        (".", false),
        (".wh.x/evil", false),
    ] {
        assert!(normalize_entry(raw, dir, false, "t").is_err(), "{raw} must be rejected");
    }
    assert!(normalize_entry(&"a/".repeat(path::MAX_PATH_DEPTH + 1), true, false, "t").is_err());
    assert!(normalize_entry(&"a".repeat(path::MAX_COMPONENT_BYTES + 1), false, false, "t").is_err());
    assert_eq!(normalize_link_target("/usr/bin/x", "t").unwrap(), "usr/bin/x");
    assert_eq!(normalize_link_target("./usr/bin/x", "t").unwrap(), "usr/bin/x");
    assert!(normalize_link_target("../x", "t").is_err());
}

// ---------------------------------------------------------------- merge (r2 §2.3, F3)

#[test]
fn whiteout_and_entry_in_one_layer_give_the_same_result_in_either_order() {
    let base = layer(|t| {
        t.file("x", b"lower");
    });
    let a = merge(&[base.clone(), layer(|t| { t.whiteout(".wh.x").file("x", b"upper"); })]).unwrap();
    let b = merge(&[base, layer(|t| { t.file("x", b"upper").whiteout(".wh.x"); })]).unwrap();
    assert_eq!(a.0["x"].split(' ').nth(1), Some("L1E1"));
    assert_eq!(b.0["x"].split(' ').nth(1), Some("L1E0"));
    assert_eq!(a.0.len(), b.0.len());
}

#[test]
fn opaque_marker_keeps_same_layer_entries_that_sort_before_it() {
    let (tree, _) = merge(&[
        layer(|t| {
            t.dir("d/").file("d/old", b"o");
        }),
        layer(|t| {
            t.dir("d/").file("d/.bashrc", b"b").whiteout("d/.wh..wh..opq");
        }),
    ])
    .unwrap();
    assert!(tree.contains_key("d/.bashrc"));
    assert!(!tree.contains_key("d/old"));
}

#[test]
fn root_opaque_clears_every_lower_entry() {
    let (tree, _) = merge(&[
        layer(|t| {
            t.file("a", b"").dir("b/").file("b/c", b"");
        }),
        layer(|t| {
            t.whiteout(".wh..wh..opq").file("n", b"");
        }),
    ])
    .unwrap();
    assert_eq!(tree.keys().collect::<Vec<_>>(), ["/", "n"]);
}

#[test]
fn whiteouts_must_be_empty_regular_files_with_valid_names() {
    rejected(merge(&[layer(|t| { t.file(".wh.x", b"data"); })]), "not empty");
    rejected(merge(&[layer(|t| { t.dir(".wh.x/"); })]), ".wh.");
    rejected(merge(&[layer(|t| { t.whiteout(".wh..wh.other"); })]), "invalid whiteout");
    rejected(merge(&[layer(|t| { t.whiteout(".wh."); })]), "invalid whiteout");
}

#[test]
fn whiteout_below_a_lower_symlink_needs_this_layer_to_make_it_a_directory() {
    let lower = layer(|t| {
        t.dir("var/").symlink("var/mail", "spool/mail");
    });
    rejected(
        merge(&[lower.clone(), layer(|t| { t.whiteout("var/mail/.wh..wh..opq"); })]),
        "below non-directory",
    );
    // Docker: rm the symlink, mkdir in its place -> directory entry plus opaque marker.
    let (tree, _) = merge(&[
        lower,
        layer(|t| {
            t.dir("var/mail/").whiteout("var/mail/.wh..wh..opq").file("var/mail/x", b"");
        }),
    ])
    .unwrap();
    assert!(tree["var/mail"].starts_with("dir"));
    assert!(tree.contains_key("var/mail/x"));
}

#[test]
fn whiteout_below_a_same_layer_non_directory_is_rejected() {
    rejected(
        merge(&[layer(|t| { t.symlink("a", "/etc").whiteout("a/.wh.passwd"); })]),
        "adds as a non-directory",
    );
}

#[test]
fn whiteout_ancestor_checks_ignore_tar_order() {
    let lower = layer(|t| {
        t.file("a", b"");
    });
    for upper in [
        layer(|t| { t.whiteout(".wh.a").whiteout("a/.wh.foo"); }),
        layer(|t| { t.whiteout("a/.wh.foo").whiteout(".wh.a"); }),
    ] {
        rejected(merge(&[lower.clone(), upper]), "below non-directory");
    }
}

#[test]
fn hardlinks_keep_the_file_their_target_held_when_they_were_made() {
    let lower = layer(|t| {
        t.file_owned("a", b"v1", 0o644, 0, 0).hardlink("b", "a").hardlink("c", "./b");
    });
    let (tree, _) = merge(&[lower.clone(), layer(|t| { t.file_owned("a", b"v2", 0o600, 0, 0); })]).unwrap();
    assert_eq!(tree["b"], "file L0E0 0:0 644");
    assert_eq!(tree["c"], "file L0E0 0:0 644");
    assert_eq!(tree["a"], "file L1E0 0:0 600");
    let (tree, _) = merge(&[lower, layer(|t| { t.whiteout(".wh.a"); })]).unwrap();
    assert!(!tree.contains_key("a"));
    assert_eq!(tree["b"], "file L0E0 0:0 644");
}

#[test]
fn hardlinks_must_name_an_existing_regular_file() {
    rejected(merge(&[layer(|t| { t.hardlink("b", "missing"); })]), "does not exist");
    rejected(merge(&[layer(|t| { t.symlink("s", "x").hardlink("b", "s"); })]), "not a regular file");
    rejected(merge(&[layer(|t| { t.dir("d/").hardlink("b", "d"); })]), "not a regular file");
}

#[test]
fn same_layer_conflicts_are_rejected_and_repeated_directories_take_the_last() {
    rejected(merge(&[layer(|t| { t.file("a", b"").file("a", b""); })]), "twice");
    rejected(merge(&[layer(|t| { t.file("a", b"").dir("a/"); })]), "both a directory");
    rejected(merge(&[layer(|t| { t.file("a/b", b"").file("a", b""); })]), "twice");
    let (tree, _) = merge(&[layer(|t| {
        t.dir_owned("d/", 0o700, 5, 5).dir_owned("d/", 0o750, 6, 6);
    })])
    .unwrap();
    assert_eq!(tree["d"], "dir 6:6 750");
}

#[test]
fn a_lower_directory_used_as_a_parent_cannot_become_a_non_directory_in_the_same_layer() {
    let lower = || layer(|t| { t.dir("a/").dir("a/b/"); });
    rejected(merge(&[lower(), layer(|t| { t.file("a/new", b"").file("a", b""); })]), "twice");
    rejected(merge(&[lower(), layer(|t| { t.dir("a/b/").symlink("a", "x"); })]), "twice");
    rejected(merge(&[lower(), layer(|t| { t.file("a/b/c", b"").file("x", b"").hardlink("a", "x"); })]), "twice");
    // The next layer may still replace it, and the same layer may still name it as a directory.
    let (tree, _) = merge(&[
        lower(),
        layer(|t| { t.file("a/new", b"").dir_owned("a/", 0o750, 1, 1); }),
        layer(|t| { t.file("a", b""); }),
    ])
    .unwrap();
    assert!(tree["a"].starts_with("file"), "{tree:?}");
    assert!(!tree.contains_key("a/new"), "{tree:?}");
}

#[test]
fn directory_metadata_follows_the_highest_layer_and_defaults_to_root_0755() {
    let (tree, _) = merge(&[
        layer(|t| {
            t.file("usr/bin/x", b"").dir_owned("./", 0o700, 0, 0);
        }),
        layer(|t| {
            t.dir_owned("usr/", 0o750, 1000, 1000).dir_owned("./", 0o755, 0, 0).dir_owned("tmp/", 0o1777, 0, 0);
        }),
    ])
    .unwrap();
    assert_eq!(tree["/"], "dir 0:0 755");
    assert_eq!(tree["usr"], "dir 1000:1000 750");
    assert_eq!(tree["usr/bin"], "dir 0:0 755");
    assert_eq!(tree["tmp"], "dir 0:0 1777");
}

#[test]
fn entries_below_a_non_directory_are_rejected() {
    rejected(
        merge(&[layer(|t| { t.file("a", b""); }), layer(|t| { t.file("a/b", b""); })]),
        "not a directory",
    );
    rejected(
        merge(&[layer(|t| { t.symlink("lib", "usr/lib"); }), layer(|t| { t.file("lib/x", b""); })]),
        "not a directory",
    );
}

#[test]
fn files_and_directories_replace_each_other_across_layers() {
    let (tree, _) = merge(&[
        layer(|t| {
            t.dir("a/").file("a/x", b"").file("b", b"");
        }),
        layer(|t| {
            t.file("a", b"").dir("b/").file("b/y", b"");
        }),
    ])
    .unwrap();
    assert!(tree["a"].starts_with("file"));
    assert!(!tree.contains_key("a/x"));
    assert!(tree["b"].starts_with("dir"));
}

#[test]
fn devices_and_fifos_are_skipped_and_counted() {
    let (tree, skipped) = merge(&[layer(|t| {
        t.dir("dev/").header(&Hdr::new("dev/null", b'3')).header(&Hdr::new("p", b'6'));
    })])
    .unwrap();
    assert_eq!(skipped, 2);
    assert!(!tree.contains_key("dev/null"));
}

#[test]
fn owners_outside_the_world_id_range_are_rejected() {
    rejected(merge(&[layer(|t| { t.file_owned("a", b"", 0o644, 65536, 0); })]), "outside 0..65536");
    rejected(merge(&[layer(|t| { t.pax(&[("gid", "100000")]).file("a", b""); })]), "outside 0..65536");
}

#[test]
fn scan_list_strings_count_against_the_name_budget() {
    let opts = OciImportOptions::default();
    let mut tree = MergeTree::new(TreeLimits {
        max_nodes: 1000,
        max_slots: 2000,
        max_name_bytes: 4096,
    });
    let long = format!("{}/l", "p".repeat(200));
    let tar = layer(|t| {
        for _ in 0..30 {
            t.pax(&[("path", &long)]).symlink("x", "t");
        }
    });
    let mut scanned = 0;
    let res = tarstream::for_each_entry(&tar[..], LIMITS, &mut scanned, "l", |e, _| {
        let (_, b) = to_scan(e, &opts, "l")?;
        tree.charge_scan(b)
    });
    rejected(res.map(|_| ()), "path names exceed");
}

// ---------------------------------------------------------------- layout and pass 1

fn plan(bytes: &[u8]) -> Result<OciPlan> {
    plan_with(bytes, &OciImportOptions::default(), &OciPlatform::host())
}

fn plan_with(bytes: &[u8], opts: &OciImportOptions, platform: &OciPlatform) -> Result<OciPlan> {
    plan_oci_import(&spool(bytes), opts, platform, &AtomicBool::new(false))
}

fn simple_layer() -> Layer {
    Layer::gzip(layer(|t| {
        t.dir("etc/").file("etc/os-release", b"ID=test\n").symlink("bin/sh", "/bin/busybox");
    }))
}

#[test]
fn a_well_formed_image_plans_and_reports_its_config() {
    let built = Image::new(vec![simple_layer()]).build();
    let p = plan(&built.archive).unwrap();
    assert_eq!(p.manifest_digest(), format!("sha256:{}", sha256_hex(&built.manifest)));
    assert_eq!(p.config_digest(), format!("sha256:{}", sha256_hex(&built.config)));
    assert_eq!(p.image_config().cmd, ["/bin/sh"]);
    assert_eq!(p.image_config().env, ["PATH=/usr/bin:/bin"]);
    assert_eq!(p.skipped_special_entries(), 0);
}

#[test]
fn image_config_limits_are_enforced_while_planning() {
    let too_many: Vec<String> = (0..=MAX_IMAGE_CONFIG_ITEMS).map(|i| format!("V{i}=1")).collect();
    let long = "x".repeat(MAX_IMAGE_CONFIG_STRING_BYTES + 1);
    let big: Vec<String> = (0..20).map(|_| "y".repeat(60 * 1024)).collect();
    for (run, needle) in [
        (serde_json::json!({ "Env": too_many }), "more than 4096 entries"),
        (serde_json::json!({ "Cmd": [long] }), "longer than"),
        (serde_json::json!({ "User": "a\u{0}b" }), "NUL"),
        (serde_json::json!({ "Env": big }), "exceed"),
    ] {
        let mut img = Image::new(vec![simple_layer()]);
        img.run_config = run;
        rejected(plan(&img.build().archive), needle);
    }
}

#[test]
fn the_plan_summary_carries_what_the_caller_needs_and_validates() {
    let built = Image::new(vec![simple_layer()]).build();
    let s = plan(&built.archive).unwrap().summary();
    assert_eq!(s.manifest_digest, format!("sha256:{}", sha256_hex(&built.manifest)));
    assert_eq!(s.image_config.cmd, ["/bin/sh"]);
    s.validate().unwrap();
    let back: OciPlanSummary = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(back, s);

    let hex = "a".repeat(64);
    assert!(is_sha256_digest(&format!("sha256:{hex}")));
    for bad in [format!("sha256:{}", "A".repeat(64)), format!("sha512:{hex}"), format!("sha256:{hex}0"), "sha256:".into()] {
        assert!(!is_sha256_digest(&bad), "{bad}");
        let mut t = s.clone();
        t.config_digest = bad;
        assert!(t.validate().is_err());
    }
    let mut t = s.clone();
    t.image_config.working_dir = "w\0".into();
    assert!(t.validate().is_err());
}

#[test]
fn uncompressed_and_repeated_layers_are_accepted() {
    let l = Layer::plain(layer(|t| {
        t.file("a", b"x");
    }));
    let mut img = Image::new(vec![l.clone(), l.clone()]);
    img.layers[1].media_type = "application/vnd.docker.image.rootfs.diff.tar".into();
    plan(&img.build().archive).unwrap();
}

#[test]
fn tampered_digests_and_sizes_are_rejected() {
    let img = Image::new(vec![simple_layer()]);
    let built = img.build();
    // Flip one byte of the layer blob in place.
    let blob = &img.layers[0].blob;
    let pos = built.archive.windows(blob.len()).position(|w| w == &blob[..]).unwrap();
    let mut bad = built.archive.clone();
    bad[pos + blob.len() / 2] ^= 0xff;
    rejected(plan(&bad), "blob digest mismatch");

    // diff_id that does not match the uncompressed layer.
    let mut img2 = Image::new(vec![simple_layer()]);
    img2.layers[0].tar = b"other".to_vec();
    rejected(plan(&img2.build().archive), "diff_id mismatch");
}

#[test]
fn descriptors_must_use_sha256_and_true_sizes() {
    let img = Image::new(vec![simple_layer()]);
    let config = img.config_json();
    let mut manifest: serde_json::Value = serde_json::from_slice(&img.manifest_json(&config)).unwrap();
    manifest["layers"][0]["size"] = serde_json::json!(1);
    let m = serde_json::to_vec(&manifest).unwrap();
    let index = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [descriptor(fixture::OCI_MANIFEST, &m, None)]})).unwrap();
    rejected(plan(&archive(&index, &[config.clone(), m, img.layers[0].blob.clone()], &[])), "descriptor says");

    let mut manifest: serde_json::Value = serde_json::from_slice(&img.manifest_json(&config)).unwrap();
    manifest["layers"][0]["digest"] = serde_json::json!(format!("sha512:{}", "a".repeat(128)));
    let m = serde_json::to_vec(&manifest).unwrap();
    let index = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [descriptor(fixture::OCI_MANIFEST, &m, None)]})).unwrap();
    rejected(plan(&archive(&index, &[config, m], &[])), "only sha256");
}

#[test]
fn archive_entries_must_be_unique_regular_files() {
    let built = Image::new(vec![simple_layer()]).build();
    let mut t = RawTar { buf: built.archive[..built.archive.len() - 1024].to_vec() };
    t.file("./index.json", b"{}");
    rejected(plan(&t.finish()), "index.json twice");

    let mut t = RawTar { buf: built.archive[..built.archive.len() - 1024].to_vec() };
    t.symlink(&format!("blobs/sha256/{}", "a".repeat(64)), "x");
    rejected(plan(&t.finish()), "not a regular file");

    let mut t = RawTar { buf: built.archive[..built.archive.len() - 1024].to_vec() };
    t.file("blobs/sha256/ABC", b"");
    rejected(plan(&t.finish()), "invalid blob name");

    let mut t = RawTar { buf: built.archive[..built.archive.len() - 1024].to_vec() };
    t.file("manifest.json", b"[]").symlink("abc/layer.tar", "../blobs/sha256/x");
    plan(&t.finish()).unwrap();
}

#[test]
fn platform_selection_follows_the_rules() {
    let amd = Image::new(vec![simple_layer()]);
    let mut arm = Image::new(vec![Layer::gzip(layer(|t| { t.file("arm", b""); }))]);
    arm.arch = "arm64".into();
    let (ca, cb) = (amd.config_json(), arm.config_json());
    let (ma, mb) = (amd.manifest_json(&ca), arm.manifest_json(&cb));
    let blobs = vec![ca, cb, ma.clone(), mb.clone(), amd.layers[0].blob.clone(), arm.layers[0].blob.clone()];
    let attest = serde_json::json!({"mediaType": fixture::OCI_MANIFEST, "digest": format!("sha256:{}", "0".repeat(64)), "size": 1, "platform": {"os": "unknown", "architecture": "unknown"}});
    let index = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [
        descriptor(fixture::OCI_MANIFEST, &ma, Some(("linux", &amd.arch))),
        descriptor(fixture::OCI_MANIFEST, &mb, Some(("linux", "arm64"))),
        attest,
    ]}))
    .unwrap();
    let ar = archive(&index, &blobs, &[]);
    let host = OciPlatform::host();
    if host.architecture == "amd64" {
        assert_eq!(plan(&ar).unwrap().manifest_digest(), format!("sha256:{}", sha256_hex(&ma)));
    }
    let arm_plan = plan_with(&ar, &OciImportOptions::default(), &OciPlatform::parse("linux/arm64").unwrap()).unwrap();
    assert_eq!(arm_plan.manifest_digest(), format!("sha256:{}", sha256_hex(&mb)));
    rejected(plan_with(&ar, &OciImportOptions::default(), &OciPlatform::parse("linux/s390x").unwrap()), "no manifest");

    // A single platform-less nested index is followed one level down.
    let nested = index.clone();
    let top = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [descriptor(fixture::OCI_INDEX, &nested, None)]})).unwrap();
    let mut blobs2 = blobs.clone();
    blobs2.push(nested);
    plan_with(&archive(&top, &blobs2, &[]), &OciImportOptions::default(), &OciPlatform::parse("linux/arm64").unwrap()).unwrap();

    // The config must agree with the platform even when the index says nothing.
    let single = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [descriptor(fixture::OCI_MANIFEST, &mb, None)]})).unwrap();
    rejected(plan_with(&archive(&single, &blobs, &[]), &OciImportOptions::default(), &OciPlatform::parse("linux/amd64").unwrap()), "image is for");
    // arm64 with no variant is v8, whichever side leaves it out.
    plan_with(&archive(&single, &blobs, &[]), &OciImportOptions::default(), &OciPlatform::parse("linux/arm64/v8").unwrap()).unwrap();

    // With no descriptor platform, a requested variant must be in the config.
    let mut v7 = Image::new(vec![simple_layer()]);
    v7.arch = "arm".into();
    let c7 = v7.config_json();
    let m7 = v7.manifest_json(&c7);
    let only = serde_json::to_vec(&serde_json::json!({"schemaVersion": 2, "manifests": [descriptor(fixture::OCI_MANIFEST, &m7, None)]})).unwrap();
    let ar7 = archive(&only, &[c7, m7, v7.layers[0].blob.clone()], &[]);
    rejected(plan_with(&ar7, &OciImportOptions::default(), &OciPlatform::parse("linux/arm/v7").unwrap()), "variant");
    plan_with(&ar7, &OciImportOptions::default(), &OciPlatform::parse("linux/arm").unwrap()).unwrap();
}

#[test]
fn host_platform_uses_oci_architecture_names() {
    let h = OciPlatform::host();
    assert_eq!(h.os, "linux");
    assert!(!["x86_64", "aarch64"].contains(&h.architecture.as_str()));
    assert!(OciPlatform::parse("linux").is_err());
    assert!(OciPlatform::parse("linux/arm64/v8/x").is_err());
}

#[test]
fn concatenated_gzip_members_are_accepted_and_trailing_bytes_are_not() {
    let tar = layer(|t| {
        t.file("a", b"hello");
    });
    let (head, tail) = tar.split_at(512);
    let mut blob = gzip(head);
    blob.extend(gzip(tail));
    let multi = Layer {
        tar: tar.clone(),
        blob,
        media_type: fixture::OCI_LAYER_GZIP.into(),
    };
    plan(&Image::new(vec![multi.clone()]).build().archive).unwrap();

    for junk in [&b"junk"[..], &[0u8; 64][..]] {
        let mut trailing = multi.clone();
        trailing.blob.extend_from_slice(junk);
        let err = plan(&Image::new(vec![trailing]).build().archive).unwrap_err().to_string();
        assert!(err.contains("layer 0") && !err.contains("digest"), "{err}");
    }
}

#[test]
fn decompressed_bytes_are_capped_including_data_after_the_tar_end() {
    let mut tar = layer(|t| {
        t.file("a", b"x");
    });
    tar.extend(vec![0u8; 4 << 20]);
    let opts = OciImportOptions {
        max_unpacked_bytes: 1 << 20,
        ..OciImportOptions::default()
    };
    rejected(plan_with(&Image::new(vec![Layer::gzip(tar)]).build().archive, &opts, &OciPlatform::host()), "exceed");

    // Bytes are counted per expansion: the same small layer listed many times adds up.
    let l = Layer::gzip(layer(|t| {
        t.file("a", &[7u8; 64 * 1024]);
    }));
    let opts = OciImportOptions {
        max_unpacked_bytes: 512 * 1024,
        ..OciImportOptions::default()
    };
    rejected(plan_with(&Image::new(vec![l; 10]).build().archive, &opts, &OciPlatform::host()), "exceed");
}

#[test]
fn scanned_entries_are_capped_whatever_their_kind() {
    let tar = layer(|t| {
        for i in 0..50 {
            t.whiteout(&format!(".wh.f{i}"));
        }
    });
    let opts = OciImportOptions {
        max_scanned_entries: 20,
        ..OciImportOptions::default()
    };
    rejected(plan_with(&Image::new(vec![Layer::gzip(tar)]).build().archive, &opts, &OciPlatform::host()), "more than 20 tar headers");
}

#[test]
fn too_many_layers_and_mismatched_diff_ids_are_rejected() {
    let opts = OciImportOptions {
        max_layers: 2,
        ..OciImportOptions::default()
    };
    rejected(plan_with(&Image::new(vec![simple_layer(); 3]).build().archive, &opts, &OciPlatform::host()), "more than 2 layers");
}

#[test]
fn a_set_cancel_flag_stops_pass_one() {
    let built = Image::new(vec![simple_layer()]).build();
    let r = plan_oci_import(&spool(&built.archive), &OciImportOptions::default(), &OciPlatform::host(), &AtomicBool::new(true));
    assert!(matches!(r, Err(StoreError::Cancelled)), "{r:?}");
}

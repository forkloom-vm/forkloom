use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

use super::*;
use crate::files::tests::{Dir, pieces};

const FILE: u8 = b'0';
const HARD: u8 = b'1';
const LINK: u8 = b'2';
const DIR: u8 = b'5';

/// One entry, as the bytes of a ustar header and its contents.
fn entry(kind: u8, path: &str, mode: u32, link: &str, data: &[u8]) -> Vec<u8> {
    let mut h = Header::new_ustar();
    h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
    h.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
    h.set_entry_type(EntryType::new(kind));
    h.set_mode(mode);
    h.set_uid(4711);
    h.set_gid(4711);
    h.set_mtime(1_000_000_000);
    h.set_size(data.len() as u64);
    h.set_cksum();
    let mut out = h.as_bytes().to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

fn file(path: &str, data: &[u8]) -> Vec<u8> {
    entry(FILE, path, 0o644, "", data)
}

fn dir(path: &str, mode: u32) -> Vec<u8> {
    entry(DIR, path, mode, "", b"")
}

fn link(path: &str, to: &str) -> Vec<u8> {
    entry(LINK, path, 0o777, to, b"")
}

fn hard(path: &str, to: &str) -> Vec<u8> {
    entry(HARD, path, 0o644, to, b"")
}

fn tar(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut all = entries.concat();
    all.resize(all.len() + 1024, 0);
    all
}

fn unpack_to(to: &str, tar: &[u8]) -> Result<Unpacked, BackendError> {
    // In pieces that end anywhere.
    let all: Vec<_> = tar.chunks(700).collect();
    unpack_tar(to, false, &mut pieces(&all))
}

fn unpack(d: &Dir, entries: &[Vec<u8>]) -> Result<Unpacked, BackendError> {
    unpack_to(&d.at("."), &tar(entries))
}

fn code(r: Result<Unpacked, BackendError>) -> ErrorCode {
    r.unwrap_err().code
}

fn read(d: &Dir, path: &str) -> Vec<u8> {
    fs::read(d.at(path)).unwrap()
}

#[test]
fn everything_a_tar_can_have_is_unpacked() {
    let d = Dir::new();
    let done = unpack(
        &d,
        &[
            entry(b'g', "global", 0, "", &vec![b'x'; 100_000]),
            dir("./", 0o777),
            dir("d/", 0o750),
            entry(FILE, "d/run", 0o6755, "", b"#!"),
            file("made/on/the/way", &vec![7; 200_000]),
            link("l", "d/run"),
            link("away", "/etc/passwd"),
            hard("h", "./d//run"),
            entry(0, "old-style-dir/", 0o755, "", b""),
        ],
    );
    let done = done.unwrap();
    assert_eq!((done.entries, done.bytes), (8, 200_002));
    assert_eq!(
        d.names("."),
        ["away", "d", "h", "l", "made", "old-style-dir"]
    );
    assert_eq!(
        [d.mode("d"), d.mode("d/run"), d.mode("made/on")],
        [0o750, 0o755, 0o755]
    );
    let run = fs::metadata(d.at("d/run")).unwrap();
    assert_eq!((run.mtime(), run.nlink()), (1_000_000_000, 2));
    assert_ne!(run.uid(), 4711);
    assert_eq!(read(&d, "made/on/the/way"), vec![7; 200_000]);
    assert_eq!(
        fs::read_link(d.at("away")).unwrap().to_str(),
        Some("/etc/passwd")
    );

    // Again over itself.
    assert_eq!(
        unpack(&d, &[file("d/run", b"2"), link("l", "x"), dir("d", 0o777)])
            .unwrap()
            .entries,
        3
    );
    assert_eq!(
        (read(&d, "d/run"), read(&d, "h")),
        (b"2".to_vec(), b"#!".to_vec())
    );
    assert_eq!(d.mode("d"), 0o750);
    assert_eq!(unpack(&d, &[]).unwrap(), Unpacked::default());
}

#[test]
fn directories_that_are_there_stay_as_they_are() {
    let d = Dir::new();
    fs::create_dir_all(d.at("usr/bin")).unwrap();
    symlink("usr/bin", d.at("bin")).unwrap();
    d.chmod(".", 0o1777);
    d.chmod("usr/bin", 0o711);
    unpack(
        &d,
        &[dir("./", 0o700), dir("bin/", 0o755), file("bin/tool", b"t")],
    )
    .unwrap();
    assert_eq!(read(&d, "usr/bin/tool"), b"t");
    assert!(fs::symlink_metadata(d.at("bin")).unwrap().is_symlink());
    assert_eq!([d.mode("."), d.mode("usr/bin")], [0o1777, 0o711]);
}

#[test]
fn what_is_in_the_way_is_replaced_unless_it_is_a_directory() {
    let d = Dir::new();
    fs::write(d.at("kept"), b"kept").unwrap();
    symlink("kept", d.at("a")).unwrap();
    fs::write(d.at("b"), b"old").unwrap();
    fs::create_dir_all(d.at("full/x")).unwrap();
    unpack(&d, &[file("a", b"new"), link("b", "kept")]).unwrap();
    assert_eq!(
        [read(&d, "a"), read(&d, "kept"), read(&d, "b")],
        [b"new".to_vec(), b"kept".to_vec(), b"kept".to_vec()]
    );
    for bad in [
        file("full", b""),
        link("full", "a"),
        hard("full", "a"),
        dir("a", 0o755),
        dir("b", 0o755),
    ] {
        assert_eq!(code(unpack(&d, &[bad])), ErrorCode::FileRefused);
    }
    assert_eq!(d.names("."), ["a", "b", "full", "kept"]);
}

#[test]
fn nothing_leaves_the_directory() {
    let out = Dir::new();
    fs::write(out.at("secret"), b"secret").unwrap();
    let d = Dir::new();
    let bad_paths = ["/etc/x", "../x", "a/../../x", "a/..", "", "."];
    for path in bad_paths {
        assert_eq!(
            code(unpack(&d, &[file(path, b"")])),
            ErrorCode::InvalidArchive,
            "{path}"
        );
        if path != "." {
            assert_eq!(
                code(unpack(&d, &[dir(path, 0o755)])),
                ErrorCode::InvalidArchive,
                "{path}"
            );
        }
        assert_eq!(
            code(unpack(&d, &[file("f", b""), hard("h", path)])),
            ErrorCode::InvalidArchive,
            "{path}"
        );
    }
    for to in [
        out.at("."),
        format!(
            "../{}",
            out.at(".")
                .trim_end_matches("/.")
                .rsplit('/')
                .next()
                .unwrap()
        ),
    ] {
        let through = |e: Vec<u8>| code(unpack(&d, &[link("out", &to), e]));
        assert_eq!(through(file("out/x", b"")), ErrorCode::FileRefused);
        assert_eq!(through(file("out/secret", b"")), ErrorCode::FileRefused);
        assert_eq!(through(dir("out/x", 0o755)), ErrorCode::FileRefused);
        assert_eq!(through(dir("out", 0o700)), ErrorCode::FileRefused);
        assert_eq!(through(link("out/x", "y")), ErrorCode::FileRefused);
        assert_eq!(through(hard("h", "out/secret")), ErrorCode::FileRefused);
        assert_eq!(through(hard("out/h", "f")), ErrorCode::FileRefused);
    }
    assert_eq!(out.names("."), ["secret"]);
    assert_eq!(read(&out, "secret"), b"secret");
    // An absolute link is not followed even if it stays in it, whatever the directory is.
    let inside = d.at("in");
    assert_eq!(
        code(unpack(
            &d,
            &[dir("in", 0o755), link("abs", &inside), file("abs/x", b"")]
        )),
        ErrorCode::FileRefused
    );
    unpack(&d, &[link("rel", "in"), file("rel/x", b"1")]).unwrap();
    assert_eq!(read(&d, "in/x"), b"1");
    assert_eq!(
        code(unpack_to("/proc/self", &tar(&[]))),
        ErrorCode::FileRefused
    );
}

#[test]
fn a_hard_link_is_to_a_file_of_the_directory() {
    let d = Dir::new();
    let ok = [file("sub/f", b"1"), link("l", "sub/f"), link("s", "sub")];
    unpack(&d, &ok).unwrap();
    // Its source is named from the directory, not from where the link is.
    unpack(
        &d,
        &[
            hard("sub/g", "sub/f"),
            hard("t", "s/f"),
            hard("sub/f", "sub/f"),
            hard("s/f", "t"),
        ],
    )
    .unwrap();
    assert_eq!(fs::metadata(d.at("sub/f")).unwrap().nlink(), 3);
    for source in ["l", "sub", "s", "f"] {
        let e = code(unpack(&d, &[hard("sub/g", source)]));
        let missing = source == "f";
        assert_eq!(
            e,
            if missing {
                ErrorCode::FileNotFound
            } else {
                ErrorCode::FileRefused
            },
            "{source}"
        );
    }
    // What it was to replace is still there.
    assert_eq!(read(&d, "sub/g"), b"1");
}

#[test]
fn directories_get_their_permissions_at_the_end() {
    let good = [
        dir("real", 0o755),
        link("via", "real"),
        dir("via/ro", 0o555),
        dir("via/ro/none", 0),
        file("via/ro/none/f", b"1"),
        dir("real/ro/none/deep", 0o070),
        file("real/ro/none/deep/f", b"2"),
        // Only the first one counts.
        dir("real/ro", 0o700),
    ];
    let check = |d: &Dir| {
        assert_eq!(
            ["real/ro", "real/ro/none", "real/ro/none/deep"].map(|p| d.mode(p)),
            [0o555, 0, 0o070]
        );
        assert_eq!(d.names("."), ["real", "via"]);
    };
    let d = Dir::new();
    unpack(&d, &good).unwrap();
    check(&d);

    let d = Dir::new();
    let mut bad = good.to_vec();
    bad.push(entry(b'3', "device", 0o644, "", b""));
    assert_eq!(code(unpack(&d, &bad)), ErrorCode::InvalidArchive);
    check(&d);

    let d = Dir::new();
    let all = good.concat();
    let mut data = pieces(&[&all]);
    let mut aborted = || data()?.map_or_else(|| Err(io::Error::other("given up")), |p| Ok(Some(p)));
    let e = unpack_tar(&d.at("."), false, &mut aborted).unwrap_err();
    assert!(e.message.contains("given up"), "{e:?}");
    check(&d);
}

/// Nor does the agent remember more of them than it has memory for.
#[test]
fn only_so_many_directories_get_their_permissions_at_the_end() {
    let d = Dir::new();
    let deep = format!("{}/", "d".repeat(250)).repeat(15);
    let n = MAX_LATER_BYTES / deep.len();
    let all = (0..n).flat_map(|i| [pax(&[("path", &format!("{deep}{i}"))]), dir("x", 0)]);
    let e = unpack(&d, &all.collect::<Vec<_>>()).unwrap_err();
    assert_eq!(e.code, ErrorCode::FileRefused, "{e:?}");
    let made = d.names(&deep);
    assert!(made.len() < n, "{}", made.len());
    for name in made {
        assert_eq!(d.mode(&format!("{deep}{name}")), 0);
    }
}

#[test]
fn permissions_go_to_the_directory_that_was_made() {
    for link_away in [true, false] {
        let (d, other) = (Dir::new(), Dir::new());
        other.chmod(".", 0o750);
        let all = tar(&[dir("a/ro", 0o555), file("last", b"")]);
        let mut data = pieces(&[&all[..512], &all[512..]]);
        let mut n = 0;
        let mut swapping = || {
            n += 1;
            if n == 2 {
                fs::rename(d.at("a/ro"), d.at("a/was")).unwrap();
                if link_away {
                    symlink(other.at("."), d.at("a/ro")).unwrap();
                } else {
                    fs::create_dir(d.at("a/ro")).unwrap();
                    d.chmod("a/ro", 0o750);
                }
            }
            data()
        };
        assert_eq!(
            code(unpack_tar(&d.at("."), false, &mut swapping)),
            ErrorCode::FileRefused
        );
        let now = if link_away {
            other.mode(".")
        } else {
            d.mode("a/ro")
        };
        assert_eq!(now, 0o750, "{link_away}");
        assert_eq!(read(&d, "last"), b"");
    }
}

#[test]
fn a_tar_that_is_cut_off_or_wrong_is_an_error() {
    let d = Dir::new();
    let whole = tar(&[file("f", &[1; 1000]), file("g", b"")]);
    for n in [1, 511, 512, 513, 1200, 1511, 1537, 2000] {
        assert_eq!(
            code(unpack_to(&d.at("."), &whole[..n])),
            ErrorCode::InvalidArchive,
            "{n}"
        );
    }
    let mut broken = whole.clone();
    broken[0] ^= 1;
    assert_eq!(
        code(unpack_to(&d.at("."), &broken)),
        ErrorCode::InvalidArchive
    );
    for kind in *b"3467SMV" {
        let e = code(unpack(&d, &[entry(kind, "x", 0o644, "", b"")]));
        assert_eq!(e, ErrorCode::InvalidArchive, "{}", char::from(kind));
    }
    for bad in [
        entry(LINK, "l", 0o777, "", b""),
        entry(LINK, "l", 0o777, "x", b"contents"),
        entry(DIR, "d", 0o777, "", b"contents"),
    ] {
        assert_eq!(code(unpack(&d, &[bad])), ErrorCode::InvalidArchive);
    }
    assert_eq!(
        code(unpack_to(&d.at("missing"), &whole)),
        ErrorCode::FileNotFound
    );
    assert_eq!(code(unpack_to(&d.at("f"), &whole)), ErrorCode::FileRefused);
    let made = unpack_tar(&d.at("x/y"), true, &mut pieces(&[&whole])).unwrap();
    assert_eq!((made.entries, d.mode("x/y")), (2, 0o755));
}

fn pax(items: &[(&str, &str)]) -> Vec<u8> {
    let mut text = String::new();
    for (k, v) in items {
        let rest = k.len() + v.len() + 3;
        let mut n = rest + 1;
        while n != rest + n.to_string().len() {
            n += 1;
        }
        text += &format!("{n} {k}={v}\n");
    }
    entry(b'x', "pax", 0o644, "", text.as_bytes())
}

#[test]
fn extension_headers_are_read() {
    let d = Dir::new();
    let long = format!("{}/{}", "d".repeat(200), "f".repeat(200));
    unpack(
        &d,
        &[
            pax(&[
                ("path", &long),
                ("mtime", "1234567890.25"),
                ("size", "3"),
                ("comment", "?"),
            ]),
            file("short", b"abc"),
            pax(&[("path", "early"), ("mtime", "-1.5")]),
            file("short", b""),
            pax(&[("linkpath", &long)]),
            hard("hard", "short"),
            entry(
                b'L',
                "././@LongLink",
                0,
                "",
                format!("{long}2\0").as_bytes(),
            ),
            entry(b'K', "././@LongLink", 0, "", format!("{long}\0").as_bytes()),
            link("short", "short"),
            file("after", b""),
        ],
    )
    .unwrap();
    assert_eq!(
        (read(&d, &long), read(&d, "hard")),
        (b"abc".to_vec(), b"abc".to_vec())
    );
    let m = fs::metadata(d.at(&long)).unwrap();
    assert_eq!((m.mtime(), m.mtime_nsec()), (1_234_567_890, 250_000_000));
    let m = fs::metadata(d.at("early")).unwrap();
    assert_eq!((m.mtime(), m.mtime_nsec()), (-2, 500_000_000));
    assert_eq!(
        fs::read_link(d.at(&format!("{long}2"))).unwrap().to_str(),
        Some(long.as_str())
    );
    assert_eq!(d.names("."), ["after", &"d".repeat(200), "early", "hard"]);

    let too_long = "x".repeat(65 * 1024);
    let deep = "x/".repeat(2048);
    for bad in [
        vec![pax(&[("path", &too_long)]), file("f", b"")],
        vec![entry(b'L', "", 0, "", too_long.as_bytes()), file("f", b"")],
        vec![pax(&[("comment", &too_long)]), file("f", b"")],
        vec![pax(&[("path", &deep)]), file("f", b"")],
        vec![pax(&[("path", "../x")]), file("f", b"")],
        vec![entry(b'L', "", 0, "", b"/x\0"), file("f", b"")],
        vec![pax(&[("linkpath", "../x")]), hard("h", "after")],
        vec![pax(&[("size", "4")]), file("f", b"abc")],
        vec![pax(&[("size", "x")]), file("f", b"abc")],
        vec![pax(&[("mtime", "x")]), file("f", b"abc")],
        vec![pax(&[("GNU.sparse.major", "1")]), file("f", b"abc")],
        vec![pax(&[("path", "f")])],
        vec![entry(b'x', "", 0, "", b"99 path=f\n"), file("f", b"")],
    ] {
        assert_eq!(code(unpack(&d, &bad)), ErrorCode::InvalidArchive);
    }
    // A header that says it is short does not end within the next one.
    assert!(!d.names(".").contains(&"f".to_owned()));
}

#[test]
fn a_deep_directory_is_unpacked() {
    let d = Dir::new();
    let deep = "d/".repeat(2000);
    let path = format!("{deep}f");
    let all = [
        pax(&[("path", &deep)]),
        dir("x", 0o500),
        pax(&[("path", &path)]),
        file("x", b"1"),
    ];
    unpack(&d, &all).unwrap();
    assert_eq!((read(&d, &path), d.mode(&deep)), (b"1".to_vec(), 0o500));
}

#[test]
fn common_programs_write_tars_that_are_unpacked() {
    let (src, d) = (Dir::new(), Dir::new());
    let long = "n".repeat(180);
    fs::create_dir_all(src.at("in/dir")).unwrap();
    fs::write(src.at("in/dir/f"), b"1").unwrap();
    fs::write(src.at(&format!("in/{long}")), b"2").unwrap();
    symlink("dir/f", src.at("in/l")).unwrap();
    src.chmod("in/dir/f", 0o755);
    let python = "import tarfile,sys\nwith tarfile.open(sys.argv[1],'w') as t: t.add('.')";
    let git = "git init -q && git add . && git -c user.name=t -c user.email=t@t commit -qm t && \
               git archive HEAD > \"$0\" && rm -rf .git";
    for (i, (cmd, args)) in [
        ("tar", vec!["-cf"]),
        ("tar", vec!["--format=pax", "-cf"]),
        ("python3", vec!["-c", python]),
        ("sh", vec!["-c", git]),
    ]
    .into_iter()
    .enumerate()
    {
        let tar = src.at(&format!("{i}.tar"));
        let mut c = Command::new(cmd);
        c.args(args).arg(&tar).current_dir(src.at("in"));
        if cmd == "tar" {
            c.arg(".");
        }
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let to = format!("to{i}");
        fs::create_dir(d.at(&to)).unwrap();
        unpack_to(&d.at(&to), &fs::read(&tar).unwrap()).unwrap();
        assert_eq!(d.names(&to), ["dir", "l", &long], "{cmd}");
        assert_eq!(read(&d, &format!("{to}/l")), b"1");
        assert_eq!(read(&d, &format!("{to}/{long}")), b"2");
        assert_eq!(d.mode(&format!("{to}/dir/f")) & 0o700, 0o700);
    }
}

use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::*;
use crate::linux_sys::RESOLVE_BENEATH;

/// An empty directory, removed with everything in it.
pub(crate) struct Dir(PathBuf);

impl Dir {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("aos-files-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn at(&self, path: &str) -> String {
        self.0.join(path).to_str().unwrap().to_owned()
    }

    pub(crate) fn mode(&self, path: &str) -> u32 {
        fs::symlink_metadata(self.at(path)).unwrap().mode() & 0o7777
    }

    pub(crate) fn chmod(&self, path: &str, mode: u32) {
        fs::set_permissions(self.at(path), Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn names(&self, path: &str) -> Vec<String> {
        let all = fs::read_dir(self.at(path)).unwrap();
        let mut all: Vec<_> = all
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Hands out `all`, then the end.
pub(crate) fn pieces(all: &[&[u8]]) -> impl FnMut() -> io::Result<Option<Vec<u8>>> + use<> {
    let mut all: Vec<_> = all.iter().rev().map(|p| p.to_vec()).collect();
    move || Ok(all.pop())
}

fn write(path: &str, mode: u32, parents: bool, data: &[u8]) -> Result<u64, BackendError> {
    write_file(path, mode, parents, &mut pieces(&[data]))
}

fn code<T: std::fmt::Debug>(r: Result<T, BackendError>) -> ErrorCode {
    r.unwrap_err().code
}

#[test]
fn a_file_is_read_in_pieces_to_its_end() {
    let d = Dir::new();
    let f = d.at("f");
    fs::write(&f, b"hello\0world").unwrap();
    d.chmod("f", 0o4751);
    let read = |offset, len| {
        let c = read_file(&f, offset, len).unwrap();
        assert_eq!((c.size, c.mode), (11, 0o4751));
        assert!(c.ctime_ns > 1_600_000_000_000_000_000);
        (c.data, c.eof)
    };
    assert_eq!(read(0, 5), (b"hello".to_vec(), false));
    // As much as was asked for says nothing about the end.
    assert_eq!(read(5, 6), (b"\0world".to_vec(), false));
    assert_eq!(read(11, 1), (vec![], true));
    assert_eq!(read(0, 12), (b"hello\0world".to_vec(), true));
    assert_eq!(read(i64::MAX as u64 - 1, 512 * 1024), (vec![], true));
    assert_eq!(read(i64::MAX as u64, 1), (vec![], true));
    symlink("f", d.at("l")).unwrap();
    assert_eq!(read_file(&d.at("l"), 0, 1).unwrap().data, b"h");
}

#[test]
fn what_is_no_regular_file_is_not_read() {
    let d = Dir::new();
    // Opened to be read, this one waits for a writer.
    assert!(
        Command::new("mkfifo")
            .arg(d.at("p"))
            .status()
            .unwrap()
            .success()
    );
    let _s = UnixListener::bind(d.at("s")).unwrap();
    for path in [&d.at("p"), &d.at("s"), &d.at("."), "/dev/zero"] {
        assert_eq!(
            code(read_file(path, 0, 1)),
            ErrorCode::FileRefused,
            "{path}"
        );
        assert_eq!(
            code(write(path, 0, false, b"")),
            ErrorCode::FileRefused,
            "{path}"
        );
    }
    let missing = d.at("missing");
    assert_eq!(code(read_file(&missing, 0, 1)), ErrorCode::FileNotFound);
    assert_eq!(
        code(list_directory(&missing, b"", 1)),
        ErrorCode::FileNotFound
    );
    fs::write(d.at("f"), b"").unwrap();
    assert_eq!(
        code(list_directory(&d.at("f"), b"", 1)),
        ErrorCode::FileRefused
    );
    assert_eq!(code(read_file(&d.at("f/x"), 0, 1)), ErrorCode::FileRefused);
}

#[test]
fn nothing_in_proc_is_reached() {
    let d = Dir::new();
    fs::write(d.at("f"), b"x").unwrap();
    let open = File::open(d.at("f")).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&open);
    let f = d.at("f");
    for (i, target) in [
        "/proc/self/environ",
        "/proc/1/maps",
        "/proc/version",
        &format!("/proc/self/fd/{fd}"),
        &format!("/proc/self/root{f}"),
        "/proc/sys/kernel/hostname",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            code(read_file(target, 0, 9)),
            ErrorCode::FileRefused,
            "{target}"
        );
        let link = d.at(&format!("l{i}"));
        symlink(target, &link).unwrap();
        assert_eq!(
            code(read_file(&link, 0, 9)),
            ErrorCode::FileRefused,
            "{target}"
        );
        assert_eq!(
            code(write(&link, 0, false, b"no")),
            ErrorCode::FileRefused,
            "{target}"
        );
    }
    assert_eq!(fs::read(&f).unwrap(), b"x");
    for dir in [
        "/proc",
        "/proc/self/task",
        "/proc/self/cwd",
        "/proc/self/root",
    ] {
        assert_eq!(
            code(list_directory(dir, b"", 9)),
            ErrorCode::FileRefused,
            "{dir}"
        );
    }
}

#[test]
fn a_file_is_replaced_as_a_whole() {
    let d = Dir::new();
    let f = d.at("f");
    assert_eq!(
        write_file(&f, 0, false, &mut pieces(&[b"one ", b"two"])).unwrap(),
        7
    );
    assert_eq!(
        (fs::read(&f).unwrap(), d.mode("f")),
        (b"one two".to_vec(), 0o644)
    );

    fs::hard_link(&f, d.at("old")).unwrap();
    for (before, asked, after) in [
        (0o600, 0, 0o600),
        (0o444, 0, 0o444),
        (0, 0, 0),
        (0o4711, 0, 0o711),
        (0o600, 0o755, 0o755),
    ] {
        d.chmod("f", before);
        assert_eq!(write(&f, asked, false, b"new").unwrap(), 3);
        assert_eq!(d.mode("f"), after, "{before:o}, {asked:o}");
    }
    assert_eq!(fs::read(d.at("old")).unwrap(), b"one two");
    assert_eq!(write(&f, 0, false, b"").unwrap(), 0);
    assert_eq!(fs::read(&f).unwrap(), b"");
    assert_eq!(d.names("."), ["f", "old"]);
}

#[test]
fn an_upload_that_is_given_up_leaves_nothing() {
    let d = Dir::new();
    let f = d.at("in/f");
    fs::create_dir(d.at("in")).unwrap();
    fs::write(&f, b"old").unwrap();
    for rename in [false, true] {
        let mut n = 0;
        let mut data = || {
            n += 1;
            if n == 1 {
                return Ok(Some(b"new".to_vec()));
            }
            if rename {
                fs::rename(d.at("in"), d.at("moved")).unwrap();
            }
            Err(io::Error::other("given up"))
        };
        assert_eq!(
            code(write_file(&f, 0, false, &mut data)),
            ErrorCode::Internal
        );
        let dir = if rename { "moved" } else { "in" };
        assert_eq!(d.names(dir), ["f"]);
        assert_eq!(fs::read(d.at(&format!("{dir}/f"))).unwrap(), b"old");
    }
    // It goes where the directory went.
    let mut data = pieces(&[b"new"]);
    let mut moving = || {
        let _ = fs::rename(d.at("moved"), d.at("again"));
        data()
    };
    write_file(&d.at("moved/f"), 0, false, &mut moving).unwrap();
    assert_eq!(fs::read(d.at("again/f")).unwrap(), b"new");
    assert_eq!(d.names("again"), ["f"]);
}

#[test]
fn links_stay_and_are_written_through() {
    let d = Dir::new();
    fs::create_dir_all(d.at("a/b")).unwrap();
    fs::write(d.at("a/target"), b"old").unwrap();
    symlink("../target", d.at("a/b/one")).unwrap();
    symlink(d.at("a/b/one"), d.at("two")).unwrap();
    symlink("nowhere", d.at("a/dangling")).unwrap();
    symlink("no/where", d.at("deep")).unwrap();
    symlink("loop", d.at("loop")).unwrap();
    write(&d.at("two"), 0, false, b"new").unwrap();
    assert_eq!(fs::read(d.at("a/target")).unwrap(), b"new");
    write(&d.at("a/dangling"), 0, false, b"made").unwrap();
    assert_eq!(fs::read(d.at("a/nowhere")).unwrap(), b"made");
    for link in ["a/b/one", "two", "a/dangling"] {
        assert!(
            fs::symlink_metadata(d.at(link)).unwrap().is_symlink(),
            "{link}"
        );
    }
    // What a link says is not written out in the request.
    assert_eq!(
        code(write(&d.at("deep"), 0, true, b"")),
        ErrorCode::FileNotFound
    );
    assert_eq!(
        code(write(&d.at("loop"), 0, true, b"")),
        ErrorCode::FileRefused
    );
    for (i, to) in ["/", ".", "..", "a/", "a/..", "a/new/"]
        .into_iter()
        .enumerate()
    {
        let link = d.at(&format!("n{i}"));
        symlink(to, &link).unwrap();
        assert_eq!(
            code(write(&link, 0, true, b"")),
            ErrorCode::FileRefused,
            "{to}"
        );
    }
    assert_eq!(d.names("a"), ["b", "dangling", "nowhere", "target"]);
}

#[test]
fn directories_are_made_if_asked() {
    let d = Dir::new();
    fs::create_dir(d.at("real")).unwrap();
    d.chmod("real", 0o700);
    symlink("real", d.at("link")).unwrap();
    symlink("gone", d.at("dead")).unwrap();
    fs::write(d.at("file"), b"").unwrap();
    let f = d.at("link/x//./y/f");
    assert_eq!(code(write(&f, 0, false, b"1")), ErrorCode::FileNotFound);
    write(&f, 0, true, b"1").unwrap();
    assert_eq!(fs::read(d.at("real/x/y/f")).unwrap(), b"1");
    let modes = ["real", "real/x", "real/x/y"].map(|p| d.mode(p));
    assert_eq!(modes, [0o700, 0o755, 0o755]);
    assert_eq!(
        code(write(&d.at("dead/f"), 0, true, b"1")),
        ErrorCode::FileNotFound
    );
    assert_eq!(
        code(write(&d.at("file/f"), 0, true, b"1")),
        ErrorCode::FileRefused
    );
    assert_eq!(d.names("."), ["dead", "file", "link", "real"]);
}

/// All pages of `max` names, and how many there were.
fn pages(path: &str, max: usize) -> (Vec<DirEntry>, usize) {
    let (mut all, mut n): (Vec<DirEntry>, _) = (Vec::new(), 0);
    loop {
        let after = all.last().map_or(Vec::new(), |e| e.name.0.clone());
        let page = list_directory(path, &after, max).unwrap();
        n += 1;
        assert!(page.entries.len() <= max);
        assert!(!page.has_more || page.entries.len() == max);
        all.extend(page.entries);
        if !page.has_more {
            return (all, n);
        }
    }
}

#[test]
fn a_directory_is_listed_in_the_order_of_the_bytes() {
    let d = Dir::new();
    assert_eq!(pages(&d.at("."), 1), (vec![], 1));
    // As text it would come before the last one.
    let odd = std::ffi::OsString::from_vec(b"b\xff".to_vec());
    fs::write(d.0.join(&odd), b"12").unwrap();
    fs::create_dir(d.at("a")).unwrap();
    symlink("/nowhere", d.at("b")).unwrap();
    fs::write(d.at("b\u{ff}"), b"1").unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(d.at("B"))
            .status()
            .unwrap()
            .success()
    );
    let expected = [
        (b"B".to_vec(), FileKind::Other),
        (b"a".to_vec(), FileKind::Directory),
        (b"b".to_vec(), FileKind::Symlink),
        (b"b\xc3\xbf".to_vec(), FileKind::File),
        (b"b\xff".to_vec(), FileKind::File),
    ];
    for (max, n) in [(1, 5), (2, 3), (4, 2), (5, 1), (1000, 1)] {
        let (all, pages) = pages(&d.at("."), max);
        let seen: Vec<_> = all.iter().map(|e| (e.name.0.clone(), e.kind)).collect();
        assert_eq!((seen.as_slice(), pages), (expected.as_slice(), n), "{max}");
        assert_eq!((all[3].size, all[3].mode & 0o600), (1, 0o600));
    }
}

#[test]
fn a_large_directory_is_listed() {
    let d = Dir::new();
    for i in 0..10_000 {
        File::create(d.at(&format!("{i:x}"))).unwrap();
    }
    let (all, n) = pages(&d.at("."), 1000);
    assert_eq!((all.len(), n), (10_000, 10));
    assert!(all.is_sorted_by(|a, b| a.name.0 < b.name.0));
}

/// The kernel gives up on a `..` below a directory while anything is renamed.
#[test]
fn renames_do_not_get_in_the_way_of_a_path() {
    let d = Dir::new();
    fs::create_dir_all(d.at("a/b")).unwrap();
    fs::write(d.at("f"), b"1").unwrap();
    fs::write(d.at("old"), b"1").unwrap();
    let root = OwnedFd::from(File::open(d.at(".")).unwrap());
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                fs::rename(d.at("old"), d.at("new")).unwrap();
                fs::rename(d.at("new"), d.at("old")).unwrap();
            }
        });
        let flags = libc::O_PATH;
        let open = |_| open_at(Some(&root), b"a/b/../../f", flags, RESOLVE_BENEATH).err();
        let failed: Vec<_> = (0..100_000).filter_map(open).collect();
        stop.store(true, Ordering::Relaxed);
        assert!(failed.is_empty(), "{failed:?}");
    });
}

#[test]
fn an_error_has_only_the_beginning_of_a_long_path() {
    let e = read_file(&format!("/{}", "\u{1}".repeat(4000)), 0, 1).unwrap_err();
    assert!(e.message.len() < 1600, "{}", e.message.len());
}

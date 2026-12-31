//! File operations against guests that keep to the protocol, and others (R-049 design, D4).

use std::io::Read;
use std::thread::{self, JoinHandle};

use aos_guest::{
    AgentState, BytesPayload, DirEntry, ErrorCode, FileKind, FrameCodec, GuestRequest,
    GuestResponse, RequestEnvelope, ResponseEnvelope,
};

use super::*;

/// The guest's end of the connection.
struct Guest {
    sock: UnixStream,
    id: u64,
}

impl Guest {
    fn next(&mut self) -> GuestRequest {
        let env: RequestEnvelope = FrameCodec::default()
            .read_frame(&mut self.sock)
            .unwrap()
            .unwrap();
        self.id = env.req_id;
        env.payload
    }

    fn say(&mut self, r: GuestResponse) {
        let env = ResponseEnvelope::new(self.id, r);
        FrameCodec::default()
            .write_frame(&mut self.sock, &env)
            .unwrap();
    }

    fn pong(&mut self, features: u32) {
        let GuestRequest::Ping { nonce } = self.next() else {
            panic!("no Ping");
        };
        self.say(GuestResponse::Pong {
            nonce,
            state: AgentState::Ready,
            uptime_ms: 0,
            pid: 1,
            epoch_generation: 0,
            features,
        });
    }

    /// Say `Need` until there is no more; returns how much there was.
    fn take_all(&mut self) -> u64 {
        let mut n = 0;
        loop {
            self.say(GuestResponse::Need);
            match self.next() {
                GuestRequest::Data { data } => n += data.len() as u64,
                GuestRequest::End => return n,
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A connection to a guest that does `f` after it said that it has files.
fn guest(f: impl FnOnce(&mut Guest) + Send + 'static) -> (GuestConn, JoinHandle<()>) {
    let (host, sock) = UnixStream::pair().unwrap();
    let t = thread::spawn(move || {
        let mut g = Guest { sock, id: 0 };
        g.pong(1);
        f(&mut g);
    });
    (GuestConn::with_cancel(host, None).unwrap(), t)
}

fn read() -> FileOp<'static> {
    FileOp::Read {
        path: "/f".into(),
        offset: 0,
        length: 4,
    }
}

fn list() -> FileOp<'static> {
    FileOp::List {
        path: "/".into(),
        after: b"b".to_vec(),
        max_entries: 2,
    }
}

fn write(data: &mut (dyn Read + Send)) -> FileOp<'_> {
    FileOp::Write {
        path: "/f".into(),
        mode: 0,
        create_parents: false,
        data,
    }
}

fn unpack(data: &mut (dyn Read + Send)) -> FileOp<'_> {
    FileOp::Unpack {
        directory: "/".into(),
        create_parents: false,
        data,
    }
}

fn chunk(data: &[u8], eof: bool) -> GuestResponse {
    GuestResponse::FileChunk {
        data: data.into(),
        size: 9,
        mode: 0o644,
        ctime_ns: 1,
        eof,
    }
}

fn listing(names: &[&[u8]], has_more: bool) -> GuestResponse {
    let entry = |n: &&[u8]| DirEntry {
        name: BytesPayload::from(*n),
        kind: FileKind::File,
        size: 0,
        mode: 0,
    };
    GuestResponse::Listing {
        entries: names.iter().map(entry).collect(),
        has_more,
    }
}

fn error() -> GuestResponse {
    GuestResponse::Error {
        code: ErrorCode::NoSpace,
        message: "full".into(),
    }
}

fn is_violation<T: std::fmt::Debug>(r: Result<T, SandboxError>, what: &str) {
    let e = r.unwrap_err();
    assert!(
        matches!(e, SandboxError::ProtocolViolation(_)),
        "{what}: {e:?}"
    );
    assert!(e.to_string().len() < 1000, "{what}");
}

#[test]
fn a_guest_that_keeps_to_the_protocol_is_understood() {
    let (mut c, t) = guest(|g| {
        assert!(matches!(g.next(), GuestRequest::ReadFile { length: 4, .. }));
        g.say(chunk(b"1234", false));
        g.next();
        g.say(chunk(b"123", true));
        g.next();
        g.say(listing(&[b"c", b"\xff"], true));
        g.next();
        g.say(listing(&[], false));
        assert!(matches!(g.next(), GuestRequest::WriteFile { .. }));
        let bytes = g.take_all();
        assert_eq!(bytes, 1_200_000);
        g.say(GuestResponse::Written { bytes });
        assert!(matches!(g.next(), GuestRequest::UnpackTar { .. }));
        assert_eq!(g.take_all(), 0);
        g.say(GuestResponse::Unpacked {
            entries: 1,
            bytes: 2,
        });
        // An error in the middle, and the connection is where it was.
        g.next();
        g.say(GuestResponse::Need);
        g.next();
        g.say(error());
        g.next();
        g.say(error());
        g.pong(1);
    });
    let read_reply = |r| match r {
        Ok(FileReply::Read(c)) => (c.data, c.eof),
        other => panic!("{other:?}"),
    };
    assert_eq!(read_reply(c.files(read())), (b"1234".to_vec(), false));
    assert_eq!(read_reply(c.files(read())), (b"123".to_vec(), true));
    for (n, more) in [(2, true), (0, false)] {
        let Ok(FileReply::List(l)) = c.files(list()) else {
            panic!();
        };
        assert_eq!((l.entries.len(), l.has_more), (n, more));
    }
    let big = vec![1; 1_200_000];
    let r = c.files(write(&mut &big[..])).unwrap();
    assert_eq!(r, FileReply::Written(1_200_000));
    let r = c.files(unpack(&mut io::empty())).unwrap();
    assert!(matches!(r, FileReply::Unpacked(u) if (u.entries, u.bytes) == (1, 2)));
    for _ in 0..2 {
        let e = c.files(write(&mut &b"x"[..])).unwrap_err();
        assert!(matches!(
            e,
            SandboxError::GuestError {
                code: ErrorCode::NoSpace,
                ..
            }
        ));
    }
    c.client.ping(1).unwrap();
    t.join().unwrap();
}

#[test]
fn an_older_guest_is_not_asked() {
    let (host, sock) = UnixStream::pair().unwrap();
    let t = thread::spawn(move || {
        let mut g = Guest { sock, id: 0 };
        // It would end at anything else.
        for _ in 0..3 {
            g.pong(0);
        }
    });
    let mut c = GuestConn::with_cancel(host, None).unwrap();
    for op in [read(), list()] {
        let e = c.files(op).unwrap_err();
        assert!(matches!(e, SandboxError::UnsupportedPlatform(_)), "{e:?}");
    }
    c.client.ping(1).unwrap();
    t.join().unwrap();
}

#[test]
fn wrong_replies_are_violations() {
    let long = [b'x'; 256];
    for reply in [
        chunk(b"12345", true),
        chunk(b"123", false),
        chunk(b"", false),
        listing(&[], false),
        GuestResponse::Need,
    ] {
        let (mut c, t) = guest(move |g| {
            g.next();
            g.say(reply);
        });
        is_violation(c.files(read()), "read");
        t.join().unwrap();
    }
    let lists: [(&[&[u8]], bool); 13] = [
        (&[b"c", b"d", b"e"], false),
        (&[], true),
        (&[b"c"], true),
        (&[b"d", b"c"], false),
        (&[b"c", b"c"], false),
        (&[b"b"], false),
        (&[b"a", b"c"], false),
        (&[b""], false),
        (&[b"c/d"], false),
        (&[b"c\0"], false),
        (&[&long], false),
        (&[b"."], false),
        (&[b".."], false),
    ];
    for (names, more) in lists {
        let reply = listing(names, more);
        let (mut c, t) = guest(move |g| {
            g.next();
            g.say(reply);
        });
        // Those before `after` are refused for that alone.
        let mut op = list();
        if let (FileOp::List { after, .. }, true) = (
            &mut op,
            names[..].first().is_some_and(|n| n.starts_with(b".")),
        ) {
            after.clear();
        }
        is_violation(c.files(op), &format!("{names:?}"));
        t.join().unwrap();
    }
}

#[test]
fn a_guest_does_not_go_on_with_an_upload_as_it_likes() {
    let written = |bytes| GuestResponse::Written { bytes };
    let unpacked = || GuestResponse::Unpacked {
        entries: 0,
        bytes: 0,
    };
    type Script = Box<dyn FnOnce(&mut Guest) + Send>;
    let scripts: Vec<(&str, Script)> = vec![
        ("a result at once", Box::new(move |g| g.say(written(0)))),
        (
            "a result in the middle",
            Box::new(move |g| {
                g.say(GuestResponse::Need);
                g.next();
                g.say(written(1));
            }),
        ),
        (
            "Need after End",
            Box::new(|g| {
                g.take_all();
                g.say(GuestResponse::Need);
            }),
        ),
        (
            "a wrong count",
            Box::new(move |g| {
                let n = g.take_all();
                g.say(written(n + 1));
            }),
        ),
        (
            "another result",
            Box::new(move |g| {
                g.take_all();
                g.say(unpacked());
            }),
        ),
        ("another reply", Box::new(|g| g.say(chunk(b"", true)))),
    ];
    for (what, script) in scripts {
        let (mut c, t) = guest(move |g| {
            g.next();
            script(g);
        });
        is_violation(c.files(write(&mut &b"x"[..])), what);
        t.join().unwrap();
    }
    for after_abort in [GuestResponse::Need, written(0)] {
        let (mut c, t) = guest(move |g| {
            g.next();
            g.say(GuestResponse::Need);
            assert_eq!(g.next(), GuestRequest::Abort);
            g.say(after_abort);
        });
        let r = c.files_within(write(&mut &b"x"[..]), FILE_ROUND, Duration::ZERO);
        is_violation(r, "after Abort");
        t.join().unwrap();
    }
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("unreadable"))
    }
}

#[test]
fn an_upload_that_is_given_up_leaves_the_connection_as_it_was() {
    let (mut c, t) = guest(|g| {
        for _ in 0..2 {
            g.next();
            g.say(GuestResponse::Need);
            assert_eq!(g.next(), GuestRequest::Abort);
            g.say(error());
        }
        g.pong(1);
    });
    let e = c.files_within(unpack(&mut &b"x"[..]), FILE_ROUND, Duration::ZERO);
    assert!(matches!(e, Err(SandboxError::UploadTooSlow(_))), "{e:?}");
    let e = c.files(write(&mut Broken)).unwrap_err();
    assert!(
        matches!(&e, SandboxError::UploadFailed(w) if w == "unreadable"),
        "{e:?}"
    );
    c.client.ping(1).unwrap();
    t.join().unwrap();
}

#[test]
fn each_step_ends_in_time_and_a_long_upload_may_take_many() {
    const ROUND: Duration = Duration::from_millis(300);
    let timed_out = |r: Result<FileReply, SandboxError>| {
        let e = r.unwrap_err();
        assert!(e.to_string().contains("the deadline passed"), "{e:?}");
    };
    // It answers a byte at a time.
    let (mut c, t) = guest(|g| {
        g.next();
        let _ = g.sock.write_all(&[0, 0, 0, 200]);
        while g.sock.write_all(b" ").is_ok() {
            thread::sleep(Duration::from_millis(20));
        }
    });
    timed_out(c.files_within(read(), ROUND, FILE_WHOLE));
    drop(c);
    t.join().unwrap();
    // It does not take what it is sent.
    let (mut c, t) = guest(|g| {
        g.next();
        g.say(GuestResponse::Need);
        thread::sleep(4 * ROUND);
    });
    timed_out(c.files_within(write(&mut &vec![0; 1 << 20][..]), ROUND, FILE_WHOLE));
    drop(c);
    t.join().unwrap();
    // Longer than one round, but no step of it is.
    let (mut c, t) = guest(|g| {
        g.next();
        for _ in 0..4 {
            thread::sleep(ROUND / 2);
            g.say(GuestResponse::Need);
            assert!(matches!(g.next(), GuestRequest::Data { .. }));
        }
        let bytes = g.take_all();
        g.say(GuestResponse::Written {
            bytes: bytes + 4 * 512 * 1024,
        });
    });
    c.files_within(write(&mut &vec![0; 5 << 19][..]), ROUND, FILE_WHOLE)
        .unwrap();
    t.join().unwrap();
}

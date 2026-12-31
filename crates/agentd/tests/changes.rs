//! `ExportChanges` (R-049 design, part B) as far as `agentd` decides about it, with the dev backend.
//! What is compared, and how, is tested in `aos-store`.

#![allow(clippy::result_large_err)] // `tonic::Status`

mod common;

use std::path::PathBuf;

use agentd::backend::build_ustar_archive;
use agentd::proto::export_changes_response::Event;
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::*;
use agentd::service::AgentdService;
use common::{code, connect, open};
use tonic::transport::Channel;
use tonic::{Code, Status};

struct Env {
    root: tempfile::TempDir,
    svc: AgentdService,
    client: FrameServiceClient<Channel>,
}

struct Frame {
    id: String,
    tree: PathBuf,
}

impl Frame {
    /// What `ImportTar` does not take.
    fn write(&self, path: &str, contents: &[u8]) {
        let at = self.tree.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, contents).unwrap();
    }
}

impl Env {
    /// Alice's.
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let svc = open(root.path());
        let client = FrameServiceClient::new(connect(&svc.bound_to("alice")).await);
        Self { root, svc, client }
    }

    async fn frame(&self, files: &[(&str, &[u8])]) -> Frame {
        use import_tar_request::Chunk;
        let tar = build_ustar_archive(files);
        let header = Chunk::Header(ImportTarHeader::default());
        let msgs = std::iter::once(header).chain(
            tar.chunks(1024 * 1024)
                .map(|c| Chunk::Data(c.to_vec()))
                .collect::<Vec<_>>(),
        );
        let msgs = tokio_stream::iter(msgs.map(|c| ImportTarRequest { chunk: Some(c) }));
        let reply = self.client.clone().import_tar(msgs).await.unwrap();
        let frame = reply.into_inner().frame.unwrap();
        let objects = self.root.path().join("pool/objects");
        Frame {
            tree: objects.join(&frame.objects[0]),
            id: frame.frame_id,
        }
    }

    async fn export(&self, req: ExportChangesRequest) -> Result<Vec<Event>, Status> {
        let mut stream = self.client.clone().export_changes(req).await?.into_inner();
        let mut events = Vec::new();
        while let Some(m) = stream.message().await? {
            events.push(m.event.expect("an event"));
        }
        Ok(events)
    }
}

fn request(
    base: &Frame,
    target: &Frame,
    directory: &str,
    exclude: &[&str],
) -> ExportChangesRequest {
    ExportChangesRequest {
        base_frame_id: base.id.clone(),
        target_frame_id: target.id.clone(),
        directory: directory.into(),
        exclude: exclude.iter().map(|r| (*r).to_owned()).collect(),
        ..Default::default()
    }
}

fn change(path: &str, kind: ChangeKind, size: usize) -> Event {
    let file_kind = match kind {
        ChangeKind::Delete => FileKind::Unspecified,
        _ => FileKind::File,
    };
    Event::Change(FrameChange {
        path: path.into(),
        kind: kind as i32,
        file_kind: file_kind as i32,
        size: size as u64,
        ..Default::default()
    })
}

#[tokio::test]
async fn changes_come_in_order_with_their_contents() {
    let env = Env::new().await;
    let big: Vec<u8> = (0..2_500_000u32).map(|i| (i / 7) as u8).collect();
    let base = [
        ("etc/x", &b"outside"[..]),
        ("w/a/y", b"1"),
        ("w/crlf", b"1\r\n"),
        ("w/zz", b"gone"),
        ("w/keep", b"same"),
        ("w/skip/1", b"1"),
    ];
    let base = env.frame(&base).await;
    let target = [
        ("etc/x", &b"changed"[..]),
        ("w/a", b"a file now"),
        ("w/crlf", b"2\r\n\xff"),
        ("w/keep", b"same"),
        ("w/big", &big),
        ("w/empty", b""),
    ];
    let target = env.frame(&target).await;
    base.write("w/.git/HEAD", b"1");
    target.write("w/.git/HEAD", b"2");
    target.write("w/.git/index", b"2");
    target.write("w/sub/.git/x", b"2");
    let req = request(&base, &target, "/w", &["none", ".git", "/skip"]);
    let events = env.export(req.clone()).await.unwrap();
    let rule = |rule: &str, left_out| ExcludeCount {
        rule: rule.into(),
        left_out,
    };
    let want = [
        Event::Begin(ExportBegin {
            base_frame_id: base.id.clone(),
            target_frame_id: target.id.clone(),
        }),
        change("a/y", ChangeKind::Delete, 0),
        change("zz", ChangeKind::Delete, 0),
        change("a", ChangeKind::Add, 10),
        Event::Data(b"a file now".into()),
        change("big", ChangeKind::Add, big.len()),
        Event::Data(big[..1 << 20].into()),
        Event::Data(big[1 << 20..2 << 20].into()),
        Event::Data(big[2 << 20..].into()),
        change("crlf", ChangeKind::Modify, 4),
        Event::Data(b"2\r\n\xff".into()),
        change("empty", ChangeKind::Add, 0),
        Event::LeftOut(LeftOut {
            paths: vec![".git".into(), "skip".into(), "sub/.git".into()],
        }),
        Event::End(ExportEnd {
            changes: 6,
            bytes: big.len() as u64 + 14,
            excluded: vec![rule("none", 0), rule(".git", 2), rule("/skip", 1)],
        }),
    ];
    assert!(events == want, "{} events", events.len());

    // Nothing changed.
    let same = request(&base, &base, "", &[".git"]);
    let events = env.export(same).await.unwrap();
    let kinds = events.iter().map(std::mem::discriminant);
    assert!(kinds.eq([&want[0], &want[12], &want[13]].map(std::mem::discriminant)));

    // Without the rule `.git` is refused, and so is a new symlink to it.
    let e = env
        .export(request(&base, &target, "/w", &[]))
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::UnsafePatch);
    #[cfg(unix)]
    {
        let link = target.tree.join("w/link");
        std::os::unix::fs::symlink("skip/1", &link).unwrap();
        let e = env.export(req.clone()).await.unwrap_err();
        assert_eq!(code(&e), ErrorCode::UnsafePatch);
        assert!(e.message().contains("\"/skip\""), "{e:?}");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("keep", &link).unwrap();
        let events = env.export(req).await.unwrap();
        let link = Event::Change(FrameChange {
            path: "link".into(),
            kind: ChangeKind::Add as i32,
            file_kind: FileKind::Symlink as i32,
            symlink_target: "keep".into(),
            ..Default::default()
        });
        assert!(events.contains(&link));
        // Programs leave these behind. Whether it changed does not matter.
        let _socket = std::os::unix::net::UnixListener::bind(target.tree.join("w/sock")).unwrap();
        let e = env.export(request(&base, &target, "/w", &[".git"])).await;
        let e = e.unwrap_err();
        assert_eq!(code(&e), ErrorCode::UnsafePatch, "{e:?}");
        assert!(e.message().contains("\"sock\""), "{e:?}");
        env.export(request(&base, &target, "/w", &[".git", "sock"]))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn requests_that_make_no_sense_are_refused() {
    let env = Env::new().await;
    let a = env.frame(&[("d/x", b"1"), ("f", b"1")]).await;
    let b = env.frame(&[("d/x", b"2"), ("f", b"1")]).await;
    let rules: Vec<String> = (0..257).map(|i| i.to_string()).collect();
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    env.export(request(&a, &b, "/d", &rules[1..]))
        .await
        .unwrap();
    let invalid = (Code::InvalidArgument, ErrorCode::InvalidArgument);
    for (directory, exclude, want) in [
        ("d", &[][..], invalid),
        ("/d/../d", &[], invalid),
        ("/d/.git/x", &[], invalid),
        ("", &["a/b"], invalid),
        ("", &["a", "a"], invalid),
        ("", &rules, invalid),
        ("/none", &[], (Code::NotFound, ErrorCode::FileNotFound)),
        (
            "/f",
            &[],
            (Code::FailedPrecondition, ErrorCode::FileRefused),
        ),
        (
            "/f/x",
            &[],
            (Code::FailedPrecondition, ErrorCode::FileRefused),
        ),
    ] {
        let e = env.export(request(&a, &b, directory, exclude)).await;
        let e = e.unwrap_err();
        assert_eq!((e.code(), code(&e)), want, "{directory} {exclude:?}: {e:?}");
    }
    // Neither frame has a parent.
    let mut req = request(&a, &b, "", &[]);
    req.base_frame_id.clear();
    let e = env.export(req).await.unwrap_err();
    assert_eq!((e.code(), code(&e)), invalid);
    // Somebody else's frames, from their own socket.
    let bob = FrameServiceClient::new(connect(&env.svc.bound_to("bob")).await);
    let bob = Env { client: bob, ..env };
    let e = bob.export(request(&a, &b, "", &[])).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::OwnerMismatch);
}

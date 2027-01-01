//! `aos frame changes`: the paths that `ExportChanges` reports. Their contents are for the SDKs.

use std::io::Write;

use anyhow::{Result, anyhow};
use aos_cli::client::format_status;
use aos_cli::proto::export_changes_response::Event;
use aos_cli::proto::frame_service_client::FrameServiceClient;
use aos_cli::proto::{ChangeKind, ExportChangesRequest, ExportEnd, FileKind, FrameChange};
use clap::Args;
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use crate::files::printable;

#[derive(Args, Debug)]
pub struct Changes {
    target_frame_id: String,
    #[arg(long, default_value = "")]
    base: String,
    /// Absolute path of the directory to compare; everything if there is none.
    #[arg(long, default_value = "")]
    directory: String,
    /// What to leave out: a name at any depth, or a path relative to the directory that begins
    /// with "/". Can be repeated.
    #[arg(long, value_name = "NAME|/PATH")]
    exclude: Vec<String>,
}

fn kind(c: &FrameChange) -> &'static str {
    match c.kind() {
        ChangeKind::Add => "add",
        ChangeKind::Modify => "modify",
        ChangeKind::Delete => "delete",
        ChangeKind::Unspecified => "unknown",
    }
}

fn line(c: &FrameChange) -> String {
    let mut line = format!("{:8} {}", kind(c), printable(&c.path));
    if c.file_kind() == FileKind::Symlink {
        line += &format!(" -> {}", printable(&c.symlink_target));
    } else if c.executable {
        line += " (executable)";
    }
    line
}

fn entry(c: &FrameChange) -> Value {
    json!({
        "path": c.path,
        "kind": kind(c),
        "symlink": c.file_kind() == FileKind::Symlink,
        "executable": c.executable,
        "size": c.size,
        "symlink_target": c.symlink_target,
    })
}

fn is_whole(end: &ExportEnd, changes: &[FrameChange], left_out: &[String]) -> bool {
    let counted: u64 = end.excluded.iter().map(|e| e.left_out).sum();
    end.changes == changes.len() as u64 && counted == left_out.len() as u64
}

pub async fn run(channel: Channel, owner: String, args: Changes, as_json: bool) -> Result<()> {
    let failed = |s: tonic::Status| anyhow!("{}", format_status(&s));
    let mut events = FrameServiceClient::new(channel)
        .export_changes(ExportChangesRequest {
            target_frame_id: args.target_frame_id,
            base_frame_id: args.base,
            owner,
            directory: args.directory,
            exclude: args.exclude,
        })
        .await
        .map_err(failed)?
        .into_inner();
    let (mut begin, mut end) = Default::default();
    let mut changes = Vec::new();
    let mut left_out = Vec::new();
    while let Some(msg) = events.next().await {
        match msg.map_err(failed)?.event {
            Some(Event::Begin(b)) => begin = b,
            Some(Event::Change(c)) => changes.push(c),
            Some(Event::LeftOut(l)) => left_out.extend(l.paths),
            Some(Event::End(e)) => end = Some(e),
            Some(Event::Data(_)) | None => {}
        }
    }
    let end = end
        .filter(|e| is_whole(e, &changes, &left_out))
        .ok_or_else(|| anyhow!("the changes did not arrive whole"))?;
    let mut out = std::io::stdout().lock();
    if as_json {
        let all = json!({
            "base_frame_id": begin.base_frame_id,
            "target_frame_id": begin.target_frame_id,
            "changes": changes.iter().map(entry).collect::<Vec<_>>(),
            "left_out": left_out,
            "left_out_by_rule": end.excluded.iter().map(|e| json!({
                "rule": e.rule, "left_out": e.left_out,
            })).collect::<Vec<_>>(),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&all)?)?;
        return Ok(());
    }
    for c in &changes {
        writeln!(out, "{}", line(c))?;
    }
    for path in &left_out {
        writeln!(out, "left out {}", printable(path))?;
    }
    for e in end.excluded.iter().filter(|e| e.left_out == 0) {
        eprintln!("nothing matched --exclude {}", printable(&e.rule));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_cli::proto::ExcludeCount;

    use super::*;

    #[test]
    fn nothing_is_missing_if_the_numbers_are_right() {
        let count = |left_out| ExcludeCount {
            rule: "a".into(),
            left_out,
        };
        let end = ExportEnd {
            changes: 1,
            bytes: 0,
            excluded: vec![count(2), count(0), count(1)],
        };
        let changes = [FrameChange::default()];
        let left_out = ["a", "b", "c"].map(String::from);
        assert!(is_whole(&end, &changes, &left_out));
        assert!(!is_whole(&end, &changes, &left_out[1..]));
        assert!(!is_whole(&end, &[], &left_out));
    }

    #[test]
    fn a_change_is_one_line() {
        let mut c = FrameChange {
            path: "a\n\u{1b}b".into(),
            kind: ChangeKind::Add.into(),
            file_kind: FileKind::File.into(),
            executable: true,
            size: 1,
            symlink_target: String::new(),
        };
        assert_eq!(line(&c), "add      a\\n\\u{1b}b (executable)");
        c.set_file_kind(FileKind::Symlink);
        c.symlink_target = "x\ny".into();
        assert_eq!(line(&c), "add      a\\n\\u{1b}b -> x\\ny");
        c = FrameChange {
            path: "gone".into(),
            kind: ChangeKind::Delete.into(),
            ..Default::default()
        };
        assert_eq!(line(&c), "delete   gone");
    }
}

//! `ExportChanges` (R-049 design, part B): what changed between two tree frames, to be applied
//! elsewhere.

use std::pin::Pin;

use aos_store::{ExportedChanges, PatchFileChange};
use aos_types::ExportScope;
use tokio_stream::Stream;

use super::*;
use crate::proto::export_changes_response::Event;
use crate::proto::{
    ChangeKind, ExcludeCount, ExportBegin, ExportChangesRequest, ExportChangesResponse, ExportEnd,
    FileKind, FrameChange, LeftOut,
};

/// Contents of a file in one message.
const MAX_PIECE: usize = 1024 * 1024;
/// Paths of what was left out in one message.
const MAX_PATHS: usize = 64 * 1024;

pub(super) type ChangesStream =
    Pin<Box<dyn Stream<Item = Result<ExportChangesResponse, Status>> + Send>>;

impl AgentdService {
    pub(super) async fn export_frame_changes(
        &self,
        mut req: ExportChangesRequest,
    ) -> Result<Response<ChangesStream>, Status> {
        self.own(&mut req.owner)?;
        let target_id = parse_frame_id(&req.target_frame_id, "target_frame_id")?;
        let base_id = parse_opt_frame_id(&req.base_frame_id, "base_frame_id")?;
        let scope = ExportScope::new(&req.directory, req.exclude).map_err(|e| {
            simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                e.to_string(),
                "",
            )
        })?;
        let reply_permit = self.export_permit()?;
        let (pair, (base, target)) = {
            let meta = self.inner.meta.lock().unwrap();
            let pair = FramePair::find(&meta, &req.owner, target_id, base_id)?;
            for (id, objects) in [(pair.base_id, &pair.base), (target_id, &pair.target)] {
                if frame_kind(objects) == FrameKind::Disk {
                    return Err(simple_status(
                        Code::Unimplemented,
                        ErrorCode::DriverUnavailable,
                        format!("frame {id} is a disk image, which only ExportPatch compares"),
                        id.to_string(),
                    ));
                }
            }
            let trees = pair.trees(&meta)?;
            (pair, trees)
        };
        let rules = scope.exclude().rules().to_vec();
        let options = self.patch_limits().options;
        let found = self
            .compare_trees(&pair, reply_permit.as_ref(), move |tree, cancel| {
                tree.export_changes(&base, &target, &options, &scope, cancel)
            })
            .await?;
        let events = events(&pair, found, rules).map(|event| {
            let event = Some(event);
            Ok(ExportChangesResponse { event })
        });
        let events: ChangesStream = Box::pin(tokio_stream::iter(events));
        let mut reply = Response::new(events);
        if let Some(permit) = reply_permit {
            reply.extensions_mut().insert(permit);
        }
        Ok(reply)
    }
}

/// The messages of the reply. Each is made when it is its turn, and contents that were sent are
/// freed.
fn events(
    pair: &FramePair,
    found: ExportedChanges,
    rules: Vec<String>,
) -> impl Iterator<Item = Event> + Send + use<> {
    let begin = ExportBegin {
        base_frame_id: pair.base_id.to_string(),
        target_frame_id: pair.target_id.to_string(),
    };
    let size = |c: &PatchFileChange| match c {
        PatchFileChange::PutFile { contents, .. } => contents.len() as u64,
        _ => 0,
    };
    let end = ExportEnd {
        changes: found.changes.len() as u64,
        bytes: found.changes.changes().iter().map(size).sum(),
        excluded: rules
            .into_iter()
            .zip(found.left_out_by_rule)
            .map(|(rule, left_out)| ExcludeCount { rule, left_out })
            .collect(),
    };
    let changes = found.changes.into_changes().into_iter().flat_map(|c| {
        let (change, contents) = change(c);
        std::iter::once(Event::Change(change)).chain(pieces(contents))
    });
    std::iter::once(Event::Begin(begin))
        .chain(changes)
        .chain(left_out(found.left_out))
        .chain([Event::End(end)])
}

fn change(c: PatchFileChange) -> (FrameChange, Vec<u8>) {
    let kind = |modified| match modified {
        true => ChangeKind::Modify as i32,
        false => ChangeKind::Add as i32,
    };
    match c {
        PatchFileChange::PutFile {
            path,
            contents,
            executable,
            modified,
        } => {
            let change = FrameChange {
                path,
                kind: kind(modified),
                file_kind: FileKind::File as i32,
                executable,
                size: contents.len() as u64,
                symlink_target: String::new(),
            };
            (change, contents)
        }
        PatchFileChange::PutSymlink {
            path,
            target,
            modified,
        } => {
            let change = FrameChange {
                path,
                kind: kind(modified),
                file_kind: FileKind::Symlink as i32,
                symlink_target: target,
                ..FrameChange::default()
            };
            (change, Vec::new())
        }
        PatchFileChange::Remove { path } => {
            let change = FrameChange {
                path,
                kind: ChangeKind::Delete as i32,
                ..FrameChange::default()
            };
            (change, Vec::new())
        }
    }
}

fn pieces(contents: Vec<u8>) -> impl Iterator<Item = Event> + Send {
    (0..contents.len()).step_by(MAX_PIECE).map(move |at| {
        let end = contents.len().min(at + MAX_PIECE);
        Event::Data(contents[at..end].to_vec())
    })
}

fn left_out(paths: Vec<String>) -> impl Iterator<Item = Event> + Send {
    let mut paths = paths.into_iter().peekable();
    std::iter::from_fn(move || {
        let mut some = vec![paths.next()?];
        let mut len = some[0].len();
        while let Some(path) = paths.next_if(|p| len + p.len() <= MAX_PATHS) {
            len += path.len();
            some.push(path);
        }
        Some(Event::LeftOut(LeftOut { paths: some }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_and_paths_are_sent_in_pieces() {
        let contents: Vec<u8> = (0..MAX_PIECE * 2 + 1).map(|i| i as u8).collect();
        let mut sizes = Vec::new();
        let mut all = Vec::new();
        for e in pieces(contents.clone()) {
            let Event::Data(d) = e else { panic!() };
            sizes.push(d.len());
            all.extend(d);
        }
        assert_eq!((sizes, all), (vec![MAX_PIECE, MAX_PIECE, 1], contents));
        assert_eq!(pieces(Vec::new()).count(), 0);

        let paths: Vec<String> = (0..50).map(|i| format!("{i:04000}")).collect();
        let mut all = Vec::new();
        for e in left_out(paths.clone()) {
            let Event::LeftOut(l) = e else { panic!() };
            assert!(l.paths.iter().map(String::len).sum::<usize>() <= MAX_PATHS);
            all.push(l.paths);
        }
        assert_eq!(all.len(), 4);
        assert_eq!(all.concat(), paths);
        assert_eq!(left_out(Vec::new()).count(), 0);
    }
}

//! Host side of an Inspector stream (R-020 design §六): every frame the guest sends is
//! checked as it arrives, against the frame order and the host's own limits, before the
//! collected changes go through the same validator as the tree path.
//!
//! The guest has mounted attacker-written ext4 images, so nothing it says is trusted: the
//! base tree is built under a budget, `modified` and `Remove` are checked against it, every
//! byte and path component is counted on arrival, and no buffer grows ahead of the data.

#![forbid(unsafe_code)]

use aos_guest::{GuestResponse, InspectChangeKind, InspectStage};
use aos_sandbox::{InspectRequest, SandboxError};
use aos_store::patch::{patch_path_validator, validate_raw_bundle};
use aos_store::{ExportPatchOptions, PatchBundle, PatchFileChange, StoreError};
use aos_types::patch_path::{
    BaseBudget, BaseKind, BaseTree, BaseTreeError, MAX_PATH_BYTES, PatchPathValidator,
};

/// Default most base leaves plus the directories they add (R-020 design §六 2).
pub const DEFAULT_MAX_BASE_ENTRIES: u64 = 1_000_000;
/// Default most path bytes of base leaves plus the directories they add; also the cap on the
/// fold keys of the base index.
pub const DEFAULT_MAX_BASE_PATH_BYTES: u64 = 64 << 20;
/// Default most bytes of change paths.
pub const DEFAULT_MAX_CHANGE_PATH_BYTES: u64 = 32 << 20;
/// Default most bytes of change paths once folded by the path policy.
pub const DEFAULT_MAX_CHANGE_FOLD_BYTES: u64 = 64 << 20;
/// Default most path components of change paths and symlink targets.
pub const DEFAULT_MAX_CHANGE_COMPONENTS: u64 = 4_000_000;
/// Default most prefix work (components × bytes, summed over change paths), shared with the
/// symlink expansion work of the validator (R-020-N7).
pub const DEFAULT_MAX_CHANGE_PREFIX_WORK: u64 = 256 << 20;
/// Raw bytes per `InspectData` the host asks for.
pub const DEFAULT_INSPECT_CHUNK_BYTES: u64 = 1 << 20;
/// Longest guest `InspectError.message` kept for the log.
pub const MAX_GUEST_MESSAGE_BYTES: usize = 512;

/// The host's limits on one Inspector stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectLimits {
    pub max_base_entries: u64,
    pub max_base_path_bytes: u64,
    pub max_change_path_bytes: u64,
    pub max_change_fold_bytes: u64,
    pub max_change_components: u64,
    pub max_change_prefix_work: u64,
    /// Most changes (`ExportPatchOptions::max_patch_entries`).
    pub max_patch_entries: u64,
    /// Most bytes of file contents, change paths and symlink targets together
    /// (`ExportPatchOptions::max_patch_bytes`).
    pub max_patch_bytes: u64,
    /// Raw bytes per `InspectData`, `1..=aos_guest::MAX_INSPECT_CHUNK_BYTES`.
    pub chunk_bytes: u64,
}

impl InspectLimits {
    /// The defaults, with the patch limits of `opts`.
    #[must_use]
    pub fn new(opts: &ExportPatchOptions) -> Self {
        Self {
            max_base_entries: DEFAULT_MAX_BASE_ENTRIES,
            max_base_path_bytes: DEFAULT_MAX_BASE_PATH_BYTES,
            max_change_path_bytes: DEFAULT_MAX_CHANGE_PATH_BYTES,
            max_change_fold_bytes: DEFAULT_MAX_CHANGE_FOLD_BYTES,
            max_change_components: DEFAULT_MAX_CHANGE_COMPONENTS,
            max_change_prefix_work: DEFAULT_MAX_CHANGE_PREFIX_WORK,
            max_patch_entries: opts.max_patch_entries as u64,
            max_patch_bytes: opts.max_patch_bytes,
            chunk_bytes: DEFAULT_INSPECT_CHUNK_BYTES,
        }
    }

    /// The `Inspect` request carrying these limits to the guest.
    #[must_use]
    pub fn request(&self) -> InspectRequest {
        InspectRequest {
            max_changes: self.max_patch_entries,
            max_bytes: self.max_patch_bytes,
            max_base_entries: self.max_base_entries,
            chunk_bytes: self.chunk_bytes,
        }
    }
}

/// Why an Inspector stream produced no patch.
#[derive(Debug, thiserror::Error)]
pub enum InspectFailure {
    /// The guest broke the protocol.
    #[error("Inspector protocol violation: {0}")]
    Protocol(String),
    /// The changes are more than the host takes.
    #[error("{0}")]
    Limit(String),
    /// The guest reported a failure (`message` is already sanitized).
    #[error("Inspector failed at {stage:?} (errno {errno:?}): {message}")]
    Guest {
        stage: InspectStage,
        errno: Option<i32>,
        message: String,
    },
    /// The guest failed before `InspectDevices`, so before any mount: no frame is to blame
    /// whatever `stage` says (`message` is already sanitized).
    #[error("Inspector failed before InspectDevices at {stage:?} (errno {errno:?}): {message}")]
    BeforeDevices {
        stage: InspectStage,
        errno: Option<i32>,
        message: String,
    },
    /// Reading a frame failed (transport, deadline or cancel).
    #[error("Inspector transport: {0}")]
    Transport(SandboxError),
    /// The collected changes failed validation.
    #[error("{0}")]
    Store(StoreError),
}

fn violation(msg: impl Into<String>) -> InspectFailure {
    InspectFailure::Protocol(msg.into())
}

fn over(msg: String) -> InspectFailure {
    InspectFailure::Limit(msg)
}

/// `message` cut to [`MAX_GUEST_MESSAGE_BYTES`] (on a character boundary) with control
/// characters dropped: it comes from a guest that mounted untrusted disks.
#[must_use]
pub fn sanitize_guest_message(message: &str) -> String {
    let mut end = message.len().min(MAX_GUEST_MESSAGE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].chars().filter(|c| !c.is_control()).collect()
}

/// A file whose data is still arriving.
struct PendingFile {
    path: String,
    executable: bool,
    modified: bool,
    size: u64,
    contents: Vec<u8>,
}

/// Running totals of the change side.
#[derive(Default)]
struct Totals {
    changes: u64,
    path_bytes: u64,
    fold_bytes: u64,
    components: u64,
    prefix_work: u64,
    /// Contents, change paths and symlink targets (charged against `max_patch_bytes`).
    patch_bytes: u64,
    /// File contents received.
    data_bytes: u64,
}

/// Read one Inspector stream through `next`, checking every frame as it arrives (R-020
/// design §六 2). `device_bytes` are the lengths of the base and target copies as the host
/// read them; the guest's `InspectDevices` must report the same, in that order (D14).
pub fn receive_changes(
    next: &mut dyn FnMut() -> Result<GuestResponse, SandboxError>,
    device_bytes: (u64, u64),
    limits: &InspectLimits,
    opts: &ExportPatchOptions,
) -> Result<Received, InspectFailure> {
    let mut frame = || next().map_err(InspectFailure::Transport);

    match frame()? {
        GuestResponse::InspectDevices {
            base_bytes,
            target_bytes,
        } if (base_bytes, target_bytes) == device_bytes => {}
        GuestResponse::InspectDevices {
            base_bytes,
            target_bytes,
        } => {
            return Err(violation(format!(
                "the guest sees devices of {base_bytes} and {target_bytes} bytes, the copies \
                 are {} and {} bytes",
                device_bytes.0, device_bytes.1
            )));
        }
        GuestResponse::InspectError {
            stage,
            errno,
            message,
        } => {
            return Err(InspectFailure::BeforeDevices {
                stage,
                errno,
                message: sanitize_guest_message(&message),
            });
        }
        other => {
            return Err(violation(format!(
                "expected InspectDevices, got {}",
                name(&other)
            )));
        }
    }

    // The base tree, until the first change.
    let mut tree = BaseTree::new();
    let mut budget = BaseBudget {
        entries: limits.max_base_entries,
        bytes: limits.max_base_path_bytes,
    };
    let fold = patch_path_validator(opts);
    let mut totals = Totals::default();
    let mut changes: Vec<PatchFileChange> = Vec::new();
    let mut pending: Option<PendingFile> = None;
    let mut in_base = true;

    let (want_changes, want_bytes) = loop {
        match frame()? {
            GuestResponse::InspectBase { entries } => {
                if !in_base {
                    return Err(violation("InspectBase after a change"));
                }
                if entries.is_empty() {
                    return Err(violation("empty InspectBase"));
                }
                for e in entries {
                    let kind = if e.symlink {
                        BaseKind::Symlink
                    } else {
                        BaseKind::File
                    };
                    tree.try_insert(e.path, kind, &mut budget).map_err(|err| {
                        let msg = format!("base leaf: {err}");
                        match err {
                            BaseTreeError::BudgetExceeded => over(msg),
                            _ => violation(msg),
                        }
                    })?;
                }
            }
            GuestResponse::InspectChange { path, change } => {
                in_base = false;
                if pending.is_some() {
                    return Err(violation("a change before the previous file's data"));
                }
                totals.changes += 1;
                if totals.changes > limits.max_patch_entries {
                    return Err(over(format!(
                        "more than {} changes",
                        limits.max_patch_entries
                    )));
                }
                charge_path(&path, limits, &mut totals, &fold)?;
                let base_leaf = tree.leaf(&path);
                match change {
                    InspectChangeKind::Remove => {
                        if base_leaf.is_none() {
                            return Err(violation(format!("Remove of {path:?}, not a base leaf")));
                        }
                        charge_bytes(&mut totals, limits, path.len() as u64, 0)?;
                        changes.push(PatchFileChange::Remove { path });
                    }
                    InspectChangeKind::File {
                        executable,
                        size,
                        modified,
                    } => {
                        check_modified(&path, modified, base_leaf)?;
                        charge_bytes(&mut totals, limits, path.len() as u64, size)?;
                        let file = PendingFile {
                            path,
                            executable,
                            modified,
                            size,
                            contents: Vec::new(),
                        };
                        if size == 0 {
                            changes.push(file.into_change());
                        } else {
                            pending = Some(file);
                        }
                    }
                    InspectChangeKind::Symlink { target, modified } => {
                        check_modified(&path, modified, base_leaf)?;
                        if target.len() > MAX_PATH_BYTES {
                            return Err(violation(format!(
                                "symlink target of {path:?} is longer than {MAX_PATH_BYTES} bytes"
                            )));
                        }
                        charge_components(&mut totals, limits, components(&target))?;
                        charge_bytes(&mut totals, limits, path.len() as u64, target.len() as u64)?;
                        changes.push(PatchFileChange::PutSymlink {
                            path,
                            target,
                            modified,
                        });
                    }
                }
            }
            GuestResponse::InspectData { data } => {
                let Some(file) = pending.as_mut() else {
                    return Err(violation("InspectData without a File change"));
                };
                let remaining = file.size - file.contents.len() as u64;
                let want = remaining.min(limits.chunk_bytes);
                if data.0.len() as u64 != want {
                    return Err(violation(format!(
                        "InspectData of {} bytes, expected {want}",
                        data.0.len()
                    )));
                }
                file.contents.extend_from_slice(&data.0);
                totals.data_bytes += want;
                if want == remaining {
                    changes.push(pending.take().expect("pending").into_change());
                }
            }
            GuestResponse::InspectDone { changes, bytes } => {
                if pending.is_some() {
                    return Err(violation("InspectDone before the last file's data"));
                }
                break (changes, bytes);
            }
            GuestResponse::InspectError {
                stage,
                errno,
                message,
            } => {
                let mount = matches!(stage, InspectStage::MountBase | InspectStage::MountTarget);
                if mount != errno.is_some() {
                    return Err(violation(format!(
                        "InspectError at {stage:?} with errno {errno:?}"
                    )));
                }
                return Err(InspectFailure::Guest {
                    stage,
                    errno,
                    message: sanitize_guest_message(&message),
                });
            }
            other => return Err(violation(format!("unexpected {}", name(&other)))),
        }
    };
    if (want_changes, want_bytes) != (totals.changes, totals.data_bytes) {
        return Err(violation(format!(
            "InspectDone reports {want_changes} changes and {want_bytes} bytes, received {} and {}",
            totals.changes, totals.data_bytes
        )));
    }

    changes.sort_by(|a, b| a.path().cmp(b.path()));
    if changes.windows(2).any(|w| w[0].path() == w[1].path()) {
        return Err(violation("a path changed twice"));
    }
    Ok(Received {
        tree,
        changes,
        validator: fold,
        max_fold_bytes: limits.max_base_path_bytes,
        symlink_work_budget: limits.max_change_prefix_work - totals.prefix_work,
    })
}

/// [`receive_changes`] then [`Received::validate`].
pub fn receive_patch(
    next: &mut dyn FnMut() -> Result<GuestResponse, SandboxError>,
    device_bytes: (u64, u64),
    limits: &InspectLimits,
    opts: &ExportPatchOptions,
) -> Result<PatchBundle, InspectFailure> {
    receive_changes(next, device_bytes, limits, opts)?.validate()
}

/// A complete stream: the base tree and the changes, sorted by path, not yet validated.
pub struct Received {
    tree: BaseTree,
    changes: Vec<PatchFileChange>,
    validator: PatchPathValidator,
    max_fold_bytes: u64,
    /// What is left of `max_change_prefix_work` for symlink expansion (R-020-N7).
    symlink_work_budget: u64,
}

impl Received {
    /// Validate the changes against the base tree through the shared validator (R-020
    /// design §六 1, D9). Its work is bounded by the budgets the stream was received under,
    /// so it runs after the VM is gone.
    pub fn validate(self) -> Result<PatchBundle, InspectFailure> {
        let validator = self
            .validator
            .try_with_base_tree(self.tree, self.max_fold_bytes)
            .map_err(|e| violation(format!("base index: {e}")))?
            .with_symlink_work_budget(self.symlink_work_budget);
        validate_raw_bundle(self.changes, validator).map_err(InspectFailure::Store)
    }
}

impl PendingFile {
    fn into_change(self) -> PatchFileChange {
        PatchFileChange::PutFile {
            path: self.path,
            contents: self.contents,
            executable: self.executable,
            modified: self.modified,
        }
    }
}

fn components(path: &str) -> u64 {
    path.split('/').count() as u64
}

/// Charge a change path, cheapest checks first: its length, the path bytes, the components,
/// the prefix work, and only then the policy fold (which may decompose Unicode).
fn charge_path(
    path: &str,
    limits: &InspectLimits,
    totals: &mut Totals,
    fold: &aos_types::patch_path::PatchPathValidator,
) -> Result<(), InspectFailure> {
    let len = path.len() as u64;
    if path.len() > MAX_PATH_BYTES {
        return Err(violation(format!(
            "a change path is longer than {MAX_PATH_BYTES} bytes"
        )));
    }
    totals.path_bytes += len;
    if totals.path_bytes > limits.max_change_path_bytes {
        return Err(over(format!(
            "change paths exceed {} bytes",
            limits.max_change_path_bytes
        )));
    }
    let n = components(path);
    charge_components(totals, limits, n)?;
    totals.prefix_work += n * len;
    if totals.prefix_work > limits.max_change_prefix_work {
        return Err(over(format!(
            "change path prefix work exceeds {}",
            limits.max_change_prefix_work
        )));
    }
    totals.fold_bytes += fold.fold_len(path) as u64;
    if totals.fold_bytes > limits.max_change_fold_bytes {
        return Err(over(format!(
            "folded change paths exceed {} bytes",
            limits.max_change_fold_bytes
        )));
    }
    Ok(())
}

fn charge_components(
    totals: &mut Totals,
    limits: &InspectLimits,
    n: u64,
) -> Result<(), InspectFailure> {
    totals.components += n;
    if totals.components > limits.max_change_components {
        return Err(over(format!(
            "change paths and symlink targets exceed {} components",
            limits.max_change_components
        )));
    }
    Ok(())
}

/// Charge `path_len + body` against `max_patch_bytes` when the change arrives, before any data.
fn charge_bytes(
    totals: &mut Totals,
    limits: &InspectLimits,
    path_len: u64,
    body: u64,
) -> Result<(), InspectFailure> {
    totals.patch_bytes = totals
        .patch_bytes
        .saturating_add(path_len)
        .saturating_add(body);
    if totals.patch_bytes > limits.max_patch_bytes {
        return Err(over(format!(
            "the patch exceeds {} bytes",
            limits.max_patch_bytes
        )));
    }
    Ok(())
}

fn check_modified(
    path: &str,
    modified: bool,
    base_leaf: Option<BaseKind>,
) -> Result<(), InspectFailure> {
    if modified != base_leaf.is_some() {
        return Err(violation(format!(
            "{path:?} claims modified={modified}, the base says otherwise"
        )));
    }
    Ok(())
}

fn name(r: &GuestResponse) -> &'static str {
    match r {
        GuestResponse::InspectDevices { .. } => "InspectDevices",
        GuestResponse::InspectBase { .. } => "InspectBase",
        GuestResponse::InspectChange { .. } => "InspectChange",
        GuestResponse::InspectData { .. } => "InspectData",
        GuestResponse::InspectDone { .. } => "InspectDone",
        GuestResponse::InspectError { .. } => "InspectError",
        _ => "a non-Inspect response",
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use aos_guest::{BytesPayload, InspectBaseEntry};

    use super::*;

    const DEV: (u64, u64) = (1 << 20, 2 << 20);

    fn limits() -> InspectLimits {
        let mut l = InspectLimits::new(&ExportPatchOptions::default());
        l.chunk_bytes = 4;
        l
    }

    fn devices() -> GuestResponse {
        GuestResponse::InspectDevices {
            base_bytes: DEV.0,
            target_bytes: DEV.1,
        }
    }

    fn base(paths: &[(&str, bool)]) -> GuestResponse {
        GuestResponse::InspectBase {
            entries: paths
                .iter()
                .map(|(p, symlink)| InspectBaseEntry {
                    path: (*p).to_owned(),
                    symlink: *symlink,
                })
                .collect(),
        }
    }

    fn change(path: &str, change: InspectChangeKind) -> GuestResponse {
        GuestResponse::InspectChange {
            path: path.to_owned(),
            change,
        }
    }

    fn file(size: u64, modified: bool) -> InspectChangeKind {
        InspectChangeKind::File {
            executable: false,
            size,
            modified,
        }
    }

    fn link(target: &str, modified: bool) -> InspectChangeKind {
        InspectChangeKind::Symlink {
            target: target.to_owned(),
            modified,
        }
    }

    fn data(bytes: &[u8]) -> GuestResponse {
        GuestResponse::InspectData {
            data: BytesPayload(bytes.to_vec()),
        }
    }

    fn done(changes: u64, bytes: u64) -> GuestResponse {
        GuestResponse::InspectDone { changes, bytes }
    }

    /// Run the loop over `frames` (made lazily); returns the result and how many frames it
    /// read.
    fn run_with(
        frames: impl IntoIterator<Item = GuestResponse>,
        limits: &InspectLimits,
    ) -> (Result<PatchBundle, InspectFailure>, usize) {
        let mut it = frames.into_iter();
        let mut read = 0;
        let mut next = || {
            read += 1;
            it.next().ok_or_else(|| {
                SandboxError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "end"))
            })
        };
        let r = receive_patch(&mut next, DEV, limits, &ExportPatchOptions::default());
        (r, read)
    }

    fn run(frames: impl IntoIterator<Item = GuestResponse>) -> Result<PatchBundle, InspectFailure> {
        run_with(frames, &limits()).0
    }

    #[track_caller]
    fn violation_with(r: Result<PatchBundle, InspectFailure>, needle: &str) {
        match r {
            Err(InspectFailure::Protocol(m)) => assert!(m.contains(needle), "{m}"),
            other => panic!("expected a violation with {needle:?}, got {other:?}"),
        }
    }

    fn over_with(r: Result<PatchBundle, InspectFailure>, needle: &str) {
        match r {
            Err(InspectFailure::Limit(m)) => assert!(m.contains(needle), "{m}"),
            other => panic!("expected a limit with {needle:?}, got {other:?}"),
        }
    }

    #[test]
    fn a_well_formed_stream_yields_the_sorted_validated_changes() {
        let bundle = run(vec![
            devices(),
            base(&[("a.txt", false), ("d/old", false), ("l", true)]),
            change("d/old", InspectChangeKind::Remove),
            change("a.txt", file(10, true)),
            data(b"0123"),
            data(b"4567"),
            data(b"89"),
            change("empty", file(0, false)),
            change("l", link("a.txt", true)),
            done(4, 10),
        ])
        .unwrap();
        assert_eq!(
            bundle.changes(),
            &[
                PatchFileChange::PutFile {
                    path: "a.txt".into(),
                    contents: b"0123456789".to_vec(),
                    executable: false,
                    modified: true,
                },
                PatchFileChange::Remove {
                    path: "d/old".into()
                },
                PatchFileChange::PutFile {
                    path: "empty".into(),
                    contents: Vec::new(),
                    executable: false,
                    modified: false,
                },
                PatchFileChange::PutSymlink {
                    path: "l".into(),
                    target: "a.txt".into(),
                    modified: true,
                },
            ]
        );
    }

    #[test]
    fn an_empty_base_may_go_straight_to_changes_or_done() {
        let b = run(vec![
            devices(),
            change("n", file(1, false)),
            data(b"x"),
            done(1, 1),
        ])
        .unwrap();
        assert_eq!(b.changes().len(), 1);
        assert!(
            run(vec![devices(), done(0, 0)])
                .unwrap()
                .changes()
                .is_empty()
        );
    }

    #[test]
    fn devices_must_come_first_and_match_the_copies_in_order() {
        violation_with(run(vec![base(&[("a", false)])]), "expected InspectDevices");
        // The disks swapped (D14, G18).
        let swapped = GuestResponse::InspectDevices {
            base_bytes: DEV.1,
            target_bytes: DEV.0,
        };
        violation_with(run(vec![swapped, done(0, 0)]), "the copies are");
        violation_with(run(vec![devices(), devices()]), "unexpected InspectDevices");
    }

    #[test]
    fn base_frames_are_checked_and_end_with_the_first_change() {
        violation_with(run(vec![devices(), base(&[])]), "empty InspectBase");
        violation_with(
            run(vec![
                devices(),
                base(&[("a", false)]),
                change("a", InspectChangeKind::Remove),
                base(&[("b", false)]),
            ]),
            "InspectBase after a change",
        );
        for bad in [
            vec![("a/../b", false)],
            vec![("/a", false)],
            vec![("a//b", false)],
            vec![("a", false), ("a", true)],
            // Leaf and directory, both orders.
            vec![("a", false), ("a/b", false)],
            vec![("a/b", false), ("a", false)],
        ] {
            violation_with(run(vec![devices(), base(&bad)]), "base leaf");
        }
        // `.git` and other names the patch policy refuses may exist in the base.
        assert!(run(vec![devices(), base(&[(".git/HEAD", false)]), done(0, 0)]).is_ok());
    }

    /// R-020-C1/N1: 16,384 distinct 4,095-byte deep paths are refused by the base budget
    /// within a few dozen paths.
    #[test]
    fn a_deep_prefix_bomb_is_refused_by_the_base_budget() {
        let path = |i: usize| {
            let mut p = format!("{i:05}");
            while p.len() + 2 <= 4095 {
                p.push_str("/x");
            }
            p
        };
        let frames =
            std::iter::once(devices()).chain((0..16_384).map(|i| base(&[(&path(i), false)])));
        let (r, read) = run_with(frames, &limits());
        over_with(r, "base leaf");
        assert!(read < 40, "refused after {read} frames");
    }

    #[test]
    fn modified_and_remove_are_checked_against_the_base() {
        let b = || base(&[("a", false)]);
        violation_with(
            run(vec![devices(), b(), change("a", file(1, false))]),
            "claims modified=false",
        );
        violation_with(
            run(vec![devices(), b(), change("n", link("a", true))]),
            "claims modified=true",
        );
        violation_with(
            run(vec![devices(), b(), change("n", InspectChangeKind::Remove)]),
            "not a base leaf",
        );
        violation_with(
            run(vec![
                devices(),
                b(),
                change("a/x", InspectChangeKind::Remove),
            ]),
            "not a base leaf",
        );
    }

    #[test]
    fn data_must_follow_its_file_in_full_chunks() {
        let f = || change("f", file(6, false));
        violation_with(run(vec![devices(), data(b"x")]), "without a File change");
        // Empty, short (not last), over-delivered.
        violation_with(run(vec![devices(), f(), data(b"")]), "expected 4");
        violation_with(run(vec![devices(), f(), data(b"abc")]), "expected 4");
        violation_with(
            run(vec![devices(), f(), data(b"abcd"), data(b"efg")]),
            "expected 2",
        );
        violation_with(
            run(vec![
                devices(),
                f(),
                data(b"abcd"),
                change("g", file(1, false)),
            ]),
            "before the previous file's data",
        );
        violation_with(
            run(vec![devices(), f(), data(b"abcd"), done(1, 4)]),
            "InspectDone before",
        );
        // A zero-length file has no data.
        violation_with(
            run(vec![devices(), change("e", file(0, false)), data(b"x")]),
            "without a File change",
        );
    }

    #[test]
    fn a_huge_declared_size_is_refused_when_the_change_arrives() {
        let (r, read) = run_with(
            vec![devices(), change("f", file(u64::MAX, false)), data(b"x")],
            &limits(),
        );
        over_with(r, "the patch exceeds");
        assert_eq!(read, 2, "no data frame was read");
    }

    #[test]
    fn done_must_match_what_was_received() {
        let f = || [change("f", file(2, false)), data(b"ab")];
        let mut frames = vec![devices()];
        frames.extend(f());
        frames.push(done(2, 2));
        violation_with(run(frames), "reports 2 changes");
        let mut frames = vec![devices()];
        frames.extend(f());
        frames.push(done(1, 3));
        violation_with(run(frames), "and 3 bytes");
    }

    #[test]
    fn a_path_changed_twice_is_refused() {
        violation_with(
            run(vec![
                devices(),
                change("f", file(0, false)),
                change("f", link("x", false)),
                done(2, 0),
            ]),
            "changed twice",
        );
    }

    #[test]
    fn change_side_limits_are_enforced_on_arrival() {
        let long = "a/".repeat(2048) + "b";
        violation_with(
            run(vec![devices(), change(&long, file(0, false))]),
            "longer than 4096",
        );
        violation_with(
            run(vec![devices(), change("l", link(&long, false))]),
            "symlink target",
        );

        let mut l = limits();
        l.max_patch_entries = 1;
        over_with(
            run_with(
                vec![
                    devices(),
                    change("a", file(0, false)),
                    change("b", file(0, false)),
                ],
                &l,
            )
            .0,
            "more than 1 changes",
        );
        let mut l = limits();
        l.max_change_path_bytes = 5;
        over_with(
            run_with(vec![devices(), change("abcdef", file(0, false))], &l).0,
            "change paths exceed",
        );
        let mut l = limits();
        l.max_change_components = 3;
        over_with(
            run_with(vec![devices(), change("a/b/c/d", file(0, false))], &l).0,
            "components",
        );
        // Symlink target components count too.
        over_with(
            run_with(vec![devices(), change("a", link("b/c/d", false))], &l).0,
            "components",
        );
        let mut l = limits();
        l.max_change_prefix_work = 10;
        // 2 components × 6 bytes.
        over_with(
            run_with(vec![devices(), change("ab/cde", file(0, false))], &l).0,
            "prefix work",
        );
        let mut l = limits();
        l.max_change_fold_bytes = 3;
        over_with(
            run_with(vec![devices(), change("abcd", file(0, false))], &l).0,
            "folded change paths",
        );
        // Paths and symlink targets count against the patch bytes.
        let mut l = limits();
        l.max_patch_bytes = 5;
        over_with(
            run_with(vec![devices(), change("ab", link("cdef", false))], &l).0,
            "the patch exceeds",
        );
    }

    #[test]
    fn guest_errors_end_the_stream_in_any_stage_with_the_errno_rule() {
        let err = |stage, errno| GuestResponse::InspectError {
            stage,
            errno,
            message: "boom".into(),
        };
        // After the base, in the middle of a file's data.
        match run(vec![
            devices(),
            base(&[("a", false)]),
            change("f", file(8, false)),
            data(b"abcd"),
            err(InspectStage::Read, None),
        ]) {
            Err(InspectFailure::Guest {
                stage: InspectStage::Read,
                errno: None,
                message,
            }) => assert_eq!(message, "boom"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            run(vec![
                devices(),
                base(&[("a", false)]),
                err(InspectStage::MountTarget, Some(22))
            ]),
            Err(InspectFailure::Guest {
                stage: InspectStage::MountTarget,
                errno: Some(22),
                ..
            })
        ));
        violation_with(
            run(vec![devices(), err(InspectStage::MountBase, None)]),
            "InspectError at MountBase",
        );
        violation_with(
            run(vec![devices(), err(InspectStage::Walk, Some(5))]),
            "InspectError at Walk",
        );
    }

    /// R-021-N2: a guest that cannot read its device sizes reports `InspectError` as its first
    /// frame; the reason is kept for the log.
    #[test]
    fn a_guest_error_before_the_devices_keeps_its_reason() {
        let e = run(vec![GuestResponse::InspectError {
            stage: InspectStage::MountBase,
            errno: Some(5),
            message: "reading the \u{1b}device sizes".into(),
        }])
        .unwrap_err();
        assert!(matches!(e, InspectFailure::BeforeDevices { .. }), "{e:?}");
        assert!(e.to_string().contains("reading the device sizes"), "{e}");
    }

    /// R-021-N2: the guest counts removed paths against `max_bytes`; so does the host.
    #[test]
    fn removed_paths_count_against_the_patch_bytes() {
        let mut l = limits();
        l.max_patch_bytes = 6;
        let frames = |body: u64| {
            vec![
                devices(),
                base(&[("abc", false)]),
                change("abc", InspectChangeKind::Remove),
                change("f", file(body, false)),
                data(&b"0123"[..body as usize]),
                done(2, body),
            ]
        };
        assert!(run_with(frames(2), &l).0.is_ok());
        over_with(run_with(frames(3), &l).0, "the patch exceeds 6 bytes");
    }

    #[test]
    fn guest_messages_are_cut_and_stripped_of_control_characters() {
        assert_eq!(sanitize_guest_message("a\u{1b}[31mb\nc\0"), "a[31mbc");
        let long = "é".repeat(400);
        let cut = sanitize_guest_message(&long);
        assert!(cut.len() <= MAX_GUEST_MESSAGE_BYTES);
        assert_eq!(cut.len(), 512);
        assert_eq!(sanitize_guest_message(&format!("x{long}")).len(), 511);
    }

    #[test]
    fn a_transport_error_and_a_non_inspect_frame_end_the_stream() {
        assert!(matches!(
            run(vec![devices()]),
            Err(InspectFailure::Transport(_))
        ));
        violation_with(
            run(vec![
                devices(),
                GuestResponse::Pong {
                    nonce: 1,
                    state: aos_guest::AgentState::Ready,
                    uptime_ms: 0,
                    pid: 1,
                    epoch_generation: 0,
                    features: 0,
                },
            ]),
            "unexpected a non-Inspect response",
        );
    }

    /// R-020-N7 construction A through the receive loop: 65 links with 4,095-byte targets
    /// chaining into each other are refused by the validator (per-expansion cap).
    #[test]
    fn n7_construction_a_is_refused() {
        let tail = "/a".repeat(2046);
        let mut frames = vec![devices()];
        for i in 0..64 {
            frames.push(change(
                &format!("l{i}"),
                link(&format!("l{}{tail}", i + 1), false),
            ));
        }
        frames.push(change("l64", link(&format!("a{tail}"), false)));
        frames.push(done(65, 0));
        match run(frames) {
            Err(InspectFailure::Store(StoreError::PatchValidation(_))) => {}
            other => panic!("{other:?}"),
        }
    }

    /// R-020-N7 construction B through the receive loop: deep relative targets are refused,
    /// by the shared prefix-work budget in the validator (200 of them) or by the component
    /// limit on arrival (60,000 of them, stopping early).
    #[test]
    fn n7_construction_b_is_refused() {
        let target = vec!["a"; 2048].join("/");
        let frames = |n: usize| {
            let target = target.clone();
            std::iter::once(devices())
                .chain((0..n).map(move |i| change(&format!("s{i}"), link(&target, false))))
                .chain(std::iter::once(done(n as u64, 0)))
        };
        match run(frames(200)) {
            Err(InspectFailure::Store(StoreError::PatchValidation(_))) => {}
            other => panic!("{other:?}"),
        }
        let (r, read) = run_with(frames(60_000), &limits());
        over_with(r, "components");
        assert!(read < 2_100, "refused after {read} frames");
    }
}

//! `ExportPatch` of two `DiskImage` frames through a one-shot Inspector VM (R-020 design
//! §四 steps 2–9).

use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aos_guest::InspectStage;
use aos_sandbox::SandboxError;
use aos_store::{PatchBundle, StoreError};
use aos_types::FrameId;
use tonic::{Code, Status};

use super::limits::exhausted;
use super::oci::CancelOnDrop;
use super::{AgentdService, ExportPermit};
use crate::backend::{ValidatedPatchBundle, map_store_error, render_patch};
use crate::error::{BackendError, simple_status};
use crate::inspect::{InspectFailure, InspectLimits, receive_changes, sanitize_guest_message};
use crate::proto::ErrorCode;

/// Guest (Linux) errnos of a mount failure that point at the Inspector, not at the image:
/// no device, no filesystem support, no memory (R-020 design §三 4).
const GUEST_ENOENT: i32 = 2;
const GUEST_ENOMEM: i32 = 12;
const GUEST_ENODEV: i32 = 19;

/// The two frames' `DiskImage` objects, opened and checked under the `meta` lock.
pub(super) struct DiskPair {
    pub(super) base_id: FrameId,
    pub(super) target_id: FrameId,
    pub(super) base: File,
    pub(super) target: File,
}

/// Where an inspection failed.
#[derive(Debug)]
enum Failure {
    /// Making the scratch copies.
    Scratch(StoreError),
    /// Booting the VM, up to sending `Inspect`.
    Boot(SandboxError),
    /// The stream or its validation.
    Stream(InspectFailure),
}

impl AgentdService {
    /// Steps 2–9: a permit, then the blocking work, cancelled when the caller goes away.
    pub(super) async fn export_disk_patch(
        &self,
        pair: DiskPair,
        timeout: Duration,
        reply_permit: Option<&ExportPermit>,
    ) -> Result<ValidatedPatchBundle, Status> {
        let permit = self
            .inner
            .inspect_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                simple_status(
                    Code::ResourceExhausted,
                    ErrorCode::ResourceExhausted,
                    "too many Inspector VMs are running (--max-concurrent-inspections)",
                    "",
                )
            })?;
        let deadline = Instant::now() + timeout;
        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        let svc = self.clone();
        let reply_permit = reply_permit.cloned();
        tokio::task::spawn_blocking(move || {
            // Released only once the VM and the copies are gone.
            let _permits = (permit, reply_permit);
            let (base_id, target_id) = (pair.base_id, pair.target_id);
            let r = svc.inspect_pair(pair, deadline, &cancel);
            let bundle = inspect_result(
                r,
                cancel.load(Ordering::SeqCst),
                Instant::now() >= deadline,
                base_id,
                target_id,
            )?;
            Ok(render_patch(bundle, svc.patch_limits().max_diff_bytes)?)
        })
        .await
        .map_err(|e| Status::internal(format!("ExportPatch task failed: {e}")))?
    }

    /// Steps 3–8 on a blocking thread: scratch copies, the VM, its stream, the teardown,
    /// the copies' removal, then validation.
    fn inspect_pair(
        &self,
        pair: DiskPair,
        deadline: Instant,
        cancel: &Arc<AtomicBool>,
    ) -> Result<PatchBundle, Failure> {
        let store = self.inner.tree.block_store().ok_or_else(|| {
            Failure::Boot(SandboxError::InvalidConfig(
                "this tree backend keeps no disk images".to_owned(),
            ))
        })?;
        // Only for its randomness: the VM's cgroup, jail and netns are `i-<id>`, and so are
        // the copies, `worlds/i-<id>.{base,target}.img` (D5).
        let id = aos_types::WorldId::random().to_string();
        let scratch_id = format!("i-{id}");
        let check = || -> std::io::Result<()> {
            if cancel.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "cancelled",
                ));
            }
            if Instant::now() >= deadline {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(())
        };
        // The source fds are closed once copied (R-020 design §四 step 3).
        let scratch = store
            .create_inspect_scratch(&scratch_id, pair.base, pair.target, &check)
            .map_err(Failure::Scratch)?;
        let opts = self.patch_limits().options;
        let limits = InspectLimits::new(&opts);
        let received = match self.inner.sandbox.inspect(
            &id,
            &scratch.base,
            &scratch.target,
            limits.request(),
            deadline,
            cancel.clone(),
        ) {
            Err(e) => Err(Failure::Boot(e)),
            Ok(mut stream) => {
                let devices = stream.device_bytes();
                let r = receive_changes(&mut || stream.next_frame(), devices, &limits, &opts)
                    .map_err(Failure::Stream);
                // A failed teardown keeps the VM's host ids reserved; it does not change the
                // outcome (step 7).
                if let Err(e) = stream.finish() {
                    eprintln!("agentd: tearing down Inspector i-{id} failed: {e}");
                }
                r
            }
        };
        if let Err(e) = store.destroy_inspect_scratch(&scratch_id) {
            eprintln!("agentd: removing the scratch copies of Inspector {scratch_id} failed: {e}");
        }
        received?.validate().map_err(Failure::Stream)
    }
}

/// The reply of an inspection (R-020 design §三 4): a cancel or the deadline decide first,
/// by the caller's flag and clock, whatever error the step that saw them returned (D16).
fn inspect_result(
    r: Result<PatchBundle, Failure>,
    cancelled: bool,
    past_deadline: bool,
    base_id: FrameId,
    target_id: FrameId,
) -> Result<PatchBundle, Status> {
    let e = match r {
        Ok(bundle) => return Ok(bundle),
        Err(e) => e,
    };
    if cancelled {
        return Err(Status::cancelled("ExportPatch was cancelled"));
    }
    if past_deadline {
        eprintln!(
            "agentd: Inspector of {base_id} -> {target_id} timed out: {}",
            logged(&e)
        );
        return Err(BackendError::DeadlineExceeded(
            "the Inspector did not finish within --fc-inspect-timeout-secs".to_owned(),
        )
        .into());
    }
    let internal = |msg: String| simple_status(Code::Internal, ErrorCode::Internal, msg, "");
    match e {
        Failure::Scratch(e) => Err(map_store_error(e).into()),
        Failure::Boot(SandboxError::ResourceExhausted(m)) => {
            Err(BackendError::ResourceExhausted(m).into())
        }
        Failure::Boot(SandboxError::GuestError { code, message })
        | Failure::Stream(InspectFailure::Transport(SandboxError::GuestError { code, message })) => {
            eprintln!(
                "agentd: Inspector of {base_id} -> {target_id}: the guest returned {code:?}: {}",
                sanitize_guest_message(&message)
            );
            Err(internal(format!(
                "the Inspector returned an error ({code:?})"
            )))
        }
        Failure::Boot(e) => Err(internal(format!("starting the Inspector failed: {e}"))),
        Failure::Stream(InspectFailure::Limit(m)) => Err(exhausted(m)),
        Failure::Stream(InspectFailure::Guest {
            stage: InspectStage::Limit,
            message,
            ..
        }) => {
            eprintln!("agentd: Inspector of {base_id} -> {target_id}: over a limit: {message}");
            Err(exhausted(
                "the disk images hold or change more than ExportPatch takes",
            ))
        }
        Failure::Stream(InspectFailure::Guest {
            stage,
            errno,
            message,
        }) => {
            eprintln!(
                "agentd: Inspector of {base_id} -> {target_id} failed at {stage:?} \
                 (errno {errno:?}): {message}"
            );
            let frame = match stage {
                InspectStage::MountBase => Some(base_id),
                InspectStage::MountTarget => Some(target_id),
                _ => None,
            };
            match (frame, errno) {
                (Some(frame), Some(e))
                    if ![GUEST_ENOENT, GUEST_ENODEV, GUEST_ENOMEM].contains(&e) =>
                {
                    Err(simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::InvalidArgument,
                        format!("the disk image of frame {frame} does not mount (errno {e})"),
                        frame.to_string(),
                    ))
                }
                _ => Err(internal(format!(
                    "the Inspector failed at {stage:?} (errno {errno:?})"
                ))),
            }
        }
        Failure::Stream(InspectFailure::BeforeDevices {
            stage,
            errno,
            message,
        }) => {
            eprintln!(
                "agentd: Inspector of {base_id} -> {target_id} failed before reporting its \
                 devices, at {stage:?} (errno {errno:?}): {message}"
            );
            Err(internal(format!(
                "the Inspector failed before reporting its devices (errno {errno:?})"
            )))
        }
        Failure::Stream(InspectFailure::Store(e)) => Err(map_store_error(e).into()),
        Failure::Stream(e @ (InspectFailure::Protocol(_) | InspectFailure::Transport(_))) => {
            Err(internal(e.to_string()))
        }
    }
}

/// `e` for the log, with any text from the guest sanitized ([`InspectFailure::Guest`]
/// and [`InspectFailure::BeforeDevices`] messages already are).
fn logged(e: &Failure) -> String {
    match e {
        Failure::Boot(SandboxError::GuestError { code, message })
        | Failure::Stream(InspectFailure::Transport(SandboxError::GuestError { code, message })) => {
            format!(
                "the guest returned {code:?}: {}",
                sanitize_guest_message(message)
            )
        }
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use aos_types::patch_path::{PatchPathError, PatchPathViolation};

    use super::*;

    fn ids() -> (FrameId, FrameId) {
        (FrameId::random(), FrameId::random())
    }

    fn status(r: Result<PatchBundle, Failure>, cancelled: bool, past: bool) -> Status {
        let (b, t) = ids();
        inspect_result(r, cancelled, past, b, t).expect_err("an error")
    }

    fn guest(stage: InspectStage, errno: Option<i32>) -> Result<PatchBundle, Failure> {
        Err(Failure::Stream(InspectFailure::Guest {
            stage,
            errno,
            message: "GUEST-WORDS".into(),
        }))
    }

    fn timed_out() -> Result<PatchBundle, Failure> {
        Err(Failure::Boot(SandboxError::Io(
            std::io::ErrorKind::TimedOut.into(),
        )))
    }

    #[test]
    fn the_cancel_flag_and_the_clock_decide_before_the_error() {
        // Whatever the step that saw it returned (D16).
        for r in [
            timed_out(),
            Err(Failure::Boot(SandboxError::HandshakeFailed("x".into()))),
            guest(InspectStage::Walk, None),
        ] {
            assert_eq!(status(r, true, true).code(), Code::Cancelled);
        }
        for r in [
            timed_out(),
            Err(Failure::Boot(SandboxError::HandshakeFailed("x".into()))),
        ] {
            assert_eq!(status(r, false, true).code(), Code::DeadlineExceeded);
        }
        assert_eq!(status(timed_out(), false, false).code(), Code::Internal);
    }

    #[test]
    fn mount_failures_blame_the_frame_unless_the_errno_is_the_inspectors() {
        let (b, t) = ids();
        let s = inspect_result(
            guest(InspectStage::MountTarget, Some(22)),
            false,
            false,
            b,
            t,
        )
        .unwrap_err();
        assert_eq!(s.code(), Code::FailedPrecondition);
        assert!(s.message().contains(&t.to_string()), "{}", s.message());
        let s = inspect_result(
            guest(InspectStage::MountBase, Some(117)),
            false,
            false,
            b,
            t,
        )
        .unwrap_err();
        assert_eq!(s.code(), Code::FailedPrecondition);
        assert!(s.message().contains(&b.to_string()), "{}", s.message());
        for errno in [GUEST_ENOENT, GUEST_ENODEV, GUEST_ENOMEM] {
            assert_eq!(
                status(guest(InspectStage::MountTarget, Some(errno)), false, false).code(),
                Code::Internal
            );
        }
        // Specials and read errors are INTERNAL, limits RESOURCE_EXHAUSTED, as on the tree path
        // (D10); the guest message never reaches the status.
        for (stage, code) in [
            (InspectStage::Walk, Code::Internal),
            (InspectStage::Limit, Code::ResourceExhausted),
            (InspectStage::Read, Code::Internal),
        ] {
            let s = status(guest(stage, None), false, false);
            assert_eq!(s.code(), code);
            assert!(!s.message().contains("GUEST-WORDS"), "{}", s.message());
        }
        let s = status(guest(InspectStage::MountBase, Some(5)), false, false);
        assert!(!s.message().contains("GUEST-WORDS"), "{}", s.message());
        // Before the devices are reported nothing was mounted: no frame is blamed (R-021-N2).
        let early = Err(Failure::Stream(InspectFailure::BeforeDevices {
            stage: InspectStage::MountBase,
            errno: Some(5),
            message: "GUEST-WORDS".into(),
        }));
        let s = status(early, false, false);
        assert_eq!(s.code(), Code::Internal);
        assert!(!s.message().contains("GUEST-WORDS"), "{}", s.message());
        // Nor past the deadline, nor as a guest `Error` frame, at boot or in the stream.
        let s = status(guest(InspectStage::Walk, None), false, true);
        assert!(!s.message().contains("GUEST-WORDS"), "{}", s.message());
        let guest_error = || SandboxError::GuestError {
            code: aos_guest::ErrorCode::Internal,
            message: "GUEST-WORDS".into(),
        };
        for r in [
            Err(Failure::Boot(guest_error())),
            Err(Failure::Stream(InspectFailure::Transport(guest_error()))),
        ] {
            let s = status(r, false, false);
            assert_eq!(s.code(), Code::Internal);
            assert!(!s.message().contains("GUEST-WORDS"), "{}", s.message());
        }
    }

    #[test]
    fn other_failures_map_like_the_tree_path() {
        let unsafe_patch = Err(Failure::Stream(InspectFailure::Store(
            StoreError::PatchValidation(PatchPathError {
                path: String::new(),
                kind: PatchPathViolation::Empty,
            }),
        )));
        assert_eq!(
            status(unsafe_patch, false, false).code(),
            Code::InvalidArgument
        );
        let proto = Err(Failure::Stream(InspectFailure::Protocol("x".into())));
        assert_eq!(status(proto, false, false).code(), Code::Internal);
        let over = Err(Failure::Stream(InspectFailure::Limit("x".into())));
        assert_eq!(status(over, false, false).code(), Code::ResourceExhausted);
        let busy = Err(Failure::Boot(SandboxError::ResourceExhausted("ids".into())));
        assert_eq!(status(busy, false, false).code(), Code::ResourceExhausted);
    }
}

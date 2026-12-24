//! `FrameService.MaterializeBlock` (R-012 S1).
//!
//! Turns a committed tree frame into a new frame holding one sealed ext4 `DiskImage`. The
//! image is built by the isolated mkfs worker (`crate::materialize`) between T1 and T2. The new
//! frame's lineage parent is the source frame; T1 records that as a `PreparingParent` hold, so a
//! `DeleteFrame` on the source while the image is built only marks it for reclaim.
//!
//! Like `ImportTar`, it shares the import permits, so a burst of materializations cannot starve
//! the host of disk bandwidth beyond what imports already may use.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use super::oci::{CancelOnDrop, reject_reserved_labels};
use super::*;
use crate::materialize::DEFAULT_DISK_SIZE_MIB;
use crate::proto::{MaterializeBlockRequest, MaterializeBlockResponse};

const MIB: u64 = 1024 * 1024;

fn invalid(msg: impl Into<String>) -> Status {
    simple_status(Code::InvalidArgument, ErrorCode::InvalidArgument, msg, "")
}

/// Validated `MaterializeBlockRequest`.
struct BlockRequest {
    owner: String,
    source: FrameId,
    disk_size_mib: u64,
    labels: Labels,
    pin: Option<MetaPinSpec>,
    timeline: Option<TimelineTarget>,
    idem: Option<MetaIdempotencyKey>,
}

impl BlockRequest {
    fn parse(r: MaterializeBlockRequest, max_mib: u64) -> Result<Self, Status> {
        let source = parse_frame_id(&r.frame_id, "frame_id")?;
        let disk_size_mib = if r.disk_size_mib == 0 {
            DEFAULT_DISK_SIZE_MIB
        } else {
            r.disk_size_mib
        };
        if disk_size_mib > max_mib || disk_size_mib.checked_mul(MIB).is_none() {
            return Err(invalid(format!(
                "disk_size_mib {disk_size_mib} exceeds this agentd's limit of {max_mib}"
            )));
        }
        let labels = parse_labels(r.labels);
        reject_reserved_labels(&labels)?;
        let timeline = if r.timeline_name.is_empty() {
            None
        } else {
            Some(TimelineTarget {
                timeline: r.timeline_name,
                expected_old: parse_opt_frame_id(
                    &r.expected_old_timeline_head,
                    "expected_old_timeline_head",
                )?,
            })
        };
        Ok(Self {
            owner: r.owner,
            source,
            disk_size_mib,
            labels,
            pin: parse_pin(r.pin),
            timeline,
            idem: parse_idem(r.idempotency_key),
        })
    }

    fn disk_size_bytes(&self) -> u64 {
        self.disk_size_mib * MIB
    }

    /// Every request parameter, for the in-process idempotency check.
    fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        hash_str(&mut h, "materialize_block");
        hash_str(&mut h, &self.owner);
        hash_str(&mut h, &self.source.to_string());
        h.update(&self.disk_size_mib.to_le_bytes());
        hash_labels(&mut h, &self.labels);
        hash_opt_pin(&mut h, self.pin.as_ref());
        hash_opt_timeline(&mut h, self.timeline.as_ref());
        *h.finalize().as_bytes()
    }
}

impl AgentdService {
    pub(super) async fn materialize_block_rpc(
        &self,
        request: Request<MaterializeBlockRequest>,
    ) -> Result<Response<MaterializeBlockResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        self.own_pin(&mut req.pin)?;
        let req = BlockRequest::parse(req, self.inner.max_disk_size_mib)?;
        self.inner
            .meta
            .lock()
            .unwrap()
            .validate_frame_request(
                &req.owner,
                &req.labels,
                req.pin.as_ref(),
                req.timeline.as_ref(),
                req.idem.as_ref(),
            )
            .map_err(map_meta_error)?;
        self.inner.tree.materialize_precheck()?;
        let idem_guard = self.lock_idem(req.idem.as_ref()).await;
        let permit = self
            .inner
            .tar_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                simple_status(
                    Code::ResourceExhausted,
                    ErrorCode::ResourceExhausted,
                    "too many imports or materializations in progress",
                    "",
                )
            })?;

        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        let svc = self.clone();
        tokio::task::spawn_blocking(move || {
            let _idem = idem_guard;
            let _permit = permit;
            svc.run_materialize(&req, &cancel)
        })
        .await
        .map_err(|e| Status::internal(format!("MaterializeBlock task failed: {e}")))?
    }

    /// Source checks, T1, mkfs worker, T2. Runs on a blocking thread.
    fn run_materialize(
        &self,
        req: &BlockRequest,
        cancel: &AtomicBool,
    ) -> Result<Response<MaterializeBlockResponse>, Status> {
        let digest = req.digest();
        self.check_idem_digest(req.idem.as_ref(), &req.owner, "materialize_block", digest)?;

        // Source checks and T1.
        let (prepared, src_path, target_path, newly_created) = {
            let mut meta = self.inner.meta.lock().unwrap();
            let src = meta
                .frame(req.source)
                .map_err(map_meta_error)?
                .ok_or_else(|| map_meta_error(aos_meta::MetaError::FrameNotFound(req.source)))?;
            let (src_owner, src_objs) = match &src.state {
                FrameState::Committed {
                    durability: MetaDurability::Volatile,
                    ..
                } => {
                    // The image frame is Durable; its parent must outlive a reboot too.
                    return Err(simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::InvalidArgument,
                        format!(
                            "frame {} is Volatile; MaterializeBlock needs a Durable frame",
                            req.source
                        ),
                        req.source.to_string(),
                    ));
                }
                FrameState::Committed { owner, objects, .. } => {
                    (owner.as_str(), objects.as_slice())
                }
                other => {
                    return Err(simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::InvalidArgument,
                        format!(
                            "frame {} is {}, expected Committed",
                            req.source,
                            other.name()
                        ),
                        req.source.to_string(),
                    ));
                }
            };
            if req.owner != src_owner {
                return Err(simple_status(
                    Code::PermissionDenied,
                    ErrorCode::OwnerMismatch,
                    format!("frame {} is not owned by {:?}", req.source, req.owner),
                    req.source.to_string(),
                ));
            }
            let src_subvol = src_objs
                .iter()
                .find(|o| o.kind == ObjectKind::TreeSubvol)
                .ok_or_else(|| {
                    simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::InvalidArgument,
                        format!("frame {} has no TreeSubvol to materialize", req.source),
                        req.source.to_string(),
                    )
                })?;
            let src_path = meta.config().objects_dir().join(src_subvol.name());

            let before = self.frames_before(
                &meta,
                &req.owner,
                req.idem.as_ref(),
                req.pin.as_ref(),
                req.timeline.as_ref(),
            )?;
            let prep = meta
                .prepare_frame(
                    &PrepareFrameRequest {
                        owner: req.owner.clone(),
                        durability: MetaDurability::Durable,
                        parent: Some(req.source),
                        object_kinds: vec![ObjectKind::DiskImage],
                        labels: req.labels.clone(),
                        source_world: None,
                    },
                    req.idem.as_ref(),
                )
                .map_err(map_meta_error)?;
            let path = meta
                .config()
                .objects_dir()
                .join(prep.expected_objects[0].name());
            let is_new = !before.contains(&prep.frame_id);
            // A replay records the digest only once the image size matched (below), so one
            // mismatched retry after a restart cannot lock out the original request.
            if is_new {
                self.store_idem_digest(req.idem.as_ref(), "materialize_block", digest);
            }
            (prep, src_path, path, is_new)
        };

        if !newly_created {
            let res = self.replay(req, prepared.frame_id, &target_path)?;
            self.store_idem_digest(req.idem.as_ref(), "materialize_block", digest);
            return Ok(res);
        }

        let fail = |status: Status| {
            let mut meta = self.inner.meta.lock().unwrap();
            let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
            self.clear_idem_digest(req.idem.as_ref());
            status
        };

        let proof = match self.inner.tree.materialize_block(
            &src_path,
            &target_path,
            prepared.frame_id,
            req.disk_size_bytes(),
            cancel,
        ) {
            Ok(p) => p,
            Err(e) => return Err(fail(e.into())),
        };

        // T2.
        let obj = prepared.expected_objects[0];
        let bundle = CommitProofBundle::new().with_persisted(Persisted::new(obj, proof));
        let mut meta = self.inner.meta.lock().unwrap();
        let committed = match meta.commit_frame(
            &CommitFrameRequest {
                frame_id: prepared.frame_id,
                owner: req.owner.clone(),
                disk_clean: true,
                fence: None,
                pin: req.pin.clone(),
                timeline: req.timeline.clone(),
                vm_snapshot: None,
            },
            bundle,
            None,
        ) {
            Ok(c) => c,
            Err(e) => {
                drop(meta);
                return Err(fail(map_meta_error(e)));
            }
        };
        let rec = meta
            .frame(committed.frame_id)
            .map_err(map_meta_error)?
            .ok_or_else(|| Status::internal("committed frame missing immediately after T2"))?;
        let frame = self.frame_to_proto(&meta, &rec)?;
        let timeline = committed.timeline.map(|t| TimelineInfo {
            name: t.timeline,
            owner: req.owner.clone(),
            head_frame_id: t.head.to_string(),
        });
        Ok(Response::new(MaterializeBlockResponse {
            frame: Some(frame),
            timeline,
            disk_size_bytes: req.disk_size_bytes(),
        }))
    }

    /// The idempotency key already named a frame. After a restart the in-process digest is gone,
    /// so the image size stands in for `disk_size_mib`; the persisted record covers the rest.
    fn replay(
        &self,
        req: &BlockRequest,
        frame_id: FrameId,
        image_path: &Path,
    ) -> Result<Response<MaterializeBlockResponse>, Status> {
        let meta = self.inner.meta.lock().unwrap();
        let rec = meta.frame(frame_id).map_err(map_meta_error)?;
        let Some(rec) = rec.filter(|r| matches!(r.state, FrameState::Committed { .. })) else {
            return Err(simple_status(
                Code::Aborted,
                ErrorCode::PreparedFrameAborted,
                format!("frame {frame_id} is already Preparing in another operation"),
                frame_id.to_string(),
            ));
        };
        let size = std::fs::symlink_metadata(image_path)
            .map_err(|e| Status::internal(format!("stat {}: {e}", image_path.display())))?
            .len();
        if size != req.disk_size_bytes() {
            return Err(simple_status(
                Code::AlreadyExists,
                ErrorCode::IdempotencyConflict,
                format!(
                    "idempotency key already produced frame {frame_id} with a {size}-byte image, \
                     not {} bytes",
                    req.disk_size_bytes()
                ),
                frame_id.to_string(),
            ));
        }
        let frame = self.frame_to_proto(&meta, &rec)?;
        let timeline = match &req.timeline {
            Some(t) => meta
                .timeline(&req.owner, &t.timeline)
                .map_err(map_meta_error)?
                .map(|r| TimelineInfo {
                    name: t.timeline.clone(),
                    owner: r.owner,
                    head_frame_id: r.head.to_string(),
                }),
            None => None,
        };
        Ok(Response::new(MaterializeBlockResponse {
            frame: Some(frame),
            timeline,
            disk_size_bytes: size,
        }))
    }
}

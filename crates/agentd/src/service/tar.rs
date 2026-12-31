//! `FrameService.ImportTar` (R-009 design-final §二).
//!
//! Same shape as `ImportOci`: the header is checked before any data is read, then a blocking
//! task fed through a bounded channel collects the stream (a `memfd` on the production
//! backend), and runs T1, the unpack and T2. The permit and the idempotency lock live in that
//! task, so a client that disconnects cannot start more imports while its own still unwinds.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use aos_store::is_enospc;

use super::limits::not_cancelled;
use super::oci::{CancelOnDrop, SpoolMsg, reject_reserved_labels};
use super::*;
use crate::backend::ImportInput;
use crate::proto::ImportTarHeader;
use crate::space::Floor;

/// Default number of `ImportTar`s that may run at once.
pub const DEFAULT_MAX_CONCURRENT_TAR_IMPORTS: usize = 4;
/// Received chunks queued between the stream and the collecting task.
const TAR_QUEUE: usize = 8;

fn invalid(msg: impl Into<String>) -> Status {
    simple_status(Code::InvalidArgument, ErrorCode::InvalidArgument, msg, "")
}

/// Validated `ImportTarHeader`.
struct TarRequest {
    owner: String,
    durability: MetaDurability,
    parent: Option<FrameId>,
    labels: Labels,
    pin: Option<MetaPinSpec>,
    timeline: Option<TimelineTarget>,
    idem: Option<MetaIdempotencyKey>,
}

impl TarRequest {
    fn parse(header: ImportTarHeader) -> Result<Self, Status> {
        let durability = parse_durability(header.durability)?;
        let parent = parse_opt_frame_id(&header.parent_frame_id, "parent_frame_id")?;
        let timeline = if header.timeline_name.is_empty() {
            None
        } else {
            Some(TimelineTarget {
                timeline: header.timeline_name,
                expected_old: parse_opt_frame_id(
                    &header.expected_old_timeline_head,
                    "expected_old_timeline_head",
                )?,
            })
        };
        let labels = parse_labels(header.labels);
        reject_reserved_labels(&labels)?;
        Ok(Self {
            owner: header.owner,
            durability,
            parent,
            labels,
            pin: parse_pin(header.pin),
            timeline,
            idem: parse_idem(header.idempotency_key),
        })
    }
}

impl AgentdService {
    pub(super) async fn import_tar_stream(
        &self,
        request: Request<Streaming<ImportTarRequest>>,
    ) -> Result<Response<ImportTarResponse>, Status> {
        use crate::proto::import_tar_request::Chunk;

        let mut stream = request.into_inner();
        let mut header = match stream.next().await.transpose()? {
            Some(ImportTarRequest {
                chunk: Some(Chunk::Header(h)),
            }) => h,
            None => return Err(invalid("ImportTar stream ended without header")),
            Some(_) => return Err(invalid("first ImportTar message must contain header")),
        };
        self.own(&mut header.owner)?;
        self.own_key(&mut header.idempotency_key)?;
        self.own_pin(&mut header.pin)?;
        let req = TarRequest::parse(header)?;
        // Everything T1 and T2 would reject is rejected here, before any data is read.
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
        self.inner.tree.unpack_precheck()?;
        // Wait for the idempotency lock before taking a permit, so an RPC holding the same key
        // never keeps a permit idle.
        let idem_guard = self.lock_idem(req.idem.as_ref()).await;
        let permit = self.import_permit(
            &self.inner.tar_permits,
            &self.inner.owner_tar_slots,
            "too many ImportTar requests are in progress",
        )?;
        let input = self.inner.tree.new_tar_input(self.bound().is_some())?;

        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        let (tx, rx) = mpsc::channel(TAR_QUEUE);
        let svc = self.clone();
        let job = tokio::task::spawn_blocking(move || {
            // Dropped in reverse order: the permit goes back before the idempotency lock, so a
            // waiter on the same key finds a free permit (R-008-N7).
            let _idem = idem_guard;
            let _permit = permit;
            svc.run_tar_import(&req, input, rx, &cancel)
        });

        let feed = async move {
            while let Some(msg) = stream.next().await.transpose()? {
                match msg.chunk {
                    Some(Chunk::Data(data)) => {
                        if tx.send(SpoolMsg::Data(data)).await.is_err() {
                            // The collector stopped; its error is the answer.
                            return Ok(());
                        }
                    }
                    Some(Chunk::Header(_)) => return Err(invalid("duplicate ImportTar header chunk")),
                    None => {}
                }
            }
            not_cancelled().await;
            let _ = tx.send(SpoolMsg::End).await;
            Ok(())
        };
        // On a stream error the channel closes without `End` and the task gives up by itself.
        self.receive_import(feed).await?;
        job.await
            .map_err(|e| Status::internal(format!("ImportTar task failed: {e}")))?
    }

    /// Collect, T1, unpack, T2. Runs on a blocking thread.
    fn run_tar_import(
        &self,
        req: &TarRequest,
        mut input: ImportInput,
        mut rx: mpsc::Receiver<SpoolMsg>,
        cancel: &AtomicBool,
    ) -> Result<Response<ImportTarResponse>, Status> {
        let max = self.inner.max_import_bytes as u64;
        let mut hasher = blake3::Hasher::new();
        loop {
            match rx.blocking_recv() {
                Some(SpoolMsg::Data(data)) => {
                    if input.len().saturating_add(data.len() as u64) > max {
                        return Err(simple_status(
                            Code::ResourceExhausted,
                            ErrorCode::ResourceExhausted,
                            format!("ImportTar stream exceeds max_import_bytes ({max})"),
                            "",
                        ));
                    }
                    if matches!(input, ImportInput::Spool { .. }) {
                        self.inner.tree.room(Floor::Reserve)?;
                    }
                    input.append(&data).map_err(|e| {
                        if is_enospc(&e) {
                            Status::from(BackendError::ResourceExhausted(format!(
                                "no space left for the ImportTar stream: {e}"
                            )))
                        } else {
                            Status::internal(format!("collecting the ImportTar stream: {e}"))
                        }
                    })?;
                    hasher.update(&data);
                }
                Some(SpoolMsg::End) => break,
                None => return Err(Status::cancelled("ImportTar stream ended early")),
            }
        }
        drop(rx);
        input
            .seal()
            .map_err(|e| Status::internal(format!("sealing the ImportTar stream: {e}")))?;
        let bytes_received = input.len();

        let digest = import_tar_request_digest(
            &req.owner,
            req.durability,
            req.parent,
            &req.labels,
            req.pin.as_ref(),
            req.timeline.as_ref(),
            bytes_received,
            &hasher.finalize(),
        );
        self.check_idem_digest(req.idem.as_ref(), &req.owner, "import_tar", digest)?;

        // T1: write Preparing intent BEFORE creating any pool object (Invariant I1).
        let (prepared, target_path, newly_created) = {
            let mut meta = self.inner.meta.lock().unwrap();
            let before_ids = self.frames_before(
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
                        durability: req.durability,
                        parent: req.parent,
                        object_kinds: vec![ObjectKind::TreeSubvol],
                        labels: req.labels.clone(),
                        source_world: None,
                    },
                    req.idem.as_ref(),
                )
                .map_err(map_meta_error)?;
            self.store_idem_digest(req.idem.as_ref(), "import_tar", digest);
            let obj = prep.expected_objects[0];
            let path = meta.config().objects_dir().join(obj.name());
            let is_new = !before_ids.contains(&prep.frame_id);
            (prep, path, is_new)
        };

        // Check if idempotent replay returned an already-existing frame.
        if !newly_created {
            let meta = self.inner.meta.lock().unwrap();
            if let Some(rec) = meta.frame(prepared.frame_id).map_err(map_meta_error)? {
                if matches!(rec.state, FrameState::Committed { .. }) {
                    let frame = self.frame_to_proto(&meta, &rec)?;
                    let tl = if let Some(t) = &req.timeline {
                        meta.timeline(&req.owner, &t.timeline)
                            .map_err(map_meta_error)?
                            .map(|r| TimelineInfo {
                                name: t.timeline.clone(),
                                owner: r.owner,
                                head_frame_id: r.head.to_string(),
                            })
                    } else {
                        None
                    };
                    return Ok(Response::new(ImportTarResponse {
                        frame: Some(frame),
                        timeline: tl,
                        bytes_received,
                    }));
                }
                return Err(simple_status(
                    Code::Aborted,
                    ErrorCode::PreparedFrameAborted,
                    format!("frame {} is already Preparing in another operation", prepared.frame_id),
                    prepared.frame_id.to_string(),
                ));
            }
        }

        // Unpack safely & get fsync_subvolume proof; rollback Preparing frame on failure!
        let proof = match self.inner.tree.import_tar(&target_path, &input, cancel) {
            Ok(p) => p,
            Err(e) => {
                let mut meta = self.inner.meta.lock().unwrap();
                let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
                self.clear_idem_digest(req.idem.as_ref());
                return Err(e.into());
            }
        };
        drop(input);

        // T2: atomic unique commit point (Preparing -> Committed).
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
                let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
                self.clear_idem_digest(req.idem.as_ref());
                return Err(map_meta_error(e));
            }
        };

        let rec = meta
            .frame(committed.frame_id)
            .map_err(map_meta_error)?
            .ok_or_else(|| Status::internal("committed frame missing immediately after T2"))?;
        let frame = self.frame_to_proto(&meta, &rec)?;
        let tl_info = committed.timeline.map(|t| TimelineInfo {
            name: t.timeline,
            owner: req.owner.clone(),
            head_frame_id: t.head.to_string(),
        });
        Ok(Response::new(ImportTarResponse {
            frame: Some(frame),
            timeline: tl_info,
            bytes_received,
        }))
    }
}

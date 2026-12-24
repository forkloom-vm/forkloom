//! `FrameService.ImportOci` (R-007).
//!
//! The stream is spooled to an anonymous file by a blocking task fed through a bounded channel.
//! The same task then has the isolated unpack worker verify the image and run pass 1, all before
//! T1 Preparing, so a rejected image never touches `meta` or the pool. The worker stays alive
//! with its plan across T1 and runs pass 2 into the target subvolume before T2 (R-009).
//!
//! One import runs at a time. The permit, the idempotency lock and the spool file all live in
//! the blocking task, so a client that disconnects cannot start a second import while the first
//! is still unwinding (design-final F5, F6).

use std::fs::File;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aos_store::{OciPlanSummary, OciPlatform, is_enospc};

use super::*;
use crate::proto::{ImportOciHeader, ImportOciRequest, ImportOciResponse, OciImageConfig};

/// Default cap on the spooled `ImportOci` stream (4 GiB).
pub const DEFAULT_MAX_OCI_SPOOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Frame label holding the manifest digest of an imported image.
pub const LABEL_MANIFEST_DIGEST: &str = "oci.manifest-digest";
/// Frame label holding the config digest of an imported image.
pub const LABEL_CONFIG_DIGEST: &str = "oci.config-digest";
/// Label keys reserved for agentd.
const RESERVED_LABEL_PREFIX: &str = "oci.";
/// Spooled chunks queued between the stream and the writer.
const SPOOL_QUEUE: usize = 8;

/// Reject client labels in the namespace agentd writes (F7). `ImportTar` uses this too, so
/// its idempotency records can never look like an `ImportOci` one.
pub(super) fn reject_reserved_labels(labels: &Labels) -> Result<(), Status> {
    if let Some(key) = labels.keys().find(|k| k.starts_with(RESERVED_LABEL_PREFIX)) {
        return Err(simple_status(
            Code::InvalidArgument,
            ErrorCode::InvalidArgument,
            format!("label {key:?}: keys starting with {RESERVED_LABEL_PREFIX:?} are reserved"),
            "",
        ));
    }
    Ok(())
}

fn invalid(msg: impl Into<String>) -> Status {
    simple_status(Code::InvalidArgument, ErrorCode::InvalidArgument, msg, "")
}

/// Validated `ImportOciHeader`.
struct OciRequest {
    owner: String,
    labels: Labels,
    pin: Option<MetaPinSpec>,
    timeline: Option<TimelineTarget>,
    idem: Option<MetaIdempotencyKey>,
    platform: OciPlatform,
}

impl OciRequest {
    fn parse(header: ImportOciHeader) -> Result<Self, Status> {
        if parse_durability(header.durability)? != MetaDurability::Durable {
            return Err(invalid("ImportOci accepts only DURABLE frames"));
        }
        let labels = parse_labels(header.labels);
        reject_reserved_labels(&labels)?;
        if labels.len() > aos_meta::model::MAX_LABELS - 2 {
            return Err(invalid(format!(
                "ImportOci accepts at most {} labels; agentd adds two",
                aos_meta::model::MAX_LABELS - 2
            )));
        }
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
        let platform = if header.platform.is_empty() {
            OciPlatform::host()
        } else {
            OciPlatform::parse(&header.platform).map_err(|e| invalid(e.to_string()))?
        };
        Ok(Self {
            owner: header.owner,
            labels,
            pin: parse_pin(header.pin),
            timeline,
            idem: parse_idem(header.idempotency_key),
            platform,
        })
    }

    /// Every request parameter plus the stream itself, for the in-process idempotency check.
    fn digest(&self, len: u64, stream: &blake3::Hash) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        hash_str(&mut h, "import_oci");
        hash_str(&mut h, &self.owner);
        hash_labels(&mut h, &self.labels);
        hash_opt_pin(&mut h, self.pin.as_ref());
        hash_opt_timeline(&mut h, self.timeline.as_ref());
        hash_str(&mut h, &self.platform.to_string());
        h.update(&len.to_le_bytes());
        h.update(stream.as_bytes());
        *h.finalize().as_bytes()
    }
}

pub(super) enum SpoolMsg {
    Data(Vec<u8>),
    End,
}

/// Tells the blocking task to stop once the RPC future is dropped (client gone).
pub(super) struct CancelOnDrop(pub(super) Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl AgentdService {
    pub(super) async fn import_oci_stream(
        &self,
        request: Request<Streaming<ImportOciRequest>>,
    ) -> Result<Response<ImportOciResponse>, Status> {
        use crate::proto::import_oci_request::Chunk;

        let mut stream = request.into_inner();
        let mut header = match stream.next().await.transpose()? {
            Some(ImportOciRequest {
                chunk: Some(Chunk::Header(h)),
            }) => h,
            None => return Err(invalid("ImportOci stream ended without header")),
            Some(_) => return Err(invalid("first ImportOci message must contain header")),
        };
        self.own(&mut header.owner)?;
        self.own_key(&mut header.idempotency_key)?;
        self.own_pin(&mut header.pin)?;
        if !self.inner.tree.supports_oci() {
            return Err(BackendError::DriverUnavailable(
                "ImportOci needs the production tree backend".into(),
            )
            .into());
        }
        let req = OciRequest::parse(header)?;
        // Everything T1 and T2 would reject is rejected here, before any spooling (r2 §2.1).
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
        // Wait for the idempotency lock before taking the import permit, so a slow RPC holding
        // the same key never keeps every other ImportOci out.
        let idem_guard = self.lock_idem(req.idem.as_ref()).await;
        let permit = self
            .inner
            .oci_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                simple_status(
                    Code::ResourceExhausted,
                    ErrorCode::ResourceExhausted,
                    "another ImportOci is in progress",
                    "",
                )
            })?;
        let spool = self.inner.tree.create_oci_spool()?;

        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        let (tx, rx) = mpsc::channel(SPOOL_QUEUE);
        let svc = self.clone();
        let job = tokio::task::spawn_blocking(move || {
            // Dropped in reverse order: the permit goes back before the idempotency lock, so a
            // waiter on the same key finds a free permit (R-008-N7).
            let _idem = idem_guard;
            let _permit = permit;
            svc.run_oci_import(&req, spool, rx, &cancel)
        });

        let fed: Result<(), Status> = async move {
            while let Some(msg) = stream.next().await.transpose()? {
                match msg.chunk {
                    Some(Chunk::Data(data)) => {
                        if tx.send(SpoolMsg::Data(data)).await.is_err() {
                            // The writer stopped; its error is the answer.
                            return Ok(());
                        }
                    }
                    Some(Chunk::Header(_)) => return Err(invalid("duplicate ImportOci header chunk")),
                    None => {}
                }
            }
            let _ = tx.send(SpoolMsg::End).await;
            Ok(())
        }
        .await;
        // On a stream error the channel closes without `End` and the task gives up by itself.
        fed?;
        job.await
            .map_err(|e| Status::internal(format!("ImportOci task failed: {e}")))?
    }

    /// Spool, verify and pass 1 (worker), T1, pass 2 (worker), T2. Runs on a blocking thread,
    /// which owns the worker from spawn to reap.
    fn run_oci_import(
        &self,
        req: &OciRequest,
        mut spool: File,
        mut rx: mpsc::Receiver<SpoolMsg>,
        cancel: &AtomicBool,
    ) -> Result<Response<ImportOciResponse>, Status> {
        let max = self.inner.max_oci_spool_bytes;
        let mut hasher = blake3::Hasher::new();
        let mut received: u64 = 0;
        loop {
            match rx.blocking_recv() {
                Some(SpoolMsg::Data(data)) => {
                    received = received.saturating_add(data.len() as u64);
                    if received > max {
                        return Err(simple_status(
                            Code::ResourceExhausted,
                            ErrorCode::ResourceExhausted,
                            format!("ImportOci stream exceeds {max} bytes"),
                            "",
                        ));
                    }
                    spool.write_all(&data).map_err(|e| {
                        if is_enospc(&e) {
                            Status::from(BackendError::ResourceExhausted(format!(
                                "no space left for the ImportOci spool: {e}"
                            )))
                        } else {
                            Status::internal(format!("writing the ImportOci spool: {e}"))
                        }
                    })?;
                    hasher.update(&data);
                }
                Some(SpoolMsg::End) => break,
                None => return Err(Status::cancelled("ImportOci stream ended early")),
            }
        }
        drop(rx);

        let digest = req.digest(received, &hasher.finalize());
        self.check_idem_digest(req.idem.as_ref(), &req.owner, "import_oci", digest)?;

        let session = self
            .inner
            .tree
            .start_oci_import(&spool, &req.platform, &self.inner.oci_opts, cancel)?;
        let plan = session.summary().clone();
        let mut labels = req.labels.clone();
        labels.insert(LABEL_MANIFEST_DIGEST.to_owned(), plan.manifest_digest.clone());
        labels.insert(LABEL_CONFIG_DIGEST.to_owned(), plan.config_digest.clone());

        // T1. The digests are part of the persisted idempotency record, so after a restart the
        // same key with another image or platform is a conflict there too.
        let (prepared, target_path, newly_created) = {
            let mut meta = self.inner.meta.lock().unwrap();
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
                        parent: None,
                        object_kinds: vec![ObjectKind::TreeSubvol],
                        labels,
                        source_world: None,
                    },
                    req.idem.as_ref(),
                )
                .map_err(map_meta_error)?;
            self.store_idem_digest(req.idem.as_ref(), "import_oci", digest);
            let path = meta.config().objects_dir().join(prep.expected_objects[0].name());
            let is_new = !before.contains(&prep.frame_id);
            (prep, path, is_new)
        };

        if !newly_created {
            let meta = self.inner.meta.lock().unwrap();
            if let Some(rec) = meta.frame(prepared.frame_id).map_err(map_meta_error)?
                && matches!(rec.state, FrameState::Committed { .. })
            {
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
                return Ok(Response::new(oci_response(frame, timeline, received, &plan)));
            }
            return Err(simple_status(
                Code::Aborted,
                ErrorCode::PreparedFrameAborted,
                format!("frame {} is already Preparing in another operation", prepared.frame_id),
                prepared.frame_id.to_string(),
            ));
        }

        let proof = match session.write(&target_path) {
            Ok(p) => p,
            Err(e) => {
                let mut meta = self.inner.meta.lock().unwrap();
                let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
                self.clear_idem_digest(req.idem.as_ref());
                return Err(e.into());
            }
        };
        drop(spool);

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
        let timeline = committed.timeline.map(|t| TimelineInfo {
            name: t.timeline,
            owner: req.owner.clone(),
            head_frame_id: t.head.to_string(),
        });
        Ok(Response::new(oci_response(frame, timeline, received, &plan)))
    }
}

fn oci_response(
    frame: FrameInfo,
    timeline: Option<TimelineInfo>,
    bytes_received: u64,
    plan: &OciPlanSummary,
) -> ImportOciResponse {
    let c = &plan.image_config;
    ImportOciResponse {
        frame: Some(frame),
        timeline,
        bytes_received,
        manifest_digest: plan.manifest_digest.clone(),
        config_digest: plan.config_digest.clone(),
        image_config: Some(OciImageConfig {
            env: c.env.clone(),
            entrypoint: c.entrypoint.clone(),
            cmd: c.cmd.clone(),
            working_dir: c.working_dir.clone(),
            user: c.user.clone(),
        }),
        skipped_special_entries: plan.skipped_special_entries,
    }
}

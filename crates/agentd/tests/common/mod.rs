//! What the tests of owners share.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use agentd::backend::{InMemorySandboxBackend, LocalDevTreeBackend};
use agentd::error::decode_error_detail;
use agentd::proto::{ErrorCode, IdempotencyKey};
use agentd::service::AgentdService;
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_types::BootId;
use tonic::Status;

/// The dev backend on `root`.
pub fn open(root: &Path) -> AgentdService {
    let tmpfs = root.join("tmpfs");
    std::fs::create_dir_all(&tmpfs).unwrap();
    let mut cfg = MetaConfig::new(root.join("meta"), root.join("pool"));
    cfg.allow_same_fs_for_testing = true;
    let (engine, _) = MetaEngine::open_and_recover(
        cfg,
        BootId::parse("33333333-3333-4333-8333-333333333333").unwrap(),
        Box::new(FsArtifactBackend::new(&tmpfs)),
        Arc::new(ManualClock::new(1_760_000_000_000)),
    )
    .unwrap();
    AgentdService::new(
        engine,
        Arc::new(LocalDevTreeBackend::new(root.join("worlds"))),
        Arc::new(InMemorySandboxBackend::new()),
    )
}

pub fn code(e: &Status) -> ErrorCode {
    decode_error_detail(e)
        .unwrap_or_else(|| panic!("no detail in {e:?}"))
        .code()
}

pub fn key(owner: &str, id: &str) -> Option<IdempotencyKey> {
    Some(IdempotencyKey {
        owner: owner.into(),
        request_id: id.into(),
    })
}

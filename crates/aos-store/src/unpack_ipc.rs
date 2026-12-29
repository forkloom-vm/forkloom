//! Wire protocol between `agentd` and the `aos-unpack` worker (R-009 design-final §六).
//!
//! Frames are a 4-byte big-endian length followed by that many bytes of JSON, on an
//! `AF_UNIX` `SOCK_STREAM` socketpair. The parent treats everything the worker sends as
//! untrusted: it checks the length against a cap before allocating, and validates
//! [`OciPlanSummary`] with [`OciPlanSummary::validate`].
//!
//! Message order: parent `Start`; for OCI, worker `Planned`; parent `Write` (carrying the
//! target mount fd as `SCM_RIGHTS`) or closes the socket; worker `Done` or `Failed`.
//!
//! For the jobs on layers there is no `Start`: the worker sends `Ready`; the parent, `Write` with
//! the source and the target, or for a delete the target alone; the worker, any number of
//! `Progress`, then `Done` or `Failed`.

use std::io::{self, Read, Write};

use aos_types::PathPolicy;
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::oci::{OciImportOptions, OciPlanSummary, OciPlatform};
use crate::safe_tar::TarImportOptions;

/// Largest frame the parent sends.
pub const MAX_TO_WORKER_FRAME: usize = 64 * 1024;
/// Longest `Failed.message` the parent keeps.
pub const MAX_FAILURE_MESSAGE: usize = 4 * 1024;

/// Largest frame the parent accepts from the worker: the JSON budget plus room for escaping.
#[must_use]
pub fn max_from_worker_frame(max_json_bytes: u64) -> usize {
    usize::try_from(max_json_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(64 * 1024)
}

/// Parent to worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToWorker {
    /// First message: what to do with the input fd.
    Start(Job),
    /// Write into the target mount passed alongside as `SCM_RIGHTS`, behind the source of a copy.
    Write,
}

/// The job named by [`ToWorker::Start`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Job {
    /// Unpack the input tar into the target (sent `Write` right after `Start`).
    Tar(TarOptionsWire),
    /// Verify the OCI layout, run pass 1 and report `Planned`; then pass 2 on `Write`.
    Oci {
        opts: OciOptionsWire,
        platform: PlatformWire,
    },
    /// Probe the sandbox and report what each forbidden operation returned (tests only).
    SelfTest,
}

/// Worker to parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromWorker {
    /// OCI pass 1 finished.
    Planned(OciPlanSummary),
    /// A job on a layer can start at once.
    Ready,
    /// How far a copy is.
    Progress {
        /// Files, directories and others.
        entries: u64,
        /// Of file contents.
        bytes: u64,
    },
    /// The job finished.
    Done,
    /// The job failed.
    Failed { kind: FailKind, message: String },
    /// `SelfTest` results: `(probe, outcome)`.
    Probes(Vec<(String, String)>),
}

/// The [`StoreError`] variants an unpack can end in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailKind {
    UnsafeTarEntry,
    InvalidImage,
    NoSpace,
    Cancelled,
    Io,
}

impl FailKind {
    /// Classify an error raised inside the worker.
    #[must_use]
    pub fn of(err: &StoreError) -> Self {
        match err {
            StoreError::UnsafeTarEntry { .. } | StoreError::PatchValidation(_) => Self::UnsafeTarEntry,
            StoreError::InvalidImage { .. } => Self::InvalidImage,
            StoreError::NoSpace { .. } => Self::NoSpace,
            StoreError::Cancelled => Self::Cancelled,
            _ => Self::Io,
        }
    }

    /// Rebuild a [`StoreError`] of this kind in the parent, so the existing error mapping
    /// gives the same gRPC codes as an in-process unpack.
    #[must_use]
    pub fn into_error(self, message: &str) -> StoreError {
        let message = truncate(message, MAX_FAILURE_MESSAGE);
        match self {
            Self::UnsafeTarEntry => StoreError::UnsafeTarEntry {
                path: "<unpack worker>".into(),
                reason: message,
            },
            Self::InvalidImage => StoreError::InvalidImage { reason: message },
            Self::NoSpace => StoreError::NoSpace {
                operation: "unpack worker".into(),
                ballast_released: false,
                source: io::Error::other(message),
            },
            Self::Cancelled => StoreError::Cancelled,
            Self::Io => StoreError::Io {
                context: "unpack worker".into(),
                source: io::Error::other(message),
            },
        }
    }
}

/// The `Failed` reply for `err`, its message already cut to [`MAX_FAILURE_MESSAGE`] so a long
/// entry name cannot push the frame past the parent's cap.
#[must_use]
pub fn failure(err: &StoreError) -> FromWorker {
    FromWorker::Failed {
        kind: FailKind::of(err),
        message: truncate(&err.to_string(), MAX_FAILURE_MESSAGE),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// [`TarImportOptions`] on the wire (`PathPolicy` has no serde).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarOptionsWire {
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_entries: u64,
    pub posix_only: bool,
    pub reject_dotgit: bool,
}

impl From<&TarImportOptions> for TarOptionsWire {
    fn from(o: &TarImportOptions) -> Self {
        Self {
            max_total_bytes: o.max_total_bytes,
            max_file_bytes: o.max_file_bytes,
            max_entries: o.max_entries as u64,
            posix_only: o.path_policy == PathPolicy::PosixOnly,
            reject_dotgit: o.reject_dotgit,
        }
    }
}

impl From<&TarOptionsWire> for TarImportOptions {
    fn from(w: &TarOptionsWire) -> Self {
        Self {
            max_total_bytes: w.max_total_bytes,
            max_file_bytes: w.max_file_bytes,
            max_entries: usize::try_from(w.max_entries).unwrap_or(usize::MAX),
            path_policy: if w.posix_only {
                PathPolicy::PosixOnly
            } else {
                PathPolicy::CrossPlatform
            },
            reject_dotgit: w.reject_dotgit,
        }
    }
}

/// [`OciImportOptions`] on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciOptionsWire {
    pub max_layers: u64,
    pub max_json_bytes: u64,
    pub max_index_manifests: u64,
    pub max_archive_entries: u64,
    pub max_unpacked_bytes: u64,
    pub max_scanned_entries: u64,
    pub max_tree_nodes: u64,
    pub max_name_bytes: u64,
    pub max_ext_header_bytes: u64,
    pub max_file_bytes: u64,
}

fn to_usize(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

impl From<&OciImportOptions> for OciOptionsWire {
    fn from(o: &OciImportOptions) -> Self {
        Self {
            max_layers: o.max_layers as u64,
            max_json_bytes: o.max_json_bytes,
            max_index_manifests: o.max_index_manifests as u64,
            max_archive_entries: o.max_archive_entries,
            max_unpacked_bytes: o.max_unpacked_bytes,
            max_scanned_entries: o.max_scanned_entries,
            max_tree_nodes: o.max_tree_nodes as u64,
            max_name_bytes: o.max_name_bytes,
            max_ext_header_bytes: o.max_ext_header_bytes,
            max_file_bytes: o.max_file_bytes,
        }
    }
}

impl From<&OciOptionsWire> for OciImportOptions {
    fn from(w: &OciOptionsWire) -> Self {
        Self {
            max_layers: to_usize(w.max_layers),
            max_json_bytes: w.max_json_bytes,
            max_index_manifests: to_usize(w.max_index_manifests),
            max_archive_entries: w.max_archive_entries,
            max_unpacked_bytes: w.max_unpacked_bytes,
            max_scanned_entries: w.max_scanned_entries,
            max_tree_nodes: to_usize(w.max_tree_nodes),
            max_name_bytes: w.max_name_bytes,
            max_ext_header_bytes: w.max_ext_header_bytes,
            max_file_bytes: w.max_file_bytes,
        }
    }
}

/// [`OciPlatform`] on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformWire {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl From<&OciPlatform> for PlatformWire {
    fn from(p: &OciPlatform) -> Self {
        Self {
            os: p.os.clone(),
            architecture: p.architecture.clone(),
            variant: p.variant.clone(),
        }
    }
}

impl From<&PlatformWire> for OciPlatform {
    fn from(w: &PlatformWire) -> Self {
        Self {
            os: w.os.clone(),
            architecture: w.architecture.clone(),
            variant: w.variant.clone(),
        }
    }
}

/// Length-prefixed JSON frame for `msg`.
pub fn encode<T: Serialize>(msg: &T) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Parse a frame body.
pub fn decode<T: for<'de> Deserialize<'de>>(body: &[u8]) -> io::Result<T> {
    serde_json::from_slice(body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Write one frame.
pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    w.write_all(&encode(msg)?)
}

/// Read one frame of at most `max` bytes. The length is checked before allocating.
pub fn read_frame<T: for<'de> Deserialize<'de>>(r: &mut impl Read, max: usize) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    read_body(r, u32::from_be_bytes(len), max)
}

/// Read the body of a frame whose 4-byte length is already known.
pub fn read_body<T: for<'de> Deserialize<'de>>(r: &mut impl Read, len: u32, max: usize) -> io::Result<T> {
    let len = len as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds {max}"),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_oversized_lengths_are_refused_before_reading() {
        let msg = ToWorker::Start(Job::Tar((&TarImportOptions::default()).into()));
        let bytes = encode(&msg).unwrap();
        let back: ToWorker = read_frame(&mut &bytes[..], MAX_TO_WORKER_FRAME).unwrap();
        assert_eq!(back, msg);

        let huge = [0xFFu8, 0xFF, 0xFF, 0xFF];
        let err = read_frame::<ToWorker>(&mut &huge[..], MAX_TO_WORKER_FRAME).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn options_survive_the_wire() {
        let tar = TarImportOptions {
            path_policy: PathPolicy::PosixOnly,
            reject_dotgit: false,
            ..TarImportOptions::default()
        };
        assert_eq!(TarImportOptions::from(&TarOptionsWire::from(&tar)), tar);
        let oci = OciImportOptions::default();
        assert_eq!(OciImportOptions::from(&OciOptionsWire::from(&oci)), oci);
        let p = OciPlatform::parse("linux/arm/v7").unwrap();
        assert_eq!(OciPlatform::from(&PlatformWire::from(&p)), p);
    }

    #[test]
    fn failures_keep_their_kind_and_a_bounded_message() {
        for (err, kind) in [
            (StoreError::UnsafeTarEntry { path: "a".into(), reason: "b".into() }, FailKind::UnsafeTarEntry),
            (StoreError::InvalidImage { reason: "x".into() }, FailKind::InvalidImage),
            (StoreError::Cancelled, FailKind::Cancelled),
            (StoreError::io("c", io::Error::other("d")), FailKind::Io),
        ] {
            assert_eq!(FailKind::of(&err), kind);
            assert_eq!(FailKind::of(&kind.into_error("m")), kind);
        }
        let long = "é".repeat(5000);
        let StoreError::InvalidImage { reason } = FailKind::InvalidImage.into_error(&long) else {
            unreachable!()
        };
        assert!(reason.len() <= MAX_FAILURE_MESSAGE);
    }
}

//! `redb` table layout and typed JSON helpers.
//!
//! | table | key | value |
//! | --- | --- | --- |
//! | `system` | `pool_uuid` / `daemon_epoch` / `last_boot` / `schema` | JSON scalar |
//! | `frames` | frame base32 | [`FrameRecord`] |
//! | `holds` | `<frame base32>/<hold key>` | [`Hold`] |
//! | `pending_reclaim` | frame base32 | [`ReclaimMark`] |
//! | `timelines` | `<owner>\u{1f}<timeline name>` | [`TimelineRecord`](crate::model::TimelineRecord) |
//! | `worlds` | world base32 | [`WorldRecord`] |
//! | `idempotency` | `<owner>\0<request id>` | [`IdempotencyRecord`] |
//! | `quarantine` | `epoch-<n>/<name>` | [`QuarantineRecord`] |

use aos_types::FrameId;
use redb::{
    Database, Durability, ReadableTable, Table, TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::error::{MetaError, Result};
use crate::idempotency::IdempotencyRecord;
use crate::model::{
    FrameRecord, Hold, IdempotencyKey, QuarantineRecord, TimelineRecord, WorldRecord,
};

/// Raw table type used everywhere: string keys, JSON values.
pub(crate) type Def = TableDefinition<'static, &'static str, &'static [u8]>;
/// An open writable table of [`Def`] shape.
pub(crate) type RawTable<'t> = Table<'t, &'static str, &'static [u8]>;

pub(crate) const SYSTEM: Def = TableDefinition::new("system");
pub(crate) const FRAMES: Def = TableDefinition::new("frames");
pub(crate) const HOLDS: Def = TableDefinition::new("holds");
pub(crate) const PENDING_RECLAIM: Def = TableDefinition::new("pending_reclaim");
pub(crate) const TIMELINES: Def = TableDefinition::new("timelines");
pub(crate) const WORLDS: Def = TableDefinition::new("worlds");
pub(crate) const IDEMPOTENCY: Def = TableDefinition::new("idempotency");
pub(crate) const QUARANTINE: Def = TableDefinition::new("quarantine");

pub(crate) const ALL_TABLES: [Def; 8] = [
    SYSTEM,
    FRAMES,
    HOLDS,
    PENDING_RECLAIM,
    TIMELINES,
    WORLDS,
    IDEMPOTENCY,
    QUARANTINE,
];

pub(crate) const SYS_POOL_UUID: &str = "pool_uuid";
pub(crate) const SYS_DAEMON_EPOCH: &str = "daemon_epoch";
pub(crate) const SYS_LAST_BOOT: &str = "last_boot";
pub(crate) const SYS_SCHEMA: &str = "schema";
/// Timelines were keyed by their name alone; [`migrate_schema`] rewrites them.
const SCHEMA_V1: u32 = 1;
pub(crate) const SCHEMA_VERSION: u32 = 2;

/// A deferred delete request on a held frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReclaimMark {
    pub requested_by: String,
    pub requested_at_ms: u64,
}

/// Begin a write transaction that is durable on commit (`fsync` before `commit()` returns).
///
/// Two-phase commit: without it redb detects a torn commit only through a checksum of the new
/// root, which record contents chosen by an untrusted caller could collide with.
pub(crate) fn begin_write(db: &Database) -> Result<WriteTransaction> {
    let mut tx = db.begin_write()?;
    tx.set_durability(Durability::Immediate);
    tx.set_two_phase_commit(true);
    Ok(tx)
}

/// Create every table so later read transactions never see `TableDoesNotExist`.
pub(crate) fn ensure_tables(tx: &WriteTransaction) -> Result<()> {
    for def in ALL_TABLES {
        tx.open_table(def)?;
    }
    Ok(())
}

/// Whether this version opens a database of `schema`, after [`migrate_schema`] if it is older.
pub(crate) fn schema_supported(schema: Option<u32>) -> bool {
    matches!(schema, Some(SCHEMA_V1 | SCHEMA_VERSION))
}

/// Bring a [`schema_supported`] database to [`SCHEMA_VERSION`] within `tx`.
pub(crate) fn migrate_schema(tx: &WriteTransaction, sys: &mut RawTable<'_>) -> Result<()> {
    if get_json::<u32, _>(sys, SYS_SCHEMA)? != Some(SCHEMA_V1) {
        return Ok(());
    }
    let mut timelines = tx.open_table(TIMELINES)?;
    for (name, rec) in scan_json::<TimelineRecord, _>(&timelines)? {
        // `validate_name` never let one in; a composite key would be ambiguous with it.
        if name.contains(TIMELINE_KEY_SEP) || rec.owner.contains(TIMELINE_KEY_SEP) {
            return Err(MetaError::Codec(format!(
                "timeline {name:?} of owner {:?} has a control character",
                rec.owner
            )));
        }
        timelines.remove(name.as_str())?;
        put_json(&mut timelines, &timeline_key(&rec.owner, &name), &rec)?;
    }
    put_json(sys, SYS_SCHEMA, &SCHEMA_VERSION)
}

const TIMELINE_KEY_SEP: char = '\u{1f}';

/// Owners and names hold no control characters (`validate_name`), so keys are unambiguous.
pub(crate) fn timeline_key(owner: &str, name: &str) -> String {
    format!("{owner}{TIMELINE_KEY_SEP}{name}")
}

pub(crate) fn frame_key(f: &FrameId) -> String {
    f.to_base32()
}

pub(crate) fn hold_key(f: &FrameId, hold: &Hold) -> String {
    format!("{}/{}", f.to_base32(), hold.key())
}

pub(crate) fn idem_key(k: &IdempotencyKey) -> String {
    format!("{}\0{}", k.owner, k.request_id)
}

pub(crate) fn quarantine_key(r: &QuarantineRecord) -> String {
    match &r.raw_name {
        None => format!("{}/{}", r.quarantined_epoch.cgroup_dir_name(), r.name),
        Some(raw) => {
            let encoded = serde_json::to_vec(raw).unwrap_or_default();
            let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
            format!(
                "{}/{}\0{}",
                r.quarantined_epoch.cgroup_dir_name(),
                r.name,
                hex
            )
        }
    }
}

pub(crate) fn parse_hold_key_frame(key: &str) -> Result<FrameId> {
    let prefix = key
        .get(..aos_types::id::BASE32_LEN)
        .filter(|_| key.as_bytes().get(aos_types::id::BASE32_LEN) == Some(&b'/'))
        .ok_or_else(|| MetaError::Codec(format!("malformed hold key {key:?}")))?;
    FrameId::from_base32(prefix).map_err(|e| MetaError::Codec(format!("hold key {key:?}: {e}")))
}

pub(crate) fn get_json<T, Tbl>(t: &Tbl, key: &str) -> Result<Option<T>>
where
    T: DeserializeOwned,
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    match t.get(key)? {
        Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
        None => Ok(None),
    }
}

pub(crate) fn put_json<T: Serialize>(
    t: &mut Table<'_, &'static str, &'static [u8]>,
    key: &str,
    v: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(v)?;
    t.insert(key, bytes.as_slice())?;
    Ok(())
}

/// All rows, decoded.
pub(crate) fn scan_json<T, Tbl>(t: &Tbl) -> Result<Vec<(String, T)>>
where
    T: DeserializeOwned,
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    scan_json_where(t, |_, _| true)
}

/// The rows `keep` picks. Every other row is dropped before the next one is decoded, so the
/// size of a table does not become memory.
pub(crate) fn scan_json_where<T, Tbl>(
    t: &Tbl,
    mut keep: impl FnMut(&str, &T) -> bool,
) -> Result<Vec<(String, T)>>
where
    T: DeserializeOwned,
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    let mut out = Vec::new();
    for item in t.iter()? {
        let (k, v) = item?;
        let rec = serde_json::from_slice(v.value())?;
        if keep(k.value(), &rec) {
            out.push((k.value().to_owned(), rec));
        }
    }
    Ok(out)
}

/// Rows whose key starts with `prefix` (prefix must end in `/`).
pub(crate) fn scan_prefix<T, Tbl>(t: &Tbl, prefix: &str) -> Result<Vec<(String, T)>>
where
    T: DeserializeOwned,
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    debug_assert!(prefix.ends_with('/'));
    // '/' + 1 == '0': every key with the prefix sorts strictly below `<stem>0`.
    let end = format!("{}0", &prefix[..prefix.len() - 1]);
    let mut out = Vec::new();
    for item in t.range(prefix..end.as_str())? {
        let (k, v) = item?;
        out.push((k.value().to_owned(), serde_json::from_slice(v.value())?));
    }
    Ok(out)
}

/// Holds of one frame.
pub(crate) fn holds_of<Tbl>(t: &Tbl, f: &FrameId) -> Result<Vec<(String, Hold)>>
where
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    scan_prefix(t, &format!("{}/", f.to_base32()))
}

/// Remove every hold of a frame, returning how many were removed.
pub(crate) fn clear_holds(
    t: &mut Table<'_, &'static str, &'static [u8]>,
    f: &FrameId,
) -> Result<usize> {
    let keys: Vec<String> = holds_of(t, f)?.into_iter().map(|(k, _)| k).collect();
    for k in &keys {
        t.remove(k.as_str())?;
    }
    Ok(keys.len())
}

pub(crate) fn load_frame<Tbl>(t: &Tbl, f: &FrameId) -> Result<Option<FrameRecord>>
where
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    get_json(t, &frame_key(f))
}

pub(crate) fn load_world<Tbl>(t: &Tbl, w: &aos_types::WorldId) -> Result<Option<WorldRecord>>
where
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    get_json(t, &w.to_base32())
}

pub(crate) fn load_idem<Tbl>(t: &Tbl, k: &IdempotencyKey) -> Result<Option<IdempotencyRecord>>
where
    Tbl: ReadableTable<&'static str, &'static [u8]>,
{
    get_json(t, &idem_key(k))
}

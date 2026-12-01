//! OCI image layout inside an archive: blob index, JSON documents, manifest selection
//! (r2 §2.2, design-final F8).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Result, StoreError};
use crate::oci::tarstream::{self, Kind, TarLimits};
use crate::oci::{OciImageConfig, OciImportOptions, OciPlatform};

pub(crate) const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(crate) const DOCKER_MANIFEST_LIST: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
pub(crate) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub(crate) const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const DOCKER_LAYER_TAR: &str = "application/vnd.docker.image.rootfs.diff.tar";
const DOCKER_LAYER_GZIP: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";

pub(crate) fn invalid(reason: impl Into<String>) -> StoreError {
    StoreError::InvalidImage {
        reason: reason.into(),
    }
}

/// A byte range of the spooled archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlobSlice {
    pub offset: u64,
    pub size: u64,
}

/// `Read` over one slice of the spooled archive, by positioned reads.
pub(crate) struct SliceReader<'a> {
    file: &'a File,
    pos: u64,
    end: u64,
}

impl<'a> SliceReader<'a> {
    pub(crate) fn new(file: &'a File, slice: BlobSlice) -> Self {
        Self {
            file,
            pos: slice.offset,
            end: slice.offset + slice.size,
        }
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.end - self.pos
    }
}

impl Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(usize::try_from(self.remaining()).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(0);
        }
        let n = read_at(self.file, &mut buf[..want], self.pos)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "archive slice truncated"));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], pos: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, pos)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], pos: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, pos)
}

/// Where the layout files and blobs sit in the archive.
#[derive(Debug, Default)]
pub(crate) struct ArchiveIndex {
    oci_layout: Option<BlobSlice>,
    index_json: Option<BlobSlice>,
    /// Keyed by lowercase hex sha256.
    blobs: HashMap<String, BlobSlice>,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Index the outer archive. Only `oci-layout`, `index.json` and `blobs/sha256/<hex>` are used;
/// they must be regular files and appear once. Everything else is counted and skipped.
pub(crate) fn index_archive(file: &File, opts: &OciImportOptions) -> Result<ArchiveIndex> {
    let len = file
        .metadata()
        .map_err(|e| StoreError::io("stat spooled archive", e))?
        .len();
    let reader = BufReader::new(SliceReader::new(file, BlobSlice { offset: 0, size: len }));
    let limits = TarLimits {
        max_entries: opts.max_archive_entries,
        max_ext_bytes: opts.max_ext_header_bytes,
    };
    let mut index = ArchiveIndex::default();
    let mut scanned = 0u64;
    tarstream::for_each_entry(reader, limits, &mut scanned, "<archive>", |e, _data| {
        // Directories such as `blobs/sha256/` carry nothing.
        if e.kind == Kind::Dir {
            return Ok(());
        }
        let mut name = e.path.as_str();
        while let Some(rest) = name.strip_prefix("./") {
            name = rest;
        }
        let slot = match name {
            "oci-layout" => Some(&mut index.oci_layout),
            "index.json" => Some(&mut index.index_json),
            _ => None,
        };
        let slice = BlobSlice {
            offset: e.data_offset,
            size: e.size,
        };
        let used = if let Some(slot) = slot {
            if slot.replace(slice).is_some() {
                return Err(invalid(format!("archive has {name} twice")));
            }
            true
        } else if let Some(hex) = name.strip_prefix("blobs/sha256/") {
            if !is_sha256_hex(hex) {
                return Err(invalid(format!("invalid blob name {name:?}")));
            }
            if index.blobs.insert(hex.to_owned(), slice).is_some() {
                return Err(invalid(format!("archive has blob {hex} twice")));
            }
            true
        } else {
            false
        };
        if used {
            if e.kind != Kind::Regular {
                return Err(invalid(format!("{name} is not a regular file")));
            }
            if slice.offset.checked_add(slice.size).is_none_or(|end| end > len) {
                return Err(invalid(format!("{name} runs past the end of the archive")));
            }
        }
        Ok(())
    })?;
    Ok(index)
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default)]
    urls: Option<Vec<String>>,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Debug, Clone, Deserialize)]
struct Platform {
    architecture: String,
    os: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Index {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    manifests: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType", default)]
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
struct ConfigJson {
    architecture: String,
    os: String,
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    config: Option<RunConfig>,
    rootfs: RootFs,
}

#[derive(Debug, Default, Deserialize)]
struct RunConfig {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "User", default)]
    user: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RootFs {
    #[serde(rename = "type")]
    kind: String,
    diff_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LayoutFile {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

/// One layer to unpack.
#[derive(Debug, Clone)]
pub(crate) struct LayerRef {
    pub blob: BlobSlice,
    pub gzip: bool,
    /// Lowercase hex sha256 of the uncompressed tar.
    pub diff_id: String,
    pub compressed_digest: String,
}

/// The selected image.
#[derive(Debug)]
pub(crate) struct Image {
    pub manifest_digest: String,
    pub config_digest: String,
    pub config: OciImageConfig,
    pub layers: Vec<LayerRef>,
}

fn digest_hex(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|h| is_sha256_hex(h))
        .ok_or_else(|| invalid(format!("unsupported digest {digest:?} (only sha256)")))
}

impl ArchiveIndex {
    fn blob(&self, desc: &Descriptor) -> Result<BlobSlice> {
        if desc.urls.as_ref().is_some_and(|u| !u.is_empty()) {
            return Err(invalid(format!("foreign blob {} is not accepted", desc.digest)));
        }
        let hex = digest_hex(&desc.digest)?;
        let slice = *self
            .blobs
            .get(hex)
            .ok_or_else(|| invalid(format!("blob {} is missing from the archive", desc.digest)))?;
        if slice.size != desc.size {
            return Err(invalid(format!(
                "blob {} is {} bytes, its descriptor says {}",
                desc.digest, slice.size, desc.size
            )));
        }
        Ok(slice)
    }
}

/// Read a JSON blob whose bytes must hash to `expected_hex` (`None`: not content-addressed).
fn read_json(file: &File, slice: BlobSlice, expected_hex: Option<&str>, opts: &OciImportOptions, what: &str) -> Result<Vec<u8>> {
    if slice.size > opts.max_json_bytes {
        return Err(invalid(format!("{what} is larger than {} bytes", opts.max_json_bytes)));
    }
    let mut buf = Vec::with_capacity(slice.size as usize);
    SliceReader::new(file, slice)
        .read_to_end(&mut buf)
        .map_err(|e| StoreError::io(format!("reading {what}"), e))?;
    if let Some(hex) = expected_hex {
        let got = hex_of(&Sha256::digest(&buf));
        if got != hex {
            return Err(invalid(format!("{what} digest mismatch: sha256:{got}")));
        }
    }
    Ok(buf)
}

fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| invalid(format!("{what} is not valid: {e}")))
}

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn is_index_type(t: &str) -> bool {
    t == OCI_INDEX || t == DOCKER_MANIFEST_LIST
}

fn is_manifest_type(t: &str) -> bool {
    t == OCI_MANIFEST || t == DOCKER_MANIFEST
}

fn platform_matches(p: &Platform, want: &OciPlatform) -> bool {
    same_platform(&p.os, &p.architecture, p.variant.as_deref(), want)
}

fn same_platform(os: &str, architecture: &str, variant: Option<&str>, want: &OciPlatform) -> bool {
    if os != want.os || architecture != want.architecture {
        return false;
    }
    // arm64 without a variant means v8: images and hosts say it either way.
    let default = (architecture == "arm64").then_some("v8");
    variant.or(default) == want.variant.as_deref().or(default)
}

/// Load and verify the image for `platform`.
pub(crate) fn load_image(file: &File, opts: &OciImportOptions, platform: &OciPlatform) -> Result<Image> {
    let index = index_archive(file, opts)?;
    let layout = index.oci_layout.ok_or_else(|| invalid("archive has no oci-layout"))?;
    let layout: LayoutFile = parse(&read_json(file, layout, None, opts, "oci-layout")?, "oci-layout")?;
    if layout.image_layout_version != "1.0.0" {
        return Err(invalid(format!(
            "unsupported imageLayoutVersion {:?}",
            layout.image_layout_version
        )));
    }
    let top = index.index_json.ok_or_else(|| invalid("archive has no index.json"))?;
    let top: Index = parse(&read_json(file, top, None, opts, "index.json")?, "index.json")?;
    let manifest_desc = select_manifest(file, &index, top, platform, opts, 0)?;

    let manifest_hex = digest_hex(&manifest_desc.digest)?;
    let bytes = read_json(file, index.blob(&manifest_desc)?, Some(manifest_hex), opts, "manifest")?;
    let manifest: Manifest = parse(&bytes, "manifest")?;
    if manifest.schema_version != 2 {
        return Err(invalid("manifest schemaVersion is not 2"));
    }
    if let Some(t) = &manifest.media_type
        && *t != manifest_desc.media_type
    {
        return Err(invalid(format!("manifest mediaType {t:?} differs from its descriptor")));
    }
    let config_desc = &manifest.config;
    if config_desc.media_type != OCI_CONFIG && config_desc.media_type != DOCKER_CONFIG {
        return Err(invalid(format!("unsupported config mediaType {:?}", config_desc.media_type)));
    }
    let config_hex = digest_hex(&config_desc.digest)?;
    let bytes = read_json(file, index.blob(config_desc)?, Some(config_hex), opts, "config")?;
    let config: ConfigJson = parse(&bytes, "config")?;
    if config.os != platform.os || config.architecture != platform.architecture {
        return Err(invalid(format!(
            "image is for {}/{}, not {}/{}",
            config.os, config.architecture, platform.os, platform.architecture
        )));
    }
    // When a descriptor's platform already matched, a config that leaves the variant out is
    // fine. When nothing did, the config alone must match, variant included.
    let variant_ok = match (&manifest_desc.platform, &platform.variant, &config.variant) {
        (Some(_), Some(want), Some(got)) => want == got,
        (Some(_), _, _) => true,
        (None, _, got) => same_platform(&config.os, &config.architecture, got.as_deref(), platform),
    };
    if !variant_ok {
        return Err(invalid(format!(
            "image variant {:?} is not {:?}",
            config.variant, platform.variant
        )));
    }
    if config.rootfs.kind != "layers" {
        return Err(invalid("config rootfs type is not \"layers\""));
    }
    if manifest.layers.len() > opts.max_layers {
        return Err(invalid(format!("image has more than {} layers", opts.max_layers)));
    }
    if manifest.layers.len() != config.rootfs.diff_ids.len() {
        return Err(invalid("layer count differs from the number of diff_ids"));
    }
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for (desc, diff_id) in manifest.layers.iter().zip(&config.rootfs.diff_ids) {
        let gzip = match desc.media_type.as_str() {
            OCI_LAYER_TAR | DOCKER_LAYER_TAR => false,
            OCI_LAYER_GZIP | DOCKER_LAYER_GZIP => true,
            other => return Err(invalid(format!("unsupported layer mediaType {other:?}"))),
        };
        layers.push(LayerRef {
            blob: index.blob(desc)?,
            gzip,
            diff_id: digest_hex(diff_id)?.to_owned(),
            compressed_digest: digest_hex(&desc.digest)?.to_owned(),
        });
    }
    let run = config.config.unwrap_or_default();
    let image_config = OciImageConfig {
        env: run.env.unwrap_or_default(),
        entrypoint: run.entrypoint.unwrap_or_default(),
        cmd: run.cmd.unwrap_or_default(),
        working_dir: run.working_dir.unwrap_or_default(),
        user: run.user.unwrap_or_default(),
    };
    image_config.check_limits().map_err(invalid)?;
    Ok(Image {
        manifest_digest: manifest_desc.digest.clone(),
        config_digest: config_desc.digest.clone(),
        config: image_config,
        layers,
    })
}

fn select_manifest(
    file: &File,
    archive: &ArchiveIndex,
    index: Index,
    platform: &OciPlatform,
    opts: &OciImportOptions,
    depth: u32,
) -> Result<Descriptor> {
    if index.schema_version != 2 {
        return Err(invalid("index schemaVersion is not 2"));
    }
    if index.manifests.len() > opts.max_index_manifests {
        return Err(invalid(format!(
            "index lists more than {} manifests",
            opts.max_index_manifests
        )));
    }
    let chosen = if let [only] = index.manifests.as_slice()
        && only.platform.is_none()
    {
        only.clone()
    } else {
        let mut matching = index
            .manifests
            .iter()
            .filter(|d| d.platform.as_ref().is_some_and(|p| platform_matches(p, platform)));
        let first = matching
            .next()
            .ok_or_else(|| invalid(format!("no manifest for {platform}")))?;
        if matching.next().is_some() {
            return Err(invalid(format!("several manifests match {platform}")));
        }
        first.clone()
    };
    if is_index_type(&chosen.media_type) {
        if depth >= 1 {
            return Err(invalid("index nesting deeper than one level"));
        }
        let hex = digest_hex(&chosen.digest)?;
        let bytes = read_json(file, archive.blob(&chosen)?, Some(hex), opts, "nested index")?;
        let nested: Index = parse(&bytes, "nested index")?;
        return select_manifest(file, archive, nested, platform, opts, depth + 1);
    }
    if !is_manifest_type(&chosen.media_type) {
        return Err(invalid(format!("unsupported manifest mediaType {:?}", chosen.media_type)));
    }
    Ok(chosen)
}

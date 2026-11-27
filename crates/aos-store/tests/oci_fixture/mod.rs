//! Test fixtures for OCI import: a raw tar writer that can emit malformed headers, and an
//! OCI image-layout archive builder. Shared by `src/oci/tests.rs` and `tests/oci_live.rs`.

#![allow(dead_code)]

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};

/// Raw tar writer: every header is spelled out, checksum computed, nothing validated.
#[derive(Default, Clone)]
pub struct RawTar {
    pub buf: Vec<u8>,
}

pub struct Hdr<'a> {
    pub name: &'a str,
    pub typeflag: u8,
    pub size: u64,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub link: &'a str,
}

impl<'a> Hdr<'a> {
    pub fn new(name: &'a str, typeflag: u8) -> Self {
        Self {
            name,
            typeflag,
            size: 0,
            mode: if typeflag == b'5' { 0o755 } else { 0o644 },
            uid: 0,
            gid: 0,
            link: "",
        }
    }
}

fn octal(field: &mut [u8], v: u64) {
    let w = field.len() - 1;
    let s = format!("{v:0w$o}");
    assert!(s.len() <= w, "value {v} does not fit a {w}-digit field");
    field[..w].copy_from_slice(s.as_bytes());
    field[w] = 0;
}

impl RawTar {
    pub fn header(&mut self, h: &Hdr<'_>) -> &mut Self {
        let mut b = [0u8; 512];
        assert!(h.name.len() <= 100 && h.link.len() <= 100, "use long names via extension headers");
        b[..h.name.len()].copy_from_slice(h.name.as_bytes());
        octal(&mut b[100..108], u64::from(h.mode));
        octal(&mut b[108..116], h.uid);
        octal(&mut b[116..124], h.gid);
        octal(&mut b[124..136], h.size);
        octal(&mut b[136..148], 0);
        b[156] = h.typeflag;
        b[157..157 + h.link.len()].copy_from_slice(h.link.as_bytes());
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        b[148..156].copy_from_slice(b"        ");
        let sum: u32 = b.iter().map(|&x| u32::from(x)).sum();
        let ck = format!("{sum:06o}\0 ");
        b[148..156].copy_from_slice(ck.as_bytes());
        self.buf.extend_from_slice(&b);
        self
    }

    pub fn data(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        let pad = (512 - bytes.len() % 512) % 512;
        self.buf.extend(std::iter::repeat_n(0u8, pad));
        self
    }

    pub fn file(&mut self, name: &str, content: &[u8]) -> &mut Self {
        self.file_owned(name, content, 0o644, 0, 0)
    }

    pub fn file_owned(&mut self, name: &str, content: &[u8], mode: u32, uid: u64, gid: u64) -> &mut Self {
        let mut h = Hdr::new(name, b'0');
        h.size = content.len() as u64;
        h.mode = mode;
        h.uid = uid;
        h.gid = gid;
        self.header(&h).data(content)
    }

    pub fn dir(&mut self, name: &str) -> &mut Self {
        self.dir_owned(name, 0o755, 0, 0)
    }

    pub fn dir_owned(&mut self, name: &str, mode: u32, uid: u64, gid: u64) -> &mut Self {
        let mut h = Hdr::new(name, b'5');
        h.mode = mode;
        h.uid = uid;
        h.gid = gid;
        self.header(&h)
    }

    pub fn symlink(&mut self, name: &str, target: &str) -> &mut Self {
        let mut h = Hdr::new(name, b'2');
        h.mode = 0o777;
        h.link = target;
        self.header(&h)
    }

    pub fn hardlink(&mut self, name: &str, target: &str) -> &mut Self {
        let mut h = Hdr::new(name, b'1');
        h.link = target;
        self.header(&h)
    }

    pub fn whiteout(&mut self, name: &str) -> &mut Self {
        self.file(name, b"")
    }

    /// An extension header (`x`, `g`, `L`, `K`) carrying `payload`.
    pub fn ext(&mut self, typeflag: u8, payload: &[u8]) -> &mut Self {
        let mut h = Hdr::new("././@ext", typeflag);
        h.size = payload.len() as u64;
        self.header(&h).data(payload)
    }

    /// A PAX `x` header with the given records.
    pub fn pax(&mut self, records: &[(&str, &str)]) -> &mut Self {
        let body: Vec<u8> = records.iter().flat_map(|(k, v)| pax_record(k, v.as_bytes())).collect();
        self.ext(b'x', &body)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = self.buf.clone();
        out.extend(std::iter::repeat_n(0u8, 1024));
        out
    }
}

/// One PAX record `"<len> <key>=<value>\n"` with a self-consistent length.
pub fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
    let body = key.len() + value.len() + 3;
    let mut len = body + 1;
    while len != body + len.to_string().len() {
        len = body + len.to_string().len();
    }
    let mut out = format!("{len} {key}=").into_bytes();
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";

/// A layer as stored: the uncompressed tar and the blob bytes.
#[derive(Clone)]
pub struct Layer {
    pub tar: Vec<u8>,
    pub blob: Vec<u8>,
    pub media_type: String,
}

impl Layer {
    pub fn gzip(tar: Vec<u8>) -> Self {
        let blob = gzip(&tar);
        Self {
            tar,
            blob,
            media_type: OCI_LAYER_GZIP.into(),
        }
    }

    pub fn plain(tar: Vec<u8>) -> Self {
        Self {
            blob: tar.clone(),
            tar,
            media_type: OCI_LAYER_TAR.into(),
        }
    }
}

/// Builds an OCI image-layout archive.
pub struct Image {
    pub layers: Vec<Layer>,
    pub os: String,
    pub arch: String,
    pub run_config: serde_json::Value,
    /// Extra raw blobs (name -> bytes) added to the archive as is.
    pub extra_blobs: Vec<(String, Vec<u8>)>,
}

/// Archive bytes plus the digests that went into them.
pub struct Built {
    pub archive: Vec<u8>,
    pub manifest: Vec<u8>,
    pub config: Vec<u8>,
}

impl Image {
    pub fn new(layers: Vec<Layer>) -> Self {
        Self {
            layers,
            os: "linux".into(),
            arch: host_arch().into(),
            run_config: serde_json::json!({
                "Env": ["PATH=/usr/bin:/bin"],
                "Cmd": ["/bin/sh"],
                "WorkingDir": "/",
            }),
            extra_blobs: Vec::new(),
        }
    }

    pub fn config_json(&self) -> Vec<u8> {
        let diff_ids: Vec<String> = self
            .layers
            .iter()
            .map(|l| format!("sha256:{}", sha256_hex(&l.tar)))
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "architecture": self.arch,
            "os": self.os,
            "config": self.run_config,
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        }))
        .unwrap()
    }

    pub fn manifest_json(&self, config: &[u8]) -> Vec<u8> {
        let layers: Vec<serde_json::Value> = self
            .layers
            .iter()
            .map(|l| {
                serde_json::json!({
                    "mediaType": l.media_type,
                    "digest": format!("sha256:{}", sha256_hex(&l.blob)),
                    "size": l.blob.len(),
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", sha256_hex(config)),
                "size": config.len(),
            },
            "layers": layers,
        }))
        .unwrap()
    }

    /// Single-manifest index whose descriptor carries the image platform.
    pub fn build(&self) -> Built {
        let config = self.config_json();
        let manifest = self.manifest_json(&config);
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [descriptor(OCI_MANIFEST, &manifest, Some((&self.os, &self.arch)))],
        }))
        .unwrap();
        let mut blobs: Vec<Vec<u8>> = vec![config.clone(), manifest.clone()];
        blobs.extend(self.layers.iter().map(|l| l.blob.clone()));
        Built {
            archive: archive(&index, &blobs, &self.extra_blobs),
            manifest,
            config,
        }
    }
}

pub fn descriptor(media_type: &str, bytes: &[u8], platform: Option<(&str, &str)>) -> serde_json::Value {
    let mut d = serde_json::json!({
        "mediaType": media_type,
        "digest": format!("sha256:{}", sha256_hex(bytes)),
        "size": bytes.len(),
    });
    if let Some((os, arch)) = platform {
        d["platform"] = serde_json::json!({"os": os, "architecture": arch});
    }
    d
}

/// Archive with `oci-layout`, `index.json` and each blob once (deduplicated).
pub fn archive(index: &[u8], blobs: &[Vec<u8>], extra: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut t = RawTar::default();
    t.file("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
    t.file("index.json", index);
    t.dir("blobs/").dir("blobs/sha256/");
    let mut seen = std::collections::HashSet::new();
    for b in blobs {
        let hex = sha256_hex(b);
        if seen.insert(hex.clone()) {
            t.file(&format!("blobs/sha256/{hex}"), b);
        }
    }
    for (name, bytes) in extra {
        t.file(name, bytes);
    }
    t.finish()
}

pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Anonymous file holding `bytes`.
pub fn spool(bytes: &[u8]) -> File {
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(bytes).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f
}

//! Test fixtures: real release archives (ustar), real minisign and SLH-DSA
//! signatures from keys generated per test, and hand-made hostile archives.

use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
    path::{Path, PathBuf},
};

use flate2::{write::GzEncoder, Compression};

use super::manifest::sha256_hex;
use super::pqsig::ReleaseSigningKey;
use super::release::ReleaseSignatures;
use crate::config::ReleaseKeys;

/// Throwaway release keys (minisign and SLH-DSA).
pub struct Signer {
    keypair: minisign::KeyPair,
    slh: ReleaseSigningKey,
    pub keys: ReleaseKeys,
}

impl Default for Signer {
    fn default() -> Self {
        Self::new()
    }
}

impl Signer {
    pub fn new() -> Self {
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().expect("generate key");
        let slh = ReleaseSigningKey::generate().expect("generate key");
        let keys = ReleaseKeys {
            minisign: keypair.pk.to_base64(),
            slh: slh.public_key(),
        };
        Self { keypair, slh, keys }
    }

    /// Both signatures of an archive.
    pub fn sign(&self, data: &[u8]) -> ReleaseSignatures {
        ReleaseSignatures {
            minisign: self.sign_minisign(data),
            slh: self.slh.sign(data).expect("sign"),
        }
    }

    /// Prehashed minisign signature, as written by `minisign -S`.
    pub fn sign_minisign(&self, data: &[u8]) -> String {
        minisign::sign(
            Some(&self.keypair.pk),
            &self.keypair.sk,
            Cursor::new(data),
            Some("qxchat-web test release"),
            Some("signature from a test key"),
        )
        .expect("sign")
        .to_string()
    }
}

#[derive(Clone)]
pub struct FixtureFile {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub encoding: Option<&'static str>,
    pub immutable: bool,
}

/// A web release: files + manifest, packed into a deterministic ustar archive.
#[derive(Clone)]
pub struct Site {
    pub version: String,
    pub min_version: Option<String>,
    pub files: BTreeMap<String, FixtureFile>,
}

pub const APP_JS: &str = "assets/app-Ab12Cd34.js";
pub const APP_CSS: &str = "assets/app-Zz98Yy76.css";
pub const WALLPAPER: &str = "assets/wp_dark.jpg";
pub const EMOJI: &str = "twemoji/svg/1f600.svg";

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).expect("gzip");
    encoder.finish().expect("gzip")
}

impl Site {
    /// A small but realistic release: index, hashed JS/CSS with `.br`/`.gz`
    /// variants, a non-hashed binary asset (for ranges) and an SVG.
    pub fn new(version: &str) -> Self {
        let mut site = Self {
            version: version.to_owned(),
            min_version: None,
            files: BTreeMap::new(),
        };
        let index = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>QxChat {version}</title>\
             <link rel=\"stylesheet\" href=\"/app/{APP_CSS}\">\
             <script type=\"module\" src=\"/app/{APP_JS}\"></script></head>\
             <body><div id=\"app\"></div></body></html>"
        );
        site.add("index.html", index.as_bytes(), "text/html; charset=utf-8", false);
        let js = format!("console.log('qxchat {version}');\n").repeat(200);
        site.add(APP_JS, js.as_bytes(), "text/javascript; charset=utf-8", true);
        site.add_variants(APP_JS);
        site.add_variants("index.html");
        site.add(APP_CSS, b"body{margin:0}", "text/css; charset=utf-8", true);
        let wallpaper: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        site.add(WALLPAPER, &wallpaper, "image/jpeg", false);
        site.add(
            EMOJI,
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            "image/svg+xml",
            false,
        );
        site
    }

    pub fn add(&mut self, path: &str, bytes: &[u8], content_type: &str, immutable: bool) {
        self.files.insert(
            path.to_owned(),
            FixtureFile {
                bytes: bytes.to_vec(),
                content_type: content_type.to_owned(),
                encoding: None,
                immutable,
            },
        );
    }

    /// Adds `<path>.gz` (real gzip) and `<path>.br` (opaque bytes: the server
    /// never decodes variants, it serves them as listed).
    pub fn add_variants(&mut self, path: &str) {
        let original = self.files.get(path).expect("original exists").clone();
        self.files.insert(
            format!("{path}.gz"),
            FixtureFile {
                bytes: gzip(&original.bytes),
                content_type: original.content_type.clone(),
                encoding: Some("gzip"),
                immutable: false,
            },
        );
        let mut brotli = b"BROTLI:".to_vec();
        brotli.extend_from_slice(&sha256_hex(&original.bytes).into_bytes());
        self.files.insert(
            format!("{path}.br"),
            FixtureFile {
                bytes: brotli,
                content_type: original.content_type,
                encoding: Some("br"),
                immutable: false,
            },
        );
    }

    pub fn manifest_json(&self) -> Vec<u8> {
        let mut files = serde_json::Map::new();
        for (path, file) in &self.files {
            let mut entry = serde_json::Map::new();
            entry.insert("sha256".into(), sha256_hex(&file.bytes).into());
            entry.insert("size".into(), file.bytes.len().into());
            entry.insert("type".into(), file.content_type.clone().into());
            if let Some(encoding) = file.encoding {
                entry.insert("encoding".into(), encoding.into());
            }
            if file.immutable {
                entry.insert("immutable".into(), true.into());
            }
            files.insert(path.clone(), entry.into());
        }
        let mut manifest = serde_json::Map::new();
        manifest.insert("format".into(), "qxchat-web-manifest".into());
        manifest.insert("formatVersion".into(), 1.into());
        manifest.insert("name".into(), "qxchat-web".into());
        manifest.insert("version".into(), self.version.clone().into());
        if let Some(min) = &self.min_version {
            manifest.insert("minVersion".into(), min.clone().into());
        }
        manifest.insert("index".into(), "index.html".into());
        manifest.insert("files".into(), files.into());
        serde_json::to_vec_pretty(&serde_json::Value::Object(manifest)).expect("manifest json")
    }

    /// Archive entries: `manifest.json` then every file, sorted.
    pub fn entries(&self) -> Vec<(String, Vec<u8>)> {
        let mut entries = vec![("manifest.json".to_owned(), self.manifest_json())];
        entries.extend(
            self.files
                .iter()
                .map(|(path, file)| (path.clone(), file.bytes.clone())),
        );
        entries
    }

    pub fn archive(&self) -> Vec<u8> {
        tar_of(
            &self
                .entries()
                .into_iter()
                .map(|(path, bytes)| RawEntry::file(&path, bytes))
                .collect::<Vec<_>>(),
        )
    }
}

/// One tar header + payload, written verbatim (no path sanitizing), so
/// tests can build archives a careful writer would refuse to produce.
#[derive(Clone)]
pub struct RawEntry {
    pub name: Vec<u8>,
    pub kind: u8,
    pub link: Vec<u8>,
    pub data: Vec<u8>,
    /// Size written in the header (defaults to `data.len()`).
    pub declared_size: Option<u64>,
}

impl RawEntry {
    pub fn file(name: &str, data: Vec<u8>) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind: b'0',
            link: Vec::new(),
            data,
            declared_size: None,
        }
    }

    pub fn of_kind(name: &str, kind: u8, link: &str) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind,
            link: link.as_bytes().to_vec(),
            data: Vec::new(),
            declared_size: None,
        }
    }
}

pub fn tar_of(entries: &[RawEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut header = tar::Header::new_ustar();
        {
            let ustar = header.as_ustar_mut().expect("ustar header");
            let len = entry.name.len().min(ustar.name.len());
            ustar.name[..len].copy_from_slice(&entry.name[..len]);
            let link_len = entry.link.len().min(ustar.linkname.len());
            ustar.linkname[..link_len].copy_from_slice(&entry.link[..link_len]);
        }
        header.set_entry_type(tar::EntryType::new(entry.kind));
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_size(entry.declared_size.unwrap_or(entry.data.len() as u64));
        header.set_cksum();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&entry.data);
        let padding = (512 - entry.data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, padding));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// Temporary directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lqxp-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

//! `manifest.json` of a web release: the only list of files the server will
//! ever serve for that release, with their digest, size and content type.
//!
//! ```json
//! {
//!   "format": "qxchat-web-manifest", "formatVersion": 1,
//!   "name": "qxchat-web", "version": "1.21.0", "minVersion": "1.21.0",
//!   "index": "index.html",
//!   "files": {
//!     "assets/index-Ab12Cd34.js": { "sha256": "…", "size": 1, "type": "text/javascript; charset=utf-8", "immutable": true },
//!     "assets/index-Ab12Cd34.js.br": { "sha256": "…", "size": 1, "type": "text/javascript; charset=utf-8", "encoding": "br" }
//!   }
//! }
//! ```

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    io::Read,
    path::Path,
};

use serde::{de, Deserialize, Deserializer};
use sha2::{Digest, Sha256};

pub const MANIFEST_FILE: &str = "manifest.json";
pub const MANIFEST_FORMAT: &str = "qxchat-web-manifest";
pub const MANIFEST_FORMAT_VERSION: u32 = 1;
pub const RELEASE_NAME: &str = "qxchat-web";

/// Hard limits shared by archive extraction, manifests and build snapshots.
pub const MAX_FILES: usize = 20_000;
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 200;
const MAX_COMPONENT_BYTES: usize = 100;
const MAX_DEPTH: usize = 16;
const MAX_CONTENT_TYPE_BYTES: usize = 100;

/// Paths the server generates itself; a release may not shadow them.
const RESERVED_PATHS: &[&str] = &[MANIFEST_FILE, "runtime-config.js", "runtime-config.json"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
}

impl Encoding {
    pub fn token(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }

    pub fn suffix(self) -> &'static str {
        match self {
            Self::Brotli => ".br",
            Self::Gzip => ".gz",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "br" => Some(Self::Brotli),
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub sha256: String,
    pub size: u64,
    #[serde(rename = "type")]
    pub content_type: String,
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub immutable: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub format: String,
    pub format_version: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub min_version: Option<String>,
    /// Informational (reproducible-build timestamp); accepted, not used.
    #[serde(default, rename = "sourceDateEpoch")]
    pub _source_date_epoch: Option<u64>,
    pub index: String,
    #[serde(deserialize_with = "unique_map")]
    pub files: BTreeMap<String, ManifestFile>,
}

/// A JSON object deserialized into a map that refuses duplicate keys
/// (serde would otherwise keep the last one silently).
fn unique_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, ManifestFile>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueMap;
    impl<'de> de::Visitor<'de> for UniqueMap {
        type Value = BTreeMap<String, ManifestFile>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a map of file paths")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry::<String, ManifestFile>()? {
                if map.len() >= MAX_FILES {
                    return Err(de::Error::custom("too many files"));
                }
                if map.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate file path"));
                }
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(UniqueMap)
}

/// A file of a verified manifest, ready to serve.
#[derive(Debug, Clone)]
pub struct VerifiedFile {
    pub path: String,
    pub sha256: String,
    pub content_type: String,
    pub encoding: Option<Encoding>,
    pub immutable: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    pub version: String,
    pub min_version: Option<String>,
    pub index: String,
    /// SHA-256 (hex) of the exact `manifest.json` bytes.
    pub sha256: String,
    pub files: Vec<VerifiedFile>,
    sizes: HashMap<String, u64>,
}

impl VerifiedManifest {
    pub fn size_of(&self, path: &str) -> Option<u64> {
        self.sizes.get(path).copied()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Relative path rules for every served or extracted file: short, ASCII,
/// no empty/`.`/`..`/hidden component, no backslash, no absolute path.
pub fn validate_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err("path length out of bounds");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._~@+-/".contains(&b))
    {
        return Err("path contains a forbidden character");
    }
    let mut depth = 0;
    for component in path.split('/') {
        depth += 1;
        if component.is_empty() {
            return Err("path has an empty component");
        }
        if component.starts_with('.') {
            return Err("path has a hidden, '.' or '..' component");
        }
        if component.len() > MAX_COMPONENT_BYTES {
            return Err("path component too long");
        }
    }
    if depth > MAX_DEPTH {
        return Err("path too deep");
    }
    Ok(())
}

fn validate_content_type(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_CONTENT_TYPE_BYTES {
        return false;
    }
    let essence = value.strip_suffix("; charset=utf-8").unwrap_or(value);
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".+-".contains(&b))
    };
    matches!(essence.split_once('/'), Some((kind, sub)) if token(kind) && token(sub))
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err("manifest too large".to_owned());
        }
        serde_json::from_slice(bytes).map_err(|err| format!("manifest is not valid: {err}"))
    }

    /// Structural validation; `bytes` are the exact manifest bytes (hashed).
    pub fn validate(&self, bytes: &[u8]) -> Result<VerifiedManifest, String> {
        if self.format != MANIFEST_FORMAT || self.format_version != MANIFEST_FORMAT_VERSION {
            return Err("unsupported manifest format".to_owned());
        }
        if self.name != RELEASE_NAME {
            return Err("manifest does not describe a qxchat-web release".to_owned());
        }
        let version = super::version::normalize(&self.version)
            .filter(|normalized| *normalized == self.version)
            .ok_or("manifest version is not a canonical version")?;
        let min_version = match &self.min_version {
            None => None,
            Some(raw) => {
                let min = super::version::normalize(raw)
                    .filter(|normalized| normalized == raw)
                    .ok_or("manifest minVersion is not a canonical version")?;
                if super::version::compare(&min, &version) == std::cmp::Ordering::Greater {
                    return Err("manifest minVersion is above its own version".to_owned());
                }
                Some(min)
            }
        };
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err("manifest file count out of bounds".to_owned());
        }

        let mut lowercase = HashSet::with_capacity(self.files.len());
        let mut total: u64 = 0;
        let mut sizes = HashMap::with_capacity(self.files.len());
        let mut files = Vec::with_capacity(self.files.len());
        for (path, file) in &self.files {
            validate_path(path).map_err(|reason| format!("manifest path {path:?}: {reason}"))?;
            if RESERVED_PATHS.contains(&path.as_str()) {
                return Err(format!("manifest lists reserved path {path:?}"));
            }
            if path.ends_with(".map") {
                return Err(format!("manifest lists source map {path:?}"));
            }
            if !lowercase.insert(path.to_ascii_lowercase()) {
                return Err(format!("manifest paths collide case-insensitively: {path:?}"));
            }
            if !is_lower_hex_sha256(&file.sha256) {
                return Err(format!("manifest digest of {path:?} is malformed"));
            }
            if file.size > MAX_FILE_BYTES {
                return Err(format!("manifest file {path:?} is too large"));
            }
            total = total
                .checked_add(file.size)
                .filter(|total| *total <= MAX_TOTAL_BYTES)
                .ok_or("manifest total size is too large")?;
            if !validate_content_type(&file.content_type) {
                return Err(format!("manifest content type of {path:?} is invalid"));
            }
            let encoding = match &file.encoding {
                None => {
                    if path.ends_with(".br") || path.ends_with(".gz") {
                        return Err(format!("{path:?} looks precompressed but has no encoding"));
                    }
                    None
                }
                Some(token) => {
                    let encoding = Encoding::from_token(token)
                        .ok_or_else(|| format!("unknown encoding for {path:?}"))?;
                    let original = path
                        .strip_suffix(encoding.suffix())
                        .ok_or_else(|| format!("{path:?} does not end with {}", encoding.suffix()))?;
                    let source = self
                        .files
                        .get(original)
                        .filter(|source| source.encoding.is_none())
                        .ok_or_else(|| format!("{path:?} has no uncompressed original"))?;
                    if source.content_type != file.content_type {
                        return Err(format!("{path:?} content type differs from its original"));
                    }
                    if file.immutable {
                        return Err(format!("variant {path:?} must not set immutable"));
                    }
                    Some(encoding)
                }
            };
            if file.immutable && !path.starts_with("assets/") {
                return Err(format!("only assets/* may be immutable ({path:?})"));
            }
            sizes.insert(path.clone(), file.size);
            files.push(VerifiedFile {
                path: path.clone(),
                sha256: file.sha256.clone(),
                content_type: file.content_type.clone(),
                encoding,
                immutable: file.immutable,
            });
        }
        // A path may not be both a file and a directory ("a" and "a/b").
        for path in self.files.keys() {
            let mut prefix = String::new();
            for component in path.split('/').take(path.split('/').count() - 1) {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(component);
                if self.files.contains_key(&prefix) {
                    return Err(format!("{prefix:?} is both a file and a directory"));
                }
            }
        }
        let index = self
            .files
            .get(&self.index)
            .filter(|file| file.encoding.is_none() && file.content_type.starts_with("text/html"))
            .map(|_| self.index.clone())
            .ok_or("manifest index is missing or not HTML")?;

        Ok(VerifiedManifest {
            version,
            min_version,
            index,
            sha256: sha256_hex(bytes),
            files,
            sizes,
        })
    }
}

/// Reads every manifest file from `site` (a tree we extracted ourselves),
/// checking digest and size, and that the tree holds nothing else.
pub fn load_verified_files(
    site: &Path,
    manifest: &VerifiedManifest,
) -> Result<HashMap<String, Vec<u8>>, String> {
    let mut on_disk = Vec::new();
    walk_regular_files(site, site, &mut on_disk, 0)?;
    let listed: HashSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    for path in &on_disk {
        if path != MANIFEST_FILE && !listed.contains(path.as_str()) {
            return Err(format!("unlisted file {path:?} in release tree"));
        }
    }
    let mut contents = HashMap::with_capacity(manifest.files.len());
    for file in &manifest.files {
        let expected_size = manifest.size_of(&file.path).unwrap_or(0);
        let full = site.join(&file.path);
        let metadata = std::fs::symlink_metadata(&full)
            .map_err(|_| format!("listed file {:?} is missing", file.path))?;
        if !metadata.file_type().is_file() || metadata.len() != expected_size {
            return Err(format!("listed file {:?} has the wrong type or size", file.path));
        }
        let mut bytes = Vec::with_capacity(expected_size as usize);
        std::fs::File::open(&full)
            .and_then(|handle| handle.take(expected_size + 1).read_to_end(&mut bytes))
            .map_err(|err| format!("cannot read {:?}: {err}", file.path))?;
        if bytes.len() as u64 != expected_size || sha256_hex(&bytes) != file.sha256 {
            return Err(format!("file {:?} does not match the manifest", file.path));
        }
        contents.insert(file.path.clone(), bytes);
    }
    Ok(contents)
}

fn walk_regular_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("release tree too deep".to_owned());
    }
    let entries = std::fs::read_dir(dir).map_err(|err| format!("cannot list release tree: {err}"))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot list release tree: {err}"))?;
        let file_type = entry
            .file_type()
            .map_err(|err| format!("cannot inspect release tree: {err}"))?;
        let path = entry.path();
        if file_type.is_dir() {
            walk_regular_files(root, &path, out, depth + 1)?;
        } else if file_type.is_file() {
            if out.len() > MAX_FILES {
                return Err("release tree holds too many files".to_owned());
            }
            let relative = path
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
                .ok_or("release tree has a non UTF-8 path")?;
            out.push(relative.replace('\\', "/"));
        } else {
            return Err("release tree contains a link or special file".to_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_json(files: &str) -> String {
        format!(
            r#"{{"format":"qxchat-web-manifest","formatVersion":1,"name":"qxchat-web","version":"1.2.3","index":"index.html","files":{files}}}"#
        )
    }

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn validate(files: &str) -> Result<VerifiedManifest, String> {
        let json = manifest_json(files);
        Manifest::parse(json.as_bytes())?.validate(json.as_bytes())
    }

    #[test]
    fn accepts_a_minimal_manifest() {
        let files = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html; charset=utf-8"}},
                "index.html.br":{{"sha256":"{SHA}","size":1,"type":"text/html; charset=utf-8","encoding":"br"}},
                "assets/a-Ab12Cd34.js":{{"sha256":"{SHA}","size":1,"type":"text/javascript; charset=utf-8","immutable":true}}}}"#
        );
        let manifest = validate(&files).expect("valid");
        assert_eq!(manifest.files.len(), 3);
        assert_eq!(manifest.index, "index.html");
    }

    #[test]
    fn rejects_hostile_manifests() {
        let entry = |path: &str| {
            format!(
                r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html"}},"{path}":{{"sha256":"{SHA}","size":1,"type":"text/plain"}}}}"#
            )
        };
        for path in [
            "../etc/passwd",
            "/abs",
            "a//b",
            "a/./b",
            ".hidden",
            "a\\\\b",
            "manifest.json",
            "runtime-config.js",
            "app.js.map",
            "INDEX.html",
            "x.gz",
            "caf\u{e9}.txt",
        ] {
            assert!(validate(&entry(path)).is_err(), "{path}");
        }
        // Duplicate keys, unknown fields, file/dir conflicts, bad digests.
        let dup = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html"}},"index.html":{{"sha256":"{SHA}","size":2,"type":"text/html"}}}}"#
        );
        assert!(validate(&dup).is_err());
        let unknown = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html","mode":"0777"}}}}"#
        );
        assert!(validate(&unknown).is_err());
        let conflict = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html"}},"a":{{"sha256":"{SHA}","size":1,"type":"text/plain"}},"a/b":{{"sha256":"{SHA}","size":1,"type":"text/plain"}}}}"#
        );
        assert!(validate(&conflict).is_err());
        let upper = SHA.to_ascii_uppercase();
        let bad_digest = format!(r#"{{"index.html":{{"sha256":"{upper}","size":1,"type":"text/html"}}}}"#);
        assert!(validate(&bad_digest).is_err());
        let orphan_variant = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html"}},"a.js.br":{{"sha256":"{SHA}","size":1,"type":"text/javascript","encoding":"br"}}}}"#
        );
        assert!(validate(&orphan_variant).is_err());
        let immutable_index = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html","immutable":true}}}}"#
        );
        assert!(validate(&immutable_index).is_err());
        let header_injection = format!(
            r#"{{"index.html":{{"sha256":"{SHA}","size":1,"type":"text/html\r\nSet-Cookie: x=y"}}}}"#
        );
        assert!(validate(&header_injection).is_err());
    }
}

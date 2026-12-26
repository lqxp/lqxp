//! In-memory web bundle: the exact set of files the server answers for under
//! `/app/*`, with their validators and precompressed variants. Loaded once at
//! startup (off the async runtime), so serving never touches the disk and
//! cannot observe a file changed after verification.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use bytes::Bytes;

use super::manifest::{Encoding, VerifiedManifest};

#[derive(Debug)]
pub struct Variant {
    pub body: Bytes,
    pub etag: String,
}

#[derive(Debug)]
pub struct Asset {
    pub content_type: String,
    pub body: Bytes,
    /// Strong validator of the identity representation.
    pub etag: String,
    pub immutable: bool,
    pub brotli: Option<Variant>,
    pub gzip: Option<Variant>,
}

impl Asset {
    pub fn variant(&self, encoding: Encoding) -> Option<&Variant> {
        match encoding {
            Encoding::Brotli => self.brotli.as_ref(),
            Encoding::Gzip => self.gzip.as_ref(),
        }
    }
}

/// Provenance published at `/app/.well-known/qxchat-web.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInfo {
    pub source: &'static str,
    pub version: String,
    pub manifest_sha256: String,
    pub archive_sha256: Option<String>,
    pub min_version: Option<String>,
}

#[derive(Debug)]
pub struct Bundle {
    assets: HashMap<String, Arc<Asset>>,
    index: String,
    top_level_dirs: HashSet<String>,
    pub info: BundleInfo,
}

fn quoted(tag: &str) -> String {
    format!("\"{tag}\"")
}

fn variant_etag(base: &str, encoding: Encoding) -> String {
    quoted(&format!("{base}{}", encoding.suffix()))
}

impl Bundle {
    pub fn get(&self, path: &str) -> Option<&Arc<Asset>> {
        self.assets.get(path)
    }

    pub fn index_path(&self) -> &str {
        &self.index
    }

    /// The index document (always present: construction refuses a bundle
    /// without it).
    pub fn index(&self) -> Option<&Arc<Asset>> {
        self.assets.get(&self.index)
    }

    /// True when `name` is a top-level directory of the bundle (`assets`,
    /// `fonts`...): misses below it are missing files, never SPA routes.
    pub fn is_top_level_dir(&self, name: &str) -> bool {
        self.top_level_dirs.contains(name)
    }

    pub fn len(&self) -> usize {
        self.assets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// Builds the bundle of a verified release. `contents` holds the bytes of
    /// every manifest file, already checked against the manifest.
    pub fn from_release(
        manifest: &VerifiedManifest,
        mut contents: HashMap<String, Vec<u8>>,
        archive_sha256: &str,
    ) -> Result<Self, String> {
        let mut assets = HashMap::new();
        let mut variants: Vec<(&str, Encoding, Bytes, String)> = Vec::new();
        for file in &manifest.files {
            let body = Bytes::from(
                contents
                    .remove(&file.path)
                    .ok_or_else(|| format!("missing content for {:?}", file.path))?,
            );
            match file.encoding {
                Some(encoding) => {
                    let original = &file.path[..file.path.len() - encoding.suffix().len()];
                    variants.push((original, encoding, body, file.sha256.clone()));
                }
                None => {
                    let etag = if file.path == manifest.index {
                        quoted(&manifest.sha256)
                    } else {
                        quoted(&file.sha256)
                    };
                    assets.insert(
                        file.path.clone(),
                        Asset {
                            content_type: file.content_type.clone(),
                            body,
                            etag,
                            immutable: file.immutable,
                            brotli: None,
                            gzip: None,
                        },
                    );
                }
            }
        }
        for (original, encoding, body, sha) in variants {
            let asset = assets
                .get_mut(original)
                .ok_or_else(|| format!("variant without original: {original:?}"))?;
            // The index keeps the manifest digest as its validator family.
            let base = if original == manifest.index {
                manifest.sha256.as_str()
            } else {
                sha.as_str()
            };
            let variant = Variant {
                body,
                etag: variant_etag(base, encoding),
            };
            match encoding {
                Encoding::Brotli => asset.brotli = Some(variant),
                Encoding::Gzip => asset.gzip = Some(variant),
            }
        }
        Ok(Self::assemble(
            assets,
            manifest.index.clone(),
            BundleInfo {
                source: "release",
                version: manifest.version.clone(),
                manifest_sha256: manifest.sha256.clone(),
                archive_sha256: Some(archive_sha256.to_owned()),
                min_version: manifest.min_version.clone(),
            },
        ))
    }

    fn assemble(assets: HashMap<String, Asset>, index: String, info: BundleInfo) -> Self {
        let top_level_dirs = assets
            .keys()
            .filter_map(|path| path.split_once('/').map(|(first, _)| first.to_owned()))
            .collect();
        Self {
            assets: assets
                .into_iter()
                .map(|(path, asset)| (path, Arc::new(asset)))
                .collect(),
            index,
            top_level_dirs,
            info,
        }
    }
}

/// Content type by extension, with an explicit UTF-8 charset for text.
pub fn content_type_for(path: &str) -> String {
    let extension = path.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase());
    let known = match extension.as_deref() {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("wasm") => "application/wasm",
        Some("mp3") => "audio/mpeg",
        Some("ogg") | Some("oga") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("pdf") => "application/pdf",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    let guessed = mime_guess::from_path(path).first_or_octet_stream();
    guessed.essence_str().to_ascii_lowercase()
}

/// Build mode has no manifest flag: `assets/<name>-<8 char hash>.<ext>` (the
/// Vite/Rollup naming) is immutable, anything else must be revalidated.
pub fn is_hashed_asset(path: &str) -> bool {
    let Some(name) = path.strip_prefix("assets/") else {
        return false;
    };
    if name.contains('/') {
        return false;
    }
    let Some((stem, _ext)) = name.rsplit_once('.') else {
        return false;
    };
    let Some((_, hash)) = stem.rsplit_once('-') else {
        return false;
    };
    hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_asset_detection() {
        assert!(is_hashed_asset("assets/index-Ab12Cd_4.js"));
        assert!(is_hashed_asset("assets/inter-latin-400-normal-C38fXH4l.woff2"));
        assert!(!is_hashed_asset("assets/wp_dark.jpg"));
        assert!(!is_hashed_asset("index-Ab12Cd34.js"));
        assert!(!is_hashed_asset("assets/sub/x-Ab12Cd34.js"));
    }

    #[test]
    fn content_types_carry_charset_for_text() {
        assert_eq!(content_type_for("a/b.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type_for("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type_for("x.woff2"), "font/woff2");
        assert_eq!(content_type_for("x.unknownext"), "application/octet-stream");
    }
}

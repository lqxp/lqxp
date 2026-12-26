#![no_main]
//! `manifest.json` of a web release: parsed, then validated (paths,
//! digests, sizes, content types, encodings, versions). A validated
//! manifest lists only safe relative paths within the limits.
use libfuzzer_sys::fuzz_target;
use qxp_web::web::manifest::{sha256_hex, Manifest, MAX_FILES};

fuzz_target!(|data: &[u8]| {
    let Ok(manifest) = Manifest::parse(data) else {
        return;
    };
    let Ok(verified) = manifest.validate(data) else {
        return;
    };
    assert_eq!(verified.sha256, sha256_hex(data));
    assert!(!verified.files.is_empty() && verified.files.len() <= MAX_FILES);
    for file in &verified.files {
        let p = &file.path;
        assert!(!p.is_empty() && !p.starts_with('/') && !p.contains('\\') && !p.contains('\0'), "unsafe path {p:?}");
        assert!(p.split('/').all(|c| !c.is_empty() && c != "." && c != ".."), "unsafe path {p:?}");
        assert!(verified.size_of(p).is_some());
    }
    assert!(verified.files.iter().any(|f| f.path == verified.index), "index not listed");
});

//! Strict extraction of a release archive (uncompressed ustar).
//!
//! The archive is parsed in raw mode, so GNU long-name/long-link records and
//! PAX headers surface as their own entries and are rejected: a path can only
//! come from the ustar `prefix`/`name` fields, which are then validated. Only
//! regular files and directories are accepted; links, devices, FIFOs, sparse
//! files and anything else abort the extraction. Files are created with
//! `create_new` (never overwriting, never following a link) and fixed modes.

use std::{
    collections::HashSet,
    io::{self, Cursor, Read, Write},
    path::Path,
};

use tar::EntryType;

use super::manifest::{validate_path, MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES};

/// Largest archive accepted, downloaded or local.
pub const MAX_ARCHIVE_BYTES: u64 = MAX_TOTAL_BYTES + 32 * 1024 * 1024;
/// Upper bound on headers (files + directories) in one archive.
const MAX_ENTRIES: usize = MAX_FILES * 2;

#[derive(Debug, Default)]
pub struct Extracted {
    /// Regular files written, as validated relative paths.
    pub files: Vec<String>,
    pub total_bytes: u64,
}

fn reject(reason: impl Into<String>) -> String {
    reason.into()
}

/// Extracts `archive` into the empty directory `dest`.
pub fn extract(archive: &[u8], dest: &Path) -> Result<Extracted, String> {
    if archive.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(reject("archive too large"));
    }
    let mut tar = tar::Archive::new(Cursor::new(archive));
    let entries = tar
        .entries()
        .map_err(|err| format!("unreadable archive: {err}"))?
        .raw(true);

    let mut out = Extracted::default();
    let mut seen = HashSet::new();
    let mut seen_lowercase = HashSet::new();
    let mut directories: HashSet<String> = HashSet::new();
    let mut files: HashSet<String> = HashSet::new();
    let mut count = 0usize;

    for entry in entries {
        let mut entry = entry.map_err(|err| format!("corrupt archive: {err}"))?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(reject("archive has too many entries"));
        }
        let header = entry.header();
        if header.as_ustar().is_none() {
            return Err(reject("archive entry is not in ustar format"));
        }
        let is_dir = match header.entry_type() {
            EntryType::Regular => false,
            EntryType::Directory => true,
            other => {
                return Err(format!(
                    "archive entry type {:?} is not allowed (only regular files and directories)",
                    other.as_byte() as char
                ))
            }
        };
        if !header
            .link_name_bytes()
            .map(|name| name.is_empty())
            .unwrap_or(true)
        {
            return Err(reject("archive entry carries a link target"));
        }
        let raw_path = entry.path_bytes().into_owned();
        let path = std::str::from_utf8(&raw_path)
            .map_err(|_| reject("archive path is not UTF-8"))?;
        let path = if is_dir {
            path.strip_suffix('/').unwrap_or(path)
        } else {
            path
        };
        validate_path(path).map_err(|reason| format!("archive path {path:?}: {reason}"))?;
        if !seen.insert(path.to_owned()) {
            return Err(format!("duplicate archive path {path:?}"));
        }
        if !seen_lowercase.insert(path.to_ascii_lowercase()) {
            return Err(format!("archive paths collide case-insensitively: {path:?}"));
        }
        // Every parent must be (or become) a directory, never a file.
        let parents: Vec<&str> = path.match_indices('/').map(|(i, _)| &path[..i]).collect();
        for parent in &parents {
            if files.contains(*parent) {
                return Err(format!("{parent:?} is both a file and a directory"));
            }
        }

        let size = entry.size();
        if is_dir {
            if size != 0 {
                return Err(reject("directory entry with a payload"));
            }
            if files.contains(path) {
                return Err(format!("{path:?} is both a file and a directory"));
            }
            create_dir_chain(dest, path).map_err(|err| format!("cannot create {path:?}: {err}"))?;
            directories.insert(path.to_owned());
            for parent in parents {
                directories.insert(parent.to_owned());
            }
            continue;
        }

        if directories.contains(path) {
            return Err(format!("{path:?} is both a file and a directory"));
        }
        if size > MAX_FILE_BYTES {
            return Err(format!("{path:?} is too large"));
        }
        out.total_bytes = out
            .total_bytes
            .checked_add(size)
            .filter(|total| *total <= MAX_TOTAL_BYTES)
            .ok_or_else(|| reject("archive content is too large"))?;
        if files.len() >= MAX_FILES {
            return Err(reject("archive has too many files"));
        }
        if let Some((parent, _)) = path.rsplit_once('/') {
            create_dir_chain(dest, parent).map_err(|err| format!("cannot create {parent:?}: {err}"))?;
            for parent in parents {
                directories.insert(parent.to_owned());
            }
        }
        let written = write_new_file(&dest.join(path), &mut entry, size)
            .map_err(|err| format!("cannot write {path:?}: {err}"))?;
        if written != size {
            return Err(format!("{path:?} is truncated"));
        }
        files.insert(path.to_owned());
        out.files.push(path.to_owned());
    }
    if out.files.is_empty() {
        return Err(reject("archive holds no file"));
    }
    Ok(out)
}

fn create_dir_chain(dest: &Path, relative: &str) -> io::Result<()> {
    let mut current = dest.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => continue,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "path component exists and is not a directory",
                ))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o755);
                }
                builder.create(&current)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn write_new_file(path: &Path, reader: &mut impl Read, size: u64) -> io::Result<u64> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options.open(path)?;
    let copied = io::copy(&mut reader.take(size), &mut file)?;
    file.flush()?;
    Ok(copied)
}

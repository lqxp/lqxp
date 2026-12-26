//! Policy of the database migrations: every plane
//! has its own numbered, contiguous migrations; an applied migration is
//! never edited (checksums pinned in `migrations/CHECKSUMS`, and sqlx
//! refuses a changed applied file at startup); later migrations only add
//! (expand/contract: no table or column dropped or renamed, no type
//! change, no data deleted), except the reviewed removals of `RETIRED`.
//! No database needed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;

use sha2::{Digest, Sha256};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
const PLANES: [&str; 3] = ["guichet", "poste", "vitrine"];
/// Numbers taken by a migration of another branch not merged here yet;
/// remove an entry once that migration is in this tree.
const RESERVED: [&str; 0] = [];
/// Statements a migration after the first may not contain.
const FORBIDDEN: [&str; 7] = ["DROP TABLE", "DROP COLUMN", "RENAME", " TYPE ", "TRUNCATE", "DELETE FROM", "DROP INDEX"];
/// Removals allowed by name: a table that linked data to an account
/// and that no code reads or writes any more.
const RETIRED: [(&str, &str); 0] = [];

fn files() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for plane in PLANES {
        for entry in std::fs::read_dir(Path::new(ROOT).join(plane)).unwrap() {
            let path = entry.unwrap().path();
            let name = format!("{plane}/{}", path.file_name().unwrap().to_string_lossy());
            out.insert(name, std::fs::read(&path).unwrap());
        }
    }
    out
}

#[test]
fn applied_migrations_are_never_edited() {
    let pinned: BTreeMap<String, String> = std::fs::read_to_string(Path::new(ROOT).join("CHECKSUMS"))
        .unwrap()
        .lines()
        .map(|l| {
            let (sum, name) = l.split_once("  ").unwrap();
            (name.to_owned(), sum.to_owned())
        })
        .collect();
    let files = files();
    for (name, bytes) in &files {
        let sum = hex::encode(Sha256::digest(bytes));
        match pinned.get(name) {
            Some(expected) => assert_eq!(&sum, expected, "{name} was edited: add a new migration instead"),
            None => panic!("{name} is not in migrations/CHECKSUMS: add `{sum}  {name}` once it is final"),
        }
    }
    for name in pinned.keys() {
        assert!(files.contains_key(name), "{name} was deleted");
    }
}

#[test]
fn migrations_are_numbered_contiguously_and_only_add() {
    for plane in PLANES {
        let mut names: Vec<String> = files().into_keys().filter(|n| n.starts_with(&format!("{plane}/"))).collect();
        names.sort();
        let mut next = 1;
        for name in &names {
            while RESERVED.contains(&format!("{plane}/{next:04}").as_str()) {
                next += 1;
            }
            let file = name.split('/').nth(1).unwrap();
            let (number, rest) = file.split_once('_').unwrap();
            assert_eq!(number, format!("{next:04}"), "{name}: numbers are contiguous");
            next += 1;
            assert!(rest.ends_with(".sql") && rest.len() > 4, "{name}");
        }
        for name in names.iter().skip(1) {
            let text = String::from_utf8(files()[name].clone()).unwrap();
            // Comments may explain what is not done.
            let mut code: String = text
                .lines()
                .map(|l| l.split("--").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n")
                .to_uppercase();
            for (file, statement) in RETIRED.iter().filter(|(file, _)| file == name) {
                assert!(code.contains(statement), "{file}: `{statement}` expected");
                code = code.replacen(statement, "", 1);
            }
            for forbidden in FORBIDDEN {
                assert!(!code.contains(forbidden), "{name}: `{}` is not additive", forbidden.trim());
            }
        }
    }
}

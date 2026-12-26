//! Lists the content features (`src/client/features/*.rs`, see its
//! `mod.rs`) and generates the reaction emoji allow-list (`model::Emoji`)
//! from the Unicode emoji test data: every fully-qualified RGI emoji of
//! `data/emoji-test.txt` (Unicode 18.0.0,
//! https://www.unicode.org/Public/18.0.0/emoji/emoji-test.txt, SHA-256
//! 8f3735cda1f92a779d78af67cf86066bb1f07143dc22f2ac29394d9bc57ab21a).

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;

const SOURCE: &str = "data/emoji-test.txt";
/// Fully-qualified sequences listed by that file (its own count, minus
/// the components).
const FULLY_QUALIFIED: usize = 3_963;

const FEATURES_DIR: &str = "src/client/features";

/// `mod` declarations of the feature files, `MODULES` (their names,
/// sorted) and `FEATURES` (their handlers, in that order).
fn features(out_dir: &Path) -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed={FEATURES_DIR}");
    let root = std::env::var("CARGO_MANIFEST_DIR")?;
    let mut names = Vec::new();
    for entry in std::fs::read_dir(FEATURES_DIR)? {
        let name = entry?.file_name().into_string().map_err(|_| "feature file name is not UTF-8")?;
        let Some(stem) = name.strip_suffix(".rs") else { continue };
        if stem == "mod" {
            continue;
        }
        if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(format!("feature file {name}: name must be a lowercase Rust identifier").into());
        }
        names.push(stem.to_owned());
    }
    names.sort_unstable();
    let mut out = String::new();
    for n in &names {
        writeln!(out, "#[path = {:?}]\nmod {n};", format!("{root}/{FEATURES_DIR}/{n}.rs"))?;
    }
    writeln!(out, "#[cfg(test)]\npub(crate) const MODULES: &[&str] = &[{}];", names.iter().map(|n| format!("{n:?}")).collect::<Vec<_>>().join(", "))?;
    writeln!(
        out,
        "pub(crate) static FEATURES: &[&dyn ContentHandler] = &[{}];",
        names.iter().map(|n| format!("&{n}::FEATURE")).collect::<Vec<_>>().join(", ")
    )?;
    std::fs::write(out_dir.join("features.rs"), out)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let out_dir = std::env::var("OUT_DIR")?;
    features(Path::new(&out_dir))?;
    println!("cargo::rerun-if-changed={SOURCE}");
    let text = std::fs::read_to_string(SOURCE)?;
    if !text.lines().any(|l| l == "# Version: 18.0") {
        return Err("emoji test data of Unicode 18.0 expected".into());
    }
    let mut emoji = Vec::new();
    for line in text.lines() {
        let Some((fields, _name)) = line.split_once('#') else { continue };
        let Some((points, status)) = fields.split_once(';') else { continue };
        if status.trim() != "fully-qualified" {
            continue;
        }
        let mut sequence = String::new();
        for point in points.split_whitespace() {
            let c = char::from_u32(u32::from_str_radix(point, 16)?).ok_or("not a scalar value")?;
            sequence.push(c);
        }
        emoji.push(sequence);
    }
    emoji.sort_unstable();
    emoji.dedup();
    if emoji.len() != FULLY_QUALIFIED {
        return Err(format!("{} fully-qualified emoji, {FULLY_QUALIFIED} expected", emoji.len()).into());
    }
    let mut out = String::from("/// Fully-qualified RGI emoji, sorted by bytes.\npub(super) const EMOJI: &[&str] = &[\n");
    for e in &emoji {
        writeln!(out, "    {e:?},")?;
    }
    out.push_str("];\n");
    std::fs::write(Path::new(&out_dir).join("emoji_table.rs"), out)?;
    Ok(())
}

//! Prints a new cross-target fixture (`data/fixture.json`) on stdout.
//!
//! Run only on purpose (a contract change of a format below): the
//! committed fixture is what every target is checked against.
//!   cargo run -p qxp-vectors --bin qxp-vectors-gen > crates/qxp-vectors/data/fixture.json
//! draws every randomized input again;
//!   cargo run -p qxp-vectors --bin qxp-vectors-gen -- --redraw backup [--redraw mls ...]
//! keeps the committed inputs and draws only the named groups
//! (`fixture::INPUT_GROUPS`), so that unchanged formats keep their bytes;
//!   cargo run -p qxp-vectors --bin qxp-vectors-gen -- --keep
//! keeps every committed input and recomputes the outputs only (new wire
//! vectors, for instance).

use std::io::Write as _;
use std::process::ExitCode;

use qxp_vectors::fixture;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut redraw = Vec::new();
    let mut keep = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--keep" => keep = true,
            "--redraw" if let Some(group) = it.next() => redraw.push(group.as_str()),
            _ => {
                eprintln!("usage: qxp-vectors-gen [--keep] [--redraw <group>]...");
                return ExitCode::from(2);
            }
        }
    }
    let kept = if redraw.is_empty() && !keep {
        None
    } else {
        match fixture::inputs_of(fixture::COMMITTED) {
            Some(inputs) => Some(inputs),
            None => {
                eprintln!("committed fixture has no readable inputs");
                return ExitCode::FAILURE;
            }
        }
    };
    match fixture::generate(kept.as_ref(), &redraw) {
        Ok(text) => {
            if std::io::stdout().write_all(text.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("fixture generation failed: {err}");
            ExitCode::FAILURE
        }
    }
}

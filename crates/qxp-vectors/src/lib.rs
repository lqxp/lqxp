//! Known-answer and cross-target vectors.
//!
//! - [`acvp`]: NIST ACVP vectors for ML-KEM-768, ML-DSA-44/65 and
//!   SLH-DSA-SHA2-128s against the crates qxp-core and OpenMLS call.
//! - [`fixture`]: deterministic outputs of the qxp-core facade and the wire
//!   codec, committed once in `data/fixture.json`; every target (native,
//!   native with portable backends, WebAssembly in Node, Chromium and
//!   Firefox) must reproduce them byte for byte.
//!
//! The same code runs everywhere: the data is compiled in and
//! [`run_all`] returns a report that native tests assert on and that the
//! WebAssembly harnesses (`scripts/vectors-*.mjs`) read as JSON.

pub mod acvp;
pub mod fixture;

use serde_json::{json, Value};

/// Outcome of one suite.
#[derive(Debug, Clone)]
pub struct Suite {
    pub name: String,
    pub passed: usize,
    pub failures: Vec<String>,
}

impl Suite {
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            passed: 0,
            failures: Vec::new(),
        }
    }

    pub fn record(&mut self, id: &str, outcome: Result<(), String>) {
        match outcome {
            Ok(()) => self.passed += 1,
            Err(e) => self.failures.push(format!("{id}: {e}")),
        }
    }

    pub fn fail(&mut self, message: String) {
        self.failures.push(message);
    }

    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({ "name": self.name, "passed": self.passed, "failures": self.failures })
    }
}

/// Every suite: the ACVP files, then the cross-target fixture.
#[must_use]
pub fn run_all() -> Vec<Suite> {
    let mut suites = acvp::run_all();
    suites.push(fixture::check(fixture::COMMITTED));
    suites
}

/// Report of [`run_all`] as JSON text (for the WebAssembly harnesses).
#[must_use]
pub fn report_json(suites: &[Suite]) -> String {
    let target = if cfg!(target_arch = "wasm32") { "wasm32" } else { std::env::consts::ARCH };
    json!({ "target": target, "suites": suites.iter().map(Suite::to_json).collect::<Vec<_>>() }).to_string()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use wasm_bindgen::prelude::wasm_bindgen;

    /// Runs every suite and returns the JSON report.
    #[wasm_bindgen(js_name = runAll)]
    #[must_use]
    pub fn run_all() -> String {
        super::report_json(&super::run_all())
    }
}

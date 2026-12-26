#![no_main]
//! Signed client configuration (`"QXCF"` version 1: header, JSON, SLH-DSA
//! signature), served by the operator and refused unless every byte is
//! signed by the log key its JSON names.
mod offline;

use libfuzzer_sys::fuzz_target;
use qxp_core::client::Client;
use qxp_core::signedconfig::{self, ConfigFault};

fuzz_target!(|data: &[u8]| {
    match signedconfig::verify(data) {
        Ok(checked) => {
            assert_eq!(checked.digest, signedconfig::digest(data));
            assert!(data.windows(checked.json.len()).any(|w| w == checked.json.as_slice()));
            let _ = checked.check(None, 0);
        }
        Err(fault) => assert_eq!(fault, ConfigFault::Invalid),
    }
    let _ = Client::from_signed_config(data, Box::new(offline::Offline), None);
});

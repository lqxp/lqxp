#![no_main]
//! OPAQUE messages (RFC 9807, TripleDhKem suite) as each side deserialises
//! them: the server reads the registration request and upload, KE1, a
//! stored password file and KE3; the client reads the registration
//! response and KE2. A forged KE3 never completes a login. The login name
//! goes through `canonical_login`, whose accepted results must be fixed
//! points.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use opaque_ke::{CredentialResponse, RegistrationResponse};
use qxp_core::opaque::{self, ServerKeys, Suite};

struct Fixture {
    server: ServerKeys,
    file: Vec<u8>,
    ke1: Vec<u8>,
}

const LOGIN: &str = "fuzz_login";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let server = ServerKeys::generate();
        let (request, state) = opaque::client_register_start(b"password").unwrap();
        let response = server.register_start(&request, LOGIN.as_bytes()).unwrap();
        let (upload, _) = opaque::client_register_finish(state, b"password", LOGIN, &response).unwrap();
        let file = ServerKeys::register_finish(&upload).unwrap();
        let (ke1, _) = opaque::client_login_start(b"password").unwrap();
        Fixture { server, file, ke1 }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let f = fixture();
    match mode % 8 {
        0 => {
            if let Ok(keys) = ServerKeys::from_bytes(rest) {
                let _ = keys.to_bytes();
            }
        }
        1 => {
            let _ = f.server.register_start(rest, LOGIN.as_bytes());
        }
        2 => {
            if let Ok(file) = ServerKeys::register_finish(rest) {
                let _ = f.server.login_start(Some(&file), &f.ke1, LOGIN.as_bytes(), LOGIN);
            }
        }
        3 => {
            let _ = f.server.login_start(None, rest, LOGIN.as_bytes(), LOGIN);
            let _ = f.server.login_start(Some(&f.file), rest, LOGIN.as_bytes(), LOGIN);
        }
        4 => {
            let _ = f.server.login_start(Some(rest), &f.ke1, LOGIN.as_bytes(), LOGIN);
        }
        5 => {
            let (_, state) = f.server.login_start(Some(&f.file), &f.ke1, LOGIN.as_bytes(), LOGIN).unwrap();
            assert!(state.finish(rest).is_err(), "forged KE3 accepted");
        }
        6 => {
            let _ = RegistrationResponse::<Suite>::deserialize(rest);
            let _ = CredentialResponse::<Suite>::deserialize(rest);
        }
        _ => {
            // The Guichet only registers canonical forms without spaces or
            // control characters (`valid_login`); those must be fixed points,
            // since clients keep the canonical form and log in with it again.
            if let Ok(name) = std::str::from_utf8(rest) {
                let canonical = opaque::canonical_login(name);
                if !canonical.is_empty() && canonical.chars().all(|c| !c.is_control() && !c.is_whitespace()) {
                    assert_eq!(opaque::canonical_login(&canonical), canonical, "canonical login is not a fixed point");
                }
            }
        }
    }
});

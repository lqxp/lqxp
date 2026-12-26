#![no_main]
//! Operator database backup files read by `qxp db-restore`. The public key
//! sits on the server, so anyone who reads it can write a well-formed file:
//! a file is refused or opened without panic, and a dump sealed with any
//! header opens back to the same schema, day and bytes.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::sig::MlDsa65Key;
use qxp_planes::db::Schema;
use qxp_planes::dbbackup;
use zeroize::Zeroizing;

fn keys() -> &'static (MlDsa65Key, Zeroizing<String>, String) {
    static KEYS: OnceLock<(MlDsa65Key, Zeroizing<String>, String)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let signing = MlDsa65Key::generate().unwrap();
        let (secret, public) = dbbackup::generate(&signing);
        (signing, secret, public)
    })
}

fuzz_target!(|data: &[u8]| {
    let (signing, secret, public) = keys();
    assert!(dbbackup::open(secret, data).is_err(), "unsealed file opened");
    let Some((&pick, plain)) = data.split_first() else {
        return;
    };
    let schema = Schema::ALL[usize::from(pick) % 3];
    let day = u32::from(pick) * 101;
    let file = dbbackup::seal(public, signing, schema, day, plain).unwrap();
    let (name, opened_day, opened) = dbbackup::open(secret, &file).unwrap();
    assert_eq!((name.as_str(), opened_day, opened.as_slice()), (schema.name(), day, plain));
    // Cut anywhere, the file no longer opens.
    let cut = usize::from(pick) * file.len() / 256;
    assert!(dbbackup::open(secret, &file[..cut]).is_err());
});

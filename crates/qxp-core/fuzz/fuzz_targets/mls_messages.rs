#![no_main]
//! MLS bytes a peer controls: KeyPackages from the directory, Welcomes,
//! and the group messages of a 1:1 group (application messages and the
//! commits fetched by reference). The first byte picks the input and
//! whether the rest is taken as is or as `(offset u16, xor u8)` edits of a
//! real one, so the fuzzer reaches the checks behind the TLS decoding.
//! Nothing panics; an edited KeyPackage, Welcome or message is refused
//! unless the edits cancel out, and a refused message leaves the epoch.
use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use qxp_core::mls::{validate_key_package, CheckedWelcome, Device, Group, Incoming, Members, Provider};

struct Pair {
    bob: Provider,
    bob_group: Group,
    key_package: Vec<u8>,
    welcome: Vec<u8>,
    application: Vec<u8>,
    commit: Vec<u8>,
}

fn pair() -> Pair {
    let alice = Provider::default();
    let a = Device::create(&alice, 20_000).unwrap();
    let bob = Provider::default();
    let b = Device::create(&bob, 20_000).unwrap();
    let (kp, _) = validate_key_package(&alice, &b.key_package(&bob).unwrap()).unwrap();
    let mut alice_group = Group::create(&alice, &a).unwrap();
    let (_, welcome) = alice_group.add(&alice, &a, kp).unwrap();
    alice_group.merge_pending(&alice).unwrap();
    let bob_group = CheckedWelcome::new(&bob, &welcome, 20_000).unwrap().join(&bob).unwrap();
    // A second invitation Bob has not used: its Welcome still opens.
    let key_package = b.key_package(&bob).unwrap();
    let (kp, _) = validate_key_package(&alice, &key_package).unwrap();
    let mut other = Group::create(&alice, &a).unwrap();
    let (_, welcome) = other.add(&alice, &a, kp).unwrap();
    let application = alice_group.encrypt(&alice, &a, b"qxp fuzz").unwrap();
    let commit = alice_group.self_update(&alice, &a).unwrap();
    Pair { bob, bob_group, key_package, welcome, application, commit }
}

thread_local! {
    static PAIR: RefCell<Option<Pair>> = const { RefCell::new(None) };
}

fn edited(real: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = real.to_vec();
    for e in edits.chunks_exact(3) {
        let at = usize::from(u16::from_be_bytes([e[0], e[1]])) % out.len();
        out[at] ^= e[2];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    PAIR.with_borrow_mut(|slot| {
        let p = slot.get_or_insert_with(pair);
        let real = match mode % 4 {
            0 => &p.key_package,
            1 => &p.welcome,
            2 => &p.application,
            _ => &p.commit,
        };
        let input = if mode & 4 == 0 { rest.to_vec() } else { edited(real, rest) };
        let genuine = input == *real;
        if genuine && mode % 4 == 3 {
            // Merging the real commit would move the group to a new epoch.
            return;
        }
        match mode % 4 {
            0 => {
                let accepted = validate_key_package(&p.bob, &input).is_ok();
                assert!(!accepted || genuine || mode & 4 == 0, "edited KeyPackage accepted");
            }
            1 => {
                let accepted = CheckedWelcome::new(&p.bob, &input, 20_000).is_ok();
                assert!(!accepted || genuine || mode & 4 == 0, "edited Welcome accepted");
            }
            _ => {
                let epoch = p.bob_group.epoch();
                match p.bob_group.process(&p.bob, &input, Members::Certified) {
                    Ok(Incoming::CommitMerged { .. }) => panic!("edited or forged commit merged"),
                    Ok(_) => assert!(genuine || mode & 4 == 0, "edited message accepted"),
                    Err(_) => assert_eq!(p.bob_group.epoch(), epoch, "refused message changed the epoch"),
                }
            }
        }
    });
});

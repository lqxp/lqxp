#![no_main]
//! A group policy extension as a hostile member can put it in a group
//! context: refused whole or decoded, never a panic. What decodes is the
//! canonical encoding, with exactly one owner in a classic group or a
//! community, and a pin and no role entry in a Kêr room.
use libfuzzer_sys::fuzz_target;
use qxp_core::group::policy::{Policy, MAX_POLICY_LEN};
use qxp_core::model::{GroupKind, GroupRole};

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = Policy::decode(data) {
        assert_eq!(policy.encode().as_slice(), data);
        assert!(data.len() <= MAX_POLICY_LEN);
        let owners = policy.roles().iter().filter(|r| r.role == GroupRole::Owner).count();
        if policy.kind == GroupKind::KerRoom {
            assert!(policy.ker.is_some() && policy.roles().is_empty());
        } else {
            assert!(policy.ker.is_none());
            assert_eq!(owners, 1);
        }
    }
});

#![no_main]
//! The Poste's append check against any entry, raw or a moderator post
//! built from the input and possibly modified by one byte. Invariants: no
//! panic; an accepted entry is accepted once only, cut into at most
//! `MAX_PARTS` leaves that each fit an `ITEM` envelope; a modified post,
//! a post outside the certificate days or not dated within a day of the
//! Poste's day is never accepted.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::channel::{
    envelope_of_leaf, leaf_of_envelope, split_into_leaves, ChannelLog, ChannelText, DisplayName, EntryBody,
    Genesis, ModeratorCert, ModeratorId, Post, SignedEntry, MAX_PARTS,
};
use qxp_core::sig::{IdentityKey, MlDsa44Key};

const FIRST_DAY: u32 = 100;
const LAST_DAY: u32 = 200;

fn alice() -> MlDsa44Key {
    MlDsa44Key::from_seed(&[0xA1; 32])
}

/// Genesis and Alice's certificate (days 100 to 200), signed once.
fn base() -> &'static ChannelLog {
    static LOG: OnceLock<ChannelLog> = OnceLock::new();
    LOG.get_or_init(|| {
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let root = IdentityKey::from_bytes(&sk.to_bytes()).unwrap();
        let genesis = EntryBody::Genesis(Genesis {
            created_day: FIRST_DAY,
            name: DisplayName::new("fuzz".into()).unwrap(),
            description: ChannelText::new("fuzz".into()).unwrap(),
            listed: false,
        });
        let cert = EntryBody::ModeratorCert(Box::new(ModeratorCert {
            public: alice().public(),
            serial: 1,
            not_before_day: FIRST_DAY,
            not_after_day: LAST_DAY,
            display_name: DisplayName::new("Alice".into()).unwrap(),
        }));
        let mut leaves = Vec::new();
        for body in [genesis, cert] {
            leaves.extend(split_into_leaves(&SignedEntry::sign_root(body, &root).unwrap().encode()).unwrap());
        }
        ChannelLog::replay(root.public(), leaves.iter().map(Vec::as_slice)).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&[mode, today, seq, day, at, flip], rest)) = data.split_first_chunk::<6>() else {
        return;
    };
    let today = 90 + u32::from(today);
    let mut log = base().clone();
    let (entry, modified, post_day, post_seq) = if mode & 1 == 0 {
        (rest.to_vec(), false, None, None)
    } else {
        let Ok(text) = ChannelText::new(String::from_utf8_lossy(rest).into_owned()) else {
            return;
        };
        let day = 90 + u32::from(day);
        let post = Post { moderator: ModeratorId(alice().key_id()), seq: u64::from(seq), day, reply_to: None, text };
        let channel = log.channel();
        let mut bytes = SignedEntry::sign_moderator(EntryBody::Post(post), &channel, &alice()).unwrap().encode();
        let i = usize::from(at) * bytes.len() / 256;
        bytes[i] ^= flip;
        (bytes, flip != 0, Some(day), Some(u64::from(seq)))
    };
    let Ok(accepted) = log.check(&entry, today) else {
        return;
    };
    assert!(!modified, "modified post accepted");
    if let Some(day) = post_day {
        assert!(day.abs_diff(today) <= 1 && (FIRST_DAY..=LAST_DAY).contains(&day) && (FIRST_DAY..=LAST_DAY).contains(&today));
        assert_eq!(post_seq, Some(1));
    }
    assert!(!accepted.leaves.is_empty() && accepted.leaves.len() <= usize::from(MAX_PARTS));
    for leaf in &accepted.leaves {
        let envelope = envelope_of_leaf(leaf).unwrap();
        assert_eq!(leaf_of_envelope(&envelope).unwrap(), &leaf[..]);
    }
    let size = log.size();
    let count = accepted.leaves.len() as u64;
    log.commit(accepted).unwrap();
    assert_eq!(log.size(), size + count);
    assert!(log.check(&entry, today).is_err(), "entry accepted twice");
});

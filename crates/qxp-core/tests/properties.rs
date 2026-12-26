//! Round trips and canonical encodings of the sealed and stored formats
//! that have no structured strategy elsewhere: app vault records, feed
//! envelopes, objects, typing signals, signed checkpoints, pairing QR codes
//! and identifier text. The fuzz targets of the same names cover hostile
//! bytes; these cover every value a sender can produce.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use qxp_core::appvault::{decode_envelope, encode_envelope, EnvelopeField, StateContents, Vault};
use qxp_core::checkpoint::{CheckpointSigner, SignedCheckpoint};
use qxp_core::envelope::{open_envelope, open_object, seal_envelope, seal_object, ENVELOPE_PAYLOAD_MAX, OBJECT_PAYLOAD_MAX};
use qxp_core::household::pairing::Invitation;
use qxp_core::model::ConversationId;
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use qxp_core::signal;
use qxp_wire::body::{object_class_for, object_class_len};
use zeroize::Zeroizing;

fn fields(reserved: bool) -> impl Strategy<Value = Vec<EnvelopeField>> {
    let low = if reserved { 1u16 } else { 4 };
    proptest::collection::btree_map(low..=u16::MAX, proptest::collection::vec(any::<u8>(), 0..64), 0..6)
        .prop_map(|m| m.into_iter().map(|(tag, value)| EnvelopeField { tag, value }).collect::<Vec<_>>())
        .prop_shuffle()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn vault_envelopes_round_trip_in_field_order(fields in fields(true)) {
        let bytes = encode_envelope(&fields).unwrap();
        prop_assert_eq!(decode_envelope(&bytes).unwrap(), fields);
    }

    #[test]
    fn vault_envelopes_refuse_tag_zero_and_repeats(mut fields in fields(true), at in any::<prop::sample::Index>(), zero in any::<bool>()) {
        prop_assume!(!fields.is_empty());
        let i = at.index(fields.len());
        let mut bad = fields[i].clone();
        if zero {
            bad.tag = 0;
        }
        fields.push(bad);
        prop_assert!(encode_envelope(&fields).is_err());
        let mut raw = vec![1u8];
        for f in &fields {
            raw.extend_from_slice(&f.tag.to_le_bytes());
            raw.extend_from_slice(&u32::try_from(f.value.len()).unwrap().to_le_bytes());
            raw.extend_from_slice(&f.value);
        }
        prop_assert!(decode_envelope(&raw).is_err());
    }

    #[test]
    fn vault_state_and_pages_round_trip(
        core_state in proptest::collection::vec(any::<u8>(), 0..512),
        saved_at_ms in any::<Option<u64>>(),
        label in proptest::option::of(".{0,40}"),
        extra in fields(false),
        index in any::<u32>(),
    ) {
        let vault = Vault::from_parts([3; 16], Zeroizing::new([4; 32]));
        let state = StateContents { core_state: Zeroizing::new(core_state.clone()), saved_at_ms, label, extra };
        prop_assert_eq!(vault.open_state(&vault.seal_state(&state).unwrap()).unwrap(), state);
        let conversation = ConversationId::from_bytes([5; 16]);
        let page = vault.seal_page(conversation, index, &core_state).unwrap();
        prop_assert_eq!(vault.open_page(conversation, index, &page).unwrap().to_vec(), core_state);
        prop_assert!(vault.open_page(conversation, index.wrapping_add(1), &page).is_err());
    }

    #[test]
    fn envelopes_round_trip_up_to_the_payload_bound(key in any::<[u8; 32]>(), label in any::<[u8; 32]>(), len in 0..=ENVELOPE_PAYLOAD_MAX + 8, fill in any::<u8>()) {
        let payload = vec![fill; len];
        match seal_envelope(&key, &label, &payload) {
            Ok(sealed) => {
                prop_assert_eq!(sealed.len(), 4096);
                prop_assert_eq!(open_envelope(&key, &label, &sealed).unwrap(), payload);
                let mut other = label;
                other[0] ^= 1;
                prop_assert!(open_envelope(&key, &other, &sealed).is_err());
            }
            Err(_) => prop_assert!(len > ENVELOPE_PAYLOAD_MAX),
        }
    }

    #[test]
    fn objects_take_the_smallest_class_and_round_trip(len in 0..=OBJECT_PAYLOAD_MAX + 8, fill in any::<u8>()) {
        let data = vec![fill; len];
        match seal_object(&data) {
            Ok(sealed) => {
                let class = sealed.reference.class;
                prop_assert_eq!(Some(class), object_class_for(len + 4 + 16));
                prop_assert_eq!(Some(sealed.content.len()), object_class_len(class));
                prop_assert_eq!(open_object(&sealed.reference, class, &sealed.content).unwrap(), data);
            }
            Err(_) => prop_assert!(len > OBJECT_PAYLOAD_MAX),
        }
    }

    #[test]
    fn typing_signals_keep_their_send_time(key in any::<[u8; 32]>(), label in any::<[u8; 32]>(), now_ms in any::<u64>()) {
        let sealed = signal::seal(&key, &label, signal::SignalKind::Typing(qxp_core::translog::KtRole::Accepter), now_ms).unwrap();
        let window = signal::window_of(now_ms);
        let opened = signal::open(&key, &label, window, &sealed).unwrap();
        prop_assert_eq!(opened.window, window);
        prop_assert_eq!(u64::from(opened.at), now_ms % signal::WINDOW_MS);
    }

    #[test]
    fn conversation_ids_have_one_text_form(bytes in any::<[u8; 16]>(), text in "[A-Za-z0-9_-]{22}") {
        let id = ConversationId::from_bytes(bytes);
        prop_assert_eq!(ConversationId::from_text(&id.to_text()).unwrap(), id);
        if let Ok(parsed) = ConversationId::from_text(&text) {
            prop_assert_eq!(parsed.to_text(), text);
        }
    }

    #[test]
    fn pairing_qr_codes_read_back_byte_for_byte(side in 0u8..4, rest in any::<[u8; 64]>()) {
        let qr = [&b"qxp:pair:v1"[..], &[side], &rest].concat();
        match Invitation::from_qr(&qr) {
            Ok(invitation) => prop_assert_eq!(invitation.to_qr().unwrap().to_vec(), qr),
            Err(_) => prop_assert!(!(1..=2).contains(&side)),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn signed_checkpoints_encode_and_verify_back(
        feed_id in any::<u32>(),
        epoch in any::<u64>(),
        first_seq in any::<u64>(),
        tree_size in any::<u64>(),
        root in any::<[u8; 32]>(),
        time_ms in any::<u64>(),
    ) {
        let key = MlDsa65Key::from_seed(&[6; 32]);
        let public = MlDsa65Public::from_bytes(&key.public()).unwrap();
        let cp = CheckpointSigner::new(key).sign(feed_id, epoch, first_seq, tree_size, root, time_ms).unwrap();
        let bytes = cp.encode().unwrap();
        match SignedCheckpoint::verify(&bytes, &public) {
            Ok(back) => prop_assert_eq!(back, cp),
            Err(_) => prop_assert!(first_seq.checked_add(tree_size).is_none()),
        }
    }
}

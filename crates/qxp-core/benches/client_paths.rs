//! Client work done per received message and per feed frame.
//!
//!   cargo bench -p qxp-core --features bench --bench client_paths
//!
//! `receive/<peers>`: MLS work of one received message in a conversation
//! with that many peer devices (group load, decryption, group kept).
//! `store_message`: one message stored and its
//! page exported. `export_state`: the state blob of a client with 8
//! conversations; `export_state_128`: with one conversation of 128 peer
//! devices. `receive_uncached/128`: `receive/128` with the group decoded
//! every time. `checkpoint_verify`: one ML-DSA-65 checkpoint check.
//! `group_send_reseal`: what the deposit queue adds to a group send, the
//! envelope opened and the MLS message sealed under a fresh label.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use qxp_core::client::bench;
use qxp_core::model::ConversationId;

fn receive(c: &mut Criterion) {
    let mut group = c.benchmark_group("receive");
    group.sample_size(20);
    for peers in [1usize, 32, 128] {
        let mut client = bench::client().unwrap();
        let mut conversation = client.bench_conversation(peers).unwrap();
        let group_id = conversation.group_id.clone();
        group.bench_function(peers.to_string(), |b| {
            b.iter_batched(|| conversation.peer_message().unwrap(), |mls| client.bench_receive(&group_id, &mls).unwrap(), BatchSize::SmallInput);
        });
    }
    group.finish();
}

fn receive_uncached(c: &mut Criterion) {
    let mut group = c.benchmark_group("receive_uncached");
    group.sample_size(20);
    let mut client = bench::client().unwrap();
    let mut conversation = client.bench_conversation(128).unwrap();
    let group_id = conversation.group_id.clone();
    client.bench_group_cache(0);
    group.bench_function("128", |b| {
        b.iter_batched(|| conversation.peer_message().unwrap(), |mls| client.bench_receive(&group_id, &mls).unwrap(), BatchSize::SmallInput);
    });
    group.finish();
}

fn export_large(c: &mut Criterion) {
    let mut client = bench::client().unwrap();
    client.bench_conversation(128).unwrap();
    println!("state blob, one conversation of 128 peers: {} bytes", client.export_state().unwrap().len());
    let mut group = c.benchmark_group("export_state_128");
    group.sample_size(20);
    group.bench_function("export", |b| b.iter(|| client.export_state().unwrap().len()));
    group.finish();
}

fn export(c: &mut Criterion) {
    let mut client = bench::client().unwrap();
    for _ in 0..8 {
        client.bench_conversation(2).unwrap();
    }
    println!("state blob, 8 conversations: {} bytes", client.export_state().unwrap().len());
    c.bench_function("export_state", |b| b.iter(|| client.export_state().unwrap().len()));
}

fn store(c: &mut Criterion) {
    let mut client = bench::client().unwrap();
    let conversation = ConversationId::from_bytes([1; 16]);
    let mut n = 0u64;
    c.bench_function("store_message", |b| {
        b.iter(|| {
            n += 1;
            client.bench_store_message(conversation, n).unwrap()
        });
    });
}

fn checkpoint(c: &mut Criterion) {
    let (body, key) = bench::checkpoint().unwrap();
    c.bench_function("checkpoint_verify", |b| {
        b.iter_batched(
            || body.clone(),
            |body| qxp_core::checkpoint::SignedCheckpoint::verify(&body, &key).unwrap(),
            BatchSize::SmallInput,
        );
    });
}

fn group_send_reseal(c: &mut Criterion) {
    use qxp_core::envelope::{open_envelope, seal_envelope};
    use qxp_core::label::{Class, EpochKeys};
    let keys = EpochKeys::from_secrets(1, Class::Small, [1; 32], [2; 32], [3; 32]);
    let mls = vec![7u8; qxp_core::envelope::ENVELOPE_PAYLOAD_MAX];
    let label = keys.make_label(42, 14).unwrap();
    let envelope = seal_envelope(&keys.envelope_key(&label).unwrap(), &label, &mls).unwrap();
    c.bench_function("group_send_reseal", |b| {
        b.iter(|| {
            let payload = open_envelope(&keys.envelope_key(&label).unwrap(), &label, &envelope).unwrap();
            let fresh = keys.make_label(42, 14).unwrap();
            seal_envelope(&keys.envelope_key(&fresh).unwrap(), &fresh, &payload).unwrap().len()
        });
    });
}

criterion_group!(benches, receive, receive_uncached, export_large, export, store, checkpoint, group_send_reseal);
criterion_main!(benches);

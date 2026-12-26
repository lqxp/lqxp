# Test data

- `privacypass_public_go.json`: RFC 9578 publicly verifiable token (type
  0x0002) vectors produced by the Go reference implementation, copied from
  the `privacypass` crate (MIT License, Copyright (c) 2022 raphaelrobert),
  `tests/kat_vectors/public_go.json`. Used as an interoperability check of
  the RFC 9577/9578 framing in `src/tokens.rs`.
- Every format has one version: the fixtures below that came
  from older versions were read by their old decoders and written again
  by the current encoder, then labelled version 1, before those decoders
  were deleted; their MLS storage values, JSON in those versions, were
  rewritten as tagged CBOR. Their history is in git.
- `v1/alice-damaged.state`: `v1/alice.state` with the stored MLS epoch
  secrets replaced by a CBOR null; refused as corrupted.
- `p2/`: client state blobs of real clients on the real planes (written
  by `crates/qxp-planes/tests/p2_fixtures.rs`, then re-encoded), the
  message store `alice.messages`, application messages (`app-*.bin`), message stores of single features
  (`replies`, `edits-reactions`, `expiry`, `attachments`, `tombstone`),
  attachment manifests, chunks and transfer records, written by
  `tests/formats.rs` (`new_format_fixture`, with `QXP_WRITE_P2_FIXTURES`
  set), never overwritten. `alice-settings.state`, `alice-receipts.state`,
  `alice-notify.state` and `alice-profile.state` are `alice.state` with
  settings, a waiting receipt, notification settings and a profile.
  `alice-key-changed.state` is `alice.state` with its contact marked
  changed, before the state recorded the key last verified.
- `v1/kt-peer-since-v1.json`: the key-transparency record of a 1:1 in the
  client state with `peer_since` absent, 0, 2 and beyond the list, and the
  earlier keys each accepts. Written by hand on 24 Dec 2026, invented keys;
  `client/rejoin.rs` pins its SHA-256.
- `pages/reacted-tombstone.messages`: a page of `p2/alice.messages` whose
  fourth message was deleted, then reacted to, as clients before the page repair
  wrote it; made by `client/page_safety.rs`, also used by the web client.
- `backup/`: account backup chunks of content format 1 (backup version
  7), with the recovery words and identity key listed in `format-1.json`;
  test keys only. `tests/formats.rs` pins the SHA-256 of the chunks.
- `p3/`: version 1 of the public channel formats (genesis, moderator
  certificate, revocation, post, channel checkpoint, witness
  cosignature, reader verifier snapshot, root and moderator key files
  sealed to a passphrase), written by `tests/channel.rs` with
  `QXP_WRITE_CHANNEL_FIXTURES=1` from fixed test keys. The test never
  overwrites a file and pins the SHA-256 of each one.
  `channel-verifier-cut-v1.bin` is a reader snapshot holding the first
  part of a revocation that the last head cut.
- `p5/rfc9605-test-vectors.json`: the RFC 9605 Appendix C vectors in
  JSON (header encoding, AES-CTR-HMAC, SFrame encryption for suites 1 to
  5) as cited by the RFC: sframe-wg/sframe commit 025d568,
  `test-vectors/test-vectors.json` (SHA-256 b8d35efd41749567427cb9ae52d9a7362904154978ff6a5fb20c0258a8ffdec1).
  Every hex value was checked against the RFC text. Used by
  `tests/call.rs` against the `sframe` crate with the backend we ship.
- `bundle/`: chunked MLS object format 1 (`src/bundle/`): `carried-v1.bin`
  is a `Carried` value holding a one-chunk Welcome manifest and
  `chunk-v1.bin` its only chunk, written once by `tests/formats.rs` with
  `QXP_WRITE_BUNDLE_FIXTURES` set. The bundle key in the manifest is test
  data; the content is the constant `BUNDLE_CONTENT` of that test.
- `media/`: images with planted metadata for the metadata removal and
  rendering tests (`tests/media.rs`), written by
  `scripts/gen-media-fixtures.py` with Pillow 12.3.0 (Fedora 44). The
  pictures are gradients drawn by the script, so no third-party content;
  the metadata (GPS position, camera serial number, author, XMP, IPTC, an
  sRGB ICC profile from littlecms, comments, text chunks) is invented.
  `progressive-com-between-scans.jpg` hides a comment between two scans
  of a progressive JPEG. The script never overwrites a file and the test
  pins the SHA-256 of each one.
  `stray_segment_bytes.jpg` is not from the script: the `media_strip` fuzz
  target found it (a JPEG that parses but gives no size).
- `p3/`: group content (`AppMessage` schema 2 with a `PollCreate`, a
  `GroupEvent` mute and a handshake schema 2 bundle pointer), group
  records with their MLS storage, group snapshots, message stores with
  mentions and a poll, and a state with a group, written by
  `tests/formats.rs` with `QXP_WRITE_P3_FIXTURES` set, SHA-256 pinned
  there; never rewritten. `joinreply-v1.bin` was written apart from this
  code, from the layout in `src/group/invite.rs`.
- `p8/bench.state`: state blob (MLS storage values in CBOR,
  `src/mls/cbor.rs`) of a client holding two conversations of one and two
  peer devices, written by the `bench` hooks of `tests/formats.rs`
  (`client_state_of_two_conversations_decodes`); test keys only. The test
  pins its SHA-256.
- `mls-suite-kat.json`: known answers for the crypto provider of the MLS
  suite (`src/mls/crypto.rs`). From Wycheproof (Apache-2.0,
  github.com/C2SP/wycheproof `testvectors_v1` at d17cc89): the first 40
  cases of `hkdf_sha384_test.json`, the first 40 full-tag cases of
  `hmac_sha384_test.json`, 30 valid and 15 invalid cases of
  `chacha20_poly1305_test.json` (96-bit nonce, 256-bit key), and the
  context-free cases 1, 6-20, 64 and 65 of `mldsa_44_verify_test.json`.
  From draft-ietf-hpke-pq (github.com/hpkewg/hpke-pq `test-vectors.json`
  at 6433c8f): the KEM fields of the X-Wing (0x647a) case.
  From the MLS interop vectors (github.com/mlswg/mls-implementations
  `test-vectors/crypto-basics.json` at 2a21eec): the ExpandWithLabel,
  DeriveSecret, DeriveTreeSecret and RefHash cases of cipher suite 7
  (HKDF-SHA384, SHA-384), key `rfc9420_suite7`.
- `ker/state-rules-v1.json`: replay vectors, one or more per rule, of the Kêr state
  log,
  encoded and with expected states written apart from the Rust code; read
  by `ker::tests::state_rules_vectors_replay`.

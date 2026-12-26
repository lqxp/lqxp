#!/usr/bin/env python3
"""Independent generator of the qxp.2 framing vectors.

This is a second, deliberately separate implementation of the framing rules
(written from the specification, not from the Rust code) so that
`tests/vectors.rs` is a differential test. Run: python3 gen_vectors.py > vectors.json
"""
import json

TIERS = [512, 4608, 16384, 61440]
COVER = 0x04


def leb128(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def record(op, flags, rid, body):
    return bytes([op, flags]) + leb128(rid) + leb128(len(body)) + body


def single_cover(r):
    for v in (1, 2, 3):
        l = r - 3 - v
        if l >= 0 and len(leb128(l)) == v:
            return record(COVER, 0, 0, bytes(l))
    return None


def pad(content):
    for tier in TIERS:
        r = tier - len(content)
        if r < 0:
            continue
        if r == 0:
            return content
        c = single_cover(r)
        if c is not None:
            return content + c
        if r >= 8:
            c = single_cover(r - 4)
            if c is not None:
                return content + record(COVER, 0, 0, b"") + c
    raise ValueError("too large")


HELLO = bytes.fromhex("0002" "0002" "0000000000000000" "01")
vectors = []


def ok(name, direction, msg, records):
    vectors.append({"name": name, "direction": direction, "hex": msg.hex(),
                    "ok": True, "records": records})


def err(name, direction, msg, error):
    vectors.append({"name": name, "direction": direction, "hex": msg.hex(),
                    "ok": False, "error": error})


m = pad(record(0x00, 0x01, 1, HELLO))
assert len(m) == 512
ok("hello_alone_512", "c2s", m, [{"op": 0, "flags": 1, "rid": 1, "body_len": 13}])

m = pad(record(0x02, 0, 7, bytes(range(8))) + record(0x03, 0, 7, bytes(8)))
ok("ping_pong", "c2s", m, [{"op": 2, "flags": 0, "rid": 7, "body_len": 8},
                           {"op": 3, "flags": 0, "rid": 7, "body_len": 8}])

# Content of exactly 512 - 132 bytes forces two COVER records.
body = bytes(512 - 132 - 5)
content = record(0x34, 0, 3, body)
assert len(content) == 380, len(content)
m = pad(content)
assert len(m) == 512
ok("two_cover_padding_r132", "c2s", m, [{"op": 0x34, "flags": 0, "rid": 3, "body_len": len(body)}])

# Content leaving 16389 bytes in the 60 KiB tier forces two COVER records.
target = 61440 - 16389
blen = target - (2 + 1 + 3)
content = record(0x35, 0, 1, bytes(blen))
assert len(content) == target
m = pad(content)
assert len(m) == 61440
ok("two_cover_padding_r16389", "s2c", m, [{"op": 0x35, "flags": 0, "rid": 1, "body_len": blen}])

m = pad(record(0x70, 0, 1, b"future") + record(0x02, 0, 1, bytes(8)))
ok("unknown_op_skipped", "c2s", m, [{"op": 2, "flags": 0, "rid": 1, "body_len": 8}])

m = pad(record(0x02, 0, 0xFFFFFFFFFFFFFFFF, bytes(8)))
ok("max_rid", "s2c", m, [{"op": 2, "flags": 0, "rid": 0xFFFFFFFFFFFFFFFF, "body_len": 8}])

dep = bytes(4530)
m = pad(record(0x15, 0, 300, dep))
assert len(m) == 4608
ok("deposit_4608", "c2s", m, [{"op": 0x15, "flags": 0, "rid": 300, "body_len": 4530}])

m = pad(record(0x11, 0, 0, bytes(4136)) + record(0x12, 0, 0, bytes(52)))
assert len(m) == 4608
ok("item_and_seal", "s2c", m, [{"op": 0x11, "flags": 0, "rid": 0, "body_len": 4136},
                               {"op": 0x12, "flags": 0, "rid": 0, "body_len": 52}])

ok("cover_only", "s2c", single_cover(512), [])

# WATCH_SET / WATCH_ADD / WATCH_DEL: count:u16 || (bits:u8 || prefix:u64)[count].
# An entry is canonical when 1 <= bits <= 64 and the prefix has no bit set
# below its first `bits`; entries are distinct. "watch" lists the entries a
# body decodes to, "watch_error" the body error.
WATCH_SET, WATCH_ADD, WATCH_DEL = 0x2A, 0x2B, 0x2C
WATCH_MAX_ENTRIES = 1024


def entry(bits, prefix):
    return bytes([bits]) + prefix.to_bytes(8, "big")


def watch_raw(entries):
    return len(entries).to_bytes(2, "big") + b"".join(entry(b, p) for b, p in entries)


def canonical(bits, prefix):
    return 1 <= bits <= 64 and prefix & ((1 << (64 - bits)) - 1) == 0


def distinct_entries(n):
    # Distinct top 10 bits, every length from 10 to 64.
    out = [(10 + i % 55, i << 54) for i in range(n)]
    assert len(set(out)) == n and all(canonical(b, p) for b, p in out)
    return out


def ok_watch(name, op, flags, rid, entries):
    body = watch_raw(entries)
    m = pad(record(op, flags, rid, body))
    vectors.append({"name": name, "direction": "c2s", "hex": m.hex(), "ok": True,
                    "records": [{"op": op, "flags": flags, "rid": rid, "body_len": len(body),
                                 "watch": [[b, str(p)] for b, p in entries]}]})
    return m


def bad_watch(name, entries, error):
    assert error == "BadField"
    body = watch_raw(entries)
    m = pad(record(WATCH_SET, 0, 4, body))
    vectors.append({"name": name, "direction": "c2s", "hex": m.hex(), "ok": True,
                    "records": [{"op": WATCH_SET, "flags": 0, "rid": 4, "body_len": len(body),
                                 "watch_error": error}]})


m = ok_watch("watch_set_3", WATCH_SET, 0x01, 5, [(64, 1), (1, 1 << 63), (17, 0xABCD8 << 44)])
assert len(m) == 512
m = pad(record(WATCH_ADD, 0, 6, watch_raw([])) + record(WATCH_DEL, 0, 7, watch_raw([(64, 2 ** 64 - 1)])))
vectors.append({"name": "watch_add_empty_and_del", "direction": "c2s", "hex": m.hex(), "ok": True,
                "records": [{"op": WATCH_ADD, "flags": 0, "rid": 6, "body_len": 2, "watch": []},
                            {"op": WATCH_DEL, "flags": 0, "rid": 7, "body_len": 11,
                             "watch": [[64, str(2 ** 64 - 1)]]}]})
full = distinct_entries(WATCH_MAX_ENTRIES)
m = ok_watch("watch_add_max", WATCH_ADD, 0, 8, full)
assert len(m) == 16384
full_body = watch_raw(full)
err("watch_set_too_long", "c2s", pad(record(WATCH_SET, 0, 9, full_body + bytes(1))), "BodyTooLong")
err("watch_from_server", "s2c", pad(record(WATCH_DEL, 0, 0, watch_raw([(64, 0)]))), "WrongDirection")
for name, entries in [("watch_noncanonical_prefix", [(16, 0xFFFF8 << 44)]),
                      ("watch_bits_zero", [(0, 0)]),
                      ("watch_bits_65", [(65, 0)]),
                      ("watch_duplicate", [(64, 7), (8, 0), (64, 7)])]:
    assert not all(canonical(b, p) for b, p in entries) or len(set(entries)) < len(entries)
    bad_watch(name, entries, "BadField")

# Second Poste block 0x60-0x6F: CHANNEL_APPEND (client, entry of 1 to
# 15 360 bytes) and CHANNEL_APPEND_ACK (server, first_index:u64 || leaves:u8).
CHANNEL_APPEND, CHANNEL_APPEND_ACK = 0x60, 0x61
CHANNEL_ENTRY_MAX = 15360
m = pad(record(CHANNEL_APPEND, 0x01, 2, bytes(CHANNEL_ENTRY_MAX)))
assert len(m) == 16384
ok("channel_append_max", "c2s", m, [{"op": CHANNEL_APPEND, "flags": 1, "rid": 2, "body_len": CHANNEL_ENTRY_MAX}])
ack = (7).to_bytes(8, "big") + bytes([1])
m = pad(record(CHANNEL_APPEND_ACK, 0, 2, ack))
assert len(m) == 512
ok("channel_append_ack", "s2c", m, [{"op": CHANNEL_APPEND_ACK, "flags": 0, "rid": 2, "body_len": 9}])
err("channel_append_too_long", "c2s", pad(record(CHANNEL_APPEND, 0, 3, bytes(CHANNEL_ENTRY_MAX + 1))), "BodyTooLong")
err("channel_append_from_server", "s2c", pad(record(CHANNEL_APPEND, 0, 0, bytes(100))), "WrongDirection")
err("channel_append_ack_from_client", "c2s", pad(record(CHANNEL_APPEND_ACK, 0, 4, ack)), "WrongDirection")
err("channel_append_ack_short", "s2c", pad(record(CHANNEL_APPEND_ACK, 0, 2, ack[:8])), "BadBodyLength")

# User-created logs: LOG_APPEND (client, root:32 || token:354 ||
# entry of 1 to 15 360 bytes) and LOG_SUBSCRIBE (client, log:32 ||
# from_seq:u64 || token:354).
LOG_APPEND, LOG_SUBSCRIBE = 0x6B, 0x6C
LOG_APPEND_MAX, LOG_SUBSCRIBE_LEN = 32 + 354 + CHANNEL_ENTRY_MAX, 32 + 8 + 354
m = pad(record(LOG_APPEND, 0x01, 2, bytes(LOG_APPEND_MAX)))
assert len(m) == 16384
ok("log_append_max", "c2s", m, [{"op": LOG_APPEND, "flags": 1, "rid": 2, "body_len": LOG_APPEND_MAX}])
err("log_append_too_long", "c2s", pad(record(LOG_APPEND, 0, 3, bytes(LOG_APPEND_MAX + 1))), "BodyTooLong")
err("log_append_from_server", "s2c", pad(record(LOG_APPEND, 0, 0, bytes(500))), "WrongDirection")
m = pad(record(LOG_SUBSCRIBE, 0x01, 1, bytes(LOG_SUBSCRIBE_LEN)))
assert len(m) == 512
ok("log_subscribe", "c2s", m, [{"op": LOG_SUBSCRIBE, "flags": 1, "rid": 1, "body_len": LOG_SUBSCRIBE_LEN}])
err("log_subscribe_short", "c2s", pad(record(LOG_SUBSCRIBE, 0, 1, bytes(LOG_SUBSCRIBE_LEN - 1))), "BadBodyLength")
err("log_subscribe_from_server", "s2c", pad(record(LOG_SUBSCRIBE, 0, 0, bytes(LOG_SUBSCRIBE_LEN))), "WrongDirection")

# BACKUP_LOG (client): token(354) || ML-DSA-44 key(1312) || version:u64 ||
# blob_sha256(32) || ML-DSA-44 signature(2420); BACKUP_LOG_ACK (server):
# index:u64. Both fixed.
BACKUP_LOG, BACKUP_LOG_ACK = 0x62, 0x63
BACKUP_LOG_LEN = 354 + 1312 + 8 + 32 + 2420
m = pad(record(BACKUP_LOG, 0x01, 5, bytes(BACKUP_LOG_LEN)))
assert len(m) == 4608
ok("backup_log", "c2s", m, [{"op": BACKUP_LOG, "flags": 1, "rid": 5, "body_len": BACKUP_LOG_LEN}])
log_ack = (12345).to_bytes(8, "big")
m = pad(record(BACKUP_LOG_ACK, 0, 5, log_ack))
assert len(m) == 512
ok("backup_log_ack", "s2c", m, [{"op": BACKUP_LOG_ACK, "flags": 0, "rid": 5, "body_len": 8}])
err("backup_log_short", "c2s", pad(record(BACKUP_LOG, 0, 6, bytes(BACKUP_LOG_LEN - 1))), "BadBodyLength")
err("backup_log_from_server", "s2c", pad(record(BACKUP_LOG, 0, 0, bytes(BACKUP_LOG_LEN))), "WrongDirection")
err("backup_log_ack_from_client", "c2s", pad(record(BACKUP_LOG_ACK, 0, 7, log_ack)), "WrongDirection")

# KT_PUT (client): token(354) || label(32) || commitment(32); KT_PUT_ACK
# (server): epoch:u64. Both fixed.
KT_PUT, KT_PUT_ACK = 0x64, 0x65
KT_PUT_LEN = 354 + 32 + 32
m = pad(record(KT_PUT, 0x01, 8, bytes(KT_PUT_LEN)))
assert len(m) == 512
ok("kt_put", "c2s", m, [{"op": KT_PUT, "flags": 1, "rid": 8, "body_len": KT_PUT_LEN}])
m = pad(record(KT_PUT_ACK, 0, 8, log_ack))
ok("kt_put_ack", "s2c", m, [{"op": KT_PUT_ACK, "flags": 0, "rid": 8, "body_len": 8}])
err("kt_put_short", "c2s", pad(record(KT_PUT, 0, 9, bytes(KT_PUT_LEN - 1))), "BadBodyLength")
err("kt_put_from_server", "s2c", pad(record(KT_PUT, 0, 0, bytes(KT_PUT_LEN))), "WrongDirection")
err("kt_put_ack_from_client", "c2s", pad(record(KT_PUT_ACK, 0, 9, log_ack)), "WrongDirection")

# KT_LOOKUP (client): label(32), fixed. KT_PROOF (server): epoch:u64 ||
# map proof (count:u8 || count x 32 || kind:u8 [|| label || value]), at
# most 96 siblings.
KT_LOOKUP, KT_PROOF = 0x1D, 0x66
KT_PROOF_MAX = 8 + 1 + 96 * 32 + 1 + 64
m = pad(record(KT_LOOKUP, 0x01, 10, bytes(32)))
assert len(m) == 512
ok("kt_lookup", "c2s", m, [{"op": KT_LOOKUP, "flags": 1, "rid": 10, "body_len": 32}])
err("kt_lookup_short", "c2s", pad(record(KT_LOOKUP, 0, 10, bytes(31))), "BadBodyLength")
absent = (7).to_bytes(8, "big") + b"\x00\x00"
m = pad(record(KT_PROOF, 0, 10, absent))
assert len(m) == 512
ok("kt_proof_absent", "s2c", m, [{"op": KT_PROOF, "flags": 0, "rid": 10, "body_len": 10}])
m = pad(record(KT_PROOF, 0, 10, bytes(KT_PROOF_MAX)))
assert len(m) == 4608
ok("kt_proof_longest", "s2c", m, [{"op": KT_PROOF, "flags": 0, "rid": 10, "body_len": KT_PROOF_MAX}])
err("kt_proof_too_long", "s2c", pad(record(KT_PROOF, 0, 10, bytes(KT_PROOF_MAX + 1))), "BodyTooLong")
err("kt_proof_from_client", "c2s", pad(record(KT_PROOF, 0, 11, absent)), "WrongDirection")


# SIGNAL (typing): token:354 || label:32 || sealed:33 from the client,
# label || sealed from the server; both in the 512 tier.
SIGNAL = 0x17
SIGNAL_SEALED_LEN = 12 + 5 + 16
SIGNAL_RELAY_LEN = 32 + SIGNAL_SEALED_LEN
SIGNAL_LEN = 354 + SIGNAL_RELAY_LEN
m = pad(record(SIGNAL, 0x01, 0xFFFFFFFFFFFFFFFF, bytes(SIGNAL_LEN)))
assert len(m) == 512
ok("signal_c2s_512", "c2s", m, [{"op": SIGNAL, "flags": 1, "rid": 0xFFFFFFFFFFFFFFFF, "body_len": SIGNAL_LEN}])
m = pad(record(SIGNAL, 0, 0, bytes(SIGNAL_RELAY_LEN)))
assert len(m) == 512
ok("signal_relay_s2c_512", "s2c", m, [{"op": SIGNAL, "flags": 0, "rid": 0, "body_len": SIGNAL_RELAY_LEN}])
# BADGE_ISSUE (client, Guichet): a Protobuf body of at most 16 000 bytes,
# answered with TOKENS.
BADGE_ISSUE = 0x39
m = pad(record(BADGE_ISSUE, 0x01, 6, bytes(1050)))
assert len(m) == 4608
ok("badge_issue", "c2s", m, [{"op": BADGE_ISSUE, "flags": 1, "rid": 6, "body_len": 1050}])
err("badge_issue_too_long", "c2s", pad(record(BADGE_ISSUE, 0, 6, bytes(16001))), "BodyTooLong")
err("badge_issue_from_server", "s2c", pad(record(BADGE_ISSUE, 0, 0, bytes(300))), "WrongDirection")

# SESSION_ROTATE (client, Guichet): a Protobuf body of at most 16 000 bytes
# (session id, new ML-DSA-44 key, two ML-DSA-44 signatures: about 6 180
# bytes), answered with SESSION_REPLY.
SESSION_ROTATE = 0x3F
m = pad(record(SESSION_ROTATE, 0x01, 7, bytes(6180)))
assert len(m) == 16384
ok("session_rotate", "c2s", m, [{"op": SESSION_ROTATE, "flags": 1, "rid": 7, "body_len": 6180}])
err("session_rotate_too_long", "c2s", pad(record(SESSION_ROTATE, 0, 7, bytes(16001))), "BodyTooLong")
err("session_rotate_from_server", "s2c", pad(record(SESSION_ROTATE, 0, 0, bytes(300))), "WrongDirection")

# SESSION_END (client, Guichet): a Protobuf body of at most 16 000 bytes
# (session id and one ML-DSA-44 signature: about 2 440 bytes), answered
# with an empty SESSION_REPLY.
SESSION_END = 0x40
m = pad(record(SESSION_END, 0x01, 8, bytes(2440)))
assert len(m) == 4608
ok("session_end", "c2s", m, [{"op": SESSION_END, "flags": 1, "rid": 8, "body_len": 2440}])
err("session_end_too_long", "c2s", pad(record(SESSION_END, 0, 8, bytes(16001))), "BodyTooLong")
err("session_end_from_server", "s2c", pad(record(SESSION_END, 0, 0, bytes(300))), "WrongDirection")


# Studio (signalling): every body has one fixed length.
CALL_JOIN, CALL_SIGNAL, MEDIA_STATE, LAYER_SELECT, CALL_LEAVE = 0x50, 0x51, 0x52, 0x53, 0x54
CALL_JOINED, CALL_ROSTER, CALL_TOKEN, CALL_REFUSED = 0x55, 0x56, 0x57, 0x58
TOKEN_LEN = 354
CALL_JOIN_LEN = 32 + TOKEN_LEN + 2
CALL_SIGNAL_LEN = 4 + 12288
MEDIA_STATE_LEN = 4 + 400
LAYER_SELECT_LEN = 1 + 64 * 5
CALL_JOINED_LEN = 16 + 4 + 4 + 2
CALL_ROSTER_LEN = 2 + 512 * 5

join = bytes([7] * 32) + bytes(TOKEN_LEN) + bytes([1, 1])
assert len(join) == CALL_JOIN_LEN
m = pad(record(CALL_JOIN, 0x01, 2, join))
assert len(m) == 512
ok("call_join_512", "c2s", m, [{"op": CALL_JOIN, "flags": 1, "rid": 2, "body_len": CALL_JOIN_LEN}])
m = pad(record(CALL_SIGNAL, 0, 3, bytes(CALL_SIGNAL_LEN)))
assert len(m) == 16384
ok("call_signal_16384", "c2s", m, [{"op": CALL_SIGNAL, "flags": 0, "rid": 3, "body_len": CALL_SIGNAL_LEN}])
m = pad(record(CALL_SIGNAL, 0, 0, (5).to_bytes(4, "big") + bytes(12288)))
ok("call_signal_relayed", "s2c", m, [{"op": CALL_SIGNAL, "flags": 0, "rid": 0, "body_len": CALL_SIGNAL_LEN}])
m = pad(record(MEDIA_STATE, 0, 4, bytes(MEDIA_STATE_LEN)) + record(CALL_TOKEN, 0, 5, bytes(TOKEN_LEN)))
assert len(m) == 4608
ok("media_state_and_token", "c2s", m, [{"op": MEDIA_STATE, "flags": 0, "rid": 4, "body_len": MEDIA_STATE_LEN},
                                       {"op": CALL_TOKEN, "flags": 0, "rid": 5, "body_len": TOKEN_LEN}])
m = pad(record(LAYER_SELECT, 0, 6, bytes(LAYER_SELECT_LEN)) + record(CALL_LEAVE, 0, 7, bytes(16)))
assert len(m) == 512
ok("layer_select_and_leave", "c2s", m, [{"op": LAYER_SELECT, "flags": 0, "rid": 6, "body_len": LAYER_SELECT_LEN},
                                        {"op": CALL_LEAVE, "flags": 0, "rid": 7, "body_len": 16}])
joined = bytes(16) + (1).to_bytes(4, "big") + (300000).to_bytes(4, "big") + (1000).to_bytes(2, "big")
m = pad(record(CALL_JOINED, 0, 2, joined))
assert len(m) == 512
ok("call_joined", "s2c", m, [{"op": CALL_JOINED, "flags": 0, "rid": 2, "body_len": CALL_JOINED_LEN}])
m = pad(record(CALL_ROSTER, 0, 0, bytes(CALL_ROSTER_LEN)) + record(CALL_REFUSED, 0, 0, bytes([4, 0, 0, 0, 0])))
assert len(m) == 4608
ok("roster_and_refused", "s2c", m, [{"op": CALL_ROSTER, "flags": 0, "rid": 0, "body_len": CALL_ROSTER_LEN},
                                    {"op": CALL_REFUSED, "flags": 0, "rid": 0, "body_len": 5}])
# Requests to the media relay: a CALL_SIGNAL to peer 0xFFFFFFFF whose box is
# kind:u8 || len:u16 || content || zeros. Open names the transport (0 WebRTC,
# 1 native stream); the relay answers a native open with a 32-byte token.
RELAY_PEER = 0xFFFFFFFF
SIGNAL_BOX_LEN = 12288


def relay_signal(kind, content):
    box = bytes([kind]) + len(content).to_bytes(2, "big") + content
    return RELAY_PEER.to_bytes(4, "big") + box + bytes(SIGNAL_BOX_LEN - len(box))


for name, direction, rid, kind, content in [
    ("relay_open_webrtc", "c2s", 8, 1, bytes([0])),
    ("relay_open_native", "c2s", 9, 1, bytes([1])),
    ("relay_native_token", "s2c", 9, 6, bytes(range(0x40, 0x60))),
]:
    m = pad(record(CALL_SIGNAL, 0, rid, relay_signal(kind, content)))
    assert len(m) == 16384
    ok(name, direction, m, [{"op": CALL_SIGNAL, "flags": 0, "rid": rid, "body_len": CALL_SIGNAL_LEN,
                            "relay": {"kind": kind, "content": content.hex()}}])
err("call_join_short", "c2s", pad(record(CALL_JOIN, 0, 1, join[:-1])), "BadBodyLength")
err("call_signal_short", "c2s", pad(record(CALL_SIGNAL, 0, 1, bytes(CALL_SIGNAL_LEN - 1))), "BadBodyLength")
err("call_signal_long", "c2s", pad(record(CALL_SIGNAL, 0, 1, bytes(CALL_SIGNAL_LEN + 1))), "BadBodyLength")
err("call_joined_from_client", "c2s", pad(record(CALL_JOINED, 0, 1, joined)), "WrongDirection")
err("call_join_from_server", "s2c", pad(record(CALL_JOIN, 0, 0, join)), "WrongDirection")
err("call_roster_from_client", "c2s", pad(record(CALL_ROSTER, 0, 1, bytes(CALL_ROSTER_LEN))), "WrongDirection")


# Feed subscription: SUBSCRIBE = feed_id:u32 || mode:u8 || slot:u16 ||
# from_seq:u64 || token[354], mode 1 = live, 2 = catch-up (from_seq 0), 3 =
# channel reader (slot 0, from_seq its first leaf); SUBSCRIBED = slot:u16 ||
# head_seq:u64;
# GOAWAY = reason:u16 || retry_after_ms:u32. "body" lists the decoded
# fields, "body_error" the body error.
SUBSCRIBE, SUBSCRIBED, GOAWAY, TOKEN_LEN = 0x10, 0x1E, 0x07, 354


def subscribe_raw(feed_id, mode, slot, from_seq=0):
    return (feed_id.to_bytes(4, "big") + bytes([mode]) + slot.to_bytes(2, "big") + from_seq.to_bytes(8, "big")
            + bytes(i % 251 for i in range(TOKEN_LEN)))


def one(name, direction, op, rid, body, fields=None, body_error=None):
    rec = {"op": op, "flags": 0, "rid": rid, "body_len": len(body)}
    if fields is not None:
        rec["body"] = fields
    if body_error is not None:
        rec["body_error"] = body_error
    m = pad(record(op, 0, rid, body))
    vectors.append({"name": name, "direction": direction, "hex": m.hex(), "ok": True, "records": [rec]})
    return m


m = one("subscribe_live", "c2s", SUBSCRIBE, 1, subscribe_raw(1, 1, 0xBEEF), [1, 1, 0xBEEF, "0"])
assert len(m) == 512
one("subscribe_slot_wraps", "c2s", SUBSCRIBE, 1, subscribe_raw(0xFFFFFFFF, 1, 0xFFFF), [0xFFFFFFFF, 1, 0xFFFF, "0"])
one("subscribe_catch_up", "c2s", SUBSCRIBE, 1, subscribe_raw(1, 2, 0x0102), [1, 2, 0x0102, "0"])
one("subscribe_channel", "c2s", SUBSCRIBE, 1, subscribe_raw(2, 3, 0, 2 ** 40 + 3), [2, 3, 0, str(2 ** 40 + 3)])
for mode in (0, 4, 255):
    one("subscribe_mode_%d" % mode, "c2s", SUBSCRIBE, 1, subscribe_raw(1, mode, 7), body_error="BadField")
# Only a channel reader names a position, and it names no slot.
one("subscribe_live_with_from_seq", "c2s", SUBSCRIBE, 1, subscribe_raw(1, 1, 7, 9), body_error="BadField")
one("subscribe_channel_with_slot", "c2s", SUBSCRIBE, 1, subscribe_raw(2, 3, 7, 9), body_error="BadField")
# The older body (feed_id || from_seq || token) is no longer a SUBSCRIBE.
err("subscribe_with_from_seq", "c2s", pad(record(SUBSCRIBE, 0, 1, bytes(4 + 8 + TOKEN_LEN))), "BadBodyLength")
one("subscribed_slot_head", "s2c", SUBSCRIBED, 1, (0x1234).to_bytes(2, "big") + (2 ** 40 + 5).to_bytes(8, "big"),
    [0x1234, str(2 ** 40 + 5)])
err("subscribed_with_resume_token", "s2c", pad(record(SUBSCRIBED, 0, 1, bytes(32 + 8 + 8))), "BadBodyLength")
one("goaway_expired", "s2c", GOAWAY, 0, (12).to_bytes(2, "big") + (0).to_bytes(4, "big"), [12, 0])
one("goaway_unavailable", "s2c", GOAWAY, 0, (7).to_bytes(2, "big") + (1500).to_bytes(4, "big"), [7, 1500])
# A deposit whose label names a slot outside the Poste's window.
one("error_wrong_slot", "s2c", 0x06, 4, (13).to_bytes(2, "big") + (0).to_bytes(4, "big"), [13, 0])
err("goaway_with_resume_token", "s2c", pad(record(GOAWAY, 0, 0, bytes(2 + 4 + 32))), "BadBodyLength")

# PROOF (0x1B) kind 3, inclusion paths pushed after a checkpoint:
# kind:u8 || epoch:u64 || tree_size:u64 || count:u8 || (seq:u64 || n:u8 ||
# hashes[n])[count], count >= 1, seq strictly ascending, n <= 64, at most
# 4 594 bytes. "body" is [epoch, tree_size, [seq, n]...].
PROOF = 0x1B


def proof_batch(epoch, tree_size, paths, count=None):
    out = bytes([3]) + epoch.to_bytes(8, "big") + tree_size.to_bytes(8, "big")
    out += bytes([len(paths) if count is None else count])
    for seq, n in paths:
        out += seq.to_bytes(8, "big") + bytes([n]) + bytes((seq + i) % 256 for i in range(32 * n))
    return out


def batch_fields(epoch, tree_size, paths):
    return [str(epoch), str(tree_size)] + ["%d:%d" % p for p in paths]


p1 = [(41, 5)]
m = one("proof_batch_1", "s2c", PROOF, 0, proof_batch(2, 300, p1), batch_fields(2, 300, p1))
assert len(m) == 512
# Six paths at the epoch cap of 2^22 leaves (23 hashes) fill the 4 608 tier.
p6 = [(2 ** 40 + i, 23) for i in range(6)]
m = one("proof_batch_6_max", "s2c", PROOF, 0, proof_batch(9, 2 ** 22, p6), batch_fields(9, 2 ** 22, p6))
assert len(m) == 4608
one("proof_batch_unsorted", "s2c", PROOF, 0, proof_batch(1, 9, [(5, 1), (4, 1)]), body_error="BadField")
one("proof_batch_equal_seqs", "s2c", PROOF, 0, proof_batch(1, 9, [(5, 1), (5, 1)]), body_error="BadField")
one("proof_batch_empty", "s2c", PROOF, 0, proof_batch(1, 9, []), body_error="BadField")
one("proof_batch_trailing", "s2c", PROOF, 0, proof_batch(1, 9, [(4, 2)]) + bytes(1), body_error="BadBodyLength")
one("proof_batch_count_short", "s2c", PROOF, 0, proof_batch(1, 9, [(4, 2), (6, 1)], count=1), body_error="BadBodyLength")
one("proof_batch_path_65", "s2c", PROOF, 0, proof_batch(1, 9, [(4, 65)]), body_error="BadBodyLength")
p7 = [(i, 23) for i in range(7)]
err("proof_batch_7_too_long", "s2c", pad(record(PROOF, 0, 0, proof_batch(9, 2 ** 22, p7))), "BodyTooLong")

# CHECKPOINT_GET (0x29): feed_id:u32 || epoch:u64 || window:u8. Epoch
# 2^64 - 1 (window 1) asks for the latest checkpoint; any other epoch for
# the final checkpoints of the `window` (1 to 16) epochs ending at it,
# answered one CHECKPOINT per message, the last one flagged END (bit 1).
# "body" is [feed_id, epoch, window].
CHECKPOINT_GET, CHECKPOINT, CHECKPOINT_LEN = 0x29, 0x13, 4 + 8 + 8 + 8 + 32 + 8 + 32 + 3309
LATEST = 2 ** 64 - 1


def checkpoint_get(feed_id, epoch, window):
    return feed_id.to_bytes(4, "big") + epoch.to_bytes(8, "big") + bytes([window])


m = one("checkpoint_get_latest", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, LATEST, 1), [1, str(LATEST), 1])
assert len(m) == 512
one("checkpoint_get_window", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, 41, 7), [1, "41", 7])
one("checkpoint_get_window_max", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, 2 ** 40, 16), [1, str(2 ** 40), 16])
one("checkpoint_get_window_0", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, 41, 0), body_error="BadField")
one("checkpoint_get_window_17", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, 41, 17), body_error="BadField")
one("checkpoint_get_latest_window_2", "c2s", CHECKPOINT_GET, 3, checkpoint_get(1, LATEST, 2), body_error="BadField")
# The body before the epoch window (feed_id alone) is refused.
err("checkpoint_get_feed_id_only", "c2s", pad(record(CHECKPOINT_GET, 0, 3, bytes(4))), "BadBodyLength")
err("checkpoint_get_from_server", "s2c", pad(record(CHECKPOINT_GET, 0, 3, checkpoint_get(1, 41, 7))), "WrongDirection")
# One final of a window per message, at the 4 608 tier; the last one ends it.
for name, flags in (("checkpoint_final", 0), ("checkpoint_final_end", 2)):
    m = pad(record(CHECKPOINT, flags, 3, bytes(i % 256 for i in range(CHECKPOINT_LEN))))
    assert len(m) == 4608
    ok(name, "s2c", m, [{"op": CHECKPOINT, "flags": flags, "rid": 3, "body_len": CHECKPOINT_LEN}])

# FEED_COSIGNATURE (server, 0x69): feed_id:u32 || epoch:u64 ||
# tree_size:u64 || witness key id:32 || time_ms:u64 || ML-DSA-65
# signature(3309), one per message at the 4 608 tier: pushed after an
# anchor checkpoint (rid 0), or after a final of a window (its rid, the
# last record of the answer flagged END).
FEED_COSIGNATURE, FEED_COSIGNATURE_LEN = 0x69, 4 + 8 + 8 + 32 + 8 + 3309
cosig = bytes((i * 7) % 256 for i in range(FEED_COSIGNATURE_LEN))
for name, flags, rid in (("feed_cosignature_pushed", 0, 0), ("feed_cosignature_final_end", 2, 3)):
    m = pad(record(FEED_COSIGNATURE, flags, rid, cosig))
    assert len(m) == 4608
    ok(name, "s2c", m, [{"op": FEED_COSIGNATURE, "flags": flags, "rid": rid, "body_len": FEED_COSIGNATURE_LEN}])
err("feed_cosignature_short", "s2c", pad(record(FEED_COSIGNATURE, 0, 0, cosig[:-1])), "BadBodyLength")
err("feed_cosignature_from_client", "c2s", pad(record(FEED_COSIGNATURE, 0, 3, cosig)), "WrongDirection")
# FEED_COSIGNATURES_GET (client, 0x6A, catch-up feed connection):
# feed_id:u32 || epoch:u64 || window:u8 (1 to 16, not the latest epoch),
# the cosignatures of the finals of the window epochs ending at epoch.
FEED_COSIGNATURES_GET = 0x6A
FEED_COSIGNATURES_GET_LEN = 4 + 8 + 1
m = one("feed_cosignatures_get", "c2s", FEED_COSIGNATURES_GET, 4, checkpoint_get(1, 41, 4), [1, "41", 4])
assert len(m) == 512
one("feed_cosignatures_get_window_0", "c2s", FEED_COSIGNATURES_GET, 4, checkpoint_get(1, 41, 0), body_error="BadField")
one("feed_cosignatures_get_latest", "c2s", FEED_COSIGNATURES_GET, 4, checkpoint_get(1, LATEST, 1), body_error="BadField")
err("feed_cosignatures_get_short", "c2s", pad(record(FEED_COSIGNATURES_GET, 0, 4, bytes(FEED_COSIGNATURES_GET_LEN - 1))), "BadBodyLength")
err("feed_cosignatures_get_from_server", "s2c", pad(record(FEED_COSIGNATURES_GET, 0, 4, checkpoint_get(1, 41, 4))), "WrongDirection")


def raw512(prefix):
    return prefix + bytes(512 - len(prefix))


err("varint_too_long", "c2s", raw512(bytes([0x02, 0]) + bytes([0x80] * 10) + bytes([0x00])), "VarintTooLong")
err("varint_overflow", "c2s", raw512(bytes([0x02, 0]) + bytes([0xFF] * 9) + bytes([0x02]) + bytes([8]) + bytes(8)), "VarintOverflow")
err("varint_not_minimal", "c2s", raw512(bytes([0x02, 0, 0x81, 0x00, 0x08]) + bytes(8)), "VarintNotMinimal")
err("contradictory_flags", "c2s", raw512(bytes([0x02, 0x06, 1, 8]) + bytes(8)), "ContradictoryFlags")
err("reserved_flag", "c2s", raw512(bytes([0x02, 0x08, 1, 8]) + bytes(8)), "ReservedFlag")
err("more_refused", "c2s", raw512(bytes([0x02, 0x04, 1, 8]) + bytes(8)), "FragmentationRefused")
# KEY_REVOKE (client): token(354) || SLH-DSA key(32) || SLH-DSA
# signature(7856), in the 16 384 tier; KEY_REVOKE_ACK (server): map epoch:u64.
KEY_REVOKE, KEY_REVOKE_ACK = 0x67, 0x68
KEY_REVOKE_LEN = 354 + 32 + 7856
m = pad(record(KEY_REVOKE, 0x01, 12, bytes(KEY_REVOKE_LEN)))
assert len(m) == 16384
ok("key_revoke", "c2s", m, [{"op": KEY_REVOKE, "flags": 1, "rid": 12, "body_len": KEY_REVOKE_LEN}])
m = pad(record(KEY_REVOKE_ACK, 0, 12, (41).to_bytes(8, "big")))
ok("key_revoke_ack", "s2c", m, [{"op": KEY_REVOKE_ACK, "flags": 0, "rid": 12, "body_len": 8}])
err("key_revoke_short", "c2s", pad(record(KEY_REVOKE, 0, 13, bytes(KEY_REVOKE_LEN - 1))), "BadBodyLength")
err("key_revoke_from_server", "s2c", pad(record(KEY_REVOKE, 0, 0, bytes(KEY_REVOKE_LEN))), "WrongDirection")
err("key_revoke_ack_from_client", "c2s", pad(record(KEY_REVOKE_ACK, 0, 13, (41).to_bytes(8, "big"))), "WrongDirection")

# REPORT_KEYS (client: empty; server: count:u8 || count x X-Wing key 1216),
# REPORT (client: token(354) || list hash(32) || count:u8 || count x 5232),
# REPORT_ACK (server): status:u8. Ten readers at most.
REPORT_KEYS, REPORT, REPORT_ACK = 0x2D, 0x2E, 0x2F
REPORT_PART = 1120 + 4096 + 16
keys = lambda n: bytes([n]) + bytes(n * 1216)
report = lambda n: bytes(354 + 32) + bytes([n]) + bytes(n * REPORT_PART)
ok("report_keys", "c2s", pad(record(REPORT_KEYS, 0x01, 2, b"")), [{"op": REPORT_KEYS, "flags": 1, "rid": 2, "body_len": 0}])
m = pad(record(REPORT_KEYS, 0, 2, keys(10)))
assert len(m) == 16384
ok("report_keys_ten", "s2c", m, [{"op": REPORT_KEYS, "flags": 0, "rid": 2, "body_len": 12161}])
m = pad(record(REPORT, 0x01, 3, report(3)))
assert len(m) == 16384
ok("report_three", "c2s", m, [{"op": REPORT, "flags": 1, "rid": 3, "body_len": 16083}])
m = pad(record(REPORT_ACK, 0, 3, b"\x00"))
ok("report_ack", "s2c", m, [{"op": REPORT_ACK, "flags": 0, "rid": 3, "body_len": 1}])
err("report_too_long", "c2s", pad(record(REPORT, 0, 3, report(10) + b"x")), "BodyTooLong")
err("report_from_server", "s2c", pad(record(REPORT, 0, 0, report(1))), "WrongDirection")
err("report_ack_from_client", "c2s", pad(record(REPORT_ACK, 0, 3, b"\x00")), "WrongDirection")
err("report_ack_long", "s2c", pad(record(REPORT_ACK, 0, 3, b"\x00\x00")), "BadBodyLength")

err("truncated_body", "c2s", (bytes([0x34, 0, 1]) + leb128(600) + bytes(507)), "Truncated")
err("not_a_tier", "c2s", pad(record(0x02, 0, 1, bytes(8)))[:511] + b"\x00\x00", "BadMessageLength")
err("unknown_must_understand", "c2s", pad(record(0x70, 0x01, 1, b"x")), "UnsupportedOp")
err("item_from_client", "c2s", pad(record(0x11, 0, 1, bytes(4136))), "WrongDirection")
err("rid_zero_from_client", "c2s", pad(record(0x02, 0, 0, bytes(8))), "BadRid")
err("unknown_rid_zero_from_client", "c2s", pad(record(0x70, 0, 0, b"x")), "BadRid")
err("ping_short_body", "c2s", pad(record(0x02, 0, 1, bytes(7))), "BadBodyLength")
err("signal_too_long", "c2s", pad(record(SIGNAL, 0, 1, bytes(SIGNAL_LEN + 1))), "BodyTooLong")
err("padding_not_at_end", "c2s", (record(COVER, 0, 0, b"") + pad(record(0x02, 0, 1, bytes(8)))[:508]), "BadField")
many = b"".join(record(0x02, 0, i + 1, bytes(8)) for i in range(17))
err("too_many_records", "c2s", pad(many), "TooManyRecords")
three = record(0x02, 0, 1, bytes(8)) + record(COVER, 0, 0, b"") + record(COVER, 0, 0, b"")
three = three + single_cover(512 - len(three))
err("three_cover_records", "c2s", three, "TooManyRecords")
err("empty_buffer", "c2s", b"", "BadMessageLength")

print(json.dumps({"version": 1, "tiers": TIERS, "vectors": vectors}, indent=1))

#!/bin/sh
# Seeds the fuzz corpora from committed fixtures and vectors, then runs
# every target of every fuzz crate for a fixed time, one job each.
#
#   scripts/fuzz.sh seed                 seed the corpora only
#   scripts/fuzz.sh run [seconds]        seed, then run each target (default 60 s)
#   scripts/fuzz.sh run 600 feed_verifier merkle_proofs   only these targets
#
# Needs nightly, cargo-fuzz and python3. Corpora live in
# crates/<crate>/fuzz/corpus/<target> (ignored by git); a crash stops the
# run with the artifact path printed by libFuzzer.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
crates="qxp-wire qxp-core qxp-web qxp-planes"
# Targets that read a structured script of operations from small seeds:
# let libFuzzer grow their inputs past the seed length at once.
long_inputs="mls_messages sealed_payloads db_backup call_announcement call_digests call_signals channel_verifier feed_verifier log_view merkle_proofs noise_handshake opaque_messages signatures backup_open"
# Targets whose input is a whole channel entry (up to 15 360 bytes).
entry_inputs="channel_append"
# Targets whose input is a signed app release index (about 16 KiB).
index_inputs="app_release_index"

seed() {
  python3 - "$root" <<'EOF'
import base64, json, os, sys

root = sys.argv[1]

def put(crate, target, name, data):
    d = os.path.join(root, "crates", crate, "fuzz", "corpus", target)
    os.makedirs(d, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    with open(os.path.join(d, "seed-" + name), "wb") as f:
        f.write(data)

def read(*path):
    with open(os.path.join(root, *path), "rb") as f:
        return f.read()

def varint(buf, pos):
    n, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            return n, pos

# Wire vectors: whole messages, and the body of every record in them.
vectors = json.loads(read("crates/qxp-wire/vectors.json"))["vectors"]
for v in vectors:
    msg = bytes.fromhex(v["hex"])
    for target in ("decode_message", "message_roundtrip"):
        put("qxp-wire", target, v["name"], msg)
    if v["direction"] == "c2s":
        put("qxp-planes", "rpc_request", v["name"], msg)
        put("qxp-planes", "first_flight", v["name"], msg)
    if not v["ok"]:
        continue
    pos, i = 0, 0
    while pos < len(msg):
        op = msg[pos]
        _, p = varint(msg, pos + 2)
        n, p = varint(msg, p)
        if op != 0x04:
            for target in ("decode_bodies", "body_roundtrip"):
                put("qxp-wire", target, "%s-%d" % (v["name"], i), msg[p:p + n])
        pos, i = p + n, i + 1

# Client state: one account, and the same account with a verified log.
put("qxp-core", "state_blob", "alice", read("crates/qxp-core/tests/data/v1/alice.state"))
put("qxp-core", "state_blob", "alice-log", read("crates/qxp-core/tests/data/v1/alice-log.state"))

# A state whose stored epoch secrets have the wrong shape.
put("qxp-core", "state_blob", "alice-damaged", read("crates/qxp-core/tests/data/v1/alice-damaged.state"))

# The message store of the fixtures and their application messages.
p2 = "crates/qxp-core/tests/data/p2"
put("qxp-core", "message_store", "alice", read(p2, "alice.messages"))
put("qxp-core", "state_blob", "alice-settings", read(p2, "alice-settings.state"))
put("qxp-core", "message_store", "replies", read(p2, "replies.messages"))
put("qxp-core", "message_store", "edits-reactions", read(p2, "edits-reactions.messages"))
put("qxp-core", "message_store", "expiry", read(p2, "expiry.messages"))
for name in ("app-text", "app-unknown", "app-reply", "app-edit", "app-reaction", "app-receipt-both",
             "app-expiry"):
    put("qxp-core", "app_content", name, read(p2, name + ".bin"))

# Bundle format 1: the Carried value and the manifest inside it.
carried = read("crates/qxp-core/tests/data/bundle/carried-v1.bin")
put("qxp-core", "bundle_manifest", "carried-v1", carried)
put("qxp-core", "bundle_manifest", "manifest-v1", carried[2:])

# Text bodies of schema 2: plain, a reply to a thread root, a reply deeper
# in a thread.
def text_body(text, reply_to=b"", thread_root=b""):
    out = b""
    for tag, value in ((1, text.encode()), (3, reply_to), (4, thread_root)):
        if value:
            out += bytes([tag << 3 | 2, len(value)]) + value
    return out
put("qxp-core", "text_body", "plain", text_body("salut"))
put("qxp-core", "text_body", "reply", text_body("oui", b"\x11" * 16))
put("qxp-core", "text_body", "thread", text_body("et après ?", b"\x12" * 16, b"\x11" * 16))

# Edit and reaction bodies of schema 1: target, then text or emoji and
# the add flag.
def field(tag, value):
    return bytes([tag << 3 | 2, len(value)]) + value
put("qxp-core", "edit_body", "edit", field(1, b"\x11" * 16) + field(2, "à 19 h".encode()))
for name, emoji in (("thumbs", "\U0001F44D"), ("heart", "\u2764\ufe0f"), ("kiss", "\U0001F9D1\U0001F3FB\u200d\u2764\ufe0f\u200d\U0001F48B\u200d\U0001F9D1\U0001F3FC")):
    body = field(1, b"\x11" * 16) + field(2, emoji.encode())
    put("qxp-core", "reaction_body", name + "-add", body + b"\x18\x01")
    put("qxp-core", "reaction_body", name + "-remove", body)

# Read receipt and timer change bodies of schema 1.
put("qxp-core", "receipt_body", "up-to", field(1, b"\x11" * 16))
for code in range(8):
    put("qxp-core", "expiry_body", "timer-%d" % code, bytes([0x08, code]) if code else b"")
# Profile bodies of schema 2: a name alone, every field with a status.
def leb128(n):
    out = b""
    while n >= 0x80:
        out += bytes([n & 0x7f | 0x80])
        n >>= 7
    return out + bytes([n])
put("qxp-core", "profile_body", "name", field(1, "Zoë".encode()))
status = bytes([0x08, 0x03]) + field(2, "En réunion".encode()) + bytes([0x18]) + leb128(3600)
put("qxp-core", "profile_body", "full", field(1, b"Zoe Martin") + field(2, "Photographe à Lyon.".encode()) + field(3, b"elle") + bytes([0x20]) + leb128(0x6750a4) + field(5, status))
put("qxp-core", "profile_body", "black", field(1, b"Noir") + bytes([0x20, 0x00]))
for name, text in (("french", "Rendez-vous au CAFÉ à 18h, d'accord ?"), ("confusable", "c\u0430f\u0435 \uff23\uff21\uff26\uff25"), ("cjk", "東京で会いましょう 明日")):
    put("qxp-core", "search_terms", name, text.encode())

config = read("crates/qxp-core/tests/data/v1/client-config.json")
put("qxp-core", "client_config", "v1", config)
put("qxp-web", "web_runtime_config", "client-config", b"\x01" + config)
put("qxp-core", "signed_config", "p1", read("crates/qxp-core/tests/data/p1/signed-config-v1.qxcf"))

outputs = json.loads(read("crates/qxp-vectors/data/fixture.json"))["outputs"]
put("qxp-core", "app_release_index", "fixture", bytes.fromhex(outputs["release.index"]))
put("qxp-core", "app_release_index", "state", read("crates/qxp-core/tests/data/v1/updater-state-v1.json"))
for name in ("translog.entry.5",):
    put("qxp-core", "log_entry", name, bytes.fromhex(outputs[name]))

planes = json.loads(read("crates/qxp-core/tests/data/v1/planes-v1.json"))
for i, e in enumerate(planes["logEntries"]):
    put("qxp-core", "log_entry", "entry-%d" % i, bytes.fromhex(e))
h = planes["head"]
head = {
    "tree_size": int(h["treeSize"]),
    "root": base64.b64encode(bytes.fromhex(h["root"])).decode(),
    "time_ms": int(h["timeMs"]),
    "signature": base64.b64encode(bytes.fromhex(h["signature"])).decode(),
}
put("qxp-core", "log_entry", "head", json.dumps(head))
put("qxp-core", "log_entry", "extends", json.dumps([head, head, {"proof": []}]))
put("qxp-core", "log_entry", "versions", "1.2.3 1.2.3-rc.1")
# Backup version: kind 6 || log id || version || blob digest || signature digest.
backup_entry = bytes([6]) + bytes([3] * 32) + (2).to_bytes(8, "big") + bytes([4] * 32) + bytes([5] * 32)
put("qxp-core", "log_entry", "backup-version", backup_entry)
put("qxp-core", "log_entry", "backup-versions", json.dumps({"tree_size": 1, "versions": [
    {"index": 0, "entry": base64.b64encode(backup_entry).decode(), "signature": "", "proof": []}]}))
put("qxp-core", "checkpoint", "v1", bytes.fromhex(planes["checkpoint"]["body"]))
put("qxp-core", "attachment_manifest", "file", read(p2, "attachment-manifest.bin"))
put("qxp-core", "attachment_manifest", "voice", read(p2, "attachment-manifest-voice.bin"))
for kind in ("upload", "download"):
    put("qxp-core", "transfer_record", kind, read(p2, "transfer-%s.bin" % kind))
media = "crates/qxp-core/tests/data/media"
for name in sorted(os.listdir(os.path.join(root, media))):
    if name.endswith((".jpg", ".png", ".webp")):
        for target in ("media_strip", "media_sniff"):
            put("qxp-core", target, name, read(media, name))
for name, text in (("svg", '<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(#g)"/></svg>'),
                   ("html", "<html><script>x</script></html>"), ("xml", '<?xml version="1.0"?><a/>')):
    put("qxp-core", "media_sniff", name, text)
memo = b"QXVM\x01\x01" + (48000).to_bytes(4, "big") + (20000).to_bytes(4, "big") + (16000).to_bytes(4, "big") + (3).to_bytes(4, "big")
memo += (b"\x28" + bytes(range(1, 41))) * 2 + b"\x05" + bytes(range(1, 6)) + bytes(35)
put("qxp-core", "voice_memo", "three-frames", memo)
put("qxp-core", "media_sniff", "voice-memo", memo)

pp = json.loads(read("crates/qxp-core/tests/data/privacypass_public_go.json"))
for i, v in enumerate(pp):
    put("qxp-core", "privacy_pass", "token-%d" % i, b"\x00" + bytes.fromhex(v["token"]))
    put("qxp-core", "privacy_pass", "spki-%d" % i, b"\x02" + bytes.fromhex(v["pkS"]))
    put("qxp-core", "privacy_pass", "request-%d" % i, b"\x03" + bytes.fromhex(v["token_request"]))
    put("qxp-core", "privacy_pass", "response-%d" % i, b"\x04" + bytes.fromhex(v["token_response"]))

for i, text in enumerate(("QXSN:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
             "https://qxp.test/#invite=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk", "K7QM-2XAB", " oil1-0000 ")):
    put("qxp-core", "qr_invite", "%d" % i, text)
put("qxp-core", "recovery_words", "bip39",
    "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth "
    "useful legal winner thank year wave sausage worth title")

manifest = {
    "format": "qxchat-web-manifest", "formatVersion": 1, "name": "qxchat-web",
    "version": "1.21.0", "minVersion": "1.21.0", "index": "index.html",
    "files": {
        "index.html": {"sha256": "a" * 64, "size": 10, "type": "text/html; charset=utf-8"},
        "assets/index-Ab12Cd34.js": {"sha256": "b" * 64, "size": 1, "type": "text/javascript; charset=utf-8", "immutable": True},
        "assets/index-Ab12Cd34.js.br": {"sha256": "c" * 64, "size": 1, "type": "text/javascript; charset=utf-8", "encoding": "br"},
    },
}
put("qxp-web", "web_manifest", "doc", json.dumps(manifest, indent=1))
for i, text in enumerate((b"\x00qxp.example:8443\nhttps", b"\x02v1.2.3 1.2.3-rc.1+b5", b"\x03\x10\x08bytes=0-99")):
    put("qxp-web", "web_runtime_config", "text-%d" % i, text)

# Public channel formats (version 1 fixtures) and their leaves.
for kind in ("genesis", "cert", "revoke", "post"):
    entry = read("crates/qxp-core/tests/data/p3", "channel-%s-v1.bin" % kind)
    put("qxp-core", "channel_entry", kind, entry)
    parts = (len(entry) + 4090) // 4091
    for i in range(parts):
        payload = entry[i * 4091:(i + 1) * 4091]
        leaf = bytes([entry[1], i, parts]) + len(payload).to_bytes(2, "big") + payload
        put("qxp-core", "channel_entry", "%s-leaf-%d" % (kind, i), leaf)
        put("qxp-core", "channel_item", "%s-envelope-%d" % (kind, i), leaf + bytes(4096 - len(leaf)))
    put("qxp-core", "channel_append", "raw-" + kind, bytes([0, 10, 0, 0, 0, 0]) + entry)
put("qxp-core", "channel_append", "post", bytes([1, 11, 1, 11, 0, 0]) + b"hello channel")
put("qxp-core", "channel_append", "post-flipped", bytes([1, 11, 1, 11, 128, 4]) + b"hello channel")
for kind in ("checkpoint", "cosignature"):
    put("qxp-core", "channel_checkpoint", kind, read("crates/qxp-core/tests/data/p3", "channel-%s-v1.bin" % kind))
put("qxp-core", "channel_verifier", "log", bytes([3, 0, 1, 0, 40]) + b"hello channel" * 3 + bytes([0, 2, 150, 5]) + b"again" + bytes([5, 255, 1]))

# Call formats: RFC 9605 headers, the frames, announcement, statement
# bundle and digest list of the cross-target fixture.
rfc9605 = json.loads(read("crates/qxp-core/tests/data/p5/rfc9605-test-vectors.json"))
for i, h in enumerate(rfc9605["header"][::8]):
    put("qxp-core", "call_header", "rfc9605-%d" % i, bytes.fromhex(h["encoded"]))
fixture = json.loads(read("crates/qxp-vectors/data/fixture.json"))
for name, value in fixture["outputs"].items():
    if name.startswith("call.sframe."):
        put("qxp-core", "call_header", name, bytes.fromhex(value))
put("qxp-core", "call_announcement", "fixture", bytes.fromhex(fixture["inputs"]["call.announcement"]))
put("qxp-core", "call_digests", "bundle", bytes.fromhex(fixture["inputs"]["call.bundle"]))
put("qxp-core", "call_digests", "list", bytes.fromhex(fixture["outputs"]["call.digest_list"]))
# Seal for us, for everyone and for another member, a state, replays, a
# flipped byte, a leave and raw input.
put("qxp-core", "call_signals", "mixed", bytes([0, 2, 1, 0, 0, 4, 2, 0x13, 3, 0, 3, 1, 3, 2, 4, 1, 0, 3, 5, 0]) + b"v=0 o=- 0 0 IN IP4 0.0.0.0" * 4)

# MLS: the real KeyPackage, Welcome and messages of the target (no edits),
# then raw TLS starts. Sealed payloads: an envelope and both object classes.
for m in range(8):
    put("qxp-core", "mls_messages", "mode-%d" % m, bytes([m]) + (b"" if m & 4 else bytes([0, 1, 0, 1])))
for m, body in ((0, b"\x00\x05hello"), (2, b"\x00\x00\x00\x05hello"), (4, b"\x00\x00\x00\x05hello")):
    put("qxp-core", "sealed_payloads", "mode-%d" % m, bytes([m]) + body)
put("qxp-core", "app_vault", "envelope", b"\x01\x01\x00\x02\x00\x00\x00ab\x4d\x00\x00\x00\x00\x00")
put("qxp-core", "app_vault", "conversation-id", b"BwcHBwcHBwcHBwcHBwcHBw")
put("qxp-core", "app_vault", "fixture-state", read("crates/qxp-core/tests/data/appvault-v1/state"))
# The fixture slot with the costs replaced: past the old bounds, at the
# old upper bounds, and cheaper than the app writes.
slot = read("crates/qxp-core/tests/data/appvault-v1/slot")
for name, m, t, p in (("slot-4gib", 4 << 20, 3, 1), ("slot-1gib-16", 1 << 20, 16, 8), ("slot-8mib", 8 << 10, 1, 1)):
    put("qxp-core", "app_vault", name, slot[:17] + m.to_bytes(4, "little") + t.to_bytes(4, "little") + p.to_bytes(4, "little") + slot[29:])
put("qxp-core", "household_pairing", "qr", b"qxp:pair:v1\x01" + bytes(range(64)))
put("qxp-core", "household_pairing", "o1", b"\x01" + bytes(1216 + 32))
put("qxp-planes", "db_backup", "dump", b"\x01CREATE TABLE t ();")

# Mode-selected targets: one seed per mode.
for target, modes in (("noise_handshake", 5), ("opaque_messages", 8), ("signatures", 6), ("privacy_pass", 6),
                      ("backup_open", 0x86), ("channel_verifier", 6), ("feed_verifier", 10), ("log_view", 16), ("merkle_proofs", 80)):
    for m in range(modes):
        put("qxp-core", target, "mode-%d" % m, bytes([m]) + bytes(16))
EOF
}

case "${1:-run}" in
seed)
  seed
  ;;
run)
  seconds=${2:-60}
  shift $(( $# > 1 ? 2 : $# ))
  seed
  for crate in $crates; do
    cd "$root/crates/$crate/fuzz"
    for target in $(cargo +nightly fuzz list); do
      if [ $# -gt 0 ]; then
        printf '%s\n' "$@" | grep -qx "$target" || continue
      fi
      extra=""
      if printf '%s\n' $long_inputs | grep -qx "$target"; then
        extra="-max_len=8192"
      elif printf '%s\n' $entry_inputs | grep -qx "$target"; then
        extra="-max_len=15366"
      elif printf '%s\n' $index_inputs | grep -qx "$target"; then
        extra="-max_len=20000"
      fi
      mkdir -p "corpus/$target"
      cargo +nightly fuzz run "$target" "corpus/$target" -- -max_total_time="$seconds" -print_final_stats=1 $extra
    done
  done
  ;;
*)
  echo "usage: $0 seed | run [seconds] [target...]" >&2
  exit 2
  ;;
esac

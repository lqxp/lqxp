// Smoke test of the generated WebAssembly package (typed API v0) in Node:
// loads crates/qxp-core-wasm/pkg, restores a client from a state blob
// written by an older core (crates/qxp-core/tests/data/v1) and calls the
// typed methods. Run after scripts/build-qxp-core-wasm.sh:
//   node scripts/wasm-smoke.mjs
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import assert from "node:assert/strict";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = join(root, "crates/qxp-core-wasm/pkg");
const data = join(root, "crates/qxp-core/tests/data/v1");
const wasm = await import(join(pkg, "qxp_core_wasm.js"));
wasm.initSync({ module: readFileSync(join(pkg, "qxp_core_wasm_bg.wasm")) });

// The fixture: a state and the message page it was written with,
// under its configuration with the checkpoint key as the one witness
// (edited as text: its u64 fields do not survive a JSON round trip).
const p2 = join(root, "crates/qxp-core/tests/data/p2");
const p2Text = readFileSync(join(p2, "client-config.json"), "utf8");
const checkpointKey = p2Text.match(/"checkpointKey": *("[^"]*")/)[1];
const config = p2Text.replace(/"witnesses": *\[\]/, `"witnesses": [${checkpointKey}]`).replace(/"witnessThreshold": *0/, '"witnessThreshold": 1');
const client = new wasm.QxpClient(config, new Uint8Array(readFileSync(join(p2, "alice.state"))));
client.importMessagePage(new Uint8Array(readFileSync(join(p2, "alice.messages"))));

const contacts = client.contactList();
assert.equal(contacts.length, 1);
assert.match(contacts[0].conversation, /^[A-Za-z0-9_-]{22}$/);
assert.equal(typeof contacts[0].verified, "boolean");
const messages = client.messageList(contacts[0].conversation);
const textOf = (m) => (m.content.type === "text" ? m.content.body : undefined);
assert.ok(messages.some((m) => textOf(m) === "bob 01" && typeof m.author.peer?.leaf === "number" && m.status === "received" && m.delivery.state === "received"));
assert.ok(messages.some((m) => m.author === "me" && m.status === "sent" && m.delivery.state === "included" && typeof m.delivery.seq === "number"));
// Pins: nothing pinned in the fixture, both sides of a 1:1 may pin.
assert.deepEqual(client.pinnedMessages(contacts[0].conversation), []);
assert.equal(client.canPinMessages(contacts[0].conversation), true);
assert.equal(wasm.QxpClient.maxPins(), 10);
assert.ok(messages.every((m) => m.pinned === false));
assert.deepEqual(client.badgeList(), []);
const head = client.feedHeadView();
assert.equal(head.initialized, true);
assert.ok(Array.isArray(client.takeEvents()));
// The JSON-string duplicates of the typed methods are gone.
for (const name of ["contacts", "messages", "drainEvents", "feedHead", "badges", "sendText"]) assert.equal(typeof client[name], "undefined", name);
// Typed rejection: a malformed conversation id.
assert.throws(() => client.messageList("not-an-id"), (e) => e.error.code === "invalid");
// Forward: a kept text can be forwarded and needs no bytes; an
// unknown message, bytes with a text, no target and a blocked contact are
// refused before anything is sent.
const kept = messages.find((m) => m.content.type === "text");
assert.deepEqual(client.forwardInfo(kept.id), { file: false, thumbnail: false });
assert.equal(kept.content.flags, undefined);
const unknownMessage = "AAAAAAAAAAAAAAAAAAAAAA";
assert.throws(() => client.forwardInfo(unknownMessage), (e) => e.error.code === "notFound");
const to = [contacts[0].conversation];
await assert.rejects(client.forwardMessage(unknownMessage, to), (e) => e.error.code === "notFound");
await assert.rejects(client.forwardMessage(kept.id, to, new Uint8Array([1])), (e) => e.error.code === "invalid");
await assert.rejects(client.forwardMessage(kept.id, []), (e) => e.error.code === "invalid");
await assert.rejects(client.forwardMessage(kept.id, [to[0], to[0]]), (e) => e.error.code === "invalid");
client.block(to[0]);
await assert.rejects(client.forwardMessage(kept.id, to), (e) => e.error.code === "blocked");
client.unblock(to[0]);
assert.equal(client.messageList(to[0]).length, messages.length);
// additions: contacts (block, QR), recovery words (no network needed).
const conv = contacts[0].conversation;
assert.equal(contacts[0].blocked, false);
client.block(conv);
assert.equal(client.contactList()[0].blocked, true);
client.unblock(conv);
assert.equal(client.contactList()[0].blocked, false);
const code = client.safetyQr(conv);
assert.match(code, /^QXSN:[A-Za-z0-9_-]+$/);
assert.deepEqual(wasm.qrDecode(code), { kind: "safetyNumber", version: 1 });
assert.equal(client.verifyQr(conv, code), "mismatch");
const words = client.safetyWords(conv);
assert.equal(words.length, 8);
for (const w of words) assert.match(w, /^[a-z-]{3,9}$/);
const link = "https://qxp.test/#invite=" + "A".repeat(43);
assert.deepEqual(wasm.qrDecode(link), { kind: "invite", link });
assert.throws(() => wasm.qrDecode("QXSN:Ag" + "A".repeat(84)), (e) => e.error.code === "unsupported");
assert.throws(() => wasm.qrDecode("hello"), (e) => e.error.code === "invalid");
const phrase = client.recoveryGenerate();
assert.equal(phrase.words.length, 24);
assert.equal(phrase.confirm.length, 3);
assert.ok(wasm.recoveryWordsValid(phrase.words.join(" ")));
assert.ok(!wasm.recoveryWordsValid(phrase.words.slice(1).join(" ")));
assert.equal(typeof client.recoveryRequired(), "boolean");
// Signed configuration: a JSON-configured client has none; a bad blob is a typed refusal.
assert.equal(client.configSeq(), undefined);
assert.equal(client.configOutdated(), false);
assert.throws(() => wasm.QxpClient.fromSignedConfig(new Uint8Array([1, 2, 3]), undefined), (e) => e.error.code === "config" && e.error.reason === "invalid");
const signed = new Uint8Array(readFileSync(join(root, "crates/qxp-core/tests/data/p1/signed-config-v1.qxcf")));
// The fixture expired on day 20 400.
assert.throws(() => wasm.QxpClient.fromSignedConfig(signed, undefined), (e) => e.error.code === "config" && ["expired", "invalid"].includes(e.error.reason));
for (const name of ["checkRelease", "recoveryConfirm", "recoveryLogin", "changePassword", "deleteAccount", "removeContact"]) assert.equal(typeof client[name], "function", name);
// A damaged state (stored epoch secrets of the wrong shape) is a typed refusal.
const damaged = new Uint8Array(readFileSync(join(data, "alice-damaged.state")));
assert.throws(() => new wasm.QxpClient(config, damaged), (e) => e.error.code === "stateCorrupted");
assert.throws(() => new wasm.QxpClient("{", undefined), (e) => e.error.code === "invalid");
// Groups that need no network: create, list, a KeyPackage for another group.
const group = client.createGroup("Book club", "community");
assert.match(group, /^[A-Za-z0-9_-]{22}$/);
// Host controls cross the boundary with their generated types; an unknown
// call has no view, and a one-to-one conversation rejects a waiting room.
for (const name of ["startCallWithWaitingRoom", "callHostView", "sendJoinRequest", "admitToCall", "denyFromCall", "muteAllInCall", "removeFromCall"]) {
  assert.equal(typeof client[name], "function", name);
}
assert.equal(client.callHostView("A".repeat(43)), undefined);
await assert.rejects(client.startCallWithWaitingRoom(conv, { audio: true, video: false, screen: false }), (e) => e.error.code === "invalid");
const [view] = client.groupList();
assert.deepEqual([view.conversation, view.name, view.kind, view.timer, view.members, view.devices, view.ownRole, view.removed], [group, "Book club", "community", "off", 1, 1, "owner", false]);
// Alone in the group, a timer change takes effect at once.
await client.setGroupTimer(group, "min1");
assert.equal(client.groupList()[0].timer, "min1");
await assert.rejects(client.setGroupTimer(group, "min2"), (e) => e.error.code === "invalid");
const [owner] = client.groupMembers(group);
assert.deepEqual([owner.role, owner.devices, owner.me], ["owner", 1, true]);
assert.equal(client.groupId(group).length, 32);
assert.ok(client.groupKeyPackage(new Uint8Array(32).fill(0x51), "Bob").length > 1000);
assert.throws(() => client.groupKeyPackage(client.groupId(group), "Me"), (e) => e.error.code === "conflict");
assert.throws(() => client.createGroup("", "classic"), (e) => e.error.code === "invalid");
assert.throws(() => client.createGroup("x", "guild"), (e) => e.error.code === "invalid");
assert.deepEqual(client.groupInvitations(group), []);
assert.deepEqual(client.groupJoinRequests(group), []);
// The timer change above is the only line of the admin log.
assert.deepEqual([view.locked, view.slowModeS, client.groupBans(group), client.groupAdminLog(group).map((l) => l.action)], [false, 0, [], ["settingsChanged"]]);
// The policy: alone in the group, a change takes effect at once.
assert.deepEqual(client.groupPolicy(group), { kind: "community", join: "approval", locked: false, slowModeSeconds: 0, memberCap: 1000, timer: "min1", bans: 0, callsEnabled: true, callsAdminsOnly: false });
await client.setGroupPolicy(group, { join: "open", locked: true, slowModeSeconds: 30, memberCap: 50 });
assert.deepEqual(client.groupPolicy(group), { kind: "community", join: "open", locked: true, slowModeSeconds: 30, memberCap: 50, timer: "min1", bans: 0, callsEnabled: true, callsAdminsOnly: false });
// Calls off and on again: the switch crosses the boundary.
await client.setGroupPolicy(group, { callsEnabled: false });
assert.equal(client.groupPolicy(group).callsEnabled, false);
await client.setGroupPolicy(group, { callsEnabled: true });
await client.setGroupPolicy(group, {});
// Lock and slow mode have no setter of their own.
for (const name of ["setGroupLocked", "setGroupSlowMode"]) assert.equal(typeof client[name], "undefined", name);
for (const change of [{ memberCap: 1 }, { memberCap: 1001 }, { join: "anyone" }, { locked: "yes" }]) {
  await assert.rejects(client.setGroupPolicy(group, change), (e) => e.error.code === "invalid", JSON.stringify(change));
}
// Calls on a member, an invite or a request that does not exist, and
// inputs that are not what they claim.
const stranger = "A".repeat(43);
await assert.rejects(client.setGroupRole(group, stranger, "admin"), (e) => e.error.code === "notFound");
await assert.rejects(client.setGroupRole(group, owner.member, null), (e) => e.error.code === "conflict");
await assert.rejects(client.removeGroupMember(group, stranger), (e) => e.error.code === "notFound");
await assert.rejects(client.addGroupMembers(group, []), (e) => e.error.code === "invalid");
await assert.rejects(client.addGroupMembers(group, [new Uint8Array(8)]), (e) => e.error.code === "invalid");
await assert.rejects(client.joinGroup(new Uint8Array(40), "x"), (e) => e.error.code === "invalid");
await assert.rejects(client.createGroupInvite(group, 0, true, 0), (e) => e.error.code === "invalid");
await assert.rejects(client.revokeGroupInvite(group, "A".repeat(22)), (e) => e.error.code === "notFound");
await assert.rejects(client.joinGroupByLink("https://qxp.test/g/#short", "Ada"), (e) => e.error.code === "invalid");
await assert.rejects(client.decideJoinRequest(group, "AAAA", true), (e) => e.error.code === "invalid");
await assert.rejects(client.decideJoinRequest(group, stranger, false), (e) => e.error.code === "notFound");
await assert.rejects(client.leaveGroup(group), (e) => e.error.code === "conflict");
// A blob written now is version 1 and loads again, without the messages:
// those come back from the stored pages (nothing changed since the import,
// so there is no page to write).
const blob = client.exportState();
assert.deepEqual([...blob.slice(0, 6)], [...Buffer.from("QXPS"), 0, 1]);
assert.deepEqual(client.exportMessagePages(), []);
const pages = [{ conversation: conv, bytes: new Uint8Array(readFileSync(join(p2, "alice.messages"))) }];
for (const p of pages) assert.deepEqual([...p.bytes.slice(0, 6)], [...Buffer.from("QXPM"), 0, 1]);
const reloaded = new wasm.QxpClient(config, blob);
assert.equal(reloaded.contactList().length, 1);
assert.deepEqual(reloaded.groupList(), client.groupList());
assert.deepEqual(reloaded.messageList(conv), []);
for (const p of pages) reloaded.importMessagePage(p.bytes);
assert.deepEqual(reloaded.messageList(conv), client.messageList(conv));
assert.throws(() => reloaded.importMessagePage(pages[0].bytes), (e) => e.error.code === "internal");
const last = reloaded.messagePage(conv, { limit: 2 });
assert.deepEqual(last, messages.slice(-2));
assert.deepEqual(reloaded.messagePage(conv, { before: last[0].id, limit: 1 }), messages.slice(-3, -2));
assert.throws(() => reloaded.messagePage(conv, { limit: 0 }), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.messagePage(conv, { limit: "2" }), (e) => e.error.code === "invalid");
assert.equal(typeof reloaded.send, "function");
// Typing indicator: the open conversation is set and cleared; a typing
// call without a signal token is a typed refusal (offline here: with the
// server's witness required, the client asks for a cosigned log head
// before it takes a token), and a second one within 3 s sends nothing.
assert.equal(wasm.typingShowMs(), 6000);
reloaded.setOpenConversation(conv);
reloaded.setOpenConversation(undefined);
assert.throws(() => reloaded.setOpenConversation("not-an-id"), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.typing(conv), (e) => e.error.code === "offline");
assert.equal(await reloaded.typing(conv), false);
await assert.rejects(reloaded.typing("not-an-id"), (e) => e.error.code === "invalid");
// No message of the fixture answers another; a thread of one root
// holds that message only; a reply to a message the conversation lacks
// rejects before anything is sent.
assert.ok(messages.every((m) => m.quote === undefined));
assert.deepEqual(reloaded.threadMessages(conv, messages[0].id), [messages[0]]);
assert.throws(() => reloaded.threadMessages("A".repeat(22), messages[0].id), (e) => e.error.code === "notFound");
assert.throws(() => reloaded.threadMessages(conv, "short"), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.send(conv, { type: "text", body: "hi", replyTo: "A".repeat(22) }), (e) => e.error.code === "notFound");
await assert.rejects(reloaded.send(conv, { type: "text", body: "hi", replyTo: 7 }), (e) => e.error.code === "invalid");
// Nothing of the fixture is edited or reacted to; one version
// per text; edits of the peer's message or of our own past the 24-hour
// window, and reactions with an emoji outside the allow-list, reject
// before anything is sent.
assert.ok(messages.every((m) => m.edited === false && Array.isArray(m.reactions) && m.reactions.length === 0));
const first = messages.find((m) => m.content.type === "text");
assert.deepEqual(reloaded.editHistory(conv, first.id), [{ body: first.content.body, sentAtMs: first.sentAtMs }]);
assert.throws(() => reloaded.editHistory(conv, "A".repeat(22)), (e) => e.error.code === "notFound");
const peerText = messages.find((m) => m.author !== "me" && m.content.type === "text");
const ownText = messages.find((m) => m.author === "me" && m.content.type === "text");
const pendingBefore = reloaded.diagnostics().pendingDeposits;
await assert.rejects(reloaded.send(conv, { type: "edit", target: peerText.id, body: "not mine" }), (e) => e.error.code === "notEditable");
await assert.rejects(reloaded.send(conv, { type: "edit", target: ownText.id, body: "too late" }), (e) => e.error.code === "notEditable");
await assert.rejects(reloaded.send(conv, { type: "edit", target: "A".repeat(22), body: "x" }), (e) => e.error.code === "notFound");
await assert.rejects(reloaded.send(conv, { type: "edit", target: ownText.id, body: "" }), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.send(conv, { type: "reaction", target: peerText.id, emoji: "+1", add: true }), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.toggleReaction(conv, peerText.id, "\u2764"), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.toggleReaction(conv, "A".repeat(22), "\u{1F44D}"), (e) => e.error.code === "notFound");
assert.equal(reloaded.diagnostics().pendingDeposits, pendingBefore);
assert.deepEqual(reloaded.messageList(conv), client.messageList(conv));
// Settings, profiles, device and conversation settings.
assert.deepEqual(reloaded.settings(), {
  profile: "standard", typing: true, readReceipts: false, defaultTimer: "off",
  autoDownload: "wifiOnly", notify: "newMessageOnly", voiceBitrate: "kbps16",
});
const maximum = reloaded.applyPrivacyProfile("maximum");
assert.deepEqual([maximum.profile, maximum.typing, maximum.defaultTimer, maximum.autoDownload, maximum.notify], ["maximum", false, "day1", "never", "off"]);
reloaded.setSettings({ ...maximum, readReceipts: true });
assert.equal(reloaded.settings().readReceipts, true);
assert.throws(() => reloaded.setSettings({ ...maximum, profile: "paranoid" }), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.applyPrivacyProfile("maximal"), (e) => e.error.code === "invalid");
assert.deepEqual(reloaded.deviceSettings(), { notificationsEnabled: false, mediaCacheMb: 500 });
reloaded.setDeviceSettings({ notificationsEnabled: true, mediaCacheMb: 1000 });
assert.throws(() => reloaded.setDeviceSettings({ notificationsEnabled: true, mediaCacheMb: 10 }), (e) => e.error.code === "invalid");
assert.deepEqual(reloaded.deviceSettings(), { notificationsEnabled: true, mediaCacheMb: 1000 });
assert.deepEqual(reloaded.conversationSettings(conv), { typing: true, notifyDetail: "hidden", profile: "full" });
reloaded.setConversationSettings(conv, { typing: false, mutedUntilMs: 1761300000000, notifyDetail: "hidden" });
assert.deepEqual(reloaded.conversationSettings(conv), { typing: false, mutedUntilMs: 1761300000000, notifyDetail: "hidden", profile: "full" });
assert.throws(() => reloaded.conversationSettings("A".repeat(22)), (e) => e.error.code === "notFound");
const again = new wasm.QxpClient(config, reloaded.exportState());
assert.equal(again.settings().readReceipts, true);
assert.equal(again.conversationSettings(conv).typing, false);
// default channel: every account has it when the configuration names one.
assert.throws(() => client.channelStatus(), (e) => e.error.code === "notFound");
const withChannel = JSON.parse(config);
withChannel.witnesses = [withChannel.checkpointKey];
withChannel.channel = { root: Buffer.alloc(32, 3).toString("base64"), feedId: 2, cosignaturesUrl: "http://127.0.0.1:1/v2/poste/channel-cosignatures" };
const reader = new wasm.QxpClient(JSON.stringify(withChannel), blob);
const channel = reader.channelStatus();
assert.match(channel.channel, /^[A-Za-z0-9_-]{43}$/);
assert.equal(channel.health, "ok");
assert.equal(channel.treeSize, 0);
assert.equal(channel.open, false);
assert.deepEqual(reader.channelPosts(undefined, 20).posts, []);
assert.throws(() => reader.channelPosts("x", 20), (e) => e.error.code === "invalid");
reader.acknowledgeChannelSplitView();
assert.equal(new wasm.QxpClient(JSON.stringify(withChannel), reader.exportState()).channelStatus().channel, channel.channel);
withChannel.channel.feedId = 1;
assert.throws(() => new wasm.QxpClient(JSON.stringify(withChannel), blob));
// Nothing of the fixture is read or disappears; markRead takes
// only the contact's messages and queues nothing at once (the receipt
// leaves from maintenance); the timer is off and setting it again or to
// an unknown value rejects before anything is sent.
assert.ok(messages.every((m) => m.status !== "read" && m.seenBy === undefined && m.expiresAtMs === undefined));
const queued = reloaded.diagnostics().pendingDeposits;
reloaded.markRead(conv, peerText.id);
assert.throws(() => reloaded.markRead(conv, ownText.id), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.markRead(conv, "A".repeat(22)), (e) => e.error.code === "notFound");
assert.throws(() => reloaded.markRead(conv, "short"), (e) => e.error.code === "invalid");
assert.equal(reloaded.expiryTimer(conv), "off");
assert.throws(() => reloaded.expiryTimer("A".repeat(22)), (e) => e.error.code === "notFound");
await assert.rejects(reloaded.send(conv, { type: "expiryChange", timer: "off" }), (e) => e.error.code === "invalid");
await assert.rejects(reloaded.send(conv, { type: "expiryChange", timer: "min2" }), (e) => e.error.code === "invalid");
assert.equal(reloaded.diagnostics().pendingDeposits, queued);
assert.equal(reloaded.diagnostics().drops.expiredOnArrival, 0);
// A state written before unread counts has nothing unread (the group
// counts too, nothing from others in it), and
// markRead above cleared what came before peerText; the notification
// detail and do-not-disturb round-trip and reject unknown values.
const after = messages.slice(messages.indexOf(peerText) + 1).filter((m) => m.author !== "me").length;
assert.ok(after > 0);
assert.deepEqual(reloaded.unreadCounts(), [{ conversation: conv, unread: after }, { conversation: group, unread: 0 }]);
reloaded.setConversationSettings(conv, { typing: true, notifyDetail: "senderAndText" });
assert.equal(reloaded.conversationSettings(conv).notifyDetail, "senderAndText");
assert.throws(() => reloaded.setConversationSettings(conv, { typing: true, notifyDetail: "everything" }), (e) => e.error.code === "invalid");
reloaded.setDeviceSettings({ notificationsEnabled: true, mediaCacheMb: 500, doNotDisturbUntilMs: 1761350000000 });
assert.deepEqual(reloaded.deviceSettings(), { notificationsEnabled: true, mediaCacheMb: 500, doNotDisturbUntilMs: 1761350000000 });
assert.ok(reloaded.takeEvents().every((e) => e.type !== "notification"));
// Attachments: metadata removal and the rendering decision.
const media = join(root, "crates/qxp-core/tests/data/media");
const gps = new Uint8Array(readFileSync(join(media, "gps-orient6.jpg")));
const clean = wasm.stripMetadata(gps);
assert.ok(clean instanceof Uint8Array && clean.length < gps.length);
assert.ok(!Buffer.from(clean).includes("SN-0042-7731") && Buffer.from(gps).includes("SN-0042-7731"));
assert.deepEqual(reloaded.renderDecision("image", clean), { detected: "jpeg", policy: "inlineImage", blobType: "image/jpeg" });
assert.equal(reloaded.renderDecision("image", gps).policy, "refused");
const html = new TextEncoder().encode("<html><script>x</script></html>");
assert.deepEqual(reloaded.renderDecision("file", html), { detected: "html", policy: "downloadOnly", blobType: "application/octet-stream" });
assert.throws(() => wasm.stripMetadata(html), (e) => e.error.code === "unsupported");
assert.throws(() => reloaded.renderDecision("picture", clean), (e) => e.error.code === "invalid");
assert.equal(reloaded.diagnostics().drops.attachmentsRefused, 1);
// Our profile and status, what the contact shared, sharing per
// conversation; refusals change nothing.
assert.deepEqual(Object.keys(reloaded.profile()), ["displayName"]);
const profile = { displayName: "Alice", bio: "Climbs.\nReplies at night.", pronouns: "she/her", accent: 0x6750a4, status: { kind: "doNotDisturb", text: "busy" }, links: ["https://example.org/alice"] };
reloaded.setProfile(profile);
assert.deepEqual(reloaded.profile(), profile);
for (const bad of [{ ...profile, bio: "b".repeat(191) }, { ...profile, displayName: " " }, { ...profile, accent: 0x1000000 }, { ...profile, status: { kind: "away" } }, { ...profile, status: { kind: "idle", expiresAtMs: 1 } }, { ...profile, links: ["http://example.org"] }, { ...profile, links: ["https://a.example@b.example"] }]) {
  assert.throws(() => reloaded.setProfile(bad), (e) => e.error.code === "invalid", JSON.stringify(bad));
}
assert.throws(() => reloaded.setProfile({ ...profile, links: Array(5).fill("https://example.org") }), (e) => e.error.code === "invalid");
assert.deepEqual(reloaded.profile(), profile);
assert.deepEqual(reloaded.contactProfile(conv), { displayName: contacts[0].displayName });
assert.throws(() => reloaded.contactProfile("A".repeat(22)), (e) => e.error.code === "notFound");
reloaded.setConversationSettings(conv, { typing: false, profile: "nameOnly" });
assert.equal(reloaded.conversationSettings(conv).profile, "nameOnly");
assert.throws(() => reloaded.setConversationSettings(conv, { profile: "everyone" }), (e) => e.error.code === "invalid");
assert.equal(reloaded.banner(), undefined);
assert.throws(() => reloaded.setBanner(html), (e) => e.error.code === "unsupported");
// Local search over the loaded pages; it writes nothing.
const target = messages.find((m) => textOf(m) === "bob 05");
const found = reloaded.search({ text: "BOB 05", limit: 10 });
assert.ok(found.messages.some((m) => m.id === target.id));
assert.deepEqual(found.conversations, []);
assert.deepEqual(reloaded.search({ text: "bob 05", conversation: conv, limit: 1 }).messages.length, 1);
assert.deepEqual(reloaded.search({ text: "zzzz", limit: 10 }), { conversations: [], messages: [] });
assert.throws(() => reloaded.search({ text: "x".repeat(257), limit: 10 }), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.search({ text: "v1", limit: 0 }), (e) => e.error.code === "invalid");

// Shared media of a conversation, from the loaded pages only.
for (const kind of ["media", "files", "links", "voice"]) {
  assert.deepEqual(reloaded.sharedMedia({ conversation: conv, kind, limit: 100 }), { items: [] });
}
assert.throws(() => reloaded.sharedMedia({ conversation: conv, kind: "links", limit: 0 }), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.sharedMedia({ conversation: conv, kind: "gifs", limit: 1 }), (e) => e.error.code === "invalid");
assert.throws(() => reloaded.search({ text: "v1", conversation: "A".repeat(22), limit: 5 }), (e) => e.error.code === "notFound");
assert.deepEqual(reloaded.exportMessagePages(), []);
const third = new wasm.QxpClient(config, reloaded.exportState());
assert.deepEqual(third.profile(), profile);
// Calls: typed refusals before any network use, no membership yet.
assert.deepEqual(client.callList(), []);
assert.equal(await client.syncCall(10), "none");
const unknownCall = "A".repeat(43);
await assert.rejects(client.acceptCall("not-a-call"), (e) => e.error.code === "invalid");
await assert.rejects(client.acceptCall(unknownCall), (e) => e.error.code === "notFound");
await assert.rejects(client.hangUp(unknownCall), (e) => e.error.code === "notFound");
await assert.rejects(client.startCall(conv, { audio: "yes" }), (e) => e.error.code === "invalid");
await assert.rejects(client.sendCallSignal(new Uint8Array([1]), undefined), (e) => e.error.code === "notFound");
await assert.rejects(
  client.setMediaState({ microphone: true, camera: false, screen: false, deafened: false, handRaised: false }),
  (e) => e.error.code === "notFound",
);
for (const name of ["startCall", "declineCall", "cancelCall", "connectCall"]) assert.equal(typeof client[name], "function", name);
// Voice memos: CBR frames packed by the core, split back for the decoder.
const frames = new Uint8Array(250 * 40).fill(7);
const memo = wasm.packVoice("kbps16", frames, new Uint8Array(250).fill(40));
assert.equal(memo.length, 22 + 250 * 41);
assert.deepEqual(reloaded.renderDecision("voice", memo), { detected: "voiceMemo", policy: "voiceMemo", blobType: "application/octet-stream" });
const split = wasm.voiceFrames(memo);
assert.equal(split.durationMs, 5000);
assert.equal(split.bitrate, "kbps16");
assert.ok(split.frames instanceof Uint8Array && split.lengths instanceof Uint8Array);
assert.deepEqual([split.frames.length, split.lengths.length, split.sampleRate, split.frameUs], [10000, 250, 48000, 20000]);
assert.throws(() => wasm.packVoice("kbps16", new Uint8Array(41), new Uint8Array([41])), (e) => e.error.code === "invalid");
assert.throws(() => wasm.voiceFrames(memo.slice(0, -1)), (e) => e.error.code === "invalid");
assert.equal(reloaded.settings().voiceBitrate, "kbps16");
assert.equal(typeof reloaded.openMediaPiece, "function");
console.log(`wasm smoke: ${contacts.length} contact, ${messages.length} messages, typed API ok`);
console.log(`wasm smoke: ${contacts.length} contact, ${messages.length} messages, 1 group, typed API ok`);

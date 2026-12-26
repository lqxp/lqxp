//! Content of the feature catalogue: round trips, one encoding per
//! content, hostile bodies, newer variants and the envelope bound.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::tests::{manifest, manifest_media};
use super::decode_unnamed as decode;
use super::*;

const ID: MessageId = MessageId::from_bytes([9; 16]);
const OTHER: MessageId = MessageId::from_bytes([5; 16]);

fn wire(t: ContentType, schema: u16, body: Vec<u8>) -> Vec<u8> {
    proto::encode(&app_message(t, schema, body, &ID, 7, None, None))
}

fn read(bytes: &[u8]) -> Result<AppContent, Rejected> {
    match decode(bytes)?.body {
        Body::Content(c) => Ok(c),
        other => panic!("{other:?}"),
    }
}

fn text(body: &str) -> Text {
    Text {
        body: body.into(),
        format: TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: Vec::new(),
        everyone: false,
        flags: MessageFlags::default(),
    }
}

fn image() -> Vec<u8> {
    manifest(10_000, FileKind::Image, None).encode().to_vec()
}

fn stroke(points: usize) -> BoardOp {
    BoardOp::Stroke(Stroke {
        id: u32::MAX,
        tool: BoardTool::Arrow,
        color: 0x00ff_ffff,
        width: MAX_STROKE_WIDTH,
        points: (0..points).map(|i| BoardPoint(u16::MAX - i as u16, i as u16)).collect(),
    })
}

/// One content of every new type and variant.
fn samples() -> Vec<AppContent> {
    vec![
        AppContent::Text(Text { flags: MessageFlags { silent: true, forwarded: true, view_once: false }, ..text("hush") }),
        AppContent::Text(Text { format: TextFormat::Markdown, ..text("**bold**") }),
        AppContent::Pin(Pin { target: OTHER, pinned: true }),
        AppContent::Pin(Pin { target: OTHER, pinned: false }),
        AppContent::LinkPreview(LinkPreview {
            target: OTHER,
            url: "https://example.org/a?b=c#d".into(),
            title: Some("Example".into()),
            description: None,
            image: Some(image()),
            size_bucket: None,
            count: None,
        }),
        AppContent::Checklist(ChecklistOp::Create {
            title: "Courses".into(),
            items: vec!["pain".into(), "œufs".into()],
            others_add: true,
            others_mark: false,
        }),
        AppContent::Checklist(ChecklistOp::Add { list: OTHER, text: "lait".into() }),
        AppContent::Checklist(ChecklistOp::Mark { list: OTHER, item: 2, done: true }),
        AppContent::Checklist(ChecklistOp::Remove { list: OTHER, item: 0 }),
        AppContent::Event(EventOp::Create(EventDetails {
            title: "Dîner".into(),
            description: Some("Chez Paul".into()),
            starts_at_ms: 1_793_000_000_000,
            ends_at_ms: Some(1_793_000_000_001),
            all_day: false,
            place: Some("Lyon".into()),
        })),
        AppContent::Event(EventOp::Rsvp { event: OTHER, answer: RsvpAnswer::Maybe }),
        AppContent::Event(EventOp::Cancel { event: OTHER }),
        AppContent::SharedNote(NoteOp::Create { title: "Notes".into() }),
        AppContent::SharedNote(NoteOp::Update { note: OTHER, update: vec![1, 2, 3] }),
        AppContent::SharedNote(NoteOp::Snapshot { note: OTHER, manifest: image() }),
        AppContent::Whiteboard(BoardOps {
            board: None,
            ops: vec![
                stroke(3),
                BoardOp::Extend { id: 4, points: vec![BoardPoint(0, 0)] },
                BoardOp::Delete(BoardItemRef { author: Some(MemberRef(ContactKeyId::from_bytes([7; 32]))), id: 1 }),
                BoardOp::Delete(BoardItemRef { author: None, id: 0 }),
                BoardOp::Clear,
                BoardOp::Lock { locked: false },
                BoardOp::Text(BoardText { id: 2, color: 0, size: MIN_BOARD_TEXT_SIZE, at: BoardPoint(1, 2), text: "ici".into() }),
                BoardOp::Snapshot { manifest: image() },
                BoardOp::SnapshotRequest,
            ],
        }),
        AppContent::Whiteboard(BoardOps { board: Some(OTHER), ops: vec![BoardOp::Lock { locked: true }] }),
        AppContent::GroupEvent(GroupEvent::Unpin { target: OTHER }),
    ]
}

#[test]
fn feature_content_round_trips_and_is_stored_as_received() {
    for content in samples() {
        let (t, schema, body) = encode_content(&content, ID).unwrap_or_else(|e| panic!("{content:?}: {e:?}"));
        assert_eq!(read(&wire(t, schema, body.clone())), Ok(content.clone()));
        assert!(body.len() <= max_body(t));
        if t != ContentType::Text && t != ContentType::GroupEvent {
            assert_eq!(decode_stored(t.code(), schema, &body, ID), Some(content));
        }
    }
    assert_eq!(decode_stored(ContentType::Pin.code(), 2, &[], ID), None);
    assert_eq!(decode_stored(99, 1, &[], ID), None);
}

#[test]
fn texts_without_marks_keep_schema_2_and_their_bytes() {
    let plain = text("salut");
    assert_eq!(text_schema(&plain), TEXT_SCHEMA_RICH);
    let old = proto::encode(&proto::TextBody { body: "salut".into(), ..Default::default() });
    assert_eq!(text_body(&plain), old);
    let silent = Text { flags: MessageFlags { silent: true, ..MessageFlags::default() }, ..plain.clone() };
    assert_eq!(text_schema(&silent), TEXT_SCHEMA_FLAGS);
    let body = |format: u32, flags: u32| proto::encode(&proto::TextBody { body: "x".into(), format, flags, ..Default::default() });
    let cases = [
        // Marks or Markdown in schema 1, neither in schema 2: not canonical.
        (wire(ContentType::Text, 1, body(0, flag::SILENT)), Rejected::Body),
        (wire(ContentType::Text, 1, body(1, 0)), Rejected::Body),
        (wire(ContentType::Text, 2, body(0, 0)), Rejected::Body),
        // View once is for files; unknown bits and formats.
        (wire(ContentType::Text, 2, body(0, flag::VIEW_ONCE)), Rejected::Body),
        (wire(ContentType::Text, 2, body(0, 8)), Rejected::Body),
        (wire(ContentType::Text, 2, body(2, 0)), Rejected::Body),
    ];
    for (bytes, why) in cases {
        assert_eq!(read(&bytes), Err(why), "{bytes:02x?}");
    }
    assert_eq!(read(&wire(ContentType::Text, 3, body(0, 0))), Ok(AppContent::Unsupported { content_type: 1, schema: 3 }));
}

fn attachment(kind: FileKind, flags: MessageFlags, meta: &MediaMeta, msg_id: MessageId) -> Result<AttachmentBody, Rejected> {
    // A voice memo's manifest always says its length and waveform.
    let m = manifest_media(10_000, kind, None, (kind == FileKind::Voice).then_some((5_000, 64)));
    let body = attachment_body_with(&m, None, flags, meta);
    let bytes = proto::encode(&app_message(ContentType::Attachment, attachment_schema(flags, meta), body, &msg_id, 7, None, None));
    match decode(&bytes)?.body {
        Body::Attachment(a) => Ok(a),
        other => panic!("{other:?}"),
    }
}

#[test]
fn attachment_marks_and_metadata() {
    let none = MessageFlags::default();
    let once = MessageFlags { view_once: true, ..none };
    let first = MediaMeta { album: Some(AlbumRef { first: ID, index: 0, count: 3 }), alt_text: Some("un chat".into()) };
    let third = MediaMeta { album: Some(AlbumRef { first: OTHER, index: 2, count: 3 }), ..MediaMeta::default() };
    for (kind, flags, meta) in [
        (FileKind::Voice, once, MediaMeta::default()),
        (FileKind::Image, none, first.clone()),
        (FileKind::Video, MessageFlags { forwarded: true, silent: true, ..none }, third.clone()),
    ] {
        let got = attachment(kind, flags, &meta, ID).unwrap();
        assert_eq!((got.flags, got.meta), (flags, meta));
    }
    // No extras: schema 1, the bytes of before.
    let m = manifest(10_000, FileKind::File, None);
    assert_eq!(attachment_schema(none, &MediaMeta::default()), 1);
    assert_eq!(attachment_body_with(&m, None, none, &MediaMeta::default()), attachment_body(&m, None));
    let alt = MediaMeta { alt_text: Some("a".into()), ..MediaMeta::default() };
    let long_alt = MediaMeta { alt_text: Some("a".repeat(MAX_ALT_TEXT_BYTES + 1)), ..MediaMeta::default() };
    let album = |first, index, count| MediaMeta { album: Some(AlbumRef { first, index, count }), ..MediaMeta::default() };
    for (kind, flags, meta, why) in [
        (FileKind::Voice, none, alt.clone(), Rejected::Body),
        (FileKind::Voice, none, album(OTHER, 1, 2), Rejected::Body),
        (FileKind::File, once, MediaMeta::default(), Rejected::Body),
        (FileKind::Audio, none, alt.clone(), Rejected::Body),
        (FileKind::Image, none, long_alt, Rejected::TooLarge),
        (FileKind::File, none, album(OTHER, 1, 2), Rejected::Body),
        (FileKind::Image, none, album(OTHER, 2, 2), Rejected::Body),
        (FileKind::Image, none, album(OTHER, 0, MAX_ALBUM_ITEMS + 1), Rejected::Body),
        (FileKind::Image, none, album(OTHER, 0, 1), Rejected::Body),
        // Item 0 is the album itself; a later item names it, never itself.
        (FileKind::Image, none, album(ID, 1, 2), Rejected::Reference),
    ] {
        assert_eq!(attachment(kind, flags, &meta, ID).map(|_| ()), Err(why), "{kind:?} {meta:?}");
    }
    // Schema 2 without extras, schema 1 with some.
    let m = manifest(10_000, FileKind::Image, None);
    let plain = proto::encode(&app_message(ContentType::Attachment, 2, attachment_body(&m, None), &ID, 7, None, None));
    assert_eq!(decode(&plain).map(|_| ()), Err(Rejected::Body));
    let marked = proto::encode(&app_message(ContentType::Attachment, 1, attachment_body_with(&m, None, none, &alt), &ID, 7, None, None));
    assert_eq!(decode(&marked).map(|_| ()), Err(Rejected::Body));
}

#[test]
fn hostile_feature_bodies_are_refused() {
    let id = OTHER.as_bytes().to_vec();
    let checklist = |op| proto::encode(&proto::ChecklistMsg { op: Some(op) });
    let create = |title: &str, items: Vec<String>| {
        checklist(checklist_msg::Op::Create(proto::ChecklistCreateMsg { title: title.into(), items, others_add: false, others_mark: false }))
    };
    let event = |starts_at_ms, ends_at_ms| {
        proto::encode(&proto::EventMsg {
            op: Some(event_msg::Op::Create(proto::EventCreateMsg { title: "t".into(), starts_at_ms, ends_at_ms, ..Default::default() })),
        })
    };
    let board = |ops: Vec<whiteboard_op_msg::Op>| {
        proto::encode(&proto::WhiteboardMsg {
            board: Vec::new(),
            ops: ops.into_iter().map(|op| proto::WhiteboardOpMsg { op: Some(op) }).collect(),
        })
    };
    let line = |width, color, points: Vec<u8>| proto::StrokeMsg { id: 1, tool: 3, color, width, points };
    let preview = |url: &str| proto::encode(&proto::LinkPreviewBody { target: id.clone(), url: url.into(), ..Default::default() });
    let cases: Vec<(&str, ContentType, Vec<u8>, Rejected)> = vec![
        ("pin of itself", ContentType::Pin, proto::encode(&proto::PinBody { target: ID.as_bytes().to_vec(), pinned: true }), Rejected::Reference),
        ("pin of 15 bytes", ContentType::Pin, proto::encode(&proto::PinBody { target: vec![5; 15], pinned: true }), Rejected::Reference),
        ("http link", ContentType::LinkPreview, preview("http://example.org"), Rejected::Body),
        ("bare scheme", ContentType::LinkPreview, preview("https://"), Rejected::Body),
        ("space in link", ContentType::LinkPreview, preview("https://exa mple.org"), Rejected::Body),
        ("long link", ContentType::LinkPreview, preview(&format!("https://{}", "a".repeat(MAX_URL_BYTES))), Rejected::Body),
        (
            "large preview image",
            ContentType::LinkPreview,
            proto::encode(&proto::LinkPreviewBody {
                target: id.clone(),
                url: "https://a.example".into(),
                image: manifest(100_000, FileKind::Image, None).encode().to_vec(),
                ..Default::default()
            }),
            Rejected::Body,
        ),
        ("list without items", ContentType::Checklist, create("t", vec![]), Rejected::Body),
        ("list of 11 items", ContentType::Checklist, create("t", vec!["i".into(); MAX_CHECKLIST_NEW_ITEMS + 1]), Rejected::Body),
        ("list without title", ContentType::Checklist, create("", vec!["i".into()]), Rejected::Body),
        ("empty item", ContentType::Checklist, create("t", vec![String::new()]), Rejected::Body),
        ("long item", ContentType::Checklist, create("t", vec!["i".repeat(MAX_CHECKLIST_ITEM_BYTES + 1)]), Rejected::TooLarge),
        (
            "item 100",
            ContentType::Checklist,
            checklist(checklist_msg::Op::Mark(proto::ChecklistMarkMsg { list: id.clone(), item: 100, done: true })),
            Rejected::Body,
        ),
        ("empty checklist body", ContentType::Checklist, Vec::new(), Rejected::Body),
        ("event at 0", ContentType::Event, event(0, 0), Rejected::Body),
        ("event ending before it starts", ContentType::Event, event(10, 10), Rejected::Body),
        (
            "rsvp 4",
            ContentType::Event,
            proto::encode(&proto::EventMsg { op: Some(event_msg::Op::Rsvp(proto::EventRsvpMsg { event: id.clone(), answer: 4 })) }),
            Rejected::Body,
        ),
        (
            "empty note update",
            ContentType::SharedNote,
            proto::encode(&proto::SharedNoteMsg { op: Some(shared_note_msg::Op::Update(proto::NoteUpdateMsg { note: id.clone(), update: vec![] })) }),
            Rejected::Body,
        ),
        (
            "long note update",
            ContentType::SharedNote,
            proto::encode(&proto::SharedNoteMsg {
                op: Some(shared_note_msg::Op::Update(proto::NoteUpdateMsg { note: id.clone(), update: vec![1; MAX_NOTE_UPDATE_BYTES + 1] })),
            }),
            Rejected::Body,
        ),
        ("board without ops", ContentType::WhiteboardOp, board(vec![]), Rejected::Body),
        ("33 ops", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Lock(true); MAX_BOARD_OPS + 1]), Rejected::Body),
        ("half a point", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Stroke(line(1, 0, vec![1, 2]))]), Rejected::Body),
        ("no point", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Stroke(line(1, 0, vec![]))]), Rejected::Body),
        ("width 0", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Stroke(line(0, 0, vec![0; 4]))]), Rejected::Body),
        ("width 25", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Stroke(line(25, 0, vec![0; 4]))]), Rejected::Body),
        ("alpha in colour", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Stroke(line(1, 1 << 24, vec![0; 4]))]), Rejected::Body),
        (
            "too many points",
            ContentType::WhiteboardOp,
            board(vec![whiteboard_op_msg::Op::Stroke(line(1, 0, vec![0; 4 * (MAX_STROKE_POINTS + 1)]))]),
            Rejected::Body,
        ),
        ("extension with a style", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Extend(line(1, 0, vec![0; 4]))]), Rejected::Body),
        ("clear false", ContentType::WhiteboardOp, board(vec![whiteboard_op_msg::Op::Clear(false)]), Rejected::Body),
        ("board of itself", ContentType::WhiteboardOp, {
            proto::encode(&proto::WhiteboardMsg {
                board: ID.as_bytes().to_vec(),
                ops: vec![proto::WhiteboardOpMsg { op: Some(whiteboard_op_msg::Op::Lock(true)) }],
            })
        }, Rejected::Reference),
    ];
    for (name, t, body, why) in cases {
        assert_eq!(read(&wire(t, 1, body)), Err(why), "{name}");
    }
}

#[test]
fn variants_of_a_newer_client_are_unsupported_not_refused() {
    // Field 9 (a message) of a oneof this client does not know.
    let newer = vec![0x4a, 0x02, 0x08, 0x01];
    for t in [ContentType::Checklist, ContentType::Event, ContentType::SharedNote] {
        assert_eq!(read(&wire(t, 1, newer.clone())), Ok(AppContent::Unsupported { content_type: t.code(), schema: 1 }), "{t:?}");
    }
    let board = [vec![0x12, 0x04], newer].concat();
    assert_eq!(read(&wire(ContentType::WhiteboardOp, 1, board)), Ok(AppContent::Unsupported { content_type: 13, schema: 1 }));
    for t in [ContentType::Pin, ContentType::LinkPreview, ContentType::Checklist, ContentType::WhiteboardOp] {
        assert_eq!(read(&wire(t, 2, vec![1])), Ok(AppContent::Unsupported { content_type: t.code(), schema: 2 }));
    }
}

/// The largest body of each feature type, with the ML-DSA-44 signature
/// of its MLS message, fits one envelope.
#[test]
fn largest_feature_bodies_fit_one_envelope() {
    use crate::mls::{validate_key_package, Device, Group, Provider};
    let pa = Provider::default();
    let a = Device::create(&pa, 20_000).unwrap();
    let pb = Provider::default();
    let b = Device::create(&pb, 20_000).unwrap();
    let (kp, _) = validate_key_package(&pa, &b.key_package(&pb).unwrap()).unwrap();
    let mut group = Group::create(&pa, &a).unwrap();
    group.add(&pa, &a, kp).unwrap();
    group.merge_pending(&pa).unwrap();
    let heads = (
        Some(proto::FeedHead { feed_id: u32::MAX, epoch: u64::MAX, tree_size: u64::MAX, root: vec![0xff; 32] }),
        Some(proto::LogHeadMsg { tree_size: u64::MAX, root: vec![0xff; 32] }),
    );
    let max = MessageId::from_bytes([0xff; 16]);
    let wide = |n: usize| "\u{10ffff}".repeat(n / 4);
    let mut bodies: Vec<(ContentType, u16, Vec<u8>)> = vec![
        (
            ContentType::LinkPreview,
            1,
            proto::encode(&proto::LinkPreviewBody {
                target: max.as_bytes().to_vec(),
                url: format!("https://{}", "a".repeat(MAX_URL_BYTES - 8)),
                title: wide(MAX_PREVIEW_TITLE_BYTES),
                description: wide(MAX_PREVIEW_DESCRIPTION_BYTES),
                image: manifest(15_000, FileKind::Image, None).encode().to_vec(),
                // Only a Kêr link takes a size and a count.
                ..Default::default()
            }),
        ),
        (
            ContentType::Checklist,
            1,
            proto::encode(&checklist_msg(&ChecklistOp::Create {
                title: wide(MAX_CHECKLIST_TITLE_BYTES),
                items: vec![wide(MAX_CHECKLIST_ITEM_BYTES); MAX_CHECKLIST_NEW_ITEMS],
                others_add: true,
                others_mark: true,
            })),
        ),
        (
            ContentType::Event,
            1,
            proto::encode(&event_msg(&EventOp::Create(EventDetails {
                title: wide(MAX_EVENT_TITLE_BYTES),
                description: Some(wide(MAX_EVENT_DESCRIPTION_BYTES)),
                starts_at_ms: u64::MAX - 1,
                ends_at_ms: Some(u64::MAX),
                all_day: true,
                place: Some(wide(MAX_EVENT_PLACE_BYTES)),
            }))),
        ),
        (
            ContentType::SharedNote,
            1,
            proto::encode(&note_msg(&NoteOp::Update { note: max, update: vec![0xff; MAX_NOTE_UPDATE_BYTES] })),
        ),
        (ContentType::WhiteboardOp, 1, proto::encode(&board_msg(&BoardOps { board: Some(max), ops: vec![stroke(MAX_STROKE_POINTS)] }))),
        (
            ContentType::Attachment,
            2,
            attachment_body_with(
                // The largest thumbnail of a version 3 manifest: one
                // small segment less its link.
                &manifest_media(100_000_000, FileKind::Video, None, Some((86_400_000, 0))),
                Some(&manifest(15_312, FileKind::Image, None)),
                MessageFlags { silent: true, forwarded: true, view_once: true },
                &MediaMeta {
                    alt_text: Some(wide(MAX_ALT_TEXT_BYTES)),
                    album: Some(AlbumRef { first: max, index: MAX_ALBUM_ITEMS - 1, count: MAX_ALBUM_ITEMS }),
                },
            ),
        ),
        (
            ContentType::Attachment,
            2,
            attachment_body_with(
                &manifest_media(2_745_022, FileKind::Voice, None, Some((900_000, 64))),
                None,
                MessageFlags { silent: true, forwarded: true, view_once: true },
                &MediaMeta::default(),
            ),
        ),
    ];
    let marked = Text {
        body: "a".repeat(MAX_TEXT_BYTES),
        format: TextFormat::Markdown,
        reply_to: Some(max),
        thread_root: Some(MessageId::from_bytes([0xfe; 16])),
        mentions: Vec::new(),
        everyone: true,
        flags: MessageFlags { silent: true, forwarded: true, view_once: false },
    };
    bodies.push((ContentType::Text, TEXT_SCHEMA_FLAGS, text_body(&marked)));
    for (t, schema, body) in bodies {
        assert!(body.len() <= max_body(t), "{t:?}: {} bytes", body.len());
        let app = app_message(t, schema, body, &ID, u64::MAX, heads.0.clone(), heads.1.clone());
        let plaintext = proto::encode(&app);
        assert_eq!(decode(&plaintext).err(), None, "{t:?}");
        let mls = group.encrypt(&pa, &a, &plaintext).unwrap();
        assert!(mls.len() <= crate::envelope::ENVELOPE_PAYLOAD_MAX, "{t:?}: {} bytes", mls.len());
    }
}

const KER_LINK: &str = "https://qx.example/k/#ker=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn gift_item(badge: &str, code: Vec<u8>) -> proto::BadgeGiftItem {
    proto::BadgeGiftItem { badge: badge.into(), code }
}

fn gift(items: Vec<proto::BadgeGiftItem>) -> Vec<u8> {
    proto::encode(&proto::BadgeGiftBody { items })
}

fn refused_gift(body: Vec<u8>) {
    assert_eq!(read(&wire(ContentType::BadgeGift, 1, body)), Err(Rejected::Body));
}

#[test]
fn a_gift_of_nine_is_refused() {
    refused_gift(gift((0..9u8).map(|i| gift_item(&format!("b{i}"), vec![i; 16])).collect()));
}

#[test]
fn an_empty_gift_is_refused() {
    refused_gift(Vec::new());
}

#[test]
fn a_bad_badge_name_is_refused() {
    for name in ["", "Bug", "a b", &"a".repeat(33)] {
        refused_gift(gift(vec![gift_item(name, vec![1; 16])]));
    }
}

#[test]
fn the_same_badge_twice_is_refused() {
    refused_gift(gift(vec![gift_item("a", vec![1; 16]), gift_item("a", vec![2; 16])]));
}

#[test]
fn the_same_code_twice_is_refused() {
    refused_gift(gift(vec![gift_item("a", vec![1; 16]), gift_item("b", vec![1; 16])]));
}

#[test]
fn a_code_of_15_or_17_bytes_is_refused() {
    for len in [0, 15, 17] {
        refused_gift(gift(vec![gift_item("a", vec![1; len])]));
    }
}

#[test]
fn a_gift_with_trailing_bytes_is_refused() {
    let good = gift(vec![gift_item("a", vec![1; 16])]);
    assert!(read(&wire(ContentType::BadgeGift, 1, good.clone())).is_ok());
    for tail in [&[0x10, 0x00][..], &[0x10, 0x01], &[0x00]] {
        refused_gift([&good[..], tail].concat());
    }
}

#[test]
fn a_gift_keeps_its_bytes_and_hides_its_codes() {
    let body = [&[0x0a, 21, 0x0a, 1, b'a', 0x12, 16][..], &[0x5a; 16]].concat();
    let content = read(&wire(ContentType::BadgeGift, 1, body.clone())).unwrap();
    assert_eq!(encode_content(&content, ID), Ok((ContentType::BadgeGift, 1, body.clone())));
    let wire_body: proto::BadgeGiftBody = proto::decode(&body).unwrap();
    let debug = format!("{content:?} {wire_body:?} {:?}", crate::model::StoredContent::of(&content));
    assert!(!debug.contains("90, 90") && !debug.to_lowercase().contains("5a5a"), "{debug}");
    let kept = crate::model::StoredContent::of(&content).unwrap().to_app(ID);
    assert_eq!(kept, AppContent::BadgeGift(BadgeGift { items: vec![GiftItem { badge: "a".into(), code: None }], open: true }));
}

#[test]
fn the_largest_gift_fits_one_envelope() {
    let items = (0..8u8).map(|i| GiftItem { badge: format!("{i}{}", "a".repeat(31)), code: Some(GiftCode([i; 16])) }).collect();
    let (_, _, body) = encode_content(&AppContent::BadgeGift(BadgeGift { items, open: true }), ID).unwrap();
    assert_eq!(body.len(), MAX_GIFT_BODY_BYTES);
    assert_eq!(MAX_GIFT_BODY_BYTES, 432);
    const { assert!(MAX_GIFT_BODY_BYTES <= MAX_CONTENT_BYTES) };
}

fn sized(url: &str, size_bucket: u32, count: u32) -> Vec<u8> {
    let body = proto::LinkPreviewBody { target: OTHER.as_bytes().to_vec(), url: url.into(), size_bucket, count, ..Default::default() };
    wire(ContentType::LinkPreview, 1, proto::encode(&body))
}

#[test]
fn a_size_bucket_of_7_is_refused() {
    assert_eq!(read(&sized(KER_LINK, 7, 0)), Err(Rejected::Body));
    assert_eq!(read(&sized(KER_LINK, 256 + 1, 0)), Err(Rejected::Body));
}

#[test]
fn a_count_without_a_bucket_is_refused() {
    assert_eq!(read(&sized(KER_LINK, 0, 612)), Err(Rejected::Body));
}

#[test]
fn a_size_on_an_ordinary_link_is_refused() {
    let link = &KER_LINK[KER_LINK.len() - 43..];
    for url in [
        "https://a.example".to_owned(),
        format!("https://qx.example/g/#group={link}"),
        format!("https://qx.example/x/k/#ker={link}"),
        format!("https://user@qx.example/k/#ker={link}"),
        format!("https:///k/#ker={link}"),
        format!("https://{}/k/#ker={link}", "a".repeat(254)),
    ] {
        assert_eq!(read(&sized(&url, 1, 0)), Err(Rejected::Body), "{url}");
        assert_eq!(read(&sized(&url, 1, 2)), Err(Rejected::Body), "{url}");
        assert!(read(&sized(&url, 0, 0)).is_ok(), "{url}");
    }
}

#[test]
fn a_ker_link_of_42_or_44_characters_carries_no_size() {
    // Also 43 characters that are not the base64url of 32 bytes.
    let not_32 = format!("{}9", &KER_LINK[..KER_LINK.len() - 1]);
    let padded = format!("{}=", &KER_LINK[..KER_LINK.len() - 1]);
    for url in [&KER_LINK[..KER_LINK.len() - 1], &format!("{KER_LINK}A"), &not_32, &padded] {
        assert_eq!(read(&sized(url, 1, 0)), Err(Rejected::Body), "{url}");
        assert!(read(&sized(url, 0, 0)).is_ok(), "{url}");
    }
    assert!(read(&sized(KER_LINK, 6, 612)).is_ok());
    assert!(read(&sized(KER_LINK, 0, 0)).is_ok());
}

#[test]
fn a_ker_preview_with_trailing_bytes_or_an_explicit_zero_is_refused() {
    let body = proto::encode(&proto::LinkPreviewBody { target: OTHER.as_bytes().to_vec(), url: KER_LINK.into(), size_bucket: 2, ..Default::default() });
    assert!(read(&wire(ContentType::LinkPreview, 1, body.clone())).is_ok());
    for tail in [&[0x38, 0x00][..], &[0x40, 0x01], &[0x00]] {
        assert_eq!(read(&wire(ContentType::LinkPreview, 1, [&body[..], tail].concat())), Err(Rejected::Body), "{tail:?}");
    }
    let plain = proto::encode(&proto::LinkPreviewBody { target: OTHER.as_bytes().to_vec(), url: KER_LINK.into(), ..Default::default() });
    assert_eq!(read(&wire(ContentType::LinkPreview, 1, [&plain[..], &[0x30, 0x00]].concat())), Err(Rejected::Body));
}

#[test]
fn a_preview_of_today_keeps_its_bytes() {
    let url = b"https://a.example";
    let body = [&[0x0a, 16][..], OTHER.as_bytes(), &[0x12, 17], url, &[0x1a, 1, b't', 0x22, 1, b'd']].concat();
    let content = read(&wire(ContentType::LinkPreview, 1, body.clone())).unwrap();
    assert_eq!(encode_content(&content, ID), Ok((ContentType::LinkPreview, 1, body)));
}

#[test]
fn the_largest_ker_preview_fits() {
    let link = &KER_LINK[KER_LINK.len() - 43..];
    let content = AppContent::LinkPreview(LinkPreview {
        target: OTHER,
        url: format!("https://{}/k/#ker={link}", "a".repeat(253)),
        title: Some("t".repeat(MAX_PREVIEW_TITLE_BYTES)),
        description: Some("d".repeat(MAX_PREVIEW_DESCRIPTION_BYTES)),
        image: Some(image()),
        size_bucket: Some(6),
        count: Some(u32::MAX),
    });
    let (t, _, body) = encode_content(&content, ID).unwrap();
    assert!(body.len() <= max_body(t), "{}", body.len());
}

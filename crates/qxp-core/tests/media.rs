//! Metadata removal before sealing and the rendering decision on receipt,
//! with hostile files: planted GPS and serial numbers, polyglots, false
//! MIME types, active SVG, broken headers. Fixtures: `tests/data/media`
//! (provenance in `tests/data/README.md`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use async_trait::async_trait;
use futures::future::LocalBoxFuture;
use img_parts::jpeg::{markers, Jpeg};
use img_parts::png::{Png, PngChunk};
use img_parts::webp::WebP;
use img_parts::{Bytes, ImageEXIF};
use proptest::prelude::*;
use qxp_core::attachment::{
    classify, detect, open_file, seal_file, strip_metadata, AttachmentTtl, ClaimedMime, ReplicaCount, ReplicaIndex,
    StripError,
};
use qxp_core::client::{Client, ClientConfig, Platform, Socket};
use qxp_core::model::{DetectedType, FileKind, RenderPolicy};
use qxp_core::{CoreError, Result};
use sha2::{Digest, Sha256};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/media");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(DATA).join(name)).unwrap()
}

/// Values planted by `scripts/gen-media-fixtures.py`.
const PLANTED: &[&[u8]] = &[
    b"ExampleCam",
    b"Model 7",
    b"SN-0042-7731",
    b"2026:10:31",
    b"Alice Example",
    b"Paris",
    b"48,51",
    b"48.8581N",
    b"xpacket",
    b"8BIM",
    b"ICC_PROFILE",
    b"Photoshop",
    b"JFIF",
    b"shot by Alice",
];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn planted_in(bytes: &[u8]) -> Vec<String> {
    PLANTED.iter().filter(|p| contains(bytes, p)).map(|p| String::from_utf8_lossy(p).into_owned()).collect()
}

fn pixels(bytes: &[u8]) -> (u32, u32, Vec<u8>) {
    let img = image::load_from_memory(bytes).unwrap().into_rgba8();
    (img.width(), img.height(), img.into_raw())
}

fn decision(kind: FileKind, bytes: &[u8]) -> (DetectedType, RenderPolicy, String) {
    let d = classify(kind, bytes);
    (d.detected, d.policy, d.blob_type)
}

const OCTET: &str = "application/octet-stream";

#[test]
fn fixtures_are_the_generated_ones() {
    let pinned = [
        ("gps-orient6.jpg", "202882edf21f8eaba7b21456e1912cca5b62b90171710c0c9836b4a56233d312"),
        ("progressive-com-between-scans.jpg", "184abf01a988e120f5b4a67c78efc737816214b7ff91a2252750b11c5a47fc36"),
        ("meta.png", "8cfceec599de34986f834e8d647db80dba84fd24bf993d96567e8b5c300cd910"),
        ("meta.webp", "48bcc8d1e581cda6c286f5df1e214d30bfb6e825a508245c90bc6d9dbae8a051"),
    ];
    for (name, sha) in pinned {
        assert_eq!(hex::encode(Sha256::digest(fixture(name))), sha, "{name}");
    }
}

#[test]
fn gps_jpeg_keeps_only_its_orientation_and_pixels() {
    let dirty = fixture("gps-orient6.jpg");
    // Everything but the PNG comment's position text.
    assert_eq!(planted_in(&dirty).len(), PLANTED.len() - 1, "fixture lost its metadata");
    let clean = strip_metadata(&dirty).unwrap();

    assert_eq!(planted_in(&clean), Vec::<String>::new());
    let jpeg = Jpeg::from_bytes(Bytes::from(clean.clone())).unwrap();
    for s in jpeg.segments() {
        let m = s.marker();
        assert!(
            matches!(m, markers::APP1 | markers::DQT | markers::SOF0 | markers::DHT | markers::SOS),
            "segment {m:#x} left"
        );
    }
    let exif = exif::Reader::new().read_raw(jpeg.exif().unwrap().to_vec()).unwrap();
    let fields: Vec<_> = exif.fields().map(|f| (f.tag, f.value.get_uint(0))).collect();
    assert_eq!(fields, [(exif::Tag::Orientation, Some(6))]);
    assert_eq!(pixels(&clean), pixels(&dirty));
    assert_eq!(strip_metadata(&clean).unwrap(), clean, "not a fixed point");
    assert_eq!(decision(FileKind::Image, &clean), (DetectedType::Jpeg, RenderPolicy::InlineImage, "image/jpeg".into()));
    assert_eq!(decision(FileKind::Image, &dirty).1, RenderPolicy::Refused);
}

#[test]
fn png_keeps_only_rendering_chunks() {
    let dirty = fixture("meta.png");
    let kinds = |b: &[u8]| -> Vec<[u8; 4]> {
        Png::from_bytes(Bytes::copy_from_slice(b)).unwrap().chunks().iter().map(PngChunk::kind).collect()
    };
    for k in [b"iCCP", b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME", b"pHYs", b"prVt"] {
        assert!(kinds(&dirty).contains(k), "fixture lacks {}", String::from_utf8_lossy(k));
    }
    let clean = strip_metadata(&dirty).unwrap();
    assert!(kinds(&clean).iter().all(|k| [b"IHDR", b"IDAT", b"IEND"].contains(&k)), "{:?}", kinds(&clean));
    assert_eq!(planted_in(&clean), Vec::<String>::new());
    assert_eq!(pixels(&clean), pixels(&dirty));
    assert_eq!(strip_metadata(&clean).unwrap(), clean);
    assert_eq!(decision(FileKind::Avatar, &clean), (DetectedType::Png, RenderPolicy::InlineImage, "image/png".into()));
    assert_eq!(decision(FileKind::Avatar, &dirty).1, RenderPolicy::Refused);
}

#[test]
fn webp_loses_exif_xmp_icc_and_their_flags() {
    let dirty = fixture("meta.webp");
    let clean = strip_metadata(&dirty).unwrap();
    let webp = WebP::from_bytes(Bytes::from(clean.clone())).unwrap();
    let ids: Vec<[u8; 4]> = webp.chunks().iter().map(|c| c.id()).collect();
    assert!(ids.iter().all(|id| [*b"VP8X", *b"VP8 ", *b"ALPH"].contains(id)), "{ids:?}");
    if let Some(vp8x) = webp.chunk_by_id(*b"VP8X") {
        assert_eq!(vp8x.content().data().unwrap()[0] & 0b0010_1100, 0, "ICC/EXIF/XMP flag left");
    }
    assert_eq!(planted_in(&clean), Vec::<String>::new());
    assert_eq!(pixels(&clean), pixels(&dirty));
    assert_eq!(strip_metadata(&clean).unwrap(), clean);
    assert_eq!(decision(FileKind::Image, &clean).1, RenderPolicy::InlineImage);
}

#[test]
fn metadata_between_progressive_scans_needs_a_re_encode() {
    let dirty = fixture("progressive-com-between-scans.jpg");
    assert!(contains(&dirty, b"GPS 48.8581N"));
    assert_eq!(strip_metadata(&dirty), Err(StripError::NotStrippable(DetectedType::Jpeg)));
    assert_eq!(decision(FileKind::Image, &dirty).1, RenderPolicy::Refused);
    assert_eq!(CoreError::from(StripError::NotStrippable(DetectedType::Jpeg)), CoreError::Unsupported);
}

/// Empty ZIP: just the end of central directory record.
const EMPTY_ZIP: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const HTML: &[u8] = b"<html><body><script>window.__pwned=1</script></body></html>";

fn clean(name: &str) -> Vec<u8> {
    strip_metadata(&fixture(name)).unwrap()
}

#[test]
fn polyglots_take_the_type_of_their_head_and_are_never_shown() {
    let jpeg = clean("gps-orient6.jpg");
    let png = clean("meta.png");
    let webp = clean("meta.webp");
    let appended = [
        (DetectedType::Jpeg, [jpeg.as_slice(), EMPTY_ZIP].concat(), jpeg.clone()),
        (DetectedType::Png, [png.as_slice(), HTML].concat(), png.clone()),
        (DetectedType::Webp, [webp.as_slice(), EMPTY_ZIP].concat(), webp.clone()),
    ];
    for (head, poly, clean) in appended {
        assert_eq!(detect(&poly), head);
        assert_eq!(strip_metadata(&poly).unwrap(), clean, "{head:?}: tail kept");
        assert_eq!(decision(FileKind::Image, &poly), (head, RenderPolicy::Refused, OCTET.into()));
        assert_eq!(decision(FileKind::File, &poly), (head, RenderPolicy::DownloadOnly, OCTET.into()));
    }

    // HTML inside a text chunk, before the image data.
    let mut with_text = Png::from_bytes(Bytes::from(png.clone())).unwrap();
    with_text.chunks_mut().insert(1, PngChunk::new(*b"tEXt", Bytes::from([b"c\0", HTML].concat())));
    let with_text = with_text.encoder().bytes().to_vec();
    assert_eq!(decision(FileKind::Image, &with_text).1, RenderPolicy::Refused);
    assert_eq!(strip_metadata(&with_text).unwrap(), png);

    // GIFAR: a GIF that is also a JAR. GIF is never stripped in the core.
    let gifar = [&b"GIF89a\x01\0\x01\0\0\0\0;"[..], EMPTY_ZIP].concat();
    assert_eq!(detect(&gifar), DetectedType::Gif);
    assert_eq!(strip_metadata(&gifar), Err(StripError::NotStrippable(DetectedType::Gif)));
    assert_eq!(decision(FileKind::Image, &gifar).1, RenderPolicy::Refused);

    // An HTML page with an image after it is HTML.
    let page = [HTML, png.as_slice()].concat();
    assert_eq!(decision(FileKind::Image, &page), (DetectedType::Html, RenderPolicy::Refused, OCTET.into()));
    assert_eq!(decision(FileKind::File, &page), (DetectedType::Html, RenderPolicy::DownloadOnly, OCTET.into()));
}

const SVG_NS: &str = r#"xmlns="http://www.w3.org/2000/svg""#;

fn seal_and_open(plain: &[u8], kind: FileKind, claimed: &str) -> (FileKind, Vec<u8>) {
    let mime = ClaimedMime::parse(claimed).unwrap();
    let sealed = seal_file(plain, kind, mime, None, ReplicaCount::ONE, 1_761_264_000_000, AttachmentTtl::DEFAULT)
        .unwrap();
    let chunks: Vec<&[u8]> = sealed.chunks.iter().map(|c| c.content.as_slice()).collect();
    let opened = open_file(&sealed.manifest, ReplicaIndex::new(0), &chunks).unwrap();
    assert_eq!(sealed.manifest.claimed_mime().as_str(), claimed);
    (sealed.manifest.kind(), opened.to_vec())
}

#[test]
fn the_claimed_mime_type_never_decides() {
    let script_svg = format!(r#"<svg {SVG_NS} onload="window.__pwned=1"><rect/></svg>"#);
    let cases: [(&[u8], FileKind, &str, RenderPolicy); 5] = [
        (script_svg.as_bytes(), FileKind::Image, "image/png", RenderPolicy::Refused),
        (HTML, FileKind::Image, "image/jpeg", RenderPolicy::Refused),
        (HTML, FileKind::File, "image/jpeg", RenderPolicy::DownloadOnly),
        (EMPTY_ZIP, FileKind::Avatar, "image/webp", RenderPolicy::Refused),
        (&b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"[..], FileKind::Video, "video/mp4", RenderPolicy::Refused),
    ];
    for (plain, kind, claimed, policy) in cases {
        let (kind, opened) = seal_and_open(plain, kind, claimed);
        let d = classify(kind, &opened);
        assert_eq!((d.policy, d.blob_type.as_str()), (policy, OCTET), "{claimed} {kind:?}");
    }
}

#[test]
fn svg_is_previewed_only_when_inert_and_only_as_an_image() {
    let inert = format!(r##"<svg {SVG_NS}><defs><linearGradient id="g"/></defs><rect fill="url(#g)"/></svg>"##);
    assert_eq!(
        decision(FileKind::Image, inert.as_bytes()),
        (DetectedType::Svg, RenderPolicy::InlineImage, "image/svg+xml".into())
    );
    assert_eq!(decision(FileKind::Avatar, inert.as_bytes()).1, RenderPolicy::Refused, "avatars are raster only");
    assert_eq!(decision(FileKind::File, inert.as_bytes()).1, RenderPolicy::DownloadOnly);
    assert_eq!(strip_metadata(inert.as_bytes()), Err(StripError::NotStrippable(DetectedType::Svg)));

    for body in [
        "<script>window.__pwned=1</script>",
        r#"<image href="https://tracker.example/p.png"/>"#,
        r#"<rect style="fill:url(https://tracker.example/f)"/>"#,
        r#"<foreignObject><iframe src="https://tracker.example"/></foreignObject>"#,
    ] {
        let doc = format!("<?xml version=\"1.0\"?><svg {SVG_NS}>{body}</svg>");
        assert_eq!(detect(doc.as_bytes()), DetectedType::Svg, "{body}");
        assert_eq!(decision(FileKind::Image, doc.as_bytes()).1, RenderPolicy::Refused, "{body}");
        assert_eq!(decision(FileKind::File, doc.as_bytes()).1, RenderPolicy::DownloadOnly, "{body}");
    }
}

/// An ISO BMFF `ftyp` box with major brand `brand`, padded past the 256
/// bytes `infer` needs for WebM.
fn ftyp(brand: &[u8; 4]) -> Vec<u8> {
    let mut b = [&[0u8, 0, 0, 0x18][..], b"ftyp", brand, &[0, 0, 0, 0], brand, b"isom"].concat();
    b.resize(300, 0);
    b
}

fn webm() -> Vec<u8> {
    let mut b = [&[0x1a, 0x45, 0xdf, 0xa3, 0x9f][..], &[0x42, 0x82, 0x84], b"webm"].concat();
    b.resize(300, 0);
    b
}

#[test]
fn media_kinds_accept_only_their_formats() {
    let ogg = [&b"OggS\0\x02"[..], &[0; 22], b"\x13OpusHead"].concat();
    let png = clean("meta.png");
    let memo = qxp_core::attachment::pack_voice(qxp_core::model::VoiceBitrate::Kbps16, &[9; 400], &[40; 10]).unwrap();
    let cases = [
        (FileKind::Video, ftyp(b"isom"), DetectedType::Mp4, RenderPolicy::InlineVideo, "video/mp4"),
        (FileKind::Video, webm(), DetectedType::Webm, RenderPolicy::InlineVideo, "video/webm"),
        (FileKind::Audio, webm(), DetectedType::Webm, RenderPolicy::InlineAudio, "audio/webm"),
        (FileKind::Audio, ftyp(b"M4A "), DetectedType::M4a, RenderPolicy::InlineAudio, "audio/mp4"),
        (FileKind::Audio, ogg.clone(), DetectedType::Ogg, RenderPolicy::InlineAudio, "audio/ogg"),
        // A voice memo is our constant-bitrate container only: Ogg Opus
        // may be VBR.
        (FileKind::Voice, ogg.clone(), DetectedType::Ogg, RenderPolicy::Refused, OCTET),
        (FileKind::Voice, memo.clone(), DetectedType::VoiceMemo, RenderPolicy::VoiceMemo, OCTET),
        (FileKind::Voice, memo[..memo.len() - 1].to_vec(), DetectedType::VoiceMemo, RenderPolicy::Refused, OCTET),
        (FileKind::Audio, memo.clone(), DetectedType::VoiceMemo, RenderPolicy::Refused, OCTET),
        (FileKind::File, memo, DetectedType::VoiceMemo, RenderPolicy::DownloadOnly, OCTET),
        (FileKind::Video, ftyp(b"qt  "), DetectedType::QuickTime, RenderPolicy::Refused, OCTET),
        (FileKind::Video, png.clone(), DetectedType::Png, RenderPolicy::Refused, OCTET),
        (FileKind::Image, ftyp(b"isom"), DetectedType::Mp4, RenderPolicy::Refused, OCTET),
        (FileKind::Voice, webm(), DetectedType::Webm, RenderPolicy::Refused, OCTET),
        (FileKind::Image, ftyp(b"heic"), DetectedType::Heif, RenderPolicy::Refused, OCTET),
        (FileKind::File, ftyp(b"heic"), DetectedType::Heif, RenderPolicy::DownloadOnly, OCTET),
        (FileKind::File, png, DetectedType::Png, RenderPolicy::DownloadOnly, OCTET),
    ];
    for (kind, bytes, detected, policy, blob) in cases {
        assert_eq!(decision(kind, &bytes), (detected, policy, blob.to_owned()), "{kind:?} {detected:?}");
    }
    assert_eq!(strip_metadata(&ftyp(b"heic")), Err(StripError::NotStrippable(DetectedType::Heif)));
    assert_eq!(strip_metadata(b"%PDF-1.7\n"), Err(StripError::NotStrippable(DetectedType::Pdf)));
}

#[test]
fn malformed_and_oversized_headers_are_refused() {
    let jpeg = clean("gps-orient6.jpg");
    let png = clean("meta.png");
    let webp = clean("meta.webp");
    let png_chunk = |kind: &[u8; 4], len: u32| [&png[..8], &len.to_be_bytes(), kind, &[0; 8]].concat();
    let mut bad_crc = png.clone();
    bad_crc[29] ^= 1;
    let mut riff_too_long = webp.clone();
    riff_too_long[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let sos = jpeg.windows(2).position(|w| w == [0xFF, markers::SOS]).unwrap();
    let mut short_table = jpeg[..sos].to_vec();
    short_table.extend_from_slice(&jpeg[sos..sos + 2 + 12]);
    short_table.extend_from_slice(&[0x12, 0x34, 0xFF, markers::DHT, 0x00, 0x01, 0xFF, markers::EOI]);
    let mut sof_in_scans = jpeg[..jpeg.len() - 2].to_vec();
    sof_in_scans.extend_from_slice(&[0xFF, markers::SOF0, 0, 2, 0xFF, markers::EOI]);

    let cases: [(&str, Vec<u8>); 10] = [
        ("jpeg segment past the end", b"\xFF\xD8\xFF\xE1\xFF\xFF\x45\x78".to_vec()),
        ("jpeg without scan", b"\xFF\xD8\xFF\xDB\x00\x03\x00\xFF\xD9".to_vec()),
        ("jpeg cut inside its scan", jpeg[..jpeg.len() - 10].to_vec()),
        ("jpeg table length < 2 after a scan", short_table),
        ("jpeg frame header after a scan", sof_in_scans),
        ("png chunk of 4 GiB", png_chunk(b"IDAT", u32::MAX)),
        ("png bad crc", bad_crc),
        ("png without IEND", png[..png.len() - 12].to_vec()),
        ("webp RIFF of 4 GiB", riff_too_long),
        ("webp without image data", b"RIFF\x0c\0\0\0WEBPANIM\0\0\0\0".to_vec()),
    ];
    for (what, bytes) in cases {
        assert_eq!(strip_metadata(&bytes), Err(StripError::Malformed), "{what}");
        assert_eq!(decision(FileKind::Image, &bytes).1, RenderPolicy::Refused, "{what}");
    }

    let mut unknown_critical = Png::from_bytes(Bytes::from(png.clone())).unwrap();
    unknown_critical.chunks_mut().insert(1, PngChunk::new(*b"ZZZZ", Bytes::from_static(b"x")));
    assert_eq!(strip_metadata(&unknown_critical.encoder().bytes()), Err(StripError::Malformed));
    assert_eq!(detect(b""), DetectedType::Other);
    assert_eq!(strip_metadata(b""), Err(StripError::NotStrippable(DetectedType::Other)));
    assert_eq!(CoreError::from(StripError::Malformed), CoreError::Invalid);
}

/// A platform without network: classification needs none.
struct Offline;

#[async_trait(?Send)]
impl Platform for Offline {
    async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
        Err(CoreError::Network("offline"))
    }
    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("offline"))
    }
    fn now_ms(&self) -> u64 {
        1_761_264_000_000
    }
    fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

#[test]
fn the_client_counts_every_refused_file() {
    let config: ClientConfig = serde_json::from_slice(
        &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/v1/client-config.json")).unwrap(),
    )
    .unwrap();
    let mut client = Client::new(config, Box::new(Offline), None).unwrap();
    assert_eq!(client.render_decision(FileKind::Image, HTML).policy, RenderPolicy::Refused);
    assert_eq!(client.render_decision(FileKind::File, HTML).policy, RenderPolicy::DownloadOnly);
    assert_eq!(client.render_decision(FileKind::Image, &clean("meta.png")).policy, RenderPolicy::InlineImage);
    assert_eq!(client.render_decision(FileKind::Voice, &clean("meta.png")).policy, RenderPolicy::Refused);
    assert_eq!(client.diagnostics().drops.attachments_refused, 2);
}

fn mutated(base: Vec<u8>, edits: Vec<(prop::sample::Index, u8)>, cut: prop::sample::Index) -> Vec<u8> {
    let mut b = base;
    for (at, byte) in edits {
        let i = at.index(b.len());
        b[i] = byte;
    }
    b.truncate(cut.index(b.len() + 1).max(1));
    b
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever comes in, a successful strip yields a fixed point of the
    /// same type that recipients accept as an image.
    #[test]
    fn stripped_output_is_a_fixed_point(
        which in 0usize..4,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        cut in any::<prop::sample::Index>(),
    ) {
        let name = ["gps-orient6.jpg", "meta.png", "meta.webp", "progressive-com-between-scans.jpg"][which];
        let input = mutated(fixture(name), edits, cut);
        if let Ok(out) = strip_metadata(&input) {
            prop_assert_eq!(strip_metadata(&out), Ok(out.clone()));
            prop_assert_eq!(detect(&out), detect(&input));
            prop_assert_eq!(classify(FileKind::Image, &out).policy, RenderPolicy::InlineImage);
        }
    }

    #[test]
    fn arbitrary_bytes_never_render_with_a_foreign_type(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        for kind in FileKind::ALL {
            let d = classify(kind, &bytes);
            if matches!(d.policy, RenderPolicy::DownloadOnly | RenderPolicy::Refused) {
                prop_assert_eq!(d.blob_type.as_str(), OCTET);
            }
            if kind == FileKind::File {
                prop_assert_eq!(d.policy, RenderPolicy::DownloadOnly);
            }
        }
        if let Ok(out) = strip_metadata(&bytes) {
            prop_assert_eq!(strip_metadata(&out), Ok(out.clone()));
        }
    }

    /// A forbidden construct anywhere in an inert drawing makes it active.
    #[test]
    fn svg_with_any_active_part_is_refused(
        before in "[a-z0-9 ]{0,40}",
        token in prop::sample::select(vec!["<script>", " onload=", "href=\"http://x\"", "url(http://x)", "<!ENTITY", "javascript:", "@import"]),
        after in "[a-z0-9 ]{0,40}",
    ) {
        let doc = format!("<svg {SVG_NS}><text>{before}{token}{after}</text></svg>");
        prop_assert_eq!(classify(FileKind::Image, doc.as_bytes()).policy, RenderPolicy::Refused);
    }
}

/// A few hundred bytes that would take gigabytes to decode.
#[test]
fn an_image_that_lies_about_its_size_is_refused_before_any_decoding() {
    use qxp_core::attachment::{image_pixels, showable_preview, MAX_IMAGE_PIXELS};
    let shown = |b: &[u8]| classify(FileKind::Image, b).policy == RenderPolicy::InlineImage;
    // Where the height then the width stand: after the start of frame.
    let jpeg = clean("gps-orient6.jpg");
    let sof = jpeg.windows(2).position(|w| matches!(w, [0xff, 0xc0 | 0xc2])).unwrap();
    let sized = |h: u16, w: u16| {
        let mut b = jpeg.clone();
        b[sof + 5..sof + 7].copy_from_slice(&h.to_be_bytes());
        b[sof + 7..sof + 9].copy_from_slice(&w.to_be_bytes());
        b
    };
    assert!(shown(&jpeg));
    assert!(shown(&sized(6_120, 8_160)), "a 50 megapixel photo");
    for (h, w) in [(65_535, 65_535), (8_001, 8_000), (0, 8_000)] {
        assert!(!shown(&sized(h, w)), "{h} x {w}");
    }
    // Small first, huge second: the largest counts.
    let frame = |b: &[u8]| b[sof..sof + 2 + usize::from(u16::from_be_bytes([b[sof + 2], b[sof + 3]]))].to_vec();
    let mut two = jpeg.clone();
    two.splice(sof..sof, frame(&jpeg));
    assert_eq!(image_pixels(&two), image_pixels(&jpeg));
    let huge = frame(&sized(65_535, 65_535));
    two.splice(sof + huge.len()..sof + 2 * huge.len(), huge);
    assert!(image_pixels(&two).unwrap() > MAX_IMAGE_PIXELS);

    let mut png = clean("meta.png");
    assert_eq!(image_pixels(&png), Some(u64::from(png[19]) * u64::from(png[23])));
    png[16..24].copy_from_slice(&[0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff]);
    assert_eq!(image_pixels(&png), Some(65_535 * 65_535));
    png[16..24].fill(0xff);
    assert!(image_pixels(&png).unwrap() > MAX_IMAGE_PIXELS);

    // A small canvas over a large frame.
    let chunk = |name: &[u8], data: &[u8]| [name, &(data.len() as u32).to_le_bytes(), data].concat();
    let frame = chunk(b"VP8L", &[0x2f, 0xff, 0xff, 0xff, 0x0f, 0]);
    let body = [&b"WEBP"[..], &chunk(b"VP8X", &[0, 0, 0, 0, 9, 0, 0, 9, 0, 0]), &frame].concat();
    assert_eq!(image_pixels(&chunk(b"RIFF", &body)), Some(16_384 * 16_384));
    assert_eq!(image_pixels(&clean("meta.webp")), Some(200));

    assert!(showable_preview(&jpeg));
    assert!(!showable_preview(&sized(1_001, 1_000)), "a preview is decoded without a tap");
    assert_eq!(image_pixels(b"\xff\xd8\xff"), None);
}

#[test]
fn webp_sizes_come_from_the_first_chunk() {
    use qxp_core::attachment::webp_size;
    // VP8X canvas of the fixture: 20 × 10, before and after stripping.
    assert_eq!(webp_size(&fixture("meta.webp")), Some((20, 10)));
    assert_eq!(webp_size(&clean("meta.webp")), Some((20, 10)));
    // A lossless header: 14-bit width and height minus one.
    let bits: u32 = (511 & 0x3fff) | ((299 & 0x3fff) << 14);
    let vp8l = [b"RIFF".as_slice(), &[0; 4], b"WEBPVP8L", &[5, 0, 0, 0, 0x2f], &bits.to_le_bytes()].concat();
    assert_eq!(webp_size(&vp8l), Some((512, 300)));
    for bad in [fixture("meta.png"), b"RIFF\0\0\0\0WEBPVP8 ".to_vec(), Vec::new()] {
        assert_eq!(webp_size(&bad), None);
    }
}

/// Found by fuzzing `media_strip`: a JPEG whose frame header is lost
/// between stray bytes was cleaned and sent, then refused by everyone.
#[test]
fn an_image_recipients_would_refuse_is_refused_before_it_leaves() {
    assert_eq!(strip_metadata(&fixture("stray_segment_bytes.jpg")), Err(StripError::Malformed));
}

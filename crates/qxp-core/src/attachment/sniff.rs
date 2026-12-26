//! Type re-determination of a received file and the rendering decision.
//!
//! Binary formats are matched by their magic bytes with `infer` 0.22.0
//! (<https://github.com/bojand/infer>, MIT), text formats
//! by `infer`'s WHATWG MIME sniffing rules for HTML and XML and by our own
//! SVG recognizer. The checks run in a fixed order and the first match
//! wins, so a polyglot takes the type of its leading bytes (a JPEG with an
//! appended ZIP is a JPEG, a GIF with an appended JAR is a GIF). That is
//! safe because an image is only shown when its bytes are exactly what
//! `strip_metadata` writes: nothing after the end of the image and no
//! metadata block where a second document could hide.
//!
//! The sender's MIME type and file name never enter the decision, and
//! neither does a size it announces: the pixels are those the decoder will
//! allocate, read from the image itself ([`image_pixels`]).

use super::strip::strip_metadata;
use super::svg::{self, Svg};
use crate::model::{DetectedType, FileKind, RenderDecision, RenderPolicy};

/// Pixels of an image shown: a decoder needs 4 bytes each, whatever the
/// file weighs (a few kilobytes can announce 65 535 x 65 535). A 50
/// megapixel photo passes.
pub const MAX_IMAGE_PIXELS: u64 = 64_000_000;
/// Pixels of a preview, decoded without a tap; ours have at most 320 x 320.
pub const MAX_PREVIEW_PIXELS: u64 = 1_000_000;

type Magic = fn(&[u8]) -> bool;

/// First match in this order wins (see the module documentation).
#[must_use]
pub fn detect(bytes: &[u8]) -> DetectedType {
    use infer::{archive, audio, image, text, video};
    let binary: [(Magic, DetectedType); 14] = [
        (image::is_jpeg, DetectedType::Jpeg),
        (image::is_png, DetectedType::Png),
        (image::is_gif, DetectedType::Gif),
        (image::is_webp, DetectedType::Webp),
        (image::is_avif, DetectedType::Avif),
        (image::is_heif, DetectedType::Heif),
        (audio::is_m4a, DetectedType::M4a),
        (video::is_mp4, DetectedType::Mp4),
        (video::is_m4v, DetectedType::Mp4),
        (video::is_mov, DetectedType::QuickTime),
        (video::is_webm, DetectedType::Webm),
        (audio::is_ogg, DetectedType::Ogg),
        (archive::is_pdf, DetectedType::Pdf),
        (archive::is_zip, DetectedType::Zip),
    ];
    if super::voice::looks_like_voice(bytes) {
        return DetectedType::VoiceMemo;
    }
    if let Some(&(_, found)) = binary.iter().find(|(is, _)| is(bytes)) {
        return found;
    }
    if svg::recognize(bytes).is_some() {
        DetectedType::Svg
    } else if text::is_html(bytes) {
        DetectedType::Html
    } else if text::is_xml(bytes) {
        DetectedType::Xml
    } else {
        DetectedType::Other
    }
}

const OCTET_STREAM: &str = "application/octet-stream";

/// Decides how a received file may be shown. `bytes` is the whole
/// plaintext for images and voice memos (they are shown only once
/// complete and checked whole); for video and audio the first segment is
/// enough.
///
/// A `File` is always a download. A media kind must hold a format of that
/// kind (a voice memo only our constant-bitrate container); an image must also be a fixed point of `strip_metadata` (or an
/// inert SVG, shown through `<img>` only) of at most
/// [`MAX_IMAGE_PIXELS`], otherwise it is refused.
#[must_use]
pub fn classify(kind: FileKind, bytes: &[u8]) -> RenderDecision {
    use DetectedType as T;
    use FileKind as K;
    use RenderPolicy as P;
    let detected = detect(bytes);
    let image = matches!(kind, K::Image | K::Avatar);
    let (policy, blob_type) = match (kind, detected) {
        (K::File, _) => (P::DownloadOnly, OCTET_STREAM),
        (_, T::Jpeg) if image && canonical(bytes) => (P::InlineImage, "image/jpeg"),
        (_, T::Png) if image && canonical(bytes) => (P::InlineImage, "image/png"),
        (_, T::Webp) if image && canonical(bytes) => (P::InlineImage, "image/webp"),
        (K::Image, T::Svg) if svg::recognize(bytes) == Some(Svg::Inert) => (P::InlineImage, "image/svg+xml"),
        (K::Video, T::Mp4) => (P::InlineVideo, "video/mp4"),
        (K::Video, T::Webm) => (P::InlineVideo, "video/webm"),
        (K::Voice, T::VoiceMemo) if super::voice::parse_voice(bytes).is_ok() => (P::VoiceMemo, OCTET_STREAM),
        (K::Audio, T::Ogg) => (P::InlineAudio, "audio/ogg"),
        (K::Audio, T::M4a | T::Mp4) => (P::InlineAudio, "audio/mp4"),
        (K::Audio, T::Webm) => (P::InlineAudio, "audio/webm"),
        _ => (P::Refused, OCTET_STREAM),
    };
    RenderDecision { detected, policy, blob_type: blob_type.to_owned() }
}

/// Width and height of a WebP image, from its first chunk (`VP8X`
/// canvas, `VP8 ` key frame or `VP8L` header); `None` when not readable.
#[must_use]
pub fn webp_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.get(..4)? != b"RIFF" || bytes.get(8..12)? != b"WEBP" {
        return None;
    }
    webp_chunk_size(bytes.get(12..16)?, bytes.get(20..)?)
}

fn le(bytes: &[u8]) -> u32 {
    bytes.iter().rev().fold(0u32, |acc, &x| (acc << 8) | u32::from(x))
}

fn webp_chunk_size(name: &[u8], data: &[u8]) -> Option<(u32, u32)> {
    match name {
        b"VP8X" => Some((le(data.get(4..7)?) + 1, le(data.get(7..10)?) + 1)),
        b"VP8 " if data.get(3..6)? == [0x9d, 0x01, 0x2a] => {
            Some((le(data.get(6..8)?) & 0x3fff, le(data.get(8..10)?) & 0x3fff))
        }
        b"VP8L" if *data.first()? == 0x2f => {
            let bits = le(data.get(1..5)?);
            Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
        }
        _ => None,
    }
}

/// Pixels a decoder may allocate for a JPEG, PNG or WebP image: the largest
/// size any of its headers gives, so one small and one huge header do not
/// pass as small. `None` when no size is readable.
#[must_use]
pub fn image_pixels(bytes: &[u8]) -> Option<u64> {
    let be = |at: usize, n: usize| Some(bytes.get(at..at.checked_add(n)?)?.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)));
    match detect(bytes) {
        DetectedType::Png => be(16, 4)?.checked_mul(be(20, 4)?),
        DetectedType::Jpeg => {
            let (mut at, mut most) = (2usize, None);
            while let Some(skip) = bytes.get(at..)?.iter().position(|&b| b == 0xff) {
                at += skip + 1;
                match bytes.get(at) {
                    // A stuffed byte, a fill byte, a marker without a length.
                    Some(0x00 | 0xff | 0x01 | 0xd0..=0xd8) => {}
                    Some(0xd9) | None => break,
                    Some(marker) => {
                        // Start of frame: every 0xCn but the tables 4, 8 and 12.
                        if matches!(marker, 0xc0..=0xcf) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
                            most = most.max(be(at + 4, 2)?.checked_mul(be(at + 6, 2)?));
                        }
                        at += 1 + usize::try_from(be(at + 1, 2)?).ok()?;
                    }
                }
            }
            most
        }
        DetectedType::Webp => {
            let (mut at, mut most) = (12usize, None);
            while let (Some(name), Some(len)) = (bytes.get(at..at + 4), bytes.get(at + 4..at + 8)) {
                let data = bytes.get(at + 8..)?;
                let size = if name == b"ANMF" {
                    Some((le(data.get(6..9)?) + 1, le(data.get(9..12)?) + 1))
                } else {
                    webp_chunk_size(name, data)
                };
                most = most.max(size.map(|(w, h)| u64::from(w) * u64::from(h)));
                let len = le(len) as usize;
                at = at.checked_add(8)?.checked_add(len)?.checked_add(len % 2)?;
            }
            most
        }
        _ => None,
    }
}

/// Whether a preview may be shown, or sent.
#[must_use]
pub fn showable_preview(bytes: &[u8]) -> bool {
    classify(FileKind::Image, bytes).policy == RenderPolicy::InlineImage && within(bytes, MAX_PREVIEW_PIXELS)
}

fn within(bytes: &[u8], most: u64) -> bool {
    image_pixels(bytes).is_some_and(|p| (1..=most).contains(&p))
}

/// An image as `strip_metadata` writes it, that a device can decode.
fn canonical(bytes: &[u8]) -> bool {
    within(bytes, MAX_IMAGE_PIXELS) && strip_metadata(bytes).is_ok_and(|clean| clean == bytes)
}

//! Removal of hidden details (EXIF with GPS position and serial numbers,
//! XMP, IPTC, ICC profiles, comments, text chunks, trailing data) from
//! JPEG, PNG and WebP before a file is sealed.
//!
//! Containers are parsed with `img-parts` 0.4.1
//! (<https://github.com/paolobarbolini/img-parts>, MIT OR Apache-2.0),
//! the JPEG orientation is read with `kamadak-exif`
//! 0.6.1 (<https://github.com/kamadak/exif-rs>, BSD-2-Clause); the pixels
//! are never decoded or re-encoded. Each format keeps an allow-list of the
//! structures a decoder needs and drops everything else, so an unknown or
//! future metadata block is dropped too.
//! Formats that can only be cleaned by re-encoding the pixels (GIF, HEIF,
//! AVIF, a JPEG with metadata between its scans) are `NotStrippable`: the
//! client re-encodes them through a canvas or sends them as a plain file
//! after telling the user what remains.

use img_parts::jpeg::{markers, Jpeg};
use img_parts::png::Png;
use img_parts::riff::RiffContent;
use img_parts::webp::{WebP, CHUNK_ALPH, CHUNK_ANIM, CHUNK_ANMF, CHUNK_VP8, CHUNK_VP8L, CHUNK_VP8X};
use img_parts::{Bytes, ImageEXIF};

use super::sniff::{detect, image_pixels, MAX_IMAGE_PIXELS};
use super::types::MAX_FILE_LEN;
use crate::model::DetectedType;
use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StripError {
    /// The format is known but cannot be cleaned without re-encoding.
    #[error("metadata cannot be removed from this format")]
    NotStrippable(DetectedType),
    /// The bytes claim a supported format but do not parse as one.
    #[error("image malformed")]
    Malformed,
    #[error("file too large")]
    TooLarge,
}

impl From<StripError> for CoreError {
    fn from(e: StripError) -> Self {
        match e {
            StripError::NotStrippable(_) => Self::Unsupported,
            StripError::Malformed => Self::Invalid,
            StripError::TooLarge => Self::TooLarge,
        }
    }
}

/// Returns `bytes` without metadata. The output is a fixed point:
/// stripping it again returns the same bytes, which is what recipients
/// check before showing an image (`classify`).
///
/// # Errors
/// `NotStrippable` for every format other than JPEG, PNG and WebP, and for
/// a JPEG with application data between its scans; `Malformed` when the
/// container does not parse or gives no size; `TooLarge` past 100 MB or
/// [`MAX_IMAGE_PIXELS`].
pub fn strip_metadata(bytes: &[u8]) -> Result<Vec<u8>, StripError> {
    if bytes.len() as u64 > MAX_FILE_LEN {
        return Err(StripError::TooLarge);
    }
    let clean = match detect(bytes) {
        DetectedType::Jpeg => strip_jpeg(bytes),
        DetectedType::Png => strip_png(bytes),
        DetectedType::Webp => strip_webp(bytes),
        other => Err(StripError::NotStrippable(other)),
    }?;
    // Recipients refuse an image without a readable size, or over the
    // limit: the sender learns it here, before it leaves.
    match image_pixels(&clean) {
        None | Some(0) => Err(StripError::Malformed),
        Some(pixels) if pixels > MAX_IMAGE_PIXELS => Err(StripError::TooLarge),
        Some(_) => Ok(clean),
    }
}

/// APP14 "Adobe" segment: 5-byte name, version, two flag words and the
/// colour transform byte that CMYK and YCCK decoders need.
const ADOBE_APP14_LEN: usize = 12;

fn jpeg_segment_kept(marker: u8, contents: &[u8]) -> bool {
    match marker {
        markers::SOF0..=markers::SOF3
        | markers::SOF5..=markers::SOF7
        | markers::SOF9..=markers::SOF11
        | markers::SOF13..=markers::SOF15
        | markers::DHT
        | markers::DAC
        | markers::DQT
        | markers::DRI
        | markers::SOS => true,
        markers::APP14 => contents.len() == ADOBE_APP14_LEN && contents.starts_with(b"Adobe"),
        // APP0 (JFIF, whose thumbnail can show the uncropped picture),
        // APP1 (EXIF, XMP), APP2 (ICC, MPF), APP13 (IPTC), COM, the rest.
        _ => false,
    }
}

fn strip_jpeg(bytes: &[u8]) -> Result<Vec<u8>, StripError> {
    let mut jpeg = Jpeg::from_bytes(Bytes::copy_from_slice(bytes)).map_err(|_| StripError::Malformed)?;
    let orientation = jpeg.exif().and_then(|tiff| orientation(tiff.to_vec()));
    jpeg.segments_mut().retain(|s| jpeg_segment_kept(s.marker(), s.contents()));
    // Browsers rotate a JPEG by its EXIF orientation; without it a phone
    // photo shows sideways. Only that one value is written back.
    if let Some(o) = orientation {
        jpeg.set_exif(Some(Bytes::copy_from_slice(&orientation_exif(o))));
    }
    let Some(sos) = jpeg.segments().iter().position(|s| s.marker() == markers::SOS) else {
        return Err(StripError::Malformed);
    };
    // img-parts keeps everything after the first scan header as that
    // segment's entropy: the remaining scans, EOI, and whatever follows
    // (MPF secondary images with their own EXIF, an appended archive).
    let header_len = 2 + jpeg.segments()[..=sos].iter().map(|s| s.len()).sum::<usize>();
    let mut out = jpeg.encoder().bytes().to_vec();
    let end = header_len + image_end(&out[header_len..])?;
    out.truncate(end);
    Ok(out)
}

/// EXIF orientation 2 to 8 (1 is the default and needs no EXIF).
fn orientation(tiff: Vec<u8>) -> Option<u16> {
    let exif = exif::Reader::new().read_raw(tiff).ok()?;
    let o = exif.get_field(exif::Tag::Orientation, exif::In::PRIMARY)?.value.get_uint(0)?;
    u16::try_from(o).ok().filter(|o| (2..=8).contains(o))
}

/// TIFF big-endian header and an IFD0 holding only Orientation (SHORT),
/// no next IFD (TIFF 6.0 §2, EXIF 2.3 §4.6.2).
fn orientation_exif(o: u16) -> [u8; 26] {
    let mut tiff = *b"MM\0\x2a\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\0\0\0\0\0\0\0";
    tiff[18..20].copy_from_slice(&o.to_be_bytes());
    tiff
}

/// Offset just past the EOI marker in the data after the first scan
/// header (ITU-T T.81 §B.1.1.2: in entropy-coded data `FF 00` is a stuffed
/// byte, `FF D0..D7` a restart marker, `FF FF` fill; any other `FF xx` is
/// a marker). Only the segments that may sit between progressive scans are
/// allowed; an APPn or COM there is metadata this function cannot drop
/// without rewriting the scans.
fn image_end(scans: &[u8]) -> Result<usize, StripError> {
    let mut i = 0;
    loop {
        let ff = i + scans[i..].iter().position(|&b| b == 0xFF).ok_or(StripError::Malformed)?;
        let marker = *scans.get(ff + 1).ok_or(StripError::Malformed)?;
        match marker {
            0x00 | markers::RST0..=markers::RST7 => i = ff + 2,
            0xFF => i = ff + 1,
            markers::EOI => return Ok(ff + 2),
            markers::SOS | markers::DHT | markers::DQT | markers::DRI | markers::DAC | markers::DNL => {
                let len = scans.get(ff + 2..ff + 4).ok_or(StripError::Malformed)?;
                let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                if len < 2 || ff + 2 + len > scans.len() {
                    return Err(StripError::Malformed);
                }
                i = ff + 2 + len;
            }
            markers::APP0..=markers::APP15 | markers::COM => {
                return Err(StripError::NotStrippable(DetectedType::Jpeg))
            }
            _ => return Err(StripError::Malformed),
        }
    }
}

/// Chunks a PNG renders with: the critical ones, transparency, colour
/// space, and APNG animation. `iCCP` is dropped (an embedded profile can
/// name the device); the image then renders as sRGB.
const PNG_KEPT: &[[u8; 4]] = &[
    *b"IHDR", *b"PLTE", *b"IDAT", *b"IEND", *b"tRNS", *b"gAMA", *b"cHRM", *b"sRGB", *b"sBIT", *b"cICP", *b"mDCv",
    *b"cLLI", *b"bKGD", *b"acTL", *b"fcTL", *b"fdAT",
];

fn strip_png(bytes: &[u8]) -> Result<Vec<u8>, StripError> {
    let mut png = Png::from_bytes(Bytes::copy_from_slice(bytes)).map_err(|_| StripError::Malformed)?;
    let chunks = png.chunks();
    let ihdr_first = chunks.first().is_some_and(|c| c.kind() == *b"IHDR");
    let iend_last = chunks.last().is_some_and(|c| c.kind() == *b"IEND");
    // Bit 5 of the first type byte clear = critical: a decoder must
    // understand it, so an unknown one cannot be dropped.
    let unknown_critical = chunks.iter().any(|c| c.kind()[0] & 0x20 == 0 && !PNG_KEPT.contains(&c.kind()));
    if !ihdr_first || !iend_last || unknown_critical {
        return Err(StripError::Malformed);
    }
    png.chunks_mut().retain(|c| PNG_KEPT.contains(&c.kind()));
    // Bytes after IEND are not kept by img-parts.
    Ok(png.encoder().bytes().to_vec())
}

/// VP8X flag bits announcing an ICC profile, EXIF and XMP.
const VP8X_METADATA_FLAGS: u8 = 0b0010_1100;

fn strip_webp(bytes: &[u8]) -> Result<Vec<u8>, StripError> {
    let mut webp = WebP::from_bytes(Bytes::copy_from_slice(bytes)).map_err(|_| StripError::Malformed)?;
    if !webp.chunks().iter().any(|c| matches!(c.id(), CHUNK_VP8 | CHUNK_VP8L | CHUNK_ANMF)) {
        return Err(StripError::Malformed);
    }
    // Animation frames (ANMF) are kept whole; the chunks inside a frame
    // are image data by the WebP container specification.
    webp.chunks_mut()
        .retain(|c| matches!(c.id(), CHUNK_VP8 | CHUNK_VP8L | CHUNK_VP8X | CHUNK_ALPH | CHUNK_ANIM | CHUNK_ANMF));
    for chunk in webp.chunks_mut().iter_mut().filter(|c| c.id() == CHUNK_VP8X) {
        if let RiffContent::Data(data) = chunk.content_mut() {
            let Some(&flags) = data.first() else {
                return Err(StripError::Malformed);
            };
            let mut cleared = data.to_vec();
            cleared[0] = flags & !VP8X_METADATA_FLAGS;
            *data = Bytes::from(cleared);
        }
    }
    // Bytes after the RIFF length are not kept by img-parts.
    Ok(webp.encoder().bytes().to_vec())
}

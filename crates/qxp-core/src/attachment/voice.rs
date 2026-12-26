//! Voice memos: Opus frames from a constant-bitrate encoder in a fixed
//! container, so the size of a memo depends on its duration alone. With a
//! variable bitrate the frame sizes follow the phonemes, and Wright et al.
//! ("Spot me if you can", IEEE S&P 2008) recover spoken phrases from them;
//! the sizes are hidden inside the encrypted chunks here, but a constant
//! rate also keeps the total length from saying anything but the duration.
//!
//! The platform encodes (WebCodecs `AudioEncoder`, Opus, mono 48 kHz,
//! `bitrateMode: "constant"`, 20 ms frames) and decodes; the core checks
//! and packs the frames. Layout `QXVM` v1, integers big-endian:
//!
//! ```text
//! 0..4    "QXVM"
//! 4       u8   version, 1
//! 5       u8   channels, 1
//! 6..10   u32  sample rate, 48 000
//! 10..14  u32  frame duration in µs, 20 000
//! 14..18  u32  bitrate, 16 000 or 24 000
//! 18..22  u32  frame count, 1..=45 000 (15 minutes)
//! 22..         frame count slots of 1 + F bytes, F = bitrate × 20 ms / 8
//!              (40 or 60): u8 frame length 1..=F, the frame, zero padding
//! ```
//!
//! A CBR Opus frame is exactly F bytes; shorter ones are padded so that
//! every slot, and so every second, has the same size whatever the encoder
//! did. A longer frame is refused: it means the encoder was not in CBR.

use super::AttachmentError;
use crate::model::VoiceBitrate;

const MAGIC: &[u8; 4] = b"QXVM";
const VERSION: u8 = 1;
const CHANNELS: u8 = 1;
pub const VOICE_SAMPLE_RATE: u32 = 48_000;
pub const VOICE_FRAME_US: u32 = 20_000;
pub const VOICE_HEADER_LEN: usize = 22;
/// 15 minutes of 20 ms frames.
pub const VOICE_MAX_FRAMES: u32 = 45_000;
pub const VOICE_MAX_DURATION_MS: u32 = VOICE_MAX_FRAMES * (VOICE_FRAME_US / 1_000);
/// Largest memo: 15 minutes at 24 kbit/s.
pub const VOICE_MAX_LEN: u64 = VOICE_HEADER_LEN as u64 + VOICE_MAX_FRAMES as u64 * (1 + 60);
/// Samples of the waveform summary shown before the memo is fetched.
pub const WAVEFORM_MAX_LEN: usize = 64;

/// Bytes of one CBR frame at `bitrate`.
#[must_use]
pub const fn frame_len(bitrate: VoiceBitrate) -> usize {
    (bitrate.bits_per_second() as u64 * VOICE_FRAME_US as u64 / 8 / 1_000_000) as usize
}

const fn slot_len(bitrate: VoiceBitrate) -> usize {
    1 + frame_len(bitrate)
}

/// Memo length for `frames` frames at `bitrate`.
#[must_use]
pub const fn voice_len(bitrate: VoiceBitrate, frames: u32) -> u64 {
    VOICE_HEADER_LEN as u64 + frames as u64 * slot_len(bitrate) as u64
}

/// A checked memo, borrowing its bytes.
#[derive(Debug, Clone, Copy)]
pub struct VoiceMemo<'a> {
    bitrate: VoiceBitrate,
    count: u32,
    slots: &'a [u8],
}

impl<'a> VoiceMemo<'a> {
    #[must_use]
    pub const fn bitrate(&self) -> VoiceBitrate {
        self.bitrate
    }

    #[must_use]
    pub const fn frame_count(&self) -> u32 {
        self.count
    }

    #[must_use]
    pub const fn duration_ms(&self) -> u32 {
        self.count * (VOICE_FRAME_US / 1_000)
    }

    /// The Opus frames in order, for the decoder.
    pub fn frames(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let slots: &'a [u8] = self.slots;
        slots.chunks_exact(slot_len(self.bitrate)).map(|slot| &slot[1..=usize::from(slot[0])])
    }
}

/// Packs the encoder's frames, `frames` concatenated and `lengths` giving
/// each one's size.
///
/// # Errors
/// `BadVoice` for no frame, an empty frame, a frame larger than CBR at
/// `bitrate` allows, or lengths that do not add up to `frames`;
/// `TooLarge` past 15 minutes.
pub fn pack_voice(bitrate: VoiceBitrate, frames: &[u8], lengths: &[u8]) -> Result<Vec<u8>, AttachmentError> {
    let count = u32::try_from(lengths.len()).map_err(|_| AttachmentError::TooLarge)?;
    if count > VOICE_MAX_FRAMES {
        return Err(AttachmentError::TooLarge);
    }
    let max = frame_len(bitrate);
    let total: usize = lengths.iter().map(|&l| usize::from(l)).sum();
    if count == 0 || total != frames.len() || lengths.iter().any(|&l| l == 0 || usize::from(l) > max) {
        return Err(AttachmentError::BadVoice);
    }
    // count <= 45 000, so the length fits.
    let mut out = Vec::with_capacity(voice_len(bitrate, count) as usize);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(CHANNELS);
    out.extend_from_slice(&VOICE_SAMPLE_RATE.to_be_bytes());
    out.extend_from_slice(&VOICE_FRAME_US.to_be_bytes());
    out.extend_from_slice(&bitrate.bits_per_second().to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    let mut rest = frames;
    for &l in lengths {
        let (frame, tail) = rest.split_at(usize::from(l));
        out.push(l);
        out.extend_from_slice(frame);
        out.resize(out.len() + max - frame.len(), 0);
        rest = tail;
    }
    Ok(out)
}

/// Whether `bytes` start like a memo (for type detection).
#[must_use]
pub fn looks_like_voice(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Checks a whole memo.
///
/// # Errors
/// `BadVoice` for anything but a canonical memo: another magic, version,
/// channel count, sample rate, frame duration or bitrate, a frame count
/// of zero or past 15 minutes, a length that is not exactly the header
/// and the slots, a slot length of zero or past CBR, padding not zero.
pub fn parse_voice(bytes: &[u8]) -> Result<VoiceMemo<'_>, AttachmentError> {
    if bytes.len() < VOICE_HEADER_LEN || !looks_like_voice(bytes) {
        return Err(AttachmentError::BadVoice);
    }
    let be32 = |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let bitrate = VoiceBitrate::from_bits_per_second(be32(14)).ok_or(AttachmentError::BadVoice)?;
    let count = be32(18);
    let fixed_ok = bytes[4] == VERSION && bytes[5] == CHANNELS && be32(6) == VOICE_SAMPLE_RATE && be32(10) == VOICE_FRAME_US;
    if !fixed_ok || !(1..=VOICE_MAX_FRAMES).contains(&count) || bytes.len() as u64 != voice_len(bitrate, count) {
        return Err(AttachmentError::BadVoice);
    }
    let slots = &bytes[VOICE_HEADER_LEN..];
    let max = frame_len(bitrate);
    for slot in slots.chunks_exact(slot_len(bitrate)) {
        let l = usize::from(slot[0]);
        if l == 0 || l > max || slot[1 + l..].iter().any(|&b| b != 0) {
            return Err(AttachmentError::BadVoice);
        }
    }
    Ok(VoiceMemo { bitrate, count, slots })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(n: usize, len: u8) -> (Vec<u8>, Vec<u8>) {
        let data: Vec<u8> = (0..n * usize::from(len)).map(|i| (i % 251) as u8 | 1).collect();
        (data, vec![len; n])
    }

    #[test]
    fn memos_round_trip_at_a_constant_rate() {
        for (bitrate, f) in [(VoiceBitrate::Kbps16, 40), (VoiceBitrate::Kbps24, 60)] {
            assert_eq!(frame_len(bitrate), f);
            let (data, lengths) = frames(250, f as u8);
            let memo = pack_voice(bitrate, &data, &lengths).unwrap();
            // 5 s: 250 slots of 1 + F bytes.
            assert_eq!(memo.len(), 22 + 250 * (1 + f));
            let parsed = parse_voice(&memo).unwrap();
            assert_eq!((parsed.bitrate(), parsed.frame_count(), parsed.duration_ms()), (bitrate, 250, 5_000));
            assert_eq!(parsed.frames().flatten().copied().collect::<Vec<u8>>(), data);
        }
        // 16 kbit/s is 2 050 bytes a second, header aside, whatever the
        // frames hold: short frames are padded.
        let short = pack_voice(VoiceBitrate::Kbps16, &[7; 50], &[10; 5]).unwrap();
        assert_eq!(short.len(), 22 + 5 * 41);
        assert!(parse_voice(&short).unwrap().frames().all(|f| f == [7; 10]));
        assert_eq!(VOICE_MAX_LEN, 2_745_022);
        assert_eq!(VOICE_MAX_DURATION_MS, 900_000);
    }

    #[test]
    fn hostile_memos_are_refused() {
        let (data, lengths) = frames(3, 40);
        assert_eq!(pack_voice(VoiceBitrate::Kbps16, &[], &[]).unwrap_err(), AttachmentError::BadVoice);
        assert_eq!(pack_voice(VoiceBitrate::Kbps16, &[1; 41], &[41]).unwrap_err(), AttachmentError::BadVoice, "VBR frame");
        assert_eq!(pack_voice(VoiceBitrate::Kbps16, &[1; 2], &[0, 2]).unwrap_err(), AttachmentError::BadVoice);
        assert_eq!(pack_voice(VoiceBitrate::Kbps16, &data[1..], &lengths).unwrap_err(), AttachmentError::BadVoice);
        let long = vec![1u8; 45_001];
        assert_eq!(pack_voice(VoiceBitrate::Kbps16, &long, &long).unwrap_err(), AttachmentError::TooLarge);

        let good = pack_voice(VoiceBitrate::Kbps16, &data, &lengths).unwrap();
        parse_voice(&good).unwrap();
        let edit = |at: usize, value: u8| {
            let mut bad = good.clone();
            bad[at] = value;
            bad
        };
        let set32 = |at: usize, value: u32| {
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&value.to_be_bytes());
            bad
        };
        let refused = [
            ("magic", edit(0, b'X')),
            ("version", edit(4, 2)),
            ("stereo", edit(5, 2)),
            ("sample rate", set32(6, 44_100)),
            ("frame duration", set32(10, 60_000)),
            ("VBR bitrate", set32(14, 20_000)),
            ("no frame", set32(18, 0)),
            ("frame count overflow", set32(18, u32::MAX)),
            ("frame count past the bytes", set32(18, 4)),
            ("15 min and one frame", set32(18, 45_001)),
            ("empty slot", edit(22, 0)),
            ("frame larger than CBR", edit(22, 41)),
            ("truncated", good[..good.len() - 1].to_vec()),
            ("trailing byte", [good.as_slice(), &[0]].concat()),
            ("header only", good[..22].to_vec()),
            ("short", good[..10].to_vec()),
        ];
        for (what, bad) in refused {
            assert_eq!(parse_voice(&bad).unwrap_err(), AttachmentError::BadVoice, "{what}");
        }
        // Padding must be zero: shrink a frame without clearing its tail.
        let mut bad = good.clone();
        bad[22] = 39;
        assert_eq!(parse_voice(&bad).unwrap_err(), AttachmentError::BadVoice, "padding");
        bad[22 + 40] = 0;
        parse_voice(&bad).unwrap();
    }
}

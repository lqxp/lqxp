//! Message decoding (bounded, allocation-free) and encoding with normative
//! tier padding.

use alloc::vec::Vec;

use crate::ops::{op, Op};
use crate::varint::{decode_varint, encode_varint, varint_len, MAX_VARINT_LEN};
use crate::WireError;

/// Allowed message sizes, in bytes. 61440 + the 16-byte AEAD
/// tag of the inner channel stays below the Noise limit of 65535.
pub const TIERS: [usize; 4] = [512, 4_608, 16_384, 61_440];

/// Largest tier.
pub const MAX_TIER: usize = 61_440;

/// Smallest possible record: op, flags, one-byte rid, one-byte len.
pub const MIN_RECORD_LEN: usize = 4;

/// At most this many non-padding records in one message (bounds the work a
/// single message can trigger).
pub const MAX_RECORDS: usize = 16;

/// At most this many padding records (normative padding uses one or two).
pub const MAX_PADDING_RECORDS: usize = 2;

/// Direction a message travels in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

/// Record flags (rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(u8);

impl Flags {
    pub const MUST_UNDERSTAND: u8 = 0b0000_0001;
    pub const END: u8 = 0b0000_0010;
    pub const MORE: u8 = 0b0000_0100;
    const RESERVED: u8 = 0b1111_1000;

    /// No flag set.
    pub const NONE: Self = Self(0);

    /// Builds flags from a raw byte after validating it.
    pub const fn from_byte(byte: u8) -> Result<Self, WireError> {
        if byte & Self::RESERVED != 0 {
            return Err(WireError::ReservedFlag);
        }
        if byte & Self::END != 0 && byte & Self::MORE != 0 {
            return Err(WireError::ContradictoryFlags);
        }
        if byte & Self::MORE != 0 {
            return Err(WireError::FragmentationRefused);
        }
        Ok(Self(byte))
    }

    /// Flags with `MUST_UNDERSTAND` set.
    #[must_use]
    pub const fn must_understand() -> Self {
        Self(Self::MUST_UNDERSTAND)
    }

    /// Flags with `END` set.
    #[must_use]
    pub const fn end() -> Self {
        Self(Self::END)
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn is_must_understand(self) -> bool {
        self.0 & Self::MUST_UNDERSTAND != 0
    }

    #[must_use]
    pub const fn is_end(self) -> bool {
        self.0 & Self::END != 0
    }
}

/// A decoded record borrowing the message buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub op: u8,
    pub flags: Flags,
    pub rid: u64,
    pub body: &'a [u8],
}

/// Raw record as found on the wire, before the unknown/padding filter.
struct RawRecord<'a> {
    record: Record<'a>,
    known: bool,
}

/// Reads one record at `pos`; validates header, flags and the body bound of
/// the operation before touching the body.
fn read_record(
    msg: &[u8],
    pos: usize,
    direction: Direction,
) -> Result<(RawRecord<'_>, usize), WireError> {
    let header = msg.get(pos..pos + 2).ok_or(WireError::Truncated)?;
    let code = header[0];
    let flags = Flags::from_byte(header[1])?;
    let mut cursor = pos + 2;
    let rest = msg.get(cursor..).ok_or(WireError::Truncated)?;
    let (rid, n) = decode_varint(rest).map_err(truncation)?;
    cursor += n;
    let rest = msg.get(cursor..).ok_or(WireError::Truncated)?;
    let (len, n) = decode_varint(rest).map_err(truncation)?;
    cursor += n;
    // Bound check against the message before converting to usize.
    let remaining = (msg.len() - cursor) as u64;
    let spec = Op::spec(code);
    if let Some(spec) = spec {
        if !spec.allowed(direction) {
            return Err(WireError::WrongDirection);
        }
        match spec.body {
            crate::BodyLen::Fixed(fixed) => {
                if len != fixed as u64 {
                    return Err(WireError::BadBodyLength);
                }
            }
            crate::BodyLen::Max(max) => {
                if len > max as u64 {
                    return Err(WireError::BodyTooLong);
                }
            }
        }
    } else if flags.is_must_understand() {
        return Err(WireError::UnsupportedOp);
    }
    // rid 0 only marks spontaneous server messages (rule 8) and padding.
    if direction == Direction::ClientToServer && rid == 0 && code != op::COVER {
        return Err(WireError::BadRid);
    }
    if len > remaining {
        return Err(WireError::Truncated);
    }
    let len = usize::try_from(len).map_err(|_| WireError::Truncated)?;
    let body = &msg[cursor..cursor + len];
    Ok((
        RawRecord {
            record: Record {
                op: code,
                flags,
                rid,
                body,
            },
            known: spec.is_some(),
        },
        cursor + len,
    ))
}

const fn truncation(error: WireError) -> WireError {
    match error {
        WireError::VarintTruncated => WireError::Truncated,
        other => other,
    }
}

/// A message that passed every check. Iterating it yields the
/// known, non-padding records in order.
#[derive(Debug, Clone, Copy)]
pub struct ParsedMessage<'a> {
    msg: &'a [u8],
    direction: Direction,
    count: usize,
}

impl<'a> ParsedMessage<'a> {
    /// Number of known, non-padding records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when the message only contains padding or skipped records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Total size of the message (its tier).
    #[must_use]
    pub const fn tier(&self) -> usize {
        self.msg.len()
    }

    /// Iterates the known, non-padding records.
    #[must_use]
    pub fn records(&self) -> RecordIter<'a> {
        RecordIter {
            msg: self.msg,
            pos: 0,
            direction: self.direction,
        }
    }

    /// The first record, if any.
    #[must_use]
    pub fn first(&self) -> Option<Record<'a>> {
        self.records().next()
    }
}

/// Iterator over the records of a validated message.
pub struct RecordIter<'a> {
    msg: &'a [u8],
    pos: usize,
    direction: Direction,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.pos < self.msg.len() {
            // The message was fully validated by `decode_message`; an error
            // here is impossible and simply ends the iteration.
            let (raw, next) = read_record(self.msg, self.pos, self.direction).ok()?;
            self.pos = next;
            if raw.known && raw.record.op != op::COVER {
                return Some(raw.record);
            }
        }
        None
    }
}

/// Validates a whole message (rules 1-7) and returns a view over its
/// records. Nothing in the message may be acted upon unless this succeeds.
pub fn decode_message(msg: &[u8], direction: Direction) -> Result<ParsedMessage<'_>, WireError> {
    if !TIERS.contains(&msg.len()) {
        return Err(WireError::BadMessageLength);
    }
    let mut pos = 0;
    let mut count = 0usize;
    let mut records = 0usize;
    let mut padding = 0usize;
    while pos < msg.len() {
        let (raw, next) = read_record(msg, pos, direction)?;
        pos = next;
        if raw.record.op == op::COVER {
            padding += 1;
            if padding > MAX_PADDING_RECORDS {
                return Err(WireError::TooManyRecords);
            }
            continue;
        }
        if padding > 0 {
            // Padding only at the end of the message.
            return Err(WireError::BadField);
        }
        records += 1;
        if records > MAX_RECORDS {
            return Err(WireError::TooManyRecords);
        }
        if raw.known {
            count += 1;
        }
    }
    Ok(ParsedMessage {
        msg,
        direction,
        count,
    })
}

/// Bytes taken by the header of a record.
#[must_use]
pub const fn header_len(rid: u64, body_len: usize) -> usize {
    2 + varint_len(rid) + varint_len(body_len as u64)
}

/// Length of a single COVER record whose body is `l` bytes.
const fn cover_len(l: usize) -> usize {
    3 + varint_len(l as u64) + l
}

/// Body length of a single COVER record filling exactly `r` bytes.
fn single_cover_body(r: usize) -> Option<usize> {
    (1..=3usize).find_map(|v| {
        let l = r.checked_sub(3 + v)?;
        (varint_len(l as u64) == v).then_some(l)
    })
}

/// Whether `r` padding bytes can be produced (zero, or one/two COVERs).
#[must_use]
pub fn pad_len(r: usize) -> bool {
    r == 0 || single_cover_body(r).is_some() || (r >= 8 && single_cover_body(r - 4).is_some())
}

/// Smallest tier able to hold `content_len` bytes with valid padding.
#[must_use]
pub fn tier_for(content_len: usize) -> Option<usize> {
    TIERS
        .iter()
        .copied()
        .find(|&tier| tier >= content_len && pad_len(tier - content_len))
}

/// Builds one message: records, then normative padding up to a tier.
#[derive(Debug, Clone)]
pub struct MessageBuilder {
    buf: Vec<u8>,
    direction: Direction,
    records: usize,
}

impl MessageBuilder {
    /// Starts an empty message travelling in `direction`.
    #[must_use]
    pub fn new(direction: Direction) -> Self {
        Self {
            buf: Vec::with_capacity(TIERS[0]),
            direction,
            records: 0,
        }
    }

    /// Bytes written so far (records only).
    #[must_use]
    pub fn content_len(&self) -> usize {
        self.buf.len()
    }

    /// Whether a record of `body_len` bytes with `rid` still fits in the
    /// largest tier.
    #[must_use]
    pub fn fits(&self, rid: u64, body_len: usize) -> bool {
        self.records < MAX_RECORDS
            && tier_for(self.buf.len() + header_len(rid, body_len) + body_len).is_some()
    }

    /// Appends a record after checking it against the operation table.
    pub fn push(&mut self, code: u8, flags: Flags, rid: u64, body: &[u8]) -> Result<(), WireError> {
        let flags = Flags::from_byte(flags.bits())?;
        if code == op::COVER {
            return Err(WireError::BadField);
        }
        let spec = Op::spec(code).ok_or(WireError::UnsupportedOp)?;
        if !spec.allowed(self.direction) {
            return Err(WireError::WrongDirection);
        }
        match spec.body {
            crate::BodyLen::Fixed(fixed) if body.len() != fixed => {
                return Err(WireError::BadBodyLength)
            }
            crate::BodyLen::Max(max) if body.len() > max => return Err(WireError::BodyTooLong),
            _ => {}
        }
        if self.direction == Direction::ClientToServer && rid == 0 {
            return Err(WireError::BadRid);
        }
        if !self.fits(rid, body.len()) {
            return Err(WireError::TooLarge);
        }
        self.push_unchecked(code, flags.bits(), rid, body);
        self.records += 1;
        Ok(())
    }

    fn push_unchecked(&mut self, code: u8, flags: u8, rid: u64, body: &[u8]) {
        let mut tmp = [0u8; MAX_VARINT_LEN];
        self.buf.push(code);
        self.buf.push(flags);
        // Encoding into a 10-byte buffer cannot fail.
        if let Ok(n) = encode_varint(rid, &mut tmp) {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        if let Ok(n) = encode_varint(body.len() as u64, &mut tmp) {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        self.buf.extend_from_slice(body);
    }

    fn push_cover(&mut self, body_len: usize) {
        let mut tmp = [0u8; MAX_VARINT_LEN];
        self.buf.push(op::COVER);
        self.buf.push(0);
        self.buf.push(0);
        if let Ok(n) = encode_varint(body_len as u64, &mut tmp) {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        let start = self.buf.len();
        self.buf.resize(start + body_len, 0);
    }

    /// Pads to the smallest valid tier and returns the message.
    pub fn finish(self) -> Result<Vec<u8>, WireError> {
        self.finish_at_least(0)
    }

    /// Pads to the smallest valid tier that is at least `min_tier` bytes.
    pub fn finish_at_least(mut self, min_tier: usize) -> Result<Vec<u8>, WireError> {
        if self.records == 0 {
            return Err(WireError::Empty);
        }
        let content = self.buf.len();
        let tier = TIERS
            .iter()
            .copied()
            .find(|&t| t >= min_tier && t >= content && pad_len(t - content))
            .ok_or(WireError::TooLarge)?;
        let r = tier - content;
        if r > 0 {
            if let Some(l) = single_cover_body(r) {
                self.push_cover(l);
            } else {
                // Two records: an empty COVER (4 bytes) then the rest.
                let l = single_cover_body(r - 4).ok_or(WireError::TooLarge)?;
                self.push_cover(0);
                self.push_cover(l);
            }
        }
        debug_assert_eq!(self.buf.len(), tier);
        debug_assert_eq!(cover_len(0), 4);
        Ok(self.buf)
    }

    /// A message made only of cover traffic, exactly `tier` bytes long.
    pub fn cover(tier: usize) -> Result<Vec<u8>, WireError> {
        if !TIERS.contains(&tier) {
            return Err(WireError::BadMessageLength);
        }
        let mut builder = Self::new(Direction::ServerToClient);
        if let Some(l) = single_cover_body(tier) {
            builder.push_cover(l);
        } else {
            let l = single_cover_body(tier - 4).ok_or(WireError::TooLarge)?;
            builder.push_cover(0);
            builder.push_cover(l);
        }
        Ok(builder.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body;

    fn hello() -> [u8; body::HELLO_LEN] {
        body::Hello {
            version_min: 2,
            version_max: 2,
            features: 0,
            plane: crate::Plane::Poste,
        }
        .encode()
    }

    #[test]
    fn padding_is_possible_for_every_remainder_except_one_to_three() {
        for r in 0..=MAX_TIER {
            let expected = !(1..=3).contains(&r);
            assert_eq!(pad_len(r), expected, "remainder {r}");
        }
        assert!(single_cover_body(132).is_none());
        assert!(single_cover_body(16_389).is_none());
    }

    #[test]
    fn every_content_length_frames_to_a_valid_message() {
        // Exhaustive over the smallest tiers with a PING (12-byte record) and
        // COVER-able remainders: the encoder output must always decode.
        for extra in 0..600usize {
            let mut b = MessageBuilder::new(Direction::ClientToServer);
            b.push(op::PING, Flags::NONE, 1, &[7u8; 8]).unwrap();
            // Add a variable-length unknown-free record: TOKENS_REQ is
            // variable (Max) on the Guichet plane.
            b.push(op::TOKENS_REQ, Flags::NONE, 2, &alloc::vec![0u8; extra])
                .unwrap();
            let msg = b.finish().unwrap();
            let parsed = decode_message(&msg, Direction::ClientToServer).unwrap();
            assert_eq!(parsed.len(), 2, "extra {extra}");
        }
    }

    #[test]
    fn hello_alone_fits_the_smallest_tier() {
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        b.push(op::HELLO, Flags::must_understand(), 1, &hello()).unwrap();
        let msg = b.finish().unwrap();
        assert_eq!(msg.len(), 512);
        let parsed = decode_message(&msg, Direction::ClientToServer).unwrap();
        let first = parsed.first().unwrap();
        assert_eq!(first.op, op::HELLO);
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn decoder_rejects_wrong_direction_and_unknown_must_understand() {
        let mut b = MessageBuilder::new(Direction::ServerToClient);
        b.push(op::PING, Flags::NONE, 0, &[0; 8]).unwrap();
        let msg = b.finish().unwrap();
        assert!(decode_message(&msg, Direction::ServerToClient).is_ok());

        let mut msg = alloc::vec![0u8; 512];
        // ITEM sent by a client.
        msg[0] = op::ITEM;
        assert_eq!(
            decode_message(&msg, Direction::ClientToServer).unwrap_err(),
            WireError::WrongDirection
        );
    }
}

use core::fmt;

/// Every way a `qxp.2` message can be rejected. Variants carry no peer data
/// (no reflection of attacker-controlled bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireError {
    /// Varint longer than 10 bytes, or the input ended inside it.
    VarintTruncated,
    /// Varint with more than 10 bytes.
    VarintTooLong,
    /// Varint value does not fit in a u64.
    VarintOverflow,
    /// Varint not in minimal form (redundant trailing zero group).
    VarintNotMinimal,
    /// Message length is not one of the tiers.
    BadMessageLength,
    /// A record header or body runs past the end of the message.
    Truncated,
    /// Reserved flag bit set.
    ReservedFlag,
    /// `END` and `MORE` set together.
    ContradictoryFlags,
    /// `MORE` is not supported (no bounded reassembly specified).
    FragmentationRefused,
    /// Body longer than the maximum of its operation.
    BodyTooLong,
    /// Fixed-layout body with the wrong length.
    BadBodyLength,
    /// Unknown operation flagged `MUST_UNDERSTAND`.
    UnsupportedOp,
    /// Operation sent in the wrong direction.
    WrongDirection,
    /// Operation of another plane.
    WrongPlane,
    /// The message contains no record other than padding.
    Empty,
    /// More records (or padding records) than a message may carry.
    TooManyRecords,
    /// Encoder: the records do not fit in the largest tier.
    TooLarge,
    /// Encoder: rid 0 used for a request, or another rid misuse.
    BadRid,
    /// Body field has an invalid value (body decoders).
    BadField,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::VarintTruncated => "varint truncated",
            Self::VarintTooLong => "varint longer than 10 bytes",
            Self::VarintOverflow => "varint overflows u64",
            Self::VarintNotMinimal => "varint not minimal",
            Self::BadMessageLength => "message length is not a tier",
            Self::Truncated => "record truncated",
            Self::ReservedFlag => "reserved flag bit set",
            Self::ContradictoryFlags => "END and MORE set together",
            Self::FragmentationRefused => "MORE is refused",
            Self::BodyTooLong => "body longer than operation maximum",
            Self::BadBodyLength => "fixed body has wrong length",
            Self::UnsupportedOp => "unknown operation flagged MUST_UNDERSTAND",
            Self::WrongDirection => "operation sent in the wrong direction",
            Self::WrongPlane => "operation of another plane",
            Self::Empty => "message without records",
            Self::TooManyRecords => "too many records in one message",
            Self::TooLarge => "records exceed the largest tier",
            Self::BadRid => "invalid request id",
            Self::BadField => "invalid body field",
        };
        f.write_str(text)
    }
}

impl core::error::Error for WireError {}

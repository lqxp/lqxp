//! Normative framing of the `qxp.2` protocol.
//!
//! # Message
//!
//! ```text
//! message := record+ padding          (total length is exactly one tier)
//! record  := op:u8 flags:u8 rid:varint len:varint body[len]
//! padding := zero, one or two COVER records (op 0x04, flags 0, rid 0)
//! tiers   := 512 | 4608 | 16384 | 61440 bytes
//! ```
//!
//! # Normative rules
//!
//! 1. `varint` is unsigned LEB128, at most 10 bytes, minimal form only (no
//!    redundant trailing zero group), value must fit in a `u64`.
//! 2. Fixed-width integers inside bodies are big-endian.
//! 3. Flags: bit 0 `MUST_UNDERSTAND`, bit 1 `END`, bit 2 `MORE`; bits 3-7 are
//!    reserved and MUST be zero. `END` and `MORE` together are invalid.
//!    `MORE` is refused: no operation needs fragmentation while the largest
//!    tier is 60 KiB (its bounded reassembly is not specified yet).
//! 4. A message is consumed exactly: its length is one of the tiers and the
//!    records (including padding) cover it byte for byte. A message that is
//!    not consumed exactly is rejected as a whole, before any record is acted
//!    upon.
//! 5. `len` is checked against the maximum body length of the operation
//!    before anything is done with the body; fixed-layout bodies must have
//!    exactly their fixed length. The decoder never allocates.
//! 6. An unknown operation without `MUST_UNDERSTAND` is skipped; with it, the
//!    message is rejected (the peer answers `ERROR(UNSUPPORTED)` and closes).
//! 7. Padding is normative: when `R` bytes remain to reach the tier, the
//!    encoder emits one COVER record of exactly `R` bytes when possible, or
//!    two COVER records otherwise (`R` = 132 or 16389, where minimal varints
//!    make a single record impossible). `R` in 1..=3 cannot be padded: the
//!    encoder moves to the next tier. COVER bodies are zero bytes.
//! 8. `rid` 0 is reserved for spontaneous server messages; requests use
//!    `rid >= 1`, responses echo the request `rid`.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
// Errors are typed (`WireError`) and documented on the enum itself.
#![allow(clippy::missing_errors_doc)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod error;
mod message;
mod ops;
mod varint;

pub mod body;

pub use error::WireError;
pub use message::{
    decode_message, pad_len, tier_for, Direction, Flags, MessageBuilder, ParsedMessage, Record,
    MAX_TIER, MIN_RECORD_LEN, TIERS,
};
pub use ops::{op, Op, OpSpec, Plane, BodyLen};
pub use varint::{decode_varint, encode_varint, varint_len, MAX_VARINT_LEN};

/// Protocol version carried in `HELLO`/`WELCOME`.
pub const PROTOCOL_VERSION: u16 = 2;

/// WebSocket sub-protocol name.
pub const SUBPROTOCOL: &str = "qxp.2";

//! Unsigned LEB128 varints, minimal form, at most 10 bytes (rule 1).

use crate::WireError;

/// Longest valid encoding of a u64.
pub const MAX_VARINT_LEN: usize = 10;

/// Number of bytes of the minimal encoding of `value`.
#[must_use]
pub const fn varint_len(value: u64) -> usize {
    let bits = 64 - value.leading_zeros() as usize;
    if bits == 0 {
        1
    } else {
        bits.div_ceil(7)
    }
}

/// Writes the minimal encoding of `value` into `out` and returns the number
/// of bytes written. `out` must hold at least `varint_len(value)` bytes.
pub fn encode_varint(mut value: u64, out: &mut [u8]) -> Result<usize, WireError> {
    let needed = varint_len(value);
    if out.len() < needed {
        return Err(WireError::TooLarge);
    }
    let mut i = 0;
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out[i] = low;
            return Ok(i + 1);
        }
        out[i] = low | 0x80;
        i += 1;
    }
}

/// Decodes a varint at the start of `input`; returns `(value, bytes_read)`.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), WireError> {
    let mut value: u64 = 0;
    for (i, &byte) in input.iter().enumerate() {
        if i == MAX_VARINT_LEN - 1 {
            // 63 bits already consumed: only one bit left and no continuation.
            if byte & 0x80 != 0 {
                return Err(WireError::VarintTooLong);
            }
            if byte > 1 {
                return Err(WireError::VarintOverflow);
            }
        }
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            if byte == 0 && i > 0 {
                return Err(WireError::VarintNotMinimal);
            }
            return Ok((value, i + 1));
        }
    }
    Err(WireError::VarintTruncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_boundaries() {
        let values = [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            (1 << 21) - 1,
            1 << 21,
            (1 << 63) - 1,
            1 << 63,
            u64::MAX,
        ];
        for value in values {
            let mut buf = [0u8; MAX_VARINT_LEN];
            let n = encode_varint(value, &mut buf).unwrap();
            assert_eq!(n, varint_len(value), "len of {value}");
            assert_eq!(decode_varint(&buf[..n]).unwrap(), (value, n));
        }
    }

    #[test]
    fn rejects_hostile_encodings() {
        assert_eq!(decode_varint(&[]), Err(WireError::VarintTruncated));
        assert_eq!(decode_varint(&[0x80]), Err(WireError::VarintTruncated));
        assert_eq!(decode_varint(&[0x80, 0x00]), Err(WireError::VarintNotMinimal));
        assert_eq!(decode_varint(&[0xff, 0x00]), Err(WireError::VarintNotMinimal));
        let eleven = [0x80u8; 11];
        assert_eq!(decode_varint(&eleven), Err(WireError::VarintTooLong));
        let mut overflow = [0xffu8; 10];
        overflow[9] = 0x02;
        assert_eq!(decode_varint(&overflow), Err(WireError::VarintOverflow));
        let mut max = [0xffu8; 10];
        max[9] = 0x01;
        assert_eq!(decode_varint(&max), Ok((u64::MAX, 10)));
    }
}

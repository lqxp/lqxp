//! CBOR (RFC 8949) encoder of the MLS storage values, read back by
//! `ciborium`.
//!
//! OpenMLS keeps most byte strings in `VLBytes`, which serde sees as a
//! sequence of `u8`: JSON writes that as a number array (3.6 characters
//! per byte), `ciborium` as an array of integers (1.9 bytes per byte).
//! This encoder writes a sequence whose elements are `u8` as one CBOR byte
//! string instead, which `ciborium` hands back as a sequence of `u8`
//! (`de/mod.rs`, `deserialize_seq`), so the types read back unchanged.
//! Everything else is laid out as `ciborium::ser` does: structs as maps
//! keyed by field name, enums externally tagged, `None` and `()` as null.
//! The format stays self-describing: OpenMLS values carry untagged enums
//! and fields added later with `#[serde(default)]`, which a positional
//! format like postcard cannot read.

use std::fmt;

use serde::ser::{self, Serialize};

use crate::kdf::SecretBuf;

#[derive(Debug)]
pub(super) struct Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("value not encodable as CBOR")
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Error
    }
}

type Outcome = Result<(), Error>;

const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const FALSE: u8 = 0xf4;
const TRUE: u8 = 0xf5;
const NULL: u8 = 0xf6;
const INDEFINITE_ARRAY: u8 = 0x9f;
const INDEFINITE_MAP: u8 = 0xbf;
const BREAK: u8 = 0xff;

pub(super) fn encode<T: Serialize + ?Sized>(value: &T, out: &mut SecretBuf) -> Outcome {
    value.serialize(Encoder { out })
}

fn head(out: &mut SecretBuf, major: u8, n: u64) {
    let major = major << 5;
    match n {
        0..=23 => out.push(major | n as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, n as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn len(n: usize) -> u64 {
    n as u64
}

fn text(out: &mut SecretBuf, s: &str) {
    head(out, TEXT, len(s.len()));
    out.extend_from_slice(s.as_bytes());
}

struct Encoder<'a> {
    out: &'a mut SecretBuf,
}

/// Maps, structs, tuples: a definite head written first, or an indefinite
/// one closed by `BREAK`.
struct Compound<'a> {
    out: &'a mut SecretBuf,
    indefinite: bool,
}

impl Compound<'_> {
    fn end(self) -> Outcome {
        if self.indefinite {
            self.out.push(BREAK);
        }
        Ok(())
    }
}

/// A sequence: its first element decides between a byte string (`u8`) and
/// an array; its length is checked against the head.
struct Seq<'a> {
    out: &'a mut SecretBuf,
    len: Option<usize>,
    count: usize,
    kind: SeqKind,
}

#[derive(PartialEq)]
enum SeqKind {
    Undecided,
    Bytes,
    Items,
}

impl<'a> ser::Serializer for Encoder<'a> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Seq<'a>;
    type SerializeTuple = Compound<'a>;
    type SerializeTupleStruct = Compound<'a>;
    type SerializeTupleVariant = Compound<'a>;
    type SerializeMap = Compound<'a>;
    type SerializeStruct = Compound<'a>;
    type SerializeStructVariant = Compound<'a>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Outcome {
        self.out.push(if v { TRUE } else { FALSE });
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Outcome {
        self.serialize_i64(v.into())
    }

    fn serialize_i16(self, v: i16) -> Outcome {
        self.serialize_i64(v.into())
    }

    fn serialize_i32(self, v: i32) -> Outcome {
        self.serialize_i64(v.into())
    }

    fn serialize_i64(self, v: i64) -> Outcome {
        match u64::try_from(v) {
            Ok(n) => head(self.out, UNSIGNED, n),
            // -1 - v, which is !v, fits in u64 for every negative v.
            Err(_) => head(self.out, NEGATIVE, (!v) as u64),
        }
        Ok(())
    }

    fn serialize_u8(self, v: u8) -> Outcome {
        self.serialize_u64(v.into())
    }

    fn serialize_u16(self, v: u16) -> Outcome {
        self.serialize_u64(v.into())
    }

    fn serialize_u32(self, v: u32) -> Outcome {
        self.serialize_u64(v.into())
    }

    fn serialize_u64(self, v: u64) -> Outcome {
        head(self.out, UNSIGNED, v);
        Ok(())
    }

    fn serialize_f32(self, v: f32) -> Outcome {
        self.out.push(0xfa);
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_f64(self, v: f64) -> Outcome {
        self.out.push(0xfb);
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_char(self, v: char) -> Outcome {
        text(self.out, v.encode_utf8(&mut [0; 4]));
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Outcome {
        text(self.out, v);
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Outcome {
        head(self.out, BYTES, len(v.len()));
        self.out.extend_from_slice(v);
        Ok(())
    }

    fn serialize_none(self) -> Outcome {
        self.out.push(NULL);
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Outcome {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Outcome {
        self.out.push(NULL);
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> Outcome {
        self.serialize_unit()
    }

    fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Outcome {
        self.serialize_str(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> Outcome {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Outcome {
        head(self.out, MAP, 1);
        text(self.out, variant);
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Seq<'a>, Error> {
        let kind = match len {
            Some(_) => SeqKind::Undecided,
            None => {
                self.out.push(INDEFINITE_ARRAY);
                SeqKind::Items
            }
        };
        Ok(Seq {
            out: self.out,
            len,
            count: 0,
            kind,
        })
    }

    fn serialize_tuple(self, n: usize) -> Result<Compound<'a>, Error> {
        head(self.out, ARRAY, len(n));
        Ok(Compound {
            out: self.out,
            indefinite: false,
        })
    }

    fn serialize_tuple_struct(self, _: &'static str, n: usize) -> Result<Compound<'a>, Error> {
        self.serialize_tuple(n)
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        n: usize,
    ) -> Result<Compound<'a>, Error> {
        head(self.out, MAP, 1);
        text(self.out, variant);
        self.serialize_tuple(n)
    }

    fn serialize_map(self, n: Option<usize>) -> Result<Compound<'a>, Error> {
        match n {
            Some(n) => head(self.out, MAP, len(n)),
            None => self.out.push(INDEFINITE_MAP),
        }
        Ok(Compound {
            out: self.out,
            indefinite: n.is_none(),
        })
    }

    fn serialize_struct(self, _: &'static str, n: usize) -> Result<Compound<'a>, Error> {
        self.serialize_map(Some(n))
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        n: usize,
    ) -> Result<Compound<'a>, Error> {
        head(self.out, MAP, 1);
        text(self.out, variant);
        self.serialize_map(Some(n))
    }
}

impl ser::SerializeSeq for Seq<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Outcome {
        self.count += 1;
        if self.len.is_some_and(|n| self.count > n) {
            return Err(Error);
        }
        value.serialize(Element { seq: self })
    }

    fn end(self) -> Outcome {
        match (self.len, self.kind) {
            (None, _) => self.out.push(BREAK),
            (Some(n), _) if n != self.count => return Err(Error),
            (Some(_), SeqKind::Undecided) => head(self.out, ARRAY, 0),
            (Some(_), SeqKind::Bytes | SeqKind::Items) => {}
        }
        Ok(())
    }
}

/// An element of a [`Seq`]: a `u8` goes into the byte string, anything else
/// makes the sequence an array (a byte string cannot turn into one).
struct Element<'s, 'a> {
    seq: &'s mut Seq<'a>,
}

impl<'s> Element<'s, '_> {
    fn item(self) -> Result<Encoder<'s>, Error> {
        match self.seq.kind {
            SeqKind::Undecided => {
                head(self.seq.out, ARRAY, len(self.seq.len.unwrap_or(0)));
                self.seq.kind = SeqKind::Items;
            }
            SeqKind::Items => {}
            SeqKind::Bytes => return Err(Error),
        }
        Ok(Encoder { out: &mut *self.seq.out })
    }
}

impl<'s> ser::Serializer for Element<'s, '_> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Seq<'s>;
    type SerializeTuple = Compound<'s>;
    type SerializeTupleStruct = Compound<'s>;
    type SerializeTupleVariant = Compound<'s>;
    type SerializeMap = Compound<'s>;
    type SerializeStruct = Compound<'s>;
    type SerializeStructVariant = Compound<'s>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_u8(self, v: u8) -> Outcome {
        match self.seq.kind {
            SeqKind::Undecided => {
                head(self.seq.out, BYTES, len(self.seq.len.unwrap_or(0)));
                self.seq.kind = SeqKind::Bytes;
            }
            SeqKind::Bytes => {}
            SeqKind::Items => return self.item()?.serialize_u8(v),
        }
        self.seq.out.push(v);
        Ok(())
    }

    fn serialize_bool(self, v: bool) -> Outcome {
        self.item()?.serialize_bool(v)
    }
    fn serialize_i8(self, v: i8) -> Outcome {
        self.item()?.serialize_i8(v)
    }
    fn serialize_i16(self, v: i16) -> Outcome {
        self.item()?.serialize_i16(v)
    }
    fn serialize_i32(self, v: i32) -> Outcome {
        self.item()?.serialize_i32(v)
    }
    fn serialize_i64(self, v: i64) -> Outcome {
        self.item()?.serialize_i64(v)
    }
    fn serialize_u16(self, v: u16) -> Outcome {
        self.item()?.serialize_u16(v)
    }
    fn serialize_u32(self, v: u32) -> Outcome {
        self.item()?.serialize_u32(v)
    }
    fn serialize_u64(self, v: u64) -> Outcome {
        self.item()?.serialize_u64(v)
    }
    fn serialize_f32(self, v: f32) -> Outcome {
        self.item()?.serialize_f32(v)
    }
    fn serialize_f64(self, v: f64) -> Outcome {
        self.item()?.serialize_f64(v)
    }
    fn serialize_char(self, v: char) -> Outcome {
        self.item()?.serialize_char(v)
    }
    fn serialize_str(self, v: &str) -> Outcome {
        self.item()?.serialize_str(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Outcome {
        self.item()?.serialize_bytes(v)
    }
    fn serialize_none(self) -> Outcome {
        self.item()?.serialize_none()
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Outcome {
        self.item()?.serialize_some(value)
    }
    fn serialize_unit(self) -> Outcome {
        self.item()?.serialize_unit()
    }
    fn serialize_unit_struct(self, name: &'static str) -> Outcome {
        self.item()?.serialize_unit_struct(name)
    }
    fn serialize_unit_variant(self, name: &'static str, index: u32, variant: &'static str) -> Outcome {
        self.item()?.serialize_unit_variant(name, index, variant)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, name: &'static str, value: &T) -> Outcome {
        // Never a byte: `ciborium` hands back the bytes of a string as
        // plain `u8`, which a newtype does not accept.
        self.item()?.serialize_newtype_struct(name, value)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        value: &T,
    ) -> Outcome {
        self.item()?.serialize_newtype_variant(name, index, variant, value)
    }
    fn serialize_seq(self, n: Option<usize>) -> Result<Seq<'s>, Error> {
        self.item()?.serialize_seq(n)
    }
    fn serialize_tuple(self, n: usize) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_tuple(n)
    }
    fn serialize_tuple_struct(self, name: &'static str, n: usize) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_tuple_struct(name, n)
    }
    fn serialize_tuple_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        n: usize,
    ) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_tuple_variant(name, index, variant, n)
    }
    fn serialize_map(self, n: Option<usize>) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_map(n)
    }
    fn serialize_struct(self, name: &'static str, n: usize) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_struct(name, n)
    }
    fn serialize_struct_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        n: usize,
    ) -> Result<Compound<'s>, Error> {
        self.item()?.serialize_struct_variant(name, index, variant, n)
    }
}

impl ser::SerializeTuple for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Outcome {
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

impl ser::SerializeTupleStruct for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Outcome {
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

impl ser::SerializeTupleVariant for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Outcome {
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

impl ser::SerializeMap for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Outcome {
        key.serialize(Encoder { out: &mut *self.out })
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Outcome {
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

impl ser::SerializeStruct for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Outcome {
        text(self.out, key);
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

impl ser::SerializeStructVariant for Compound<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Outcome {
        text(self.out, key);
        value.serialize(Encoder { out: &mut *self.out })
    }

    fn end(self) -> Outcome {
        Compound::end(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Bytes {
        vec: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Byte(u8);

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    enum Shape {
        Unit,
        Newtype(Bytes),
        Tuple(u16, Vec<u8>),
        Struct { a: i64, b: Option<Vec<u8>> },
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(untagged)]
    enum Untagged {
        Int(u64),
        Text(String),
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Value {
        bytes: Bytes,
        nested: Vec<Vec<u8>>,
        wide: Vec<u16>,
        bytes_in_newtypes: Vec<Byte>,
        shapes: Vec<Shape>,
        map: BTreeMap<u32, Bytes>,
        untagged: Untagged,
        flag: bool,
        negative: i32,
        name: String,
        tuple: (u8, i8, u64),
        ratio: f64,
    }

    fn shape() -> impl Strategy<Value = Shape> {
        prop_oneof![
            Just(Shape::Unit),
            any::<Vec<u8>>().prop_map(|vec| Shape::Newtype(Bytes { vec })),
            (any::<u16>(), any::<Vec<u8>>()).prop_map(|(a, b)| Shape::Tuple(a, b)),
            (any::<i64>(), any::<Option<Vec<u8>>>()).prop_map(|(a, b)| Shape::Struct { a, b }),
        ]
    }

    fn value() -> impl Strategy<Value = Value> {
        (
            (any::<Vec<u8>>(), any::<Vec<Vec<u8>>>(), any::<Vec<u16>>(), any::<Vec<u8>>()),
            (prop::collection::vec(shape(), 0..4), any::<BTreeMap<u32, Vec<u8>>>()),
            (prop_oneof![any::<u64>().prop_map(Untagged::Int), any::<String>().prop_map(Untagged::Text)], any::<bool>(), any::<i32>(), any::<String>()),
            (any::<(u8, i8, u64)>(), -1e9f64..1e9),
        )
            .prop_map(|((bytes, nested, wide, small), (shapes, map), (untagged, flag, negative, name), (tuple, ratio))| Value {
                bytes: Bytes { vec: bytes },
                nested,
                wide,
                bytes_in_newtypes: small.into_iter().map(Byte).collect(),
                shapes,
                map: map.into_iter().map(|(k, vec)| (k, Bytes { vec })).collect(),
                untagged,
                flag,
                negative,
                name,
                tuple,
                ratio,
            })
    }

    proptest! {
        /// `ciborium` reads back what this encoder writes, as the value
        /// written; a byte sequence costs one byte per byte.
        #[test]
        fn ciborium_reads_back_every_value(v in value()) {
            let mut out = SecretBuf::default();
            encode(&v, &mut out).unwrap();
            let mut input = out.as_slice();
            let back: Value = ciborium::from_reader(&mut input).unwrap();
            prop_assert!(input.is_empty());
            prop_assert_eq!(&back, &v);
            let mut standard = Vec::new();
            ciborium::into_writer(&v, &mut standard).unwrap();
            prop_assert!(out.len() <= standard.len());
        }
    }

    #[test]
    fn byte_sequences_are_byte_strings() {
        let mut out = SecretBuf::default();
        encode(&Bytes { vec: vec![1, 200, 3] }, &mut out).unwrap();
        // {"vec": h'01c803'}
        assert_eq!(out.as_slice(), &[0xa1, 0x63, b'v', b'e', b'c', 0x43, 1, 200, 3]);
        let mut out = SecretBuf::default();
        encode(&Vec::<u8>::new(), &mut out).unwrap();
        assert_eq!(out.as_slice(), &[0x80]);
    }
}

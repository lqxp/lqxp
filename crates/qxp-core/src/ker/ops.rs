//! Operations of a sealed Kêr state entry and the plaintext that carries
//! them. One canonical encoding, big endian, one
//! strict decoder:
//!
//! ```text
//! plain = version u8 = 1 ‖ ker_id[32] ‖ count u8 (1..=64) ‖ (op u8 ‖ len u16 ‖ body)* ‖ zero padding
//! ```
//!
//! The plaintext has exactly one of the lengths of [`PLAIN_BUCKETS`], the
//! smallest that fits. Short texts carry a `u8` length, long ones a `u16`.

use super::KerRule;
use crate::channel::ModeratorId;
use crate::household::pairing::XWING_PK_LEN;
use crate::model::{ContactKeyId, KerId, MemberRef, Permissions};

pub const PLAIN_VERSION: u8 = 1;
/// Plaintext lengths: the sealed entry then fills 1, 2 or 3 leaves or the
/// entry cap.
pub const PLAIN_BUCKETS: [usize; 4] = [1_587, 5_678, 9_769, 12_856];
/// `version ‖ ker_id ‖ count`.
pub const PLAIN_HEADER_LEN: usize = 34;
pub const MAX_OPS: usize = 64;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_RULES_LEN: usize = 4_096;
pub const MAX_TOPIC_LEN: usize = 128;
pub const MAX_OVERWRITES: usize = 8;
/// Role ids 0..=31: one bit each in a role set.
pub const MAX_ROLE_ID: u8 = 31;
pub const MAX_CATEGORY_ID: u8 = 15;
/// Category of a room outside every category, and role of the `@everyone`
/// overwrite.
pub const NONE: u8 = 0xFF;
/// Room kind of a text room, the only one.
pub const ROOM_TEXT: u8 = 1;

pub const ROLE_HOISTED: u8 = 1;
pub const ROLE_MENTIONABLE: u8 = 2;
pub const ROLE_SELF_ASSIGNABLE: u8 = 4;
const ROLE_FLAGS: u8 = 0b111;

/// Who may join the Kêr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KerJoin {
    Approval,
    Open,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerInfo {
    pub name: String,
    pub description: String,
    pub rules: String,
    pub join: KerJoin,
    /// 1..=6: 1-10, 11-50, 51-200, 201-500, 501-1000, above 1000.
    pub size_bucket: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerRole {
    pub id: u8,
    pub name: String,
    /// `0xRRGGBB`.
    pub colour: u32,
    pub perms: Permissions,
    pub flags: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerCategory {
    pub id: u8,
    pub name: String,
    pub position: u8,
}

/// Rights a room adds and removes for a role ([`NONE`]: everyone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overwrite {
    pub role: u8,
    pub allow: Permissions,
    pub deny: Permissions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerRoomEntry {
    /// The room's MLS group id.
    pub group_id: [u8; 32],
    pub kind: u8,
    pub category: u8,
    pub position: u8,
    pub name: String,
    pub topic: String,
    pub request_public: [u8; XWING_PK_LEN],
    pub join_link: [u8; 32],
    /// Sorted by role, one per role.
    pub overwrites: Vec<Overwrite>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    SetInfo(KerInfo),
    SetEveryone(Permissions),
    PutRole(KerRole),
    DelRole(u8),
    PutCategory(KerCategory),
    DelCategory(u8),
    PutRoom(Box<KerRoomEntry>),
    DelRoom([u8; 32]),
    PutChannel([u8; 32]),
    DelChannel([u8; 32]),
    PutStaff { staff: ModeratorId, member: MemberRef, roles: u32 },
    DelStaff(ModeratorId),
    Ban(MemberRef),
    Unban(MemberRef),
    /// Staff change a member's roles by hand, or kick it (`roles` then 0).
    Reassign { member: MemberRef, at_ms: u64, roles: u32, kicked: bool },
    SetStaffRoom([u8; 32]),
}

impl Op {
    #[must_use]
    pub const fn code(&self) -> u8 {
        match self {
            Self::SetInfo(_) => 1,
            Self::SetEveryone(_) => 2,
            Self::PutRole(_) => 3,
            Self::DelRole(_) => 4,
            Self::PutCategory(_) => 5,
            Self::DelCategory(_) => 6,
            Self::PutRoom(_) => 7,
            Self::DelRoom(_) => 8,
            Self::PutChannel(_) => 9,
            Self::DelChannel(_) => 10,
            Self::PutStaff { .. } => 11,
            Self::DelStaff(_) => 12,
            Self::Ban(_) => 13,
            Self::Unban(_) => 14,
            Self::Reassign { .. } => 15,
            Self::SetStaffRoom(_) => 16,
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), KerRule> {
        match self {
            Self::SetInfo(i) => {
                put_text(out, &i.name, 1, MAX_NAME_LEN, Text::Name)?;
                put_text(out, &i.description, 2, MAX_DESCRIPTION_LEN, Text::Long)?;
                put_text(out, &i.rules, 2, MAX_RULES_LEN, Text::Long)?;
                out.push(match i.join {
                    KerJoin::Approval => 1,
                    KerJoin::Open => 2,
                });
                out.push(i.size_bucket);
            }
            Self::SetEveryone(p) => out.extend_from_slice(&p.bits().to_be_bytes()),
            Self::PutRole(r) => {
                out.push(r.id);
                put_text(out, &r.name, 1, MAX_NAME_LEN, Text::Name)?;
                out.extend_from_slice(&r.colour.to_be_bytes()[1..]);
                out.extend_from_slice(&r.perms.bits().to_be_bytes());
                out.push(r.flags);
            }
            Self::DelRole(id) | Self::DelCategory(id) => out.push(*id),
            Self::PutCategory(c) => {
                out.push(c.id);
                put_text(out, &c.name, 1, MAX_NAME_LEN, Text::Name)?;
                out.push(c.position);
            }
            Self::PutRoom(r) => {
                out.extend_from_slice(&r.group_id);
                out.extend_from_slice(&[r.kind, r.category, r.position]);
                put_text(out, &r.name, 1, MAX_NAME_LEN, Text::Name)?;
                put_text(out, &r.topic, 1, MAX_TOPIC_LEN, Text::Short)?;
                out.extend_from_slice(&r.request_public);
                out.extend_from_slice(&r.join_link);
                // At most 8: checked by the decoder of what this encodes.
                out.push(u8::try_from(r.overwrites.len()).map_err(|_| KerRule::Malformed)?);
                for o in &r.overwrites {
                    out.push(o.role);
                    out.extend_from_slice(&o.allow.bits().to_be_bytes());
                    out.extend_from_slice(&o.deny.bits().to_be_bytes());
                }
            }
            Self::DelRoom(id) | Self::PutChannel(id) | Self::DelChannel(id) | Self::SetStaffRoom(id) => out.extend_from_slice(id),
            Self::PutStaff { staff, member, roles } => {
                out.extend_from_slice(&staff.0);
                out.extend_from_slice(member.0.as_bytes());
                out.extend_from_slice(&roles.to_be_bytes());
            }
            Self::DelStaff(staff) => out.extend_from_slice(&staff.0),
            Self::Ban(m) | Self::Unban(m) => out.extend_from_slice(m.0.as_bytes()),
            Self::Reassign { member, at_ms, roles, kicked } => {
                out.extend_from_slice(member.0.as_bytes());
                out.extend_from_slice(&at_ms.to_be_bytes());
                out.extend_from_slice(&roles.to_be_bytes());
                out.push(u8::from(*kicked));
            }
        }
        Ok(())
    }

    fn decode_body(code: u8, body: &[u8]) -> Result<Self, KerRule> {
        let mut r = Reader(body);
        let op = match code {
            1 => {
                let name = r.text(1, MAX_NAME_LEN, Text::Name)?;
                let description = r.text(2, MAX_DESCRIPTION_LEN, Text::Long)?;
                let rules = r.text(2, MAX_RULES_LEN, Text::Long)?;
                let join = match r.u8()? {
                    1 => KerJoin::Approval,
                    2 => KerJoin::Open,
                    _ => return Err(KerRule::UnknownOp),
                };
                let size_bucket = r.u8()?;
                if !(1..=6).contains(&size_bucket) {
                    return Err(KerRule::Malformed);
                }
                Self::SetInfo(KerInfo { name, description, rules, join, size_bucket })
            }
            2 => Self::SetEveryone(r.perms()?),
            3 => {
                let id = r.role_id()?;
                let name = r.text(1, MAX_NAME_LEN, Text::Name)?;
                let c = r.take(3)?;
                let colour = u32::from_be_bytes([0, c[0], c[1], c[2]]);
                let perms = r.perms()?;
                let flags = r.u8()?;
                if flags & !ROLE_FLAGS != 0 {
                    return Err(KerRule::UnknownOp);
                }
                Self::PutRole(KerRole { id, name, colour, perms, flags })
            }
            4 => Self::DelRole(r.role_id()?),
            5 => {
                let id = r.category_id()?;
                let name = r.text(1, MAX_NAME_LEN, Text::Name)?;
                Self::PutCategory(KerCategory { id, name, position: r.u8()? })
            }
            6 => Self::DelCategory(r.category_id()?),
            7 => {
                let group_id = r.array()?;
                let (kind, category, position) = (r.u8()?, r.u8()?, r.u8()?);
                if kind != ROOM_TEXT {
                    return Err(KerRule::UnknownOp);
                }
                if category > MAX_CATEGORY_ID && category != NONE {
                    return Err(KerRule::Malformed);
                }
                let name = r.text(1, MAX_NAME_LEN, Text::Name)?;
                let topic = r.text(1, MAX_TOPIC_LEN, Text::Short)?;
                let request_public = r.array()?;
                let join_link = r.array()?;
                let count = usize::from(r.u8()?);
                if count > MAX_OVERWRITES {
                    return Err(KerRule::Malformed);
                }
                let mut overwrites: Vec<Overwrite> = Vec::with_capacity(count);
                for _ in 0..count {
                    let role = r.u8()?;
                    if role > MAX_ROLE_ID && role != NONE {
                        return Err(KerRule::Malformed);
                    }
                    let (allow, deny) = (r.perms()?, r.perms()?);
                    // Sorted, one per role: the one canonical form.
                    if overwrites.last().is_some_and(|o| o.role >= role) {
                        return Err(KerRule::Malformed);
                    }
                    overwrites.push(Overwrite { role, allow, deny });
                }
                Self::PutRoom(Box::new(KerRoomEntry { group_id, kind, category, position, name, topic, request_public, join_link, overwrites }))
            }
            8 => Self::DelRoom(r.array()?),
            9 => Self::PutChannel(r.array()?),
            10 => Self::DelChannel(r.array()?),
            11 => Self::PutStaff { staff: ModeratorId(r.array()?), member: r.member()?, roles: r.u32()? },
            12 => Self::DelStaff(ModeratorId(r.array()?)),
            13 => Self::Ban(r.member()?),
            14 => Self::Unban(r.member()?),
            15 => {
                let member = r.member()?;
                let at_ms = u64::from_be_bytes(r.array()?);
                let roles = r.u32()?;
                let kicked = match r.u8()? {
                    0 => false,
                    // A kick carries no roles: REMOVE alone must not assign any.
                    1 if roles == 0 => true,
                    _ => return Err(KerRule::Malformed),
                };
                Self::Reassign { member, at_ms, roles, kicked }
            }
            16 => Self::SetStaffRoom(r.array()?),
            _ => return Err(KerRule::UnknownOp),
        };
        if !r.0.is_empty() {
            return Err(KerRule::Malformed);
        }
        Ok(op)
    }
}

/// The padded plaintext of `ops` for the Kêr `ker`.
///
/// # Errors
/// `Malformed` for no op, more than [`MAX_OPS`], a field out of its bounds,
/// or ops that fill no bucket.
pub fn encode_plain(ker: &KerId, ops: &[Op]) -> Result<Vec<u8>, KerRule> {
    if ops.is_empty() || ops.len() > MAX_OPS {
        return Err(KerRule::Malformed);
    }
    let mut out = Vec::with_capacity(PLAIN_BUCKETS[0]);
    out.push(PLAIN_VERSION);
    out.extend_from_slice(ker.as_bytes());
    // At most 64: the cast is exact.
    out.push(ops.len() as u8);
    for op in ops {
        let mut body = Vec::new();
        op.encode_body(&mut body)?;
        out.push(op.code());
        out.extend_from_slice(&u16::try_from(body.len()).map_err(|_| KerRule::Malformed)?.to_be_bytes());
        out.extend_from_slice(&body);
    }
    let bucket = PLAIN_BUCKETS.iter().copied().find(|b| *b >= out.len()).ok_or(KerRule::Malformed)?;
    out.resize(bucket, 0);
    // What is encoded decodes: the decoder holds every bound.
    decode_plain(ker, &out)?;
    Ok(out)
}

/// Decodes the one canonical plaintext of the Kêr `ker`.
///
/// # Errors
/// `ForeignKer` for the plaintext of another Kêr; `UnknownOp` for what a
/// later version may add (another plaintext version, op, room kind, way to
/// join, role flag or right); `Malformed` for anything else: a length
/// that is no bucket, a larger bucket than needed, non-zero padding, a
/// count of 0 or above 64, a body of the wrong length.
pub fn decode_plain(ker: &KerId, plain: &[u8]) -> Result<Vec<Op>, KerRule> {
    if !PLAIN_BUCKETS.contains(&plain.len()) {
        return Err(KerRule::Malformed);
    }
    let mut r = Reader(plain);
    if r.u8()? != PLAIN_VERSION {
        return Err(KerRule::UnknownOp);
    }
    if r.array::<32>()? != *ker.as_bytes() {
        return Err(KerRule::ForeignKer);
    }
    let count = usize::from(r.u8()?);
    if count == 0 || count > MAX_OPS {
        return Err(KerRule::Malformed);
    }
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let code = r.u8()?;
        let len = usize::from(r.u16()?);
        ops.push(Op::decode_body(code, r.take(len)?)?);
    }
    let used = plain.len() - r.0.len();
    let smallest = PLAIN_BUCKETS.iter().copied().find(|b| *b >= used).ok_or(KerRule::Malformed)?;
    if smallest != plain.len() || r.0.iter().any(|b| *b != 0) {
        return Err(KerRule::Malformed);
    }
    Ok(ops)
}

#[derive(Clone, Copy)]
enum Text {
    /// The channel display-name rule: 1 byte at least, no control
    /// character, no surrounding whitespace.
    Name,
    /// May be empty, no control character.
    Short,
    /// May be empty, newline and tab allowed.
    Long,
}

fn text_ok(s: &str, max: usize, kind: Text) -> bool {
    let chars = match kind {
        Text::Long => s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t'),
        Text::Name | Text::Short => s.chars().all(|c| !c.is_control()),
    };
    let name = !matches!(kind, Text::Name) || (!s.is_empty() && s.trim() == s);
    s.len() <= max && chars && name
}

fn put_text(out: &mut Vec<u8>, s: &str, width: usize, max: usize, kind: Text) -> Result<(), KerRule> {
    if !text_ok(s, max, kind) {
        return Err(KerRule::Malformed);
    }
    // `max` fits the width: 64 and 128 in a u8, 512 and 4 096 in a u16.
    let len = s.len().to_be_bytes();
    out.extend_from_slice(&len[len.len() - width..]);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], KerRule> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(KerRule::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, KerRule> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, KerRule> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, KerRule> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], KerRule> {
        self.take(N)?.try_into().map_err(|_| KerRule::Malformed)
    }

    fn perms(&mut self) -> Result<Permissions, KerRule> {
        Permissions::from_bits(self.u32()?).ok_or(KerRule::UnknownOp)
    }

    fn member(&mut self) -> Result<MemberRef, KerRule> {
        Ok(MemberRef(ContactKeyId::from_bytes(self.array()?)))
    }

    fn role_id(&mut self) -> Result<u8, KerRule> {
        let id = self.u8()?;
        if id > MAX_ROLE_ID { Err(KerRule::Malformed) } else { Ok(id) }
    }

    fn category_id(&mut self) -> Result<u8, KerRule> {
        let id = self.u8()?;
        if id > MAX_CATEGORY_ID { Err(KerRule::Malformed) } else { Ok(id) }
    }

    fn text(&mut self, width: usize, max: usize, kind: Text) -> Result<String, KerRule> {
        let len = if width == 1 { usize::from(self.u8()?) } else { usize::from(self.u16()?) };
        let s = std::str::from_utf8(self.take(len)?).map_err(|_| KerRule::Malformed)?;
        if text_ok(s, max, kind) { Ok(s.to_owned()) } else { Err(KerRule::Malformed) }
    }
}

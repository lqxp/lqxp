//! Calls as the user interface sees them: state, members and what they
//! send. Ringing, accepting and hanging up travel as MLS messages in the
//! conversation; members of a running call only know each other by the
//! per-call numbers the Studio draws ([`CallPeer`]) until a member's
//! signed announcement names its MLS leaf.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::group::MemberRef;
use super::ids::{CallId, CallPeer, ConversationId};

/// Media a member sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallMedia {
    pub audio: bool,
    pub video: bool,
    pub screen: bool,
}

impl CallMedia {
    /// Bit mask of `CALL_JOIN` and of the invitation.
    #[must_use]
    pub fn mask(self) -> u8 {
        use qxp_wire::body::{MEDIA_AUDIO, MEDIA_SCREEN, MEDIA_VIDEO};
        (if self.audio { MEDIA_AUDIO } else { 0 })
            | (if self.video { MEDIA_VIDEO } else { 0 })
            | (if self.screen { MEDIA_SCREEN } else { 0 })
    }

    /// `None` for unknown bits.
    #[must_use]
    pub fn from_mask(mask: u8) -> Option<Self> {
        use qxp_wire::body::{MEDIA_AUDIO, MEDIA_SCREEN, MEDIA_VIDEO};
        if mask & !(MEDIA_AUDIO | MEDIA_VIDEO | MEDIA_SCREEN) != 0 {
            return None;
        }
        Some(Self { audio: mask & MEDIA_AUDIO != 0, video: mask & MEDIA_VIDEO != 0, screen: mask & MEDIA_SCREEN != 0 })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum CallDirection {
    Outgoing,
    Incoming,
}

/// Why the Studio refused a member (`CALL_REFUSED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum CallRefusal {
    CapacityFull,
    TokenInvalid,
    SessionFull,
    Expired,
    /// A member closed the call reference (a host's removal).
    Closed,
}

impl From<qxp_wire::body::RefusalReason> for CallRefusal {
    fn from(r: qxp_wire::body::RefusalReason) -> Self {
        use qxp_wire::body::RefusalReason as R;
        match r {
            R::CapacityFull => Self::CapacityFull,
            R::TokenInvalid => Self::TokenInvalid,
            R::SessionFull => Self::SessionFull,
            R::Expired => Self::Expired,
            R::Closed => Self::Closed,
        }
    }
}

/// How a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "reason", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum CallEnd {
    /// This device hung up.
    HungUp,
    /// The other side hung up.
    RemoteHungUp,
    /// The callee declined.
    Declined,
    /// The caller cancelled before an answer.
    Cancelled,
    /// Rang on this device without an answer.
    Missed,
    /// Nobody answered our call in time.
    NoAnswer,
    /// Accepted or declined on another device of this account.
    AnsweredElsewhere,
    Refused { refusal: CallRefusal },
    /// The Studio connection was lost.
    ConnectionLost,
    /// Answered, but the other side did not reach the call in time.
    Unreachable,
    /// The voice room's key changed with the group epoch or the UTC day:
    /// join the room again.
    RoomChanged,
    /// A host removed this member from the call.
    Removed,
}

/// What a host control changed in a group call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum CallHostEvent {
    /// The waiting list changed: read the host view again.
    WaitingChanged,
    /// This device holds the call's key: join with `connectCall`.
    Admitted,
    /// A host refused our request to join.
    Denied,
    /// A host removed us; the call ends here with `CallEnd::Removed`.
    Removed,
    /// A host asks everyone to turn the microphone off: turn ours off
    /// once; the user may turn it on again.
    MuteRequested { by: MemberRef },
    /// After a removal the call runs under new keys on a new Studio
    /// membership: the peers start anew (`callPeer` events), and the media
    /// path takes the frame keys again and opens its media session again.
    Moved,
    /// A member was removed and no host gave us the new key in time: our
    /// media is stopped until a host removes the member again.
    KeyStalled,
}

/// Who may take part in a group call, as this device saw its controls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallHostView {
    pub waiting_room: bool,
    /// This member's role holds the mute right: it may admit, deny, mute
    /// all and remove.
    pub host: bool,
    /// This device may join now (`connectCall`).
    pub can_join: bool,
    /// This device must ask first (`sendJoinRequest`), then wait for
    /// `Admitted`.
    pub must_ask: bool,
    /// This member asked and waits for a host.
    pub waiting_self: bool,
    /// Members waiting, oldest request first.
    pub waiting: Vec<MemberRef>,
    /// Members a host removed.
    pub removed: Vec<MemberRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "state", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum CallState {
    /// Incoming, not answered yet.
    Ringing,
    /// Outgoing, not answered yet.
    Calling,
    /// Answered; joining the Studio or waiting for a member.
    Connecting,
    /// At least one other member is in the call.
    Active,
    Ended { end: CallEnd },
}

/// Flags of a member's `MEDIA_STATE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MediaFlags {
    pub microphone: bool,
    pub camera: bool,
    pub screen: bool,
    pub deafened: bool,
}

impl MediaFlags {
    #[must_use]
    pub fn bits(self) -> u8 {
        u8::from(self.microphone) | u8::from(self.camera) << 1 | u8::from(self.screen) << 2 | u8::from(self.deafened) << 3
    }

    /// `None` for unknown bits.
    #[must_use]
    pub fn from_bits(bits: u8) -> Option<Self> {
        (bits < 16).then_some(Self {
            microphone: bits & 1 != 0,
            camera: bits & 2 != 0,
            screen: bits & 4 != 0,
            deafened: bits & 8 != 0,
        })
    }
}

/// A reaction sent during a call, shown once over the sender's tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum CallReaction {
    Like = 1,
    Love = 2,
    Laugh = 3,
    Applause = 4,
    Surprised = 5,
    Celebrate = 6,
}

impl CallReaction {
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// `None` for 0 (no reaction) and unknown codes.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Like,
            2 => Self::Love,
            3 => Self::Laugh,
            4 => Self::Applause,
            5 => Self::Surprised,
            6 => Self::Celebrate,
            _ => return None,
        })
    }
}

/// What happened to a member of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum PeerChange {
    Joined,
    Left,
    /// Its announcement verified: `leaf` is known and its frames can be
    /// checked.
    Verified,
    /// Its announcement did not verify: its media must not be played.
    Refused,
}

/// A member of a call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallPeerView {
    pub peer: CallPeer,
    /// MLS leaf named by its verified announcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub leaf: Option<u32>,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub media: Option<MediaFlags>,
    /// Display name its announcement carried (not verified: a member names
    /// itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub name: Option<String>,
}

/// A call of this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallView {
    pub call: CallId,
    pub conversation: ConversationId,
    pub direction: CallDirection,
    pub state: CallState,
    pub media: CallMedia,
    pub created_ms: u64,
    /// A group's voice room: joined at will, never rings.
    pub room: bool,
    /// Group call or voice room (more than two parties possible).
    pub group: bool,
    /// Our number in the call, once joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub peer: Option<CallPeer>,
    pub peers: Vec<CallPeerView>,
}

/// What the media relay (Pons) said about our media session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RelayMessage {
    /// Time-limited TURN credentials (`expires` in seconds since the
    /// epoch) and the TURN URLs to use: the only ICE servers of the call.
    Turn { expires: u64, username: String, password: String, urls: Vec<String> },
    /// The relay's answer to our one offer.
    Answer { sdp: String },
    /// Tor transport: the token to present on the native media stream.
    Native { token: NativeMediaToken },
    /// Streams of other members added to or removed from our receive slots.
    Streams { changes: Vec<StreamChange> },
    /// The relay's answer to [`crate::client::Client::request_call_screen`]:
    /// whether its budget took our screen.
    Screen { admitted: bool },
}

/// One change of our receive slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "change", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum StreamChange {
    /// `stream` of member `owner` arrives on the transceiver whose `mid`
    /// is `slot`.
    Added { stream: u32, owner: CallPeer, kind: StreamKind, slot: String },
    Removed { stream: u32 },
}

/// The layer we take of a member's stream: `layer` 0 (lowest) to 2, or
/// absent to stop it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct StreamLayer {
    pub stream: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub layer: Option<u8>,
}

/// What a member's stream carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum StreamKind {
    Audio,
    Video,
    /// The member's shared screen (its second video track).
    Screen,
}

/// Media frames this device encrypted and decrypted in the running call,
/// and the incoming ones it refused (never played).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct FrameCounts {
    pub encrypted: u64,
    pub decrypted: u64,
    pub malformed: u64,
    pub unknown_key: u64,
    pub replayed: u64,
    pub auth_failed: u64,
    /// Decrypted frames whose padding did not parse.
    pub bad_padding: u64,
    /// Frames of one member that came on another member's stream.
    pub wrong_sender: u64,
    /// Frames refused by their sender's statements: absent from them, or
    /// on a stream stopped by a bad or missing statement.
    pub unverified: u64,
    /// Statements we sealed.
    pub statements: u64,
    /// Statements dropped because the media path did not take them.
    pub statements_dropped: u64,
    /// Members' statements refused (bad signature, contradiction, unknown sender).
    pub statements_refused: u64,
    /// Streams stopped because frames waited too long for their statement.
    pub statements_missing: u64,
    /// Go Live manifests we signed.
    pub manifests: u64,
    /// Broadcasters' manifests refused (bad signature, chain, entry); each
    /// stops that broadcast.
    pub manifests_refused: u64,
    /// Broadcasts stopped because their manifests stopped.
    pub manifests_missing: u64,
    /// Frames of a broadcast not shown: no verified manifest (yet), or the
    /// broadcast was stopped.
    pub live_unverified: u64,
}

/// Opaque session data a member sent (SDP, ICE restart), as a byte buffer
/// (`Uint8Array` in TypeScript).
#[derive(Clone, PartialEq, Eq)]
pub struct SignalPayload(pub Vec<u8>);

impl core::fmt::Debug for SignalPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SignalPayload({} bytes)", self.0.len())
    }
}

impl Serialize for SignalPayload {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignalPayload {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl<'de> serde::de::Visitor<'de> for Bytes {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_bytes(Bytes).map(Self)
    }
}

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_SIGNAL_PAYLOAD: &'static str = r#"
/** Session data of a call member (SDP, ICE restart). */
export type SignalPayload = Uint8Array;
"#;

/// How this device carries the media of one call. `Direct` (UDP to our
/// relay) shows the relay this device's address and is the default once
/// the user has seen the call IP notice; `Tor` keeps the address hidden at
/// the cost of delay (often above 400 ms mouth to ear).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum CallTransport {
    #[default]
    Direct,
    Tor,
}

impl CallTransport {
    #[must_use]
    pub fn wire(self) -> qxp_wire::body::MediaTransport {
        match self {
            Self::Direct => qxp_wire::body::MediaTransport::WebRtc,
            Self::Tor => qxp_wire::body::MediaTransport::Native,
        }
    }
}

/// The token a member presents first on its native media stream
/// (`Uint8Array` of 32 bytes in TypeScript). It admits one stream once.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeMediaToken(pub [u8; qxp_wire::body::NATIVE_TOKEN_LEN]);

impl core::fmt::Debug for NativeMediaToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NativeMediaToken(..)")
    }
}

impl Serialize for NativeMediaToken {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for NativeMediaToken {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = SignalPayload::deserialize(d)?.0;
        bytes.try_into().map(Self).map_err(|_| serde::de::Error::custom("a native media token has 32 bytes"))
    }
}

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_NATIVE_MEDIA_TOKEN: &'static str = r#"
/** Token of a native media stream (32 bytes). */
export type NativeMediaToken = Uint8Array;
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_flags_refuse_unknown_bits() {
        let media = CallMedia { audio: true, video: false, screen: true };
        assert_eq!(CallMedia::from_mask(media.mask()), Some(media));
        assert_eq!(CallMedia::from_mask(8), None);
        let flags = MediaFlags { microphone: true, ..MediaFlags::default() };
        for code in 0..=255u8 {
            assert_eq!(CallReaction::from_code(code).map(CallReaction::code), (1..=6).contains(&code).then_some(code));
        }
        assert_eq!(flags.bits(), 1);
        assert_eq!(MediaFlags::from_bits(1), Some(flags));
        assert_eq!(MediaFlags::from_bits(16), None, "the raised-hand flag is gone");
        assert_eq!(MediaFlags::from_bits(32), None);
    }

    #[test]
    fn states_serialize_tagged() {
        let ended = CallState::Ended { end: CallEnd::Refused { refusal: CallRefusal::SessionFull } };
        let json = serde_json::to_value(ended).unwrap();
        assert_eq!(json, serde_json::json!({ "state": "ended", "end": { "reason": "refused", "refusal": "sessionFull" } }));
        assert_eq!(serde_json::from_value::<CallState>(json).unwrap(), ended);
        let payload = SignalPayload(vec![1, 2, 3]);
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(serde_json::from_value::<SignalPayload>(json).unwrap(), payload);
        let native = RelayMessage::Native { token: NativeMediaToken([7; 32]) };
        let json = serde_json::to_value(&native).unwrap();
        assert_eq!(json["kind"], "native");
        assert_eq!(serde_json::from_value::<RelayMessage>(json).unwrap(), native);
        assert!(serde_json::from_value::<NativeMediaToken>(serde_json::json!([1, 2, 3])).is_err());
        assert_eq!(serde_json::to_value(CallTransport::default()).unwrap(), "direct");
    }
}

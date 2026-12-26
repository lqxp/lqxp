//! What an offer may contain before str0m parses it:
//! relay candidates only, so no member address reaches the relay through
//! signalling; no RFC 6464 audio level, which shows who speaks packet by
//! packet. Opus DTX is accepted: packet timing shows speech, never its content.

use crate::PonsError;

/// Largest SDP accepted (the sealed signal of the Studio holds 12 000 bytes).
pub const MAX_SDP_LEN: usize = 12_000;
/// m-lines in one offer: the member's own tracks plus its receive slots.
pub const MAX_MEDIA_LINES: usize = 64;

const AUDIO_LEVEL_URN: &str = "urn:ietf:params:rtp-hdrext:ssrc-audio-level";
const CSRC_AUDIO_LEVEL_URN: &str = "urn:ietf:params:rtp-hdrext:csrc-audio-level";

pub fn check_offer(sdp: &str) -> Result<(), PonsError> {
    if sdp.len() > MAX_SDP_LEN {
        return Err(PonsError::SdpTooLarge);
    }
    let mut media_lines = 0usize;
    for line in sdp.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("m=") {
            media_lines += 1;
            if media_lines > MAX_MEDIA_LINES {
                return Err(PonsError::SdpTooLarge);
            }
        } else if let Some(candidate) = line.strip_prefix("a=candidate:") {
            if !is_relay_candidate(candidate) {
                return Err(PonsError::SdpPolicy("non-relay candidate"));
            }
        } else if line.starts_with("a=extmap:") && (line.contains(AUDIO_LEVEL_URN) || line.contains(CSRC_AUDIO_LEVEL_URN)) {
            return Err(PonsError::SdpPolicy("audio level extension"));
        }
    }
    Ok(())
}

/// `foundation component transport priority address port typ <type> ...`
fn is_relay_candidate(candidate: &str) -> bool {
    let mut words = candidate.split_ascii_whitespace();
    while let Some(w) = words.next() {
        if w == "typ" {
            return words.next() == Some("relay");
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn candidates_must_be_relay() {
        let relay = "v=0\r\na=candidate:1 1 udp 2 192.0.2.1 3478 typ relay raddr 0.0.0.0 rport 0\r\n";
        assert!(check_offer(relay).is_ok());
        for typ in ["host", "srflx", "prflx"] {
            let sdp = format!("v=0\r\na=candidate:1 1 udp 2 192.0.2.1 3478 typ {typ}\r\n");
            assert_eq!(check_offer(&sdp), Err(PonsError::SdpPolicy("non-relay candidate")));
        }
        assert!(check_offer("a=candidate:1 1 udp 2 192.0.2.1 3478\r\n").is_err());
    }

    #[test]
    fn audio_level_and_size_are_refused_but_dtx_is_accepted() {
        assert!(check_offer("a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n").is_err());
        assert!(check_offer("a=fmtp:111 minptime=10;usedtx=1;cbr=1\r\n").is_ok());
        assert!(check_offer("a=fmtp:111 minptime=10;usedtx=0;cbr=1\r\n").is_ok());
        assert_eq!(check_offer(&"a".repeat(MAX_SDP_LEN + 1)), Err(PonsError::SdpTooLarge));
        assert_eq!(check_offer(&"m=audio 9 UDP/TLS/RTP/SAVPF 111\n".repeat(MAX_MEDIA_LINES + 1)), Err(PonsError::SdpTooLarge));
    }
}

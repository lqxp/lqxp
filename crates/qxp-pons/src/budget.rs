//! Media admission: one egress budget for the whole relay.
//! A join reserves what it will receive plus what the members already in
//! the call will receive from it; a layer upgrade reserves the difference.
//! Joins and upgrades past the budget are refused; nothing already running
//! is cut.

/// What a member may send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MediaMask {
    pub audio: bool,
    pub video: bool,
}

/// Simulcast layer a receiver takes from one stream; audio has layer 0 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Layer(u8);

impl Layer {
    pub const LOW: Self = Self(0);
    pub const MAX: u8 = 2;

    #[must_use]
    pub const fn new(index: u8) -> Option<Self> {
        if index <= Self::MAX {
            Some(Self(index))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }
}

/// Egress of one forwarded stream in kbit/s, packet overhead and frame
/// statements included (85.8 kbit/s audio; video tier ×
/// 1.06 + 3.8 kbit/s of digests).
#[must_use]
pub const fn stream_kbps(video: bool, layer: Layer) -> u32 {
    if !video {
        return 86;
    }
    match layer.0 {
        0 => 163,
        1 => 428,
        _ => 1_064,
    }
}

/// What joining costs: what the newcomer receives from `senders` (audio and
/// video counts, lowest layer) and what each of the `members` already
/// there receives from it.
#[must_use]
pub fn join_kbps(media: MediaMask, members: u32, audio_senders: u32, video_senders: u32) -> u64 {
    let own = u64::from(if media.audio { stream_kbps(false, Layer::LOW) } else { 0 })
        + u64::from(if media.video { stream_kbps(true, Layer::LOW) } else { 0 });
    let received = u64::from(audio_senders) * u64::from(stream_kbps(false, Layer::LOW))
        + u64::from(video_senders) * u64::from(stream_kbps(true, Layer::LOW));
    own * u64::from(members) + received
}

#[derive(Debug)]
pub struct Budget {
    limit_kbps: u64,
    used_kbps: u64,
}

impl Budget {
    #[must_use]
    pub const fn new(limit_kbps: u64) -> Self {
        Self { limit_kbps, used_kbps: 0 }
    }

    /// Reserves `kbps`, or refuses without reserving anything.
    pub fn reserve(&mut self, kbps: u64) -> bool {
        match self.used_kbps.checked_add(kbps) {
            Some(total) if total <= self.limit_kbps => {
                self.used_kbps = total;
                true
            }
            _ => false,
        }
    }

    pub fn release(&mut self, kbps: u64) {
        self.used_kbps = self.used_kbps.saturating_sub(kbps);
    }

    #[must_use]
    pub const fn used(&self) -> u64 {
        self.used_kbps
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn budget_refuses_past_the_limit_and_keeps_what_it_had() {
        let mut b = Budget::new(1_000);
        assert!(b.reserve(600));
        assert!(!b.reserve(401));
        assert_eq!(b.used(), 600);
        assert!(b.reserve(400));
        b.release(1_000);
        assert_eq!(b.used(), 0);
        assert!(!b.reserve(u64::MAX));
    }

    #[test]
    fn join_cost_follows_the_plan_formula() {
        let audio = MediaMask { audio: true, video: false };
        // Second member of a 1:1 audio call: 86 out to the first, 86 in.
        assert_eq!(join_kbps(audio, 1, 1, 0), 172);
        // Sixth member of an all-audio room of five.
        assert_eq!(join_kbps(audio, 5, 5, 0), 10 * 86);
        assert_eq!(Layer::new(3), None);
    }
}

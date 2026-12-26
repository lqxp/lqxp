//! Which parts of a received attachment are fetched without a tap, and
//! when. Text and the attachment message itself are never delayed: only
//! the file reads are.

use crate::kdf;
use crate::model::{AutoDownload, MediaPart, NetworkInfo, NetworkKind};

/// Mean and cap of the delay before an automatic download, of a preview as
/// of a whole file: reads of one file by its recipients do not
/// start together right after the upload, which blurs the link a single
/// operator draws from timing.
pub const AUTO_DELAY_MEAN_MS: u64 = 15_000;
pub const AUTO_DELAY_CAP_MS: u64 = 60_000;

/// Largest file fetched without a tap, on any network. The longest voice
/// note (15 minutes at 24 kbit/s) weighs 2.7 MB and a phone photo 3 to
/// 8 MB; a video is a tap.
pub const AUTO_MAX_LEN: u64 = 10_000_000;

/// Whether the network may carry automatic downloads. A browser that
/// cannot tell (Firefox, Safari, desktop Chrome) counts as unmetered:
/// assuming metered would end automatic downloads for most web users,
/// while `saveData` still lets a user opt out.
#[must_use]
pub fn unmetered(network: NetworkInfo) -> bool {
    !network.save_data && network.kind != NetworkKind::Metered
}

/// Whether `part` is fetched without a tap. `maximum`: the Maximum privacy
/// profile, where nothing is.
#[must_use]
pub fn auto_fetch(policy: AutoDownload, maximum: bool, network: NetworkInfo, part: MediaPart) -> bool {
    if maximum {
        return false;
    }
    match (part, policy) {
        (MediaPart::Thumbnail, _) | (MediaPart::Full, AutoDownload::Always) => true,
        (MediaPart::Full, AutoDownload::WifiOnly) => unmetered(network),
        (MediaPart::Full, AutoDownload::Never) => false,
    }
}

/// Delay before an automatic download: exponential with
/// mean [`AUTO_DELAY_MEAN_MS`], capped at [`AUTO_DELAY_CAP_MS`].
///
/// # Errors
/// When the OS generator fails.
pub fn auto_delay_ms() -> crate::Result<u64> {
    const SCALE: u64 = 1 << 53;
    // u in (0, 1]: ln(u) is finite.
    let u = (kdf::random_below(SCALE)? + 1) as f64 / SCALE as f64;
    let delay = -(AUTO_DELAY_MEAN_MS as f64) * u.ln();
    // Non-negative and capped, so the cast is exact enough and in range.
    Ok((delay as u64).min(AUTO_DELAY_CAP_MS))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(kind: NetworkKind, save_data: bool) -> NetworkInfo {
        NetworkInfo { kind, save_data }
    }

    #[test]
    fn decision_table() {
        use AutoDownload::{Always, Never, WifiOnly};
        use MediaPart::{Full, Thumbnail};
        use NetworkKind::{Metered, Unknown, Unmetered};
        let rows = [
            (WifiOnly, net(Unmetered, false), true, true),
            (WifiOnly, net(Unknown, false), true, true),
            (WifiOnly, net(Unknown, true), true, false),
            (WifiOnly, net(Unmetered, true), true, false),
            (WifiOnly, net(Metered, false), true, false),
            (Always, net(Metered, true), true, true),
            (Never, net(Unmetered, false), true, false),
        ];
        for (policy, network, thumb, full) in rows {
            assert_eq!(auto_fetch(policy, false, network, Thumbnail), thumb, "{policy:?} {network:?}");
            assert_eq!(auto_fetch(policy, false, network, Full), full, "{policy:?} {network:?}");
            for part in [Thumbnail, Full] {
                assert!(!auto_fetch(policy, true, network, part), "nothing automatic in Maximum");
            }
        }
    }

    /// 20 000 draws: all within the cap, mean close to the capped
    /// exponential's 15 000 × (1 − e^−4) ≈ 14 725 ms.
    #[test]
    fn delays_follow_a_capped_exponential() {
        let n = 20_000u64;
        let draws: Vec<u64> = (0..n).map(|_| auto_delay_ms().unwrap()).collect();
        assert!(draws.iter().all(|&d| d <= AUTO_DELAY_CAP_MS));
        let mean = draws.iter().sum::<u64>() / n;
        assert!((13_900..=15_600).contains(&mean), "{mean}");
        let at_cap = draws.iter().filter(|&&d| d == AUTO_DELAY_CAP_MS).count() as f64 / n as f64;
        // P(X > 60 s) = e^−4 ≈ 1.8 %.
        assert!((0.01..0.03).contains(&at_cap), "{at_cap}");
    }
}

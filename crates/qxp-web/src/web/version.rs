//! Release version strings: `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`.
//!
//! Versions name archives and select installed releases, and they gate the
//! anti-rollback floor, so the accepted syntax is deliberately narrow.

use std::cmp::Ordering;

const MAX_VERSION_LEN: usize = 64;

/// Returns the canonical form (one leading `v` removed) or `None` when the
/// string is not an accepted version.
pub fn normalize(raw: &str) -> Option<String> {
    let text = raw.trim();
    let text = text
        .strip_prefix('v')
        .or_else(|| text.strip_prefix('V'))
        .unwrap_or(text);
    if text.is_empty() || text.len() > MAX_VERSION_LEN {
        return None;
    }
    parse(text)?;
    Some(text.to_owned())
}

struct Parsed<'a> {
    core: [u64; 3],
    pre: Option<&'a str>,
}

fn parse(text: &str) -> Option<Parsed<'_>> {
    let (without_build, build) = match text.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (text, None),
    };
    if let Some(build) = build {
        if !valid_identifiers(build) {
            return None;
        }
    }
    let (core_text, pre) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };
    if let Some(pre) = pre {
        if !valid_identifiers(pre) {
            return None;
        }
    }
    let mut core = [0u64; 3];
    let mut parts = core_text.split('.');
    for slot in &mut core {
        let part = parts.next()?;
        if part.is_empty()
            || part.len() > 9
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Parsed { core, pre })
}

fn valid_identifiers(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|id| {
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Semantic-versioning precedence. Both inputs must be normalized versions;
/// an unparsable input sorts first so it can never satisfy a floor.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (Some(left), Some(right)) = (parse(a), parse(b)) else {
        return parse(a).is_some().cmp(&parse(b).is_some());
    };
    left.core.cmp(&right.core).then_with(|| match (left.pre, right.pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(l), Some(r)) => compare_prerelease(l, r),
    })
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut left = a.split('.');
    let mut right = b.split('.');
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(l), Some(r)) => {
                let ordering = match (l.parse::<u64>(), r.parse::<u64>()) {
                    (Ok(l), Ok(r)) => l.cmp(&r),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => l.cmp(r),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects() {
        assert_eq!(normalize("v1.20.5").as_deref(), Some("1.20.5"));
        assert_eq!(normalize(" 1.2.3-rc.1 ").as_deref(), Some("1.2.3-rc.1"));
        assert_eq!(normalize("1.2.3+build.7").as_deref(), Some("1.2.3+build.7"));
        for bad in [
            "",
            "v",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3/../x",
            "1.2.3 4",
            "../1.2.3",
            "1.2.3-é",
            "vv1.2.3",
        ] {
            assert!(normalize(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn orders_by_semver_precedence() {
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.10.0",
            "2.0.0",
        ];
        for pair in ordered.windows(2) {
            assert_eq!(compare(pair[0], pair[1]), Ordering::Less, "{pair:?}");
            assert_eq!(compare(pair[1], pair[0]), Ordering::Greater, "{pair:?}");
        }
        assert_eq!(compare("1.2.3+a", "1.2.3+b"), Ordering::Equal);
        assert_eq!(compare("garbage", "0.0.1"), Ordering::Less);
    }
}

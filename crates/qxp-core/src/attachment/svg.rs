//! Strict recognizer for SVG documents, which `infer` does not detect.
//!
//! A received SVG is only ever shown through `<img>`, where SVG 2 §1.9
//! "secure animated mode" runs no script and loads no external reference
//! (<https://www.w3.org/TR/SVG2/conform.html>). The
//! inert check below is a second, conservative layer: anything that could
//! script, load or expand is refused, and so are constructs we do not
//! parse (DOCTYPE, CSS escapes), at the cost of some honest drawings.

/// Largest SVG shown inline; bigger ones are downloads.
pub const SVG_MAX_LEN: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Svg {
    Inert,
    Active,
}

/// `Some` when `bytes` is a UTF-8 XML document whose root element is
/// `<svg`, after an optional BOM, XML declaration, comments and DOCTYPE.
pub(crate) fn recognize(bytes: &[u8]) -> Option<Svg> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let text = core::str::from_utf8(bytes).ok()?;
    let mut rest = text.trim_start_matches(is_xml_space);
    if let Some(after) = rest.strip_prefix("<?xml") {
        rest = &after[after.find("?>")? + 2..];
    }
    loop {
        rest = rest.trim_start_matches(is_xml_space);
        if let Some(after) = rest.strip_prefix("<!--") {
            rest = &after[after.find("-->")? + 3..];
        } else if let Some(after) = rest.strip_prefix("<!DOCTYPE") {
            let end = match (after.find('['), after.find('>')) {
                (Some(open), Some(close)) if open < close => open + after[open..].find("]>")? + 1,
                (_, close) => close?,
            };
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    let after = rest.strip_prefix("<svg")?;
    if !after.starts_with(|c: char| is_xml_space(c) || c == '>' || c == '/') {
        return None;
    }
    Some(if bytes.len() <= SVG_MAX_LEN && inert(text) { Svg::Inert } else { Svg::Active })
}

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Substrings (ASCII lowercase) that make a document active or unparsed
/// by this check: script and embedding elements, entity declarations,
/// style sheet imports, URL schemes, CSS escapes.
const FORBIDDEN: &[&str] = &[
    "<!doctype",
    "<!entity",
    "<?xml-stylesheet",
    "<script",
    "<foreignobject",
    "<iframe",
    "<embed",
    "<object",
    "<audio",
    "<video",
    "<handler",
    "<listener",
    "javascript:",
    "data:",
    "@import",
    "image-set",
    "\\",
];

fn inert(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN.iter().all(|s| !lower.contains(s))
        && only_fragment_refs(&lower, "href", '=')
        && only_fragment_refs(&lower, "url", '(')
        && !has_event_attribute(lower.as_bytes())
}

/// Every `href=` value and every `url(` argument must be a same-document
/// `#fragment` (gradients, clip paths, `<use>` of local symbols). Any other
/// occurrence of the word, even in text, fails.
fn only_fragment_refs(lower: &str, word: &str, opener: char) -> bool {
    lower.match_indices(word).all(|(at, _)| {
        let rest = lower[at + word.len()..].trim_start_matches(is_xml_space);
        let Some(rest) = rest.strip_prefix(opener) else {
            return false;
        };
        let rest = rest.trim_start_matches(is_xml_space);
        let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
        rest.starts_with('#')
    })
}

/// An attribute `on<letters>=` (`onload`, `onclick`, `onbegin`, ...)
/// after a space, quote or slash.
fn has_event_attribute(lower: &[u8]) -> bool {
    lower.windows(3).enumerate().any(|(i, w)| {
        if !matches!(w[0], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'/') || &w[1..] != b"on" {
            return false;
        }
        let name = &lower[i + 3..];
        let letters = name.iter().take_while(|b| b.is_ascii_lowercase()).count();
        letters > 0
            && name[letters..]
                .iter()
                .find(|b| !b" \t\r\n".contains(b))
                .is_some_and(|&b| b == b'=')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = r#"xmlns="http://www.w3.org/2000/svg""#;

    #[test]
    fn plain_drawings_are_inert() {
        let docs = [
            format!(r#"<svg {NS} viewBox="0 0 10 10"><rect width="5" height="5"/></svg>"#),
            format!("\u{FEFF}<?xml version=\"1.0\"?>\n<!-- logo -->\n<svg {NS}><circle r=\"3\"/></svg>"),
            format!(
                r##"<svg {NS}><defs><linearGradient id="g"/></defs><rect fill="url(#g)"/><use href="#g"/><use xlink:href = '#g'/></svg>"##
            ),
            format!(r#"<svg {NS}><text>money on the table</text></svg>"#),
        ];
        for doc in docs {
            assert_eq!(recognize(doc.as_bytes()), Some(Svg::Inert), "{doc}");
        }
    }

    #[test]
    fn active_or_unparsed_constructs_are_refused() {
        let bodies = [
            "<script>alert(1)</script>",
            "<SCRIPT>alert(1)</SCRIPT>",
            r#"<rect onload="alert(1)"/>"#,
            "<rect\nONCLICK =\n'x'/>",
            r#"<rect/onload=alert(1)>"#,
            r#"<image href="https://tracker.example/p.png"/>"#,
            r#"<use xlink:href="other.svg#a"/>"#,
            r#"<rect style="fill:url(https://tracker.example/f)"/>"#,
            r#"<style>@import 'https://tracker.example/x.css';</style>"#,
            r#"<style>rect { fill: \75 rl(https://tracker.example) }</style>"#,
            r#"<a href="javascript:alert(1)"><rect/></a>"#,
            r#"<a href="&#106;avascript:alert(1)"><rect/></a>"#,
            "<foreignObject><div/></foreignObject>",
            r#"<set attributeName="href" to="https://tracker.example"/>"#,
            r#"<image href="data:image/svg+xml,&lt;svg onload=alert(1)&gt;"/>"#,
            r#"<rect fill="image-set('https://tracker.example/x.png')"/>"#,
        ];
        for body in bodies {
            let doc = format!("<svg {NS}>{body}</svg>");
            assert_eq!(recognize(doc.as_bytes()), Some(Svg::Active), "{body}");
        }
    }

    #[test]
    fn doctype_and_entities_are_active() {
        let billion = format!(
            "<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;\">]><svg {NS}><text>&b;</text></svg>"
        );
        assert_eq!(recognize(billion.as_bytes()), Some(Svg::Active));
        let public = format!(
            "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg {NS}/>"
        );
        assert_eq!(recognize(public.as_bytes()), Some(Svg::Active));
    }

    #[test]
    fn non_svg_documents_are_not_recognized() {
        for doc in [
            &b"<html><svg></svg></html>"[..],
            b"<SVG></SVG>",
            b"<svgfoo/>",
            b"<?xml version=\"1.0\"?><feed/>",
            b"<!-- never closed <svg>",
            b"<?xml never closed <svg>",
            b"\xff\xfe<\x00s\x00v\x00g\x00>\x00",
            b"",
        ] {
            assert_eq!(recognize(doc), None, "{doc:?}");
        }
    }

    #[test]
    fn an_svg_above_the_bound_is_active() {
        let mut doc = format!("<svg {NS}>").into_bytes();
        doc.resize(SVG_MAX_LEN + 1, b' ');
        assert_eq!(recognize(&doc), Some(Svg::Active));
    }
}

#![no_main]
//! Inputs of the web runtime configuration and of release handling: the
//! `Host` and `X-Forwarded-Proto` headers of any request, the qxp.2 client
//! configuration file and signed configuration, version strings, `Range`
//! headers and SLH-DSA release keys and signatures.
use axum::http::{header, HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use qxp_web::web::runtime_config::{is_valid_public_host, public_origin};
use qxp_web::web::serve::{parse_range, RangeOutcome};
use qxp_web::web::{pqsig, qxp2, version};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match mode % 6 {
        0 => {
            let (host, proto) = text.split_once('\n').unwrap_or((&text, ""));
            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(host) {
                headers.insert(header::HOST, v);
            }
            if let Ok(v) = HeaderValue::from_str(proto) {
                headers.insert("x-forwarded-proto", v);
            }
            if let Some(origin) = public_origin(&headers, "qxp.example") {
                let (scheme, authority) = origin.split_once("://").expect("origin has a scheme");
                assert!(scheme == "http" || scheme == "https");
                assert!(is_valid_public_host(authority), "origin {origin:?}");
            }
        }
        1 => {
            if let Ok(public) = qxp2::parse(&text) {
                assert!(public.feed_id != 0);
                assert!(usize::try_from(public.witness_threshold).unwrap() <= public.witnesses.len());
            }
            let _ = qxp2::check_signed(rest);
        }
        2 => {
            let (a, b) = text.split_once(' ').unwrap_or((&text, ""));
            if let Some(n) = version::normalize(a) {
                assert_eq!(version::normalize(&n).as_deref(), Some(n.as_str()), "normalize is not idempotent");
                assert_eq!(version::compare(&n, &n), std::cmp::Ordering::Equal);
            }
            assert_eq!(version::compare(a, b), version::compare(b, a).reverse(), "compare is not antisymmetric");
        }
        3 => {
            let length = u64::from(rest.first().copied().unwrap_or(0)) << (rest.get(1).copied().unwrap_or(0) % 40);
            let value = String::from_utf8_lossy(rest.get(2..).unwrap_or(&[]));
            match parse_range(&value, length) {
                RangeOutcome::Partial(start, end) => assert!(start <= end && end < length, "{start}-{end} of {length}"),
                RangeOutcome::Full | RangeOutcome::Unsatisfiable => {}
            }
        }
        4 => {
            let _ = pqsig::parse_public_key(&text);
        }
        _ => {
            let (key, signature) = text.split_once('\n').unwrap_or((&text, ""));
            if let Ok(key) = pqsig::parse_public_key(key) {
                assert!(pqsig::verify(b"archive", signature, &key).is_err(), "forged release signature");
            }
        }
    }
});

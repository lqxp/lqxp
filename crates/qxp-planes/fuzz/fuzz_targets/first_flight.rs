#![no_main]
//! The first flight of a request connection, as the server reads it out of
//! the Noise handshake, and the WebSocket upgrade headers. Only one
//! canonical `HELLO` for the plane, alone in a 512-byte message, passes.
use axum::http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use qxp_planes::ws::{check_upgrade, parse_first_flight};
use qxp_wire::body::Hello;
use qxp_wire::{decode_message, op, Direction, Plane, PROTOCOL_VERSION, TIERS};

fuzz_target!(|data: &[u8]| {
    for plane in [Plane::Guichet, Plane::Poste] {
        let Some(rid) = parse_first_flight(data, plane) else {
            continue;
        };
        assert_eq!(data.len(), TIERS[0]);
        let parsed = decode_message(data, Direction::ClientToServer).unwrap();
        assert_eq!(parsed.len(), 1);
        let hello = parsed.first().unwrap();
        assert_eq!((hello.op, hello.rid), (op::HELLO, rid));
        let body = Hello::decode(hello.body).unwrap();
        assert_eq!(body.plane, plane);
        assert!(body.version_min <= PROTOCOL_VERSION && PROTOCOL_VERSION <= body.version_max);
    }
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let mut headers = HeaderMap::new();
    for name in ["sec-websocket-protocol", "origin"] {
        if let Some(v) = lines.next().and_then(|l| HeaderValue::from_str(l).ok()) {
            headers.insert(name, v);
        }
    }
    let allowed = ["https://qxp.example".to_owned()];
    if check_upgrade(&headers, &allowed).is_ok() {
        if let Some(origin) = headers.get("origin") {
            assert_eq!(origin.as_bytes(), allowed[0].as_bytes(), "foreign origin accepted");
        }
        let protocols = headers.get("sec-websocket-protocol").unwrap().to_str().unwrap();
        assert!(protocols.split(',').any(|p| p.trim() == "qxp.2"));
    }
});

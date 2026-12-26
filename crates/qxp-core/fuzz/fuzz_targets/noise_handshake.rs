#![no_main]
//! Noise hybridNK (X25519 + ML-KEM-768) messages: the first message as the
//! server reads it (any bytes, or a real one with bytes flipped), the
//! second as the client reads it, and transport messages on an
//! established channel. Altered or foreign messages are always refused.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qxp_core::noise::{Initiator, Responder, StaticKeys, StaticPublic, MLKEM768_SEED_LEN};

fn keys() -> &'static StaticKeys {
    static KEYS: OnceLock<StaticKeys> = OnceLock::new();
    KEYS.get_or_init(|| StaticKeys::from_secret_bytes(&[0x24; 32 + MLKEM768_SEED_LEN]).unwrap())
}

/// XORs `mask` into `message`: each 3-byte group is a position and a byte.
fn flip(message: &mut [u8], mask: &[u8]) {
    for group in mask.chunks_exact(3) {
        let at = usize::from(u16::from_be_bytes([group[0], group[1]])) % message.len();
        message[at] ^= group[2];
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let public = keys().public();
    match mode % 5 {
        0 => {
            let mut server = Responder::new("guichet", keys()).unwrap();
            if server.read_first(rest).is_ok() {
                // Only an initiator holding the pinned keys gets this far:
                // finishing must work.
                server.write_second(b"WELCOME").expect("second message");
            }
        }
        1 => {
            let mut client = Initiator::new("guichet", &public).unwrap();
            client.write_first(b"HELLO").unwrap();
            assert!(client.read_second(rest).is_err(), "forged second message accepted");
        }
        2 => {
            let mut client = Initiator::new("poste", &public).unwrap();
            let mut first = client.write_first(b"HELLO").unwrap();
            let before = first.clone();
            flip(&mut first, rest);
            let mut server = Responder::new("poste", keys()).unwrap();
            let read = server.read_first(&first);
            if before != first {
                assert!(read.is_err(), "altered first message accepted");
            } else {
                assert_eq!(read.unwrap(), b"HELLO");
            }
        }
        3 => {
            let mut client = Initiator::new("guichet", &public).unwrap();
            let first = client.write_first(b"HELLO").unwrap();
            let mut server = Responder::new("guichet", keys()).unwrap();
            server.read_first(&first).unwrap();
            let (mut second, _) = server.write_second(b"WELCOME").unwrap();
            let before = second.clone();
            flip(&mut second, rest);
            let read = client.read_second(&second);
            if before != second {
                assert!(read.is_err(), "altered second message accepted");
            } else {
                assert_eq!(read.unwrap().0, b"WELCOME");
            }
        }
        _ => {
            let mut client = Initiator::new("guichet", &public).unwrap();
            let first = client.write_first(b"HELLO").unwrap();
            let mut server = Responder::new("guichet", keys()).unwrap();
            server.read_first(&first).unwrap();
            let (second, mut server_channel) = server.write_second(b"WELCOME").unwrap();
            let (_, mut client_channel) = client.read_second(&second).unwrap();
            let sealed = client_channel.seal(b"DEPOSIT").unwrap();
            assert_eq!(server_channel.open(&sealed).unwrap(), b"DEPOSIT");
            assert!(server_channel.open(rest).is_err(), "forged transport message accepted");
            let _ = StaticPublic::from_bytes(rest);
        }
    }
});

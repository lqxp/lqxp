#![no_main]
//! Signal and media-state boxes driven by the input: boxes for us or for
//! everyone open exactly once, boxes for another member, replays, flipped
//! bytes, wrong senders and raw input are refused, and every refusal is
//! counted once.
use libfuzzer_sys::fuzz_target;
use qxp_core::call::{CallCap, SignalKind, SignalReceiver, SignalSender, MAX_SIGNAL_PAYLOAD};
use qxp_core::model::CallCounts;

const ME: u32 = 9;

fn refusals(c: CallCounts) -> u64 {
    c.forged + c.replayed + c.misdirected + c.malformed
}

fuzz_target!(|data: &[u8]| {
    let cap = CallCap::from_bytes([150; 32]);
    let mut senders = [SignalSender::new(&cap, 7).unwrap(), SignalSender::new(&cap, 8).unwrap()];
    let mut rx = SignalReceiver::new(&cap, ME).unwrap();
    let mut seen: Vec<(u32, Vec<u8>, bool)> = Vec::new();
    let mut rest = data;
    while let [op, arg, tail @ ..] = rest {
        rest = tail;
        let (op, arg) = (*op, *arg);
        let before = refusals(rx.counts());
        let s = usize::from(arg & 1);
        let from = 7 + s as u32;
        let (opened, expect) = match op % 6 {
            0 | 1 => {
                let to = [0, ME, 5, 8][usize::from(arg >> 1) & 3];
                let len = (usize::from(arg) * 97).min(MAX_SIGNAL_PAYLOAD).min(rest.len());
                let kind = if op % 2 == 0 { SignalKind::Session } else { SignalKind::Announce };
                let sealed = senders[s].seal_signal(to, kind, &rest[..len]).unwrap();
                let got = rx.open_signal(from, &sealed);
                if let Ok(signal) = &got {
                    assert_eq!((signal.kind, &signal.payload[..]), (kind, &rest[..len]));
                }
                seen.push((from, sealed, false));
                (got.is_ok(), to == 0 || to == ME)
            }
            2 => {
                let sealed = senders[s].seal_state(arg, !arg).unwrap();
                let got = rx.open_state(from, &sealed);
                if let Ok(state) = got {
                    assert_eq!(state, (arg, !arg));
                }
                seen.push((from, sealed, true));
                (got.is_ok(), true)
            }
            // A box seen before, as is, under the other sender, or with one byte flipped.
            3 if !seen.is_empty() => {
                let (from, mut sealed, state) = seen[usize::from(arg) % seen.len()].clone();
                let from = match arg % 3 {
                    0 => from,
                    1 => 15 - from,
                    _ => {
                        let i = usize::from(arg) * 31 % sealed.len();
                        sealed[i] ^= 1 << (arg % 8);
                        from
                    }
                };
                let ok = if state { rx.open_state(from, &sealed).is_ok() } else { rx.open_signal(from, &sealed).is_ok() };
                (ok, false)
            }
            // The member leaves and comes back with a new stream.
            4 => {
                rx.peer_left(from);
                senders[s] = SignalSender::new(&cap, from).unwrap();
                continue;
            }
            _ => {
                let ok = if arg & 1 == 0 { rx.open_signal(from, rest).is_ok() } else { rx.open_state(from, rest).is_ok() };
                (ok, false)
            }
        };
        assert_eq!(opened, expect, "op {op} arg {arg}");
        assert_eq!(refusals(rx.counts()), before + u64::from(!opened));
    }
});

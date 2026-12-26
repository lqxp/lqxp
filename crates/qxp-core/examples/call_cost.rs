//! CPU per call frame and signature overhead per second of one sending
//! entry. Run in release on a quiet machine:
//!   cargo run --release -p qxp-core --example call_cost

use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use qxp_core::call::{
    frame_digest, CallRef, FrameVerifier, LayerId, ReceiverKeys, SenderEntry, SignedAnnouncement,
};
use qxp_core::mls::{validate_key_package, CheckedWelcome, Device, Group, Provider};

/// Opus CBR 24 kbit/s in 20 ms frames.
const AUDIO_FRAME: usize = 60;
const AUDIO_FPS: usize = 50;
const VIDEO_FPS: usize = 30;
/// Video frame sizes of the 150, 400, 1 000 and 2 500 kbit/s tiers at 30 frames/s.
const VIDEO_FRAMES: [usize; 4] = [625, 1_667, 4_167, 10_417];
const ROUNDS: usize = 7;

/// Median nanoseconds per call of `f` over `ROUNDS` rounds of `n` calls.
fn median_ns(n: usize, mut f: impl FnMut()) -> f64 {
    let mut rounds: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_nanos() as f64 / n as f64
        })
        .collect();
    rounds.sort_by(f64::total_cmp);
    rounds[ROUNDS / 2]
}

fn main() -> Result<(), Box<dyn Error>> {
    let (pa, pb) = (Provider::default(), Provider::default());
    let a = Device::create(&pa, 20_400)?;
    let b = Device::create(&pb, 20_400)?;
    let (kp, _) = validate_key_package(&pa, &b.key_package(&pb)?)?;
    let mut ga = Group::create(&pa, &a)?;
    let (_, welcome) = ga.add(&pa, &a, kp)?;
    ga.merge_pending(&pa)?;
    let gb = CheckedWelcome::new(&pb, &welcome, 20_400)?.join(&pb)?;
    let call = CallRef([7; 32]);

    let mut entry = SenderEntry::join(&ga, &pa, call)?;
    let (announcement, mut signer) = SignedAnnouncement::sign(&entry, &a)?;
    let verified = announcement.verify(&gb, &pb, &call)?;
    println!("announcement: {} B", announcement.encode().len());

    println!("frame bytes | encrypt ns | decrypt ns | digest ns");
    for size in std::iter::once(AUDIO_FRAME).chain(VIDEO_FRAMES) {
        let payload = vec![0x5a; size];
        let n = 200_000 / (size / 60 + 1);
        let enc = median_ns(n, || {
            black_box(entry.encrypt(black_box(&payload)).ok());
        });
        // A fresh store per frame batch: the replay window refuses repeats.
        let frames: Vec<Vec<u8>> = (0..n).map(|_| entry.encrypt(&payload).map(|f| f.0)).collect::<Result<_, _>>()?;
        let mut rounds = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let mut keys = ReceiverKeys::new();
            keys.install(&verified.base, verified.leaf)?;
            let t = Instant::now();
            for f in &frames {
                black_box(keys.decrypt(black_box(f), 0).ok());
            }
            rounds.push(t.elapsed().as_nanos() as f64 / n as f64);
            if keys.diagnostics().replayed != 0 {
                return Err("replay window refused a fresh frame".into());
            }
        }
        rounds.sort_by(f64::total_cmp);
        let dec = rounds[ROUNDS / 2];
        let dig = median_ns(n, || {
            black_box(frame_digest(black_box(&frames[0])));
        });
        println!("{size:>11} | {enc:>10.0} | {dec:>10.0} | {dig:>9.0}");
    }

    let audio = LayerId { track: 0, layer: 0 };
    let video = LayerId { track: 1, layer: 0 };
    let second = |signer: &mut qxp_core::call::FrameSigner, entry: &mut SenderEntry, layers: usize| -> Result<Vec<u8>, Box<dyn Error>> {
        for _ in 0..AUDIO_FPS {
            let (f, ctr) = entry.encrypt(&[0; AUDIO_FRAME])?;
            signer.record(audio, ctr, &f)?;
        }
        for l in 0..layers {
            for _ in 0..VIDEO_FPS {
                let (f, ctr) = entry.encrypt(&[0; 1_000])?;
                signer.record(LayerId { layer: l as u8, ..video }, ctr, &f)?;
            }
        }
        Ok(signer.seal()?.encode())
    };
    let audio_only = second(&mut signer, &mut entry, 0)?.len();
    let with_one_layer = second(&mut signer, &mut entry, 1)?.len();
    let with_three = second(&mut signer, &mut entry, 3)?.len();
    println!(
        "statement bundle per second: audio {audio_only} B = {:.1} kbit/s; +1 video layer {} B (+{:.1} kbit/s); audio + 3 layers {with_three} B",
        audio_only as f64 * 8.0 / 1000.0,
        with_one_layer,
        (with_one_layer - audio_only) as f64 * 8.0 / 1000.0,
    );

    let (_, mut signer2) = SignedAnnouncement::sign(&entry, &a)?;
    let sign = median_ns(200, || {
        black_box(signer2.seal().ok());
    });
    let bundle = second(&mut signer, &mut entry, 0)?;
    let verify = median_ns(200, || {
        let mut v = FrameVerifier::new(&verified);
        black_box(v.on_bundle(black_box(&bundle)).ok());
    });
    println!("statement sign {:.0} us, verify {:.0} us (once per second per entry)", sign / 1e3, verify / 1e3);
    Ok(())
}

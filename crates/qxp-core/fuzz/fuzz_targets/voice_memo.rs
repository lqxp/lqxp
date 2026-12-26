#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_core::attachment::{pack_voice, parse_voice};

// A memo that parses packs back to the same bytes: one encoding each.
fuzz_target!(|data: &[u8]| {
    if let Ok(memo) = parse_voice(data) {
        let frames: Vec<&[u8]> = memo.frames().collect();
        let lengths: Vec<u8> = frames.iter().map(|f| f.len() as u8).collect();
        assert_eq!(pack_voice(memo.bitrate(), &frames.concat(), &lengths).unwrap(), data);
    }
});

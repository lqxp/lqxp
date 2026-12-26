#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_core::attachment::{Download, Upload, TRANSFER_MAX_LEN};

fuzz_target!(|data: &[u8]| {
    // Accepted input is canonical, and a record never holds a chunk or a
    // replica its manifest does not have.
    if let Ok(up) = Upload::decode(data) {
        assert!(data.len() <= TRANSFER_MAX_LEN);
        assert_eq!(up.encode().as_slice(), data);
        let m = up.manifest();
        assert_eq!(up.done().len(), u32::from(m.replicas().get()) * m.chunk_count().get());
        assert!(up.done().count() <= up.done().len());
        assert_eq!(up.pending().unwrap().len() as u32, up.done().len() - up.done().count());
    }
    if let Ok(down) = Download::decode(data) {
        assert!(data.len() <= TRANSFER_MAX_LEN);
        // Format 1 is read and written again as format 2.
        let encoded = down.encode();
        if data[4] == 2 {
            assert_eq!(encoded.as_slice(), data);
        } else {
            assert_eq!(Download::decode(&encoded).unwrap().encode().as_slice(), encoded.as_slice());
        }
        assert!(down.replica().get() < down.manifest().replicas().get());
        if let Some(next) = down.next_missing() {
            assert!(next.get() < down.manifest().chunk_count().get());
        }
    }
});

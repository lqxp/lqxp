#![no_main]
//! Client state blobs. The blob comes from storage an attacker with disk
//! or IndexedDB access can rewrite: it is refused or read whole, never
//! half-read, and an accepted state exports to a blob that reads back to
//! the same bytes, with a message store that loads back to the same
//! messages.
mod offline;

use libfuzzer_sys::fuzz_target;
use qxp_core::client::{Client, STATE_BLOB_VERSION, STATE_MAGIC};

fuzz_target!(|data: &[u8]| {
    let Ok(mut client) = Client::new(offline::config(), Box::new(offline::Offline), Some(data)) else {
        return;
    };
    let blob = client.export_state().expect("an accepted state exports");
    let store = client.export_message_store().expect("accepted messages export");
    assert_eq!(&blob[..4], STATE_MAGIC);
    assert_eq!(u16::from_be_bytes([blob[4], blob[5]]), STATE_BLOB_VERSION);
    let mut again = Client::new(offline::config(), Box::new(offline::Offline), Some(&blob))
        .expect("an exported state decodes");
    again.import_message_store(&store).expect("an exported message store loads");
    for contact in client.contacts() {
        assert_eq!(again.messages(&contact.id), client.messages(&contact.id));
    }
    assert_eq!(again.export_state().expect("re-export"), blob, "export is stable");
});

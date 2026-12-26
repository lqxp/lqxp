#![no_main]
//! Client configuration JSON, as the WebAssembly boundary hands it to the
//! core (`QxpClient::new`) and as a signed configuration carries it: parsed,
//! then every pinned key decoded by `Client::new`.
mod offline;

use libfuzzer_sys::fuzz_target;
use qxp_core::client::{Client, ClientConfig};

fuzz_target!(|data: &[u8]| {
    let Ok(config) = serde_json::from_slice::<ClientConfig>(data) else {
        return;
    };
    let feed_id = config.feed_id;
    let (lo, hi) = config.send_delay();
    let _ = (config.poste_reuse(), lo, hi);
    if let Ok(client) = Client::new(config, Box::new(offline::Offline), None) {
        assert_eq!(client.state().feed.feed_id, feed_id);
    }
});

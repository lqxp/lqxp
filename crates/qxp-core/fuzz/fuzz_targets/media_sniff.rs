#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_core::attachment::classify;
use qxp_core::model::{FileKind, RenderPolicy};

fuzz_target!(|data: &[u8]| {
    for kind in FileKind::ALL {
        let d = classify(kind, data);
        let inline = matches!(d.policy, RenderPolicy::InlineImage | RenderPolicy::InlineVideo | RenderPolicy::InlineAudio);
        assert_eq!(d.blob_type == "application/octet-stream", !inline);
        assert!(kind != FileKind::File || d.policy == RenderPolicy::DownloadOnly);
    }
});

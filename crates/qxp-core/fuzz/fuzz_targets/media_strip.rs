#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_core::attachment::{classify, detect, strip_metadata};
use qxp_core::model::{FileKind, RenderPolicy};

fuzz_target!(|data: &[u8]| {
    if let Ok(clean) = strip_metadata(data) {
        // A fixed point of the same type, which recipients show as an image.
        assert_eq!(strip_metadata(&clean).as_deref(), Ok(clean.as_slice()));
        assert_eq!(detect(&clean), detect(data));
        assert_eq!(classify(FileKind::Image, &clean).policy, RenderPolicy::InlineImage);
    }
});

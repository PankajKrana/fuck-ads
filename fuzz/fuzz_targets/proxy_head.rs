#![no_main]

use libfuzzer_sys::fuzz_target;

// Parser only: no listeners, DNS, process attribution, or upstream connections.
fuzz_target!(|data: &[u8]| {
    let _ = fuck_ads_proxy::request::parse_head(data);
});

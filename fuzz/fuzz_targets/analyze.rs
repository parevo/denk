#![no_main]

use denk_inspector::{GroupBy, Limits, analyze, compare, export};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(a) = analyze(data, Limits::default()) {
        let _ = export(&a, true);
        let _ = compare(&a, &a, GroupBy::Endpoint);
    }
});

#![no_main]

use denk_inspector::names::{client_hello, dns_answers};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = client_hello(data);
    let _ = dns_answers(data);
});

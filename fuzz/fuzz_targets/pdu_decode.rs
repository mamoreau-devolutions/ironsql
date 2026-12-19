#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ironsql_fuzzing::pdu_decode(data);
});

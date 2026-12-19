#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ironsql_fuzzing::token_stream(data);
});

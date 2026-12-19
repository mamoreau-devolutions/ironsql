# Fuzzing

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for ironsql. Each target calls an oracle of the
[`ironsql-fuzzing`](../crates/ironsql-fuzzing) crate, which also runs them on the stable toolchain with
`cargo test -p ironsql-fuzzing`.

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run token_stream -- -max_total_time=300
```

Targets: `pdu_decode`, `token_stream`, `type_value`, `round_trip`, `connector`, `smp_session`.

`corpus/` holds seeds recorded from SQL Server with
`cargo test -p ironsql-testsuite --test record_corpus -- --ignored` (see that file). cargo-fuzz adds the inputs it
finds next to them: commit only the ones worth keeping.

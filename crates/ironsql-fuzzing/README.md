# ironsql-fuzzing

Fuzzing oracles for ironsql: each takes arbitrary bytes and drives a decoder or the connection state machine,
asserting that nothing panics, loops forever or breaks an invariant.

The oracles are used by:

- the [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in [`fuzz/`](../../fuzz) (nightly toolchain):

  ```sh
  cd fuzz
  cargo +nightly fuzz run token_stream
  ```

- the `smoke` test of this crate, which runs on the stable toolchain with every `cargo test`: it mutates the seed
  corpus in `fuzz/corpus` (real server responses recorded from SQL Server) and generated messages for a few
  thousand iterations per oracle.

| Oracle | Input |
|---|---|
| `pdu_decode` | Packet headers, PRELOGIN, LOGIN7, TYPE_INFO, collations |
| `token_stream` | A token stream (first byte selects the TDS version and data classification version) |
| `type_value` | A TYPE_INFO followed by values of that type |
| `round_trip` | PRELOGIN, LOGIN7 and typed values: re-encoding a decoded message is stable |
| `connector` | Server messages (u16 length-prefixed) fed to the client connection state machine |
| `smp_session` | Operations on a MARS (SMP) session: received headers, sends, reads, close |

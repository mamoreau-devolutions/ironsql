# ironsql

A Rust implementation of [MS-TDS], the Tabular Data Stream protocol of Microsoft SQL Server.

This meta crate re-exports the ironsql crates:

- `ironsql-core`: encoding and decoding primitives
- `ironsql-pdu`: TDS messages, tokens and data types
- `ironsql-connector`: sans-I/O connection state machine (TLS negotiation, LOGIN7, SSPI via sspi-rs, federated authentication)
- `ironsql-tokio`: asynchronous client (feature `tokio`, enabled by default)

```rust,no_run
# async fn example() -> ironsql::Result<()> {
let mut client = ironsql::Client::connect_str(
    "Server=tcp:localhost,1433;User Id=sa;Password=...;Encrypt=Strict;TrustServerCertificate=true",
)
.await?;

let row = client.query("SELECT @P1 + 1 AS answer", &[&41i32]).await?.into_row().await?;
let answer: i32 = row.expect("one row").get("answer")?;
assert_eq!(answer, 42);
# Ok(())
# }
```

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

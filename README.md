# ironsql

A Rust implementation of [MS-TDS], the Tabular Data Stream protocol spoken by Microsoft SQL Server and
Azure SQL, following the architecture of [IronRDP]: protocol encoding and the connection sequence are
sans-I/O, and the I/O layer is a thin driver on top.

## Features

- **Connection**: PRELOGIN, LOGIN7 with feature extensions (UTF-8, JSON, vector, data classification,
  session recovery), routing (Azure SQL gateway, Always On read-only routing), named instances through SQL
  Server Browser ([MC-SQLR]), ADO.NET-style connection strings
- **Encryption**: TDS 8.0 strict (TLS first, ALPN `tds/8.0`), full, login-only and none; certificate
  validation with the OS trust store or a given CA, `TrustServerCertificate`, `HostNameInCertificate`
- **TLS backends**: [rustls] 0.23.48 or newer with the `aws-lc-rs` provider (default, no `ring`), which prefers
  the post-quantum `X25519MLKEM768` key exchange, or `native-tls` (SChannel on Windows)
- **Authentication**: SQL Server logins, Windows authentication (NTLM, Kerberos, Negotiate, with an optional
  TLS channel binding), Microsoft Entra ID access tokens and token callbacks. The security library is chosen
  for each connection: [sspi-rs] (portable, explicit credentials) or the system's (Windows SSPI, which can
  also log in as the current user), with `SSPI Library=sspi-rs|system|auto`. The default SPN uses the
  server's canonical DNS name (`MSSQLSvc/<fqdn>:<port>`), like the Microsoft drivers; Kerberos falls back to
  `MSSQLSvc/<fqdn>:<instance>` for named instances. With sspi-rs, Kerberos reaches the KDC over TCP, UDP or a
  KDC proxy ([MS-KKDCP], `KDC Proxy=https://gateway.example.com/KdcProxy`, with an optional
  `KDC Proxy Certificate` for a private CA)
- **Connection resiliency**: a connection the server closed while idle (failover, network outage, idle
  timeout) is replaced before the next request, with its database, language and SET options restored through
  session recovery (`ConnectRetryCount`, `ConnectRetryInterval`); `MultiSubnetFailover` connects to every
  address of an availability group listener at once
- **Connection pooling**: `Pool` hands out connections (`Max Pool Size`, `Connection Lifetime`, idle timeout,
  optional checkout test), resets their session state between users and drops broken ones
- **MARS** (Multiple Active Result Sets, [MC-SMP]): with `MultipleActiveResultSets=true`,
  `Client::new_session` opens more sessions on the connection, each running its own requests concurrently
  (sharing the server process and the transaction), with SMP flow control
- **Queries**: SQL batches, parameterized queries (`sp_executesql`), prepared statements (`sp_prepexec`, then
  `sp_execute` by handle), multiple result sets, streaming rows,
  info/error messages, stored procedures with output parameters and return status, table-valued parameters
- **Data types**: all fixed and variable types, `(n)varchar(max)`/`varbinary(max)` (PLP), `decimal`/`numeric`,
  `money`, `uniqueidentifier`, `date`, `time`, `datetime2`, `datetimeoffset`, legacy `datetime`, `xml`,
  `sql_variant`, UDT bytes, `json` and `vector` (SQL Server 2025), collations and code pages
- **Transactions** (transaction manager requests, savepoints, T-SQL transaction tracking), **bulk insert**
  (column selection, identity values, `TABLOCK`, `KEEP_NULLS`, `CHECK_CONSTRAINTS`, `FIRE_TRIGGERS`, `ORDER`),
  **cancellation** (attention) and command timeouts, connection reset
- **Test server**: [`ironsql-server`](crates/ironsql-server) answers TDS clients with a handler instead of a
  database, so the client is tested without SQL Server, including faults (delays, dropped connections, routing)

## Crates

| Crate | Description |
|---|---|
| [`ironsql-core`](crates/ironsql-core) | Cursors and `Encode`/`Decode` traits |
| [`ironsql-pdu`](crates/ironsql-pdu) | TDS messages, tokens and data types |
| [`ironsql-connector`](crates/ironsql-connector) | Sans-I/O connection state machine, configuration, SSPI |
| [`ironsql-tls`](crates/ironsql-tls) | PRELOGIN-wrapped TLS (TDS 7.x) and strict TLS (TDS 8.0) for Tokio |
| [`ironsql-tokio`](crates/ironsql-tokio) | Asynchronous client |
| [`ironsql`](crates/ironsql) | Meta crate re-exporting the above |
| [`ironsql-cli`](crates/ironsql-cli) | Command-line client |
| [`ironsql-server`](crates/ironsql-server) | Minimal TDS server (sans-I/O acceptor, Tokio server and a handler trait), for tests |
| [`ironsql-testsuite`](crates/ironsql-testsuite) | Self-tests against `ironsql-server`, integration tests against SQL Server |
| [`ironsql-fuzzing`](crates/ironsql-fuzzing) | Fuzzing oracles, run by the [`fuzz`](fuzz) targets and a stable smoke test |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

## Example

```rust,no_run
use ironsql::tokio::{Client, IsolationLevel};

# async fn example() -> ironsql::tokio::Result<()> {
let mut client = Client::connect_str(
    "Server=tcp:db.example.com,1433;Database=app;User Id=app;Password=...;Encrypt=Strict",
)
.await?;

// Parameters are @P1, @P2, ...
let rows = client
    .query("SELECT id, name FROM users WHERE created > @P1", &[&"2024-01-01"])
    .await?
    .into_first_result()
    .await?;
for row in &rows {
    let id: i32 = row.get("id")?;
    let name: Option<&str> = row.get("name")?;
    println!("{id}: {name:?}");
}

client.begin_transaction(IsolationLevel::ReadCommitted).await?;
client.execute("UPDATE users SET seen = 1 WHERE id = @P1", &[&42i32]).await?;
client.commit().await?;
# Ok(())
# }
```

With a pool (the connection goes back to the pool when `client` is dropped):

```rust,no_run
use ironsql::tokio::Pool;

# async fn example() -> ironsql::tokio::Result<()> {
let pool = Pool::from_connection_string("Server=db.example.com;Integrated Security=true;Max Pool Size=20")?;
let mut client = pool.get().await?;
let count: i32 = client
    .query("SELECT COUNT(*) FROM users", &[])
    .await?
    .into_row()
    .await?
    .map(|row| row.get(0))
    .transpose()?
    .unwrap_or(0);
# Ok(())
# }
```

Command line:

```sh
cargo run -p ironsql-cli -- "Server=tcp:localhost,1433;User Id=sa;Password=...;TrustServerCertificate=true" -q "SELECT @@VERSION"
```

## Testing

Unit tests and the self-tests, which run the client against the in-process `ironsql-server` (encryption
modes and certificate validation, logins, data types, packet sizes, cancellation, transactions, prepared
statements, bulk insert, pooling, routing, federated authentication, connection resiliency), run with
`cargo test --workspace`.
Integration tests run against SQL Server in Docker:

```sh
./testsuite/gen-cert.sh
docker compose -f testsuite/docker-compose.yml up -d --wait
IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite
```

SQL Server 2022 Linux containers do not accept TDS 8.0 strict encryption; to test it, use the 2025 image
(`MSSQL_IMAGE=mcr.microsoft.com/mssql/server:2025-latest`) and set `IRONSQL_TEST_STRICT=1`. The same suite
runs against a domain-joined Windows SQL Server with NTLM, Kerberos or Negotiate (`IRONSQL_TEST_AUTH`).
See [the testsuite README](crates/ironsql-testsuite/README.md).

Decoders and the connection state machine are fuzzed: `cargo test -p ironsql-fuzzing` mutates a corpus of real
server responses on the stable toolchain, and [`fuzz/`](fuzz) has coverage-guided cargo-fuzz targets.

## Known limitations

- Always Encrypted (column encryption) is not implemented.
- SQL Server 2022 RTM (16.0.1000) rejects RPC requests (parameterized queries, stored procedures) over TDS 8.0
  strict encryption with error 4002; Microsoft's ODBC Driver 18 fails the same way there. Batches work, and
  SQL Server 2025 accepts both.
- Logging in as the current user needs the system security library, which is Windows SSPI only: GSSAPI is not
  supported yet, so elsewhere sspi-rs with explicit credentials is used.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
[MC-SQLR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-sqlr/
[MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[rustls]: https://github.com/rustls/rustls

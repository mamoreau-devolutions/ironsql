# Architecture

ironsql follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver.

```text
ironsql-cli ──► ironsql (meta) ──► ironsql-tokio ──► ironsql-connector ──► ironsql-pdu ──► ironsql-core
                                        │                    │
                                        └──► ironsql-tls     └──► sspi-rs
```

## ironsql-core

`ReadCursor` / `WriteBuf` and the `Encode` / `Decode` traits. Decoding reports `NotEnoughBytes` errors that
callers use to read more data and retry (`DecodeError::is_incomplete`).

## ironsql-pdu

Wire formats of [MS-TDS], section 2:

- `packet`: the 8-byte packet header and message splitting
- `prelogin`, `login7` (including `FeatureExt` and password obfuscation)
- `sql_batch`, `rpc`, `tm` (transaction manager), `bulk`, `tvp`, `headers` (`ALL_HEADERS`)
- `token`: a stateful `TokenDecoder` that keeps the current `COLMETADATA` to decode `ROW`/`NBCROW`
- `types`: `TYPE_INFO`, value codecs (including PLP chunking, `sql_variant`, `vector`), collations mapped to
  code pages with `encoding_rs`, and the temporal and numeric types

## ironsql-connector

`ClientConnector` is a state machine for the connection sequence ([MS-TDS] 3.2.5). The driver calls
`step(input)` and carries out the returned `Step`:

| Step | Driver action |
|---|---|
| `Send(message)` | write the message (packet type + payload); drop TLS afterwards if `then_disable_tls` |
| `Receive` | read one whole message and pass its payload to the next `step` |
| `TlsHandshake { prelogin_wrapped }` | run TLS, then `tls_established(channel_binding)` |
| `FedAuthTokenRequired(info)` | get an Entra ID token, then `provide_fed_auth_token` |
| `Connected(result)` | done; reconnect elsewhere if `result.routing` is set |

Encryption negotiation follows the table of [MS-TDS] 2.2.6.5: `Strict` (TDS 8.0, TLS before PRELOGIN),
`Full`, `LoginOnly` (only LOGIN7 is encrypted) and `None`.

`mars::SmpSession` is the sans-I/O state of a MARS session ([MC-SMP] 3.1): it numbers DATA packets, enforces
both windows, validates received headers and decides when to acknowledge (after more than two packets read
without telling the peer). With MARS, PRELOGIN asks for it and SMP starts once the login completes: LOGIN7 and
its response stay outside SMP (SQL Server drops a LOGIN7 sent in a session).

SSPI authentication (`Ntlm`, `Kerberos`, `Negotiate`) runs on a security library chosen per connection with
`SspiCredentials::backend`: sspi-rs, or the system library (`system_sspi`, Windows SSPI through `windows-sys`;
a GSSAPI backend would slot in there on other platforms). `Auto` picks the system library when no user name is
given. The Windows backend shares one credentials handle between the contexts of an identity: acquiring explicit
credentials while another context of the same user is between rounds makes that context fail. The first token
is carried in LOGIN7, continuation tokens in SSPI (0x11) messages; a final server token that needs no answer
(Kerberos AP-REP, SPNEGO accept-completed) is followed by LOGINACK without anything from the client. Kerberos may need the KDC: `KdcClient` talks to it with blocking
`std::net` I/O, so the Tokio driver runs those steps with `spawn_blocking` (`ClientConnector::may_block`).

## ironsql-tls

- `PreloginFramed`: during a TDS 7.x handshake, TLS records travel inside PRELOGIN packets. Each TLS flight
  (everything written before a flush) becomes one PRELOGIN message. After the handshake the adapter is
  transparent, and for login-only encryption the transport can be taken back out of the TLS stream.
- The TDS 7.x handshake is limited to TLS 1.2: SQL Server keeps wrapping TLS 1.3 post-handshake messages in
  PRELOGIN packets. TLS 1.3 is offered with TDS 8.0.
- rustls (aws-lc-rs provider, no `ring`) or native-tls backends, `tls-server-end-point` channel binding hash
  (certificate parsing and hashing with [picky], which sspi-rs already uses).

## ironsql-tokio

- `PacketIo` frames messages. Each TDS packet is written separately: SQL Server decrypts TLS records packet by
  packet, so a TLS record must never span two packets. Packet reads are resumable, which makes token reads
  cancel safe (needed for command timeouts).
- `Client` reads responses incrementally: tokens are decoded from a buffer that grows packet by packet (at
  least doubling before a retry), so large rows and result sets stream without quadratic re-decoding.
- A response that is not read to its end is drained before the next request. Cancellation sends an
  ATTENTION packet and reads until the DONE token with the `ATTN` flag.
- `ENVCHANGE` tokens keep the transaction descriptor (sent in `ALL_HEADERS`), database and packet size current.
- `QueryStream`, `Row` with `FromSql`, `ToSql` parameters, `BulkInsert` with `BulkOptions`, SQL Browser lookup.
- Prepared statements: `Client::prepare` only assigns an id. The first run on a connection is a `sp_prepexec`
  whose `@handle` output parameter is captured from the RETURNVALUE token (and hidden from the caller); later
  runs are `sp_execute` with that handle. Changed parameter types prepare again; a connection reset forgets
  the handles, which the server releases.
- MARS: after the login, the transport (TLS or not) moves under `mars::Mux`. A reader task dispatches received
  SMP packets to per-session queues; sessions queue their packets to a writer task, which flushes the transport
  once its queue is empty. Each session is an `SmpStream` (`AsyncRead`/`AsyncWrite`) under its own `PacketIo`, so
  each `Client` session keeps the ordinary TDS framing; a full send window parks the writer until an ACK or DATA
  widens it. Sessions share the transaction descriptor. The connection lives while any session or handle does.
- SPNs: for SSPI logins without an explicit SPN, the driver resolves the canonical host name
  (`getaddrinfo` with `AI_CANONNAME`) and hands it to the connector, which stays free of I/O. For a named
  instance the connector tries `MSSQLSvc/<host>:<port>`, then `MSSQLSvc/<host>:<instance>` if the KDC does not
  know the first; Kerberos fails locally in that case, so no round trip to the server is lost.
- Pool: a semaphore limits the connections handed out; idle connections are kept in a LIFO stack, and the count
  of open connections is reserved under the same lock, so it never exceeds `max_size`. A returned connection gets
  `RESETCONNECTION` on its next request (which also forgets its transaction descriptor and prepared handles). On
  checkout, an idle connection is polled once without waiting: data or end of stream means the server closed it.
  A response left unread is cancelled with an attention. `Client` marks itself broken on I/O, framing or
  decoding errors, and when a request is abandoned halfway through its write (the future dropped), so the pool
  drops it.

## Fuzzing

`ironsql-fuzzing` holds the oracles (decoders, token streams, typed values, re-encoding stability, the
connection state machine). The `fuzz/` cargo-fuzz targets call them; so does a stable smoke test that
mutates the corpus in `fuzz/corpus`, recorded from SQL Server by the testsuite's `record_corpus` test.

[IronRDP]: https://github.com/Devolutions/IronRDP
[picky]: https://github.com/Devolutions/picky-rs
[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

# ironsql-tls

TLS for [MS-TDS] connections, on top of Tokio:

- TDS 7.x: the TLS handshake is carried inside PRELOGIN packets, then TLS records flow on the transport
  (and may be dropped after the login packet for login-only encryption).
- TDS 8.0 (strict encryption): TLS starts first on the raw transport, with ALPN `tds/8.0`.

Backends: `rustls` (default, with the `aws-lc-rs` crypto provider, no `ring`) or `native-tls`.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

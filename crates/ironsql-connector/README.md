# ironsql-connector

Sans-I/O state machine for establishing [MS-TDS] connections to SQL Server: PRELOGIN, TLS negotiation
(including TDS 8.0 strict encryption), LOGIN7 with feature extensions, SQL Server authentication,
integrated Windows authentication (NTLM, Kerberos, Negotiate) through [sspi-rs] or the system security
library (Windows SSPI), selected per connection, and Microsoft Entra ID
(federated authentication) tokens, and routing.

The connector does not perform I/O by itself: a driver (such as `ironsql-tokio`) calls
`ClientConnector::step` and carries out the returned `Step` (send a message, read a message, run the TLS
handshake, acquire a token).

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[sspi-rs]: https://github.com/Devolutions/sspi-rs

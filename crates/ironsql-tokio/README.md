# ironsql-tokio

Asynchronous SQL Server client built on [Tokio], the sans-I/O `ironsql-connector` and `ironsql-pdu`.

- SQL Server, Windows (NTLM, Kerberos, Negotiate via sspi-rs) and Microsoft Entra ID token authentication
- TLS: TDS 8.0 strict, full, login-only and no encryption
- Queries with parameters (`sp_executesql`), multiple result sets, stored procedures with output parameters
- Transactions (transaction manager requests), attention/cancellation and timeouts
- Bulk insert, table-valued parameters, routing (Azure SQL gateway, read-only routing), SQL Browser
- MARS sessions (`Client::new_session`) and connection pooling (`Pool`)

[Tokio]: https://tokio.rs

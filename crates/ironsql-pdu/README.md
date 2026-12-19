# ironsql-pdu

Encoding and decoding of [MS-TDS] (Tabular Data Stream) messages: packet headers,
PRELOGIN, LOGIN7, SQL batches, RPC requests, transaction manager requests, bulk load,
table-valued parameters and the complete server token stream, together with the TDS
data type system (`TYPE_INFO`, collations and every SQL Server value type).

This crate performs no I/O.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

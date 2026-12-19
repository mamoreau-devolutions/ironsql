# ironsql-cli

A small command-line SQL Server client built on ironsql.

```text
ironsql "Server=tcp:localhost,1433;User Id=sa;Password=...;TrustServerCertificate=true" -q "SELECT @@VERSION"
```

Without `-q`, statements are read from standard input; a line containing only `GO` runs the batch.
Set `RUST_LOG=debug` for protocol logs.

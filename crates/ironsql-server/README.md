# ironsql-server

A minimal MS-TDS (SQL Server) server, made to test clients: the self-tests of `ironsql` run the client against
it, without a SQL Server.

- `ServerAcceptor`: the server side of the connection sequence, sans I/O. PRELOGIN and the encryption table,
  TLS (wrapped in PRELOGIN for TDS 7.x, or first for TDS 8.0 strict), login-only encryption, LOGIN7 with SQL
  Server logins, access tokens, federated authentication (FEDAUTHINFO, then FEDAUTH_TOKEN) and SSPI rounds, routing.
- `ResponseWriter`: turns `Reply` values (result sets, row counts, errors, messages, output parameters,
  ENVCHANGEs, raw tokens) into a token stream, with the DONE/DONEINPROC/DONEPROC flags clients rely on.
- `Server`: a Tokio server that answers requests with a `Handler`. It handles transactions (transaction manager
  requests and the transaction descriptor of every request), `RESETCONNECTION`, `sp_executesql`, prepared
  statements (`sp_prepexec`, `sp_execute`, `sp_unprepare`) and attention signals itself. `Reply::Delay` and
  `Reply::Close` inject delays and dropped connections in the middle of a response;
  `ServerHandle::drop_connections` drops every connection at once, as a failover would.
- Session recovery: clients that ask for it get session state (`Session::set_session_state`) in SESSIONSTATE
  tokens, and a recovery login restores the database, language and state they send back
  (`Session::recovered`).

It does not run SQL: the handler decides what each query returns.

```rust,ignore
use ironsql_server::{Handler, Query, Reply, Server, ServerConfig, Session};

struct Echo;

impl Handler for Echo {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        vec![Reply::scalar("sql", query.sql)]
    }
}

let server = Server::bind("127.0.0.1:0", ServerConfig::default(), Echo).await?.spawn()?;
let client = ironsql_tokio::Client::connect_str(&format!(
    "Server={};User Id=sa;Password=x;Encrypt=false", server.server()
)).await?;
```

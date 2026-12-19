#![doc = include_str!("../README.md")]

pub mod acceptor;
mod error;
mod framing;
pub mod request;
pub mod response;
mod server;

pub use acceptor::{
    AcceptorConfig, LoginCredentials, LoginDecision, LoginInfo, LoginRequest, NegotiatedEncryption, ServerAcceptor,
    ServerEncryption,
};
pub use error::{Error, Result};
pub use ironsql_pdu as pdu;
pub use ironsql_tls::server::ServerTlsConfig;
pub use request::{BulkLoad, Request};
pub use response::{Reply, ResponseWriter, Scope, message_with};
pub use server::{Handler, Prepared, Procedure, Query, QuerySource, Server, ServerConfig, ServerHandle, Session};

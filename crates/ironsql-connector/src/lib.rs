#![doc = include_str!("../README.md")]

pub mod config;
pub mod connector;
mod error;
pub mod mars;
mod recovery;
pub mod sspi_auth;
#[cfg(windows)]
mod system_sspi;

pub use config::{
    ApplicationIntent, Config, Credentials, EncryptionMode, Features, SspiBackend, SspiCredentials, SspiPackage,
    connection_string_pairs,
};
pub use connector::{ClientConnector, ConnectionResult, NegotiatedEncryption, OutgoingMessage, Step};
pub use error::{ConnectorError, ConnectorResult};
pub use ironsql_pdu as pdu;
pub use recovery::SessionRecovery;
pub use sspi;

#[cfg(test)]
use expect_test as _;

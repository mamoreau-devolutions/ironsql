use core::fmt;
use std::io;

use ironsql_connector::ConnectorError;
use ironsql_pdu::token::ServerMessage;
use ironsql_pdu::{DecodeError, EncodeError};

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Errors returned by the client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    /// Connection establishment failed.
    Connector(ConnectorError),
    Decode(DecodeError),
    Encode(EncodeError),
    /// The server reported an error (ERROR token).
    Server(ServerMessage),
    /// The server sent something unexpected.
    Protocol(String),
    /// A value could not be converted to the requested Rust type.
    Conversion(String),
    /// The operation did not complete in time; the request was cancelled.
    Timeout,
    /// The request was cancelled with an attention signal.
    Cancelled,
    /// The connection is broken and must be dropped.
    Closed,
    /// Invalid arguments or usage.
    Usage(String),
}

impl Error {
    /// The server error message, for [`Error::Server`] and login failures.
    pub fn server_message(&self) -> Option<&ServerMessage> {
        match self {
            Self::Server(message) | Self::Connector(ConnectorError::Login(message)) => Some(message),
            _ => None,
        }
    }

    /// The SQL Server error number, if this is a server error.
    pub fn code(&self) -> Option<i32> {
        self.server_message().map(|m| m.number)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => write!(f, "connection failed: {e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Server(message) => write!(f, "{message}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
            Self::Conversion(reason) => write!(f, "conversion error: {reason}"),
            Self::Timeout => f.write_str("operation timed out"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::Closed => f.write_str("connection closed"),
            Self::Usage(reason) => write!(f, "invalid usage: {reason}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ConnectorError> for Error {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

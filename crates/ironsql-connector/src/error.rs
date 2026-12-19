use core::fmt;

use ironsql_pdu::token::ServerMessage;
use ironsql_pdu::{DecodeError, EncodeError};

/// Result type of the connector.
pub type ConnectorResult<T> = Result<T, ConnectorError>;

/// An error raised while establishing a connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectorError {
    /// A message from the server could not be decoded.
    Decode(DecodeError),
    /// A message for the server could not be encoded.
    Encode(EncodeError),
    /// The server rejected the login; this is the error message it sent.
    Login(ServerMessage),
    /// The SSPI provider (NTLM, Kerberos, Negotiate) failed.
    Sspi(sspi::Error),
    /// A function of the system security library failed with this status (`SEC_E_*` on Windows).
    SystemSspi { function: &'static str, status: i32 },
    /// Client and server could not agree on encryption.
    Encryption(&'static str),
    /// The configuration is invalid.
    Config(String),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
    /// The connector was used in a way its state does not allow.
    InvalidState(&'static str),
}

impl ConnectorError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    pub(crate) fn config(reason: impl Into<String>) -> Self {
        Self::Config(reason.into())
    }

    /// `true` when the security library reports that the KDC does not know the SPN.
    pub fn is_unknown_target(&self) -> bool {
        /// `SEC_E_TARGET_UNKNOWN`.
        const TARGET_UNKNOWN: i32 = 0x8009_0303_u32.cast_signed();
        match self {
            // sspi-rs maps KDC_ERR_S_PRINCIPAL_UNKNOWN to this kind.
            Self::Sspi(error) => matches!(
                error.error_type,
                sspi::ErrorKind::TargetUnknown | sspi::ErrorKind::UnknownCredentials
            ),
            Self::SystemSspi { status, .. } => *status == TARGET_UNKNOWN,
            _ => false,
        }
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Login(msg) => write!(f, "login failed: {msg}"),
            Self::Sspi(e) => write!(f, "SSPI error: {e}"),
            Self::SystemSspi { function, status } => {
                // The OS error text of SSPI statuses comes from the system message table.
                let text = std::io::Error::from_raw_os_error(*status).to_string();
                let text = text.split(" (os error").next().unwrap_or(&text);
                write!(f, "{function} failed with 0x{status:08X}: {text}")
            }
            Self::Encryption(reason) => write!(f, "encryption negotiation failed: {reason}"),
            Self::Config(reason) => write!(f, "invalid configuration: {reason}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::InvalidState(reason) => write!(f, "invalid connector state: {reason}"),
        }
    }
}

impl core::error::Error for ConnectorError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Sspi(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for ConnectorError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for ConnectorError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<sspi::Error> for ConnectorError {
    fn from(e: sspi::Error) -> Self {
        Self::Sspi(e)
    }
}

//! The connection sequence: PRELOGIN, TLS, LOGIN7, authentication and LOGINACK ([MS-TDS] 3.2.5).

use std::sync::Arc;

use ironsql_core::{ReadCursor, decode_exact, encode_vec};
use ironsql_pdu::TdsVersion;
use ironsql_pdu::login7::{FeatureExt, FedAuth, Login7, TypeFlags, feature_id};
use ironsql_pdu::packet::PacketType;
use ironsql_pdu::prelogin::{Encryption, PreLogin, PreloginVersion};
use ironsql_pdu::string::utf16_bytes;
use ironsql_pdu::token::{
    EnvChange, FeatureAck, FedAuthInfo, LoginAck, RoutingInfo, ServerMessage, SessionState, Token, TokenDecoder,
};
use ironsql_pdu::types::Collation;
use sspi::network_client::NetworkClient;

use crate::config::{ApplicationIntent, Config, Credentials, EncryptionMode};
use crate::sspi_auth::{KdcClient, SspiSession};
use crate::{ConnectorError, ConnectorResult};

/// A message to send to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub ty: PacketType,
    pub payload: Vec<u8>,
    /// Stop using TLS once this message is sent (login-only encryption, [MS-TDS] 3.2.5.2).
    pub then_disable_tls: bool,
}

/// What the I/O driver must do next.
#[derive(Debug)]
pub enum Step {
    /// Send the message, then call [`ClientConnector::step`] with no input.
    Send(OutgoingMessage),
    /// Read one whole message (all packets up to EOM) and pass its payload to [`ClientConnector::step`].
    Receive,
    /// Perform the TLS handshake, then call [`ClientConnector::tls_established`].
    ///
    /// With `prelogin_wrapped`, TLS records are carried in PRELOGIN (0x12) packets during the handshake
    /// (TDS 7.x). Otherwise TLS starts on the raw TCP stream (TDS 8.0, ALPN `tds/8.0`).
    TlsHandshake { prelogin_wrapped: bool },
    /// The server asks for a federated authentication token: acquire one for the given STS URL and SPN, then
    /// call [`ClientConnector::provide_fed_auth_token`].
    FedAuthTokenRequired(FedAuthInfo),
    /// The login completed. When [`ConnectionResult::routing`] is set, the client must reconnect there.
    Connected(Box<ConnectionResult>),
}

/// How the connection ended up being encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedEncryption {
    /// TDS 8.0: TLS for everything, established before PRELOGIN.
    Strict,
    /// TLS for the whole connection, negotiated in PRELOGIN.
    Full,
    /// TLS only for the LOGIN7 message.
    LoginOnly,
    /// No TLS at all.
    None,
}

/// Login outcome.
#[derive(Debug, Clone)]
pub struct ConnectionResult {
    pub login_ack: LoginAck,
    pub server_version: PreloginVersion,
    pub encryption: NegotiatedEncryption,
    /// Negotiated packet size.
    pub packet_size: u32,
    pub database: Option<String>,
    pub language: Option<String>,
    pub collation: Option<Collation>,
    /// Feature extension acknowledgements.
    pub features: Vec<FeatureAck>,
    /// Informational messages sent during login.
    pub messages: Vec<ServerMessage>,
    /// Routing request: reconnect to this server.
    pub routing: Option<RoutingInfo>,
    /// Session state sent during login, when session recovery was requested.
    pub session_state: Option<SessionState>,
    /// Multiple Active Result Sets were requested and the server accepted them: requests go through [MC-SMP]
    /// sessions once the login completes.
    pub mars: bool,
}

impl ConnectionResult {
    /// The acknowledgement data of a feature, if the server acknowledged it.
    pub fn feature(&self, id: u8) -> Option<&[u8]> {
        self.features.iter().find(|f| f.id == id).map(|f| f.data.as_slice())
    }

    /// `true` when the server accepted UTF-8 support.
    pub fn utf8_enabled(&self) -> bool {
        self.feature(feature_id::UTF8_SUPPORT)
            .is_some_and(|d| d.first().copied().unwrap_or(0) != 0)
    }

    /// The data classification version acknowledged by the server (0 when disabled).
    pub fn data_classification_version(&self) -> u8 {
        self.feature(feature_id::DATA_CLASSIFICATION)
            .and_then(|d| d.first().copied())
            .unwrap_or(0)
    }

    /// Effective TDS version for the session.
    pub fn tds_version(&self) -> TdsVersion {
        self.login_ack.tds_version
    }
}

#[derive(Debug)]
enum State {
    Start,
    WaitStrictTls,
    SendPreLogin,
    WaitPreLogin,
    WaitTls,
    SendLogin,
    WaitLoginResponse,
    WaitFedAuthToken,
    SendFedAuthToken(Vec<u8>),
    Connected,
}

/// Sans-I/O client connector.
///
/// The driver calls [`step`](Self::step) in a loop and carries out each returned [`Step`].
pub struct ClientConnector {
    config: Config,
    host: String,
    /// Canonical (fully qualified) name of `host`, for the default SPN.
    canonical_host: Option<String>,
    port: u16,
    state: State,
    network: Arc<dyn NetworkClient>,
    sspi: Option<SspiSession>,
    server_prelogin: Option<PreLogin>,
    encryption: NegotiatedEncryption,
    channel_binding: Option<Vec<u8>>,
    decoder: TokenDecoder,
    accumulated: Accumulated,
    /// SESSIONRECOVERY data of the session to recover.
    recovery: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct Accumulated {
    login_ack: Option<LoginAck>,
    packet_size: Option<u32>,
    database: Option<String>,
    language: Option<String>,
    collation: Option<Collation>,
    features: Vec<FeatureAck>,
    messages: Vec<ServerMessage>,
    routing: Option<RoutingInfo>,
    session_state: Option<SessionState>,
}

impl core::fmt::Debug for ClientConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnector")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("state", &self.state)
            .field("encryption", &self.encryption)
            .finish_non_exhaustive()
    }
}

impl ClientConnector {
    /// Creates a connector for the server at `host:port` (the port already resolved, e.g. through SQL Browser).
    pub fn new(config: Config, host: impl Into<String>, port: u16) -> Self {
        Self {
            config,
            host: host.into(),
            canonical_host: None,
            port,
            state: State::Start,
            network: Arc::new(KdcClient),
            sspi: None,
            server_prelogin: None,
            encryption: NegotiatedEncryption::None,
            channel_binding: None,
            decoder: TokenDecoder::new(TdsVersion::V7_4),
            accumulated: Accumulated::default(),
            recovery: None,
        }
    }

    /// Logs in to recover the session of a dead connection, with the data of its [`SessionRecovery`]
    /// ([`SessionRecovery::feature_data`]).
    ///
    /// [`SessionRecovery`]: crate::SessionRecovery
    /// [`SessionRecovery::feature_data`]: crate::SessionRecovery::feature_data
    #[must_use]
    pub fn with_session_recovery(mut self, data: Vec<u8>) -> Self {
        self.recovery = Some(data);
        self
    }

    /// Sets the canonical (fully qualified) name of the server, resolved by the driver through DNS. The default
    /// SPN, `MSSQLSvc/<host>:<port>`, uses it instead of the name as given, like other Windows clients do.
    pub fn with_canonical_host(mut self, canonical_host: impl Into<String>) -> Self {
        self.canonical_host = Some(canonical_host.into());
        self
    }

    /// `true` when the connection needs an SPN derived from the host name (SSPI without an explicit SPN).
    pub fn needs_canonical_host(&self) -> bool {
        matches!(&self.config.credentials, Credentials::Sspi(sspi) if sspi.spn.is_none())
    }

    /// Replaces the network client used to reach the KDC (Kerberos).
    #[must_use]
    pub fn with_network_client(mut self, network: Arc<dyn NetworkClient>) -> Self {
        self.network = network;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// `true` when the next steps may block on network I/O to a KDC (SSPI authentication).
    pub fn may_block(&self) -> bool {
        matches!(self.config.credentials, Credentials::Sspi(_))
            && matches!(self.state, State::SendLogin | State::WaitLoginResponse)
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.state, State::Connected)
    }

    /// Advances the connection sequence. `input` is the payload of the message read after [`Step::Receive`].
    pub fn step(&mut self, input: Option<&[u8]>) -> ConnectorResult<Step> {
        let state = core::mem::replace(&mut self.state, State::Connected);
        let (next, step) = match (state, input) {
            (State::Start, None) => {
                if self.config.encryption == EncryptionMode::Strict {
                    (
                        State::WaitStrictTls,
                        Step::TlsHandshake {
                            prelogin_wrapped: false,
                        },
                    )
                } else {
                    self.send_prelogin()?
                }
            }
            (State::SendPreLogin, None) => self.send_prelogin()?,
            (State::WaitPreLogin, Some(payload)) => self.on_prelogin_response(payload)?,
            (State::SendLogin, None) => self.send_login()?,
            (State::WaitLoginResponse, Some(payload)) => self.on_login_response(payload)?,
            (State::SendFedAuthToken(payload), None) => (
                State::WaitLoginResponse,
                Step::Send(OutgoingMessage {
                    ty: PacketType::FedAuthToken,
                    payload,
                    then_disable_tls: false,
                }),
            ),
            (state @ (State::WaitPreLogin | State::WaitLoginResponse), None) => (state, Step::Receive),
            (state, _) => {
                self.state = state;
                return Err(ConnectorError::InvalidState("unexpected step for the current state"));
            }
        };
        self.state = next;
        Ok(step)
    }

    /// Reports that the TLS handshake completed.
    ///
    /// `certificate_hash` is the `tls-server-end-point` hash of the server certificate (RFC 5929), used as the
    /// channel binding for SSPI when enabled.
    pub fn tls_established(&mut self, certificate_hash: Option<Vec<u8>>) -> ConnectorResult<()> {
        self.channel_binding = certificate_hash;
        self.state = match self.state {
            State::WaitStrictTls => {
                self.encryption = NegotiatedEncryption::Strict;
                State::SendPreLogin
            }
            State::WaitTls => State::SendLogin,
            _ => return Err(ConnectorError::InvalidState("TLS handshake was not requested")),
        };
        Ok(())
    }

    /// Provides the access token requested with [`Step::FedAuthTokenRequired`].
    pub fn provide_fed_auth_token(&mut self, token: &str) -> ConnectorResult<()> {
        if !matches!(self.state, State::WaitFedAuthToken) {
            return Err(ConnectorError::InvalidState(
                "no federated authentication token was requested",
            ));
        }

        let token = utf16_bytes(token);
        let nonce = self.server_prelogin.as_ref().and_then(|p| p.nonce);
        let token_len = u32::try_from(token.len())
            .map_err(|_| ConnectorError::config("federated authentication token too long"))?;
        let data_len = token_len
            .saturating_add(4)
            .saturating_add(if nonce.is_some() { 32 } else { 0 });

        // FEDAUTH_TOKEN ([MS-TDS] 2.2.6.3): DataLen, then FedAuthToken as L_VARBYTE, then the optional nonce.
        let mut payload = Vec::with_capacity(8 + token.len() + 32);
        payload.extend_from_slice(&data_len.to_le_bytes());
        payload.extend_from_slice(&token_len.to_le_bytes());
        payload.extend_from_slice(&token);
        if let Some(nonce) = nonce {
            payload.extend_from_slice(&nonce);
        }

        self.state = State::SendFedAuthToken(payload);
        Ok(())
    }

    fn send_prelogin(&mut self) -> ConnectorResult<(State, Step)> {
        let encryption = match self.config.encryption {
            // In strict mode TLS is already up; the value is ignored by the server.
            EncryptionMode::Strict | EncryptionMode::On => Encryption::On,
            EncryptionMode::Off => Encryption::Off,
            EncryptionMode::NotSupported => Encryption::NotSupported,
        };

        let instance = self.config.instance.as_ref().map(|name| {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            bytes
        });

        let prelogin = PreLogin {
            version: client_version(),
            encryption,
            instance,
            thread_id: Some(std::process::id()),
            fed_auth_required: self.config.credentials.is_federated().then_some(true),
            mars: self.config.mars,
            ..PreLogin::default()
        };

        let payload = encode_vec(&prelogin)?;
        Ok((
            State::WaitPreLogin,
            Step::Send(OutgoingMessage {
                ty: PacketType::PreLogin,
                payload,
                then_disable_tls: false,
            }),
        ))
    }

    fn on_prelogin_response(&mut self, payload: &[u8]) -> ConnectorResult<(State, Step)> {
        let response: PreLogin = decode_exact(payload)?;
        tracing::debug!(version = %response.version, encryption = ?response.encryption, "PRELOGIN response");

        if response.instance_mismatch() {
            return Err(ConnectorError::protocol("the server is not the requested instance"));
        }

        let negotiated = if self.encryption == NegotiatedEncryption::Strict {
            NegotiatedEncryption::Strict
        } else {
            negotiate_encryption(self.config.encryption, response.encryption)?
        };
        self.encryption = negotiated;
        self.server_prelogin = Some(response);

        match negotiated {
            NegotiatedEncryption::Full | NegotiatedEncryption::LoginOnly => {
                Ok((State::WaitTls, Step::TlsHandshake { prelogin_wrapped: true }))
            }
            NegotiatedEncryption::Strict | NegotiatedEncryption::None => self.send_login(),
        }
    }

    /// SPNs to try, in order: the configured one, or `MSSQLSvc/<host>:<port>` then, for a named instance,
    /// `MSSQLSvc/<host>:<instance>` (registered instead of the port when the instance uses dynamic ports).
    fn default_spns(&self, credentials: &crate::SspiCredentials) -> Vec<String> {
        if let Some(spn) = &credentials.spn {
            return vec![spn.clone()];
        }
        let host = self.canonical_host.as_ref().unwrap_or(&self.host);
        let mut spns = vec![format!("MSSQLSvc/{host}:{}", self.port)];
        if let Some(instance) = &self.config.instance {
            spns.push(format!("MSSQLSvc/{host}:{instance}"));
        }
        spns
    }

    fn send_login(&mut self) -> ConnectorResult<(State, Step)> {
        let config = &self.config;
        let mut login = Login7 {
            tds_version: if self.encryption == NegotiatedEncryption::Strict {
                TdsVersion::V8_0
            } else {
                TdsVersion::V7_4
            },
            packet_size: config.packet_size,
            client_pid: std::process::id(),
            hostname: config.workstation_id.clone(),
            app_name: config.application_name.clone(),
            server_name: self.host.clone(),
            language: config.language.clone().unwrap_or_default(),
            database: config.database.clone().unwrap_or_default(),
            ..Login7::default()
        };

        if config.application_intent == ApplicationIntent::ReadOnly {
            login.type_flags |= TypeFlags::READ_ONLY_INTENT;
        }

        let echo = self
            .server_prelogin
            .as_ref()
            .and_then(|p| p.fed_auth_required)
            .unwrap_or(false);

        match &config.credentials {
            Credentials::SqlServer { username, password } => {
                login.username.clone_from(username);
                login.password.clone_from(password);
            }
            Credentials::Sspi(credentials) => {
                let mut spns = self.default_spns(credentials).into_iter().peekable();
                loop {
                    let Some(spn) = spns.next() else {
                        return Err(ConnectorError::InvalidState("no SPN to authenticate to"));
                    };
                    let mut session = SspiSession::new(
                        credentials,
                        spn.clone(),
                        &config.workstation_id,
                        Arc::clone(&self.network),
                    )?;
                    if credentials.channel_binding
                        && let Some(hash) = &self.channel_binding
                    {
                        session.set_channel_binding(hash);
                    }
                    match session.step(None) {
                        Ok(output) => {
                            login.sspi = output.token;
                            self.sspi = Some(session);
                            break;
                        }
                        // Kerberos fails locally (the KDC has no such principal), so another form can be tried.
                        Err(error) if error.is_unknown_target() && spns.peek().is_some() => {
                            tracing::debug!(%spn, %error, "SPN unknown to the KDC, trying the next form");
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            Credentials::AccessToken(token) => {
                login.features.push(FeatureExt::FedAuth(FedAuth::SecurityToken {
                    echo,
                    token: utf16_bytes(token),
                    nonce: self.server_prelogin.as_ref().and_then(|p| p.nonce),
                }));
            }
            Credentials::FederatedAuthentication { workflow } => {
                login.features.push(FeatureExt::FedAuth(FedAuth::Adal {
                    echo,
                    workflow: *workflow as u8,
                }));
            }
        }

        let features = config.features;
        if let Some(data) = &self.recovery {
            login.features.push(FeatureExt::SessionRecovery(data.clone()));
        } else if features.session_recovery || config.connect_retry_count > 0 {
            login.features.push(FeatureExt::SessionRecovery(Vec::new()));
        }
        if features.utf8 {
            login.features.push(FeatureExt::Utf8Support);
        }
        if features.data_classification {
            login.features.push(FeatureExt::DataClassification(2));
        }
        if features.json {
            login.features.push(FeatureExt::JsonSupport(1));
        }
        if features.vector {
            login.features.push(FeatureExt::VectorSupport(1));
        }

        let payload = encode_vec(&login)?;
        Ok((
            State::WaitLoginResponse,
            Step::Send(OutgoingMessage {
                ty: PacketType::Login7,
                payload,
                then_disable_tls: self.encryption == NegotiatedEncryption::LoginOnly,
            }),
        ))
    }

    fn on_login_response(&mut self, payload: &[u8]) -> ConnectorResult<(State, Step)> {
        let mut src = ReadCursor::new(payload);
        let mut errors = Vec::new();
        let mut sspi_token = None;
        let mut fed_auth_info = None;

        while !src.is_empty() {
            match self.decoder.decode(&mut src)? {
                Token::LoginAck(ack) => {
                    tracing::debug!(server = %ack.prog_name, version = %ack.tds_version, "LOGINACK");
                    self.decoder.set_version(ack.tds_version);
                    self.accumulated.login_ack = Some(ack);
                }
                Token::EnvChange(change) => self.on_env_change(change),
                Token::Info(message) => self.accumulated.messages.push(message),
                Token::Error(message) => errors.push(message),
                Token::FeatureExtAck(acks) => {
                    if let Some(ack) = acks.iter().find(|a| a.id == feature_id::DATA_CLASSIFICATION)
                        && let Some(version) = ack.data.first()
                    {
                        self.decoder.set_data_classification_version(*version);
                    }
                    self.accumulated.features.extend(acks);
                }
                Token::FedAuthInfo(info) => fed_auth_info = Some(info),
                Token::Sspi(token) => sspi_token = Some(token),
                Token::SessionState(state) => self.accumulated.session_state = Some(state),
                Token::Done(done) if done.has_error() && self.accumulated.login_ack.is_none() => {
                    tracing::debug!(?done, "login DONE with error");
                }
                other => tracing::trace!(?other, "ignoring token during login"),
            }
        }

        if self.accumulated.login_ack.is_some() {
            if let (Some(token), Some(session)) = (sspi_token, self.sspi.as_mut()) {
                // Final mutual authentication token.
                if let Err(error) = session.step(Some(&token)) {
                    tracing::warn!(%error, "SSPI mutual authentication token rejected");
                }
            }
            return Ok((State::Connected, Step::Connected(Box::new(self.take_result()?))));
        }

        if let Some(error) = errors.into_iter().next() {
            return Err(ConnectorError::Login(error));
        }

        if let Some(info) = fed_auth_info {
            if !matches!(self.config.credentials, Credentials::FederatedAuthentication { .. }) {
                return Err(ConnectorError::protocol("unexpected FEDAUTHINFO"));
            }
            return Ok((State::WaitFedAuthToken, Step::FedAuthTokenRequired(info)));
        }

        if let Some(token) = sspi_token {
            let session = self
                .sspi
                .as_mut()
                .ok_or_else(|| ConnectorError::protocol("unexpected SSPI token"))?;
            let output = session.step(Some(&token))?;
            if output.token.is_empty() {
                // The server sent its final token (such as a Kerberos AP-REP) on its own; LOGINACK follows without
                // anything from the client. An empty SSPI message would make the server drop the connection.
                return Ok((State::WaitLoginResponse, Step::Receive));
            }
            return Ok((
                State::WaitLoginResponse,
                Step::Send(OutgoingMessage {
                    ty: PacketType::Sspi,
                    payload: output.token,
                    then_disable_tls: false,
                }),
            ));
        }

        Err(ConnectorError::protocol("login response without LOGINACK"))
    }

    fn on_env_change(&mut self, change: EnvChange) {
        tracing::debug!(?change, "ENVCHANGE during login");
        let acc = &mut self.accumulated;
        match change {
            EnvChange::PacketSize { new, .. } => acc.packet_size = Some(new),
            EnvChange::Database { new, .. } => acc.database = Some(new),
            EnvChange::Language { new, .. } => acc.language = Some(new),
            EnvChange::SqlCollation { new, .. } => acc.collation = new,
            EnvChange::Routing(info) => acc.routing = Some(info),
            _ => {}
        }
    }

    fn take_result(&mut self) -> ConnectorResult<ConnectionResult> {
        let acc = core::mem::take(&mut self.accumulated);
        let login_ack = acc
            .login_ack
            .ok_or(ConnectorError::InvalidState("login not acknowledged"))?;
        Ok(ConnectionResult {
            login_ack,
            server_version: self.server_prelogin.as_ref().map(|p| p.version).unwrap_or_default(),
            encryption: self.encryption,
            packet_size: acc.packet_size.unwrap_or(self.config.packet_size),
            database: acc.database,
            language: acc.language,
            collation: acc.collation,
            features: acc.features,
            messages: acc.messages,
            routing: acc.routing,
            session_state: acc.session_state,
            mars: self.config.mars && self.server_prelogin.as_ref().is_some_and(|p| p.mars),
        })
    }
}

/// Encryption negotiation table of [MS-TDS] 2.2.6.5 (`ENCRYPTION`).
fn negotiate_encryption(client: EncryptionMode, server: Encryption) -> ConnectorResult<NegotiatedEncryption> {
    use NegotiatedEncryption as N;

    match (client, server) {
        (EncryptionMode::Strict, _) => Ok(N::Strict),
        (EncryptionMode::On, Encryption::Off | Encryption::On | Encryption::Required) => Ok(N::Full),
        (EncryptionMode::On, Encryption::NotSupported) => Err(ConnectorError::Encryption(
            "encryption is required but the server does not support it",
        )),
        (EncryptionMode::Off, Encryption::Off) => Ok(N::LoginOnly),
        (EncryptionMode::Off, Encryption::On | Encryption::Required) => Ok(N::Full),
        (EncryptionMode::Off | EncryptionMode::NotSupported, Encryption::NotSupported) => Ok(N::None),
        (EncryptionMode::NotSupported, Encryption::Off) => Ok(N::None),
        (EncryptionMode::NotSupported, Encryption::On | Encryption::Required) => {
            Err(ConnectorError::Encryption("the server requires encryption"))
        }
    }
}

fn client_version() -> PreloginVersion {
    let parse = |s: &str| s.parse::<u16>().unwrap_or(0);
    PreloginVersion {
        major: u8::try_from(parse(env!("CARGO_PKG_VERSION_MAJOR"))).unwrap_or(0),
        minor: u8::try_from(parse(env!("CARGO_PKG_VERSION_MINOR"))).unwrap_or(0),
        build: parse(env!("CARGO_PKG_VERSION_PATCH")),
        sub_build: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spn_forms() {
        let sspi = |spn: Option<&str>| crate::SspiCredentials {
            spn: spn.map(str::to_owned),
            ..crate::SspiCredentials::default()
        };
        let mut config = Config::new();
        config.set_server(r"db\SALES").unwrap();
        let connector =
            ClientConnector::new(config, String::from("db"), 49152).with_canonical_host(String::from("db.example.com"));
        assert_eq!(
            connector.default_spns(&sspi(None)),
            ["MSSQLSvc/db.example.com:49152", "MSSQLSvc/db.example.com:SALES"]
        );
        assert_eq!(connector.default_spns(&sspi(Some("HOST/db"))), ["HOST/db"]);

        let connector = ClientConnector::new(Config::new(), String::from("db"), 1433);
        assert_eq!(connector.default_spns(&sspi(None)), ["MSSQLSvc/db:1433"]);
    }

    #[test]
    fn encryption_table() {
        assert_eq!(
            negotiate_encryption(EncryptionMode::Off, Encryption::Off).ok(),
            Some(NegotiatedEncryption::LoginOnly)
        );
        assert_eq!(
            negotiate_encryption(EncryptionMode::Off, Encryption::Required).ok(),
            Some(NegotiatedEncryption::Full)
        );
        assert!(negotiate_encryption(EncryptionMode::On, Encryption::NotSupported).is_err());
        assert!(negotiate_encryption(EncryptionMode::NotSupported, Encryption::Required).is_err());
    }

    #[test]
    fn starts_with_prelogin() {
        let mut connector = ClientConnector::new(Config::default(), "localhost", 1433);
        let Ok(Step::Send(message)) = connector.step(None) else {
            panic!("expected PRELOGIN");
        };
        assert_eq!(message.ty, PacketType::PreLogin);
        assert!(matches!(connector.step(None), Ok(Step::Receive)));
    }

    #[test]
    fn strict_starts_with_tls() {
        let config = Config {
            encryption: EncryptionMode::Strict,
            ..Config::default()
        };
        let mut connector = ClientConnector::new(config, "localhost", 1433);
        assert!(matches!(
            connector.step(None),
            Ok(Step::TlsHandshake {
                prelogin_wrapped: false
            })
        ));
        connector.tls_established(None).expect("TLS was requested");
        let Ok(Step::Send(message)) = connector.step(None) else {
            panic!("expected PRELOGIN");
        };
        assert_eq!(message.ty, PacketType::PreLogin);
    }
}

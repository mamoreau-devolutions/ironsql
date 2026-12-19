//! Connection configuration, including an ADO.NET-style connection string parser.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use ironsql_pdu::login7::AdalWorkflow;

use crate::{ConnectorError, ConnectorResult};

/// Default TCP port of the default SQL Server instance.
pub const DEFAULT_PORT: u16 = 1433;

/// How the TDS stream is protected with TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionMode {
    /// TDS 8.0: TLS is negotiated first, before any TDS message (`Encrypt=Strict`).
    Strict,
    /// TLS for the whole connection; fail when the server cannot encrypt (`Encrypt=True`, `Mandatory`).
    #[default]
    On,
    /// Only the login packet is encrypted, unless the server requires more (`Encrypt=False`, `Optional`).
    Off,
    /// No encryption at all, not even for the login packet. The password travels in clear text.
    NotSupported,
}

impl FromStr for EncryptionMode {
    type Err = ConnectorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "true" | "yes" | "mandatory" | "on" | "required" => Ok(Self::On),
            "false" | "no" | "optional" | "off" => Ok(Self::Off),
            "none" | "notsupported" | "disabled" => Ok(Self::NotSupported),
            other => Err(ConnectorError::config(format!("unknown Encrypt value `{other}`"))),
        }
    }
}

/// Whether the application only reads (`ApplicationIntent=ReadOnly`), used for Always On read-only routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplicationIntent {
    #[default]
    ReadWrite,
    ReadOnly,
}

/// SSPI security package used for integrated authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiPackage {
    /// SPNEGO: Kerberos, falling back to NTLM.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
}

/// Security library that runs the SSPI exchange, chosen for each connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// The system library when no user name is given (to log in as the current user) and the platform has one,
    /// `sspi-rs` otherwise.
    #[default]
    Auto,
    /// `sspi-rs`: portable, needs a user name and password.
    Portable,
    /// The operating system's security library: SSPI on Windows. Not available elsewhere yet (GSSAPI).
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The backend `Auto` stands for with these credentials.
    pub fn resolve(self, credentials: &SspiCredentials) -> Self {
        match self {
            Self::Auto if credentials.username.is_empty() && Self::system_available() => Self::System,
            Self::Auto => Self::Portable,
            other => other,
        }
    }
}

impl FromStr for SspiBackend {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sspi-rs" | "sspirs" | "portable" | "rust" => Ok(Self::Portable),
            "system" | "native" | "windows" | "sspi" | "gssapi" => Ok(Self::System),
            other => Err(ConnectorError::config(format!("unknown SSPI library `{other}`"))),
        }
    }
}

/// Credentials used to authenticate through SSPI.
#[derive(Clone, Default)]
pub struct SspiCredentials {
    pub package: SspiPackage,
    /// Security library: `sspi-rs` or the system's.
    pub backend: SspiBackend,
    /// User name, as `user`, `DOMAIN\user` or `user@REALM`. With the system library, leave it empty to log in as
    /// the current user.
    pub username: String,
    pub password: String,
    /// NetBIOS domain name, when not part of `username`.
    pub domain: Option<String>,
    /// KDC address, such as `tcp://dc.example.com:88`, or a KDC proxy (MS-KKDCP) such as
    /// `https://gateway.example.com/KdcProxy`. When missing, the KDC is discovered. sspi-rs only: the system
    /// library uses the machine's Kerberos configuration.
    pub kdc_url: Option<String>,
    /// Extra trusted certificate (path to a PEM or DER file) for an `https://` KDC proxy, such as a private CA.
    /// The system's trusted roots are always used.
    pub kdc_proxy_certificate: Option<String>,
    /// Service principal name. Defaults to `MSSQLSvc/<host>:<port>`, with the canonical (fully qualified) host
    /// name when the driver resolved it (see [`crate::ClientConnector::with_canonical_host`]). For a named
    /// instance, `MSSQLSvc/<host>:<instance>` is tried next when the KDC does not know the first (Kerberos only:
    /// Negotiate falls back to NTLM instead).
    pub spn: Option<String>,
    /// Feed the TLS `tls-server-end-point` channel binding into SSPI (Extended Protection).
    pub channel_binding: bool,
}

impl fmt::Debug for SspiCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SspiCredentials")
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("kdc_url", &self.kdc_url)
            .field("kdc_proxy_certificate", &self.kdc_proxy_certificate)
            .field("spn", &self.spn)
            .field("channel_binding", &self.channel_binding)
            .finish()
    }
}

/// How the client authenticates.
#[derive(Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// SQL Server authentication (login and password stored by SQL Server).
    SqlServer { username: String, password: String },
    /// Windows authentication through SSPI (NTLM, Kerberos or Negotiate), with `sspi-rs` or the system library.
    Sspi(SspiCredentials),
    /// A Microsoft Entra ID (Azure AD) access token acquired beforehand.
    AccessToken(String),
    /// Microsoft Entra ID authentication where the token is acquired by the application once the server sent
    /// the STS URL and SPN (FEDAUTHINFO).
    FederatedAuthentication { workflow: AdalWorkflow },
}

impl Default for Credentials {
    fn default() -> Self {
        Self::SqlServer {
            username: String::new(),
            password: String::new(),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqlServer { username, .. } => f
                .debug_struct("SqlServer")
                .field("username", username)
                .field("password", &"***")
                .finish(),
            Self::Sspi(sspi) => f.debug_tuple("Sspi").field(sspi).finish(),
            Self::AccessToken(_) => f.write_str("AccessToken(***)"),
            Self::FederatedAuthentication { workflow } => f
                .debug_struct("FederatedAuthentication")
                .field("workflow", workflow)
                .finish(),
        }
    }
}

impl Credentials {
    /// `true` when the login uses the federated authentication feature extension.
    pub fn is_federated(&self) -> bool {
        matches!(self, Self::AccessToken(_) | Self::FederatedAuthentication { .. })
    }
}

/// Optional TDS features requested at login (TDS 7.4 feature extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Features {
    /// Ask for UTF-8 collation support.
    pub utf8: bool,
    /// Ask for the native `json` data type (SQL Server 2025, Azure SQL).
    pub json: bool,
    /// Ask for the native `vector` data type (SQL Server 2025, Azure SQL).
    pub vector: bool,
    /// Ask for data classification (sensitivity labels) metadata.
    pub data_classification: bool,
    /// Ask for session recovery data even without reconnection attempts ([`Config::connect_retry_count`] 0).
    /// It is always requested when reconnection is on.
    pub session_recovery: bool,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            utf8: true,
            json: true,
            vector: true,
            data_classification: false,
            session_recovery: false,
        }
    }
}

/// Configuration of a connection to SQL Server.
#[derive(Debug, Clone)]
pub struct Config {
    /// Host name or address of the server.
    pub host: String,
    /// TCP port. When `None`, the port is [`DEFAULT_PORT`], or resolved through SQL Server Browser for a named instance.
    pub port: Option<u16>,
    /// Named instance (`host\instance`).
    pub instance: Option<String>,
    /// Initial database.
    pub database: Option<String>,
    pub credentials: Credentials,
    pub encryption: EncryptionMode,
    /// Accept any server certificate. Insecure: use for development only.
    pub trust_server_certificate: bool,
    /// Host name expected in the server certificate, when different from `host`.
    pub host_name_in_certificate: Option<String>,
    /// Path to a PEM or DER file with the CA (or self-signed server) certificate to trust.
    pub server_certificate: Option<String>,
    pub application_name: String,
    /// Client computer name sent at login (`Workstation ID`).
    pub workstation_id: String,
    /// Initial language.
    pub language: Option<String>,
    /// Requested TDS packet size, in bytes.
    pub packet_size: u32,
    pub application_intent: ApplicationIntent,
    /// Maximum time to establish the connection.
    pub connect_timeout: Duration,
    /// Maximum number of routing redirections followed (Azure SQL gateway, Always On read-only routing).
    pub max_redirections: u8,
    /// Requests Multiple Active Result Sets: several requests in flight on one connection, each in its own
    /// [MC-SMP] session.
    pub mars: bool,
    /// Reconnections attempted when a connection is found dead before a request, restoring its session
    /// (connection resiliency, through the SESSIONRECOVERY feature). 0 turns reconnection off.
    pub connect_retry_count: u8,
    /// Delay between reconnection attempts, after the first one, which is immediate.
    pub connect_retry_interval: Duration,
    /// Tries every address of the host at once and keeps the first connection established, as for availability
    /// group listeners spanning several subnets. Otherwise the addresses are tried one after another.
    pub multi_subnet_failover: bool,
    pub features: Features,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: String::from("localhost"),
            port: None,
            instance: None,
            database: None,
            credentials: Credentials::default(),
            encryption: EncryptionMode::default(),
            trust_server_certificate: false,
            host_name_in_certificate: None,
            server_certificate: None,
            application_name: String::from("ironsql"),
            workstation_id: default_workstation_id(),
            language: None,
            packet_size: 4096,
            application_intent: ApplicationIntent::default(),
            connect_timeout: Duration::from_secs(15),
            max_redirections: 5,
            mars: false,
            connect_retry_count: 1,
            connect_retry_interval: Duration::from_secs(10),
            multi_subnet_failover: false,
            features: Features::default(),
        }
    }
}

fn default_workstation_id() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("localhost"))
}

impl Config {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses an ADO.NET-style connection string, such as
    /// `Server=tcp:db.example.com,1433;Database=app;User Id=sa;Password=...;Encrypt=Strict`.
    ///
    /// Recognized keys (case-insensitive): `Server`/`Data Source`/`Address`/`Addr`/`Network Address`,
    /// `Database`/`Initial Catalog`, `User Id`/`UID`/`User`, `Password`/`PWD`,
    /// `Integrated Security`/`Trusted_Connection`, `Authentication`, `Domain`, `KDC`/`KDC URL`/`KDC Proxy`
    /// (`tcp://`, `udp://`, or a KDC proxy at `https://`), `KDC Proxy Certificate`, `Server SPN`,
    /// `Channel Binding`, `SSPI Library` (`auto`, `sspi-rs`, `system`), `Encrypt`, `TrustServerCertificate`, `HostNameInCertificate`, `ServerCertificate`,
    /// `Application Name`/`App`, `Workstation ID`/`WSID`, `Current Language`/`Language`, `Packet Size`,
    /// `ApplicationIntent`, `Connect Timeout`/`Connection Timeout`/`Timeout`, `Access Token`,
    /// `MultipleActiveResultSets`/`MARS Connection`, `ConnectRetryCount` (0 to 255), `ConnectRetryInterval`
    /// (seconds, 1 to 60), `MultiSubnetFailover`.
    /// Unknown keys are ignored.
    pub fn from_connection_string(s: &str) -> ConnectorResult<Self> {
        let mut config = Self::default();
        let mut username = None;
        let mut password = None;
        let mut integrated = false;
        let mut authentication = None;
        let mut domain = None;
        let mut kdc_url = None;
        let mut kdc_proxy_certificate = None;
        let mut spn = None;
        let mut channel_binding = false;
        let mut backend = SspiBackend::default();
        let mut access_token = None;

        for (key, value) in parse_pairs(s)? {
            let normalized = key
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            match normalized.as_str() {
                "server" | "datasource" | "address" | "addr" | "networkaddress" => config.set_server(&value)?,
                "database" | "initialcatalog" => config.database = Some(value),
                "userid" | "uid" | "user" | "username" => username = Some(value),
                "password" | "pwd" => password = Some(value),
                "integratedsecurity" | "trusted_connection" => integrated = parse_bool(&key, &value, true)?,
                "authentication" => authentication = Some(value),
                "domain" => domain = Some(value),
                "kdc" | "kdcurl" | "kdcproxy" | "kdcproxyurl" => kdc_url = Some(value),
                "kdcproxycertificate" => kdc_proxy_certificate = Some(value),
                "serverspn" | "spn" => spn = Some(value),
                "channelbinding" => channel_binding = parse_bool(&key, &value, false)?,
                "sspilibrary" | "sspibackend" | "sspiprovider" => backend = value.parse()?,
                "encrypt" => config.encryption = value.parse()?,
                "trustservercertificate" => config.trust_server_certificate = parse_bool(&key, &value, false)?,
                "multipleactiveresultsets" | "marsconnection" | "mars" => {
                    config.mars = parse_bool(&key, &value, false)?
                }
                "hostnameincertificate" => config.host_name_in_certificate = Some(value),
                "servercertificate" => config.server_certificate = Some(value),
                "applicationname" | "app" => config.application_name = value,
                "workstationid" | "wsid" => config.workstation_id = value,
                "currentlanguage" | "language" => config.language = Some(value),
                "packetsize" => {
                    config.packet_size = value
                        .parse()
                        .map_err(|_| ConnectorError::config(format!("invalid packet size `{value}`")))?;
                }
                "applicationintent" => {
                    config.application_intent = match value.to_ascii_lowercase().as_str() {
                        "readonly" => ApplicationIntent::ReadOnly,
                        "readwrite" => ApplicationIntent::ReadWrite,
                        other => return Err(ConnectorError::config(format!("unknown ApplicationIntent `{other}`"))),
                    };
                }
                "connecttimeout" | "connectiontimeout" | "timeout" => {
                    let secs: u64 = value
                        .parse()
                        .map_err(|_| ConnectorError::config(format!("invalid timeout `{value}`")))?;
                    config.connect_timeout = Duration::from_secs(secs);
                }
                "accesstoken" => access_token = Some(value),
                "connectretrycount" => {
                    config.connect_retry_count = value.parse().map_err(|_| {
                        ConnectorError::config(format!("invalid ConnectRetryCount `{value}` (0 to 255)"))
                    })?;
                }
                "connectretryinterval" => {
                    let secs = value
                        .parse::<u64>()
                        .ok()
                        .filter(|secs| (1..=60).contains(secs))
                        .ok_or_else(|| {
                            ConnectorError::config(format!("invalid ConnectRetryInterval `{value}` (1 to 60 seconds)"))
                        })?;
                    config.connect_retry_interval = Duration::from_secs(secs);
                }
                "multisubnetfailover" => config.multi_subnet_failover = parse_bool(&key, &value, false)?,
                _ => tracing::debug!(key, "ignoring unknown connection string key"),
            }
        }

        let package = match authentication.as_deref().map(str::to_ascii_lowercase).as_deref() {
            None | Some("sqlpassword") => None,
            Some("ntlm") => Some(SspiPackage::Ntlm),
            Some("kerberos") => Some(SspiPackage::Kerberos),
            Some("negotiate" | "activedirectoryintegrated" | "windows") => Some(SspiPackage::Negotiate),
            Some("activedirectorypassword") => {
                return Err(ConnectorError::config(
                    "ActiveDirectoryPassword: acquire a token and use `Access Token` instead",
                ));
            }
            Some(other) => return Err(ConnectorError::config(format!("unsupported Authentication `{other}`"))),
        };

        config.credentials = if let Some(token) = access_token {
            Credentials::AccessToken(token)
        } else if integrated || package.is_some() {
            Credentials::Sspi(SspiCredentials {
                package: package.unwrap_or_default(),
                backend,
                username: username.unwrap_or_default(),
                password: password.unwrap_or_default(),
                domain,
                kdc_url,
                kdc_proxy_certificate,
                spn,
                channel_binding,
            })
        } else {
            Credentials::SqlServer {
                username: username.unwrap_or_default(),
                password: password.unwrap_or_default(),
            }
        };

        Ok(config)
    }

    /// Sets host, instance and port from a `Server` value: `[tcp:]host[\instance][,port]`.
    pub fn set_server(&mut self, value: &str) -> ConnectorResult<()> {
        let mut value = value.trim();
        if let Some(rest) = strip_prefix_ignore_case(value, "tcp:") {
            value = rest;
        } else if value.contains(':') && !value.starts_with('[') && value.matches(':').count() == 1 {
            return Err(ConnectorError::config(format!(
                "unsupported protocol in server `{value}` (only tcp is supported)"
            )));
        }

        let (rest, port) = match value.rsplit_once(',') {
            Some((rest, port)) => {
                let port = port
                    .trim()
                    .parse()
                    .map_err(|_| ConnectorError::config(format!("invalid port `{port}`")))?;
                (rest, Some(port))
            }
            None => (value, None),
        };

        let (host, instance) = match rest.split_once('\\') {
            Some((host, instance)) => (host, Some(instance.trim().to_owned())),
            None => (rest, None),
        };

        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        self.host = match host {
            "." | "(local)" | "" => String::from("localhost"),
            other => other.to_owned(),
        };
        self.instance = instance.filter(|i| !i.is_empty() && !i.eq_ignore_ascii_case("MSSQLSERVER"));
        self.port = port;
        Ok(())
    }

    /// Host name to validate the server certificate against.
    pub fn tls_server_name(&self) -> &str {
        self.host_name_in_certificate.as_deref().unwrap_or(&self.host)
    }
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| value.get(prefix.len()..))
        .flatten()
}

fn parse_bool(key: &str, value: &str, sspi_allowed: bool) -> ConnectorResult<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "sspi" if sspi_allowed => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ConnectorError::config(format!("invalid boolean `{value}` for `{key}`"))),
    }
}

/// Splits `key=value;key2="quoted;value"` pairs.
/// Splits a connection string into its key/value pairs (`key=value;...`, values optionally quoted or braced), for
/// keys that other layers handle, such as pooling options.
pub fn connection_string_pairs(s: &str) -> ConnectorResult<Vec<(String, String)>> {
    parse_pairs(s)
}

fn parse_pairs(s: &str) -> ConnectorResult<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut chars = s.chars().peekable();

    loop {
        // Key: up to '=' ("==" escapes an equal sign).
        let mut key = String::new();
        loop {
            match chars.next() {
                Some('=') if chars.peek() == Some(&'=') => {
                    chars.next();
                    key.push('=');
                }
                Some('=') => break,
                Some(';') if key.trim().is_empty() => key.clear(),
                Some(c) => key.push(c),
                None => {
                    if key.trim().is_empty() {
                        return Ok(pairs);
                    }
                    return Err(ConnectorError::config(format!(
                        "missing value for key `{}`",
                        key.trim()
                    )));
                }
            }
        }

        // Value: quoted or up to ';'.
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut value = String::new();
        match chars.peek().copied() {
            Some(quote @ ('"' | '\'')) => {
                chars.next();
                loop {
                    match chars.next() {
                        Some(c) if c == quote && chars.peek() == Some(&quote) => {
                            chars.next();
                            value.push(quote);
                        }
                        Some(c) if c == quote => break,
                        Some(c) => value.push(c),
                        None => return Err(ConnectorError::config("unterminated quoted value")),
                    }
                }
                // Skip to the next separator.
                for c in chars.by_ref() {
                    if c == ';' {
                        break;
                    }
                }
            }
            _ => {
                for c in chars.by_ref() {
                    if c == ';' {
                        break;
                    }
                    value.push(c);
                }
                value = value.trim().to_owned();
            }
        }

        pairs.push((key.trim().to_owned(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sql_auth() {
        let config = Config::from_connection_string(
            "Server=tcp:db.example.com,1500;Initial Catalog=app;User ID=sa;Password=\"p;w=d\";Encrypt=Strict;\
             TrustServerCertificate=yes;Application Name=test",
        )
        .expect("valid connection string");

        assert_eq!(config.host, "db.example.com");
        assert_eq!(config.port, Some(1500));
        assert_eq!(config.database.as_deref(), Some("app"));
        assert_eq!(config.encryption, EncryptionMode::Strict);
        assert!(config.trust_server_certificate);
        assert_eq!(config.application_name, "test");
        match config.credentials {
            Credentials::SqlServer { username, password } => {
                assert_eq!(username, "sa");
                assert_eq!(password, "p;w=d");
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    #[test]
    fn parse_named_instance_and_sspi() {
        let config = Config::from_connection_string(
            "Data Source=.\\SQLEXPRESS;Integrated Security=SSPI;User Id=CONTOSO\\alice;Password=x;Authentication=Ntlm",
        )
        .expect("valid connection string");

        assert_eq!(config.host, "localhost");
        assert_eq!(config.instance.as_deref(), Some("SQLEXPRESS"));
        assert_eq!(config.port, None);
        match config.credentials {
            Credentials::Sspi(sspi) => {
                assert_eq!(sspi.package, SspiPackage::Ntlm);
                assert_eq!(sspi.username, "CONTOSO\\alice");
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    #[test]
    fn parse_kdc_proxy() {
        let config = Config::from_connection_string(
            "Server=db;Authentication=Kerberos;User Id=alice@CONTOSO.COM;Password=x;\
             KDC Proxy=https://gw.contoso.com/KdcProxy;KDC Proxy Certificate=C:\\ca.pem",
        )
        .expect("valid connection string");
        match config.credentials {
            Credentials::Sspi(sspi) => {
                assert_eq!(sspi.kdc_url.as_deref(), Some("https://gw.contoso.com/KdcProxy"));
                assert_eq!(sspi.kdc_proxy_certificate.as_deref(), Some("C:\\ca.pem"));
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    #[test]
    fn reject_bad_encrypt() {
        assert!(Config::from_connection_string("Server=x;Encrypt=maybe").is_err());
    }

    #[test]
    fn sspi_library_selection() {
        let config = Config::from_connection_string(
            "Server=db;User Id=EXAMPLE\\bob;Password=x;Authentication=Ntlm;SSPI Library=system",
        )
        .unwrap();
        let Credentials::Sspi(sspi) = &config.credentials else {
            panic!("expected SSPI credentials");
        };
        assert_eq!(sspi.backend, SspiBackend::System);
        assert_eq!(sspi.backend.resolve(sspi), SspiBackend::System);

        let config = Config::from_connection_string("Server=db;Integrated Security=SSPI").unwrap();
        let Credentials::Sspi(sspi) = &config.credentials else {
            panic!("expected SSPI credentials");
        };
        assert_eq!(sspi.backend, SspiBackend::Auto);
        let expected = if SspiBackend::system_available() {
            SspiBackend::System
        } else {
            SspiBackend::Portable
        };
        assert_eq!(sspi.backend.resolve(sspi), expected);

        let with_user = SspiCredentials {
            username: String::from("bob@EXAMPLE.COM"),
            ..SspiCredentials::default()
        };
        assert_eq!(SspiBackend::Auto.resolve(&with_user), SspiBackend::Portable);
        assert_eq!("sspi-rs".parse::<SspiBackend>().unwrap(), SspiBackend::Portable);
        assert!("openssl".parse::<SspiBackend>().is_err());
    }
}

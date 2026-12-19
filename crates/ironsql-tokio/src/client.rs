//! The asynchronous client.

use core::future::Future;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ironsql_connector::config::DEFAULT_PORT;
use ironsql_connector::{
    ClientConnector, Config, ConnectionResult, Credentials, EncryptionMode, SessionRecovery, SspiCredentials, Step,
};
use ironsql_core::{ReadCursor, encode_vec};
use ironsql_pdu::headers::AllHeaders;
use ironsql_pdu::login7::feature_id;
use ironsql_pdu::packet::{PacketStatus, PacketType};
use ironsql_pdu::rpc::{RpcCall, RpcRequest};
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::{IsolationLevel, TmRequest, TransactionManagerRequest};
use ironsql_pdu::token::{DoneStatus, EnvChange, FedAuthInfo, Token, TokenDecoder};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use crate::mars::Mux;
use crate::params::{ToSql, sp_executesql};
use crate::prepared::{PendingPrepare, PreparedHandle};
use crate::stream::{ExecuteResult, QueryStream};
use crate::transport::{PacketIo, Transport};
use crate::{Error, Result, browser, net};

/// Reads the token stream of the current response, packet by packet.
#[derive(Debug, Default)]
struct ResponseReader {
    buf: Vec<u8>,
    pos: usize,
    /// The last packet of the current message was read.
    eom: bool,
    /// A response is expected or being read.
    active: bool,
}

impl ResponseReader {
    fn start(&mut self) {
        self.buf.clear();
        self.pos = 0;
        self.eom = false;
        self.active = true;
    }
}

/// A connection to SQL Server.
#[derive(Debug)]
pub struct Client {
    io: PacketIo,
    decoder: TokenDecoder,
    reader: ResponseReader,
    info: ConnectionResult,
    config: Config,
    /// Transaction descriptor, shared by the MARS sessions of a connection (they share its transaction).
    transaction: Arc<AtomicU64>,
    database: Option<String>,
    reset_pending: bool,
    command_timeout: Option<Duration>,
    /// An attention was sent and its acknowledgement is not yet read.
    attention_pending: bool,
    /// Statements prepared on this connection, by statement id.
    prepared: HashMap<u64, PreparedHandle>,
    /// The `sp_prepexec` of the current response, whose handle is not read yet.
    pending_prepare: Option<PendingPrepare>,
    /// The multiplexed connection, when MARS is enabled.
    mux: Option<Mux>,
    /// An I/O, framing or decoding error left the connection unusable.
    broken: bool,
    /// A message is being written: if that is abandoned (the future dropped), the stream is out of step.
    writing: bool,
    /// Session state to restore on a new connection, when the server supports session recovery.
    recovery: Option<SessionRecovery>,
    reconnections: u32,
}

/// Token provider used when the configuration does not need one.
fn no_token_provider(_: FedAuthInfo) -> core::future::Ready<Result<String>> {
    core::future::ready(Err(Error::Usage(String::from(
        "the server asked for a federated authentication token: use Client::connect_with_token_provider",
    ))))
}

impl Client {
    /// Connects and logs in.
    pub async fn connect(config: Config) -> Result<Self> {
        Self::connect_with_token_provider(config, no_token_provider).await
    }

    /// Connects from an ADO.NET-style connection string.
    pub async fn connect_str(connection_string: &str) -> Result<Self> {
        Self::connect(Config::from_connection_string(connection_string)?).await
    }

    /// Connects and logs in, acquiring Microsoft Entra ID tokens with `token_provider` when the server asks
    /// for one (`Credentials::FederatedAuthentication`). The provider receives the STS URL and SPN.
    pub async fn connect_with_token_provider<F, Fut>(config: Config, mut token_provider: F) -> Result<Self>
    where
        F: FnMut(FedAuthInfo) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        let timeout = config.connect_timeout;
        tokio::time::timeout(timeout, Self::connect_inner(config, &mut token_provider))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn connect_inner<F, Fut>(config: Config, token_provider: &mut F) -> Result<Self>
    where
        F: FnMut(FedAuthInfo) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        let (mut io, info, config) = establish(config, token_provider, None).await?;
        let mux = if info.mars {
            // SMP starts once the login completes ([MS-TDS] 3.2.5.7).
            let mux = Mux::start(core::mem::replace(&mut io.transport, Transport::Closed));
            io.transport = Transport::Mars(mux.open()?);
            Some(mux)
        } else {
            None
        };
        let mut decoder = TokenDecoder::new(info.tds_version());
        decoder.set_data_classification_version(info.data_classification_version());
        // MARS sessions share the connection: they are not recovered.
        let recovery = mux.is_none().then(|| SessionRecovery::from_login(&info)).flatten();
        Ok(Self {
            io,
            decoder,
            reader: ResponseReader::default(),
            database: info.database.clone(),
            info,
            config,
            transaction: Arc::new(AtomicU64::new(0)),
            reset_pending: false,
            command_timeout: None,
            attention_pending: false,
            prepared: HashMap::new(),
            pending_prepare: None,
            mux,
            broken: false,
            writing: false,
            recovery,
            reconnections: 0,
        })
    }

    /// How many times the connection was found dead and replaced, with its session restored.
    pub fn reconnections(&self) -> u32 {
        self.reconnections
    }

    /// `true` when a dead connection would be replaced before the next request, with its session restored:
    /// reconnection is on (`ConnectRetryCount`), the server supports session recovery and marked the session
    /// state recoverable, and no transaction is open. MARS connections are not recovered.
    pub fn is_recoverable(&self) -> bool {
        self.mux.is_none()
            && self.config.connect_retry_count > 0
            && self.transaction.load(Ordering::Relaxed) == 0
            // The token callback is not kept.
            && !matches!(self.config.credentials, Credentials::FederatedAuthentication { .. })
            && self.recovery.as_ref().is_some_and(SessionRecovery::is_recoverable)
    }

    /// Before a request: when the connection was closed while idle, opens a new one and restores the session
    /// on it, if [`Client::is_recoverable`]. The request has not been sent, so it cannot run twice.
    ///
    /// A connection that failed while in use (an error the caller saw) is not recovered: the end of its last
    /// response, which may change the session, could be missing.
    pub(crate) async fn ensure_connected(&mut self) -> Result<()> {
        if self.mux.is_some() || self.config.connect_retry_count == 0 || self.broken || self.has_pending_response() {
            return Ok(());
        }
        if self.io.poll_idle() {
            return Ok(());
        }
        self.broken = true;
        if !self.is_recoverable() {
            return Err(Error::Closed);
        }
        self.recover().await
    }

    async fn recover(&mut self) -> Result<()> {
        let Some(recovery) = self.recovery.as_mut() else {
            return Err(Error::Closed);
        };
        if self.reset_pending {
            // The reset was not sent: the new session starts as the first one did.
            recovery.reset();
        }
        let data = recovery.feature_data()?;
        let mut last_error = Error::Closed;
        for attempt in 0..self.config.connect_retry_count {
            if attempt > 0 {
                tokio::time::sleep(self.config.connect_retry_interval).await;
            }
            tracing::debug!(attempt, host = %self.config.host, "reconnecting to recover the session");
            let mut token_provider = no_token_provider;
            let established = tokio::time::timeout(
                self.config.connect_timeout,
                establish(self.config.clone(), &mut token_provider, Some(&data)),
            )
            .await
            .unwrap_or(Err(Error::Timeout));
            let (io, info, config) = match established {
                Ok(established) => established,
                Err(error) => {
                    tracing::debug!(%error, "reconnection failed");
                    last_error = error;
                    continue;
                }
            };
            if info.tds_version() != self.info.tds_version() {
                // [MS-TDS] 2.2.6.4: the recovered connection must keep the TDS version.
                return Err(Error::Protocol(String::from(
                    "the server recovered the session with another TDS version",
                )));
            }
            if info.feature(feature_id::SESSION_RECOVERY).is_none() {
                self.recovery = None;
            }
            let mut decoder = TokenDecoder::new(info.tds_version());
            decoder.set_data_classification_version(info.data_classification_version());
            self.io = io;
            self.decoder = decoder;
            self.reader = ResponseReader::default();
            self.database = info.database.clone();
            self.info = info;
            self.config = config;
            self.reset_pending = false;
            self.attention_pending = false;
            // Prepared statement handles do not survive: statements are prepared again.
            self.prepared.clear();
            self.pending_prepare = None;
            self.broken = false;
            self.writing = false;
            self.reconnections += 1;
            tracing::info!(reconnections = self.reconnections, "connection recovered");
            return Ok(());
        }
        Err(last_error)
    }

    /// Login information: server version, negotiated encryption, packet size, features.
    pub fn connection_info(&self) -> &ConnectionResult {
        &self.info
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The current database, as last reported by the server.
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    /// `true` while the transport is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.io.transport.is_tls()
    }

    /// The current transaction descriptor (0 outside of a transaction).
    pub fn transaction_descriptor(&self) -> u64 {
        self.transaction.load(Ordering::Relaxed)
    }

    pub fn in_transaction(&self) -> bool {
        self.transaction_descriptor() != 0
    }

    /// `true` when Multiple Active Result Sets are enabled (`MultipleActiveResultSets=true`, accepted by the
    /// server): [`Client::new_session`] can then open more sessions on this connection.
    pub fn is_mars(&self) -> bool {
        self.mux.is_some()
    }

    /// Opens another session on this MARS connection: a `Client` that runs its own requests while other sessions
    /// have theirs in flight. Sessions share the server process (`@@SPID`), temporary tables and the
    /// transaction; each has its own database context and SET options for the duration of its batches.
    ///
    /// The session is closed when the returned client is closed or dropped; the connection stays open while
    /// any of its sessions does.
    pub fn new_session(&self) -> Result<Client> {
        let mux = self.mux.as_ref().ok_or_else(|| {
            Error::Usage(String::from(
                "MARS is not enabled on this connection: set MultipleActiveResultSets=true",
            ))
        })?;
        let mut decoder = TokenDecoder::new(self.info.tds_version());
        decoder.set_data_classification_version(self.info.data_classification_version());
        Ok(Client {
            io: PacketIo::with_transport(Transport::Mars(mux.open()?), self.io.packet_size),
            decoder,
            reader: ResponseReader::default(),
            info: self.info.clone(),
            config: self.config.clone(),
            transaction: Arc::clone(&self.transaction),
            database: self.database.clone(),
            reset_pending: false,
            command_timeout: self.command_timeout,
            attention_pending: false,
            prepared: HashMap::new(),
            pending_prepare: None,
            mux: Some(mux.clone()),
            broken: false,
            writing: false,
            recovery: None,
            reconnections: 0,
        })
    }

    /// Maximum time to wait for each part of a response; on expiry the request is cancelled.
    pub fn set_command_timeout(&mut self, timeout: Option<Duration>) {
        self.command_timeout = timeout;
    }

    pub fn command_timeout(&self) -> Option<Duration> {
        self.command_timeout
    }

    /// Resets the session state (like `sp_reset_connection`) with the next request, as connection pools do.
    /// Statements prepared on the connection are released by the reset and prepared again when they next run.
    pub fn reset_connection(&mut self) {
        self.reset_pending = true;
        self.prepared.clear();
        // The reset ends any transaction, so the next request must not name it.
        self.transaction.store(0, Ordering::Relaxed);
    }

    /// `true` while a response has not been read to its end (a dropped `QueryStream`, or a cancellation not
    /// yet acknowledged).
    pub(crate) fn has_pending_response(&self) -> bool {
        self.reader.active || self.attention_pending
    }

    /// Runs a batch without parameters. The batch may contain several statements and return several result sets.
    pub async fn simple_query(&mut self, sql: &str) -> Result<QueryStream<'_>> {
        let payload = encode_vec(&SqlBatch {
            headers: self.headers(),
            sql: sql.into(),
        })?;
        self.send_request(PacketType::SqlBatch, &payload).await?;
        Ok(QueryStream::new(self))
    }

    /// Runs a query; parameters are referenced as `@P1`, `@P2`, ... and sent with `sp_executesql`.
    pub async fn query(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<QueryStream<'_>> {
        if params.is_empty() {
            return self.simple_query(sql).await;
        }
        self.rpc(sp_executesql(sql, params)).await
    }

    /// Runs statements and returns the number of rows affected by each.
    pub async fn execute(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<ExecuteResult> {
        self.query(sql, params).await?.into_execute_result().await
    }

    /// Calls a stored procedure (or a system procedure by id).
    pub async fn rpc(&mut self, call: RpcCall<'_>) -> Result<QueryStream<'_>> {
        self.rpc_batch(vec![call]).await
    }

    /// Sends several procedure calls in one request.
    pub async fn rpc_batch(&mut self, calls: Vec<RpcCall<'_>>) -> Result<QueryStream<'_>> {
        self.rpc_batch_preparing(calls, None).await
    }

    /// Sends procedure calls, one of which may be a `sp_prepexec` whose handle the response carries.
    pub(crate) async fn rpc_batch_preparing(
        &mut self,
        calls: Vec<RpcCall<'_>>,
        pending: Option<PendingPrepare>,
    ) -> Result<QueryStream<'_>> {
        let payload = encode_vec(&RpcRequest {
            headers: self.headers(),
            calls,
        })?;
        self.send_request(PacketType::Rpc, &payload).await?;
        self.pending_prepare = pending;
        Ok(QueryStream::new(self))
    }

    pub(crate) fn prepared_handle(&self, statement: u64) -> Option<&PreparedHandle> {
        self.prepared.get(&statement)
    }

    pub(crate) fn forget_prepared(&mut self, statement: u64) -> Option<PreparedHandle> {
        self.prepared.remove(&statement)
    }

    /// Starts a transaction with a transaction manager request.
    pub async fn begin_transaction(&mut self, isolation_level: IsolationLevel) -> Result<()> {
        self.transaction_request(TmRequest::BeginXact {
            isolation_level,
            name: String::new(),
        })
        .await
    }

    pub async fn commit(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::CommitXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    pub async fn rollback(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    /// Creates a savepoint in the current transaction.
    pub async fn save_transaction(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::SaveXact { name: name.to_owned() })
            .await
    }

    /// Rolls back to a savepoint.
    pub async fn rollback_to(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: name.to_owned(),
            begin_after: None,
        })
        .await
    }

    async fn transaction_request(&mut self, request: TmRequest) -> Result<()> {
        let payload = encode_vec(&TransactionManagerRequest {
            headers: self.headers(),
            request,
        })?;
        self.send_request(PacketType::TransactionManager, &payload).await?;
        QueryStream::new(self).into_execute_result().await.map(|_| ())
    }

    /// `true` once the connection can no longer be used: an I/O, framing or decoding error happened, or a request
    /// was abandoned while it was being written. Such a connection must be dropped.
    pub fn is_broken(&self) -> bool {
        self.broken || self.writing
    }

    /// Records whether `result` leaves the connection unusable.
    fn track<T>(&mut self, result: Result<T>) -> Result<T> {
        if let Err(error) = &result
            && matches!(
                error,
                Error::Io(_) | Error::Closed | Error::Decode(_) | Error::Protocol(_)
            )
        {
            self.broken = true;
        }
        result
    }

    /// Checks, without waiting, that the server has not closed an idle connection.
    pub(crate) fn check_idle_alive(&mut self) -> bool {
        if self.is_broken() {
            return false;
        }
        if self.has_pending_response() {
            // Data is expected: the caller cancels the response, which tells.
            return true;
        }
        let alive = self.io.poll_idle();
        if !alive {
            self.broken = true;
        }
        alive
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.io.transport.shutdown().await?;
        Ok(())
    }

    pub(crate) fn headers(&self) -> AllHeaders {
        AllHeaders::with_transaction(self.transaction_descriptor())
    }

    pub(crate) fn packet_size(&self) -> usize {
        self.io.packet_size
    }

    /// Finishes reading any previous response, then sends a request message.
    pub(crate) async fn send_request(&mut self, ty: PacketType, payload: &[u8]) -> Result<()> {
        self.finish_response().await?;
        self.ensure_connected().await?;
        self.pending_prepare = None;
        let status = if core::mem::take(&mut self.reset_pending) {
            PacketStatus::RESET_CONNECTION
        } else {
            PacketStatus::empty()
        };
        self.writing = true;
        let sent = self.io.send(ty, payload, status).await;
        self.writing = false;
        self.track(sent)?;
        self.reader.start();
        Ok(())
    }

    /// Sends the start of a message (packets without EOM) for streamed requests such as bulk load.
    pub(crate) async fn send_partial(&mut self, ty: PacketType, payload: &[u8], last: bool) -> Result<()> {
        self.writing = true;
        let sent = self.io.send_packets(ty, payload, last).await;
        // A streamed message stays incomplete until its last packet.
        self.writing = !last;
        self.track(sent)?;
        if last {
            self.reader.start();
        }
        Ok(())
    }

    /// Reads and discards the rest of the current response.
    /// Reads the rest of an unfinished response (one whose stream was dropped). Past the command timeout, the
    /// response is cancelled instead.
    pub(crate) async fn finish_response(&mut self) -> Result<()> {
        if self.attention_pending {
            return self.wait_attention_ack().await;
        }
        let Some(timeout) = self.command_timeout.filter(|_| self.reader.active) else {
            while self.next_token().await?.is_some() {}
            return Ok(());
        };
        let drained = tokio::time::timeout(timeout, async {
            while self.next_token().await?.is_some() {}
            Ok::<_, Error>(())
        })
        .await;
        match drained {
            Ok(result) => result,
            Err(_) => self.cancel().await,
        }
    }

    /// Sends an attention signal and waits for the server to acknowledge it.
    pub(crate) async fn cancel(&mut self) -> Result<()> {
        if !self.reader.active && !self.attention_pending {
            return Ok(());
        }
        if !self.attention_pending {
            self.writing = true;
            let sent = self.io.send(PacketType::Attention, &[], PacketStatus::empty()).await;
            self.writing = false;
            self.track(sent)?;
            self.attention_pending = true;
        }
        self.wait_attention_ack().await
    }

    async fn wait_attention_ack(&mut self) -> Result<()> {
        loop {
            match self.next_token().await? {
                Some(Token::Done(done) | Token::DoneProc(done) | Token::DoneInProc(done))
                    if done.status.contains(DoneStatus::ATTN) =>
                {
                    self.attention_pending = false;
                    self.reader.active = false;
                    return Ok(());
                }
                Some(_) => {}
                // The acknowledgement may come in a message of its own.
                None => self.reader.start(),
            }
        }
    }

    /// Reads the next token of the current response, or `None` at its end.
    ///
    /// Cancel safe: bytes read are kept in the reader buffer.
    pub(crate) async fn next_token(&mut self) -> Result<Option<Token>> {
        loop {
            let reader = &mut self.reader;
            if !reader.active {
                return Ok(None);
            }
            if reader.pos < reader.buf.len() {
                let mut cursor = ReadCursor::new(&reader.buf[reader.pos..]);
                match self.decoder.decode(&mut cursor) {
                    Ok(token) => {
                        reader.pos += cursor.pos();
                        if self.on_token(&token) {
                            return Ok(Some(token));
                        }
                        continue;
                    }
                    Err(e) if e.is_incomplete() && !reader.eom => {}
                    Err(e) => {
                        reader.active = false;
                        self.broken = true;
                        return Err(e.into());
                    }
                }
            } else if reader.eom {
                reader.active = false;
                return Ok(None);
            }
            self.fill().await?;
        }
    }

    /// Reads packets until the buffer at least doubles or the message ends.
    async fn fill(&mut self) -> Result<()> {
        let reader = &mut self.reader;
        if reader.pos > 0 {
            reader.buf.drain(..reader.pos);
            reader.pos = 0;
        }
        let target = (reader.buf.len() * 2).max(reader.buf.len() + 1);
        while reader.buf.len() < target && !reader.eom {
            let header = match self.io.read_packet(&mut reader.buf).await {
                Ok(header) => header,
                Err(error) => {
                    self.broken = true;
                    return Err(error);
                }
            };
            if header.is_end_of_message() {
                reader.eom = true;
            }
        }
        Ok(())
    }

    /// Tracks session state from a token; returns `false` for tokens consumed by the client (the handle of a
    /// `sp_prepexec`).
    fn on_token(&mut self, token: &Token) -> bool {
        if let Some(recovery) = &mut self.recovery {
            recovery.on_token(token);
        }
        if let Token::Error(message) = token
            && message.class >= 20
        {
            // The server ends the connection after a fatal error; it is not to be recovered.
            self.broken = true;
        }
        if let Token::ReturnValue(value) = token
            && let Some(pending) = &self.pending_prepare
            && let Some(prepared) = pending.handle_from(value)
        {
            self.pending_prepare = None;
            if let Some((statement, handle)) = prepared {
                self.prepared.insert(statement, handle);
            }
            return false;
        }
        if let Token::EnvChange(change) = token {
            match change {
                EnvChange::BeginTransaction(descriptor) => self.transaction.store(*descriptor, Ordering::Relaxed),
                EnvChange::CommitTransaction(_)
                | EnvChange::RollbackTransaction(_)
                | EnvChange::TransactionEnded(_)
                | EnvChange::DefectTransaction(_) => self.transaction.store(0, Ordering::Relaxed),
                EnvChange::Database { new, .. } => self.database = Some(new.clone()),
                EnvChange::PacketSize { new, .. } => {
                    self.io.packet_size = usize::try_from(*new).unwrap_or(self.io.packet_size);
                }
                _ => {}
            }
        }
        true
    }
}

/// Connects and logs in, following routing redirections. Returns the configuration of the server finally
/// reached.
async fn establish<F, Fut>(
    mut config: Config,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
) -> Result<(PacketIo, ConnectionResult, Config)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let mut redirections = 0u8;
    loop {
        let port = match (config.port, &config.instance) {
            (Some(port), _) => port,
            (None, Some(instance)) => {
                browser::resolve_instance_port(&config.host, instance, Duration::from_secs(5)).await?
            }
            (None, None) => DEFAULT_PORT,
        };

        tracing::debug!(host = %config.host, port, "connecting");
        let tcp = net::connect(&config.host, port, config.multi_subnet_failover).await?;
        let (io, info) = handshake(tcp, config.clone(), port, token_provider, recovery).await?;

        let Some(routing) = &info.routing else {
            return Ok((io, info, config));
        };
        redirections += 1;
        if redirections > config.max_redirections {
            return Err(Error::Protocol(String::from("too many routing redirections")));
        }
        tracing::debug!(host = %routing.host, port = routing.port, "routed by the server");
        config.host.clone_from(&routing.host);
        config.port = Some(routing.port);
        config.instance = None;
        if let Some(database) = routing.database.as_ref().filter(|d| !d.is_empty()) {
            config.database = Some(database.clone());
        }
    }
}

/// Runs the connection sequence over a fresh TCP stream.
async fn handshake<F, Fut>(
    tcp: TcpStream,
    config: Config,
    port: u16,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
) -> Result<(PacketIo, ConnectionResult)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let ca_certificate = match &config.server_certificate {
        Some(path) => Some(tokio::fs::read(path).await?),
        None => None,
    };
    let tls_options = ironsql_tls::TlsOptions {
        server_name: config.tls_server_name().to_owned(),
        trust_server_certificate: config.trust_server_certificate,
        ca_certificate,
        alpn_tds8: config.encryption == EncryptionMode::Strict,
    };

    let kdc_proxy_ca = match &config.credentials {
        Credentials::Sspi(SspiCredentials {
            kdc_proxy_certificate: Some(path),
            ..
        }) => Some(tokio::fs::read(path).await?),
        _ => None,
    };

    let host = config.host.clone();
    let mut connector = ClientConnector::new(config, host.clone(), port)
        .with_network_client(Arc::new(crate::kdc_proxy::KdcNetworkClient::new(kdc_proxy_ca)));
    if let Some(data) = recovery {
        connector = connector.with_session_recovery(data.to_vec());
    }
    if connector.needs_canonical_host()
        && let Some(canonical) = crate::dns::canonical_host_name(&host).await
    {
        connector = connector.with_canonical_host(canonical);
    }
    let mut io = PacketIo::new(tcp);
    let mut input: Option<Vec<u8>> = None;

    loop {
        let step = if connector.may_block() {
            // SSPI may talk to a KDC with blocking I/O.
            let data = input.take();
            let (returned, step) = tokio::task::spawn_blocking(move || {
                let step = connector.step(data.as_deref());
                (connector, step)
            })
            .await
            .map_err(|e| Error::Protocol(format!("authentication task failed: {e}")))?;
            connector = returned;
            step?
        } else {
            let data = input.take();
            connector.step(data.as_deref())?
        };

        match step {
            Step::Send(message) => {
                io.send(message.ty, &message.payload, PacketStatus::empty()).await?;
                if message.then_disable_tls {
                    io.transport.downgrade()?;
                }
            }
            Step::Receive => {
                let (_, payload) = io.read_message().await?;
                input = Some(payload);
            }
            Step::TlsHandshake { prelogin_wrapped } => {
                let hash = io.transport.upgrade(&tls_options, prelogin_wrapped).await?;
                connector.tls_established(hash)?;
            }
            Step::FedAuthTokenRequired(info) => {
                let token = token_provider(info).await?;
                connector.provide_fed_auth_token(&token)?;
            }
            Step::Connected(result) => {
                io.packet_size = usize::try_from(result.packet_size).unwrap_or(io.packet_size);
                tracing::debug!(
                    server = %result.login_ack.version_string(),
                    encryption = ?result.encryption,
                    packet_size = result.packet_size,
                    "logged in"
                );
                return Ok((io, *result));
            }
        }
    }
}

//! A Tokio TDS server that answers requests with a [`Handler`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use ironsql_pdu::headers::AllHeaders;
use ironsql_pdu::login7::Login7;
use ironsql_pdu::packet::{PacketStatus, PacketType};
use ironsql_pdu::rpc::{ParamStatus, ProcId, RpcParam, RpcProc};
use ironsql_pdu::session_recovery::SessionRecoveryFeature;
use ironsql_pdu::tm::{TmRequest, TransactionManagerRequest};
use ironsql_pdu::token::{ColumnFlags, EnvChange, ReturnValue, ReturnValueStatus, SessionState, SessionStateEntry};
use ironsql_pdu::types::{SqlValue, param_type_info};
use ironsql_tls::server::ServerTlsConfig;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};

use crate::acceptor::{AcceptorConfig, LoginDecision, LoginInfo, LoginRequest, Message, ServerAcceptor, Step};
use crate::framing::{Conn, Incoming, PacketWriter, read_message};
use crate::request::{BulkLoad, Request};
use crate::response::{Reply, ResponseWriter, Scope, message_with};
use crate::{Error, Result};

/// Server settings.
#[derive(Debug, Clone, Default)]
pub struct ServerConfig {
    pub acceptor: AcceptorConfig,
    /// Certificate and key; without them, clients that ask for encryption are turned away.
    pub tls: Option<ServerTlsConfig>,
}

/// A query to answer: a batch, a `sp_executesql` call or a prepared statement run.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub sql: String,
    /// Parameter values, named as the client sent them (`@P1`...). Empty for batches.
    pub params: Vec<RpcParam>,
    pub source: QuerySource,
}

impl Query {
    /// The value of a parameter, by name (case-insensitive, with or without `@`).
    pub fn param(&self, name: &str) -> Option<&SqlValue> {
        let name = name.trim_start_matches('@');
        self.params
            .iter()
            .find(|p| p.name.trim_start_matches('@').eq_ignore_ascii_case(name))
            .and_then(|p| p.value.value())
    }
}

/// How a [`Query`] arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuerySource {
    Batch,
    ExecuteSql,
    /// A prepared statement (`sp_prepexec` or `sp_execute`) with this handle.
    Prepared {
        handle: i32,
    },
}

/// A stored procedure call other than the system procedures the server handles itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Procedure {
    pub name: String,
    pub params: Vec<RpcParam>,
}

/// A statement prepared on a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub sql: String,
    pub declarations: String,
}

/// The server's state for a connection.
#[derive(Debug)]
pub struct Session {
    id: u16,
    info: LoginInfo,
    database: String,
    transaction: u64,
    next_transaction: u64,
    resets: u32,
    prepared: HashMap<i32, Prepared>,
    next_handle: i32,
    language: String,
    /// Database after login, and after a reset.
    initial_database: String,
    /// Session state, reported with SESSIONSTATE when session recovery was negotiated.
    initial_states: BTreeMap<u8, Vec<u8>>,
    states: BTreeMap<u8, Vec<u8>>,
    /// State ids changed since the last SESSIONSTATE.
    changed: BTreeSet<u8>,
    recoverable: bool,
    state_sequence: u32,
}

impl Session {
    fn new(id: u16, info: LoginInfo, initial_states: &[SessionStateEntry]) -> Self {
        let to_map = |entries: &[SessionStateEntry]| {
            entries
                .iter()
                .map(|entry| (entry.id, entry.value.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let (initial_states, states, initial_database) = match &info.recovered {
            Some(recovered) => {
                let initial = to_map(&recovered.initial.states);
                let mut states = initial.clone();
                states.extend(to_map(&recovered.to_be.states));
                let database = recovered
                    .initial
                    .database
                    .clone()
                    .unwrap_or_else(|| info.database.clone());
                (initial, states, database)
            }
            None if info.session_recovery => {
                let initial = to_map(initial_states);
                (initial.clone(), initial, info.database.clone())
            }
            None => (BTreeMap::new(), BTreeMap::new(), info.database.clone()),
        };
        Self {
            id,
            database: info.database.clone(),
            language: info.language.clone(),
            initial_database,
            info,
            transaction: 0,
            next_transaction: u64::from(id) << 32,
            resets: 0,
            prepared: HashMap::new(),
            next_handle: 1,
            initial_states,
            states,
            changed: BTreeSet::new(),
            recoverable: true,
            state_sequence: 0,
        }
    }

    pub fn language(&self) -> &str {
        &self.language
    }

    /// The session this connection recovered, as the client sent it.
    pub fn recovered(&self) -> Option<&SessionRecoveryFeature> {
        self.info.recovered.as_deref()
    }

    /// A session state value (a SET option, say), as the server sends it to clients that support session
    /// recovery. The values are opaque to clients.
    pub fn session_state(&self, id: u8) -> Option<&[u8]> {
        self.states.get(&id).map(Vec::as_slice)
    }

    /// Changes a session state value. Clients that negotiated session recovery are told at the end of the
    /// response, and send it back to restore the session on a new connection.
    pub fn set_session_state(&mut self, id: u8, value: Vec<u8>) {
        self.states.insert(id, value);
        self.changed.insert(id);
    }

    /// Marks the session state recoverable or not; clients do not recover an unrecoverable session.
    pub fn set_recoverable(&mut self, recoverable: bool) {
        self.recoverable = recoverable;
        if self.changed.is_empty() {
            // The status travels with state values: resend them.
            self.changed.extend(self.states.keys().copied());
        }
    }

    /// The SESSIONSTATE token for the changes since the last one.
    fn take_state_update(&mut self) -> Option<SessionState> {
        if !self.info.session_recovery || self.changed.is_empty() {
            return None;
        }
        let entries = core::mem::take(&mut self.changed)
            .into_iter()
            .map(|id| SessionStateEntry {
                id,
                value: self.states.get(&id).cloned().unwrap_or_default(),
            })
            .collect();
        let sequence = self.state_sequence;
        self.state_sequence = self.state_sequence.saturating_add(1);
        Some(SessionState {
            sequence,
            recoverable: self.recoverable,
            entries,
        })
    }

    /// The session id (`@@SPID`).
    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn info(&self) -> &LoginInfo {
        &self.info
    }

    pub fn login(&self) -> &Login7 {
        &self.info.login
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    /// The active transaction descriptor.
    pub fn transaction(&self) -> Option<u64> {
        (self.transaction != 0).then_some(self.transaction)
    }

    /// Starts a transaction and returns the ENVCHANGE that tells the client (as `BEGIN TRANSACTION` would).
    pub fn begin_transaction(&mut self) -> Reply {
        self.next_transaction += 1;
        self.transaction = self.next_transaction;
        Reply::EnvChange(EnvChange::BeginTransaction(self.transaction))
    }

    /// How many times the client reset the connection.
    pub fn resets(&self) -> u32 {
        self.resets
    }

    pub fn prepared(&self, handle: i32) -> Option<&Prepared> {
        self.prepared.get(&handle)
    }

    pub fn prepared_count(&self) -> usize {
        self.prepared.len()
    }

    fn reset(&mut self) {
        self.transaction = 0;
        self.database.clone_from(&self.initial_database);
        self.prepared.clear();
        self.resets += 1;
        // Both sides go back to the initial session state ([MS-TDS] 2.2.6.4).
        self.states.clone_from(&self.initial_states);
        self.changed.clear();
        self.recoverable = true;
    }

    /// Tracks the session changes that replies announce.
    fn apply(&mut self, reply: &Reply) {
        if let Reply::EnvChange(change) = reply {
            match change {
                EnvChange::Database { new, .. } => self.database.clone_from(new),
                EnvChange::Language { new, .. } => self.language.clone_from(new),
                EnvChange::BeginTransaction(descriptor) => self.transaction = *descriptor,
                EnvChange::CommitTransaction(_)
                | EnvChange::RollbackTransaction(_)
                | EnvChange::TransactionEnded(_)
                | EnvChange::DefectTransaction(_) => self.transaction = 0,
                _ => {}
            }
        }
    }

    fn prepare(&mut self, sql: String, declarations: String) -> i32 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.prepared.insert(handle, Prepared { sql, declarations });
        handle
    }
}

/// Answers the requests of the clients.
pub trait Handler: Send + Sync + 'static {
    /// Decides on a login. Accepts everyone by default.
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        let _ = request;
        LoginDecision::Accept
    }

    /// Answers a query.
    fn query(&self, session: &mut Session, query: Query) -> impl Future<Output = Vec<Reply>> + Send;

    /// Answers a stored procedure call. Fails with error 2812 by default.
    fn procedure(&self, session: &mut Session, call: Procedure) -> impl Future<Output = Vec<Reply>> + Send {
        let _ = session;
        let message = format!("Could not find stored procedure '{}'.", call.name);
        async move { vec![Reply::Error(message_with(2812, 16, message))] }
    }

    /// Answers a bulk load (after its `INSERT BULK` query). Reports the rows as inserted by default.
    fn bulk_load(&self, session: &mut Session, load: BulkLoad) -> impl Future<Output = Vec<Reply>> + Send {
        let _ = session;
        let count = load.rows.len() as u64;
        async move { vec![Reply::Count(count)] }
    }
}

/// A listening server.
#[derive(Debug)]
pub struct Server<H> {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    handler: Arc<H>,
    /// Bumped to drop every open connection.
    drop_connections: Arc<watch::Sender<u64>>,
}

impl<H: Handler> Server<H> {
    pub async fn bind(addr: impl ToSocketAddrs, config: ServerConfig, handler: H) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(addr).await?,
            config: Arc::new(config),
            handler: Arc::new(handler),
            drop_connections: Arc::new(watch::channel(0).0),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections until the future is dropped, which also closes them.
    pub async fn run(self) -> io::Result<()> {
        let next_id = AtomicU16::new(51);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let (tcp, peer) = accepted?;
                    let id = next_id.fetch_add(1, Ordering::Relaxed);
                    let config = Arc::clone(&self.config);
                    let handler = Arc::clone(&self.handler);
                    let mut dropped = self.drop_connections.subscribe();
                    connections.spawn(async move {
                        tokio::select! {
                            served = serve(tcp, &config, &*handler, id) => {
                                if let Err(error) = served {
                                    tracing::debug!(%peer, %error, "connection ended with an error");
                                }
                            }
                            _ = dropped.changed() => tracing::debug!(%peer, "connection dropped"),
                        }
                    });
                }
                Some(_) = connections.join_next() => {}
            }
        }
    }

    /// Runs the server in a task, until the handle is dropped.
    pub fn spawn(self) -> io::Result<ServerHandle> {
        let addr = self.local_addr()?;
        let drop_connections = Arc::clone(&self.drop_connections);
        let task = tokio::spawn(self.run());
        Ok(ServerHandle {
            addr,
            task: task.abort_handle(),
            drop_connections,
        })
    }
}

/// A running server. Dropping it stops the server and closes its connections.
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    task: AbortHandle,
    drop_connections: Arc<watch::Sender<u64>>,
}

impl ServerHandle {
    /// Closes every open connection at once, as a failover or a network outage would. The server keeps
    /// accepting new ones.
    pub fn drop_connections(&self) {
        self.drop_connections.send_modify(|generation| *generation += 1);
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// A `Server=host,port` value for connection strings.
    pub fn server(&self) -> String {
        format!("{},{}", self.addr.ip(), self.addr.port())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Runs a connection: login, then requests.
async fn serve<H: Handler>(tcp: TcpStream, config: &ServerConfig, handler: &H, id: u16) -> Result<()> {
    tcp.set_nodelay(true)?;
    let mut first = [0u8; 1];
    if tcp.peek(&mut first).await? == 0 {
        return Ok(());
    }
    // TDS 8.0 starts with a TLS ClientHello instead of PRELOGIN.
    let strict = first[0] == 0x16;
    let tls_config = || {
        config
            .tls
            .as_ref()
            .ok_or_else(|| Error::Protocol(String::from("the client asks for TLS, which is not configured")))
    };
    let mut conn = if strict {
        Conn::Tls(Box::new(ironsql_tls::server::accept(tcp, tls_config()?, false).await?))
    } else {
        Conn::Plain(tcp)
    };

    let mut acceptor_config = config.acceptor.clone();
    if config.tls.is_none() {
        acceptor_config.encryption = crate::ServerEncryption::NotSupported;
    }
    let mut acceptor = ServerAcceptor::new(acceptor_config, strict);
    let mut writer = PacketWriter::new(4096);
    let mut input = None;
    let info = loop {
        match acceptor.step(input.take())? {
            Step::Receive => match read_message(&mut conn).await? {
                Some(Incoming { ty, payload, .. }) => input = Some(Message { ty, payload }),
                None => return Ok(()),
            },
            Step::Send(message) => writer.send(&mut conn, message.ty, &message.payload).await?,
            Step::TlsHandshake => {
                let Conn::Plain(tcp) = core::mem::replace(&mut conn, Conn::Closed) else {
                    return Err(Error::Protocol(String::from("TLS is already established")));
                };
                conn = Conn::Tls(Box::new(ironsql_tls::server::accept(tcp, tls_config()?, true).await?));
            }
            Step::DisableTls => {
                let Conn::Tls(tls) = core::mem::replace(&mut conn, Conn::Closed) else {
                    return Err(Error::Protocol(String::from("TLS is not established")));
                };
                conn = Conn::Plain(ironsql_tls::server::into_plain(*tls)?);
            }
            Step::Authenticate(request) => acceptor.decide(handler.login(&request))?,
            Step::Close => {
                let _ = conn.shutdown().await;
                return Ok(());
            }
            Step::Accepted(info) => break info,
        }
    };
    if info.mars {
        return Err(Error::Protocol(String::from("MARS is not supported by this server")));
    }

    writer.packet_size = usize::try_from(info.packet_size).unwrap_or(4096);
    let (read_half, mut write_half) = tokio::io::split(conn);
    let (tx, mut rx) = mpsc::channel(4);
    let reader = tokio::spawn(read_loop(read_half, tx));
    let _reader = AbortOnDrop(reader.abort_handle());

    let mut session = Session::new(id, *info, &config.acceptor.initial_session_state);
    let mut output = Output {
        writer,
        stream: &mut write_half,
    };
    while let Some(incoming) = rx.recv().await {
        let incoming = incoming?;
        if !handle_message(handler, &mut session, incoming, &mut rx, &mut output).await? {
            break;
        }
    }
    let _ = write_half.shutdown().await;
    Ok(())
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read_loop(mut reader: tokio::io::ReadHalf<Conn>, tx: mpsc::Sender<Result<Incoming>>) {
    loop {
        let message = read_message(&mut reader).await;
        let end = !matches!(message, Ok(Some(_)));
        let sent = match message {
            Ok(Some(message)) => tx.send(Ok(message)).await,
            Ok(None) => return,
            Err(error) => tx.send(Err(error)).await,
        };
        if end || sent.is_err() {
            return;
        }
    }
}

struct Output<'a> {
    writer: PacketWriter,
    stream: &'a mut tokio::io::WriteHalf<Conn>,
}

impl Output<'_> {
    async fn partial(&mut self, response: &mut ResponseWriter) -> Result<()> {
        let bytes = response.take_whole_packets(self.writer.payload_size());
        self.writer
            .send_partial(self.stream, PacketType::TabularResult, &bytes)
            .await
    }

    /// Sends everything written so far, the response going on (before a delay).
    async fn flush(&mut self, response: &mut ResponseWriter) -> Result<()> {
        let bytes = response.take();
        self.writer
            .send_partial(self.stream, PacketType::TabularResult, &bytes)
            .await
    }

    async fn finish(&mut self, response: &mut ResponseWriter) -> Result<()> {
        let bytes = response.take();
        self.writer.send(self.stream, PacketType::TabularResult, &bytes).await
    }
}

/// Something to write, in order.
enum Item {
    Reply(Reply),
    /// End of a procedure call (DONEPROC); `true` for the last one.
    EndCall(bool),
}

/// Responses are sent in packets as they grow beyond this.
const STREAM_THRESHOLD: usize = 64 * 1024;

/// Handles one message; `false` ends the connection.
async fn handle_message<H: Handler>(
    handler: &H,
    session: &mut Session,
    incoming: Incoming,
    rx: &mut mpsc::Receiver<Result<Incoming>>,
    output: &mut Output<'_>,
) -> Result<bool> {
    let request = match Request::decode(incoming.ty, &incoming.payload) {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!(%error, "malformed request");
            let mut response = ResponseWriter::new(Scope::Batch);
            response.write(&Reply::Error(message_with(
                4002,
                16,
                "The incoming tabular data stream (TDS) protocol stream is incorrect.",
            )))?;
            response.end_batch();
            output.finish(&mut response).await?;
            return Ok(false);
        }
    };

    let scope = if matches!(request, Request::Rpc(_)) {
        Scope::Procedure
    } else {
        Scope::Batch
    };
    let mut response = ResponseWriter::new(scope);
    if matches!(request, Request::Attention) {
        // The response it cancels is already complete.
        response.attention_ack();
        output.finish(&mut response).await?;
        return Ok(true);
    }

    if incoming
        .status
        .intersects(PacketStatus::RESET_CONNECTION | PacketStatus::RESET_CONNECTION_SKIP_TRAN)
    {
        session.reset();
        response.write(&Reply::EnvChange(EnvChange::ResetConnectionAck))?;
    }

    if let Some(headers) = request_headers(&request)
        && headers.transaction_descriptor != session.transaction
    {
        response.set_scope(Scope::Batch);
        response.write(&Reply::error(
            3989,
            "New request is not allowed to start because it should come with valid transaction descriptor.",
        ))?;
        response.end_batch();
        output.finish(&mut response).await?;
        return Ok(true);
    }

    let items = tokio::select! {
        items = dispatch(handler, session, request) => items?,
        next = rx.recv() => {
            return match next {
                Some(Ok(message)) if message.ty == PacketType::Attention => {
                    response.attention_ack();
                    output.finish(&mut response).await?;
                    Ok(true)
                }
                Some(Ok(message)) => Err(Error::Protocol(format!("{:?} message while a request runs", message.ty))),
                Some(Err(error)) => Err(error),
                None => Ok(false),
            };
        }
    };

    for item in items {
        match item {
            Item::Reply(Reply::Delay(duration)) => {
                output.flush(&mut response).await?;
                tokio::select! {
                    () = tokio::time::sleep(duration) => {}
                    next = rx.recv() => match next {
                        Some(Ok(message)) if message.ty == PacketType::Attention => {
                            response.attention_ack();
                            output.finish(&mut response).await?;
                            return Ok(true);
                        }
                        Some(Ok(message)) => {
                            return Err(Error::Protocol(format!("{:?} message while a request runs", message.ty)));
                        }
                        Some(Err(error)) => return Err(error),
                        None => return Ok(false),
                    }
                }
            }
            Item::Reply(Reply::Close) => {
                output.flush(&mut response).await?;
                return Ok(false);
            }
            Item::Reply(reply) => {
                session.apply(&reply);
                response.write(&reply)?;
            }
            Item::EndCall(last) => {
                if last && let Some(update) = session.take_state_update() {
                    response.session_state(&update)?;
                }
                response.end_call(last);
            }
        }
        if response.len() > STREAM_THRESHOLD {
            output.partial(&mut response).await?;
        }
    }
    if scope == Scope::Batch {
        if let Some(update) = session.take_state_update() {
            response.session_state(&update)?;
        }
        response.end_batch();
    }
    output.finish(&mut response).await?;
    Ok(!response.fatal)
}

fn request_headers(request: &Request) -> Option<&AllHeaders> {
    match request {
        Request::Batch(batch) => Some(&batch.headers),
        Request::Rpc(rpc) => Some(&rpc.headers),
        Request::TransactionManager(tm) => Some(&tm.headers),
        Request::BulkLoad(_) | Request::Attention => None,
    }
}

async fn dispatch<H: Handler>(handler: &H, session: &mut Session, request: Request) -> Result<Vec<Item>> {
    let replies = |replies: Vec<Reply>| replies.into_iter().map(Item::Reply).collect::<Vec<_>>();
    Ok(match request {
        Request::Batch(batch) => replies(
            handler
                .query(
                    session,
                    Query {
                        sql: batch.sql.into_owned(),
                        params: Vec::new(),
                        source: QuerySource::Batch,
                    },
                )
                .await,
        ),
        Request::BulkLoad(load) => replies(handler.bulk_load(session, load).await),
        Request::TransactionManager(request) => replies(transaction_manager(session, request)),
        Request::Rpc(rpc) => {
            let count = rpc.calls.len();
            let mut items = Vec::new();
            for (i, call) in rpc.calls.into_iter().enumerate() {
                items.extend(replies(procedure_call(handler, session, call.proc, call.params).await));
                items.push(Item::EndCall(i + 1 == count));
            }
            items
        }
        Request::Attention => Vec::new(),
    })
}

fn string_param(params: &[RpcParam], index: usize) -> Option<String> {
    match params.get(index)?.value.value()? {
        SqlValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn int_param(params: &[RpcParam], index: usize) -> Option<i32> {
    match params.get(index)?.value.value()? {
        SqlValue::Int(n) => Some(*n),
        _ => None,
    }
}

fn handle_output(name: &str, handle: i32) -> Reply {
    Reply::Output(Box::new(ReturnValue {
        ordinal: 0,
        name: name.to_owned(),
        status: ReturnValueStatus::OutputParameter,
        user_type: 0,
        flags: ColumnFlags::NULLABLE,
        type_info: param_type_info(&SqlValue::Int(0)),
        value: SqlValue::Int(handle),
    }))
}

fn bad_call(name: &str) -> Vec<Reply> {
    vec![Reply::error(
        8144,
        format!("Procedure or function {name} has too many or too few arguments specified."),
    )]
}

/// Runs a procedure call: the system procedures for parameterized and prepared queries are handled here.
async fn procedure_call<H: Handler>(
    handler: &H,
    session: &mut Session,
    proc: RpcProc<'static>,
    mut params: Vec<RpcParam>,
) -> Vec<Reply> {
    let id = match proc {
        RpcProc::Id(id) => id,
        RpcProc::Name(name) => {
            let name = name.into_owned();
            return handler.procedure(session, Procedure { name, params }).await;
        }
    };
    match id {
        ProcId::SpExecuteSql => {
            let Some(sql) = string_param(&params, 0) else {
                return bad_call(id.name());
            };
            let values = params.split_off(params.len().min(2));
            let query = Query {
                sql,
                params: values,
                source: QuerySource::ExecuteSql,
            };
            handler.query(session, query).await
        }
        ProcId::SpPrepExec | ProcId::SpPrepare => {
            let (Some(declarations), Some(sql)) = (string_param(&params, 1), string_param(&params, 2)) else {
                return bad_call(id.name());
            };
            let handle_name = params[0].name.clone();
            let handle = session.prepare(sql.clone(), declarations);
            let mut replies = if id == ProcId::SpPrepExec {
                let values = params.split_off(3);
                handler
                    .query(
                        session,
                        Query {
                            sql,
                            params: values,
                            source: QuerySource::Prepared { handle },
                        },
                    )
                    .await
            } else {
                Vec::new()
            };
            replies.push(handle_output(&handle_name, handle));
            replies
        }
        ProcId::SpExecute => {
            let Some(handle) = int_param(&params, 0) else {
                return bad_call(id.name());
            };
            let Some(prepared) = session.prepared(handle).cloned() else {
                return vec![Reply::error(
                    8179,
                    format!("Could not find prepared statement with handle {handle}."),
                )];
            };
            let values = params.split_off(1);
            handler
                .query(
                    session,
                    Query {
                        sql: prepared.sql,
                        params: values,
                        source: QuerySource::Prepared { handle },
                    },
                )
                .await
        }
        ProcId::SpUnprepare => {
            let Some(handle) = int_param(&params, 0) else {
                return bad_call(id.name());
            };
            if session.prepared.remove(&handle).is_none() {
                return vec![Reply::error(
                    8179,
                    format!("Could not find prepared statement with handle {handle}."),
                )];
            }
            Vec::new()
        }
        other => {
            let name = other.name().to_owned();
            let params = params
                .into_iter()
                .map(|mut p| {
                    p.status.remove(ParamStatus::DEFAULT);
                    p
                })
                .collect();
            handler.procedure(session, Procedure { name, params }).await
        }
    }
}

/// Transaction manager requests, handled by the server.
fn transaction_manager(session: &mut Session, request: TransactionManagerRequest) -> Vec<Reply> {
    let no_transaction = |number: i32, what: &str| {
        vec![Reply::error(
            number,
            format!("The {what} TRANSACTION request has no corresponding BEGIN TRANSACTION."),
        )]
    };
    match request.request {
        TmRequest::BeginXact { .. } => {
            if session.transaction != 0 {
                return vec![Reply::error(3998, "A transaction is already active.")];
            }
            vec![session.begin_transaction(), Reply::Done]
        }
        TmRequest::CommitXact { begin_after, .. } | TmRequest::RollbackXact { begin_after, .. }
            if session.transaction == 0 =>
        {
            let _ = begin_after;
            no_transaction(3902, "COMMIT or ROLLBACK")
        }
        TmRequest::CommitXact { begin_after, .. } => {
            let mut replies = vec![Reply::EnvChange(EnvChange::CommitTransaction(session.transaction))];
            session.transaction = 0;
            if begin_after.is_some() {
                replies.push(session.begin_transaction());
            }
            replies.push(Reply::Done);
            replies
        }
        TmRequest::RollbackXact { name, begin_after } => {
            if !name.is_empty() {
                // Rolling back to a savepoint keeps the transaction.
                return vec![Reply::Done];
            }
            let mut replies = vec![Reply::EnvChange(EnvChange::RollbackTransaction(session.transaction))];
            session.transaction = 0;
            if begin_after.is_some() {
                replies.push(session.begin_transaction());
            }
            replies.push(Reply::Done);
            replies
        }
        TmRequest::SaveXact { .. } => {
            if session.transaction == 0 {
                return no_transaction(628, "SAVE");
            }
            vec![Reply::Done]
        }
        TmRequest::GetDtcAddress | TmRequest::PropagateXact(_) | TmRequest::PromoteXact => {
            vec![Reply::error(8509, "Distributed transactions are not supported.")]
        }
    }
}

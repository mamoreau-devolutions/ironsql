//! Multiple Active Result Sets: [MC-SMP] sessions multiplexed over the connection's transport.
//!
//! Once the login completes, the transport (TLS or not) moves under a [`Mux`]: a reader task dispatches the
//! received SMP packets to their sessions, and a writer task sends what the sessions queue, in order. Each
//! session is an [`SmpStream`], a byte stream carrying the TDS packets of one [`Client`](crate::Client).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use ironsql_connector::mars::{SmpEvent, SmpSession, SmpState};
use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::smp::{HEADER_SIZE, SmpHeader};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use crate::transport::Transport;

/// Largest DATA packet accepted: a TDS packet (at most 32 767 bytes) and its SMP header, with room to spare.
const MAX_DATA_LEN: usize = 64 * 1024;

#[derive(Debug)]
struct Endpoint {
    session: SmpSession,
    /// Received DATA payloads not yet read.
    queue: VecDeque<Vec<u8>>,
    /// Bytes of the front payload already read.
    offset: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Endpoint {
    fn wake(&mut self) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
        if let Some(waker) = self.writer.take() {
            waker.wake();
        }
    }
}

#[derive(Debug, Default)]
struct State {
    endpoints: HashMap<u16, Endpoint>,
    next_id: u16,
    /// Set once the connection failed: every session fails with it.
    error: Option<(io::ErrorKind, String)>,
}

impl State {
    fn fail(&mut self, error: &io::Error) {
        if self.error.is_none() {
            tracing::debug!(%error, "MARS connection failed");
            self.error = Some((error.kind(), error.to_string()));
        }
        for endpoint in self.endpoints.values_mut() {
            endpoint.wake();
        }
    }

    fn error(&self) -> Option<io::Error> {
        self.error
            .as_ref()
            .map(|(kind, message)| io::Error::new(*kind, message.clone()))
    }
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Whether the transport under the sessions is encrypted.
    encrypted: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Stops the reader task when the last handle on the connection goes away.
#[derive(Debug)]
struct ReaderTask(tokio::task::AbortHandle);

impl Drop for ReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A multiplexed connection. Cheap to clone; the connection lives as long as a handle or a session does.
#[derive(Debug, Clone)]
pub(crate) struct Mux {
    shared: Arc<Shared>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    _reader: Arc<ReaderTask>,
}

impl Mux {
    /// Starts multiplexing over `transport`. Must be called within a Tokio runtime.
    pub(crate) fn start(transport: Transport) -> Self {
        let shared = Arc::new(Shared {
            encrypted: transport.is_tls(),
            state: Mutex::new(State::default()),
        });
        let (read, write) = tokio::io::split(transport);
        let (outgoing, queued) = mpsc::unbounded_channel();
        tokio::spawn(write_loop(write, queued, Arc::clone(&shared)));
        let reader = tokio::spawn(read_loop(read, Arc::clone(&shared)));
        Self {
            shared,
            outgoing,
            _reader: Arc::new(ReaderTask(reader.abort_handle())),
        }
    }

    /// Opens a session (sends its SYN).
    pub(crate) fn open(&self) -> io::Result<SmpStream> {
        let mut state = self.shared.lock();
        if let Some(error) = state.error() {
            return Err(error);
        }
        let mut id = state.next_id;
        while state.endpoints.contains_key(&id) {
            id = id.wrapping_add(1);
            if id == state.next_id {
                return Err(io::Error::other("no free MARS session identifier"));
            }
        }
        state.next_id = id.wrapping_add(1);

        let (session, syn) = SmpSession::open(id);
        self.send(&syn, &[])?;
        state.endpoints.insert(
            id,
            Endpoint {
                session,
                queue: VecDeque::new(),
                offset: 0,
                reader: None,
                writer: None,
            },
        );
        tracing::debug!(session = id, "MARS session opened");
        Ok(SmpStream { mux: self.clone(), id })
    }

    /// Queues a packet for the writer task. Callers hold the state lock, which keeps packets in sequence order.
    fn send(&self, header: &SmpHeader, data: &[u8]) -> io::Result<()> {
        let mut buf = WriteBuf::with_capacity(HEADER_SIZE + data.len());
        header.encode_with_data(&mut buf, data);
        self.outgoing
            .send(buf.into_inner())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the MARS connection is closed"))
    }
}

async fn read_loop(mut read: ReadHalf<Transport>, shared: Arc<Shared>) {
    let error = loop {
        if let Err(error) = read_packet(&mut read, &shared).await {
            break error;
        }
    };
    shared.lock().fail(&error);
}

async fn read_packet(read: &mut ReadHalf<Transport>, shared: &Shared) -> io::Result<()> {
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);

    let mut raw = [0u8; HEADER_SIZE];
    read.read_exact(&mut raw).await?;
    let header = SmpHeader::decode(&mut ReadCursor::new(&raw)).map_err(|e| invalid(e.to_string()))?;
    if header.data_len() > MAX_DATA_LEN {
        return Err(invalid(format!("SMP packet of {} bytes", header.length)));
    }
    let mut data = vec![0u8; header.data_len()];
    read.read_exact(&mut data).await?;

    let mut guard = shared.lock();
    let state = &mut *guard;
    let endpoint = state
        .endpoints
        .get_mut(&header.session)
        .ok_or_else(|| invalid(format!("SMP packet for unknown session {}", header.session)))?;
    let event = endpoint.session.receive(&header).map_err(|e| invalid(e.to_string()))?;
    if event == SmpEvent::Data {
        endpoint.queue.push_back(data);
    }
    // New data, a wider window or the end of the session.
    endpoint.wake();
    if endpoint.session.state() == SmpState::Closed {
        tracing::debug!(session = header.session, "MARS session closed");
        state.endpoints.remove(&header.session);
    }
    Ok(())
}

async fn write_loop(
    mut write: WriteHalf<Transport>,
    mut queued: mpsc::UnboundedReceiver<Vec<u8>>,
    shared: Arc<Shared>,
) {
    while let Some(packet) = queued.recv().await {
        let mut result = write.write_all(&packet).await;
        if result.is_ok() && queued.is_empty() {
            result = write.flush().await;
        }
        if let Err(error) = result {
            shared.lock().fail(&error);
            return;
        }
    }
    // Every handle is gone.
    let _ = write.shutdown().await;
}

/// One MARS session, as a byte stream of TDS packets.
#[derive(Debug)]
pub(crate) struct SmpStream {
    mux: Mux,
    id: u16,
}

impl SmpStream {
    pub(crate) fn is_encrypted(&self) -> bool {
        self.mux.shared.encrypted
    }

    fn close(&self) {
        let mut guard = self.mux.shared.lock();
        let state = &mut *guard;
        let Some(endpoint) = state.endpoints.get_mut(&self.id) else {
            return;
        };
        if let Some(fin) = endpoint.session.close() {
            // Nothing more to do when the connection is already gone.
            let _ = self.mux.send(&fin, &[]);
        }
        if endpoint.session.state() == SmpState::Closed || state.error.is_some() {
            state.endpoints.remove(&self.id);
        }
    }
}

impl Drop for SmpStream {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for SmpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = this.mux.shared.lock();
        let state = &mut *guard;
        let error = state.error();
        let Some(endpoint) = state.endpoints.get_mut(&this.id) else {
            // Closed: end of stream.
            return Poll::Ready(error.map_or(Ok(()), Err));
        };

        if let Some(front) = endpoint.queue.front() {
            let available = &front[endpoint.offset..];
            let n = available.len().min(buf.remaining());
            buf.put_slice(&available[..n]);
            endpoint.offset += n;
            if endpoint.offset == front.len() {
                endpoint.queue.pop_front();
                endpoint.offset = 0;
                if let Some(ack) = endpoint.session.consumed() {
                    // A failure shows up on the next operation.
                    let _ = this.mux.send(&ack, &[]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = error {
            return Poll::Ready(Err(error));
        }
        if matches!(endpoint.session.state(), SmpState::FinReceived | SmpState::Closed) {
            return Poll::Ready(Ok(()));
        }
        endpoint.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SmpStream {
    /// Sends `buf` as one DATA packet, once the peer's window allows it.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = this.mux.shared.lock();
        let state = &mut *guard;
        if let Some(error) = state.error() {
            return Poll::Ready(Err(error));
        }
        let Some(endpoint) = state.endpoints.get_mut(&this.id) else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "MARS session closed")));
        };
        if endpoint.session.state() != SmpState::Established {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "MARS session closed")));
        }
        if !endpoint.session.can_send() {
            endpoint.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let header = endpoint
            .session
            .data(buf.len())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        this.mux.send(&header, buf)?;
        Poll::Ready(Ok(buf.len()))
    }

    /// Packets are handed to the writer task, which flushes the transport once it has sent them all.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

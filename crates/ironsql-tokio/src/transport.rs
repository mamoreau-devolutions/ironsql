//! TCP/TLS transport and TDS packet framing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::{HEADER_SIZE, PacketHeader, PacketStatus, PacketType, write_message};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;

use crate::{Error, Result};

/// The byte stream under the TDS packets.
#[derive(Debug)]
pub(crate) enum Transport {
    Plain(TcpStream),
    Tls(Box<ironsql_tls::TlsStream<TcpStream>>),
    /// A MARS session over the connection's transport.
    Mars(crate::mars::SmpStream),
    /// Placeholder while the stream is being upgraded or downgraded.
    Closed,
}

impl Transport {
    /// Runs the TLS handshake; returns the `tls-server-end-point` hash of the server certificate.
    pub(crate) async fn upgrade(
        &mut self,
        options: &ironsql_tls::TlsOptions,
        prelogin_wrapped: bool,
    ) -> Result<Option<Vec<u8>>> {
        let Self::Plain(tcp) = core::mem::replace(self, Self::Closed) else {
            return Err(Error::Protocol(String::from("TLS is already established")));
        };
        let tls = ironsql_tls::connect(tcp, options, prelogin_wrapped).await?;
        let hash = ironsql_tls::server_end_point(&tls);
        *self = Self::Tls(Box::new(tls));
        Ok(hash)
    }

    /// Drops TLS and continues on the plain TCP stream (login-only encryption).
    pub(crate) fn downgrade(&mut self) -> Result<()> {
        let Self::Tls(tls) = core::mem::replace(self, Self::Closed) else {
            return Err(Error::Protocol(String::from("TLS is not established")));
        };
        *self = Self::Plain(ironsql_tls::into_plain(*tls)?);
        Ok(())
    }

    pub(crate) fn is_tls(&self) -> bool {
        match self {
            Self::Tls(_) => true,
            Self::Mars(session) => session.is_encrypted(),
            Self::Plain(_) | Self::Closed => false,
        }
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "transport closed")
}

impl AsyncRead for Transport {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Mars(s) => Pin::new(s).poll_read(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Mars(s) => Pin::new(s).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Mars(s) => Pin::new(s).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Mars(s) => Pin::new(s).poll_shutdown(cx),
            Self::Closed => Poll::Ready(Ok(())),
        }
    }
}

/// Sends and receives TDS messages over a [`Transport`].
#[derive(Debug)]
pub(crate) struct PacketIo {
    pub(crate) transport: Transport,
    pub(crate) packet_size: usize,
    packet_id: u8,
    header: [u8; HEADER_SIZE],
    /// Bytes of `header` already read (reads are resumable, so cancel safe).
    header_filled: usize,
    /// Payload bytes left to read in the current packet, once its header is read.
    body_remaining: Option<usize>,
}

impl PacketIo {
    /// Checks, without waiting, that an idle connection is still open. No data is expected on it, so data or the
    /// end of the stream both mean the connection is unusable (the server closed it, or broke the protocol).
    pub(crate) fn poll_idle(&mut self) -> bool {
        if self.header_filled > 0 || self.body_remaining.is_some() {
            return false;
        }
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(&mut self.transport).poll_read(&mut cx, &mut buf).is_pending()
    }

    pub(crate) fn new(stream: TcpStream) -> Self {
        Self::with_transport(Transport::Plain(stream), ironsql_pdu::packet::DEFAULT_PACKET_SIZE)
    }

    pub(crate) fn with_transport(transport: Transport, packet_size: usize) -> Self {
        Self {
            transport,
            packet_size,
            packet_id: 1,
            header: [0; HEADER_SIZE],
            header_filled: 0,
            body_remaining: None,
        }
    }

    /// Sends a whole message, split in packets.
    pub(crate) async fn send(&mut self, ty: PacketType, payload: &[u8], first_status: PacketStatus) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / self.packet_size + 1));
        write_message(
            &mut buf,
            ty,
            payload,
            self.packet_size,
            first_status,
            &mut self.packet_id,
        );
        self.write_packets(buf.as_slice()).await
    }

    /// Writes framed packets one at a time.
    ///
    /// SQL Server decrypts TLS records packet by packet: each TDS packet must be its own TLS record, so packets
    /// are never written together.
    async fn write_packets(&mut self, mut packets: &[u8]) -> Result<()> {
        while !packets.is_empty() {
            let len = packets
                .get(2..4)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
                .filter(|&len| len >= HEADER_SIZE && len <= packets.len())
                .ok_or_else(|| Error::Protocol(String::from("malformed outgoing packet")))?;
            let (packet, rest) = packets.split_at(len);
            self.transport.write_all(packet).await?;
            packets = rest;
        }
        self.transport.flush().await?;
        Ok(())
    }

    /// Sends packets of a message being streamed. All packets but the last must be full, so `payload` must
    /// be a multiple of the packet payload size unless `last` is set.
    pub(crate) async fn send_packets(&mut self, ty: PacketType, payload: &[u8], last: bool) -> Result<()> {
        let chunk_size = self.packet_size - HEADER_SIZE;
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / chunk_size + 1));
        let mut chunks = payload.chunks(chunk_size).peekable();
        if chunks.peek().is_none() && last {
            PacketHeader::new(ty, PacketStatus::END_OF_MESSAGE, 8, self.packet_id).encode(&mut buf);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        while let Some(chunk) = chunks.next() {
            let status = if last && chunks.peek().is_none() {
                PacketStatus::END_OF_MESSAGE
            } else {
                PacketStatus::empty()
            };
            // INVARIANT: chunk.len() + HEADER_SIZE <= packet_size <= 32767.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            PacketHeader::new(ty, status, length, self.packet_id).encode(&mut buf);
            buf.write_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        self.write_packets(buf.as_slice()).await
    }

    /// Reads one packet, appends its payload to `dst` and returns its header.
    ///
    /// Cancel safe: a partially read packet is resumed by the next call, as long as `dst` is kept.
    pub(crate) async fn read_packet(&mut self, dst: &mut Vec<u8>) -> Result<PacketHeader> {
        while self.header_filled < HEADER_SIZE {
            let n = self.transport.read(&mut self.header[self.header_filled..]).await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            self.header_filled += n;
        }
        let header = PacketHeader::decode(&mut ReadCursor::new(&self.header))?;
        let mut remaining = *self.body_remaining.get_or_insert_with(|| header.payload_len());

        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = self.transport.read(&mut chunk[..want]).await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            dst.extend_from_slice(&chunk[..n]);
            remaining -= n;
            self.body_remaining = Some(remaining);
        }

        self.header_filled = 0;
        self.body_remaining = None;
        Ok(header)
    }

    /// Reads one whole message (up to the EOM packet) and returns its payload.
    pub(crate) async fn read_message(&mut self) -> Result<(PacketType, Vec<u8>)> {
        let mut payload = Vec::new();
        loop {
            let header = self.read_packet(&mut payload).await?;
            if header.is_end_of_message() {
                return Ok((header.ty, payload));
            }
        }
    }
}

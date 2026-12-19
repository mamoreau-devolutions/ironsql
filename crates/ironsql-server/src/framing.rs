//! TDS packets on a byte stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::{HEADER_SIZE, PacketHeader, PacketStatus, PacketType, write_message};
use ironsql_tls::server::ServerTlsStream;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;

use crate::Result;

/// Largest request accepted, to bound memory use.
const MAX_MESSAGE_SIZE: usize = 256 * 1024 * 1024;

/// A whole message from the client.
#[derive(Debug)]
pub(crate) struct Incoming {
    pub(crate) ty: PacketType,
    /// Status of the first packet (carries `RESETCONNECTION`).
    pub(crate) status: PacketStatus,
    pub(crate) payload: Vec<u8>,
}

/// Reads one message; `None` when the client closed the connection between messages.
pub(crate) async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Incoming>> {
    let mut payload = Vec::new();
    let mut first: Option<(PacketType, PacketStatus)> = None;
    loop {
        let mut header = [0u8; HEADER_SIZE];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && first.is_none() => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let header = PacketHeader::decode(&mut ReadCursor::new(&header))?;
        let start = payload.len();
        if start + header.payload_len() > MAX_MESSAGE_SIZE {
            return Err(crate::Error::Protocol(String::from("message too large")));
        }
        payload.resize(start + header.payload_len(), 0);
        reader.read_exact(&mut payload[start..]).await?;
        let (ty, status) = *first.get_or_insert((header.ty, header.status));
        if header.is_end_of_message() {
            return Ok(Some(Incoming { ty, status, payload }));
        }
    }
}

/// Frames outgoing messages.
#[derive(Debug)]
pub(crate) struct PacketWriter {
    pub(crate) packet_size: usize,
    packet_id: u8,
}

impl PacketWriter {
    pub(crate) fn new(packet_size: usize) -> Self {
        Self {
            packet_size,
            packet_id: 1,
        }
    }

    /// Payload bytes per packet.
    pub(crate) fn payload_size(&self) -> usize {
        self.packet_size - HEADER_SIZE
    }

    /// Sends a whole message, or the end of one started with [`PacketWriter::send_partial`].
    pub(crate) async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
    ) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / self.payload_size() + 1));
        write_message(
            &mut buf,
            ty,
            payload,
            self.packet_size,
            PacketStatus::empty(),
            &mut self.packet_id,
        );
        writer.write_all(buf.as_slice()).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Sends packets of a message that goes on. All but the last of `payload` are full packets.
    pub(crate) async fn send_partial<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / self.payload_size() + 1));
        for chunk in payload.chunks(self.payload_size()) {
            // INVARIANT: chunk.len() + HEADER_SIZE <= packet_size <= 32767.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            PacketHeader::new(ty, PacketStatus::empty(), length, self.packet_id).encode(&mut buf);
            buf.write_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        writer.write_all(buf.as_slice()).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// The connection's byte stream.
#[derive(Debug)]
pub(crate) enum Conn {
    Plain(TcpStream),
    Tls(Box<ServerTlsStream<TcpStream>>),
    /// Placeholder while TLS is being set up or torn down.
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "connection closed")
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Closed => Poll::Ready(Ok(())),
        }
    }
}

//! A transport adapter that carries the TLS handshake inside TDS PRELOGIN packets.
//!
//! With TDS 7.x, the TLS handshake records are the payload of PRELOGIN (0x12) packets ([MS-TDS] 2.2.6.5,
//! 3.2.5.2). Once the handshake completes, TLS records are sent directly on the transport.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ironsql_pdu::packet::{HEADER_SIZE, PacketStatus, PacketType};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Packet size used for handshake packets (the negotiated packet size is not known yet).
const HANDSHAKE_PACKET_SIZE: usize = 4096;

/// Wraps a transport so that, while `wrapping` is on, writes are framed in PRELOGIN packets and reads are
/// stripped of their TDS packet headers.
#[derive(Debug)]
pub struct PreloginFramed<S> {
    /// `None` once taken back with [`PreloginFramed::take_inner`].
    inner: Option<S>,
    wrapping: bool,
    /// Header bytes of the packet being read.
    header: [u8; HEADER_SIZE],
    header_filled: usize,
    /// Payload bytes left in the packet being read.
    remaining: usize,
    /// Handshake bytes written by TLS, framed as one PRELOGIN message on flush (or before reading).
    unframed: Vec<u8>,
    /// Framed bytes not yet written to the transport.
    pending: Vec<u8>,
    pending_pos: usize,
    packet_id: u8,
}

impl<S> PreloginFramed<S> {
    /// Creates the adapter; `wrapping` is `true` for TDS 7.x and `false` for TDS 8.0 strict mode.
    pub fn new(inner: S, wrapping: bool) -> Self {
        Self {
            inner: Some(inner),
            wrapping,
            header: [0; HEADER_SIZE],
            header_filled: 0,
            remaining: 0,
            unframed: Vec::new(),
            pending: Vec::new(),
            pending_pos: 0,
            packet_id: 1,
        }
    }

    /// Stops framing: from now on bytes go to the transport as is.
    pub fn stop_wrapping(&mut self) {
        self.frame_unframed();
        self.wrapping = false;
    }

    pub fn is_wrapping(&self) -> bool {
        self.wrapping
    }

    pub fn get_ref(&self) -> Option<&S> {
        self.inner.as_ref()
    }

    pub fn get_mut(&mut self) -> Option<&mut S> {
        self.inner.as_mut()
    }

    /// Takes the transport out, leaving the adapter (and any TLS stream on top of it) unusable.
    ///
    /// Used to stop encrypting after the login packet (login-only encryption).
    pub fn take_inner(&mut self) -> Option<S> {
        self.inner.take()
    }

    pub fn into_inner(self) -> Option<S> {
        self.inner
    }

    /// Frames the buffered handshake bytes as one PRELOGIN message.
    fn frame_unframed(&mut self) {
        if self.unframed.is_empty() {
            return;
        }
        let payload = core::mem::take(&mut self.unframed);
        self.frame(&payload);
    }

    fn frame(&mut self, payload: &[u8]) {
        if self.pending_pos == self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        let max_payload = HANDSHAKE_PACKET_SIZE - HEADER_SIZE;
        let mut chunks = payload.chunks(max_payload).peekable();
        while let Some(chunk) = chunks.next() {
            let status = if chunks.peek().is_none() {
                PacketStatus::END_OF_MESSAGE
            } else {
                PacketStatus::empty()
            };
            // INVARIANT: chunk.len() + HEADER_SIZE <= HANDSHAKE_PACKET_SIZE, which fits in a u16.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            self.pending.push(PacketType::PreLogin as u8);
            self.pending.push(status.bits());
            self.pending.extend_from_slice(&length.to_be_bytes());
            self.pending.extend_from_slice(&[0, 0]); // SPID
            self.pending.push(self.packet_id);
            self.pending.push(0); // Window
            self.pending.extend_from_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
    }
}

fn taken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "the transport was taken out of the TLS stream",
    )
}

impl<S: Unpin> PreloginFramed<S> {
    fn inner_pin(&mut self) -> io::Result<Pin<&mut S>> {
        self.inner.as_mut().map(Pin::new).ok_or_else(taken)
    }
}

impl<S: AsyncWrite + Unpin> PreloginFramed<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            let n = ready!(
                self.inner
                    .as_mut()
                    .map(Pin::new)
                    .ok_or_else(taken)?
                    .poll_write(cx, &self.pending[self.pending_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += n;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PreloginFramed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        // Some TLS backends do not flush before reading: make sure our handshake bytes are out.
        this.frame_unframed();
        if this.pending_pos < this.pending.len() {
            ready!(this.poll_drain(cx))?;
        }

        if !this.wrapping && this.remaining == 0 {
            return this.inner_pin()?.poll_read(cx, buf);
        }

        loop {
            if this.remaining > 0 {
                let max = this.remaining.min(buf.remaining());
                let mut limited = ReadBuf::new(buf.initialize_unfilled_to(max));
                ready!(this.inner_pin()?.poll_read(cx, &mut limited))?;
                let n = limited.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(n);
                this.remaining -= n;
                return Poll::Ready(Ok(()));
            }

            // Read the next packet header.
            while this.header_filled < HEADER_SIZE {
                let mut header_buf = ReadBuf::new(&mut this.header[this.header_filled..]);
                ready!(
                    this.inner
                        .as_mut()
                        .map(Pin::new)
                        .ok_or_else(taken)?
                        .poll_read(cx, &mut header_buf)
                )?;
                let n = header_buf.filled().len();
                if n == 0 {
                    return Poll::Ready(if this.header_filled == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_filled += n;
            }
            this.header_filled = 0;

            if this.header[0] != PacketType::PreLogin as u8 && this.header[0] != PacketType::TabularResult as u8 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected packet type 0x{:02X} during TLS handshake", this.header[0]),
                )));
            }
            let length = usize::from(u16::from_be_bytes([this.header[2], this.header[3]]));
            this.remaining = length.checked_sub(HEADER_SIZE).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "TDS packet length shorter than its header")
            })?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreloginFramed<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            ready!(this.poll_drain(cx))?;
        }

        if !this.wrapping {
            return this.inner_pin()?.poll_write(cx, buf);
        }

        // A whole TLS flight must travel in one PRELOGIN message: buffer until flush.
        this.unframed.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.frame_unframed();
        ready!(this.poll_drain(cx))?;
        this.inner_pin()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        this.inner_pin()?.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn frames_writes_and_unframes_reads() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut framed = PreloginFramed::new(client, true);

        framed.write_all(b"hello").await.expect("write");
        framed.flush().await.expect("flush");

        let mut packet = [0u8; 13];
        server.read_exact(&mut packet).await.expect("read packet");
        assert_eq!(&packet[..8], &[0x12, 0x01, 0x00, 0x0D, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(&packet[8..], b"hello");

        // Two packets carrying "abc" and "def".
        server
            .write_all(&[0x12, 0x00, 0x00, 0x0B, 0, 0, 1, 0, b'a', b'b', b'c'])
            .await
            .expect("write");
        server
            .write_all(&[0x12, 0x01, 0x00, 0x0B, 0, 0, 2, 0, b'd', b'e', b'f'])
            .await
            .expect("write");
        let mut out = [0u8; 6];
        framed.read_exact(&mut out).await.expect("read");
        assert_eq!(&out, b"abcdef");

        framed.stop_wrapping();
        framed.write_all(b"raw").await.expect("write");
        let mut raw = [0u8; 3];
        server.read_exact(&mut raw).await.expect("read raw");
        assert_eq!(&raw, b"raw");
    }
}

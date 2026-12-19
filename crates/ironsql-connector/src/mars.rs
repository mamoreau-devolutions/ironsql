//! Session Multiplex Protocol session state ([MC-SMP] 3.1, 3.3), for Multiple Active Result Sets.
//!
//! Sans-I/O: [`SmpSession`] validates received headers, numbers outgoing packets and decides when to send
//! acknowledgements; the driver moves the bytes. With MARS, SMP starts once the login completes: LOGIN7 and
//! its response are exchanged outside SMP.

use ironsql_pdu::smp::{HEADER_SIZE, SmpHeader, SmpKind};

/// Initial window of both directions ([MC-SMP] 3.1.3.1).
const INITIAL_WINDOW: u32 = 4;
/// Acknowledge once this many received packets were consumed without telling the peer.
const ACK_THRESHOLD: u32 = 2;

/// An SMP protocol violation: the connection must be closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpError(pub String);

impl core::fmt::Display for SmpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SMP protocol error: {}", self.0)
    }
}

impl core::error::Error for SmpError {}

fn violation(message: impl Into<String>) -> SmpError {
    SmpError(message.into())
}

/// `a >= b` in the 32-bit sequence space, which wraps.
fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 0x8000_0000
}

/// State of a session ([MC-SMP] 3.1.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpState {
    Established,
    FinSent,
    FinReceived,
    Closed,
}

/// What a received packet means for the higher layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpEvent {
    /// Data follows the header: queue it for the reader.
    Data,
    /// Data received after the session was closed locally: drop it.
    Ignored,
    /// The window was updated.
    Ack,
    /// The peer closed the session: no more data will arrive.
    Fin,
}

/// One SMP session of a client ([MC-SMP] 3.1.1.1).
#[derive(Debug, Clone)]
pub struct SmpSession {
    id: u16,
    state: SmpState,
    /// Sequence number of the last DATA packet sent.
    seq_send: u32,
    /// Highest sequence number the peer accepts.
    high_send: u32,
    /// Sequence number of the last DATA packet received.
    seq_recv: u32,
    /// Highest sequence number this side accepts.
    high_recv: u32,
    /// `WNDW` of the last packet sent.
    last_window_sent: u32,
}

impl SmpSession {
    /// Opens a session: the returned SYN header must be sent first ([MC-SMP] 3.3.2.2).
    pub fn open(id: u16) -> (Self, SmpHeader) {
        let session = Self {
            id,
            state: SmpState::Established,
            seq_send: 0,
            high_send: INITIAL_WINDOW,
            seq_recv: 0,
            high_recv: INITIAL_WINDOW,
            last_window_sent: INITIAL_WINDOW,
        };
        let syn = session.control(SmpKind::Syn);
        (session, syn)
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn state(&self) -> SmpState {
        self.state
    }

    /// `true` when the peer's window allows another DATA packet.
    pub fn can_send(&self) -> bool {
        self.state == SmpState::Established && self.seq_send != self.high_send
    }

    /// Numbers the next DATA packet carrying `len` bytes ([MC-SMP] 3.1.5.2.1).
    pub fn data(&mut self, len: usize) -> Result<SmpHeader, SmpError> {
        if self.state != SmpState::Established {
            return Err(violation(format!("session {} is closed", self.id)));
        }
        if !self.can_send() {
            return Err(violation(format!("the send window of session {} is closed", self.id)));
        }
        let length = u32::try_from(HEADER_SIZE + len).map_err(|_| violation("DATA packet too large"))?;
        self.seq_send = self.seq_send.wrapping_add(1);
        self.last_window_sent = self.high_recv;
        Ok(SmpHeader {
            kind: SmpKind::Data,
            session: self.id,
            length,
            sequence: self.seq_send,
            window: self.high_recv,
        })
    }

    /// Closes the session from this side: send the returned FIN, if any ([MC-SMP] 3.1.4.4).
    pub fn close(&mut self) -> Option<SmpHeader> {
        match self.state {
            SmpState::Established => self.state = SmpState::FinSent,
            SmpState::FinReceived => self.state = SmpState::Closed,
            SmpState::FinSent | SmpState::Closed => return None,
        }
        Some(self.control(SmpKind::Fin))
    }

    /// Processes the header of a received packet ([MC-SMP] 3.1.5.1).
    pub fn receive(&mut self, header: &SmpHeader) -> Result<SmpEvent, SmpError> {
        if header.session != self.id {
            return Err(violation(format!(
                "packet of session {} given to session {}",
                header.session, self.id
            )));
        }
        if header.kind == SmpKind::Syn {
            return Err(violation("SYN received by a client"));
        }
        if self.state == SmpState::Closed {
            return Err(violation(format!("packet received on closed session {}", self.id)));
        }
        if !seq_ge(header.window, self.high_send) {
            return Err(violation(format!(
                "window shrank from {} to {} on session {}",
                self.high_send, header.window, self.id
            )));
        }

        let event = match header.kind {
            SmpKind::Data => {
                if self.state == SmpState::FinReceived {
                    return Err(violation(format!("DATA after FIN on session {}", self.id)));
                }
                let expected = self.seq_recv.wrapping_add(1);
                if header.sequence != expected {
                    return Err(violation(format!(
                        "DATA {} instead of {expected} on session {}",
                        header.sequence, self.id
                    )));
                }
                if !seq_ge(self.high_recv, header.sequence) {
                    return Err(violation(format!("DATA beyond the window on session {}", self.id)));
                }
                self.seq_recv = header.sequence;
                if self.state == SmpState::FinSent {
                    // Accounted for, but nobody reads it any more.
                    self.consumed();
                    SmpEvent::Ignored
                } else {
                    SmpEvent::Data
                }
            }
            SmpKind::Ack => {
                if self.state == SmpState::FinReceived {
                    return Err(violation(format!("ACK after FIN on session {}", self.id)));
                }
                SmpEvent::Ack
            }
            SmpKind::Fin => {
                self.state = match self.state {
                    SmpState::Established => SmpState::FinReceived,
                    SmpState::FinSent => SmpState::Closed,
                    SmpState::FinReceived | SmpState::Closed => {
                        return Err(violation(format!("second FIN on session {}", self.id)));
                    }
                };
                SmpEvent::Fin
            }
            SmpKind::Syn => unreachable!("rejected above"),
        };
        self.high_send = header.window;
        Ok(event)
    }

    /// The higher layer consumed one received DATA packet: the window moves, and the returned ACK should be
    /// sent when the peer has not been told in a while ([MC-SMP] 3.1.5.2.2, 3.1.5.2.3).
    pub fn consumed(&mut self) -> Option<SmpHeader> {
        self.high_recv = self.high_recv.wrapping_add(1);
        let pending = self.high_recv.wrapping_sub(self.last_window_sent);
        if self.state == SmpState::Established && pending > ACK_THRESHOLD {
            self.last_window_sent = self.high_recv;
            Some(self.control(SmpKind::Ack))
        } else {
            None
        }
    }

    fn control(&self, kind: SmpKind) -> SmpHeader {
        SmpHeader {
            kind,
            session: self.id,
            length: HEADER_SIZE as u32,
            // SYN: 0; ACK and FIN: the last DATA sequence number sent, which the peer checks.
            sequence: self.seq_send,
            window: self.high_recv,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: SmpKind, sequence: u32, window: u32) -> SmpHeader {
        SmpHeader {
            kind,
            session: 1,
            length: if kind == SmpKind::Data { 20 } else { 16 },
            sequence,
            window,
        }
    }

    #[test]
    fn send_window() {
        let (mut session, syn) = SmpSession::open(1);
        assert_eq!((syn.kind, syn.sequence, syn.window), (SmpKind::Syn, 0, 4));
        for expected in 1..=4 {
            assert_eq!(session.data(10).unwrap().sequence, expected);
        }
        assert!(!session.can_send());
        assert!(session.data(10).is_err());

        // The server acknowledges: two more packets may be sent.
        assert_eq!(session.receive(&header(SmpKind::Ack, 0, 6)), Ok(SmpEvent::Ack));
        assert!(session.can_send());
        assert_eq!(session.data(10).unwrap().sequence, 5);
    }

    #[test]
    fn receive_window_and_acks() {
        let (mut session, _) = SmpSession::open(1);
        for sequence in 1..=4 {
            assert_eq!(session.receive(&header(SmpKind::Data, sequence, 4)), Ok(SmpEvent::Data));
        }
        // Beyond the window.
        assert!(session.clone().receive(&header(SmpKind::Data, 5, 4)).is_err());

        assert_eq!(session.consumed(), None);
        assert_eq!(session.consumed(), None);
        let ack = session.consumed().unwrap();
        assert_eq!((ack.kind, ack.window), (SmpKind::Ack, 7));
        assert_eq!(session.receive(&header(SmpKind::Data, 5, 4)), Ok(SmpEvent::Data));
    }

    #[test]
    fn rejects_out_of_order_and_shrinking_windows() {
        let (session, _) = SmpSession::open(1);
        assert!(session.clone().receive(&header(SmpKind::Data, 2, 4)).is_err());
        assert!(session.clone().receive(&header(SmpKind::Ack, 0, 3)).is_err());
        assert!(session.clone().receive(&header(SmpKind::Syn, 0, 4)).is_err());
        let mut other = header(SmpKind::Ack, 0, 4);
        other.session = 2;
        assert!(
            {
                let mut session = session;
                session.receive(&other)
            }
            .is_err()
        );
    }

    #[test]
    fn close_handshake() {
        // Local close first.
        let (mut session, _) = SmpSession::open(1);
        assert_eq!(session.close().map(|h| h.kind), Some(SmpKind::Fin));
        assert_eq!(session.close(), None);
        assert_eq!(session.receive(&header(SmpKind::Data, 1, 4)), Ok(SmpEvent::Ignored));
        assert_eq!(session.receive(&header(SmpKind::Fin, 1, 5)), Ok(SmpEvent::Fin));
        assert_eq!(session.state(), SmpState::Closed);

        // Peer close first.
        let (mut session, _) = SmpSession::open(1);
        assert_eq!(session.receive(&header(SmpKind::Fin, 0, 4)), Ok(SmpEvent::Fin));
        assert!(session.clone().receive(&header(SmpKind::Data, 1, 4)).is_err());
        assert!(session.close().is_some());
        assert_eq!(session.state(), SmpState::Closed);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let (mut session, _) = SmpSession::open(1);
        session.seq_send = u32::MAX - 1;
        session.high_send = 1;
        assert_eq!(session.data(1).unwrap().sequence, u32::MAX);
        assert_eq!(session.data(1).unwrap().sequence, 0);
        assert_eq!(session.data(1).unwrap().sequence, 1);
        assert!(!session.can_send());
    }
}

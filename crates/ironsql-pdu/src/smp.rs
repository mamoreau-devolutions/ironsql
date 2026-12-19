//! Session Multiplex Protocol packets ([MC-SMP] 2.2), used by Multiple Active Result Sets.

use ironsql_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

/// Size of the SMP header, in bytes.
pub const HEADER_SIZE: usize = 16;
/// `SMID`: identifies an SMP packet.
pub const SMID: u8 = 0x53;

/// Packet type, from the `FLAGS` field ([MC-SMP] 2.2.1.1). Flags are never combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SmpKind {
    /// Opens a session.
    Syn = 0x01,
    /// Updates the peer's send window.
    Ack = 0x02,
    /// The sender will no longer use the session.
    Fin = 0x04,
    /// Carries data.
    Data = 0x08,
}

impl SmpKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0x01 => Self::Syn,
            0x02 => Self::Ack,
            0x04 => Self::Fin,
            0x08 => Self::Data,
            _ => return None,
        })
    }
}

/// The SMP header ([MC-SMP] 2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmpHeader {
    pub kind: SmpKind,
    /// `SID`: session identifier.
    pub session: u16,
    /// `LENGTH`: packet length, header included.
    pub length: u32,
    /// `SEQNUM`: sequence number of the last DATA packet sent in the session.
    pub sequence: u32,
    /// `WNDW`: highest sequence number the sender accepts to receive.
    pub window: u32,
}

impl SmpHeader {
    const NAME: &'static str = "SMP header";

    /// Length of the data that follows the header.
    pub fn data_len(&self) -> usize {
        usize::try_from(self.length)
            .unwrap_or(usize::MAX)
            .saturating_sub(HEADER_SIZE)
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        ironsql_core::ensure_size!(ctx: Self::NAME, in: src, size: HEADER_SIZE);
        let smid = src.read_u8()?;
        if smid != SMID {
            return Err(DecodeError::invalid_field(Self::NAME, "SMID", format!("{smid:#04x}")));
        }
        let flags = src.read_u8()?;
        let kind = SmpKind::from_u8(flags)
            .ok_or_else(|| DecodeError::invalid_field(Self::NAME, "FLAGS", format!("{flags:#04x}")))?;
        let session = src.read_u16()?;
        let length = src.read_u32()?;
        let sequence = src.read_u32()?;
        let window = src.read_u32()?;

        let header_size = HEADER_SIZE as u32;
        let valid_length = match kind {
            SmpKind::Data => length >= header_size,
            SmpKind::Syn | SmpKind::Ack | SmpKind::Fin => length == header_size,
        };
        if !valid_length {
            return Err(DecodeError::invalid_field(
                Self::NAME,
                "LENGTH",
                format!("{length} for a {kind:?} packet"),
            ));
        }
        Ok(Self {
            kind,
            session,
            length,
            sequence,
            window,
        })
    }

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u8(SMID);
        dst.write_u8(self.kind as u8);
        dst.write_u16(self.session);
        dst.write_u32(self.length);
        dst.write_u32(self.sequence);
        dst.write_u32(self.window);
    }

    /// Encodes the header followed by `data`; `length` is set from the data.
    pub fn encode_with_data(mut self, dst: &mut WriteBuf, data: &[u8]) {
        self.length = u32::try_from(HEADER_SIZE + data.len()).unwrap_or(u32::MAX);
        self.encode(dst);
        dst.write_slice(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_packet() {
        // A DATA packet as sent by SQL Server: session 1, SEQNUM 1, WNDW 5, 47 data bytes.
        let bytes = [
            0x53, 0x08, 0x01, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
        ];
        let header = SmpHeader::decode(&mut ReadCursor::new(&bytes)).unwrap();
        assert_eq!(
            header,
            SmpHeader {
                kind: SmpKind::Data,
                session: 1,
                length: 63,
                sequence: 1,
                window: 5,
            }
        );
        assert_eq!(header.data_len(), 47);

        let mut buf = WriteBuf::new();
        header.encode(&mut buf);
        assert_eq!(buf.as_slice(), &bytes);
    }

    #[test]
    fn rejects_bad_headers() {
        let decode = |bytes: &[u8]| SmpHeader::decode(&mut ReadCursor::new(bytes));
        // Combined flags (ACK + FIN).
        assert!(decode(&[0x53, 0x06, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]).is_err());
        // A SYN with data.
        assert!(decode(&[0x53, 0x01, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]).is_err());
        // Not SMP.
        assert!(decode(&[0x04, 0x01, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]).is_err());
        // Truncated.
        assert!(decode(&[0x53, 0x08, 0, 0]).is_err_and(|e| e.is_incomplete()));
    }
}

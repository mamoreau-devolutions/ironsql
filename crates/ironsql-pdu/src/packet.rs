//! TDS packet framing ([MS-TDS] 2.2.3).

use bitflags::bitflags;
use ironsql_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

/// Size of the packet header, in bytes.
pub const HEADER_SIZE: usize = 8;
/// Smallest negotiable packet size.
pub const MIN_PACKET_SIZE: usize = 512;
/// Largest negotiable packet size.
pub const MAX_PACKET_SIZE: usize = 32_767;
/// Packet size used until the server acknowledges a different one.
pub const DEFAULT_PACKET_SIZE: usize = 4_096;

/// Packet header `Type` field ([MS-TDS] 2.2.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    SqlBatch = 1,
    PreTds7Login = 2,
    Rpc = 3,
    TabularResult = 4,
    Attention = 6,
    BulkLoad = 7,
    FedAuthToken = 8,
    TransactionManager = 14,
    Login7 = 16,
    Sspi = 17,
    PreLogin = 18,
}

impl PacketType {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::SqlBatch,
            2 => Self::PreTds7Login,
            3 => Self::Rpc,
            4 => Self::TabularResult,
            6 => Self::Attention,
            7 => Self::BulkLoad,
            8 => Self::FedAuthToken,
            14 => Self::TransactionManager,
            16 => Self::Login7,
            17 => Self::Sspi,
            18 => Self::PreLogin,
            _ => return None,
        })
    }
}

bitflags! {
    /// Packet header `Status` field ([MS-TDS] 2.2.3.1.2).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct PacketStatus: u8 {
        /// Last packet of the message.
        const END_OF_MESSAGE = 0x01;
        /// The server ignores this message (requires `END_OF_MESSAGE`).
        const IGNORE = 0x02;
        /// Reset the connection state before processing the message.
        const RESET_CONNECTION = 0x08;
        /// Reset the connection state but keep the transaction state.
        const RESET_CONNECTION_SKIP_TRAN = 0x10;
    }
}

/// The 8-byte TDS packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub ty: PacketType,
    pub status: PacketStatus,
    /// Total packet length, header included.
    pub length: u16,
    pub spid: u16,
    pub packet_id: u8,
    pub window: u8,
}

impl PacketHeader {
    const NAME: &'static str = "PacketHeader";

    pub fn new(ty: PacketType, status: PacketStatus, length: u16, packet_id: u8) -> Self {
        Self {
            ty,
            status,
            length,
            spid: 0,
            packet_id,
            window: 0,
        }
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let ty = src.read_u8()?;
        let ty = PacketType::from_u8(ty)
            .ok_or_else(|| DecodeError::invalid_field(Self::NAME, "Type", format!("unknown packet type {ty}")))?;
        let status = PacketStatus::from_bits_retain(src.read_u8()?);
        let length = src.read_u16_be()?;
        if usize::from(length) < HEADER_SIZE {
            return Err(DecodeError::invalid_field(
                Self::NAME,
                "Length",
                format!("{length} is smaller than the header"),
            ));
        }
        let spid = src.read_u16_be()?;
        let packet_id = src.read_u8()?;
        let window = src.read_u8()?;
        Ok(Self {
            ty,
            status,
            length,
            spid,
            packet_id,
            window,
        })
    }

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u8(self.ty as u8);
        dst.write_u8(self.status.bits());
        dst.write_u16_be(self.length);
        dst.write_u16_be(self.spid);
        dst.write_u8(self.packet_id);
        dst.write_u8(self.window);
    }

    /// Length of the packet data following the header.
    pub fn payload_len(&self) -> usize {
        usize::from(self.length) - HEADER_SIZE
    }

    pub fn is_end_of_message(&self) -> bool {
        self.status.contains(PacketStatus::END_OF_MESSAGE)
    }
}

/// Splits a message into packets of at most `packet_size` bytes each and appends them to `dst`.
///
/// `first_status` holds extra status bits (such as [`PacketStatus::RESET_CONNECTION`]) that are set on the
/// first packet only. `packet_id` is incremented for every packet written, modulo 256.
pub fn write_message(
    dst: &mut WriteBuf,
    ty: PacketType,
    payload: &[u8],
    packet_size: usize,
    first_status: PacketStatus,
    packet_id: &mut u8,
) {
    let packet_size = packet_size.clamp(MIN_PACKET_SIZE, MAX_PACKET_SIZE);
    let chunk_size = packet_size - HEADER_SIZE;
    let mut chunks = payload.chunks(chunk_size).peekable();
    let mut first = true;

    // A message always contains at least one packet, even with an empty payload (e.g. ATTENTION).
    if chunks.peek().is_none() {
        let status = PacketStatus::END_OF_MESSAGE | first_status;
        PacketHeader::new(ty, status, 8, *packet_id).encode(dst);
        *packet_id = packet_id.wrapping_add(1);
        return;
    }

    while let Some(chunk) = chunks.next() {
        let mut status = if first { first_status } else { PacketStatus::empty() };
        if chunks.peek().is_none() {
            status |= PacketStatus::END_OF_MESSAGE;
        }
        first = false;
        // INVARIANT: chunk.len() <= MAX_PACKET_SIZE - HEADER_SIZE, so the length fits in a u16.
        let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
        PacketHeader::new(ty, status, length, *packet_id).encode(dst);
        dst.write_slice(chunk);
        *packet_id = packet_id.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_into_packets() {
        let payload = vec![0xAB; 1000];
        let mut dst = WriteBuf::new();
        let mut id = 1;
        write_message(
            &mut dst,
            PacketType::SqlBatch,
            &payload,
            512,
            PacketStatus::RESET_CONNECTION,
            &mut id,
        );
        let bytes = dst.into_inner();
        // 504 + 496 bytes of payload.
        assert_eq!(bytes.len(), 1000 + 16);
        let mut cursor = ReadCursor::new(&bytes);
        let h1 = PacketHeader::decode(&mut cursor).unwrap();
        assert_eq!(h1.length, 512);
        assert_eq!(h1.status, PacketStatus::RESET_CONNECTION);
        cursor.advance(h1.payload_len()).unwrap();
        let h2 = PacketHeader::decode(&mut cursor).unwrap();
        assert_eq!(h2.status, PacketStatus::END_OF_MESSAGE);
        assert_eq!(h2.packet_id, 2);
        assert_eq!(h2.payload_len(), 496);
        assert_eq!(id, 3);
    }

    #[test]
    fn empty_message() {
        let mut dst = WriteBuf::new();
        let mut id = 0;
        write_message(
            &mut dst,
            PacketType::Attention,
            &[],
            4096,
            PacketStatus::empty(),
            &mut id,
        );
        assert_eq!(dst.into_inner(), [6, 1, 0, 8, 0, 0, 0, 0]);
    }
}

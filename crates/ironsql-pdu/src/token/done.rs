//! DONE, DONEPROC and DONEINPROC ([MS-TDS] 2.2.7.6 to 2.2.7.8).

use bitflags::bitflags;
use ironsql_core::{DecodeResult, ReadCursor, WriteBuf};

bitflags! {
    /// DONE `Status` bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DoneStatus: u16 {
        /// More results follow.
        const MORE = 0x0001;
        /// The statement failed.
        const ERROR = 0x0002;
        /// A transaction is in progress.
        const IN_XACT = 0x0004;
        /// `row_count` is valid.
        const COUNT = 0x0010;
        /// Acknowledges an ATTENTION.
        const ATTN = 0x0020;
        /// A severe error occurred: the results of the request are discarded.
        const SRVERROR = 0x0100;
    }
}

/// The body of DONE, DONEPROC and DONEINPROC tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Done {
    pub status: DoneStatus,
    pub cur_cmd: u16,
    pub row_count: u64,
}

impl Done {
    pub(crate) fn decode(src: &mut ReadCursor<'_>, wide: bool) -> DecodeResult<Self> {
        let status = DoneStatus::from_bits_retain(src.read_u16()?);
        let cur_cmd = src.read_u16()?;
        let row_count = if wide {
            src.read_u64()?
        } else {
            u64::from(src.read_u32()?)
        };
        Ok(Self {
            status,
            cur_cmd,
            row_count,
        })
    }

    /// Encodes a DONE token (used by bulk load, which ends with a DONE).
    pub fn encode(&self, dst: &mut WriteBuf) {
        self.encode_as(dst, super::token_type::DONE);
    }

    /// Writes the token as DONE, DONEPROC or DONEINPROC.
    pub fn encode_as(&self, dst: &mut WriteBuf, token_type: u8) {
        dst.write_u8(token_type);
        dst.write_u16(self.status.bits());
        dst.write_u16(self.cur_cmd);
        dst.write_u64(self.row_count);
    }

    /// `true` when no more results follow in the response.
    pub fn is_final(&self) -> bool {
        !self.status.contains(DoneStatus::MORE)
    }

    pub fn has_error(&self) -> bool {
        self.status.intersects(DoneStatus::ERROR | DoneStatus::SRVERROR)
    }

    /// The affected row count, when valid.
    pub fn rows_affected(&self) -> Option<u64> {
        self.status.contains(DoneStatus::COUNT).then_some(self.row_count)
    }
}

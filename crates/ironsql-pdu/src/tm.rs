//! Transaction manager requests ([MS-TDS] 2.2.6.9).

use ironsql_core::{Encode, EncodeResult, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::{utf16_bytes, write_b_varbyte, write_us_varbyte};

/// Transaction isolation levels (`ISOLATION_LEVEL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IsolationLevel {
    /// Keep the current isolation level.
    #[default]
    Unchanged,
    ReadUncommitted,
    ReadCommitted,
    RepeatableRead,
    Serializable,
    Snapshot,
}

impl IsolationLevel {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Unchanged => 0,
            Self::ReadUncommitted => 1,
            Self::ReadCommitted => 2,
            Self::RepeatableRead => 3,
            Self::Serializable => 4,
            Self::Snapshot => 5,
        }
    }
}

/// A transaction to start right after a commit or rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginAfter {
    pub isolation_level: IsolationLevel,
    pub name: String,
}

/// The transaction manager request payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmRequest {
    GetDtcAddress,
    PropagateXact(Vec<u8>),
    BeginXact {
        isolation_level: IsolationLevel,
        name: String,
    },
    PromoteXact,
    CommitXact {
        name: String,
        begin_after: Option<BeginAfter>,
    },
    RollbackXact {
        name: String,
        begin_after: Option<BeginAfter>,
    },
    SaveXact {
        name: String,
    },
}

impl TmRequest {
    fn request_type(&self) -> u16 {
        match self {
            Self::GetDtcAddress => 0,
            Self::PropagateXact(_) => 1,
            Self::BeginXact { .. } => 5,
            Self::PromoteXact => 6,
            Self::CommitXact { .. } => 7,
            Self::RollbackXact { .. } => 8,
            Self::SaveXact { .. } => 9,
        }
    }
}

/// A TransMgrReq message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionManagerRequest {
    pub headers: AllHeaders,
    pub request: TmRequest,
}

const NAME: &str = "TransMgrReq";

fn write_name(dst: &mut WriteBuf, name: &str) -> EncodeResult<()> {
    write_b_varbyte(dst, &utf16_bytes(name), NAME)
}

fn write_end(dst: &mut WriteBuf, name: &str, begin_after: Option<&BeginAfter>) -> EncodeResult<()> {
    write_name(dst, name)?;
    match begin_after {
        Some(begin) => {
            dst.write_u8(0x01);
            dst.write_u8(begin.isolation_level.to_u8());
            write_name(dst, &begin.name)?;
        }
        None => dst.write_u8(0x00),
    }
    Ok(())
}

impl Encode for TransactionManagerRequest {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.headers.encode(dst)?;
        dst.write_u16(self.request.request_type());
        match &self.request {
            TmRequest::GetDtcAddress => dst.write_u16(0),
            TmRequest::PropagateXact(data) => write_us_varbyte(dst, data, NAME)?,
            TmRequest::BeginXact { isolation_level, name } => {
                dst.write_u8(isolation_level.to_u8());
                write_name(dst, name)?;
            }
            TmRequest::PromoteXact => {}
            TmRequest::CommitXact { name, begin_after } | TmRequest::RollbackXact { name, begin_after } => {
                write_end(dst, name, begin_after.as_ref())?;
            }
            TmRequest::SaveXact { name } => write_name(dst, name)?,
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        NAME
    }
}

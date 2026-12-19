//! Transaction manager requests ([MS-TDS] 2.2.6.9).

use ironsql_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::{decode_utf16, read_b_varbyte, read_us_varbyte, utf16_bytes, write_b_varbyte, write_us_varbyte};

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
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Unchanged,
            1 => Self::ReadUncommitted,
            2 => Self::ReadCommitted,
            3 => Self::RepeatableRead,
            4 => Self::Serializable,
            5 => Self::Snapshot,
            _ => return None,
        })
    }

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

fn read_name(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    decode_utf16(read_b_varbyte(src)?)
}

fn read_isolation(src: &mut ReadCursor<'_>) -> DecodeResult<IsolationLevel> {
    let value = src.read_u8()?;
    IsolationLevel::from_u8(value)
        .ok_or_else(|| DecodeError::invalid_field(NAME, "IsoLevel", format!("unknown isolation level {value}")))
}

fn read_end(src: &mut ReadCursor<'_>) -> DecodeResult<(String, Option<BeginAfter>)> {
    let name = read_name(src)?;
    let begin_after = if src.read_u8()? & 0x01 != 0 {
        Some(BeginAfter {
            isolation_level: read_isolation(src)?,
            name: read_name(src)?,
        })
    } else {
        None
    };
    Ok((name, begin_after))
}

impl<'de> Decode<'de> for TransactionManagerRequest {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let headers = AllHeaders::decode(src)?;
        let request = match src.read_u16()? {
            0 => {
                let _ = read_us_varbyte(src)?;
                TmRequest::GetDtcAddress
            }
            1 => TmRequest::PropagateXact(read_us_varbyte(src)?.to_vec()),
            5 => TmRequest::BeginXact {
                isolation_level: read_isolation(src)?,
                name: read_name(src)?,
            },
            6 => TmRequest::PromoteXact,
            7 => {
                let (name, begin_after) = read_end(src)?;
                TmRequest::CommitXact { name, begin_after }
            }
            8 => {
                let (name, begin_after) = read_end(src)?;
                TmRequest::RollbackXact { name, begin_after }
            }
            9 => TmRequest::SaveXact { name: read_name(src)? },
            other => {
                return Err(DecodeError::invalid_field(
                    NAME,
                    "RequestType",
                    format!("unknown request {other}"),
                ));
            }
        };
        Ok(Self { headers, request })
    }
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

#[cfg(test)]
mod tests {
    use ironsql_core::{decode_exact, encode_vec};

    use super::*;

    #[test]
    fn round_trip() {
        for request in [
            TmRequest::BeginXact {
                isolation_level: IsolationLevel::Serializable,
                name: "t1".to_owned(),
            },
            TmRequest::CommitXact {
                name: String::new(),
                begin_after: Some(BeginAfter {
                    isolation_level: IsolationLevel::Snapshot,
                    name: "next".to_owned(),
                }),
            },
            TmRequest::RollbackXact {
                name: "sp".to_owned(),
                begin_after: None,
            },
            TmRequest::SaveXact { name: "sp".to_owned() },
            TmRequest::PromoteXact,
        ] {
            let message = TransactionManagerRequest {
                headers: AllHeaders::with_transaction(42),
                request,
            };
            let bytes = encode_vec(&message).unwrap();
            assert_eq!(decode_exact::<TransactionManagerRequest>(&bytes).unwrap(), message);
        }
    }
}

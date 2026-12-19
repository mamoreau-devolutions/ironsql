//! ENVCHANGE ([MS-TDS] 2.2.7.9).

use ironsql_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{
    read_b_varbyte, read_b_varchar, read_l_varbyte, read_us_varchar, write_b_varbyte, write_b_varchar, write_l_varbyte,
    write_us_varchar,
};
use crate::token::login::patch_len_u16;
use crate::token::token_type;
use crate::types::Collation;

/// Routing target sent by the server in a login response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingInfo {
    pub host: String,
    pub port: u16,
    /// Present for Enhanced Routing (type 21).
    pub database: Option<String>,
}

/// An environment change notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvChange {
    Database {
        old: String,
        new: String,
    },
    Language {
        old: String,
        new: String,
    },
    CharacterSet {
        old: String,
        new: String,
    },
    PacketSize {
        old: u32,
        new: u32,
    },
    UnicodeSortLocale(String),
    UnicodeSortFlags(String),
    SqlCollation {
        old: Option<Collation>,
        new: Option<Collation>,
    },
    BeginTransaction(u64),
    CommitTransaction(u64),
    RollbackTransaction(u64),
    EnlistDtcTransaction(u64),
    DefectTransaction(u64),
    DatabaseMirroringPartner(String),
    PromoteTransaction(Vec<u8>),
    TransactionManagerAddress(Vec<u8>),
    TransactionEnded(u64),
    ResetConnectionAck,
    UserInstance(String),
    Routing(RoutingInfo),
    Unknown {
        ty: u8,
        data: Vec<u8>,
    },
}

fn descriptor(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(buf)
}

fn collation(bytes: &[u8]) -> Option<Collation> {
    <[u8; 5]>::try_from(bytes).ok().map(Collation::from_bytes)
}

fn decode_routing(src: &mut ReadCursor<'_>, enhanced: bool) -> DecodeResult<RoutingInfo> {
    let len = usize::from(src.read_u16()?);
    let mut value = src.split(len)?;
    let _protocol = value.read_u8()?;
    let port = value.read_u16()?;
    let host = read_us_varchar(&mut value)?;
    let database = if enhanced {
        Some(read_us_varchar(&mut value)?)
    } else {
        None
    };
    Ok(RoutingInfo { host, port, database })
}

const NAME: &str = "ENVCHANGE";

impl EnvChange {
    /// Writes the ENVCHANGE token.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(token_type::ENVCHANGE);
        let start = dst.len();
        dst.write_u16(0);
        let strings = |dst: &mut WriteBuf, ty: u8, old: &str, new: &str| -> EncodeResult<()> {
            dst.write_u8(ty);
            write_b_varchar(dst, new, NAME)?;
            write_b_varchar(dst, old, NAME)
        };
        let bytes = |dst: &mut WriteBuf, ty: u8, old: &[u8], new: &[u8]| -> EncodeResult<()> {
            dst.write_u8(ty);
            write_b_varbyte(dst, new, NAME)?;
            write_b_varbyte(dst, old, NAME)
        };
        match self {
            Self::Database { old, new } => strings(dst, 1, old, new)?,
            Self::Language { old, new } => strings(dst, 2, old, new)?,
            Self::CharacterSet { old, new } => strings(dst, 3, old, new)?,
            Self::PacketSize { old, new } => strings(dst, 4, &old.to_string(), &new.to_string())?,
            Self::UnicodeSortLocale(value) => strings(dst, 5, "", value)?,
            Self::UnicodeSortFlags(value) => strings(dst, 6, "", value)?,
            Self::SqlCollation { old, new } => bytes(
                dst,
                7,
                &old.map(Collation::to_bytes).unwrap_or_default()[..usize::from(old.is_some()) * 5],
                &new.map(Collation::to_bytes).unwrap_or_default()[..usize::from(new.is_some()) * 5],
            )?,
            Self::BeginTransaction(new) => bytes(dst, 8, &[], &new.to_le_bytes())?,
            Self::CommitTransaction(old) => bytes(dst, 9, &old.to_le_bytes(), &[])?,
            Self::RollbackTransaction(old) => bytes(dst, 10, &old.to_le_bytes(), &[])?,
            Self::EnlistDtcTransaction(old) => bytes(dst, 11, &old.to_le_bytes(), &[])?,
            Self::DefectTransaction(new) => bytes(dst, 12, &[], &new.to_le_bytes())?,
            Self::DatabaseMirroringPartner(partner) => strings(dst, 13, "", partner)?,
            Self::PromoteTransaction(token) => {
                // LENGTH covers only the type; the L_VARBYTE value and an empty old value follow.
                dst.patch_u16(start, 1);
                dst.write_u8(15);
                write_l_varbyte(dst, token, NAME)?;
                dst.write_u8(0);
                return Ok(());
            }
            Self::TransactionManagerAddress(address) => bytes(dst, 16, &[], address)?,
            Self::TransactionEnded(old) => bytes(dst, 17, &old.to_le_bytes(), &[])?,
            Self::ResetConnectionAck => bytes(dst, 18, &[], &[])?,
            Self::UserInstance(name) => strings(dst, 19, "", name)?,
            Self::Routing(routing) => {
                dst.write_u8(if routing.database.is_some() { 21 } else { 20 });
                let value_start = dst.len();
                dst.write_u16(0);
                dst.write_u8(0); // Protocol: TCP
                dst.write_u16(routing.port);
                write_us_varchar(dst, &routing.host, NAME)?;
                if let Some(database) = &routing.database {
                    write_us_varchar(dst, database, NAME)?;
                }
                patch_len_u16(dst, value_start, NAME)?;
                dst.write_u16(0); // OldValue
            }
            Self::Unknown { ty, data } => {
                dst.write_u8(*ty);
                dst.write_slice(data);
            }
        }
        patch_len_u16(dst, start, NAME)
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let len = usize::from(src.read_u16()?);
        let ty = src.peek_u8()?;

        if ty == 15 {
            // Promote Transaction: LENGTH covers only the type; the L_VARBYTE payload and empty old value follow.
            src.advance(1)?;
            let dtc_token = read_l_varbyte(src)?.to_vec();
            if len > 1 {
                src.advance(len - 1)?;
            } else {
                // Old value (%x00).
                let _ = src.read_u8()?;
            }
            return Ok(Self::PromoteTransaction(dtc_token));
        }

        let mut body = src.split(len)?;
        let ty = body.read_u8()?;
        let strings = |body: &mut ReadCursor<'_>| -> DecodeResult<(String, String)> {
            let new = read_b_varchar(body)?;
            let old = read_b_varchar(body)?;
            Ok((old, new))
        };

        Ok(match ty {
            1 => {
                let (old, new) = strings(&mut body)?;
                Self::Database { old, new }
            }
            2 => {
                let (old, new) = strings(&mut body)?;
                Self::Language { old, new }
            }
            3 => {
                let (old, new) = strings(&mut body)?;
                Self::CharacterSet { old, new }
            }
            4 => {
                let (old, new) = strings(&mut body)?;
                Self::PacketSize {
                    old: old.trim().parse().unwrap_or(0),
                    new: new.trim().parse().unwrap_or(0),
                }
            }
            5 => Self::UnicodeSortLocale(read_b_varchar(&mut body)?),
            6 => Self::UnicodeSortFlags(read_b_varchar(&mut body)?),
            7 => {
                let new = read_b_varbyte(&mut body)?;
                let old = read_b_varbyte(&mut body)?;
                Self::SqlCollation {
                    old: collation(old),
                    new: collation(new),
                }
            }
            8 => Self::BeginTransaction(descriptor(read_b_varbyte(&mut body)?)),
            9 | 10 | 11 | 17 => {
                let _new = read_b_varbyte(&mut body)?;
                let old = descriptor(read_b_varbyte(&mut body)?);
                match ty {
                    9 => Self::CommitTransaction(old),
                    10 => Self::RollbackTransaction(old),
                    11 => Self::EnlistDtcTransaction(old),
                    _ => Self::TransactionEnded(old),
                }
            }
            12 => Self::DefectTransaction(descriptor(read_b_varbyte(&mut body)?)),
            13 => Self::DatabaseMirroringPartner(read_b_varchar(&mut body)?),
            16 => Self::TransactionManagerAddress(read_b_varbyte(&mut body)?.to_vec()),
            18 => Self::ResetConnectionAck,
            19 => Self::UserInstance(read_b_varchar(&mut body)?),
            20 => Self::Routing(decode_routing(&mut body, false)?),
            21 => Self::Routing(decode_routing(&mut body, true)?),
            _ => Self::Unknown {
                ty,
                data: body.remaining().to_vec(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::string::utf16_bytes;

    #[test]
    fn database_change() {
        // [MS-TDS] 4.4: ENVCHANGE database "master" <- "master".
        let mut bytes = vec![0u8; 2];
        bytes.push(1);
        for s in ["master", "tempdb"] {
            bytes.push(u8::try_from(s.len()).unwrap());
            bytes.extend_from_slice(&utf16_bytes(s));
        }
        let len = u16::try_from(bytes.len() - 2).unwrap();
        bytes[..2].copy_from_slice(&len.to_le_bytes());
        let env = EnvChange::decode(&mut ReadCursor::new(&bytes)).unwrap();
        assert_eq!(
            env,
            EnvChange::Database {
                old: "tempdb".to_owned(),
                new: "master".to_owned()
            }
        );
    }

    #[test]
    fn routing() {
        let mut value = vec![0u8];
        value.extend_from_slice(&1433u16.to_le_bytes());
        value.extend_from_slice(&3u16.to_le_bytes());
        value.extend_from_slice(&utf16_bytes("abc"));
        let mut body = vec![20u8];
        body.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&value);
        body.extend_from_slice(&[0, 0]);
        let mut bytes = u16::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        bytes.extend_from_slice(&body);
        let env = EnvChange::decode(&mut ReadCursor::new(&bytes)).unwrap();
        assert_eq!(
            env,
            EnvChange::Routing(RoutingInfo {
                host: "abc".to_owned(),
                port: 1433,
                database: None
            })
        );
    }
}

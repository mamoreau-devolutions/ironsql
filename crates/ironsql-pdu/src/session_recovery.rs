//! Data of the SESSIONRECOVERY feature extension ([MS-TDS] 2.2.6.4): what a client sends in LOGIN7 to recover
//! the session of a dead connection.

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, write_b_varchar};
use crate::token::{SessionStateEntry, decode_state_set, encode_state_set};
use crate::types::Collation;

const NAME: &str = "SessionRecoveryData";

/// One `SessionRecoveryData` set. `None` (or an empty set of states) leaves a value as it is in the initial set,
/// which is how the second set marks what did not change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRecoveryData {
    pub database: Option<String>,
    pub collation: Option<Collation>,
    pub language: Option<String>,
    pub states: Vec<SessionStateEntry>,
}

impl SessionRecoveryData {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let start = dst.len();
        dst.write_u32(0);
        write_b_varchar(dst, self.database.as_deref().unwrap_or_default(), NAME)?;
        match self.collation {
            Some(collation) => {
                dst.write_u8(5);
                collation.encode(dst);
            }
            None => dst.write_u8(0),
        }
        write_b_varchar(dst, self.language.as_deref().unwrap_or_default(), NAME)?;
        encode_state_set(dst, &self.states)?;
        let len =
            u32::try_from(dst.len() - start - 4).map_err(|_| EncodeError::invalid_field(NAME, "Length", "too long"))?;
        dst.patch_u32(start, len);
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let len = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        let mut body = src.split(len)?;
        let database = Some(read_b_varchar(&mut body)?).filter(|s| !s.is_empty());
        let collation = match body.read_u8()? {
            0 => None,
            5 => Some(Collation::decode(&mut body)?),
            _ => {
                return Err(DecodeError::invalid_field(
                    NAME,
                    "RecoveryCollation",
                    "not 0 or 5 bytes",
                ));
            }
        };
        let language = Some(read_b_varchar(&mut body)?).filter(|s| !s.is_empty());
        Ok(Self {
            database,
            collation,
            language,
            states: decode_state_set(&mut body)?,
        })
    }
}

/// The SESSIONRECOVERY feature data of a recovery login: the session as it was after the first login, then the
/// changes since.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRecoveryFeature {
    pub initial: SessionRecoveryData,
    pub to_be: SessionRecoveryData,
}

impl SessionRecoveryFeature {
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.initial.encode(dst)?;
        self.to_be.encode(dst)
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            initial: SessionRecoveryData::decode(src)?,
            to_be: SessionRecoveryData::decode(src)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let feature = SessionRecoveryFeature {
            initial: SessionRecoveryData {
                database: Some(String::from("master")),
                collation: Some(Collation::default()),
                language: Some(String::from("us_english")),
                states: vec![
                    SessionStateEntry {
                        id: 0,
                        value: vec![1, 2],
                    },
                    SessionStateEntry {
                        id: 9,
                        value: vec![7; 300],
                    },
                ],
            },
            to_be: SessionRecoveryData {
                database: Some(String::from("inventory")),
                states: vec![SessionStateEntry { id: 0, value: vec![3] }],
                ..SessionRecoveryData::default()
            },
        };
        let mut buf = WriteBuf::new();
        feature.encode(&mut buf).unwrap();
        let bytes = buf.into_inner();
        let mut src = ReadCursor::new(&bytes);
        assert_eq!(SessionRecoveryFeature::decode(&mut src).unwrap(), feature);
        assert!(src.is_empty());
    }
}

//! Server token stream ([MS-TDS] 2.2.7).

mod colmetadata;
mod done;
mod envchange;
mod login;
mod message;
mod other;

use std::sync::Arc;

pub use colmetadata::{ColumnFlags, ColumnMetadata, ReturnValue, ReturnValueStatus, encode_colmetadata, encode_row};
pub use done::{Done, DoneStatus};
pub use envchange::{EnvChange, RoutingInfo};
pub use ironsql_core::{DecodeError, DecodeResult, ReadCursor};
pub use login::{FeatureAck, FedAuthInfo, LoginAck, encode_feature_ext_ack};
pub use message::ServerMessage;
pub use other::{
    ColInfo, ColumnSensitivity, DataClassification, SensitivityLabel, SensitivityProperty, SessionState,
    SessionStateEntry, decode_state_set, encode_state_set,
};

use crate::TdsVersion;
use crate::types::{SqlValue, decode_value};

/// Token type identifiers.
pub mod token_type {
    pub const ALTMETADATA: u8 = 0x88;
    pub const ALTROW: u8 = 0xD3;
    pub const COLINFO: u8 = 0xA5;
    pub const COLMETADATA: u8 = 0x81;
    pub const DATACLASSIFICATION: u8 = 0xA3;
    pub const DONE: u8 = 0xFD;
    pub const DONEINPROC: u8 = 0xFF;
    pub const DONEPROC: u8 = 0xFE;
    pub const ENVCHANGE: u8 = 0xE3;
    pub const ERROR: u8 = 0xAA;
    pub const FEATUREEXTACK: u8 = 0xAE;
    pub const FEDAUTHINFO: u8 = 0xEE;
    pub const INFO: u8 = 0xAB;
    pub const LOGINACK: u8 = 0xAD;
    pub const NBCROW: u8 = 0xD2;
    pub const OFFSET: u8 = 0x78;
    pub const ORDER: u8 = 0xA9;
    pub const RETURNSTATUS: u8 = 0x79;
    pub const RETURNVALUE: u8 = 0xAC;
    pub const ROW: u8 = 0xD1;
    pub const SESSIONSTATE: u8 = 0xE4;
    pub const SSPI: u8 = 0xED;
    pub const TABNAME: u8 = 0xA4;
    pub const TVP_ROW: u8 = 0x01;
}

/// A decoded server token.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// New result set metadata.
    ColMetaData(Arc<[ColumnMetadata]>),
    /// A row (from ROW or NBCROW), one value per column of the current metadata.
    Row(Vec<SqlValue>),
    Done(Done),
    DoneProc(Done),
    DoneInProc(Done),
    EnvChange(EnvChange),
    Error(ServerMessage),
    Info(ServerMessage),
    LoginAck(LoginAck),
    FeatureExtAck(Vec<FeatureAck>),
    FedAuthInfo(FedAuthInfo),
    /// Ordinal (1-based) of the ORDER BY columns.
    Order(Vec<u16>),
    ReturnStatus(i32),
    ReturnValue(Box<ReturnValue>),
    SessionState(SessionState),
    /// SSPI security token from the server.
    Sspi(Vec<u8>),
    /// Table names (each a multi-part name) for browse mode.
    TabName(Vec<Vec<String>>),
    ColInfo(Vec<ColInfo>),
    DataClassification(DataClassification),
}

/// Stateful token stream decoder.
///
/// The decoder keeps the current COLMETADATA, needed to decode ROW and NBCROW tokens.
#[derive(Debug, Clone)]
pub struct TokenDecoder {
    version: TdsVersion,
    columns: Option<Arc<[ColumnMetadata]>>,
    data_classification_version: u8,
}

impl Default for TokenDecoder {
    fn default() -> Self {
        Self::new(TdsVersion::V7_4)
    }
}

impl TokenDecoder {
    pub fn new(version: TdsVersion) -> Self {
        Self {
            version,
            columns: None,
            data_classification_version: 1,
        }
    }

    pub fn version(&self) -> TdsVersion {
        self.version
    }

    pub fn set_version(&mut self, version: TdsVersion) {
        self.version = version;
    }

    /// Sets the negotiated DATACLASSIFICATION version (2 adds sensitivity ranks).
    pub fn set_data_classification_version(&mut self, version: u8) {
        self.data_classification_version = version;
    }

    /// The metadata of the current result set.
    pub fn columns(&self) -> Option<&Arc<[ColumnMetadata]>> {
        self.columns.as_ref()
    }

    /// Forgets the current result set metadata.
    pub fn reset(&mut self) {
        self.columns = None;
    }

    /// Decodes the next token.
    ///
    /// When the input ends in the middle of a token, an error for which [`DecodeError::is_incomplete`] holds is
    /// returned and the decoder state is unchanged: retry from the same position once more data is available.
    pub fn decode(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<Token> {
        let ty = src.read_u8()?;
        let wide = self.version.is_7_2_or_later();
        Ok(match ty {
            token_type::COLMETADATA => {
                let columns = colmetadata::decode_colmetadata(src, wide)?;
                let columns = match columns {
                    Some(columns) => Arc::<[ColumnMetadata]>::from(columns),
                    // NoMetaData: the client already holds the metadata.
                    None => self.columns.clone().unwrap_or_else(|| Arc::from(Vec::new())),
                };
                self.columns = Some(Arc::clone(&columns));
                Token::ColMetaData(columns)
            }
            token_type::ROW => Token::Row(self.decode_row(src, false)?),
            token_type::NBCROW => Token::Row(self.decode_row(src, true)?),
            token_type::DONE => Token::Done(Done::decode(src, wide)?),
            token_type::DONEPROC => Token::DoneProc(Done::decode(src, wide)?),
            token_type::DONEINPROC => Token::DoneInProc(Done::decode(src, wide)?),
            token_type::ENVCHANGE => Token::EnvChange(EnvChange::decode(src)?),
            token_type::ERROR => Token::Error(ServerMessage::decode(src, wide)?),
            token_type::INFO => Token::Info(ServerMessage::decode(src, wide)?),
            token_type::LOGINACK => Token::LoginAck(LoginAck::decode(src)?),
            token_type::FEATUREEXTACK => Token::FeatureExtAck(login::decode_feature_ext_ack(src)?),
            token_type::FEDAUTHINFO => Token::FedAuthInfo(FedAuthInfo::decode(src)?),
            token_type::ORDER => Token::Order(other::decode_order(src)?),
            token_type::RETURNSTATUS => Token::ReturnStatus(src.read_i32()?),
            token_type::RETURNVALUE => Token::ReturnValue(Box::new(ReturnValue::decode(src, wide)?)),
            token_type::SESSIONSTATE => Token::SessionState(SessionState::decode(src)?),
            token_type::SSPI => {
                let len = usize::from(src.read_u16()?);
                Token::Sspi(src.read_slice(len)?.to_vec())
            }
            token_type::TABNAME => Token::TabName(other::decode_tabname(src)?),
            token_type::COLINFO => Token::ColInfo(other::decode_colinfo(src)?),
            token_type::DATACLASSIFICATION => {
                Token::DataClassification(DataClassification::decode(src, self.data_classification_version)?)
            }
            token_type::ALTMETADATA | token_type::ALTROW | token_type::OFFSET => {
                return Err(DecodeError::unsupported(
                    "token stream",
                    format!("deprecated token {ty:#04x} (COMPUTE BY / OFFSET)"),
                ));
            }
            _ => {
                return Err(DecodeError::invalid_field(
                    "token stream",
                    "TokenType",
                    format!("unknown token {ty:#04x}"),
                ));
            }
        })
    }

    fn decode_row(&self, src: &mut ReadCursor<'_>, nbc: bool) -> DecodeResult<Vec<SqlValue>> {
        let columns = self
            .columns
            .as_ref()
            .ok_or_else(|| DecodeError::invalid_field("ROW", "COLMETADATA", "row without metadata"))?;
        let bitmap = if nbc {
            Some(src.read_slice(columns.len().div_ceil(8))?)
        } else {
            None
        };
        let mut values = Vec::with_capacity(columns.len());
        for (i, column) in columns.iter().enumerate() {
            let is_null = bitmap.is_some_and(|b| b[i / 8] & (1 << (i % 8)) != 0);
            if is_null {
                values.push(SqlValue::Null);
            } else {
                values.push(decode_value(src, &column.type_info)?);
            }
        }
        Ok(values)
    }
}

/// Writes a RETURNSTATUS token.
pub fn encode_return_status(dst: &mut ironsql_core::WriteBuf, status: i32) {
    dst.write_u8(token_type::RETURNSTATUS);
    dst.write_i32(status);
}

/// Writes an SSPI token.
pub fn encode_sspi(dst: &mut ironsql_core::WriteBuf, token: &[u8]) -> ironsql_core::EncodeResult<()> {
    dst.write_u8(token_type::SSPI);
    crate::string::write_us_varbyte(dst, token, "SSPI")
}

#[cfg(test)]
mod tests {
    use ironsql_core::WriteBuf;

    use super::*;
    use crate::types::{Collation, DataType, TypeInfo, TypeLength, param_type_info};

    fn decode_all(bytes: &[u8]) -> Vec<Token> {
        let mut decoder = TokenDecoder::new(TdsVersion::V7_4);
        let mut cursor = ReadCursor::new(bytes);
        let mut tokens = Vec::new();
        while !cursor.is_empty() {
            tokens.push(decoder.decode(&mut cursor).unwrap());
        }
        tokens
    }

    #[test]
    fn encoders_round_trip() {
        let mut dst = WriteBuf::new();
        let login_ack = LoginAck {
            interface: 1,
            tds_version: TdsVersion::V7_4,
            prog_name: "ironsql".to_owned(),
            major: 16,
            minor: 0,
            build: 1000,
        };
        login_ack.encode(&mut dst).unwrap();
        let env_changes = vec![
            EnvChange::Database {
                old: "master".to_owned(),
                new: "tempdb".to_owned(),
            },
            EnvChange::PacketSize { old: 4096, new: 8000 },
            EnvChange::SqlCollation {
                old: None,
                new: Some(Collation::default()),
            },
            EnvChange::BeginTransaction(7),
            EnvChange::CommitTransaction(7),
            EnvChange::RollbackTransaction(8),
            EnvChange::ResetConnectionAck,
            EnvChange::PromoteTransaction(vec![1, 2, 3]),
            EnvChange::Routing(RoutingInfo {
                host: "replica".to_owned(),
                port: 1444,
                database: None,
            }),
            EnvChange::Routing(RoutingInfo {
                host: "replica".to_owned(),
                port: 1444,
                database: Some("db".to_owned()),
            }),
        ];
        for change in &env_changes {
            change.encode(&mut dst).unwrap();
        }
        let features = vec![FeatureAck {
            id: 0x0A,
            data: vec![1],
        }];
        encode_feature_ext_ack(&mut dst, &features).unwrap();
        let fed_auth = FedAuthInfo {
            sts_url: Some("https://login.example.com/tenant".to_owned()),
            spn: Some("https://database.example.com/".to_owned()),
        };
        fed_auth.encode(&mut dst).unwrap();
        let message = ServerMessage {
            number: 208,
            state: 1,
            class: 16,
            message: "Invalid object name 'x'.".to_owned(),
            server: "srv".to_owned(),
            procedure: String::new(),
            line: 3,
        };
        message.encode(&mut dst, false).unwrap();
        message.encode(&mut dst, true).unwrap();

        let columns = vec![
            ColumnMetadata::new("id", param_type_info(&SqlValue::Int(0))),
            ColumnMetadata::new("name", param_type_info(&SqlValue::String("x".to_owned()))),
            ColumnMetadata::new(
                "blob",
                TypeInfo::new(DataType::Image, TypeLength::Long(i32::MAX.cast_unsigned())),
            ),
        ];
        encode_colmetadata(&mut dst, &columns).unwrap();
        let rows = [
            vec![
                SqlValue::Int(1),
                SqlValue::String("a".to_owned()),
                SqlValue::Binary(vec![1, 2]),
            ],
            vec![SqlValue::Null, SqlValue::String("b".to_owned()), SqlValue::Null],
        ];
        encode_row(&mut dst, &columns, &rows[0], false).unwrap();
        encode_row(&mut dst, &columns, &rows[1], true).unwrap();
        encode_row(&mut dst, &columns, &rows[1], false).unwrap();
        Done {
            status: DoneStatus::COUNT | DoneStatus::MORE,
            cur_cmd: 0xC1,
            row_count: 3,
        }
        .encode_as(&mut dst, token_type::DONEINPROC);
        encode_return_status(&mut dst, -6);
        let return_value = ReturnValue {
            ordinal: 1,
            name: "@out".to_owned(),
            status: ReturnValueStatus::OutputParameter,
            user_type: 0,
            flags: ColumnFlags::NULLABLE,
            type_info: param_type_info(&SqlValue::BigInt(0)),
            value: SqlValue::BigInt(-5),
        };
        return_value.encode(&mut dst).unwrap();
        encode_sspi(&mut dst, &[9, 8, 7]).unwrap();
        let session_state = SessionState {
            sequence: 4,
            recoverable: true,
            entries: vec![
                SessionStateEntry { id: 2, value: vec![1] },
                SessionStateEntry {
                    id: 3,
                    value: vec![0xEE; 255],
                },
            ],
        };
        session_state.encode(&mut dst).unwrap();
        Done::default().encode_as(&mut dst, token_type::DONEPROC);

        let mut expected = vec![Token::LoginAck(login_ack)];
        expected.extend(env_changes.into_iter().map(Token::EnvChange));
        expected.push(Token::FeatureExtAck(features));
        expected.push(Token::FedAuthInfo(fed_auth));
        expected.push(Token::Error(message.clone()));
        expected.push(Token::Info(message));
        expected.push(Token::ColMetaData(Arc::from(columns)));
        expected.push(Token::Row(rows[0].clone()));
        expected.push(Token::Row(rows[1].clone()));
        expected.push(Token::Row(rows[1].clone()));
        expected.push(Token::DoneInProc(Done {
            status: DoneStatus::COUNT | DoneStatus::MORE,
            cur_cmd: 0xC1,
            row_count: 3,
        }));
        expected.push(Token::ReturnStatus(-6));
        expected.push(Token::ReturnValue(Box::new(return_value)));
        expected.push(Token::Sspi(vec![9, 8, 7]));
        expected.push(Token::SessionState(session_state));
        expected.push(Token::DoneProc(Done::default()));
        assert_eq!(decode_all(dst.as_slice()), expected);
    }
}

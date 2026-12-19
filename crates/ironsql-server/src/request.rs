//! Client requests after the login.

use std::sync::Arc;

use ironsql_core::{ReadCursor, decode_exact};
use ironsql_pdu::TdsVersion;
use ironsql_pdu::packet::PacketType;
use ironsql_pdu::rpc::RpcRequest;
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::TransactionManagerRequest;
use ironsql_pdu::token::{ColumnMetadata, Token, TokenDecoder};
use ironsql_pdu::types::SqlValue;

use crate::{Error, Result};

/// A decoded request message.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    Batch(SqlBatch<'static>),
    Rpc(RpcRequest<'static>),
    TransactionManager(TransactionManagerRequest),
    /// The rows of a bulk load, sent after an `INSERT BULK` batch.
    BulkLoad(BulkLoad),
    Attention,
}

/// The data of a BULK_LOAD message.
#[derive(Debug, Clone, PartialEq)]
pub struct BulkLoad {
    pub columns: Arc<[ColumnMetadata]>,
    pub rows: Vec<Vec<SqlValue>>,
}

impl Request {
    /// Decodes a message read after the login.
    pub fn decode(ty: PacketType, payload: &[u8]) -> Result<Self> {
        Ok(match ty {
            PacketType::SqlBatch => Self::Batch(decode_exact(payload)?),
            PacketType::Rpc => Self::Rpc(decode_exact(payload)?),
            PacketType::TransactionManager => Self::TransactionManager(decode_exact(payload)?),
            PacketType::BulkLoad => Self::BulkLoad(decode_bulk_load(payload)?),
            PacketType::Attention => Self::Attention,
            other => return Err(Error::Protocol(format!("unexpected {other:?} message"))),
        })
    }
}

/// BULK_LOAD: COLMETADATA, ROW tokens, DONE ([MS-TDS] 2.2.6.1).
fn decode_bulk_load(payload: &[u8]) -> Result<BulkLoad> {
    let mut decoder = TokenDecoder::new(TdsVersion::V7_4);
    let mut cursor = ReadCursor::new(payload);
    let mut columns = None;
    let mut rows = Vec::new();
    while !cursor.is_empty() {
        match decoder.decode(&mut cursor)? {
            Token::ColMetaData(metadata) => columns = Some(metadata),
            Token::Row(row) => rows.push(row),
            Token::Done(_) => break,
            other => return Err(Error::Protocol(format!("unexpected token in BULK_LOAD: {other:?}"))),
        }
    }
    Ok(BulkLoad {
        columns: columns.ok_or_else(|| Error::Protocol(String::from("BULK_LOAD without COLMETADATA")))?,
        rows,
    })
}

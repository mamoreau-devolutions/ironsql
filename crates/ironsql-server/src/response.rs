//! What a handler answers, and the token stream it becomes.

use std::time::Duration;

use ironsql_core::WriteBuf;
use ironsql_pdu::token::{
    ColumnMetadata, Done, DoneStatus, EnvChange, ReturnValue, ServerMessage, SessionState, encode_colmetadata,
    encode_return_status, encode_row, token_type,
};
use ironsql_pdu::types::{SqlValue, TypeInfo, param_type_info};

use crate::Result;

/// One part of a response.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// A result set, followed by a DONE token with its row count.
    Rows {
        columns: Vec<ColumnMetadata>,
        rows: Vec<Vec<SqlValue>>,
    },
    /// The end of a statement that changed this many rows.
    Count(u64),
    /// The end of a statement without a row count.
    Done,
    /// An error; the DONE token of the statement gets the error flag. Class 20 and above close the connection.
    Error(ServerMessage),
    /// An informational message (PRINT, RAISERROR with a low severity).
    Info(ServerMessage),
    ReturnStatus(i32),
    /// An output parameter.
    Output(Box<ReturnValue>),
    EnvChange(EnvChange),
    /// Sends what came before, then waits. An attention from the client ends the response early.
    Delay(Duration),
    /// Closes the connection without finishing the response.
    Close,
    /// Raw token bytes.
    Raw(Vec<u8>),
}

impl Reply {
    /// A result set whose column types are inferred from the first row (nullable `int`, `nvarchar` and so on).
    pub fn rows(names: &[&str], rows: Vec<Vec<SqlValue>>) -> Self {
        let columns = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let type_info = rows
                    .iter()
                    .map(|row| &row[i])
                    .find(|value| !value.is_null())
                    .map_or_else(|| param_type_info(&SqlValue::Int(0)), param_type_info);
                ColumnMetadata::new(*name, type_info)
            })
            .collect();
        Self::Rows { columns, rows }
    }

    /// A one-row, one-column result set.
    pub fn scalar(name: &str, value: impl Into<SqlValue>) -> Self {
        Self::rows(&[name], vec![vec![value.into()]])
    }

    /// A result set with explicit column types.
    pub fn typed_rows(columns: Vec<(&str, TypeInfo)>, rows: Vec<Vec<SqlValue>>) -> Self {
        Self::Rows {
            columns: columns
                .into_iter()
                .map(|(name, type_info)| ColumnMetadata::new(name, type_info))
                .collect(),
            rows,
        }
    }

    /// An error message of class 16 (a statement error).
    pub fn error(number: i32, message: impl Into<String>) -> Self {
        Self::Error(message_with(number, 16, message))
    }

    /// An informational message (class 0).
    pub fn info(number: i32, message: impl Into<String>) -> Self {
        Self::Info(message_with(number, 0, message))
    }
}

/// A server message with this number, class and text.
pub fn message_with(number: i32, class: u8, message: impl Into<String>) -> ServerMessage {
    ServerMessage {
        number,
        state: 1,
        class,
        message: message.into(),
        server: String::from("ironsql"),
        procedure: String::new(),
        line: 1,
    }
}

/// Whether DONE tokens close statements of a batch, or of a procedure call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Batch,
    Procedure,
}

/// Turns replies into a token stream, and hands out whole packets of it while the response goes on.
#[derive(Debug)]
pub struct ResponseWriter {
    buf: WriteBuf,
    scope: Scope,
    /// An ERROR since the last DONE.
    error: bool,
    /// Offset of the status of the last DONE, while it is the last thing written and not sent yet.
    last_done: Option<usize>,
    /// A class 20+ error was written: the connection closes after the response.
    pub(crate) fatal: bool,
}

impl ResponseWriter {
    pub fn new(scope: Scope) -> Self {
        Self {
            buf: WriteBuf::new(),
            scope,
            error: false,
            last_done: None,
            fatal: false,
        }
    }

    /// Bytes written and not taken yet.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn set_scope(&mut self, scope: Scope) {
        self.scope = scope;
    }

    /// Writes a reply. [`Reply::Delay`] and [`Reply::Close`] are the driver's: they write nothing.
    pub fn write(&mut self, reply: &Reply) -> Result<()> {
        match reply {
            Reply::Rows { columns, rows } => {
                encode_colmetadata(&mut self.buf, columns)?;
                for row in rows {
                    encode_row(&mut self.buf, columns, row, row.iter().any(SqlValue::is_null))?;
                }
                self.statement_done(DoneStatus::COUNT, rows.len() as u64);
                return Ok(());
            }
            Reply::Count(count) => {
                self.statement_done(DoneStatus::COUNT, *count);
                return Ok(());
            }
            Reply::Done => {
                self.statement_done(DoneStatus::empty(), 0);
                return Ok(());
            }
            Reply::Error(message) => {
                message.encode(&mut self.buf, false)?;
                self.error = true;
                self.fatal |= message.class >= 20;
            }
            Reply::Info(message) => message.encode(&mut self.buf, true)?,
            Reply::ReturnStatus(status) => encode_return_status(&mut self.buf, *status),
            Reply::Output(value) => value.encode(&mut self.buf)?,
            Reply::EnvChange(change) => change.encode(&mut self.buf)?,
            Reply::Raw(bytes) => self.buf.write_slice(bytes),
            Reply::Delay(_) | Reply::Close => return Ok(()),
        }
        self.last_done = None;
        Ok(())
    }

    fn statement_done(&mut self, status: DoneStatus, row_count: u64) {
        let mut status = status | DoneStatus::MORE;
        if core::mem::take(&mut self.error) {
            status |= DoneStatus::ERROR;
        }
        let token = match self.scope {
            Scope::Batch => token_type::DONE,
            Scope::Procedure => token_type::DONEINPROC,
        };
        self.last_done = (self.scope == Scope::Batch).then_some(self.buf.len() + 1);
        Done {
            status,
            cur_cmd: 0xC1,
            row_count,
        }
        .encode_as(&mut self.buf, token);
    }

    /// Ends a procedure call with DONEPROC; `last` for the last call of the request.
    pub fn end_call(&mut self, last: bool) {
        let mut status = if last { DoneStatus::empty() } else { DoneStatus::MORE };
        if core::mem::take(&mut self.error) {
            status |= DoneStatus::ERROR;
        }
        Done {
            status,
            cur_cmd: 0xE0,
            row_count: 0,
        }
        .encode_as(&mut self.buf, token_type::DONEPROC);
        self.last_done = None;
    }

    /// Writes a SESSIONSTATE token where [MS-TDS] 2.2.7.21 wants it, right before the final DONE: call it before
    /// [`ResponseWriter::end_batch`] or the last [`ResponseWriter::end_call`].
    pub fn session_state(&mut self, state: &SessionState) -> Result<()> {
        let mut token = WriteBuf::new();
        state.encode(&mut token)?;
        let token = token.into_inner();
        match self.last_done {
            // In a batch, the last DONE becomes the final one: the token goes before it.
            Some(status_offset) if self.scope == Scope::Batch => {
                let start = status_offset - 1;
                let mut bytes = core::mem::take(&mut self.buf).into_inner();
                bytes.splice(start..start, token.iter().copied());
                self.buf = WriteBuf::from_vec(bytes);
                self.last_done = Some(status_offset + token.len());
            }
            _ => self.buf.write_slice(&token),
        }
        Ok(())
    }

    /// Ends a batch: the last DONE loses its `MORE` flag, or a final DONE is added.
    pub fn end_batch(&mut self) {
        if let Some(offset) = self.last_done.take()
            && !self.error
        {
            let slice = self.buf.as_mut_slice();
            let status = u16::from_le_bytes([slice[offset], slice[offset + 1]]) & !DoneStatus::MORE.bits();
            slice[offset..offset + 2].copy_from_slice(&status.to_le_bytes());
            return;
        }
        let status = if core::mem::take(&mut self.error) {
            DoneStatus::ERROR
        } else {
            DoneStatus::empty()
        };
        Done {
            status,
            ..Done::default()
        }
        .encode(&mut self.buf);
    }

    /// Acknowledges an attention: a final DONE with the `ATTN` flag.
    pub fn attention_ack(&mut self) {
        Done {
            status: DoneStatus::ATTN,
            ..Done::default()
        }
        .encode(&mut self.buf);
        self.last_done = None;
    }

    /// Takes the bytes that fill whole packets of `payload_size` bytes, to send before the response ends.
    pub fn take_whole_packets(&mut self, payload_size: usize) -> Vec<u8> {
        let n = self.buf.len() / payload_size * payload_size;
        if n == 0 {
            return Vec::new();
        }
        let rest = self.buf.as_slice()[n..].to_vec();
        let taken = core::mem::replace(&mut self.buf, WriteBuf::from_vec(rest)).into_inner();
        self.last_done = self.last_done.and_then(|offset| offset.checked_sub(n));
        let mut taken = taken;
        taken.truncate(n);
        taken
    }

    /// Takes everything written.
    pub fn take(&mut self) -> Vec<u8> {
        self.last_done = None;
        core::mem::take(&mut self.buf).into_inner()
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::ReadCursor;
    use ironsql_pdu::token::{Token, TokenDecoder};

    use super::*;

    fn tokens(bytes: &[u8]) -> Vec<Token> {
        let mut decoder = TokenDecoder::default();
        let mut cursor = ReadCursor::new(bytes);
        let mut out = Vec::new();
        while !cursor.is_empty() {
            out.push(decoder.decode(&mut cursor).unwrap());
        }
        out
    }

    #[test]
    fn batch_done_flags() {
        let mut writer = ResponseWriter::new(Scope::Batch);
        writer.write(&Reply::scalar("n", 1)).unwrap();
        writer.write(&Reply::error(208, "Invalid object name 'x'.")).unwrap();
        writer.write(&Reply::Count(3)).unwrap();
        writer.end_batch();
        let tokens = tokens(&writer.take());
        let dones = tokens
            .iter()
            .filter_map(|t| match t {
                Token::Done(done) => Some(done.status),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            dones,
            [
                DoneStatus::MORE | DoneStatus::COUNT,
                DoneStatus::ERROR | DoneStatus::COUNT
            ]
        );
    }

    #[test]
    fn procedure_calls() {
        let mut writer = ResponseWriter::new(Scope::Procedure);
        writer.write(&Reply::scalar("n", 1)).unwrap();
        writer.write(&Reply::ReturnStatus(0)).unwrap();
        writer.end_call(true);
        let tokens = tokens(&writer.take());
        assert!(matches!(tokens[2], Token::DoneInProc(_)));
        assert_eq!(tokens[3], Token::ReturnStatus(0));
        assert!(matches!(tokens[4], Token::DoneProc(done) if done.is_final()));
    }

    #[test]
    fn whole_packets_keep_the_last_done() {
        let mut writer = ResponseWriter::new(Scope::Batch);
        writer.write(&Reply::scalar("n", "x".repeat(100))).unwrap();
        let first = writer.take_whole_packets(64);
        assert_eq!(first.len() % 64, 0);
        writer.end_batch();
        let mut all = first;
        all.extend(writer.take());
        assert!(matches!(tokens(&all).last(), Some(Token::Done(done)) if done.is_final()));
    }
}

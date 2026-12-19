//! Streaming access to a response.

use std::sync::Arc;

use ironsql_pdu::token::{ColumnMetadata, Done, DoneStatus, ReturnValue, ServerMessage, Token};

use crate::client::Client;
use crate::row::Row;
use crate::{Error, Result};

/// An element of a response.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum QueryItem {
    /// A new result set starts; these are its columns.
    Metadata(Arc<[ColumnMetadata]>),
    Row(Row),
    /// A statement completed.
    Done(DoneInfo),
    /// An informational message (PRINT, RAISERROR with low severity).
    Message(ServerMessage),
    /// The return status of a stored procedure.
    ReturnStatus(i32),
    /// An output parameter or a user-defined function result.
    ReturnValue(Box<ReturnValue>),
}

/// Completion of a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoneInfo {
    pub status: DoneStatus,
    /// Rows affected or returned, when the server reports it.
    pub rows: Option<u64>,
    /// `true` for DONEPROC/DONEINPROC (inside a procedure), `false` for DONE.
    pub in_procedure: bool,
}

impl DoneInfo {
    fn new(done: &Done, in_procedure: bool) -> Self {
        Self {
            status: done.status,
            rows: done.rows_affected(),
            in_procedure,
        }
    }
}

/// Outcome of statements run with [`Client::execute`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecuteResult {
    /// Rows affected, one entry per statement that reported a count.
    pub rows_affected: Vec<u64>,
    pub messages: Vec<ServerMessage>,
}

impl ExecuteResult {
    pub fn total(&self) -> u64 {
        self.rows_affected.iter().sum()
    }
}

/// Everything a stored procedure call returned.
#[derive(Debug, Clone, Default)]
pub struct ProcedureOutput {
    pub results: Vec<Vec<Row>>,
    pub return_status: Option<i32>,
    /// Output parameters, in order.
    pub output: Vec<ReturnValue>,
    pub rows_affected: Vec<u64>,
    pub messages: Vec<ServerMessage>,
}

impl ProcedureOutput {
    /// An output parameter by name (with or without the `@`).
    pub fn output_param(&self, name: &str) -> Option<&ReturnValue> {
        let name = name.trim_start_matches('@');
        self.output
            .iter()
            .find(|p| p.name.trim_start_matches('@').eq_ignore_ascii_case(name))
    }
}

/// The response to a request, read item by item.
///
/// The response does not need to be read to its end: the rest is discarded before the next request.
#[derive(Debug)]
pub struct QueryStream<'a> {
    client: &'a mut Client,
    columns: Option<Arc<[ColumnMetadata]>>,
}

impl<'a> QueryStream<'a> {
    pub(crate) fn new(client: &'a mut Client) -> Self {
        Self { client, columns: None }
    }

    /// Columns of the current result set.
    pub fn columns(&self) -> Option<&[ColumnMetadata]> {
        self.columns.as_deref()
    }

    /// The next item, or `None` at the end of the response. A server error is returned as [`Error::Server`].
    pub async fn try_next(&mut self) -> Result<Option<QueryItem>> {
        loop {
            let token = match self.client.command_timeout() {
                Some(timeout) => match tokio::time::timeout(timeout, self.client.next_token()).await {
                    Ok(token) => token?,
                    Err(_) => {
                        self.client.cancel().await?;
                        return Err(Error::Timeout);
                    }
                },
                None => self.client.next_token().await?,
            };

            let Some(token) = token else {
                return Ok(None);
            };

            let item = match token {
                Token::ColMetaData(columns) => {
                    self.columns = Some(Arc::clone(&columns));
                    if columns.is_empty() {
                        continue;
                    }
                    QueryItem::Metadata(columns)
                }
                Token::Row(values) => {
                    let columns = self
                        .columns
                        .clone()
                        .ok_or_else(|| Error::Protocol(String::from("row without column metadata")))?;
                    QueryItem::Row(Row::new(columns, values))
                }
                Token::Done(done) => {
                    if done.status.contains(DoneStatus::ATTN) {
                        return Err(Error::Cancelled);
                    }
                    QueryItem::Done(DoneInfo::new(&done, false))
                }
                Token::DoneProc(done) | Token::DoneInProc(done) => QueryItem::Done(DoneInfo::new(&done, true)),
                Token::Error(message) => return Err(Error::Server(message)),
                Token::Info(message) => QueryItem::Message(message),
                Token::ReturnStatus(status) => QueryItem::ReturnStatus(status),
                Token::ReturnValue(value) => QueryItem::ReturnValue(value),
                _ => continue,
            };
            return Ok(Some(item));
        }
    }

    /// The next row, across result sets.
    pub async fn next_row(&mut self) -> Result<Option<Row>> {
        while let Some(item) = self.try_next().await? {
            if let QueryItem::Row(row) = item {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// All result sets.
    pub async fn into_results(self) -> Result<Vec<Vec<Row>>> {
        Ok(self.into_procedure_output().await?.results)
    }

    /// The rows of the first result set; the rest of the response is discarded.
    pub async fn into_first_result(mut self) -> Result<Vec<Row>> {
        let mut rows = Vec::new();
        let mut started = false;
        while let Some(item) = self.try_next().await? {
            match item {
                QueryItem::Metadata(_) if started => break,
                QueryItem::Metadata(_) => started = true,
                QueryItem::Row(row) => rows.push(row),
                _ => {}
            }
        }
        Ok(rows)
    }

    /// The first row, if any; the rest of the response is discarded.
    pub async fn into_row(mut self) -> Result<Option<Row>> {
        self.next_row().await
    }

    /// Reads the whole response, keeping counts and messages.
    pub async fn into_execute_result(mut self) -> Result<ExecuteResult> {
        let mut result = ExecuteResult::default();
        while let Some(item) = self.try_next().await? {
            match item {
                QueryItem::Done(done) => {
                    if let Some(rows) = done.rows.filter(|_| done.status.contains(DoneStatus::COUNT)) {
                        result.rows_affected.push(rows);
                    }
                }
                QueryItem::Message(message) => result.messages.push(message),
                _ => {}
            }
        }
        Ok(result)
    }

    /// Reads the whole response of a procedure call.
    pub async fn into_procedure_output(mut self) -> Result<ProcedureOutput> {
        let mut output = ProcedureOutput::default();
        while let Some(item) = self.try_next().await? {
            match item {
                QueryItem::Metadata(_) => output.results.push(Vec::new()),
                QueryItem::Row(row) => match output.results.last_mut() {
                    Some(rows) => rows.push(row),
                    None => output.results.push(vec![row]),
                },
                QueryItem::Done(done) => {
                    if let Some(rows) = done.rows.filter(|_| done.status.contains(DoneStatus::COUNT)) {
                        output.rows_affected.push(rows);
                    }
                }
                QueryItem::Message(message) => output.messages.push(message),
                QueryItem::ReturnStatus(status) => output.return_status = Some(status),
                QueryItem::ReturnValue(value) => output.output.push(*value),
            }
        }
        Ok(output)
    }

    /// Cancels the request with an attention signal and discards the rest of the response.
    pub async fn cancel(self) -> Result<()> {
        self.client.cancel().await
    }
}

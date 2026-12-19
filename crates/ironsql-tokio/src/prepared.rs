//! Prepared statements (`sp_prepexec`, `sp_execute`, `sp_unprepare`).

use std::sync::atomic::{AtomicU64, Ordering};

use ironsql_pdu::rpc::{ParamValue, ProcId, RpcCall, RpcParam, RpcProc};
use ironsql_pdu::token::ReturnValue;
use ironsql_pdu::types::{DataType, SqlValue, TypeInfo, TypeLength, param_type_info};

use crate::Result;
use crate::client::Client;
use crate::params::ToSql;
use crate::stream::{ExecuteResult, QueryStream};

/// Name of the handle parameter of `sp_prepexec`.
const HANDLE_PARAM: &str = "@handle";

/// A statement that is prepared on the server the first time it runs on a connection.
///
/// Parameters are referenced as `@P1`, `@P2`, ... Creating a statement does not contact the server; the first
/// execution on a connection prepares and runs it in one round trip (`sp_prepexec`), later executions only send
/// the handle and the parameters (`sp_execute`). A statement can be used with several connections: each prepares
/// it once. When the parameter types change, the statement is prepared again.
#[derive(Debug, Clone)]
pub struct Statement {
    id: u64,
    sql: String,
}

impl Statement {
    pub fn sql(&self) -> &str {
        &self.sql
    }
}

/// A statement prepared on a connection.
#[derive(Debug, Clone)]
pub(crate) struct PreparedHandle {
    handle: i32,
    declarations: String,
}

/// A `sp_prepexec` whose handle has not been read yet.
#[derive(Debug, Clone)]
pub(crate) struct PendingPrepare {
    statement: u64,
    declarations: String,
}

impl Client {
    /// Creates a statement to run with [`Client::query_prepared`] or [`Client::execute_prepared`].
    pub fn prepare(&self, sql: impl Into<String>) -> Statement {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Statement {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            sql: sql.into(),
        }
    }

    /// `true` when `statement` holds a prepared plan on this connection.
    pub fn is_prepared(&self, statement: &Statement) -> bool {
        self.prepared_handle(statement.id).is_some()
    }

    /// Runs a prepared statement, preparing it on this connection first if needed.
    pub async fn query_prepared(&mut self, statement: &Statement, params: &[&dyn ToSql]) -> Result<QueryStream<'_>> {
        let values: Vec<SqlValue> = params.iter().map(|p| p.to_sql()).collect();
        let declarations = declarations(&values);
        // The handle of the previous run comes after its rows: read it before deciding to prepare again.
        self.finish_response().await?;
        // A recovered connection has none of the old handles.
        self.ensure_connected().await?;

        let mut calls = Vec::with_capacity(2);
        let prepared = self.prepared_handle(statement.id).cloned();
        let pending = match prepared {
            Some(prepared) if prepared.declarations == declarations => {
                let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecute));
                call.params.push(RpcParam::new("", prepared.handle));
                push_values(&mut call, values);
                calls.push(call);
                None
            }
            stale => {
                if let Some(stale) = stale {
                    // The parameter types changed: drop the old plan in the same request.
                    calls.push(unprepare_call(stale.handle));
                    self.forget_prepared(statement.id);
                }
                let mut call = RpcCall::new(RpcProc::Id(ProcId::SpPrepExec));
                call.params.push(RpcParam::output(
                    HANDLE_PARAM,
                    ParamValue::Typed {
                        type_info: TypeInfo::new(DataType::IntN, TypeLength::Byte(4)),
                        value: SqlValue::Null,
                    },
                ));
                call.params.push(RpcParam::new("", declarations.clone()));
                call.params.push(RpcParam::new("", statement.sql.clone()));
                push_values(&mut call, values);
                calls.push(call);
                Some(PendingPrepare {
                    statement: statement.id,
                    declarations,
                })
            }
        };

        self.rpc_batch_preparing(calls, pending).await
    }

    /// Runs a prepared statement and returns the number of rows affected by each statement.
    pub async fn execute_prepared(&mut self, statement: &Statement, params: &[&dyn ToSql]) -> Result<ExecuteResult> {
        self.query_prepared(statement, params)
            .await?
            .into_execute_result()
            .await
    }

    /// Releases the statement's plan on this connection, if it was prepared here.
    pub async fn unprepare(&mut self, statement: &Statement) -> Result<()> {
        let Some(prepared) = self.forget_prepared(statement.id) else {
            return Ok(());
        };
        self.rpc(unprepare_call(prepared.handle))
            .await?
            .into_execute_result()
            .await
            .map(|_| ())
    }
}

impl PendingPrepare {
    /// The handle carried by a RETURNVALUE token of the `sp_prepexec` call, if it is that token.
    pub(crate) fn handle_from(&self, value: &ReturnValue) -> Option<Option<(u64, PreparedHandle)>> {
        if !value.name.eq_ignore_ascii_case(HANDLE_PARAM) {
            return None;
        }
        let handle = match &value.value {
            SqlValue::Int(handle) => Some(*handle),
            _ => None,
        };
        Some(handle.map(|handle| {
            (
                self.statement,
                PreparedHandle {
                    handle,
                    declarations: self.declarations.clone(),
                },
            )
        }))
    }
}

fn declarations(values: &[SqlValue]) -> String {
    values
        .iter()
        .enumerate()
        .map(|(i, value)| format!("@P{} {}", i + 1, param_type_info(value).sql_type_name()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn push_values(call: &mut RpcCall<'_>, values: Vec<SqlValue>) {
    for (i, value) in values.into_iter().enumerate() {
        call.params.push(RpcParam::new(format!("@P{}", i + 1), value));
    }
}

fn unprepare_call(handle: i32) -> RpcCall<'static> {
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpUnprepare));
    call.params.push(RpcParam::new("", handle));
    call
}

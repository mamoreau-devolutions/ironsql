//! Query parameters.

use ironsql_pdu::rpc::{ProcId, RpcCall, RpcParam, RpcProc};
use ironsql_pdu::types::{SqlValue, param_type_info};

/// A Rust value usable as a query parameter.
///
/// Implemented for every type convertible into [`SqlValue`] (integers, floats, strings, byte buffers, decimals,
/// GUIDs, date and time types, vectors, and `Option` of those). `Sync`, so that request futures are `Send`.
pub trait ToSql: Sync {
    fn to_sql(&self) -> SqlValue;
}

impl<T: Clone + Into<SqlValue> + Sync> ToSql for T {
    fn to_sql(&self) -> SqlValue {
        self.clone().into()
    }
}

impl ToSql for str {
    fn to_sql(&self) -> SqlValue {
        SqlValue::String(self.to_owned())
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> SqlValue {
        SqlValue::Binary(self.to_vec())
    }
}

/// Builds an `sp_executesql` call; parameters are named `@P1`, `@P2`, ...
pub(crate) fn sp_executesql(sql: &str, params: &[&dyn ToSql]) -> RpcCall<'static> {
    let values: Vec<SqlValue> = params.iter().map(|p| p.to_sql()).collect();
    let declarations = values
        .iter()
        .enumerate()
        .map(|(i, value)| format!("@P{} {}", i + 1, param_type_info(value).sql_type_name()))
        .collect::<Vec<_>>()
        .join(", ");

    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params.push(RpcParam::new("", sql));
    call.params.push(RpcParam::new("", declarations));
    for (i, value) in values.into_iter().enumerate() {
        call.params.push(RpcParam::new(format!("@P{}", i + 1), value));
    }
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations() {
        let call = sp_executesql("SELECT @P1, @P2", &[&1i32, &"abc"]);
        assert_eq!(call.params.len(), 4);
        let ironsql_pdu::rpc::ParamValue::Value(SqlValue::String(decl)) = &call.params[1].value else {
            panic!("declarations must be a string");
        };
        assert_eq!(decl, "@P1 int, @P2 nvarchar(4000)");
    }
}

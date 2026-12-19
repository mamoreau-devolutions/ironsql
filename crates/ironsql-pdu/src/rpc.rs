//! RPC requests ([MS-TDS] 2.2.6.6).

use std::borrow::Cow;

use bitflags::bitflags;
use ironsql_core::{Encode, EncodeResult, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::{write_b_varchar, write_us_varchar};
use crate::tvp::TableValuedParameter;
use crate::types::{SqlValue, TypeInfo, encode_value, param_type_info};

/// Well-known system stored procedures that can be called by identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ProcId {
    SpCursor = 1,
    SpCursorOpen = 2,
    SpCursorPrepare = 3,
    SpCursorExecute = 4,
    SpCursorPrepExec = 5,
    SpCursorUnprepare = 6,
    SpCursorFetch = 7,
    SpCursorOption = 8,
    SpCursorClose = 9,
    SpExecuteSql = 10,
    SpPrepare = 11,
    SpExecute = 12,
    SpPrepExec = 13,
    SpPrepExecRpc = 14,
    SpUnprepare = 15,
}

/// The procedure called by an RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcProc<'a> {
    Id(ProcId),
    Name(Cow<'a, str>),
}

bitflags! {
    /// RPC `OptionFlags`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RpcOptions: u16 {
        const WITH_RECOMPILE = 0x0001;
        const NO_METADATA = 0x0002;
        const REUSE_METADATA = 0x0004;
    }

    /// Parameter `StatusFlags`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ParamStatus: u8 {
        /// Output parameter (passed by reference).
        const BY_REF = 0x01;
        /// Use the parameter's default value.
        const DEFAULT = 0x02;
        const ENCRYPTED = 0x08;
    }
}

/// The value of an RPC parameter.
#[derive(Debug, Clone, PartialEq)]
pub enum ParamValue {
    /// A value whose TDS type is inferred with [`param_type_info`].
    Value(SqlValue),
    /// A value sent with an explicit type.
    Typed { type_info: TypeInfo, value: SqlValue },
    /// A table-valued parameter.
    Table(TableValuedParameter),
}

impl ParamValue {
    /// The TYPE_INFO used on the wire (`None` for table-valued parameters).
    pub fn type_info(&self) -> Option<TypeInfo> {
        match self {
            Self::Value(value) => Some(param_type_info(value)),
            Self::Typed { type_info, .. } => Some(type_info.clone()),
            Self::Table(_) => None,
        }
    }
}

/// An RPC parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcParam {
    /// Parameter name including the `@` prefix, or empty for positional parameters.
    pub name: String,
    pub status: ParamStatus,
    pub value: ParamValue,
}

impl RpcParam {
    pub fn new(name: impl Into<String>, value: impl Into<SqlValue>) -> Self {
        Self {
            name: name.into(),
            status: ParamStatus::empty(),
            value: ParamValue::Value(value.into()),
        }
    }

    pub fn output(name: impl Into<String>, value: ParamValue) -> Self {
        Self {
            name: name.into(),
            status: ParamStatus::BY_REF,
            value,
        }
    }
}

/// A single procedure call (`RPCReqBatch`).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcCall<'a> {
    pub proc: RpcProc<'a>,
    pub options: RpcOptions,
    pub params: Vec<RpcParam>,
}

impl<'a> RpcCall<'a> {
    pub fn new(proc: RpcProc<'a>) -> Self {
        Self {
            proc,
            options: RpcOptions::empty(),
            params: Vec::new(),
        }
    }
}

/// An RPC request, possibly batching several calls.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest<'a> {
    pub headers: AllHeaders,
    pub calls: Vec<RpcCall<'a>>,
}

const NAME: &str = "RPCRequest";
const BATCH_FLAG: u8 = 0xFF;

impl Encode for RpcRequest<'_> {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.headers.encode(dst)?;
        for (i, call) in self.calls.iter().enumerate() {
            if i > 0 {
                dst.write_u8(BATCH_FLAG);
            }
            match &call.proc {
                RpcProc::Id(id) => {
                    dst.write_u16(0xFFFF);
                    dst.write_u16(*id as u16);
                }
                RpcProc::Name(name) => write_us_varchar(dst, name, NAME)?,
            }
            dst.write_u16(call.options.bits());
            for param in &call.params {
                write_b_varchar(dst, &param.name, NAME)?;
                dst.write_u8(param.status.bits());
                match &param.value {
                    ParamValue::Value(value) => {
                        let info = param_type_info(value);
                        info.encode(dst)?;
                        encode_value(dst, &info, value, false)?;
                    }
                    ParamValue::Typed { type_info, value } => {
                        type_info.encode(dst)?;
                        encode_value(dst, type_info, value, false)?;
                    }
                    ParamValue::Table(tvp) => tvp.encode(dst)?,
                }
            }
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        NAME
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::encode_vec;

    use super::*;

    #[test]
    fn sp_executesql() {
        let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
        call.params.push(RpcParam::new("", "select @p1"));
        call.params.push(RpcParam::new("", "@p1 int"));
        call.params.push(RpcParam::new("@p1", 5i32));
        let request = RpcRequest {
            headers: AllHeaders::default(),
            calls: vec![call],
        };
        let bytes = encode_vec(&request).unwrap();
        // ALL_HEADERS, then 0xFFFF 0x000A, options.
        assert_eq!(&bytes[22..28], &[0xFF, 0xFF, 0x0A, 0x00, 0x00, 0x00]);
        // Last parameter: name "@p1", status 0, INTN(4), value 5.
        assert_eq!(
            &bytes[bytes.len() - 15..],
            &[3, b'@', 0, b'p', 0, b'1', 0, 0, 0x26, 4, 4, 5, 0, 0, 0]
        );
    }
}

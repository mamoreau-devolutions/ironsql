//! RPC requests ([MS-TDS] 2.2.6.6).

use std::borrow::Cow;

use bitflags::bitflags;
use ironsql_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::{read_b_varchar, read_utf16, write_b_varchar, write_us_varchar};
use crate::tvp::TableValuedParameter;
use crate::types::{DataType, SqlValue, TypeInfo, decode_value_no_textptr, encode_value, param_type_info};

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

impl ProcId {
    pub fn from_u16(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::SpCursor,
            2 => Self::SpCursorOpen,
            3 => Self::SpCursorPrepare,
            4 => Self::SpCursorExecute,
            5 => Self::SpCursorPrepExec,
            6 => Self::SpCursorUnprepare,
            7 => Self::SpCursorFetch,
            8 => Self::SpCursorOption,
            9 => Self::SpCursorClose,
            10 => Self::SpExecuteSql,
            11 => Self::SpPrepare,
            12 => Self::SpExecute,
            13 => Self::SpPrepExec,
            14 => Self::SpPrepExecRpc,
            15 => Self::SpUnprepare,
            _ => return None,
        })
    }

    /// The procedure name, such as `sp_executesql`.
    pub fn name(self) -> &'static str {
        match self {
            Self::SpCursor => "sp_cursor",
            Self::SpCursorOpen => "sp_cursoropen",
            Self::SpCursorPrepare => "sp_cursorprepare",
            Self::SpCursorExecute => "sp_cursorexecute",
            Self::SpCursorPrepExec => "sp_cursorprepexec",
            Self::SpCursorUnprepare => "sp_cursorunprepare",
            Self::SpCursorFetch => "sp_cursorfetch",
            Self::SpCursorOption => "sp_cursoroption",
            Self::SpCursorClose => "sp_cursorclose",
            Self::SpExecuteSql => "sp_executesql",
            Self::SpPrepare => "sp_prepare",
            Self::SpExecute => "sp_execute",
            Self::SpPrepExec => "sp_prepexec",
            Self::SpPrepExecRpc => "sp_prepexecrpc",
            Self::SpUnprepare => "sp_unprepare",
        }
    }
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
    /// The value, if it is not a table-valued parameter.
    pub fn value(&self) -> Option<&SqlValue> {
        match self {
            Self::Value(value) | Self::Typed { value, .. } => Some(value),
            Self::Table(_) => None,
        }
    }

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

impl<'de> Decode<'de> for RpcRequest<'static> {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let headers = AllHeaders::decode(src)?;
        let mut calls = Vec::new();
        loop {
            let name_len = src.read_u16()?;
            let proc =
                if name_len == 0xFFFF {
                    let id = src.read_u16()?;
                    RpcProc::Id(ProcId::from_u16(id).ok_or_else(|| {
                        DecodeError::invalid_field(NAME, "ProcID", format!("unknown procedure id {id}"))
                    })?)
                } else {
                    RpcProc::Name(Cow::Owned(read_utf16(src, usize::from(name_len))?))
                };
            let options = RpcOptions::from_bits_retain(src.read_u16()?);
            let mut params = Vec::new();
            while !src.is_empty() && src.peek_u8()? != BATCH_FLAG {
                let name = read_b_varchar(src)?;
                let status = ParamStatus::from_bits_retain(src.read_u8()?);
                if status.contains(ParamStatus::ENCRYPTED) {
                    return Err(DecodeError::unsupported(NAME, "encrypted parameters"));
                }
                let value = if src.peek_u8()? == DataType::Tvp as u8 {
                    ParamValue::Table(TableValuedParameter::decode(src)?)
                } else {
                    let type_info = TypeInfo::decode(src)?;
                    let value = decode_value_no_textptr(src, &type_info)?;
                    ParamValue::Typed { type_info, value }
                };
                params.push(RpcParam { name, status, value });
            }
            calls.push(RpcCall { proc, options, params });
            if src.is_empty() {
                break;
            }
            src.advance(1)?; // BatchFlag
        }
        Ok(Self { headers, calls })
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::{decode_exact, encode_vec};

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

    #[test]
    fn decode_batched_calls() {
        let mut first = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
        first.params.push(RpcParam::new("", "select @p1"));
        first.params.push(RpcParam::new("", "@p1 int"));
        first
            .params
            .push(RpcParam::output("@p1", ParamValue::Value(SqlValue::Int(5))));
        let mut second = RpcCall::new(RpcProc::Name(Cow::Borrowed("dbo.proc")));
        second.options = RpcOptions::WITH_RECOMPILE;
        second.params.push(RpcParam::new("@x", SqlValue::Null));
        let mut tvp = TableValuedParameter::new(
            "dbo.Ids",
            vec![crate::tvp::TvpColumn {
                type_info: param_type_info(&SqlValue::Int(0)),
                nullable: true,
                default: false,
            }],
        );
        tvp.rows = vec![vec![SqlValue::Int(1)], vec![SqlValue::Null]];
        second.params.push(RpcParam {
            name: "@ids".to_owned(),
            status: ParamStatus::empty(),
            value: ParamValue::Table(tvp.clone()),
        });
        let request = RpcRequest {
            headers: AllHeaders::with_transaction(9),
            calls: vec![first, second],
        };
        let decoded = decode_exact::<RpcRequest<'static>>(&encode_vec(&request).unwrap()).unwrap();

        assert_eq!(decoded.headers, request.headers);
        assert_eq!(decoded.calls.len(), 2);
        assert_eq!(decoded.calls[0].proc, RpcProc::Id(ProcId::SpExecuteSql));
        let values = decoded.calls[0]
            .params
            .iter()
            .map(|p| p.value.value().cloned())
            .collect::<Vec<_>>();
        assert_eq!(values[2], Some(SqlValue::Int(5)));
        assert_eq!(decoded.calls[0].params[2].status, ParamStatus::BY_REF);
        assert_eq!(decoded.calls[1].proc, RpcProc::Name(Cow::Borrowed("dbo.proc")));
        assert_eq!(decoded.calls[1].options, RpcOptions::WITH_RECOMPILE);
        assert_eq!(decoded.calls[1].params[1].value, ParamValue::Table(tvp));
    }
}

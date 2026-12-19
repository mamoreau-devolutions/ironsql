//! COLMETADATA ([MS-TDS] 2.2.7.4) and RETURNVALUE ([MS-TDS] 2.2.7.19).

use bitflags::bitflags;
use ironsql_core::{DecodeError, DecodeResult, ReadCursor};

use crate::string::{read_b_varchar, read_us_varchar};
use crate::types::{SqlValue, TypeInfo, decode_value_no_textptr};

bitflags! {
    /// Column `Flags` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ColumnFlags: u16 {
        const NULLABLE = 0x0001;
        const CASE_SENSITIVE = 0x0002;
        const UPDATEABLE_READ_WRITE = 0x0004;
        const UPDATEABLE_UNKNOWN = 0x0008;
        const IDENTITY = 0x0010;
        const COMPUTED = 0x0020;
        const FIXED_LEN_CLR_TYPE = 0x0100;
        const SPARSE_COLUMN_SET = 0x0400;
        const ENCRYPTED = 0x0800;
        const HIDDEN = 0x2000;
        const KEY = 0x4000;
        const NULLABLE_UNKNOWN = 0x8000;
    }
}

/// Metadata of a result set column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnMetadata {
    pub name: String,
    pub user_type: u32,
    pub flags: ColumnFlags,
    pub type_info: TypeInfo,
    /// Multi-part base table name, for text, ntext and image columns.
    pub table_name: Option<Vec<String>>,
}

impl ColumnMetadata {
    pub fn is_nullable(&self) -> bool {
        self.flags.contains(ColumnFlags::NULLABLE)
    }
}

/// Decodes the body of a COLMETADATA token. Returns `None` for `NoMetaData`.
pub(crate) fn decode_colmetadata(src: &mut ReadCursor<'_>, wide: bool) -> DecodeResult<Option<Vec<ColumnMetadata>>> {
    let count = src.read_u16()?;
    if count == 0xFFFF {
        return Ok(None);
    }
    let mut columns = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let user_type = if wide {
            src.read_u32()?
        } else {
            u32::from(src.read_u16()?)
        };
        let flags = ColumnFlags::from_bits_retain(src.read_u16()?);
        if flags.contains(ColumnFlags::ENCRYPTED) {
            return Err(DecodeError::unsupported(
                "COLMETADATA",
                "Always Encrypted columns (COLUMNENCRYPTION was not negotiated)",
            ));
        }
        let type_info = TypeInfo::decode(src)?;
        let table_name = if type_info.ty.is_text_ptr_type() {
            let parts = src.read_u8()?;
            let mut names = Vec::with_capacity(usize::from(parts));
            for _ in 0..parts {
                names.push(read_us_varchar(src)?);
            }
            Some(names)
        } else {
            None
        };
        let name = read_b_varchar(src)?;
        columns.push(ColumnMetadata {
            name,
            user_type,
            flags,
            type_info,
            table_name,
        });
    }
    Ok(Some(columns))
}

/// RETURNVALUE `Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnValueStatus {
    /// Output parameter of a stored procedure.
    OutputParameter,
    /// Return value of a user-defined function.
    UdfReturnValue,
    Other(u8),
}

/// An output parameter or UDF return value.
#[derive(Debug, Clone, PartialEq)]
pub struct ReturnValue {
    pub ordinal: u16,
    pub name: String,
    pub status: ReturnValueStatus,
    pub user_type: u32,
    pub flags: ColumnFlags,
    pub type_info: TypeInfo,
    pub value: SqlValue,
}

impl ReturnValue {
    pub(crate) fn decode(src: &mut ReadCursor<'_>, wide: bool) -> DecodeResult<Self> {
        let ordinal = src.read_u16()?;
        let name = read_b_varchar(src)?;
        let status = match src.read_u8()? {
            0x01 => ReturnValueStatus::OutputParameter,
            0x02 => ReturnValueStatus::UdfReturnValue,
            other => ReturnValueStatus::Other(other),
        };
        let user_type = if wide {
            src.read_u32()?
        } else {
            u32::from(src.read_u16()?)
        };
        let flags = ColumnFlags::from_bits_retain(src.read_u16()?);
        if flags.contains(ColumnFlags::ENCRYPTED) {
            return Err(DecodeError::unsupported("RETURNVALUE", "encrypted parameters"));
        }
        let type_info = TypeInfo::decode(src)?;
        let value = decode_value_no_textptr(src, &type_info)?;
        Ok(Self {
            ordinal,
            name,
            status,
            user_type,
            flags,
            type_info,
            value,
        })
    }
}

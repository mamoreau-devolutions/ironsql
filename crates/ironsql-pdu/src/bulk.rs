//! Bulk load (`INSERT BULK`) data stream ([MS-TDS] 2.2.6.1).

use ironsql_core::{EncodeError, EncodeResult, WriteBuf};

use crate::string::{utf16_bytes, write_b_varchar};
use crate::token::{ColumnFlags, Done, DoneStatus, token_type};
use crate::types::{SqlValue, TypeInfo, TypeLength, encode_value};

const NAME: &str = "BulkLoadBCP";

/// A destination column of a bulk load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkColumn {
    pub name: String,
    pub type_info: TypeInfo,
    pub flags: ColumnFlags,
}

/// Writes the COLMETADATA token describing the bulk load columns.
pub fn encode_bulk_metadata(dst: &mut WriteBuf, columns: &[BulkColumn]) -> EncodeResult<()> {
    dst.write_u8(token_type::COLMETADATA);
    dst.write_u16(u16::try_from(columns.len()).map_err(|_| EncodeError::invalid_field(NAME, "Count", "too many"))?);
    for column in columns {
        dst.write_u32(0); // UserType
        dst.write_u16(column.flags.bits());
        column.type_info.encode(dst)?;
        if column.type_info.ty.is_text_ptr_type() {
            // TableName: a single-part dummy name, the server ignores it for bulk load.
            dst.write_u8(1);
            let name = utf16_bytes(&column.name);
            dst.write_u16(u16::try_from(name.len() / 2).unwrap_or(0));
            dst.write_slice(&name);
        }
        write_b_varchar(dst, &column.name, NAME)?;
    }
    Ok(())
}

/// Writes a ROW token for a bulk load.
pub fn encode_bulk_row(dst: &mut WriteBuf, columns: &[BulkColumn], row: &[SqlValue]) -> EncodeResult<()> {
    if row.len() != columns.len() {
        return Err(EncodeError::invalid_field(
            NAME,
            "ROW",
            format!("row has {} values, expected {}", row.len(), columns.len()),
        ));
    }
    dst.write_u8(token_type::ROW);
    for (column, value) in columns.iter().zip(row) {
        encode_value(dst, &column.type_info, value, true)?;
    }
    Ok(())
}

/// Writes the final DONE token of a bulk load.
pub fn encode_bulk_done(dst: &mut WriteBuf, rows: u64) {
    Done {
        status: DoneStatus::COUNT,
        cur_cmd: 0,
        row_count: rows,
    }
    .encode(dst);
}

/// Adapts a server-reported column type to one accepted in a bulk load stream.
///
/// Fixed-length types become their nullable counterparts so that NULL values can be sent.
pub fn bulk_type_info(info: &TypeInfo) -> TypeInfo {
    use crate::types::DataType as T;
    let byte = |ty: T, n: u8| TypeInfo {
        length: TypeLength::Byte(n),
        ty,
        ..info.clone()
    };
    match info.ty {
        T::Int1 => byte(T::IntN, 1),
        T::Int2 => byte(T::IntN, 2),
        T::Int4 => byte(T::IntN, 4),
        T::Int8 => byte(T::IntN, 8),
        T::Bit => byte(T::BitN, 1),
        T::Flt4 => byte(T::FltN, 4),
        T::Flt8 => byte(T::FltN, 8),
        T::Money => byte(T::MoneyN, 8),
        T::Money4 => byte(T::MoneyN, 4),
        T::DateTime => byte(T::DateTimN, 8),
        T::DateTim4 => byte(T::DateTimN, 4),
        T::Decimal => byte(T::DecimalN, 17),
        T::Numeric => byte(T::NumericN, 17),
        // XML is sent as nvarchar(max) and UDTs as varbinary(max) in bulk load.
        T::Xml => TypeInfo {
            collation: Some(crate::types::Collation::default()),
            ..TypeInfo::new(T::NVarChar, TypeLength::Plp)
        },
        T::Udt => TypeInfo::new(T::BigVarBinary, TypeLength::Plp),
        _ => info.clone(),
    }
}

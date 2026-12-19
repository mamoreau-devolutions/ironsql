//! Table-valued parameters ([MS-TDS] 2.2.5.5.5).

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, write_b_varchar};
use crate::types::{DataType, SqlValue, TypeInfo, decode_value_no_textptr, encode_value};

const TVP_ROW_TOKEN: u8 = 0x01;
const TVP_END_TOKEN: u8 = 0x00;
const TVP_ORDER_UNIQUE_TOKEN: u8 = 0x10;
const NAME: &str = "TVP";

/// A column of a table-valued parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvpColumn {
    pub type_info: TypeInfo,
    pub nullable: bool,
    /// The column uses its default value: no data is sent for it.
    pub default: bool,
}

/// Ordering and uniqueness hint for one column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TvpOrder {
    /// 1-based column ordinal.
    pub column: u16,
    pub ascending: bool,
    pub descending: bool,
    pub unique: bool,
}

/// A table-valued parameter value.
#[derive(Debug, Clone, PartialEq)]
pub struct TableValuedParameter {
    pub db_name: String,
    pub schema: String,
    /// The table type name.
    pub type_name: String,
    pub columns: Vec<TvpColumn>,
    pub order: Vec<TvpOrder>,
    pub rows: Vec<Vec<SqlValue>>,
}

impl TableValuedParameter {
    pub fn new(type_name: impl Into<String>, columns: Vec<TvpColumn>) -> Self {
        Self {
            db_name: String::new(),
            schema: String::new(),
            type_name: type_name.into(),
            columns,
            order: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Decodes a TVP_TYPE_INFO and its rows. Values of default columns are `Null`.
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let ty = src.read_u8()?;
        if ty != DataType::Tvp as u8 {
            return Err(DecodeError::invalid_field(
                NAME,
                "TVPTYPE",
                format!("{ty:#04x} is not a TVP"),
            ));
        }
        let db_name = read_b_varchar(src)?;
        let schema = read_b_varchar(src)?;
        let type_name = read_b_varchar(src)?;

        let count = src.read_u16()?;
        let mut columns = Vec::new();
        if count != 0xFFFF {
            for _ in 0..count {
                let _user_type = src.read_u32()?;
                let flags = src.read_u16()?;
                let type_info = TypeInfo::decode(src)?;
                let _name = read_b_varchar(src)?;
                columns.push(TvpColumn {
                    type_info,
                    nullable: flags & 0x0001 != 0,
                    default: flags & 0x0200 != 0,
                });
            }
        }

        let mut order = Vec::new();
        loop {
            match src.read_u8()? {
                TVP_END_TOKEN => break,
                TVP_ORDER_UNIQUE_TOKEN => {
                    for _ in 0..src.read_u16()? {
                        let column = src.read_u16()?;
                        let flags = src.read_u8()?;
                        order.push(TvpOrder {
                            column,
                            ascending: flags & 0x01 != 0,
                            descending: flags & 0x02 != 0,
                            unique: flags & 0x04 != 0,
                        });
                    }
                }
                0x11 => {
                    // TVP_COLUMN_ORDERING: not kept.
                    let n = src.read_u16()?;
                    src.advance(usize::from(n) * 2)?;
                }
                other => {
                    return Err(DecodeError::invalid_field(
                        NAME,
                        "TVP_TOKEN",
                        format!("unknown token {other:#04x}"),
                    ));
                }
            }
        }

        let mut rows = Vec::new();
        loop {
            match src.read_u8()? {
                TVP_END_TOKEN => break,
                TVP_ROW_TOKEN => {
                    let mut row = Vec::with_capacity(columns.len());
                    for column in &columns {
                        row.push(if column.default {
                            SqlValue::Null
                        } else {
                            decode_value_no_textptr(src, &column.type_info)?
                        });
                    }
                    rows.push(row);
                }
                other => {
                    return Err(DecodeError::invalid_field(
                        NAME,
                        "TVP_ROW",
                        format!("unknown token {other:#04x}"),
                    ));
                }
            }
        }

        Ok(Self {
            db_name,
            schema,
            type_name,
            columns,
            order,
            rows,
        })
    }

    /// Encodes the TVP_TYPE_INFO, including the rows.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(DataType::Tvp as u8);
        write_b_varchar(dst, &self.db_name, NAME)?;
        write_b_varchar(dst, &self.schema, NAME)?;
        write_b_varchar(dst, &self.type_name, NAME)?;

        if self.columns.is_empty() {
            dst.write_u16(0xFFFF);
        } else {
            dst.write_u16(
                u16::try_from(self.columns.len())
                    .map_err(|_| EncodeError::invalid_field(NAME, "Count", "too many columns"))?,
            );
            for column in &self.columns {
                dst.write_u32(0); // UserType
                let mut flags = 0u16;
                if column.nullable {
                    flags |= 0x0001;
                }
                if column.default {
                    flags |= 0x0200;
                }
                dst.write_u16(flags);
                column.type_info.encode(dst)?;
                // Column names must be empty in TVP metadata.
                dst.write_u8(0);
            }
        }

        if !self.order.is_empty() {
            dst.write_u8(TVP_ORDER_UNIQUE_TOKEN);
            dst.write_u16(u16::try_from(self.order.len()).unwrap_or(u16::MAX));
            for order in &self.order {
                dst.write_u16(order.column);
                let mut flags = 0u8;
                if order.ascending {
                    flags |= 0x01;
                }
                if order.descending {
                    flags |= 0x02;
                }
                if order.unique {
                    flags |= 0x04;
                }
                dst.write_u8(flags);
            }
        }
        dst.write_u8(TVP_END_TOKEN);

        for row in &self.rows {
            if row.len() != self.columns.len() {
                return Err(EncodeError::invalid_field(
                    NAME,
                    "TVP_ROW",
                    format!("row has {} values, expected {}", row.len(), self.columns.len()),
                ));
            }
            dst.write_u8(TVP_ROW_TOKEN);
            for (column, value) in self.columns.iter().zip(row) {
                if !column.default {
                    encode_value(dst, &column.type_info, value, false)?;
                }
            }
        }
        dst.write_u8(TVP_END_TOKEN);
        Ok(())
    }
}

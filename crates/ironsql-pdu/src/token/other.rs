//! ORDER, TABNAME, COLINFO, SESSIONSTATE and DATACLASSIFICATION.

use ironsql_core::{DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, read_us_varchar};

pub(crate) fn decode_order(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<u16>> {
    let len = usize::from(src.read_u16()?);
    let mut body = src.split(len)?;
    let mut columns = Vec::with_capacity(len / 2);
    while !body.is_empty() {
        columns.push(body.read_u16()?);
    }
    Ok(columns)
}

pub(crate) fn decode_tabname(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<Vec<String>>> {
    let len = usize::from(src.read_u16()?);
    let mut body = src.split(len)?;
    let mut tables = Vec::new();
    while !body.is_empty() {
        let parts = body.read_u8()?;
        let mut name = Vec::with_capacity(usize::from(parts));
        for _ in 0..parts {
            name.push(read_us_varchar(&mut body)?);
        }
        tables.push(name);
    }
    Ok(tables)
}

/// Browse-mode column information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColInfo {
    pub column: u8,
    pub table: u8,
    /// 0x04 EXPRESSION, 0x08 KEY, 0x10 HIDDEN, 0x20 DIFFERENT_NAME.
    pub status: u8,
    pub base_name: Option<String>,
}

pub(crate) fn decode_colinfo(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<ColInfo>> {
    let len = usize::from(src.read_u16()?);
    let mut body = src.split(len)?;
    let mut columns = Vec::new();
    while !body.is_empty() {
        let column = body.read_u8()?;
        let table = body.read_u8()?;
        let status = body.read_u8()?;
        let base_name = if status & 0x20 != 0 {
            Some(read_b_varchar(&mut body)?)
        } else {
            None
        };
        columns.push(ColInfo {
            column,
            table,
            status,
            base_name,
        });
    }
    Ok(columns)
}

/// One `SessionStateData` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStateEntry {
    pub id: u8,
    pub value: Vec<u8>,
}

/// Session state update ([MS-TDS] 2.2.7.21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    pub sequence: u32,
    pub recoverable: bool,
    pub entries: Vec<SessionStateEntry>,
}

impl SessionState {
    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let len = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        let mut body = src.split(len)?;
        let sequence = body.read_u32()?;
        let recoverable = body.read_u8()? & 0x01 != 0;
        Ok(Self {
            sequence,
            recoverable,
            entries: decode_state_set(&mut body)?,
        })
    }

    /// Writes the SESSIONSTATE token.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(super::token_type::SESSIONSTATE);
        let start = dst.len();
        dst.write_u32(0);
        dst.write_u32(self.sequence);
        dst.write_u8(u8::from(self.recoverable));
        encode_state_set(dst, &self.entries)?;
        let len = u32::try_from(dst.len() - start - 4)
            .map_err(|_| EncodeError::invalid_field("SESSIONSTATE", "Length", "too long"))?;
        dst.patch_u32(start, len);
        Ok(())
    }
}

/// Reads a `SessionStateDataSet`: entries up to the end of `src`.
pub fn decode_state_set(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<SessionStateEntry>> {
    let mut entries = Vec::new();
    while !src.is_empty() {
        let id = src.read_u8()?;
        let short = src.read_u8()?;
        let value_len = if short == 0xFF {
            usize::try_from(src.read_u32()?).unwrap_or(usize::MAX)
        } else {
            usize::from(short)
        };
        entries.push(SessionStateEntry {
            id,
            value: src.read_slice(value_len)?.to_vec(),
        });
    }
    Ok(entries)
}

/// Writes a `SessionStateDataSet`.
pub fn encode_state_set(dst: &mut WriteBuf, entries: &[SessionStateEntry]) -> EncodeResult<()> {
    for entry in entries {
        dst.write_u8(entry.id);
        match u8::try_from(entry.value.len()) {
            Ok(len) if len < 0xFF => dst.write_u8(len),
            _ => {
                dst.write_u8(0xFF);
                dst.write_u32(
                    u32::try_from(entry.value.len())
                        .map_err(|_| EncodeError::invalid_field("SessionStateData", "StateLen", "too long"))?,
                );
            }
        }
        dst.write_slice(&entry.value);
    }
    Ok(())
}

/// A sensitivity label or information type (name and identifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivityLabel {
    pub name: String,
    pub id: String,
}

/// A label/information type pair applying to a column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivityProperty {
    /// Index into [`DataClassification::labels`], if any.
    pub label: Option<u16>,
    /// Index into [`DataClassification::information_types`], if any.
    pub information_type: Option<u16>,
    pub rank: Option<i32>,
}

/// Sensitivity properties of one result set column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSensitivity {
    pub properties: Vec<SensitivityProperty>,
}

/// Data classification of a result set ([MS-TDS] 2.2.7.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataClassification {
    pub labels: Vec<SensitivityLabel>,
    pub information_types: Vec<SensitivityLabel>,
    pub rank: Option<i32>,
    pub columns: Vec<ColumnSensitivity>,
}

fn read_labels(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<SensitivityLabel>> {
    let count = src.read_u16()?;
    let mut labels = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        labels.push(SensitivityLabel {
            name: read_b_varchar(src)?,
            id: read_b_varchar(src)?,
        });
    }
    Ok(labels)
}

fn index(value: u16) -> Option<u16> {
    (value != u16::MAX).then_some(value)
}

impl DataClassification {
    pub(crate) fn decode(src: &mut ReadCursor<'_>, version: u8) -> DecodeResult<Self> {
        let with_rank = version >= 2;
        let labels = read_labels(src)?;
        let information_types = read_labels(src)?;
        let rank = if with_rank { Some(src.read_i32()?) } else { None };
        let column_count = src.read_u16()?;
        let mut columns = Vec::with_capacity(usize::from(column_count));
        for _ in 0..column_count {
            let count = src.read_u16()?;
            let mut properties = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let label = index(src.read_u16()?);
                let information_type = index(src.read_u16()?);
                let rank = if with_rank { Some(src.read_i32()?) } else { None };
                properties.push(SensitivityProperty {
                    label,
                    information_type,
                    rank,
                });
            }
            columns.push(ColumnSensitivity { properties });
        }
        Ok(Self {
            labels,
            information_types,
            rank,
            columns,
        })
    }
}

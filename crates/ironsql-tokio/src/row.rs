//! Result rows and conversions to Rust types.

use std::sync::Arc;

use ironsql_pdu::token::ColumnMetadata;
use ironsql_pdu::types::{
    Date, DateTime, DateTime2, DateTimeOffset, Decimal, Guid, Money, SmallDateTime, SqlValue, Time, Vector,
};

use crate::{Error, Result};

/// A row of a result set.
#[derive(Debug, Clone)]
pub struct Row {
    columns: Arc<[ColumnMetadata]>,
    values: Vec<SqlValue>,
}

impl Row {
    pub(crate) fn new(columns: Arc<[ColumnMetadata]>, values: Vec<SqlValue>) -> Self {
        Self { columns, values }
    }

    pub fn columns(&self) -> &[ColumnMetadata] {
        &self.columns
    }

    pub fn values(&self) -> &[SqlValue] {
        &self.values
    }

    pub fn into_values(self) -> Vec<SqlValue> {
        self.values
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The raw value of a column, by position or name.
    pub fn value(&self, index: impl ColumnIndex) -> Option<&SqlValue> {
        index.index(&self.columns).and_then(|i| self.values.get(i))
    }

    /// Converts a column, by position or name. Use `Option<T>` for nullable columns.
    pub fn get<'a, T: FromSql<'a>>(&'a self, index: impl ColumnIndex) -> Result<T> {
        let i = index
            .index(&self.columns)
            .ok_or_else(|| Error::Usage(format!("no column {}", index.describe())))?;
        let value = self
            .values
            .get(i)
            .ok_or_else(|| Error::Usage(format!("no value for column {}", index.describe())))?;
        T::from_sql(value).map_err(|e| match e {
            Error::Conversion(reason) => Error::Conversion(format!("column {}: {reason}", index.describe())),
            other => other,
        })
    }
}

/// A way to designate a column: its position (`usize`) or name (`&str`, case-insensitive).
pub trait ColumnIndex {
    fn index(&self, columns: &[ColumnMetadata]) -> Option<usize>;
    fn describe(&self) -> String;
}

impl ColumnIndex for usize {
    fn index(&self, columns: &[ColumnMetadata]) -> Option<usize> {
        (*self < columns.len()).then_some(*self)
    }

    fn describe(&self) -> String {
        format!("#{self}")
    }
}

impl ColumnIndex for &str {
    fn index(&self, columns: &[ColumnMetadata]) -> Option<usize> {
        columns
            .iter()
            .position(|c| c.name == *self)
            .or_else(|| columns.iter().position(|c| c.name.eq_ignore_ascii_case(self)))
    }

    fn describe(&self) -> String {
        format!("`{self}`")
    }
}

/// Conversion from a SQL value.
pub trait FromSql<'a>: Sized {
    fn from_sql(value: &'a SqlValue) -> Result<Self>;
}

fn mismatch<T>(value: &SqlValue, target: &str) -> Result<T> {
    let what = match value {
        SqlValue::Null => "NULL",
        _ => "a value",
    };
    Err(Error::Conversion(format!(
        "cannot convert {what} ({value:?}) to {target}"
    )))
}

fn unwrap_variant(value: &SqlValue) -> &SqlValue {
    match value {
        SqlValue::Variant(inner) => inner,
        other => other,
    }
}

impl<'a, T: FromSql<'a>> FromSql<'a> for Option<T> {
    fn from_sql(value: &'a SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Null => Ok(None),
            _ => T::from_sql(value).map(Some),
        }
    }
}

impl<'a> FromSql<'a> for &'a SqlValue {
    fn from_sql(value: &'a SqlValue) -> Result<Self> {
        Ok(value)
    }
}

impl FromSql<'_> for SqlValue {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        Ok(value.clone())
    }
}

macro_rules! int_from_sql {
    ($($ty:ty),*) => {
        $(impl FromSql<'_> for $ty {
            fn from_sql(value: &SqlValue) -> Result<Self> {
                let v: i128 = match unwrap_variant(value) {
                    SqlValue::Bit(v) => i128::from(*v),
                    SqlValue::TinyInt(v) => i128::from(*v),
                    SqlValue::SmallInt(v) => i128::from(*v),
                    SqlValue::Int(v) => i128::from(*v),
                    SqlValue::BigInt(v) => i128::from(*v),
                    SqlValue::Decimal(d) if d.scale == 0 => d.value,
                    other => return mismatch(other, stringify!($ty)),
                };
                <$ty>::try_from(v).map_err(|_| Error::Conversion(format!("{v} does not fit in {}", stringify!($ty))))
            }
        })*
    };
}

int_from_sql!(u8, i16, i32, i64, u16, u32, u64, i128);

impl FromSql<'_> for bool {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Bit(v) => Ok(*v),
            SqlValue::TinyInt(v) => Ok(*v != 0),
            SqlValue::SmallInt(v) => Ok(*v != 0),
            SqlValue::Int(v) => Ok(*v != 0),
            SqlValue::BigInt(v) => Ok(*v != 0),
            other => mismatch(other, "bool"),
        }
    }
}

impl FromSql<'_> for f32 {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Real(v) => Ok(*v),
            other => mismatch(other, "f32"),
        }
    }
}

impl FromSql<'_> for f64 {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Real(v) => Ok(f64::from(*v)),
            SqlValue::Float(v) => Ok(*v),
            SqlValue::Decimal(d) => Ok(d.to_f64()),
            SqlValue::Money(m) | SqlValue::SmallMoney(m) => Ok(m.to_decimal().to_f64()),
            SqlValue::TinyInt(v) => Ok(f64::from(*v)),
            SqlValue::SmallInt(v) => Ok(f64::from(*v)),
            SqlValue::Int(v) => Ok(f64::from(*v)),
            other => mismatch(other, "f64"),
        }
    }
}

impl<'a> FromSql<'a> for &'a str {
    fn from_sql(value: &'a SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::String(s) | SqlValue::Xml(s) | SqlValue::Json(s) => Ok(s),
            other => mismatch(other, "&str"),
        }
    }
}

impl FromSql<'_> for String {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        <&str>::from_sql(value).map(str::to_owned)
    }
}

impl<'a> FromSql<'a> for &'a [u8] {
    fn from_sql(value: &'a SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Binary(b) | SqlValue::Udt(b) => Ok(b),
            other => mismatch(other, "&[u8]"),
        }
    }
}

impl FromSql<'_> for Vec<u8> {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        <&[u8]>::from_sql(value).map(<[u8]>::to_vec)
    }
}

impl FromSql<'_> for Decimal {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Decimal(d) => Ok(*d),
            SqlValue::Money(m) | SqlValue::SmallMoney(m) => Ok(m.to_decimal()),
            SqlValue::TinyInt(v) => Ok(Decimal::new(i128::from(*v), 0)),
            SqlValue::SmallInt(v) => Ok(Decimal::new(i128::from(*v), 0)),
            SqlValue::Int(v) => Ok(Decimal::new(i128::from(*v), 0)),
            SqlValue::BigInt(v) => Ok(Decimal::new(i128::from(*v), 0)),
            other => mismatch(other, "Decimal"),
        }
    }
}

impl FromSql<'_> for Money {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::Money(m) | SqlValue::SmallMoney(m) => Ok(*m),
            other => mismatch(other, "Money"),
        }
    }
}

impl FromSql<'_> for DateTime2 {
    fn from_sql(value: &SqlValue) -> Result<Self> {
        match unwrap_variant(value) {
            SqlValue::DateTime2(v) => Ok(*v),
            SqlValue::DateTime(v) => Ok(v.to_datetime2()),
            SqlValue::SmallDateTime(v) => Ok(v.to_datetime2()),
            other => mismatch(other, "DateTime2"),
        }
    }
}

macro_rules! simple_from_sql {
    ($($ty:ident),*) => {
        $(impl FromSql<'_> for $ty {
            fn from_sql(value: &SqlValue) -> Result<Self> {
                match unwrap_variant(value) {
                    SqlValue::$ty(v) => Ok(v.clone()),
                    other => mismatch(other, stringify!($ty)),
                }
            }
        })*
    };
}

simple_from_sql!(Guid, Date, Time, DateTimeOffset, DateTime, SmallDateTime, Vector);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(i64::from_sql(&SqlValue::Int(5)).ok(), Some(5));
        assert_eq!(u8::from_sql(&SqlValue::Int(300)).ok(), None);
        assert_eq!(Option::<i32>::from_sql(&SqlValue::Null).ok(), Some(None));
        assert!(i32::from_sql(&SqlValue::Null).is_err());
        assert_eq!(
            <&str>::from_sql(&SqlValue::Variant(Box::new(SqlValue::String("x".to_owned())))).ok(),
            Some("x")
        );
    }
}

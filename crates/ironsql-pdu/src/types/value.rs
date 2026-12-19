//! Decoded SQL Server values.

use core::fmt;
use core::str::FromStr;

use super::temporal::{Date, DateTime, DateTime2, DateTimeOffset, SmallDateTime, Time};

/// An exact numeric (`decimal(p, s)` / `numeric(p, s)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Decimal {
    /// The value multiplied by `10^scale`.
    pub value: i128,
    pub precision: u8,
    pub scale: u8,
}

impl Decimal {
    pub const MAX_PRECISION: u8 = 38;

    /// Creates a decimal with the smallest precision able to hold `value`.
    pub fn new(value: i128, scale: u8) -> Self {
        let digits = u8::try_from(value.unsigned_abs().checked_ilog10().map_or(1, |d| d + 1)).unwrap_or(38);
        Self {
            value,
            precision: digits.max(scale).clamp(1, Self::MAX_PRECISION),
            scale,
        }
    }

    /// Wire size of the magnitude for a precision (4, 8, 12 or 16 bytes).
    pub fn magnitude_size(precision: u8) -> usize {
        match precision {
            0..=9 => 4,
            10..=19 => 8,
            20..=28 => 12,
            _ => 16,
        }
    }

    /// Converts to `f64` (lossy).
    #[expect(
        clippy::cast_precision_loss,
        reason = "conversion to floating point is lossy by design"
    )]
    pub fn to_f64(self) -> f64 {
        self.value as f64 / 10f64.powi(i32::from(self.scale))
    }

    /// Changes the scale, truncating extra fractional digits.
    pub fn rescale(self, scale: u8) -> Option<Self> {
        let value = if scale >= self.scale {
            self.value
                .checked_mul(10i128.checked_pow(u32::from(scale - self.scale))?)?
        } else {
            self.value / 10i128.pow(u32::from(self.scale - scale))
        };
        Some(Self {
            value,
            precision: self.precision.max(scale),
            scale,
        })
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.value < 0 { "-" } else { "" };
        let abs = self.value.unsigned_abs();
        if self.scale == 0 {
            return write!(f, "{sign}{abs}");
        }
        let unit = 10u128.pow(u32::from(self.scale));
        write!(
            f,
            "{sign}{}.{:0width$}",
            abs / unit,
            abs % unit,
            width = usize::from(self.scale)
        )
    }
}

/// Error returned when parsing a value from a string fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseValueError(&'static str);

impl fmt::Display for ParseValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParseValueError {}

impl FromStr for Decimal {
    type Err = ParseValueError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (negative, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s.strip_prefix('+').unwrap_or(s)),
        };
        let (int_part, frac_part) = digits.split_once('.').unwrap_or((digits, ""));
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(ParseValueError("empty decimal"));
        }
        let scale = u8::try_from(frac_part.len()).map_err(|_| ParseValueError("too many fractional digits"))?;
        if scale > Self::MAX_PRECISION {
            return Err(ParseValueError("too many fractional digits"));
        }
        let mut value: i128 = 0;
        for c in int_part.chars().chain(frac_part.chars()) {
            let d = c.to_digit(10).ok_or(ParseValueError("invalid digit"))?;
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(d)))
                .ok_or(ParseValueError("decimal overflow"))?;
        }
        if negative {
            value = -value;
        }
        let decimal = Self::new(value, scale);
        if decimal.precision > Self::MAX_PRECISION {
            return Err(ParseValueError("precision greater than 38"));
        }
        Ok(decimal)
    }
}

/// A `money` or `smallmoney` value, in ten-thousandths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Money(pub i64);

impl Money {
    pub fn to_decimal(self) -> Decimal {
        Decimal {
            value: i128::from(self.0),
            precision: 19,
            scale: 4,
        }
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_decimal().fmt(f)
    }
}

/// A `uniqueidentifier`, stored in wire byte order.
///
/// The first three groups are little-endian on the wire, as in the Windows `GUID` structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Builds a GUID from its canonical (RFC 4122, big-endian) byte representation.
    pub fn from_rfc4122_bytes(b: [u8; 16]) -> Self {
        Self([
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        ])
    }

    /// Returns the canonical (RFC 4122, big-endian) byte representation.
    pub fn to_rfc4122_bytes(self) -> [u8; 16] {
        let b = self.0;
        [
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        ]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.to_rfc4122_bytes();
        write!(
            f,
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

impl FromStr for Guid {
    type Err = ParseValueError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().trim_start_matches('{').trim_end_matches('}');
        let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
        if hex.len() != 32 {
            return Err(ParseValueError("invalid GUID length"));
        }
        let mut bytes = [0u8; 16];
        for (i, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
            let pair = core::str::from_utf8(pair).map_err(|_| ParseValueError("invalid GUID"))?;
            bytes[i] = u8::from_str_radix(pair, 16).map_err(|_| ParseValueError("invalid GUID digit"))?;
        }
        Ok(Self::from_rfc4122_bytes(bytes))
    }
}

/// Element type of a `vector` value ([MS-TDS] 2.2.5.5.7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorElementType {
    Float32,
    Float16,
}

impl VectorElementType {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Float32 => 0x00,
            Self::Float16 => 0x01,
        }
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Float32),
            0x01 => Some(Self::Float16),
            _ => None,
        }
    }

    pub fn size(self) -> usize {
        match self {
            Self::Float32 => 4,
            Self::Float16 => 2,
        }
    }
}

/// A `vector` value.
#[derive(Debug, Clone, PartialEq)]
pub struct Vector {
    pub element_type: VectorElementType,
    pub values: Vec<f32>,
}

/// A decoded column, parameter or variant value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Bit(bool),
    TinyInt(u8),
    SmallInt(i16),
    Int(i32),
    BigInt(i64),
    Real(f32),
    Float(f64),
    Money(Money),
    SmallMoney(Money),
    Decimal(Decimal),
    Guid(Guid),
    String(String),
    Binary(Vec<u8>),
    Date(Date),
    Time(Time),
    DateTime2(DateTime2),
    DateTimeOffset(DateTimeOffset),
    DateTime(DateTime),
    SmallDateTime(SmallDateTime),
    /// An `xml` value, decoded from UTF-16.
    Xml(String),
    Json(String),
    /// A CLR user-defined type instance ([MS-SSCLRT] serialization).
    Udt(Vec<u8>),
    /// A `sql_variant` and its base type value.
    Variant(Box<SqlValue>),
    Vector(Vector),
}

impl SqlValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl fmt::Display for SqlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Bit(v) => write!(f, "{}", u8::from(*v)),
            Self::TinyInt(v) => v.fmt(f),
            Self::SmallInt(v) => v.fmt(f),
            Self::Int(v) => v.fmt(f),
            Self::BigInt(v) => v.fmt(f),
            Self::Real(v) => v.fmt(f),
            Self::Float(v) => v.fmt(f),
            Self::Money(v) | Self::SmallMoney(v) => v.fmt(f),
            Self::Decimal(v) => v.fmt(f),
            Self::Guid(v) => v.fmt(f),
            Self::String(v) | Self::Xml(v) | Self::Json(v) => f.write_str(v),
            Self::Binary(v) | Self::Udt(v) => {
                f.write_str("0x")?;
                for b in v {
                    write!(f, "{b:02X}")?;
                }
                Ok(())
            }
            Self::Date(v) => v.fmt(f),
            Self::Time(v) => v.fmt(f),
            Self::DateTime2(v) => v.fmt(f),
            Self::DateTimeOffset(v) => v.fmt(f),
            Self::DateTime(v) => v.fmt(f),
            Self::SmallDateTime(v) => v.fmt(f),
            Self::Variant(v) => v.fmt(f),
            Self::Vector(v) => {
                f.write_str("[")?;
                for (i, x) in v.values.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{x}")?;
                }
                f.write_str("]")
            }
        }
    }
}

macro_rules! impl_from {
    ($($ty:ty => $variant:ident),* $(,)?) => {
        $(impl From<$ty> for SqlValue {
            fn from(value: $ty) -> Self {
                Self::$variant(value)
            }
        })*
    };
}

impl_from! {
    bool => Bit,
    u8 => TinyInt,
    i16 => SmallInt,
    i32 => Int,
    i64 => BigInt,
    f32 => Real,
    f64 => Float,
    Decimal => Decimal,
    Guid => Guid,
    String => String,
    Vec<u8> => Binary,
    Date => Date,
    Time => Time,
    DateTime2 => DateTime2,
    DateTimeOffset => DateTimeOffset,
    DateTime => DateTime,
    SmallDateTime => SmallDateTime,
    Vector => Vector,
}

impl From<&str> for SqlValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<&[u8]> for SqlValue {
    fn from(value: &[u8]) -> Self {
        Self::Binary(value.to_vec())
    }
}

impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_parse_display() {
        let d: Decimal = "-123.4500".parse().unwrap();
        assert_eq!(d.value, -1_234_500);
        assert_eq!(d.scale, 4);
        assert_eq!(d.precision, 7);
        assert_eq!(d.to_string(), "-123.4500");
        assert_eq!("0.001".parse::<Decimal>().unwrap().to_string(), "0.001");
    }

    #[test]
    fn guid_roundtrip() {
        let g: Guid = "6F9619FF-8B86-D011-B42D-00C04FC964FF".parse().unwrap();
        assert_eq!(g.0[0], 0xFF);
        assert_eq!(g.to_string(), "6F9619FF-8B86-D011-B42D-00C04FC964FF");
    }
}

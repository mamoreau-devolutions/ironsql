//! TDS data types ([MS-TDS] 2.2.5.4 to 2.2.5.6).

mod codec;
mod collation;
mod temporal;
mod value;

pub use codec::{
    decode_value, decode_value_no_textptr, encode_type_info_and_value, encode_value, param_type_info, read_plp,
};
pub use collation::{CodePage, Collation};
pub use temporal::{Date, DateTime, DateTime2, DateTimeOffset, SmallDateTime, Time};
pub use value::{Decimal, Guid, Money, SqlValue, Vector, VectorElementType};

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, read_us_varchar, write_b_varchar};

/// TDS data type tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DataType {
    // Zero-length.
    Null = 0x1F,
    // Fixed-length.
    Int1 = 0x30,
    Bit = 0x32,
    Int2 = 0x34,
    Int4 = 0x38,
    DateTim4 = 0x3A,
    Flt4 = 0x3B,
    Money = 0x3C,
    DateTime = 0x3D,
    Flt8 = 0x3E,
    Money4 = 0x7A,
    Int8 = 0x7F,
    // Variable-length, BYTELEN.
    Guid = 0x24,
    IntN = 0x26,
    Decimal = 0x37,
    Numeric = 0x3F,
    BitN = 0x68,
    DecimalN = 0x6A,
    NumericN = 0x6C,
    FltN = 0x6D,
    MoneyN = 0x6E,
    DateTimN = 0x6F,
    DateN = 0x28,
    TimeN = 0x29,
    DateTime2N = 0x2A,
    DateTimeOffsetN = 0x2B,
    Char = 0x2F,
    VarChar = 0x27,
    Binary = 0x2D,
    VarBinary = 0x25,
    // Variable-length, USHORTLEN.
    BigVarBinary = 0xA5,
    BigVarChar = 0xA7,
    BigBinary = 0xAD,
    BigChar = 0xAF,
    NVarChar = 0xE7,
    NChar = 0xEF,
    Vector = 0xF5,
    // Variable-length, LONGLEN.
    Xml = 0xF1,
    Udt = 0xF0,
    Text = 0x23,
    Image = 0x22,
    NText = 0x63,
    SsVariant = 0x62,
    Json = 0xF4,
    // Table-valued parameter (RPC only).
    Tvp = 0xF3,
}

impl DataType {
    pub fn from_u8(value: u8) -> Option<Self> {
        use DataType::*;
        Some(match value {
            0x1F => Null,
            0x30 => Int1,
            0x32 => Bit,
            0x34 => Int2,
            0x38 => Int4,
            0x3A => DateTim4,
            0x3B => Flt4,
            0x3C => Money,
            0x3D => DateTime,
            0x3E => Flt8,
            0x7A => Money4,
            0x7F => Int8,
            0x24 => Guid,
            0x26 => IntN,
            0x37 => Decimal,
            0x3F => Numeric,
            0x68 => BitN,
            0x6A => DecimalN,
            0x6C => NumericN,
            0x6D => FltN,
            0x6E => MoneyN,
            0x6F => DateTimN,
            0x28 => DateN,
            0x29 => TimeN,
            0x2A => DateTime2N,
            0x2B => DateTimeOffsetN,
            0x2F => Char,
            0x27 => VarChar,
            0x2D => Binary,
            0x25 => VarBinary,
            0xA5 => BigVarBinary,
            0xA7 => BigVarChar,
            0xAD => BigBinary,
            0xAF => BigChar,
            0xE7 => NVarChar,
            0xEF => NChar,
            0xF5 => Vector,
            0xF1 => Xml,
            0xF0 => Udt,
            0x23 => Text,
            0x22 => Image,
            0x63 => NText,
            0x62 => SsVariant,
            0xF4 => Json,
            0xF3 => Tvp,
            _ => return None,
        })
    }

    /// Size of fixed-length types, in bytes.
    pub fn fixed_size(self) -> Option<usize> {
        use DataType::*;
        Some(match self {
            Null => 0,
            Int1 | Bit => 1,
            Int2 => 2,
            Int4 | DateTim4 | Flt4 | Money4 => 4,
            Money | DateTime | Flt8 | Int8 => 8,
            _ => return None,
        })
    }

    /// `true` for types carrying a COLLATION in TYPE_INFO.
    pub fn has_collation(self) -> bool {
        matches!(
            self,
            Self::BigChar | Self::BigVarChar | Self::Text | Self::NText | Self::NChar | Self::NVarChar
        )
    }

    /// `true` for the text, ntext and image types (which use text pointers in ROW tokens).
    pub fn is_text_ptr_type(self) -> bool {
        matches!(self, Self::Text | Self::NText | Self::Image)
    }

    fn is_byte_len(self) -> bool {
        use DataType::*;
        matches!(
            self,
            Guid | IntN
                | Decimal
                | Numeric
                | BitN
                | DecimalN
                | NumericN
                | FltN
                | MoneyN
                | DateTimN
                | Char
                | VarChar
                | Binary
                | VarBinary
        )
    }

    fn is_ushort_len(self) -> bool {
        use DataType::*;
        matches!(
            self,
            BigVarBinary | BigVarChar | BigBinary | BigChar | NVarChar | NChar | Vector
        )
    }
}

/// `UDT_INFO` ([MS-TDS] 2.2.5.5.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdtInfo {
    /// Only sent by the server, in COLMETADATA.
    pub max_byte_size: u16,
    pub db_name: String,
    pub schema_name: String,
    pub type_name: String,
    /// Only sent by the server, in COLMETADATA.
    pub assembly_qualified_name: String,
}

/// `XML_INFO` ([MS-TDS] 2.2.5.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlSchema {
    pub db_name: String,
    pub owning_schema: String,
    pub collection: String,
}

/// Length class of a TYPE_INFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeLength {
    /// Fixed-length type of the given size.
    Fixed(usize),
    /// BYTELEN: the maximum length announced in TYPE_INFO.
    Byte(u8),
    /// USHORTLEN: the maximum length announced in TYPE_INFO.
    UShort(u16),
    /// LONGLEN: the maximum length announced in TYPE_INFO.
    Long(u32),
    /// Partially length-prefixed (`max` types, XML, UDT, JSON).
    Plp,
    /// Length determined by the scale (date and time types).
    Scaled,
}

/// The `TYPE_INFO` rule: a data type and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    pub ty: DataType,
    pub length: TypeLength,
    pub precision: u8,
    pub scale: u8,
    pub collation: Option<Collation>,
    pub xml_schema: Option<XmlSchema>,
    pub udt: Option<UdtInfo>,
}

impl TypeInfo {
    const NAME: &'static str = "TYPE_INFO";

    pub fn new(ty: DataType, length: TypeLength) -> Self {
        Self {
            ty,
            length,
            precision: 0,
            scale: 0,
            collation: None,
            xml_schema: None,
            udt: None,
        }
    }

    /// `true` when values use the partially length-prefixed encoding.
    pub fn is_plp(&self) -> bool {
        matches!(self.length, TypeLength::Plp)
    }

    /// Decodes a TYPE_INFO, as found in COLMETADATA (`in_colmetadata`) or RETURNVALUE.
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let raw = src.read_u8()?;
        let ty = DataType::from_u8(raw)
            .ok_or_else(|| DecodeError::unsupported(Self::NAME, format!("unknown data type {raw:#04x}")))?;
        let mut info = TypeInfo::new(ty, TypeLength::Fixed(0));

        if let Some(size) = ty.fixed_size() {
            info.length = TypeLength::Fixed(size);
            return Ok(info);
        }

        match ty {
            DataType::DateN => info.length = TypeLength::Scaled,
            DataType::TimeN | DataType::DateTime2N | DataType::DateTimeOffsetN => {
                info.length = TypeLength::Scaled;
                info.scale = src.read_u8()?;
                if info.scale > 7 {
                    return Err(DecodeError::invalid_field(Self::NAME, "SCALE", "greater than 7"));
                }
            }
            t if t.is_byte_len() => {
                info.length = TypeLength::Byte(src.read_u8()?);
                if matches!(
                    t,
                    DataType::Decimal | DataType::Numeric | DataType::DecimalN | DataType::NumericN
                ) {
                    info.precision = src.read_u8()?;
                    info.scale = src.read_u8()?;
                }
            }
            t if t.is_ushort_len() => {
                let len = src.read_u16()?;
                info.length = if len == 0xFFFF
                    && matches!(t, DataType::BigVarBinary | DataType::BigVarChar | DataType::NVarChar)
                {
                    TypeLength::Plp
                } else {
                    TypeLength::UShort(len)
                };
                if t.has_collation() {
                    info.collation = Some(Collation::decode(src)?);
                }
                if t == DataType::Vector {
                    info.scale = src.read_u8()?;
                }
            }
            DataType::Text | DataType::NText | DataType::Image | DataType::SsVariant => {
                info.length = TypeLength::Long(src.read_u32()?);
                if ty.has_collation() {
                    info.collation = Some(Collation::decode(src)?);
                }
            }
            DataType::Xml => {
                info.length = TypeLength::Plp;
                if src.read_u8()? != 0 {
                    info.xml_schema = Some(XmlSchema {
                        db_name: read_b_varchar(src)?,
                        owning_schema: read_b_varchar(src)?,
                        collection: read_us_varchar(src)?,
                    });
                }
            }
            DataType::Json => info.length = TypeLength::Plp,
            DataType::Udt => {
                info.length = TypeLength::Plp;
                info.udt = Some(UdtInfo {
                    max_byte_size: src.read_u16()?,
                    db_name: read_b_varchar(src)?,
                    schema_name: read_b_varchar(src)?,
                    type_name: read_b_varchar(src)?,
                    assembly_qualified_name: read_us_varchar(src)?,
                });
            }
            _ => {
                return Err(DecodeError::unsupported(
                    Self::NAME,
                    format!("data type {ty:?} in TYPE_INFO"),
                ));
            }
        }

        Ok(info)
    }

    /// Encodes the TYPE_INFO as sent by a client (RPC parameters, bulk load metadata).
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(self.ty as u8);
        match self.length {
            TypeLength::Fixed(_) => {}
            TypeLength::Scaled => {
                if self.ty != DataType::DateN {
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::Byte(len) => {
                dst.write_u8(len);
                if matches!(
                    self.ty,
                    DataType::Decimal | DataType::Numeric | DataType::DecimalN | DataType::NumericN
                ) {
                    dst.write_u8(self.precision);
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::UShort(len) => {
                dst.write_u16(len);
                self.encode_collation(dst);
                if self.ty == DataType::Vector {
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::Long(len) => {
                dst.write_u32(len);
                self.encode_collation(dst);
            }
            TypeLength::Plp => match self.ty {
                DataType::Xml => match &self.xml_schema {
                    Some(schema) => {
                        dst.write_u8(1);
                        write_b_varchar(dst, &schema.db_name, Self::NAME)?;
                        write_b_varchar(dst, &schema.owning_schema, Self::NAME)?;
                        crate::string::write_us_varchar(dst, &schema.collection, Self::NAME)?;
                    }
                    None => dst.write_u8(0),
                },
                DataType::Udt => {
                    let udt = self
                        .udt
                        .as_ref()
                        .ok_or_else(|| EncodeError::invalid_field(Self::NAME, "UDT_INFO", "missing"))?;
                    write_b_varchar(dst, &udt.db_name, Self::NAME)?;
                    write_b_varchar(dst, &udt.schema_name, Self::NAME)?;
                    write_b_varchar(dst, &udt.type_name, Self::NAME)?;
                }
                DataType::Json => {}
                _ => {
                    dst.write_u16(0xFFFF);
                    self.encode_collation(dst);
                }
            },
        }
        Ok(())
    }

    fn encode_collation(&self, dst: &mut WriteBuf) {
        if self.ty.has_collation() {
            self.collation.unwrap_or_default().encode(dst);
        }
    }

    /// Returns the T-SQL type declaration, e.g. `nvarchar(50)` or `decimal(18,2)`.
    pub fn sql_type_name(&self) -> String {
        use DataType::*;
        let len = match self.length {
            TypeLength::Byte(l) => Some(u32::from(l)),
            TypeLength::UShort(l) => Some(u32::from(l)),
            TypeLength::Long(l) => Some(l),
            _ => None,
        };
        let sized = |name: &str, divisor: u32| match (self.length, len) {
            (TypeLength::Plp, _) => format!("{name}(max)"),
            (_, Some(l)) => format!("{name}({})", (l / divisor).max(1)),
            _ => name.to_owned(),
        };
        match self.ty {
            Null => "sql_variant".to_owned(),
            Int1 => "tinyint".to_owned(),
            Bit | BitN => "bit".to_owned(),
            Int2 => "smallint".to_owned(),
            Int4 => "int".to_owned(),
            Int8 => "bigint".to_owned(),
            IntN => match len {
                Some(1) => "tinyint",
                Some(2) => "smallint",
                Some(8) => "bigint",
                _ => "int",
            }
            .to_owned(),
            DateTim4 => "smalldatetime".to_owned(),
            DateTime => "datetime".to_owned(),
            DateTimN => if len == Some(4) { "smalldatetime" } else { "datetime" }.to_owned(),
            Flt4 => "real".to_owned(),
            Flt8 => "float".to_owned(),
            FltN => if len == Some(4) { "real" } else { "float" }.to_owned(),
            Money => "money".to_owned(),
            Money4 => "smallmoney".to_owned(),
            MoneyN => if len == Some(4) { "smallmoney" } else { "money" }.to_owned(),
            Guid => "uniqueidentifier".to_owned(),
            Decimal | DecimalN => format!("decimal({},{})", self.precision, self.scale),
            Numeric | NumericN => format!("numeric({},{})", self.precision, self.scale),
            DateN => "date".to_owned(),
            TimeN => format!("time({})", self.scale),
            DateTime2N => format!("datetime2({})", self.scale),
            DateTimeOffsetN => format!("datetimeoffset({})", self.scale),
            Char | BigChar => sized("char", 1),
            VarChar | BigVarChar => sized("varchar", 1),
            Binary | BigBinary => sized("binary", 1),
            VarBinary | BigVarBinary => sized("varbinary", 1),
            NChar => sized("nchar", 2),
            NVarChar => sized("nvarchar", 2),
            Text => "text".to_owned(),
            NText => "ntext".to_owned(),
            Image => "image".to_owned(),
            Xml => "xml".to_owned(),
            Json => "json".to_owned(),
            Udt => self
                .udt
                .as_ref()
                .map(|u| u.type_name.clone())
                .unwrap_or_else(|| "varbinary(max)".to_owned()),
            SsVariant => "sql_variant".to_owned(),
            Vector => match len {
                Some(l) if l >= 8 => {
                    let element = if self.scale == 1 { 2 } else { 4 };
                    if element == 2 {
                        format!("vector({}, float16)", (l - 8) / element)
                    } else {
                        format!("vector({})", (l - 8) / element)
                    }
                }
                _ => "vector".to_owned(),
            },
            Tvp => "table".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(info: &TypeInfo) {
        let mut buf = WriteBuf::new();
        info.encode(&mut buf).unwrap();
        let bytes = buf.into_inner();
        let mut cursor = ReadCursor::new(&bytes);
        let decoded = TypeInfo::decode(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(&decoded, info);
    }

    #[test]
    fn type_info_roundtrips() {
        roundtrip(&TypeInfo::new(DataType::Int4, TypeLength::Fixed(4)));
        roundtrip(&TypeInfo::new(DataType::IntN, TypeLength::Byte(8)));
        let mut decimal = TypeInfo::new(DataType::DecimalN, TypeLength::Byte(17));
        decimal.precision = 38;
        decimal.scale = 4;
        roundtrip(&decimal);
        let mut nvarchar = TypeInfo::new(DataType::NVarChar, TypeLength::UShort(100));
        nvarchar.collation = Some(Collation::default());
        roundtrip(&nvarchar);
        let mut max = TypeInfo::new(DataType::NVarChar, TypeLength::Plp);
        max.collation = Some(Collation::default());
        roundtrip(&max);
        let mut time = TypeInfo::new(DataType::DateTime2N, TypeLength::Scaled);
        time.scale = 7;
        roundtrip(&time);
        roundtrip(&TypeInfo::new(DataType::DateN, TypeLength::Scaled));
        assert_eq!(nvarchar.sql_type_name(), "nvarchar(50)");
        assert_eq!(decimal.sql_type_name(), "decimal(38,4)");
    }
}

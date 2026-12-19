//! SQLBatch message ([MS-TDS] 2.2.6.7).

use std::borrow::Cow;

use ironsql_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::{decode_utf16, utf16_bytes};

/// A T-SQL batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlBatch<'a> {
    pub headers: AllHeaders,
    pub sql: Cow<'a, str>,
}

impl Encode for SqlBatch<'_> {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.headers.encode(dst)?;
        dst.write_slice(&utf16_bytes(&self.sql));
        Ok(())
    }

    fn name(&self) -> &'static str {
        "SQLBatch"
    }

    fn size_hint(&self) -> usize {
        22 + self.sql.len() * 2
    }
}

impl<'de> Decode<'de> for SqlBatch<'static> {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let headers = AllHeaders::decode(src)?;
        let text = src.read_slice(src.len())?;
        if text.len() % 2 != 0 {
            return Err(DecodeError::invalid_field("SQLBatch", "SQLText", "odd UTF-16 length"));
        }
        Ok(Self {
            headers,
            sql: Cow::Owned(decode_utf16(text)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::{decode_exact, encode_vec};

    use super::*;

    #[test]
    fn round_trip() {
        let batch = SqlBatch {
            headers: AllHeaders::with_transaction(5),
            sql: Cow::Borrowed("SELECT N'\u{e9}t\u{e9}'"),
        };
        let bytes = encode_vec(&batch).unwrap();
        assert_eq!(decode_exact::<SqlBatch<'static>>(&bytes).unwrap(), batch);
    }
}

//! SQLBatch message ([MS-TDS] 2.2.6.7).

use ironsql_core::{Encode, EncodeResult, WriteBuf};

use crate::headers::AllHeaders;
use crate::string::utf16_bytes;

/// A T-SQL batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlBatch<'a> {
    pub headers: AllHeaders,
    pub sql: &'a str,
}

impl Encode for SqlBatch<'_> {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.headers.encode(dst)?;
        dst.write_slice(&utf16_bytes(self.sql));
        Ok(())
    }

    fn name(&self) -> &'static str {
        "SQLBatch"
    }

    fn size_hint(&self) -> usize {
        22 + self.sql.len() * 2
    }
}

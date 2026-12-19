//! Helpers for the TDS string and byte-stream grammar rules ([MS-TDS] 2.2.5.1).
//!
//! - `B_VARCHAR`: 1-byte character count followed by UTF-16LE characters.
//! - `US_VARCHAR`: 2-byte character count followed by UTF-16LE characters.
//! - `B_VARBYTE`: 1-byte length followed by bytes.
//! - `US_VARBYTE`: 2-byte length followed by bytes.
//! - `L_VARBYTE`: 4-byte length followed by bytes.

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

/// Encodes a string as UTF-16LE bytes.
pub fn utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Number of UTF-16 code units in `s`.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Decodes UTF-16LE bytes, replacing invalid sequences.
pub fn decode_utf16(bytes: &[u8]) -> DecodeResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DecodeError::invalid_field(
            "UTF-16 string",
            "length",
            "odd number of bytes",
        ));
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    Ok(char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// Reads `chars` UTF-16 code units.
pub fn read_utf16(src: &mut ReadCursor<'_>, chars: usize) -> DecodeResult<String> {
    let bytes = src.read_slice(chars * 2)?;
    decode_utf16(bytes)
}

pub fn read_b_varchar(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let chars = usize::from(src.read_u8()?);
    read_utf16(src, chars)
}

pub fn read_us_varchar(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let chars = usize::from(src.read_u16()?);
    read_utf16(src, chars)
}

pub fn read_b_varbyte<'a>(src: &mut ReadCursor<'a>) -> DecodeResult<&'a [u8]> {
    let len = usize::from(src.read_u8()?);
    src.read_slice(len)
}

pub fn read_us_varbyte<'a>(src: &mut ReadCursor<'a>) -> DecodeResult<&'a [u8]> {
    let len = usize::from(src.read_u16()?);
    src.read_slice(len)
}

pub fn read_l_varbyte<'a>(src: &mut ReadCursor<'a>) -> DecodeResult<&'a [u8]> {
    let len =
        usize::try_from(src.read_u32()?).map_err(|_| DecodeError::invalid_field("L_VARBYTE", "length", "too large"))?;
    src.read_slice(len)
}

pub fn write_b_varchar(dst: &mut WriteBuf, s: &str, context: &'static str) -> EncodeResult<()> {
    let bytes = utf16_bytes(s);
    let chars = u8::try_from(bytes.len() / 2)
        .map_err(|_| EncodeError::invalid_field(context, "B_VARCHAR", "longer than 255 characters"))?;
    dst.write_u8(chars);
    dst.write_slice(&bytes);
    Ok(())
}

pub fn write_us_varchar(dst: &mut WriteBuf, s: &str, context: &'static str) -> EncodeResult<()> {
    let bytes = utf16_bytes(s);
    let chars = u16::try_from(bytes.len() / 2)
        .map_err(|_| EncodeError::invalid_field(context, "US_VARCHAR", "longer than 65535 characters"))?;
    dst.write_u16(chars);
    dst.write_slice(&bytes);
    Ok(())
}

pub fn write_b_varbyte(dst: &mut WriteBuf, bytes: &[u8], context: &'static str) -> EncodeResult<()> {
    let len =
        u8::try_from(bytes.len()).map_err(|_| EncodeError::invalid_field(context, "B_VARBYTE", "longer than 255"))?;
    dst.write_u8(len);
    dst.write_slice(bytes);
    Ok(())
}

pub fn write_us_varbyte(dst: &mut WriteBuf, bytes: &[u8], context: &'static str) -> EncodeResult<()> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| EncodeError::invalid_field(context, "US_VARBYTE", "longer than 65535"))?;
    dst.write_u16(len);
    dst.write_slice(bytes);
    Ok(())
}

pub fn write_l_varbyte(dst: &mut WriteBuf, bytes: &[u8], context: &'static str) -> EncodeResult<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| EncodeError::invalid_field(context, "L_VARBYTE", "longer than u32::MAX"))?;
    dst.write_u32(len);
    dst.write_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b_varchar_roundtrip() {
        let mut buf = WriteBuf::new();
        write_b_varchar(&mut buf, "héllo", "test").unwrap();
        let bytes = buf.into_inner();
        assert_eq!(bytes[0], 5);
        let mut cursor = ReadCursor::new(&bytes);
        assert_eq!(read_b_varchar(&mut cursor).unwrap(), "héllo");
    }
}

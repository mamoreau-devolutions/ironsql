#![doc = include_str!("../README.md")]

mod cursor;
mod error;

pub use cursor::{ReadCursor, WriteBuf};
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};

/// A type that can be encoded into its TDS wire representation.
pub trait Encode {
    /// Appends the wire representation of `self` to `dst`.
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()>;

    /// Returns a stable name for the encoded structure, used in error messages.
    fn name(&self) -> &'static str;

    /// Returns the exact number of bytes [`Encode::encode`] will write, when cheaply known.
    fn size_hint(&self) -> usize {
        0
    }
}

/// A type that can be decoded from its TDS wire representation.
pub trait Decode<'de>: Sized {
    /// Decodes a value from the cursor, advancing it past the consumed bytes.
    ///
    /// On error, the cursor position is unspecified.
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self>;
}

/// Encodes `value` into a freshly allocated vector.
pub fn encode_vec<T: Encode + ?Sized>(value: &T) -> EncodeResult<Vec<u8>> {
    let mut buf = WriteBuf::with_capacity(value.size_hint());
    value.encode(&mut buf)?;
    Ok(buf.into_inner())
}

/// Decodes a value from `bytes`, requiring that all bytes are consumed.
pub fn decode_exact<'de, T: Decode<'de>>(bytes: &'de [u8]) -> DecodeResult<T> {
    let mut cursor = ReadCursor::new(bytes);
    let value = T::decode(&mut cursor)?;
    if cursor.is_empty() {
        Ok(value)
    } else {
        Err(DecodeError::invalid_field(
            "decode_exact",
            "trailing data",
            "unexpected trailing bytes",
        ))
    }
}

/// Ensures that `cursor` holds at least `size` bytes, or returns a "not enough bytes" error.
#[macro_export]
macro_rules! ensure_size {
    (ctx: $ctx:expr, in: $cursor:expr, size: $size:expr) => {{
        let received = $cursor.len();
        let expected = $size;
        if received < expected {
            return Err($crate::DecodeError::not_enough_bytes($ctx, received, expected));
        }
    }};
}

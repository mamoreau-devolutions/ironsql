#![doc = include_str!("../README.md")]

pub mod bulk;
pub mod headers;
pub mod login7;
pub mod packet;
pub mod prelogin;
pub mod rpc;
pub mod session_recovery;
pub mod smp;
pub mod sql_batch;
pub mod string;
pub mod tm;
pub mod token;
pub mod tvp;
pub mod types;

pub use ironsql_core::{
    Decode, DecodeError, DecodeErrorKind, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf,
    decode_exact, encode_vec,
};

/// TDS protocol versions, as sent in LOGIN7 and returned in LOGINACK.
///
/// See [MS-TDS] 2.2.6.4 and the product behavior notes on `TDSVersion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TdsVersion(pub u32);

impl TdsVersion {
    pub const V7_0: Self = Self(0x7000_0000);
    pub const V7_1: Self = Self(0x7100_0000);
    pub const V7_1_REV1: Self = Self(0x7100_0001);
    pub const V7_2: Self = Self(0x7209_0002);
    pub const V7_3A: Self = Self(0x730A_0003);
    pub const V7_3B: Self = Self(0x730B_0003);
    pub const V7_4: Self = Self(0x7400_0004);
    /// TDS 8.0 is identified by ALPN; the LOGIN7 value is ignored by servers.
    pub const V8_0: Self = Self(0x0800_0000);

    /// Returns the major protocol revision byte (`0x70`..`0x74`).
    pub fn major(self) -> u8 {
        self.0.to_be_bytes()[0]
    }

    /// `true` when the version is TDS 7.2 or newer (64-bit row counts, ULONG user types, PLP).
    pub fn is_7_2_or_later(self) -> bool {
        self == Self::V8_0 || self.major() >= 0x72
    }

    /// `true` when the version is TDS 7.3 or newer (date/time types, NBCROW).
    pub fn is_7_3_or_later(self) -> bool {
        self == Self::V8_0 || self.major() >= 0x73
    }

    /// `true` when the version is TDS 7.4 or newer (feature extensions).
    pub fn is_7_4_or_later(self) -> bool {
        self == Self::V8_0 || self.major() >= 0x74
    }
}

impl core::fmt::Display for TdsVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::V7_0 => f.write_str("7.0"),
            Self::V7_1 | Self::V7_1_REV1 => f.write_str("7.1"),
            Self::V7_2 => f.write_str("7.2"),
            Self::V7_3A => f.write_str("7.3A"),
            Self::V7_3B => f.write_str("7.3B"),
            Self::V7_4 => f.write_str("7.4"),
            Self::V8_0 => f.write_str("8.0"),
            Self(other) => write!(f, "0x{other:08X}"),
        }
    }
}

/// The ALPN protocol identifier for TDS 8.0 ([MS-TDS] 1.7).
pub const TDS8_ALPN: &[u8] = b"tds/8.0";

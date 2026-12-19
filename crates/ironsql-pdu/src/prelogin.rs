//! PRELOGIN message ([MS-TDS] 2.2.6.5).

use ironsql_core::{DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

/// `PL_OPTION_TOKEN` values.
mod option {
    pub(super) const VERSION: u8 = 0x00;
    pub(super) const ENCRYPTION: u8 = 0x01;
    pub(super) const INSTOPT: u8 = 0x02;
    pub(super) const THREADID: u8 = 0x03;
    pub(super) const MARS: u8 = 0x04;
    pub(super) const TRACEID: u8 = 0x05;
    pub(super) const FEDAUTHREQUIRED: u8 = 0x06;
    pub(super) const NONCEOPT: u8 = 0x07;
    pub(super) const TERMINATOR: u8 = 0xFF;
}

/// The `B_FENCRYPTION` negotiation value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encryption {
    /// Encryption is available but off (login packet only).
    Off,
    /// Encryption is available and on.
    On,
    /// Encryption is not available.
    NotSupported,
    /// Encryption is required.
    Required,
}

impl Encryption {
    const CLIENT_CERT: u8 = 0x80;

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Off => 0x00,
            Self::On => 0x01,
            Self::NotSupported => 0x02,
            Self::Required => 0x03,
        }
    }

    /// Parses the value, ignoring the `ENCRYPT_CLIENT_CERT` and reserved `ENCRYPT_EXT` bits.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value & !(Self::CLIENT_CERT | 0x20) {
            0x00 => Self::Off,
            0x01 => Self::On,
            0x02 => Self::NotSupported,
            0x03 => Self::Required,
            _ => return None,
        })
    }
}

/// A product version as carried by the `VERSION` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreloginVersion {
    pub major: u8,
    pub minor: u8,
    pub build: u16,
    pub sub_build: u16,
}

impl core::fmt::Display for PreloginVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.major, self.minor, self.build, self.sub_build)
    }
}

/// Client trace identifiers (`TRACEID` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceId {
    pub connection_id: [u8; 16],
    pub activity_id: [u8; 16],
    pub activity_sequence: u32,
}

/// The PRELOGIN option set, sent by the client and echoed back by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreLogin {
    pub version: PreloginVersion,
    pub encryption: Encryption,
    /// Whether `ENCRYPT_CLIENT_CERT` is set.
    pub client_cert: bool,
    /// Instance name (client) or validity flag (server: empty string or `"\u{1}"`).
    pub instance: Option<Vec<u8>>,
    pub thread_id: Option<u32>,
    pub mars: bool,
    pub trace_id: Option<TraceId>,
    /// `B_FEDAUTHREQUIRED`, when the option is present.
    pub fed_auth_required: Option<bool>,
    pub nonce: Option<[u8; 32]>,
}

impl Default for PreLogin {
    fn default() -> Self {
        Self {
            version: PreloginVersion::default(),
            encryption: Encryption::On,
            client_cert: false,
            instance: None,
            thread_id: None,
            mars: false,
            trace_id: None,
            fed_auth_required: None,
            nonce: None,
        }
    }
}

impl PreLogin {
    const NAME: &'static str = "PRELOGIN";

    /// For a server response, `true` when the INSTOPT check failed (the server is not the requested instance).
    pub fn instance_mismatch(&self) -> bool {
        self.instance.as_deref().is_some_and(|i| i.first().copied() == Some(1))
    }

    fn options(&self) -> Vec<(u8, Vec<u8>)> {
        let mut options = Vec::with_capacity(8);

        let mut version = Vec::with_capacity(6);
        version.push(self.version.major);
        version.push(self.version.minor);
        version.extend_from_slice(&self.version.build.to_be_bytes());
        version.extend_from_slice(&self.version.sub_build.to_le_bytes());
        options.push((option::VERSION, version));

        let mut encryption = self.encryption.to_u8();
        if self.client_cert {
            encryption |= Encryption::CLIENT_CERT;
        }
        options.push((option::ENCRYPTION, vec![encryption]));

        if let Some(instance) = &self.instance {
            let mut data = instance.clone();
            if data.last() != Some(&0) {
                data.push(0);
            }
            options.push((option::INSTOPT, data));
        }

        if let Some(thread_id) = self.thread_id {
            options.push((option::THREADID, thread_id.to_le_bytes().to_vec()));
        }

        options.push((option::MARS, vec![u8::from(self.mars)]));

        if let Some(trace_id) = &self.trace_id {
            let mut data = Vec::with_capacity(36);
            data.extend_from_slice(&trace_id.connection_id);
            data.extend_from_slice(&trace_id.activity_id);
            data.extend_from_slice(&trace_id.activity_sequence.to_le_bytes());
            options.push((option::TRACEID, data));
        }

        if let Some(required) = self.fed_auth_required {
            options.push((option::FEDAUTHREQUIRED, vec![u8::from(required)]));
        }

        if let Some(nonce) = &self.nonce {
            options.push((option::NONCEOPT, nonce.to_vec()));
        }

        options
    }
}

impl Encode for PreLogin {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let options = self.options();
        // Each option header is 5 bytes, plus the 1-byte terminator.
        let mut offset = options.len() * 5 + 1;
        for (token, data) in &options {
            dst.write_u8(*token);
            dst.write_u16_be(u16::try_from(offset).unwrap_or(u16::MAX));
            dst.write_u16_be(u16::try_from(data.len()).unwrap_or(u16::MAX));
            offset += data.len();
        }
        dst.write_u8(option::TERMINATOR);
        for (_, data) in &options {
            dst.write_slice(data);
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl<'de> ironsql_core::Decode<'de> for PreLogin {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let message = src.remaining();
        let mut prelogin = PreLogin {
            encryption: Encryption::NotSupported,
            ..PreLogin::default()
        };
        let mut seen_version = false;

        loop {
            let token = src.read_u8()?;
            if token == option::TERMINATOR {
                break;
            }
            let offset = usize::from(src.read_u16_be()?);
            let length = usize::from(src.read_u16_be()?);
            let data = message
                .get(offset..offset + length)
                .ok_or_else(|| DecodeError::invalid_field(Self::NAME, "PL_OFFSET", "option data out of bounds"))?;
            let mut data_cursor = ReadCursor::new(data);

            match token {
                option::VERSION => {
                    seen_version = true;
                    let major = data_cursor.read_u8()?;
                    let minor = data_cursor.read_u8()?;
                    let build = data_cursor.read_u16_be()?;
                    let sub_build = if data_cursor.len() >= 2 {
                        data_cursor.read_u16()?
                    } else {
                        0
                    };
                    prelogin.version = PreloginVersion {
                        major,
                        minor,
                        build,
                        sub_build,
                    };
                }
                option::ENCRYPTION => {
                    let value = data_cursor.read_u8()?;
                    prelogin.encryption = Encryption::from_u8(value).ok_or_else(|| {
                        DecodeError::invalid_field(Self::NAME, "B_FENCRYPTION", format!("unknown value {value:#x}"))
                    })?;
                    prelogin.client_cert = value & Encryption::CLIENT_CERT != 0;
                }
                option::INSTOPT => prelogin.instance = Some(data.to_vec()),
                option::THREADID => {
                    if data.len() >= 4 {
                        prelogin.thread_id = Some(data_cursor.read_u32()?);
                    }
                }
                option::MARS => prelogin.mars = data.first().copied().unwrap_or(0) == 1,
                option::TRACEID => {
                    prelogin.trace_id = Some(TraceId {
                        connection_id: data_cursor.read_array()?,
                        activity_id: data_cursor.read_array()?,
                        activity_sequence: data_cursor.read_u32()?,
                    });
                }
                option::FEDAUTHREQUIRED => {
                    prelogin.fed_auth_required = Some(data.first().copied().unwrap_or(0) == 1);
                }
                option::NONCEOPT => prelogin.nonce = Some(data_cursor.read_array()?),
                // Unknown options are skipped for forward compatibility.
                _ => {}
            }
        }

        // The option data follows the option headers: the message is consumed entirely.
        src.advance(src.len())?;

        if !seen_version {
            return Err(DecodeError::invalid_field(
                Self::NAME,
                "VERSION",
                "required option is missing",
            ));
        }

        Ok(prelogin)
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::{decode_exact, encode_vec};

    use super::*;

    /// Example from [MS-TDS] 4.1 (packet data only).
    const SPEC_EXAMPLE: &[u8] = &[
        0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03, 0x00, 0x22,
        0x00, 0x04, 0x04, 0x00, 0x26, 0x00, 0x01, 0xFF, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xB8, 0x0D,
        0x00, 0x00, 0x01,
    ];

    #[test]
    fn decode_spec_example() {
        let prelogin: PreLogin = decode_exact(SPEC_EXAMPLE).unwrap();
        assert_eq!(prelogin.version.major, 9);
        assert_eq!(prelogin.encryption, Encryption::On);
        assert_eq!(prelogin.instance.as_deref(), Some(&[0u8][..]));
        assert_eq!(prelogin.thread_id, Some(0x0DB8));
        assert!(prelogin.mars);
    }

    #[test]
    fn encode_spec_example() {
        let prelogin = PreLogin {
            version: PreloginVersion {
                major: 9,
                minor: 0,
                build: 0,
                sub_build: 0,
            },
            encryption: Encryption::On,
            instance: Some(vec![0]),
            thread_id: Some(0x0DB8),
            mars: true,
            ..PreLogin::default()
        };
        assert_eq!(encode_vec(&prelogin).unwrap(), SPEC_EXAMPLE);
    }
}

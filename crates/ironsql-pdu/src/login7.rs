//! LOGIN7 message and its feature extensions ([MS-TDS] 2.2.6.4).

use bitflags::bitflags;
use ironsql_core::{Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::TdsVersion;
use crate::string::{decode_utf16, utf16_bytes, write_us_varchar};

bitflags! {
    /// `OptionFlags1` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct OptionFlags1: u8 {
        const BYTE_ORDER_68000 = 0x01;
        const CHARSET_EBCDIC = 0x02;
        const FLOAT_VAX = 0x04;
        const FLOAT_ND5000 = 0x08;
        const DUMPLOAD_OFF = 0x10;
        const USE_DB_ON = 0x20;
        const INIT_DB_FATAL = 0x40;
        const SET_LANG_ON = 0x80;
    }

    /// `OptionFlags2` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct OptionFlags2: u8 {
        const INIT_LANG_FATAL = 0x01;
        const ODBC_ON = 0x02;
        const USER_SERVER = 0x10;
        const USER_REMUSER = 0x20;
        const USER_SQLREPL = 0x40;
        const INTEGRATED_SECURITY_ON = 0x80;
    }

    /// `TypeFlags` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TypeFlags: u8 {
        const SQL_TSQL = 0x01;
        const OLEDB_ON = 0x10;
        const READ_ONLY_INTENT = 0x20;
    }

    /// `OptionFlags3` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct OptionFlags3: u8 {
        const CHANGE_PASSWORD = 0x01;
        const SEND_YUKON_BINARY_XML = 0x02;
        const USER_INSTANCE = 0x04;
        const UNKNOWN_COLLATION_HANDLING = 0x08;
        const EXTENSION = 0x10;
    }
}

/// Feature identifiers used by `FeatureExt` and `FEATUREEXTACK`.
pub mod feature_id {
    pub const SESSION_RECOVERY: u8 = 0x01;
    pub const FED_AUTH: u8 = 0x02;
    pub const COLUMN_ENCRYPTION: u8 = 0x04;
    pub const GLOBAL_TRANSACTIONS: u8 = 0x05;
    pub const AZURE_SQL_SUPPORT: u8 = 0x08;
    pub const DATA_CLASSIFICATION: u8 = 0x09;
    pub const UTF8_SUPPORT: u8 = 0x0A;
    pub const AZURE_SQL_DNS_CACHING: u8 = 0x0B;
    pub const JSON_SUPPORT: u8 = 0x0D;
    pub const VECTOR_SUPPORT: u8 = 0x0E;
    pub const ENHANCED_ROUTING_SUPPORT: u8 = 0x0F;
    pub const USER_AGENT: u8 = 0x10;
    pub const TERMINATOR: u8 = 0xFF;
}

/// `bFedAuthLibrary` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FedAuthLibrary {
    LiveIdCompactToken,
    SecurityToken,
    /// Azure Active Directory Authentication Library (also used by MSAL-based drivers).
    Adal,
}

impl FedAuthLibrary {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::LiveIdCompactToken => 0x00,
            Self::SecurityToken => 0x01,
            Self::Adal => 0x02,
        }
    }
}

/// ADAL workflows for `bFedAuthLibrary = 0x02`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdalWorkflow {
    UserPassword = 0x01,
    Integrated = 0x02,
    /// Used by Microsoft drivers for managed identities, service principals and the like.
    Other = 0x03,
}

/// FEDAUTH feature extension data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FedAuth {
    /// A pre-acquired access token (`bFedAuthLibrary = 0x01`), as UTF-16LE bytes.
    SecurityToken {
        echo: bool,
        token: Vec<u8>,
        nonce: Option<[u8; 32]>,
    },
    /// Token acquired after the server sends FEDAUTHINFO (`bFedAuthLibrary = 0x02`).
    Adal { echo: bool, workflow: u8 },
}

impl FedAuth {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::SecurityToken { echo, token, nonce } => {
                dst.write_u8((FedAuthLibrary::SecurityToken.to_u8() << 1) | u8::from(*echo));
                let len = u32::try_from(token.len())
                    .map_err(|_| EncodeError::invalid_field("FEDAUTH", "FedAuthToken", "too long"))?;
                dst.write_u32(len);
                dst.write_slice(token);
                if let Some(nonce) = nonce {
                    dst.write_slice(nonce);
                }
            }
            Self::Adal { echo, workflow } => {
                dst.write_u8((FedAuthLibrary::Adal.to_u8() << 1) | u8::from(*echo));
                dst.write_u8(*workflow);
            }
        }
        Ok(())
    }
}

/// An option of the LOGIN7 `FeatureExt` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureExt {
    /// Raw `SessionRecoveryData` (`InitSessionRecoveryData` / `SessionRecoveryDataToBe`), empty for a new session.
    SessionRecovery(Vec<u8>),
    FedAuth(FedAuth),
    ColumnEncryption(u8),
    GlobalTransactions,
    AzureSqlSupport(u8),
    DataClassification(u8),
    Utf8Support,
    AzureSqlDnsCaching,
    JsonSupport(u8),
    VectorSupport(u8),
    EnhancedRoutingSupport,
    UserAgent(String),
    Unknown {
        id: u8,
        data: Vec<u8>,
    },
}

impl FeatureExt {
    pub fn id(&self) -> u8 {
        use feature_id::{
            AZURE_SQL_DNS_CACHING, AZURE_SQL_SUPPORT, COLUMN_ENCRYPTION, DATA_CLASSIFICATION, ENHANCED_ROUTING_SUPPORT,
            FED_AUTH, GLOBAL_TRANSACTIONS, JSON_SUPPORT, SESSION_RECOVERY, USER_AGENT, UTF8_SUPPORT, VECTOR_SUPPORT,
        };
        match self {
            Self::SessionRecovery(_) => SESSION_RECOVERY,
            Self::FedAuth(_) => FED_AUTH,
            Self::ColumnEncryption(_) => COLUMN_ENCRYPTION,
            Self::GlobalTransactions => GLOBAL_TRANSACTIONS,
            Self::AzureSqlSupport(_) => AZURE_SQL_SUPPORT,
            Self::DataClassification(_) => DATA_CLASSIFICATION,
            Self::Utf8Support => UTF8_SUPPORT,
            Self::AzureSqlDnsCaching => AZURE_SQL_DNS_CACHING,
            Self::JsonSupport(_) => JSON_SUPPORT,
            Self::VectorSupport(_) => VECTOR_SUPPORT,
            Self::EnhancedRoutingSupport => ENHANCED_ROUTING_SUPPORT,
            Self::UserAgent(_) => USER_AGENT,
            Self::Unknown { id, .. } => *id,
        }
    }

    fn data(&self) -> EncodeResult<Vec<u8>> {
        let mut buf = WriteBuf::new();
        match self {
            Self::SessionRecovery(data) | Self::Unknown { data, .. } => buf.write_slice(data),
            Self::FedAuth(fed_auth) => fed_auth.encode(&mut buf)?,
            Self::ColumnEncryption(v)
            | Self::AzureSqlSupport(v)
            | Self::DataClassification(v)
            | Self::JsonSupport(v)
            | Self::VectorSupport(v) => buf.write_u8(*v),
            Self::Utf8Support => buf.write_u8(1),
            Self::GlobalTransactions | Self::AzureSqlDnsCaching | Self::EnhancedRoutingSupport => {}
            Self::UserAgent(agent) => write_us_varchar(&mut buf, agent, "USERAGENT")?,
        }
        Ok(buf.into_inner())
    }
}

/// The LOGIN7 record.
#[derive(Clone, PartialEq, Eq)]
pub struct Login7 {
    pub tds_version: TdsVersion,
    pub packet_size: u32,
    pub client_prog_ver: u32,
    pub client_pid: u32,
    pub connection_id: u32,
    pub option_flags1: OptionFlags1,
    pub option_flags2: OptionFlags2,
    pub type_flags: TypeFlags,
    pub option_flags3: OptionFlags3,
    pub client_time_zone: i32,
    pub client_lcid: u32,
    pub hostname: String,
    pub username: String,
    pub password: String,
    pub app_name: String,
    pub server_name: String,
    /// Client interface library name (`CltIntName`).
    pub library_name: String,
    pub language: String,
    pub database: String,
    pub client_id: [u8; 6],
    /// Initial SSPI (SPNEGO/NTLM/Kerberos) token for integrated authentication.
    pub sspi: Vec<u8>,
    pub attach_db_file: String,
    pub change_password: String,
    pub features: Vec<FeatureExt>,
}

impl core::fmt::Debug for Login7 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Login7")
            .field("tds_version", &self.tds_version)
            .field("packet_size", &self.packet_size)
            .field("option_flags1", &self.option_flags1)
            .field("option_flags2", &self.option_flags2)
            .field("type_flags", &self.type_flags)
            .field("option_flags3", &self.option_flags3)
            .field("hostname", &self.hostname)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("app_name", &self.app_name)
            .field("server_name", &self.server_name)
            .field("library_name", &self.library_name)
            .field("language", &self.language)
            .field("database", &self.database)
            .field("sspi_len", &self.sspi.len())
            .field(
                "features",
                &self.features.iter().map(FeatureExt::id).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Default for Login7 {
    fn default() -> Self {
        Self {
            tds_version: TdsVersion::V7_4,
            packet_size: 4096,
            client_prog_ver: 0,
            client_pid: 0,
            connection_id: 0,
            option_flags1: OptionFlags1::USE_DB_ON | OptionFlags1::INIT_DB_FATAL | OptionFlags1::SET_LANG_ON,
            option_flags2: OptionFlags2::INIT_LANG_FATAL | OptionFlags2::ODBC_ON,
            type_flags: TypeFlags::empty(),
            option_flags3: OptionFlags3::UNKNOWN_COLLATION_HANDLING,
            client_time_zone: 0,
            client_lcid: 0x0409,
            hostname: String::new(),
            username: String::new(),
            password: String::new(),
            app_name: String::new(),
            server_name: String::new(),
            library_name: String::from("ironsql"),
            language: String::new(),
            database: String::new(),
            client_id: [0; 6],
            sspi: Vec::new(),
            attach_db_file: String::new(),
            change_password: String::new(),
            features: Vec::new(),
        }
    }
}

/// Applies the LOGIN7 password obfuscation: swap nibbles, then XOR with `0xA5`.
pub fn obfuscate_password(utf16: &mut [u8]) {
    for byte in utf16 {
        *byte = byte.rotate_left(4) ^ 0xA5;
    }
}

/// Reverts [`obfuscate_password`].
pub fn deobfuscate_password(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = (*byte ^ 0xA5).rotate_left(4);
    }
}

impl Login7 {
    const NAME: &'static str = "LOGIN7";
    /// Size of the fixed part of the record, up to and including `cbSSPILong`.
    pub const FIXED_PART_SIZE: usize = 94;

    fn uses_feature_ext(&self) -> bool {
        !self.features.is_empty() && self.tds_version.is_7_4_or_later()
    }
}

struct VarField {
    data: Vec<u8>,
    /// `cch` (characters) or `cb` (bytes), as the field defines.
    len: usize,
}

fn text_field(s: &str) -> VarField {
    let data = utf16_bytes(s);
    VarField {
        len: data.len() / 2,
        data,
    }
}

impl Encode for Login7 {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let use_feature_ext = self.uses_feature_ext();

        let mut password = utf16_bytes(&self.password);
        obfuscate_password(&mut password);
        let mut change_password = utf16_bytes(&self.change_password);
        obfuscate_password(&mut change_password);

        // Variable fields, in the order of the OffsetLength block.
        let hostname = text_field(&self.hostname);
        let username = text_field(&self.username);
        let password = VarField {
            len: password.len() / 2,
            data: password,
        };
        let app_name = text_field(&self.app_name);
        let server_name = text_field(&self.server_name);
        let extension = VarField {
            // Patched with ibFeatureExtLong below.
            data: if use_feature_ext { vec![0; 4] } else { Vec::new() },
            len: if use_feature_ext { 4 } else { 0 },
        };
        let library_name = text_field(&self.library_name);
        let language = text_field(&self.language);
        let database = text_field(&self.database);
        let sspi_len = self.sspi.len();
        let attach_db_file = text_field(&self.attach_db_file);
        let change_password = VarField {
            len: change_password.len() / 2,
            data: change_password,
        };

        let before_client_id = [
            &hostname,
            &username,
            &password,
            &app_name,
            &server_name,
            &extension,
            &library_name,
            &language,
            &database,
        ];

        let mut offset = Self::FIXED_PART_SIZE;
        let mut offsets = Vec::with_capacity(12);
        for field in before_client_id {
            offsets.push((offset, field.len));
            offset += field.data.len();
        }
        let sspi_offset = offset;
        offset += sspi_len;
        let attach_offset = offset;
        offset += attach_db_file.data.len();
        let change_password_offset = offset;
        offset += change_password.data.len();
        let feature_ext_offset = offset;

        let start = dst.len();
        dst.write_u32(0); // Length, patched at the end.
        dst.write_u32(self.tds_version.0);
        dst.write_u32(self.packet_size);
        dst.write_u32(self.client_prog_ver);
        dst.write_u32(self.client_pid);
        dst.write_u32(self.connection_id);
        dst.write_u8(self.option_flags1.bits());
        let mut flags2 = self.option_flags2;
        if !self.sspi.is_empty() {
            flags2 |= OptionFlags2::INTEGRATED_SECURITY_ON;
        }
        dst.write_u8(flags2.bits());
        dst.write_u8(self.type_flags.bits());
        let mut flags3 = self.option_flags3;
        if use_feature_ext {
            flags3 |= OptionFlags3::EXTENSION;
        }
        if !self.change_password.is_empty() {
            flags3 |= OptionFlags3::CHANGE_PASSWORD;
        }
        dst.write_u8(flags3.bits());
        dst.write_i32(self.client_time_zone);
        dst.write_u32(self.client_lcid);

        let to_u16 = |value: usize, field: &'static str| {
            u16::try_from(value).map_err(|_| EncodeError::invalid_field(Self::NAME, field, "too long"))
        };

        for (offset, len) in &offsets {
            dst.write_u16(to_u16(*offset, "ib")?);
            dst.write_u16(to_u16(*len, "cch")?);
        }
        dst.write_slice(&self.client_id);
        dst.write_u16(to_u16(sspi_offset, "ibSSPI")?);
        if sspi_len >= usize::from(u16::MAX) {
            dst.write_u16(u16::MAX);
        } else {
            dst.write_u16(to_u16(sspi_len, "cbSSPI")?);
        }
        dst.write_u16(to_u16(attach_offset, "ibAtchDBFile")?);
        dst.write_u16(to_u16(attach_db_file.len, "cchAtchDBFile")?);
        dst.write_u16(to_u16(change_password_offset, "ibChangePassword")?);
        dst.write_u16(to_u16(change_password.len, "cchChangePassword")?);
        let sspi_long = if sspi_len >= usize::from(u16::MAX) {
            u32::try_from(sspi_len).map_err(|_| EncodeError::invalid_field(Self::NAME, "cbSSPILong", "too long"))?
        } else {
            0
        };
        dst.write_u32(sspi_long);
        debug_assert_eq!(dst.len() - start, Self::FIXED_PART_SIZE);

        // The extension block is the sixth variable field.
        let extension_pos = offsets[5].0;
        for field in before_client_id {
            dst.write_slice(&field.data);
        }
        dst.write_slice(&self.sspi);
        dst.write_slice(&attach_db_file.data);
        dst.write_slice(&change_password.data);

        if use_feature_ext {
            let feature_ext_offset = u32::try_from(feature_ext_offset)
                .map_err(|_| EncodeError::invalid_field(Self::NAME, "ibFeatureExtLong", "too large"))?;
            dst.patch_u32(start + extension_pos, feature_ext_offset);
            for feature in &self.features {
                let data = feature.data()?;
                dst.write_u8(feature.id());
                dst.write_u32(
                    u32::try_from(data.len())
                        .map_err(|_| EncodeError::invalid_field(Self::NAME, "FeatureDataLen", "too long"))?,
                );
                dst.write_slice(&data);
            }
            dst.write_u8(feature_id::TERMINATOR);
        }

        let total = dst.len() - start;
        let total = u32::try_from(total).map_err(|_| EncodeError::invalid_field(Self::NAME, "Length", "too long"))?;
        dst.patch_u32(start, total);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl<'de> Decode<'de> for Login7 {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        let message = src.remaining();
        let length = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        if length > message.len() || length < Self::FIXED_PART_SIZE {
            return Err(DecodeError::invalid_field(Self::NAME, "Length", "inconsistent length"));
        }
        let message = &message[..length];

        let tds_version = TdsVersion(src.read_u32()?);
        let packet_size = src.read_u32()?;
        let client_prog_ver = src.read_u32()?;
        let client_pid = src.read_u32()?;
        let connection_id = src.read_u32()?;
        let option_flags1 = OptionFlags1::from_bits_retain(src.read_u8()?);
        let option_flags2 = OptionFlags2::from_bits_retain(src.read_u8()?);
        let type_flags = TypeFlags::from_bits_retain(src.read_u8()?);
        let option_flags3 = OptionFlags3::from_bits_retain(src.read_u8()?);
        let client_time_zone = src.read_i32()?;
        let client_lcid = src.read_u32()?;

        let slice = |offset: u16, bytes: usize| -> DecodeResult<&'de [u8]> {
            let offset = usize::from(offset);
            message
                .get(offset..offset + bytes)
                .ok_or_else(|| DecodeError::invalid_field(Self::NAME, "OffsetLength", "field out of bounds"))
        };
        let text = |src: &mut ReadCursor<'de>| -> DecodeResult<String> {
            let offset = src.read_u16()?;
            let cch = usize::from(src.read_u16()?);
            decode_utf16(slice(offset, cch * 2)?)
        };

        let hostname = text(src)?;
        let username = text(src)?;
        let password_offset = src.read_u16()?;
        let password_cch = usize::from(src.read_u16()?);
        let app_name = text(src)?;
        let server_name = text(src)?;
        let extension_offset = src.read_u16()?;
        let extension_len = usize::from(src.read_u16()?);
        let library_name = text(src)?;
        let language = text(src)?;
        let database = text(src)?;
        let client_id = src.read_array()?;
        let sspi_offset = src.read_u16()?;
        let sspi_short = src.read_u16()?;
        let attach_db_file = text(src)?;
        let change_password_offset = src.read_u16()?;
        let change_password_cch = usize::from(src.read_u16()?);
        let sspi_long = src.read_u32()?;

        let mut password = slice(password_offset, password_cch * 2)?.to_vec();
        deobfuscate_password(&mut password);
        let password = decode_utf16(&password)?;
        let mut change_password = slice(change_password_offset, change_password_cch * 2)?.to_vec();
        deobfuscate_password(&mut change_password);
        let change_password = decode_utf16(&change_password)?;

        let sspi_len = if sspi_short == u16::MAX && sspi_long > 0 {
            usize::try_from(sspi_long).unwrap_or(usize::MAX)
        } else {
            usize::from(sspi_short)
        };
        let sspi = slice(sspi_offset, sspi_len)?.to_vec();

        let mut features = Vec::new();
        if option_flags3.contains(OptionFlags3::EXTENSION) && extension_len >= 4 {
            let mut ext = ReadCursor::new(slice(extension_offset, 4)?);
            let feature_offset = usize::try_from(ext.read_u32()?).unwrap_or(usize::MAX);
            if feature_offset != 0 {
                let block = message
                    .get(feature_offset..)
                    .ok_or_else(|| DecodeError::invalid_field(Self::NAME, "ibFeatureExtLong", "out of bounds"))?;
                let mut cursor = ReadCursor::new(block);
                loop {
                    let id = cursor.read_u8()?;
                    if id == feature_id::TERMINATOR {
                        break;
                    }
                    let len = usize::try_from(cursor.read_u32()?).unwrap_or(usize::MAX);
                    let data = cursor.read_slice(len)?.to_vec();
                    features.push(if id == feature_id::SESSION_RECOVERY {
                        FeatureExt::SessionRecovery(data)
                    } else {
                        FeatureExt::Unknown { id, data }
                    });
                }
            }
        }

        src.advance(src.len().min(length.saturating_sub(src.pos())))?;

        Ok(Self {
            tds_version,
            packet_size,
            client_prog_ver,
            client_pid,
            connection_id,
            option_flags1,
            option_flags2,
            type_flags,
            option_flags3,
            client_time_zone,
            client_lcid,
            hostname,
            username,
            password,
            app_name,
            server_name,
            library_name,
            language,
            database,
            client_id,
            sspi,
            attach_db_file,
            change_password,
            features,
        })
    }
}

#[cfg(test)]
mod tests {
    use ironsql_core::{decode_exact, encode_vec};

    use super::*;

    #[test]
    fn password_obfuscation() {
        // [MS-TDS] 4.2: "a" (0x61 0x00) obfuscates to 0xB3 0xA5.
        let mut bytes = utf16_bytes("a");
        obfuscate_password(&mut bytes);
        assert_eq!(bytes, [0xB3, 0xA5]);
        deobfuscate_password(&mut bytes);
        assert_eq!(bytes, utf16_bytes("a"));
    }

    #[test]
    fn roundtrip() {
        let login = Login7 {
            hostname: "host".to_owned(),
            username: "sa".to_owned(),
            password: "p@ss".to_owned(),
            app_name: "app".to_owned(),
            server_name: "server".to_owned(),
            database: "master".to_owned(),
            features: vec![FeatureExt::Utf8Support, FeatureExt::JsonSupport(1)],
            ..Login7::default()
        };
        let bytes = encode_vec(&login).unwrap();
        assert_eq!(
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
            bytes.len()
        );
        let decoded: Login7 = decode_exact(&bytes).unwrap();
        assert_eq!(decoded.hostname, "host");
        assert_eq!(decoded.username, "sa");
        assert_eq!(decoded.password, "p@ss");
        assert_eq!(decoded.database, "master");
        assert!(decoded.option_flags3.contains(OptionFlags3::EXTENSION));
        assert_eq!(
            decoded.features,
            vec![
                FeatureExt::Unknown {
                    id: feature_id::UTF8_SUPPORT,
                    data: vec![1]
                },
                FeatureExt::Unknown {
                    id: feature_id::JSON_SUPPORT,
                    data: vec![1]
                },
            ]
        );
    }
}

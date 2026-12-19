//! LOGINACK, FEATUREEXTACK and FEDAUTHINFO ([MS-TDS] 2.2.7.11, 2.2.7.12, 2.2.7.14).

use ironsql_core::{DecodeError, DecodeResult, ReadCursor};

use crate::TdsVersion;
use crate::login7::feature_id;
use crate::string::{decode_utf16, read_b_varchar};

/// Login acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginAck {
    /// 0 = SQL_DFLT, 1 = SQL_TSQL.
    pub interface: u8,
    pub tds_version: TdsVersion,
    pub prog_name: String,
    pub major: u8,
    pub minor: u8,
    pub build: u16,
}

impl LoginAck {
    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let len = usize::from(src.read_u16()?);
        let mut body = src.split(len)?;
        let interface = body.read_u8()?;
        let tds_version = TdsVersion(body.read_u32_be()?);
        let prog_name = read_b_varchar(&mut body)?;
        let major = body.read_u8()?;
        let minor = body.read_u8()?;
        let build = body.read_u16_be()?;
        Ok(Self {
            interface,
            tds_version,
            prog_name,
            major,
            minor,
            build,
        })
    }

    /// The server version as `major.minor.build`.
    pub fn version_string(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.build)
    }
}

/// A feature acknowledged by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureAck {
    pub id: u8,
    pub data: Vec<u8>,
}

pub(crate) fn decode_feature_ext_ack(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<FeatureAck>> {
    let mut features = Vec::new();
    loop {
        let id = src.read_u8()?;
        if id == feature_id::TERMINATOR {
            break;
        }
        let len = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        let data = src.read_slice(len)?.to_vec();
        features.push(FeatureAck { id, data });
    }
    Ok(features)
}

/// Federated authentication information (STS URL and SPN).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FedAuthInfo {
    pub sts_url: Option<String>,
    pub spn: Option<String>,
}

impl FedAuthInfo {
    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let len = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        let body = src.read_slice(len)?;
        let mut cursor = ReadCursor::new(body);
        let count = cursor.read_u32()?;
        let mut info = FedAuthInfo::default();
        for _ in 0..count {
            let id = cursor.read_u8()?;
            let data_len = usize::try_from(cursor.read_u32()?).unwrap_or(usize::MAX);
            let offset = usize::try_from(cursor.read_u32()?).unwrap_or(usize::MAX);
            // Offsets are measured from the start of CountOfInfoIDs, i.e. the body start.
            let data = body
                .get(offset..offset.saturating_add(data_len))
                .ok_or_else(|| DecodeError::invalid_field("FEDAUTHINFO", "FedAuthInfoDataOffset", "out of bounds"))?;
            let value = decode_utf16(data)?;
            match id {
                0x01 => info.sts_url = Some(value),
                0x02 => info.spn = Some(value),
                _ => {}
            }
        }
        Ok(info)
    }
}

//! LOGINACK, FEATUREEXTACK and FEDAUTHINFO ([MS-TDS] 2.2.7.11, 2.2.7.12, 2.2.7.14).

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::TdsVersion;
use crate::login7::feature_id;
use crate::string::{decode_utf16, read_b_varchar, utf16_bytes, write_b_varchar};
use crate::token::token_type;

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
    /// Writes the LOGINACK token.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(token_type::LOGINACK);
        let start = dst.len();
        dst.write_u16(0);
        dst.write_u8(self.interface);
        dst.write_u32_be(self.tds_version.0);
        write_b_varchar(dst, &self.prog_name, "LOGINACK")?;
        dst.write_u8(self.major);
        dst.write_u8(self.minor);
        dst.write_u16_be(self.build);
        patch_len_u16(dst, start, "LOGINACK")
    }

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

/// Writes a FEATUREEXTACK token.
pub fn encode_feature_ext_ack(dst: &mut WriteBuf, features: &[FeatureAck]) -> EncodeResult<()> {
    dst.write_u8(token_type::FEATUREEXTACK);
    for feature in features {
        dst.write_u8(feature.id);
        dst.write_u32(
            u32::try_from(feature.data.len())
                .map_err(|_| EncodeError::invalid_field("FEATUREEXTACK", "FeatureAckDataLen", "too long"))?,
        );
        dst.write_slice(&feature.data);
    }
    dst.write_u8(feature_id::TERMINATOR);
    Ok(())
}

/// Patches the u16 length written at `start` to cover what follows it.
pub(crate) fn patch_len_u16(dst: &mut WriteBuf, start: usize, context: &'static str) -> EncodeResult<()> {
    let len = u16::try_from(dst.len() - start - 2)
        .map_err(|_| EncodeError::invalid_field(context, "Length", "token too long"))?;
    dst.patch_u16(start, len);
    Ok(())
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
    /// Writes the FEDAUTHINFO token.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let options = [(0x01u8, &self.sts_url), (0x02, &self.spn)]
            .into_iter()
            .filter_map(|(id, value)| value.as_ref().map(|v| (id, utf16_bytes(v))))
            .collect::<Vec<_>>();
        let too_long = || EncodeError::invalid_field("FEDAUTHINFO", "TokenLength", "too long");
        // CountOfInfoIDs, then one 9-byte option header per value, then the values.
        let mut offset = 4 + 9 * options.len();
        let mut body = WriteBuf::new();
        body.write_u32(u32::try_from(options.len()).map_err(|_| too_long())?);
        for (id, data) in &options {
            body.write_u8(*id);
            body.write_u32(u32::try_from(data.len()).map_err(|_| too_long())?);
            body.write_u32(u32::try_from(offset).map_err(|_| too_long())?);
            offset += data.len();
        }
        for (_, data) in &options {
            body.write_slice(data);
        }
        dst.write_u8(token_type::FEDAUTHINFO);
        dst.write_u32(u32::try_from(body.len()).map_err(|_| too_long())?);
        dst.write_slice(body.as_slice());
        Ok(())
    }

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

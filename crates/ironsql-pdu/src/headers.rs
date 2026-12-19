//! `ALL_HEADERS` stream headers ([MS-TDS] 2.2.5.3).

use ironsql_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{decode_utf16, utf16_bytes};

const QUERY_NOTIFICATIONS: u16 = 0x0001;
const TRANSACTION_DESCRIPTOR: u16 = 0x0002;
const TRACE_ACTIVITY: u16 = 0x0003;

/// Query notification subscription ([MS-TDS] 2.2.5.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryNotification {
    pub notify_id: String,
    pub ssb_deployment: String,
    /// Subscription lifetime, in milliseconds.
    pub timeout: Option<u32>,
}

/// The headers preceding SQLBatch, RPC and transaction manager requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllHeaders {
    /// Current transaction descriptor (0 in auto-commit mode).
    pub transaction_descriptor: u64,
    /// Number of outstanding requests on the connection (1 without MARS).
    pub outstanding_request_count: u32,
    pub query_notification: Option<QueryNotification>,
    /// `ActivityId` (16 bytes) and sequence number.
    pub trace_activity: Option<([u8; 16], u32)>,
}

impl Default for AllHeaders {
    fn default() -> Self {
        Self {
            transaction_descriptor: 0,
            outstanding_request_count: 1,
            query_notification: None,
            trace_activity: None,
        }
    }
}

impl AllHeaders {
    pub fn with_transaction(transaction_descriptor: u64) -> Self {
        Self {
            transaction_descriptor,
            ..Self::default()
        }
    }

    /// Decodes the headers at the start of a request.
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        const NAME: &str = "ALL_HEADERS";
        let total = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        let mut body = src.split(
            total
                .checked_sub(4)
                .ok_or_else(|| DecodeError::invalid_field(NAME, "TotalLength", "shorter than itself"))?,
        )?;
        let mut headers = Self {
            outstanding_request_count: 0,
            ..Self::default()
        };
        let mut has_transaction = false;
        while !body.is_empty() {
            let len = usize::try_from(body.read_u32()?).unwrap_or(usize::MAX);
            let mut header = body.split(
                len.checked_sub(4)
                    .ok_or_else(|| DecodeError::invalid_field(NAME, "HeaderLength", "shorter than itself"))?,
            )?;
            match header.read_u16()? {
                QUERY_NOTIFICATIONS => {
                    let id_len = usize::from(header.read_u16()?);
                    let notify_id = decode_utf16(header.read_slice(id_len)?)?;
                    let deployment_len = usize::from(header.read_u16()?);
                    let ssb_deployment = decode_utf16(header.read_slice(deployment_len)?)?;
                    let timeout = if header.is_empty() {
                        None
                    } else {
                        Some(header.read_u32()?)
                    };
                    headers.query_notification = Some(QueryNotification {
                        notify_id,
                        ssb_deployment,
                        timeout,
                    });
                }
                TRANSACTION_DESCRIPTOR => {
                    headers.transaction_descriptor = header.read_u64()?;
                    headers.outstanding_request_count = header.read_u32()?;
                    has_transaction = true;
                }
                TRACE_ACTIVITY => {
                    headers.trace_activity = Some((header.read_array()?, header.read_u32()?));
                }
                other => {
                    return Err(DecodeError::invalid_field(
                        NAME,
                        "HeaderType",
                        format!("unknown header type {other}"),
                    ));
                }
            }
        }
        if !has_transaction {
            // The transaction descriptor header is mandatory ([MS-TDS] 2.2.5.3).
            return Err(DecodeError::invalid_field(
                NAME,
                "HeaderType",
                "no transaction descriptor",
            ));
        }
        Ok(headers)
    }

    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let start = dst.len();
        dst.write_u32(0); // TotalLength, patched below.

        if let Some(qn) = &self.query_notification {
            let id = utf16_bytes(&qn.notify_id);
            let deployment = utf16_bytes(&qn.ssb_deployment);
            let header_start = dst.len();
            dst.write_u32(0);
            dst.write_u16(QUERY_NOTIFICATIONS);
            dst.write_u16(u16::try_from(id.len()).unwrap_or(u16::MAX));
            dst.write_slice(&id);
            dst.write_u16(u16::try_from(deployment.len()).unwrap_or(u16::MAX));
            dst.write_slice(&deployment);
            if let Some(timeout) = qn.timeout {
                dst.write_u32(timeout);
            }
            let len = u32::try_from(dst.len() - header_start).unwrap_or(u32::MAX);
            dst.patch_u32(header_start, len);
        }

        dst.write_u32(18);
        dst.write_u16(TRANSACTION_DESCRIPTOR);
        dst.write_u64(self.transaction_descriptor);
        dst.write_u32(self.outstanding_request_count);

        if let Some((activity_id, sequence)) = &self.trace_activity {
            dst.write_u32(26);
            dst.write_u16(TRACE_ACTIVITY);
            dst.write_slice(activity_id);
            dst.write_u32(*sequence);
        }

        let total = u32::try_from(dst.len() - start).unwrap_or(u32::MAX);
        dst.patch_u32(start, total);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transaction_descriptor_only() {
        let mut buf = WriteBuf::new();
        AllHeaders::default().encode(&mut buf).unwrap();
        // [MS-TDS] 4.6 SQL Batch example ALL_HEADERS.
        assert_eq!(
            buf.into_inner(),
            [
                0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0
            ]
        );
    }

    #[test]
    fn round_trip() {
        let headers = AllHeaders {
            transaction_descriptor: 0x0102_0304_0506_0708,
            outstanding_request_count: 3,
            query_notification: Some(QueryNotification {
                notify_id: "id".to_owned(),
                ssb_deployment: "service=x".to_owned(),
                timeout: Some(60_000),
            }),
            trace_activity: Some(([7; 16], 9)),
        };
        let mut buf = WriteBuf::new();
        headers.encode(&mut buf).unwrap();
        buf.write_u8(0xAB);
        let mut cursor = ReadCursor::new(buf.as_slice());
        assert_eq!(AllHeaders::decode(&mut cursor).unwrap(), headers);
        assert_eq!(cursor.remaining(), [0xAB]);
    }
}

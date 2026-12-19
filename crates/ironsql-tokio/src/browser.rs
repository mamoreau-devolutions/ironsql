//! SQL Server Browser resolution of named instances ([MC-SQLR]).

use std::time::Duration;

use tokio::net::UdpSocket;

use crate::{Error, Result};

/// UDP port of the SQL Server Browser service.
pub const BROWSER_PORT: u16 = 1434;

const CLNT_UCAST_INST: u8 = 0x04;
const SVR_RESP: u8 = 0x05;

/// Asks the SQL Server Browser on `host` for the TCP port of `instance` ([MC-SQLR] 2.2.4, 2.2.5).
pub async fn resolve_instance_port(host: &str, instance: &str, timeout: Duration) -> Result<u16> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).await?;
    socket.connect((host, BROWSER_PORT)).await?;

    let mut request = Vec::with_capacity(instance.len() + 2);
    request.push(CLNT_UCAST_INST);
    request.extend_from_slice(instance.as_bytes());
    request.push(0);
    socket.send(&request).await?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| Error::Protocol(format!("SQL Server Browser on {host} did not answer")))??;

    parse_response(&buf[..n], instance)
}

fn parse_response(data: &[u8], instance: &str) -> Result<u16> {
    let invalid = || Error::Protocol(String::from("invalid SQL Server Browser response"));
    let (&kind, rest) = data.split_first().ok_or_else(invalid)?;
    if kind != SVR_RESP {
        return Err(invalid());
    }
    let (size, rest) = rest.split_at_checked(2).ok_or_else(invalid)?;
    let size = usize::from(u16::from_le_bytes([size[0], size[1]]));
    let text = rest.get(..size).unwrap_or(rest);
    let text = String::from_utf8_lossy(text);

    // Instances are separated by ";;", fields are "key;value" pairs.
    for record in text.split(";;") {
        let fields: Vec<&str> = record.split(';').collect();
        let value = |key: &str| {
            fields
                .chunks(2)
                .find(|pair| pair.first().is_some_and(|k| k.eq_ignore_ascii_case(key)))
                .and_then(|pair| pair.get(1).copied())
        };
        if value("InstanceName").is_some_and(|name| name.eq_ignore_ascii_case(instance)) {
            return value("tcp")
                .and_then(|port| port.parse().ok())
                .ok_or_else(|| Error::Protocol(format!("instance {instance} does not listen on TCP")));
        }
    }

    Err(Error::Protocol(format!(
        "instance {instance} not found by SQL Server Browser"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_browser_response() {
        let body = b"ServerName;HOST;InstanceName;SQLEXPRESS;IsClustered;No;Version;16.0.1000.6;tcp;49823;;";
        let mut data = vec![SVR_RESP];
        data.extend_from_slice(&u16::try_from(body.len()).expect("small").to_le_bytes());
        data.extend_from_slice(body);
        assert_eq!(parse_response(&data, "sqlexpress").ok(), Some(49823));
        assert!(parse_response(&data, "OTHER").is_err());
    }
}

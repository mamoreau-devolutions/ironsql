//! TCP connection to a server with several addresses.

use std::io;
use std::net::SocketAddr;

use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// Most addresses tried at once with `MultiSubnetFailover`, as in the Microsoft drivers.
const MAX_PARALLEL: usize = 64;

/// Connects to `host:port`: its addresses one after another, or all at once when `parallel` is set (the first
/// connection established wins and the others are dropped).
pub(crate) async fn connect(host: &str, port: u16, parallel: bool) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let tcp = connect_any(&addrs, parallel).await?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

async fn connect_any(addrs: &[SocketAddr], parallel: bool) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "the host name resolved to no address");
    if !parallel || addrs.len() < 2 {
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(tcp) => return Ok(tcp),
                Err(error) => {
                    tracing::debug!(%addr, %error, "connection failed");
                    last_error = error;
                }
            }
        }
        return Err(last_error);
    }

    let mut attempts = JoinSet::new();
    for addr in addrs.iter().take(MAX_PARALLEL).copied() {
        attempts.spawn(async move { (addr, TcpStream::connect(addr).await) });
    }
    while let Some(attempt) = attempts.join_next().await {
        match attempt {
            Ok((_, Ok(tcp))) => return Ok(tcp),
            Ok((addr, Err(error))) => {
                tracing::debug!(%addr, %error, "connection failed");
                last_error = error;
            }
            Err(error) => last_error = io::Error::other(error),
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn parallel_connect_skips_unreachable_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        // TEST-NET-1 (RFC 5737): nothing answers, so a connection there hangs or fails.
        let unreachable: SocketAddr = "192.0.2.1:1433".parse().unwrap();
        let tcp = tokio::time::timeout(Duration::from_secs(5), connect_any(&[unreachable, reachable], true))
            .await
            .expect("the reachable address answers first")
            .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), reachable);
    }

    #[tokio::test]
    async fn every_address_failing_reports_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        assert!(connect_any(&[closed, closed], true).await.is_err());
        assert!(connect_any(&[closed], false).await.is_err());
        assert!(connect_any(&[], true).await.is_err());
    }
}

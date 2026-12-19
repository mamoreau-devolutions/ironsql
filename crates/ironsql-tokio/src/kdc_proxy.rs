//! Kerberos through a KDC proxy (MS-KKDCP): `http://` and `https://` KDC URLs.
//!
//! sspi-rs wraps each Kerberos message in a `KDC-PROXY-MESSAGE` and asks the network client to POST it. It calls
//! the client synchronously, from the blocking thread that runs the authentication step, so the request is made
//! on the Tokio runtime and waited for there. `tcp://` and `udp://` URLs go to the connector's KDC client.

use std::io;
use std::sync::mpsc;
use std::time::Duration;

use ironsql_connector::sspi::generator::NetworkRequest;
use ironsql_connector::sspi::network_client::{NetworkClient, NetworkProtocol};
use ironsql_connector::sspi::{self, ErrorKind};
use ironsql_connector::sspi_auth::KdcClient;
use ironsql_tls::TlsOptions;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::runtime::Handle;

/// Longest a KDC proxy exchange may take.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Largest response accepted; Kerberos replies are a few kilobytes.
const MAX_RESPONSE: usize = 1024 * 1024;

/// The network client given to sspi-rs.
#[derive(Debug)]
pub(crate) struct KdcNetworkClient {
    runtime: Handle,
    /// An extra trusted certificate for `https://` proxies.
    ca_certificate: Option<Vec<u8>>,
}

impl KdcNetworkClient {
    /// Must be created on the runtime that will make the requests.
    pub(crate) fn new(ca_certificate: Option<Vec<u8>>) -> Self {
        Self {
            runtime: Handle::current(),
            ca_certificate,
        }
    }
}

impl NetworkClient for KdcNetworkClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
            return KdcClient.send(request);
        }
        let error = |message: String| sspi::Error::new(ErrorKind::NoAuthenticatingAuthority, message);
        let url = &request.url;
        let host = url
            .host_str()
            .ok_or_else(|| error(String::from("KDC proxy URL without a host")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| error(String::from("KDC proxy URL without a port")))?;
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let post = Post {
            tls: (request.protocol == NetworkProtocol::Https).then(|| TlsOptions {
                server_name: host.clone(),
                ca_certificate: self.ca_certificate.clone(),
                ..TlsOptions::default()
            }),
            host,
            port,
            target,
            body: request.data.clone(),
        };

        let (tx, rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let result = tokio::time::timeout(TIMEOUT, post.send())
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "KDC proxy timed out")));
            let _ = tx.send(result);
        });
        rx.recv()
            .map_err(|_| error(String::from("the KDC proxy request was dropped")))?
            .map_err(|e| error(format!("KDC proxy {url}: {e}")))
    }
}

/// An HTTP POST of a Kerberos message.
#[derive(Debug)]
pub(crate) struct Post {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Path and query.
    pub(crate) target: String,
    pub(crate) body: Vec<u8>,
    /// TLS settings, for `https://`.
    pub(crate) tls: Option<TlsOptions>,
}

impl Post {
    pub(crate) async fn send(self) -> io::Result<Vec<u8>> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        tcp.set_nodelay(true)?;
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\
             User-Agent: ironsql\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.target,
            self.port,
            self.body.len()
        )
        .into_bytes();
        request.extend_from_slice(&self.body);
        match &self.tls {
            Some(options) => {
                let mut tls = ironsql_tls::connect(tcp, options, false).await?;
                exchange(&mut tls, &request).await
            }
            None => {
                let mut tcp = tcp;
                exchange(&mut tcp, &request).await
            }
        }
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut response = HttpResponse::default();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            // Servers that close without a TLS close_notify, after a body read to its end.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        if let Some(body) = response.feed(&buf[..n], n == 0)? {
            return Ok(body);
        }
    }
}

/// An HTTP/1.1 response, parsed as it arrives.
#[derive(Debug, Default)]
struct HttpResponse {
    data: Vec<u8>,
    /// Offset of the body, once the headers are read.
    body_start: Option<usize>,
    content_length: Option<usize>,
    chunked: bool,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

impl HttpResponse {
    /// Adds received bytes (`eof` at the end of the stream); returns the body once complete.
    fn feed(&mut self, bytes: &[u8], eof: bool) -> io::Result<Option<Vec<u8>>> {
        self.data.extend_from_slice(bytes);
        if self.data.len() > MAX_RESPONSE {
            return Err(invalid("response too large"));
        }
        if self.body_start.is_none() {
            let Some(end) = self.data.windows(4).position(|w| w == b"\r\n\r\n") else {
                return if eof {
                    Err(invalid("connection closed in the headers"))
                } else {
                    Ok(None)
                };
            };
            self.parse_headers(end)?;
            self.body_start = Some(end + 4);
        }
        let body = &self.data[self.body_start.unwrap_or_default()..];
        if self.chunked {
            return match decode_chunked(body)? {
                Some(body) => Ok(Some(body)),
                None if eof => Err(invalid("connection closed in a chunked body")),
                None => Ok(None),
            };
        }
        match self.content_length {
            Some(len) if body.len() >= len => Ok(Some(body[..len].to_vec())),
            Some(_) if eof => Err(invalid("connection closed before the end of the body")),
            Some(_) => Ok(None),
            None if eof => Ok(Some(body.to_vec())),
            None => Ok(None),
        }
    }

    fn parse_headers(&mut self, end: usize) -> io::Result<()> {
        let head = core::str::from_utf8(&self.data[..end]).map_err(|_| invalid("headers are not text"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| invalid("malformed status line"))?;
        if status != 200 {
            return Err(io::Error::other(format!("HTTP status {status_line}")));
        }
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                self.content_length = Some(value.parse().map_err(|_| invalid("bad Content-Length"))?);
            } else if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
                self.chunked = true;
            }
        }
        Ok(())
    }
}

/// Decodes a chunked body; `None` until its last chunk has arrived.
fn decode_chunked(mut data: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_text = core::str::from_utf8(&data[..line_end]).map_err(|_| invalid("bad chunk size"))?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid("bad chunk size"))?;
        let chunk_start = line_end + 2;
        if size == 0 {
            return Ok(Some(body));
        }
        let Some(chunk) = data.get(chunk_start..chunk_start + size) else {
            return Ok(None);
        };
        body.extend_from_slice(chunk);
        let Some(rest) = data.get(chunk_start + size + 2..) else {
            return Ok(None);
        };
        data = rest;
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// Serves one request with `response`, and returns the request received.
    async fn serve_once(response: &'static [u8]) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            // Headers, then the 5-byte body.
            while !request.windows(4).any(|w| w == b"\r\n\r\n") || !request.ends_with(b"hello") {
                let n = tcp.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            tcp.write_all(response).await.unwrap();
            tcp.shutdown().await.unwrap();
            request
        });
        (port, task)
    }

    fn post(port: u16) -> Post {
        Post {
            host: String::from("127.0.0.1"),
            port,
            target: String::from("/KdcProxy?realm=x"),
            body: b"hello".to_vec(),
            tls: None,
        }
    }

    #[tokio::test]
    async fn posts_and_reads_the_body() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: 5\r\n\r\nworld"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nwor\r\n2;x=y\r\nld\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nworld",
        ] {
            let (port, server) = serve_once(response).await;
            assert_eq!(post(port).send().await.unwrap(), b"world");
            let request = String::from_utf8(server.await.unwrap()).unwrap();
            assert!(request.starts_with("POST /KdcProxy?realm=x HTTP/1.1\r\n"), "{request}");
            assert!(request.contains("Content-Type: application/kerberos\r\n"));
            assert!(request.contains("Content-Length: 5\r\n"));
        }
    }

    #[tokio::test]
    async fn posts_over_https() {
        use picky::hash::HashAlgorithm;
        use picky::key::{EcCurve, PrivateKey};
        use picky::signature::SignatureAlgorithm;
        use picky::x509::certificate::CertificateBuilder;
        use picky::x509::date::UtcDate;
        use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

        let validity = || (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
        let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
        let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let (from, to) = validity();
        let ca = CertificateBuilder::new()
            .validity(from, to)
            .self_signed(DirectoryName::new_common_name("KDC proxy test CA"), &ca_key)
            .ca(true)
            .signature_hash_type(ecdsa)
            .build()
            .unwrap();
        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let (from, to) = validity();
        let leaf = CertificateBuilder::new()
            .validity(from, to)
            .subject(DirectoryName::new_common_name("kdcproxy"), key.to_public_key().unwrap())
            .issuer_cert(&ca, &ca_key)
            .subject_alt_name(GeneralNames::new(GeneralName::new_ip_address(vec![127, 0, 0, 1])))
            .signature_hash_type(ecdsa)
            .build()
            .unwrap();
        let config =
            ironsql_tls::server::ServerTlsConfig::new(vec![leaf.to_der().unwrap()], key.to_pkcs8().unwrap()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Serves a trusting client, then sees an untrusting one abort the handshake.
        let server = tokio::spawn(async move {
            for trusted in [true, false] {
                let (tcp, _) = listener.accept().await.unwrap();
                let accepted = ironsql_tls::server::accept(tcp, &config, false).await;
                let Ok(mut tls) = accepted else {
                    assert!(!trusted, "handshake failed");
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.ends_with(b"hello") {
                    let n = tls.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "request cut short");
                    request.extend_from_slice(&buf[..n]);
                }
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld")
                    .await
                    .unwrap();
                tls.shutdown().await.unwrap();
            }
        });

        let tls = |ca_certificate| {
            Some(TlsOptions {
                server_name: String::from("127.0.0.1"),
                ca_certificate,
                ..TlsOptions::default()
            })
        };
        let trusted = Post {
            tls: tls(Some(ca.to_der().unwrap())),
            ..post(port)
        };
        assert_eq!(trusted.send().await.unwrap(), b"world");

        // Without the CA, the proxy's certificate is not trusted.
        let untrusted = Post {
            tls: tls(None),
            ..post(port)
        };
        assert!(untrusted.send().await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_errors_and_truncation() {
        for response in [
            &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nwor",
            b"garbage",
        ] {
            let (port, _server) = serve_once(response).await;
            assert!(
                post(port).send().await.is_err(),
                "{}",
                String::from_utf8_lossy(response)
            );
        }
    }
}

//! Server side of the TLS handshake (rustls), for TDS servers and test doubles.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};

use crate::{PreloginFramed, TDS8_ALPN};

/// A TLS stream accepted by a server.
pub type ServerTlsStream<S> = tokio_rustls::server::TlsStream<PreloginFramed<S>>;

/// The server certificate and key.
#[derive(Clone)]
pub struct ServerTlsConfig {
    /// TDS 7.x: handshake wrapped in PRELOGIN packets, TLS 1.2 only (as clients limit it).
    wrapped: Arc<ServerConfig>,
    /// TDS 8.0: TLS 1.2 or 1.3 on the raw transport, ALPN `tds/8.0`.
    strict: Arc<ServerConfig>,
}

impl core::fmt::Debug for ServerTlsConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerTlsConfig").finish_non_exhaustive()
    }
}

impl ServerTlsConfig {
    /// Creates the configuration from a DER certificate chain (server certificate first) and a DER private key
    /// (PKCS#8, PKCS#1 or SEC1).
    pub fn new(certificate_chain: Vec<Vec<u8>>, private_key: Vec<u8>) -> io::Result<Self> {
        let config = |versions: &[&'static rustls::SupportedProtocolVersion], alpn: bool| -> io::Result<_> {
            let chain = certificate_chain
                .iter()
                .map(|der| CertificateDer::from(der.clone()))
                .collect::<Vec<_>>();
            let key = PrivateKeyDer::try_from(private_key.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(versions)
                .map_err(io::Error::other)?
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if alpn {
                config.alpn_protocols = vec![TDS8_ALPN.to_vec()];
            }
            // No session tickets: with TLS 1.3 they would follow the handshake.
            config.send_tls13_tickets = 0;
            Ok(Arc::new(config))
        };
        Ok(Self {
            wrapped: config(&[&rustls::version::TLS12], false)?,
            strict: config(&[&rustls::version::TLS13, &rustls::version::TLS12], true)?,
        })
    }
}

/// Runs the server side of the TLS handshake over `stream`: carried in PRELOGIN packets with `prelogin_wrapped`
/// (TDS 7.x), or on the raw transport (TDS 8.0 strict).
pub async fn accept<S>(stream: S, config: &ServerTlsConfig, prelogin_wrapped: bool) -> io::Result<ServerTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_config = if prelogin_wrapped {
        &config.wrapped
    } else {
        &config.strict
    };
    let framed = PreloginFramed::new(stream, prelogin_wrapped);
    let mut tls = tokio_rustls::TlsAcceptor::from(Arc::clone(server_config))
        .accept(framed)
        .await?;
    // The server ends a TLS 1.2 handshake: its last flight may still sit in the framing buffer.
    let framed = tls.get_mut().0;
    framed.stop_wrapping();
    framed.flush().await?;
    Ok(tls)
}

/// The ALPN protocol the client selected, such as `tds/8.0`.
pub fn alpn_protocol<S>(stream: &ServerTlsStream<S>) -> Option<&[u8]> {
    stream.get_ref().1.alpn_protocol()
}

/// Takes the transport back out of the TLS stream, to continue without encryption (login-only encryption).
pub fn into_plain<S>(mut stream: ServerTlsStream<S>) -> io::Result<S> {
    stream.get_mut().0.take_inner().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "the transport was already taken out of the TLS stream",
        )
    })
}

#![doc = include_str!("../README.md")]

#[cfg(not(any(feature = "rustls", feature = "native-tls")))]
compile_error!("enable the `rustls` or the `native-tls` feature");

mod framed;

use std::io;

use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncWrite};

pub use self::framed::PreloginFramed;

/// ALPN protocol identifier of TDS 8.0.
pub const TDS8_ALPN: &[u8] = ironsql_pdu::TDS8_ALPN;

/// TLS settings for a connection.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Name to validate the server certificate against (SNI).
    pub server_name: String,
    /// Skip certificate validation. Insecure: for development only.
    pub trust_server_certificate: bool,
    /// Extra trusted certificate (PEM or DER), such as a self-signed server certificate or a private CA.
    pub ca_certificate: Option<Vec<u8>>,
    /// Offer the `tds/8.0` ALPN protocol (strict encryption).
    pub alpn_tds8: bool,
}

#[cfg(feature = "rustls")]
mod backend {
    use std::io;
    use std::sync::Arc;

    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
    use tokio_rustls::rustls::pki_types::pem::PemObject as _;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

    use crate::{PreloginFramed, TDS8_ALPN, TlsOptions};

    pub type TlsStream<S> = tokio_rustls::client::TlsStream<PreloginFramed<S>>;

    pub(crate) async fn connect<S>(framed: PreloginFramed<S>, options: &TlsOptions) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let config = client_config(options, framed.is_wrapping())?;
        let server_name = ServerName::try_from(options.server_name.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(server_name, framed)
            .await
    }

    pub(crate) fn framed_mut<S>(stream: &mut TlsStream<S>) -> &mut PreloginFramed<S> {
        stream.get_mut().0
    }

    pub(crate) fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>> {
        let (_, connection) = stream.get_ref();
        connection.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
    }

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(aws_lc_rs::default_provider())
    }

    fn client_config(options: &TlsOptions, prelogin_wrapped: bool) -> io::Result<ClientConfig> {
        let provider = provider();
        // TLS 1.3 is only used with TDS 8.0: in TDS 7.x the server keeps wrapping post-handshake messages
        // (session tickets) in PRELOGIN packets, so the PRELOGIN-wrapped handshake is limited to TLS 1.2.
        let versions: &[&rustls::SupportedProtocolVersion] = if prelogin_wrapped {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(versions)
            .map_err(io::Error::other)?;

        let mut config = if options.trust_server_certificate {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for error in &native.errors {
                tracing::debug!(%error, "failed to load a native root certificate");
            }
            roots.add_parsable_certificates(native.certs);

            if let Some(ca) = &options.ca_certificate {
                for cert in parse_certificates(ca)? {
                    roots
                        .add(cert)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        if options.alpn_tds8 {
            config.alpn_protocols = vec![TDS8_ALPN.to_vec()];
        }
        // SQL Server does not support session resumption across connections in a useful way.
        config.resumption = rustls::client::Resumption::disabled();
        Ok(config)
    }

    fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
        if data.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(data)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        } else {
            Ok(vec![CertificateDer::from(data.to_vec())])
        }
    }

    /// Accepts any certificate (`TrustServerCertificate=true`).
    #[derive(Debug)]
    struct NoVerifier(Arc<CryptoProvider>);

    impl ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        // Signatures are not checked either: they prove nothing without a trusted certificate, and webpki
        // cannot parse the X.509 v1 certificates SQL Server generates for itself.
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[cfg(all(feature = "native-tls", not(feature = "rustls")))]
mod backend {
    use std::io;

    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_native_tls::native_tls;

    use crate::{PreloginFramed, TlsOptions};

    pub type TlsStream<S> = tokio_native_tls::TlsStream<PreloginFramed<S>>;

    pub(crate) async fn connect<S>(framed: PreloginFramed<S>, options: &TlsOptions) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut builder = native_tls::TlsConnector::builder();
        if framed.is_wrapping() {
            // TLS 1.3 is only used with TDS 8.0 (see the rustls backend).
            builder.max_protocol_version(Some(native_tls::Protocol::Tlsv12));
        }
        if options.trust_server_certificate {
            builder
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true);
        }
        if let Some(ca) = &options.ca_certificate {
            let cert = if ca.starts_with(b"-----BEGIN") {
                native_tls::Certificate::from_pem(ca)
            } else {
                native_tls::Certificate::from_der(ca)
            }
            .map_err(io::Error::other)?;
            builder.add_root_certificate(cert);
        }
        if options.alpn_tds8 {
            builder.request_alpns(&["tds/8.0"]);
        }
        tracing::debug!(server_name = %options.server_name, "starting native TLS handshake");
        let connector = tokio_native_tls::TlsConnector::from(builder.build().map_err(io::Error::other)?);
        connector
            .connect(&options.server_name, framed)
            .await
            .map_err(io::Error::other)
    }

    pub(crate) fn framed_mut<S>(stream: &mut TlsStream<S>) -> &mut PreloginFramed<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.get_mut().get_mut().get_mut()
    }

    pub(crate) fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.get_ref().peer_certificate().ok().flatten()?.to_der().ok()
    }
}

pub use backend::TlsStream;

/// Runs the TLS handshake over `stream`.
///
/// With `prelogin_wrapped` (TDS 7.x), the handshake is carried in PRELOGIN packets; afterwards TLS records flow
/// directly on the transport. Without it (TDS 8.0 strict), TLS starts on the raw transport.
pub async fn connect<S>(stream: S, options: &TlsOptions, prelogin_wrapped: bool) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let framed = PreloginFramed::new(stream, prelogin_wrapped);
    let mut tls = backend::connect(framed, options).await?;
    backend::framed_mut(&mut tls).stop_wrapping();
    Ok(tls)
}

/// Takes the transport back out of a TLS stream, to continue without encryption (login-only encryption).
pub fn into_plain<S>(mut stream: TlsStream<S>) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    backend::framed_mut(&mut stream).take_inner().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "the transport was already taken out of the TLS stream",
        )
    })
}

/// DER encoding of the server certificate.
pub fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    backend::peer_certificate(stream)
}

/// The `tls-server-end-point` channel binding value (RFC 5929) for the server certificate.
pub fn server_end_point<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    peer_certificate(stream).map(|der| certificate_hash(&der))
}

/// Hashes a certificate for `tls-server-end-point`: with the hash of its signature algorithm, and SHA-256
/// when that is MD5 or SHA-1 (RFC 5929 section 4.1).
pub fn certificate_hash(der: &[u8]) -> Vec<u8> {
    match signature_hash(der) {
        SignatureHash::Sha384 => sha2::Sha384::digest(der).to_vec(),
        SignatureHash::Sha512 => sha2::Sha512::digest(der).to_vec(),
        SignatureHash::Sha256 => sha2::Sha256::digest(der).to_vec(),
    }
}

enum SignatureHash {
    Sha256,
    Sha384,
    Sha512,
}

fn signature_hash(der: &[u8]) -> SignatureHash {
    const SHA384_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
    const SHA512_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
    const ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
    const ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm AlgorithmIdentifier, signature }
    let oid = (|| {
        let (_, certificate, _) = read_tlv(der)?;
        let (_, _tbs, rest) = read_tlv(certificate)?;
        let (_, algorithm, _) = read_tlv(rest)?;
        let (tag, oid, _) = read_tlv(algorithm)?;
        (tag == 0x06).then_some(oid)
    })();

    match oid {
        Some(SHA384_RSA | ECDSA_SHA384) => SignatureHash::Sha384,
        Some(SHA512_RSA | ECDSA_SHA512) => SignatureHash::Sha512,
        _ => SignatureHash::Sha256,
    }
}

/// Reads one DER TLV: returns (tag, content, rest).
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes.iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_walk() {
        // SEQUENCE { SEQUENCE {}, SEQUENCE { OID ecdsa-with-SHA384 }, BIT STRING {} }
        let der = [
            0x30, 0x10, 0x30, 0x00, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03, 0x03, 0x00,
        ];
        assert!(matches!(signature_hash(&der[..der.len()]), SignatureHash::Sha384));
        assert_eq!(certificate_hash(&der).len(), 48);
        assert_eq!(certificate_hash(&[0x30, 0x00]).len(), 32);
    }
}

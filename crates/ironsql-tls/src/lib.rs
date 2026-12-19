#![doc = include_str!("../README.md")]

#[cfg(not(any(feature = "rustls", feature = "native-tls")))]
compile_error!("enable the `rustls` or the `native-tls` feature");

mod framed;
#[cfg(feature = "server")]
pub mod server;

use std::io;

use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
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

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
    use tokio::io::{AsyncRead, AsyncWrite};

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

    pub(crate) fn client_config(options: &TlsOptions, prelogin_wrapped: bool) -> io::Result<ClientConfig> {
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
/// when that is MD5 or SHA-1 or cannot be determined (RFC 5929 section 4.1).
pub fn certificate_hash(der: &[u8]) -> Vec<u8> {
    end_point_hash(der).digest(der)
}

fn end_point_hash(der: &[u8]) -> HashAlgorithm {
    let signature = picky::x509::Cert::from_der(der)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    }
}

#[cfg(test)]
mod tests {
    use picky::key::{EcCurve, EdAlgorithm, PrivateKey};
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;

    use super::*;

    /// Post-quantum key exchange comes first (rustls 0.23.48+ with aws-lc-rs), in both TDS 7.x and 8.0 handshakes.
    #[cfg(feature = "rustls")]
    #[test]
    fn prefers_post_quantum_key_exchange() {
        for prelogin_wrapped in [false, true] {
            let options = TlsOptions {
                server_name: String::from("localhost"),
                ..TlsOptions::default()
            };
            let config = backend::client_config(&options, prelogin_wrapped).unwrap();
            let groups: Vec<_> = config.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
            assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768), "{groups:?}");
        }
    }

    fn certificate(key: &PrivateKey, signature: SignatureAlgorithm) -> Vec<u8> {
        CertificateBuilder::new()
            .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2034, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("ironsql"), key)
            .signature_hash_type(signature)
            .build()
            .unwrap()
            .to_der()
            .unwrap()
    }

    #[test]
    fn end_point_hash_follows_the_signature() {
        use HashAlgorithm::{MD5, SHA1, SHA2_256, SHA2_384, SHA2_512};
        use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15};

        let p256 = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let p384 = PrivateKey::generate_ec(EcCurve::NistP384).unwrap();
        let rsa = PrivateKey::generate_rsa(1024).unwrap();
        for (key, signature, expected) in [
            (&p256, Ecdsa(SHA2_256), SHA2_256),
            (&p384, Ecdsa(SHA2_384), SHA2_384),
            (&rsa, RsaPkcs1v15(SHA2_512), SHA2_512),
            // MD5 and SHA-1 are replaced with SHA-256.
            (&rsa, RsaPkcs1v15(SHA1), SHA2_256),
            (&rsa, RsaPkcs1v15(MD5), SHA2_256),
        ] {
            let der = certificate(key, signature);
            assert_eq!(end_point_hash(&der), expected, "{signature:?}");
            assert_eq!(certificate_hash(&der), expected.digest(&der));
        }

        let ed25519 = PrivateKey::generate_ed(EdAlgorithm::Ed25519, true).unwrap();
        let der = certificate(&ed25519, SignatureAlgorithm::Ed25519);
        assert_eq!(certificate_hash(&der).len(), 64);
    }

    #[test]
    fn end_point_hash_of_garbage_is_sha256() {
        assert_eq!(end_point_hash(&[0x30, 0x00]), HashAlgorithm::SHA2_256);
        assert_eq!(certificate_hash(&[]).len(), 32);
    }
}

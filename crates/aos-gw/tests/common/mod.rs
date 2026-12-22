//! TLS side of the mock upstreams. The certificates are described in `tests/tls/README.md`.

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

/// The test CA, which the gateway under test must be told to trust.
pub const CA: &[u8] = include_bytes!("../tls/ca.pem");
/// Certificate for `api.test` and `other.test`, issued by [`CA`].
pub const GOOD: &[u8] = include_bytes!("../tls/good.pem");

/// A TLS server with the certificate and key in `pem`.
pub fn acceptor(pem: &[u8]) -> TlsAcceptor {
    let certs = CertificateDer::pem_slice_iter(pem)
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(pem).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

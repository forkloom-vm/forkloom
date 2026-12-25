//! TLS side of the mock upstreams. The certificates are described in `tests/tls/README.md`.

// Not every test file uses all of this.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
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

/// A listener whose connections are discarded when they are closed, as in a World. Elsewhere than
/// on Linux, where no gateway runs, nobody could tell when that is safe.
pub fn listen() -> TcpListener {
    let s = TcpSocket::new_v4().unwrap();
    if cfg!(target_os = "linux") {
        #[allow(deprecated)]
        s.set_linger(Some(Duration::ZERO)).unwrap();
    }
    s.set_send_buffer_size(128 * 1024).unwrap();
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    s.listen(64).unwrap()
}

/// A client that takes little without reading, so that most of an answer waits at the gateway.
#[cfg(target_os = "linux")]
pub async fn slow_client(to: SocketAddr) -> TcpStream {
    let s = TcpSocket::new_v4().unwrap();
    s.set_recv_buffer_size(4096).unwrap();
    s.connect(to).await.unwrap()
}

//! Reaching an upstream: who opens the TCP connection, and the TLS on top of it.
//!
//! The proxy never opens a connection itself. In `aos-gw-worker` it asks `agentd` for one; it
//! always speaks TLS over what it gets, so there is no plaintext mode to misconfigure.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::control::RouteIndex;
use crate::error::{GwError, Result};
use crate::policy::{RouteRule, SsrfPolicy};

/// A connected byte stream.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {
    /// Once this side is shut down: whether the other side has yet to confirm bytes, or the end,
    /// sent to it, or to end its own side. Closing the connection discards what is not confirmed.
    fn unconfirmed(&self) -> bool {
        false
    }
}

impl Io for TcpStream {
    fn unconfirmed(&self) -> bool {
        // Linux knows the peer until then.
        cfg!(target_os = "linux") && self.peer_addr().is_ok()
    }
}

#[cfg(unix)]
impl Io for tokio::net::UnixStream {}

/// Why there is no connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectFailure {
    /// Too many connections or requests for one.
    Busy,
    /// The name did not resolve.
    Dns,
    /// The name resolved to a forbidden address.
    Ssrf,
    /// The connection was refused, reset or timed out.
    Connect,
    /// The proxy on the way refused to connect, or its answer was none.
    Proxy,
    /// Audit records cannot be stored, so no request may go out.
    Audit,
}

/// Result of [`Connector::connect`].
pub type ConnectResult = std::result::Result<Box<dyn Io>, ConnectFailure>;

/// Opens the TCP connection for a route.
pub trait Connector: Send + Sync {
    /// Connect to the upstream of `rule`, which is the route at index `route` of the policy.
    fn connect<'a>(
        &'a self,
        route: usize,
        rule: &'a RouteRule,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>>;
}

/// Opens the TCP connection of a TLS or TCP route, which is passed through as it is.
pub trait TunnelConnector: Send + Sync {
    /// Connect to the upstream of this route, for a TLS route with a wildcard to `name`.
    fn connect<'a>(
        &'a self,
        route: RouteIndex,
        name: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>>;
}

/// Resolves and connects in this process, after checking every address against `ssrf`.
#[derive(Debug, Clone, Copy)]
pub struct DirectConnector {
    pub ssrf: SsrfPolicy,
}

impl Connector for DirectConnector {
    fn connect<'a>(
        &'a self,
        _route: usize,
        rule: &'a RouteRule,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>> {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = match rule.upstream_connect_addr {
                Some(addr) => vec![addr],
                None => tokio::net::lookup_host((rule.host.as_str(), rule.upstream_port))
                    .await
                    .map_err(|_| ConnectFailure::Dns)?
                    .collect(),
            };
            // One forbidden address condemns the whole answer: a mixed record set is how DNS
            // rebinding gets past a check of the first entry.
            if addrs.iter().any(|a| self.ssrf.check_ip(a.ip()).is_err()) {
                return Err(ConnectFailure::Ssrf);
            }
            let addr = addrs.first().ok_or(ConnectFailure::Dns)?;
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|_| ConnectFailure::Connect)?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn Io>)
        })
    }
}

/// Client TLS settings: TLS 1.2 or later, `http/1.1` only, the Mozilla roots plus
/// `extra_ca_pem`.
pub fn client_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>> {
    let bad = |e: String| GwError::InvalidPolicy(format!("extra CA certificates: {e}"));
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        let before = roots.len();
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.map_err(|e| bad(e.to_string()))?)
                .map_err(|e| bad(e.to_string()))?;
        }
        if roots.len() == before {
            return Err(bad("no certificate found".into()));
        }
    }
    // rustls marks its ring provider deprecated for lack of post-quantum key exchange. `ring`
    // is the backend this design chose (R-023, section 4).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| GwError::Crypto(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

//! Control channel between `agentd` and one World's `aos-gw-worker` (R-023 design, section 4).
//!
//! Frames are a 4-byte big-endian length followed by that many bytes of JSON, on an `AF_UNIX`
//! `SOCK_STREAM` socketpair. `Config`, the first message, carries the listeners and each
//! `Connected` carries the upstream socket, as `SCM_RIGHTS` fds on the frame's first byte. A
//! stream socket never merges two messages that both carry fds into one read, and it keeps their
//! order, so a receiver may queue fds as they arrive and take one per `Connected`.
//!
//! `agentd` treats everything the gateway sends as untrusted.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use aos_types::{EpochId, WorldId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::audit::GatewayEvent;
use crate::error::{GwError, Result};
use crate::names::{leads_to, name_or_wildcard};
use crate::policy::{
    AllowedMethod, CapabilityPolicy, CredentialInjection, RouteRule, SecretValue, dns_name,
};
use crate::upstream::ConnectFailure;

/// Largest frame `agentd` sends (`Config`).
pub const MAX_TO_GATEWAY_FRAME: usize = 2 * 1024 * 1024;
/// Largest frame the gateway may send.
pub const MAX_FROM_GATEWAY_FRAME: usize = 64 * 1024;
/// Most events in one `Audit` frame, and the length of the gateway's event queue.
pub const MAX_EVENTS: usize = 256;
/// Most `Connect` requests without an answer. Also the most open upstream connections for HTTP
/// routes, and the most for TLS and TCP routes together.
pub const MAX_CONNECTS: usize = 64;
/// `Connect` requests per second, and at once. The gateway keeps to it by itself.
pub const CONNECT_RATE: (u32, u32) = (100, 200);
/// Most HTTP routes of one World, and most TLS routes.
pub const MAX_ROUTES: usize = 64;
/// Most different ports of one World's TLS routes. Each has a listener.
pub const MAX_TLS_PORTS: usize = 8;
/// Most TCP routes of one World. Each has a listener.
pub const MAX_TCP_ROUTES: usize = 16;
/// Where the gateway answers DNS queries, so no TLS or TCP route can have it.
pub const DNS_PORT: u16 = 53;
/// The first of the addresses that stand for the names of TCP routes (RFC 2544, never on the
/// internet).
const FIRST_TCP_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 1, 1);
/// Most bytes of distinct secrets of one World. The reflection scanner needs many times that
/// much memory, and the gateway has 256 MiB in total.
pub const MAX_TOTAL_SECRET_BYTES: usize = 64 * 1024;

/// `agentd` to gateway.
#[derive(Serialize, Deserialize)]
pub enum ToGateway {
    /// First message, with the listeners ([`GatewayConfig::listeners`]).
    Config(Box<GatewayConfig>),
    /// Answer to `Connect`, with the connected, non-blocking socket.
    Connected { req_id: u32 },
    /// Answer to `Connect` when there is no connection.
    Failed { req_id: u32, kind: ConnectFailure },
    /// Finish the requests in flight, accept no others, then exit.
    Drain,
}

/// Gateway to `agentd`.
#[derive(Debug, Serialize, Deserialize)]
pub enum FromGateway {
    /// The configuration is valid and connections are being accepted.
    Ready,
    /// Connect to the upstream of this route: for a TLS route with a wildcard to `name`, which no
    /// other route has.
    Connect {
        req_id: u32,
        route: RouteIndex,
        name: Option<String>,
    },
    /// Audit events, oldest first.
    Audit { events: Vec<GatewayEvent> },
    /// Answer to a worker started with `--self-test`.
    Probes(Vec<(String, String)>),
}

/// A route by its place in [`GatewayConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteIndex {
    Http(u32),
    Tls(u32),
    Tcp(u32),
}

/// Everything a gateway needs to know. No `Debug`: it holds secrets.
#[derive(Serialize, Deserialize)]
pub struct GatewayConfig {
    pub world_id: WorldId,
    pub epoch: EpochId,
    pub routes: Vec<RouteConfig>,
    /// Whether the listener for `routes` is a TCP one, in the World's network; else it is a Unix
    /// socket.
    pub routes_over_tcp: bool,
    pub tls_routes: Vec<TlsRouteConfig>,
    pub tcp_routes: Vec<TcpRouteConfig>,
    /// PEM certificates trusted in addition to the built-in roots.
    pub extra_ca_pem: Option<String>,
}

/// A server whose TLS connections are passed through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRouteConfig {
    /// Canonical DNS name.
    pub host: String,
    pub port: u16,
}

/// A server whose connections are passed through whatever they carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpRouteConfig {
    /// Canonical DNS name.
    pub host: String,
    pub port: u16,
}

/// Where a World finds each of `routes`. Nothing in such a connection says whom it is for, so every
/// name has an address of its own. There is one TCP listener for each route, in this order.
#[must_use]
pub fn tcp_addresses(routes: &[TcpRouteConfig]) -> Vec<SocketAddrV4> {
    let mut names: Vec<&String> = Vec::new();
    let mut addresses = Vec::with_capacity(routes.len());
    for r in routes {
        let known = names.iter().position(|n| **n == r.host);
        let i = known.unwrap_or_else(|| {
            names.push(&r.host);
            names.len() - 1
        });
        let ip = Ipv4Addr::from_bits(FIRST_TCP_ADDR.to_bits() + i as u32);
        addresses.push(SocketAddrV4::new(ip, r.port));
    }
    addresses
}

/// Which of `routes` a TLS connection to `name` on `port` uses: the one for just this name, else the
/// narrowest wildcard.
#[must_use]
pub fn tls_route(routes: &[TlsRouteConfig], name: &str, port: u16) -> Option<usize> {
    let fits = |r: &TlsRouteConfig| r.port == port && leads_to(&r.host, name);
    let fitting = routes.iter().enumerate().filter(|(_, r)| fits(r));
    let best = fitting.max_by_key(|(_, r)| (r.host == name, r.host.len()));
    best.map(|(i, _)| i)
}

/// The ports of `routes`, each once, in the order of their first appearance. There is one TLS
/// listener for each, in this order.
#[must_use]
pub fn tls_ports(routes: &[TlsRouteConfig]) -> Vec<u16> {
    let mut ports = Vec::new();
    for r in routes {
        if !ports.contains(&r.port) {
            ports.push(r.port);
        }
    }
    ports
}

/// One approved route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub host: String,
    pub port: u16,
    pub path_prefix: String,
    pub methods: Vec<AllowedMethod>,
    pub credential: Option<CredentialConfig>,
}

/// The credential a route injects.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialConfig {
    pub label: String,
    /// Header that carries the value as is; `None` means `Authorization: Bearer <value>`.
    pub header: Option<String>,
    pub value: Zeroizing<String>,
}

impl fmt::Debug for CredentialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialConfig")
            .field("label", &self.label)
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl GatewayConfig {
    /// How many listeners come with this configuration: one for the reverse proxy if there are
    /// HTTP routes; if there are TLS or TCP routes, one for DNS, one for each of [`tls_ports`] and
    /// one for each of [`tcp_addresses`]. That is also their order.
    #[must_use]
    pub fn listeners(&self) -> usize {
        let net = match tls_ports(&self.tls_routes).len() + self.tcp_routes.len() {
            0 => 0,
            n => 1 + n,
        };
        usize::from(!self.routes.is_empty()) + net
    }

    /// Validate all routes and build the policy the proxy enforces. Route indexes are kept.
    pub fn policy(&self) -> Result<CapabilityPolicy> {
        let bad = |m: String| Err(GwError::InvalidPolicy(m));
        if self.listeners() == 0 {
            return bad("a gateway needs a route".into());
        }
        if self.routes.len().max(self.tls_routes.len()) > MAX_ROUTES {
            return bad(format!("a world has at most {MAX_ROUTES} routes of a kind"));
        }
        if tls_ports(&self.tls_routes).len() > MAX_TLS_PORTS {
            return bad(format!(
                "the TLS routes of a world have at most {MAX_TLS_PORTS} different ports"
            ));
        }
        for (i, r) in self.tls_routes.iter().enumerate() {
            let host = name_or_wildcard(&r.host);
            if host.as_ref() != Some(&r.host) || matches!(r.port, 0 | DNS_PORT) {
                return bad(format!("TLS route {i} has a bad host or port"));
            }
            if self.tls_routes[..i].contains(r) {
                return bad(format!("TLS route {i} is there twice"));
            }
        }
        if self.tcp_routes.len() > MAX_TCP_ROUTES {
            return bad(format!("a world has at most {MAX_TCP_ROUTES} TCP routes"));
        }
        for (i, r) in self.tcp_routes.iter().enumerate() {
            if dns_name(&r.host).as_ref() != Some(&r.host) || matches!(r.port, 0 | DNS_PORT) {
                return bad(format!("TCP route {i} has a bad host or port"));
            }
            if self.tcp_routes[..i].contains(r) {
                return bad(format!("TCP route {i} is there twice"));
            }
            // It would need two addresses.
            if self.tls_routes.iter().any(|t| t.host == r.host) {
                return bad(format!(
                    "{} is in a TLS route and in a TCP route; one kind must have all its ports",
                    r.host
                ));
            }
        }
        let mut secrets: Vec<&str> = self
            .routes
            .iter()
            .filter_map(|r| r.credential.as_ref().map(|c| c.value.as_str()))
            .collect();
        secrets.sort_unstable();
        secrets.dedup();
        if secrets.iter().map(|s| s.len()).sum::<usize>() > MAX_TOTAL_SECRET_BYTES {
            return bad(format!(
                "the secrets of one world exceed {MAX_TOTAL_SECRET_BYTES} bytes in total"
            ));
        }
        let mut policy = CapabilityPolicy::deny_all();
        for r in &self.routes {
            let mut rule = RouteRule::new(&r.host, r.port, &r.path_prefix, r.methods.clone())?;
            if let Some(c) = &r.credential {
                let value = SecretValue::new(c.value.as_str())?;
                rule = rule.with_credential(match &c.header {
                    None => CredentialInjection::bearer(&c.label, value)?,
                    Some(h) => CredentialInjection::custom_header(&c.label, h, value)?,
                });
            }
            policy = policy.with_route(rule);
        }
        Ok(policy)
    }
}

/// Encode one frame. Zeroized on drop, because `Config` holds secrets.
pub fn encode<T: Serialize>(msg: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let body = Zeroizing::new(serde_json::to_vec(msg).map_err(io::Error::other)?);
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(4 + body.len()));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encode events as `Audit` frames within [`MAX_FROM_GATEWAY_FRAME`] and [`MAX_EVENTS`].
pub fn encode_events(events: Vec<GatewayEvent>) -> io::Result<Vec<Zeroizing<Vec<u8>>>> {
    // `{"Audit":{"events":[]}}` and the length prefix, with room to spare.
    const ENVELOPE: usize = 64;
    let mut frames = Vec::new();
    let mut batch = Vec::new();
    let mut size = ENVELOPE;
    for ev in events {
        let len = serde_json::to_vec(&ev).map_err(io::Error::other)?.len() + 1;
        if !batch.is_empty() && (batch.len() == MAX_EVENTS || size + len > MAX_FROM_GATEWAY_FRAME) {
            frames.push(encode(&FromGateway::Audit {
                events: std::mem::take(&mut batch),
            })?);
            size = ENVELOPE;
        }
        size += len;
        batch.push(ev);
    }
    if !batch.is_empty() {
        frames.push(encode(&FromGateway::Audit { events: batch })?);
    }
    Ok(frames)
}

/// Reassembles frames from reads of any size. The length is checked before the body is kept.
#[derive(Default)]
pub struct FrameBuf {
    buf: Zeroizing<Vec<u8>>,
}

impl FrameBuf {
    /// Append bytes as they were read.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Take the next complete frame. An oversized or malformed one is an error.
    pub fn next<T: DeserializeOwned>(&mut self, max: usize) -> io::Result<Option<T>> {
        let Some(len) = self.buf.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(*len) as usize;
        if len > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame of {len} bytes exceeds {max}"),
            ));
        }
        let Some(body) = self.buf.get(4..4 + len) else {
            return Ok(None);
        };
        let msg = serde_json::from_slice(body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.buf.drain(..4 + len);
        Ok(Some(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditOutcome, MAX_EVENT_PATH};

    fn config(secrets: &[&str]) -> GatewayConfig {
        GatewayConfig {
            world_id: WorldId::random(),
            epoch: EpochId::FIRST,
            routes: secrets
                .iter()
                .enumerate()
                .map(|(i, s)| RouteConfig {
                    host: format!("h{i}.test"),
                    port: 443,
                    path_prefix: "/".into(),
                    methods: vec![AllowedMethod::Get],
                    credential: Some(CredentialConfig {
                        label: format!("c{i}"),
                        header: None,
                        value: Zeroizing::new((*s).to_owned()),
                    }),
                })
                .collect(),
            routes_over_tcp: false,
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            extra_ca_pem: None,
        }
    }

    fn tls(host: &str, port: u16) -> TlsRouteConfig {
        TlsRouteConfig {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn tls_routes_are_checked_and_say_how_many_listeners_there_are() {
        let with = |http: &[&str], tls_routes: &[TlsRouteConfig]| GatewayConfig {
            tls_routes: tls_routes.to_vec(),
            ..config(http)
        };
        let secret = ["0123456789abcdef"];
        for (http, routes, listeners) in [
            (&secret[..], vec![], 1),
            (&[], vec![tls("a.test", 443)], 2),
            (&[], vec![tls("a.test", 443), tls("b.test", 443)], 2),
            (&secret, vec![tls("a.test", 8443), tls("a.test", 443)], 4),
        ] {
            let c = with(http, &routes);
            c.policy().unwrap();
            assert_eq!(c.listeners(), listeners);
        }
        let many = |n: u16| (1..=n).map(|p| tls("a.test", p)).collect::<Vec<_>>();
        with(&[], &many(8)).policy().unwrap();
        for routes in [
            many(9),
            vec![tls("a.test", 0)],
            vec![tls("a.test", 53)],
            vec![tls("A.test", 443)],
            vec![tls("10.0.0.1", 443)],
            vec![tls("a.test", 443), tls("a.test", 443)],
            (0..65).map(|i| tls(&format!("h{i}.test"), 443)).collect(),
        ] {
            assert!(with(&secret, &routes).policy().is_err(), "{routes:?}");
        }
        with(&[], &[tls("*.a.test", 443), tls("a.test", 443)])
            .policy()
            .unwrap();
        for bad in ["*.A.test", "*.test", "*.a.local", "a.*.test"] {
            assert!(with(&[], &[tls(bad, 443)]).policy().is_err(), "{bad}");
        }
        // The order of the listeners.
        let routes = [tls("a.test", 8443), tls("b.test", 443), tls("c.test", 8443)];
        assert_eq!(tls_ports(&routes), [8443, 443]);
    }

    #[test]
    fn a_name_uses_its_own_tls_route_or_else_the_narrowest_wildcard_with_the_port() {
        let routes = [
            tls("*.a.test", 443),
            tls("*.long.a.test", 443),
            tls("x.a.test", 443),
            tls("*.a.test", 8443),
            tls("*.x.a.test", 9443),
            // As long as the wildcard after it.
            tls("x.b.test", 443),
            tls("*.b.test", 443),
        ];
        for (name, port, route) in [
            ("x.a.test", 443, Some(2)),
            ("y.a.test", 443, Some(0)),
            ("y.long.a.test", 443, Some(1)),
            ("long.a.test", 443, Some(0)),
            ("x.a.test", 8443, Some(3)),
            ("y.x.a.test", 443, Some(0)),
            ("y.x.a.test", 9443, Some(4)),
            ("x.b.test", 443, Some(5)),
            ("y.b.test", 443, Some(6)),
            ("a.test", 443, None),
            ("x.a.test", 9443, None),
            ("y.a.test", 80, None),
        ] {
            assert_eq!(tls_route(&routes, name, port), route, "{name}:{port}");
        }
    }

    #[test]
    fn tcp_routes_have_an_address_for_each_name_and_share_none_with_tls_routes() {
        let tcp = |host: &str, port| TcpRouteConfig {
            host: host.into(),
            port,
        };
        let with = |http: &[&str], tls_routes: &[TlsRouteConfig], tcp_routes: &[TcpRouteConfig]| {
            GatewayConfig {
                tls_routes: tls_routes.to_vec(),
                tcp_routes: tcp_routes.to_vec(),
                ..config(http)
            }
        };
        let routes = [
            tcp("db.test", 5432),
            tcp("git.test", 22),
            tcp("db.test", 22),
            tcp("x.test", 443),
        ];
        let addresses = tcp_addresses(&routes);
        let shown = addresses.iter().map(ToString::to_string);
        assert_eq!(
            shown.collect::<Vec<_>>(),
            [
                "198.18.1.1:5432",
                "198.18.1.2:22",
                "198.18.1.1:22",
                "198.18.1.3:443"
            ]
        );
        for (http, tls_routes, listeners) in [
            (&[][..], vec![], 5),
            (&["0123456789abcdef"], vec![tls("a.test", 443)], 7),
        ] {
            let c = with(http, &tls_routes, &routes);
            c.policy().unwrap();
            assert_eq!(c.listeners(), listeners);
        }
        let many = |n: u16| (1..=n).map(|p| tcp("a.test", p)).collect::<Vec<_>>();
        with(&[], &[], &many(16)).policy().unwrap();
        for routes in [
            many(17),
            vec![tcp("a.test", 0)],
            vec![tcp("a.test", 53)],
            vec![tcp("A.test", 22)],
            vec![tcp("10.0.0.1", 22)],
            vec![tcp("a.test", 22), tcp("a.test", 22)],
            vec![tcp("b.test", 22)],
        ] {
            let c = with(&[], &[tls("b.test", 443)], &routes);
            assert!(c.policy().is_err(), "{routes:?}");
        }
    }

    #[test]
    fn frames_survive_any_split_and_oversized_ones_are_refused_from_the_length_alone() {
        let mut wire = encode(&FromGateway::Ready).unwrap().to_vec();
        wire.extend_from_slice(
            &encode(&FromGateway::Connect {
                req_id: 7,
                route: RouteIndex::Tls(1),
                name: Some("a.test".into()),
            })
            .unwrap(),
        );
        let mut buf = FrameBuf::default();
        let mut seen = Vec::new();
        for b in wire {
            buf.push(&[b]);
            while let Some(m) = buf.next::<FromGateway>(MAX_FROM_GATEWAY_FRAME).unwrap() {
                seen.push(format!("{m:?}"));
            }
        }
        assert_eq!(
            seen,
            [
                "Ready",
                "Connect { req_id: 7, route: Tls(1), name: Some(\"a.test\") }"
            ]
        );

        let mut buf = FrameBuf::default();
        buf.push(&(MAX_FROM_GATEWAY_FRAME as u32 + 1).to_be_bytes());
        assert!(buf.next::<FromGateway>(MAX_FROM_GATEWAY_FRAME).is_err());
    }

    #[test]
    fn a_full_queue_of_the_largest_events_is_split_into_legal_frames() {
        // `"` is legal in a request path and doubles in JSON.
        let mut ev = GatewayEvent::new(None, &"h".repeat(253), &format!("/{}", "\"".repeat(4096)));
        ev.outcome = AuditOutcome::Denied;
        assert!(ev.path_truncated && ev.path.len() == MAX_EVENT_PATH);
        let frames = encode_events(vec![ev; MAX_EVENTS]).unwrap();
        assert!(frames.len() > 1);
        let mut total = 0;
        for f in frames {
            assert!(f.len() - 4 <= MAX_FROM_GATEWAY_FRAME, "{}", f.len());
            let mut buf = FrameBuf::default();
            buf.push(&f);
            let Some(FromGateway::Audit { events }) = buf.next(MAX_FROM_GATEWAY_FRAME).unwrap()
            else {
                panic!("not an audit frame");
            };
            total += events.len();
        }
        assert_eq!(total, MAX_EVENTS);
    }

    #[test]
    fn config_limits_routes_and_total_secret_bytes_and_never_prints_a_secret() {
        assert!(config(&[]).policy().is_err());
        assert!(
            config(&["0123456789abcdef"; MAX_ROUTES + 1])
                .policy()
                .is_err()
        );
        let long: Vec<String> = (0..17).map(|i| format!("{i:04096}")).collect();
        let long: Vec<&str> = long.iter().map(String::as_str).collect();
        assert!(config(&long).policy().is_err());
        assert!(config(&long[..16]).policy().is_ok());
        // The same secret on every route counts once.
        assert!(config(&[long[0]; MAX_ROUTES]).policy().is_ok());
        let c = config(&["0123456789abcdef"]);
        assert!(!format!("{:?}", c.routes[0]).contains("0123456789abcdef"));
    }
}

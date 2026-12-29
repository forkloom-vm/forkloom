//! From the routes of a `CreateWorld` request and the operator's `--gateway-config` file to what
//! one gateway is told (R-023 design, sections 3.2 and 3.3).
//!
//! Nothing here puts a secret, or text that may be one, into an error message.

use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aos_gw::control::{CredentialConfig, MAX_ROUTES, RouteConfig, TcpRouteConfig, TlsRouteConfig};
use aos_gw::names::{covers, name_or_wildcard, wildcard};
use aos_gw::policy::{dns_name, path_matches_prefix};
use aos_gw::{
    AllowedMethod, CredentialInjection, RouteRule, SecretValue, SsrfPolicy,
    is_shared_multi_tenant_cdn,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::EgressError;
use super::proxy::{At, Proxy};
use crate::proto;

const MAX_FILE: u64 = 1024 * 1024;
/// As it is sent to the gateway, where JSON escapes may make it longer than the file.
const MAX_CA_JSON: usize = 1024 * 1024;
/// Shorter secrets would turn up in responses by chance, longer ones cost the gateway's
/// reflection scanner too much.
const SECRET_LEN: std::ops::RangeInclusive<usize> = 16..=4096;
const METHODS: [AllowedMethod; 7] = [
    AllowedMethod::Get,
    AllowedMethod::Post,
    AllowedMethod::Put,
    AllowedMethod::Patch,
    AllowedMethod::Delete,
    AllowedMethod::Head,
    AllowedMethod::Options,
];

/// Metadata services of clouds, which hand out credentials to whoever asks: the usual address,
/// Tencent Cloud's, Alibaba Cloud's, those of AWS for containers, and Azure's platform address.
const METADATA: [Ipv4Addr; 6] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 0, 23),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(168, 63, 129, 16),
];

fn file_error(why: impl Into<String>) -> EgressError {
    EgressError::Config(why.into())
}

/// `--gateway-config` as written.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawFile {
    credentials: BTreeMap<String, RawCredential>,
    private_upstreams: Vec<String>,
    upstream_addresses: BTreeMap<String, Vec<IpAddr>>,
    owners: BTreeMap<String, RawOwner>,
    proxy: Option<RawProxy>,
    extra_ca_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxy {
    address: String,
    username: Option<String>,
    password: Option<Zeroizing<String>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawOwner {
    upstreams: Vec<String>,
    tcp_upstreams: Vec<String>,
    credentials: HashSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    kind: Kind,
    header: Option<String>,
    value: Zeroizing<String>,
    host: String,
    port: Option<u16>,
    path_prefix: Option<String>,
    methods: Option<Vec<AllowedMethod>>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Bearer,
    Header,
}

/// The operator's file, checked.
#[derive(Default)]
pub(super) struct OperatorConfig {
    credentials: BTreeMap<String, Credential>,
    private_upstreams: HashSet<Target>,
    upstream_addresses: BTreeMap<Target, Vec<IpAddr>>,
    /// The names in both of these. No wildcard leads to them.
    pub(super) inside: Arc<HashSet<String>>,
    owners: BTreeMap<String, Allowed>,
    proxy: Option<Arc<Proxy>>,
    pub(super) extra_ca_pem: Option<String>,
}

/// Host and port.
type Target = (String, u16);

/// What requests through one owner's socket may use.
struct Allowed {
    /// For HTTP and TLS routes. May have wildcards.
    upstreams: HashSet<Target>,
    /// For TCP routes.
    tcp_upstreams: HashSet<Target>,
    credentials: HashSet<String>,
}

/// How `agentd` gets to an upstream.
#[derive(Clone)]
pub(super) enum Way {
    /// To one of its addresses, if none is forbidden.
    Direct(Addresses),
    /// By name through this, which looks the name up itself.
    Proxy(Arc<Proxy>),
}

/// Which addresses a route may lead to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Addresses {
    policy: SsrfPolicy,
    /// Those the operator listed for this upstream, which `policy` may refuse.
    listed: Vec<IpAddr>,
}

impl Addresses {
    pub(super) fn allow(&self, ip: IpAddr) -> bool {
        self.listed.contains(&ip.to_canonical()) || self.policy.check_ip(ip).is_ok()
    }
}

struct Credential {
    /// Where it may be sent, and with which methods.
    scope: RouteRule,
    header: Option<String>,
    value: Zeroizing<String>,
}

impl OperatorConfig {
    /// Read `path` anew, so that rotating a credential needs no restart. Only root may be able
    /// to read or change the file.
    pub(super) fn load(path: &Path) -> Result<Self, EgressError> {
        let raw = read_root_file(path, "--gateway-config", 0o077)?;
        Self::parse(&raw)
    }

    fn parse(json: &[u8]) -> Result<Self, EgressError> {
        // serde_json quotes the offending value, which may be a secret.
        let raw: RawFile = serde_json::from_slice(json).map_err(|e| {
            file_error(format!(
                "--gateway-config is not valid (line {}, column {})",
                e.line(),
                e.column()
            ))
        })?;
        let mut out = Self::default();
        for (label, c) in raw.credentials {
            let c = Credential::check(&label, c)
                .map_err(|why| file_error(format!("credential {label:?}: {why}")))?;
            out.credentials.insert(label, c);
        }
        let parse = |what: &str, u: &str, host: fn(&str) -> Option<String>| {
            u.rsplit_once(':')
                .and_then(|(h, p)| Some((host(h)?, p.parse().ok().filter(|p| *p != 0)?)))
                .ok_or_else(|| file_error(format!("{what}: {u:?} is not host:port")))
        };
        let target = |what: &str, u: &str| parse(what, u, dns_name);
        for u in raw.private_upstreams {
            let u = target("private_upstreams", &u)?;
            out.private_upstreams.insert(u);
        }
        for (u, ips) in raw.upstream_addresses {
            let of = target("upstream_addresses", &u)?;
            let ips: Vec<_> = ips.iter().map(IpAddr::to_canonical).collect();
            if let Some(ip) = ips.iter().find(|ip| never_listed(**ip)) {
                return Err(file_error(format!(
                    "upstream_addresses: {u:?} cannot have {ip}, which is or may stand for a \
                     cloud's metadata service"
                )));
            }
            out.upstream_addresses.entry(of).or_default().extend(ips);
        }
        let listed = out.private_upstreams.iter();
        let listed = listed.chain(out.upstream_addresses.keys());
        out.inside = Arc::new(listed.map(|(host, _)| host.clone()).collect());
        for (owner, o) in raw.owners {
            let all = |list: &[String], name: &str, host: fn(&str) -> Option<String>| {
                let what = format!("owners: {owner:?}: {name}");
                let list = list.iter().map(|u| parse(&what, u, host));
                list.collect::<Result<HashSet<_>, _>>()
            };
            let upstreams = all(&o.upstreams, "upstreams", name_or_wildcard)?;
            let shared = |(u, _): &&Target| wildcard(u).is_some_and(is_shared_multi_tenant_cdn);
            if let Some((u, _)) = upstreams.iter().find(shared) {
                return Err(file_error(format!(
                    "owners: {owner:?}: upstreams: {u} is for a platform many customers share, \
                     whose names must be listed one by one"
                )));
            }
            let tcp_upstreams = all(&o.tcp_upstreams, "tcp_upstreams", dns_name)?;
            let mut names = tcp_upstreams.iter().map(|(u, _)| u);
            if let Some(u) = names.find(|u| is_shared_multi_tenant_cdn(u)) {
                return Err(file_error(format!(
                    "owners: {owner:?}: tcp_upstreams: {u} belongs to a platform many customers \
                     share, which no TCP route may reach"
                )));
            }
            let allowed = Allowed {
                upstreams,
                tcp_upstreams,
                credentials: o.credentials,
            };
            out.owners.insert(owner, allowed);
        }
        if let Some(p) = raw.proxy {
            let at = match p.address.parse::<SocketAddr>() {
                Ok(a) if a.port() != 0 => At::Address(a),
                _ => {
                    // Not quoted: some write the password into it.
                    let at = target("", &p.address);
                    let at = at.map_err(|_| file_error("proxy: address is not host:port"))?;
                    At::Name(at.0, at.1)
                }
            };
            let login = match (&p.username, &p.password) {
                (Some(u), Some(p)) => Some((u.as_str(), p.as_str())),
                (None, None) => None,
                _ => return Err(file_error("proxy: only one of username and password")),
            };
            let p = Proxy::new(at, login).map_err(|why| file_error(format!("proxy: {why}")))?;
            out.proxy = Some(Arc::new(p));
        }
        if let Some(path) = raw.extra_ca_file {
            // Public data, but whoever can change it can impersonate every upstream.
            let pem = read_root_file(&path, "extra_ca_file", 0o022)?;
            let pem = std::str::from_utf8(&pem)
                .map_err(|_| file_error("extra_ca_file is not text"))?
                .to_owned();
            if serde_json::to_string(&pem).map_or(true, |j| j.len() > MAX_CA_JSON) {
                return Err(file_error("extra_ca_file is too large"));
            }
            aos_gw::client_tls_config(Some(pem.as_bytes()))
                .map_err(|e| file_error(format!("extra_ca_file: {e}")))?;
            out.extra_ca_pem = Some(pem);
        }
        Ok(out)
    }
}

/// `listed` addresses are exceptions, but to this there is none. Of IPv6 the strict rules stay:
/// they know the metadata services' networks, and those that lead to IPv4 addresses.
pub(super) fn never_listed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => METADATA.contains(&ip),
        IpAddr::V6(_) => SsrfPolicy::allow_private().check_ip(ip).is_err(),
    }
}

impl OperatorConfig {
    /// How an HTTP or TLS route gets to `target`, or why there can be none. A request through the
    /// socket of an owner, `bound`, can only use what the operator listed for it; through the
    /// administrator's socket it can use anything.
    fn way(&self, target: &Target, bound: Option<&str>) -> Result<Way, String> {
        if let Some(owner) = bound
            && !(self.owners.get(owner)).is_some_and(|o| self.lists(o, target))
        {
            return Err(format!(
                "{}:{} is not allowed for this owner",
                target.0, target.1
            ));
        }
        Ok(self.way_to(target))
    }

    /// Whether `target`, a name or a wildcard, is among the upstreams of an owner. A wildcard there
    /// is not for the names that are inside, which stand in one list for all owners, nor for those
    /// where every customer of a platform can put something: these must be there themselves.
    fn lists(&self, o: &Allowed, target: &Target) -> bool {
        let (host, port) = target;
        let by_name_only = self.inside.contains(host) || is_shared_multi_tenant_cdn(host);
        let below = |(u, p): &Target| p == port && covers(u, host);
        o.upstreams.contains(target) || !by_name_only && o.upstreams.iter().any(below)
    }

    /// Like [`Self::way`] for a TCP route, for which the operator has a list of its own: nobody can
    /// see what goes through one, not even that it is TLS.
    fn tcp_way(&self, target: &Target, bound: Option<&str>) -> Result<Way, String> {
        if let Some(owner) = bound
            && !(self.owners.get(owner)).is_some_and(|o| o.tcp_upstreams.contains(target))
        {
            return Err(format!(
                "{}:{} is not allowed for this owner over plain TCP",
                target.0, target.1
            ));
        }
        Ok(self.way_to(target))
    }

    fn way_to(&self, target: &Target) -> Way {
        let private = self.private_upstreams.contains(target);
        let listed = self.upstream_addresses.get(target);
        if let Some(proxy) = &self.proxy
            && !private
            && listed.is_none()
        {
            return Way::Proxy(Arc::clone(proxy));
        }
        Way::Direct(Addresses {
            policy: if private {
                SsrfPolicy::allow_private()
            } else {
                SsrfPolicy::strict()
            },
            listed: listed.map_or_else(Vec::new, Clone::clone),
        })
    }

    /// The credential `label`, if `bound` may use it and `route` is within its scope.
    fn credential(
        &self,
        label: &str,
        route: &RouteRule,
        bound: Option<&str>,
    ) -> Option<&Credential> {
        let may = |owner| {
            let o = self.owners.get(owner);
            o.is_some_and(|o| o.credentials.contains(label))
        };
        let c = self.credentials.get(label)?;
        (bound.is_none_or(may) && c.covers(route)).then_some(c)
    }
}

impl Credential {
    fn check(label: &str, c: RawCredential) -> Result<Self, String> {
        let bad = |e: aos_gw::GwError| e.to_string();
        if !SECRET_LEN.contains(&c.value.len()) {
            return Err(format!(
                "value must have {} to {} bytes",
                SECRET_LEN.start(),
                SECRET_LEN.end()
            ));
        }
        let secret = SecretValue::new(c.value.as_str()).map_err(bad)?;
        match (c.kind, &c.header) {
            (Kind::Bearer, None) => CredentialInjection::bearer(label, secret),
            (Kind::Header, Some(h)) => CredentialInjection::custom_header(label, h, secret),
            (Kind::Bearer, Some(_)) => return Err("kind \"bearer\" takes no header".into()),
            (Kind::Header, None) => return Err("kind \"header\" needs a header".into()),
        }
        .map_err(bad)?;
        let host = dns_name(&c.host).ok_or("host is not a DNS name")?;
        let scope = RouteRule::new(
            host,
            c.port.unwrap_or(443),
            c.path_prefix.as_deref().unwrap_or("/"),
            c.methods.unwrap_or_else(|| METHODS.to_vec()),
        )
        .map_err(bad)?;
        Ok(Self {
            scope,
            header: c.header,
            value: c.value,
        })
    }

    /// Whether everything `route` lets through is within the credential's scope. Without this a
    /// caller could have the secret sent to a server of its own.
    fn covers(&self, route: &RouteRule) -> bool {
        let s = &self.scope;
        s.host == route.host
            && s.upstream_port == route.upstream_port
            && path_matches_prefix(&route.path_prefix, &s.path_prefix)
            && route.allowed_methods.iter().all(|m| s.allows_method(*m))
    }
}

/// A regular file of root's without any of the `forbidden` permission bits.
fn read_root_file(
    path: &Path,
    what: &str,
    forbidden: u32,
) -> Result<Zeroizing<Vec<u8>>, EgressError> {
    let bad = |why: String| file_error(format!("{what} {}: {why}", path.display()));
    let io = |e: std::io::Error| bad(e.to_string());
    let f = OpenOptions::new()
        .read(true)
        // Without O_NONBLOCK a FIFO would block the open.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io)?;
    let md = f.metadata().map_err(io)?;
    if !md.is_file() || md.uid() != 0 || md.mode() & forbidden != 0 {
        return Err(bad(format!(
            "must be a regular file owned by root, without permission bits {forbidden:03o}"
        )));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(md.len().min(MAX_FILE) as usize + 1));
    f.take(MAX_FILE + 1).read_to_end(&mut out).map_err(io)?;
    if out.len() as u64 > MAX_FILE {
        return Err(bad(format!("larger than {MAX_FILE} bytes")));
    }
    Ok(out)
}

/// Routes as the caller asked for them, canonical and free of duplicates.
pub(super) struct Routes(Vec<(RouteRule, String)>);

impl Routes {
    pub(super) fn parse(routes: &[proto::EgressRoute]) -> Result<Self, EgressError> {
        if routes.len() > MAX_ROUTES {
            return Err(EgressError::Invalid(format!(
                "a world has at most {MAX_ROUTES} egress routes"
            )));
        }
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(routes.len());
        for (i, r) in routes.iter().enumerate() {
            let bad = |why: String| EgressError::Invalid(format!("egress route {i}: {why}"));
            let host = dns_name(&r.host)
                .ok_or_else(|| bad(format!("host {:?} is not a DNS name", r.host)))?;
            let port = port(r.port).map_err(bad)?;
            let prefix = match r.path_prefix.as_str() {
                "" => "/",
                p => p,
            };
            let methods = r
                .methods
                .iter()
                .map(|m| METHODS.into_iter().find(|a| a.as_str() == m))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| bad("a method is not one of those the gateway forwards".into()))?;
            let rule =
                RouteRule::new(host, port, prefix, methods).map_err(|e| bad(e.to_string()))?;
            for m in &rule.allowed_methods {
                if !seen.insert((rule.host.clone(), port, rule.path_prefix.clone(), *m)) {
                    return Err(bad(format!("{} is already routed", m.as_str())));
                }
            }
            out.push((rule, r.credential.clone()));
        }
        Ok(Self(out))
    }

    /// Attach the credentials, and say for each route how it gets to its upstream. `bound` as in
    /// [`OperatorConfig::way`].
    pub(super) fn resolve(
        self,
        cfg: &OperatorConfig,
        bound: Option<&str>,
    ) -> Result<Vec<(RouteConfig, Way)>, EgressError> {
        let mut out = Vec::with_capacity(self.0.len());
        for (i, (rule, label)) in self.0.into_iter().enumerate() {
            let bad = |why: String| EgressError::Invalid(format!("egress route {i}: {why}"));
            let target = (rule.host.clone(), rule.upstream_port);
            let way = cfg.way(&target, bound).map_err(bad)?;
            let credential = if label.is_empty() {
                None
            } else {
                // One message for all cases: which labels exist is not the caller's business.
                let c = cfg.credential(&label, &rule, bound);
                let c = c.ok_or_else(|| bad(format!("no credential {label:?} for this target")))?;
                Some(CredentialConfig {
                    label,
                    header: c.header.clone(),
                    value: c.value.clone(),
                })
            };
            let route = RouteConfig {
                host: target.0,
                port: target.1,
                path_prefix: rule.path_prefix,
                methods: rule.allowed_methods,
                credential,
            };
            out.push((route, way));
        }
        Ok(out)
    }
}

fn port(p: u32) -> Result<u16, String> {
    match p {
        0 => Ok(443),
        p => u16::try_from(p).map_err(|_| format!("port {p} is out of range")),
    }
}

/// The servers whose TLS connections are passed through, and how each is reached. Duplicates and
/// numbers are left to [`aos_gw::control::GatewayConfig::policy`]. `bound` as in
/// [`OperatorConfig::way`].
pub(super) fn tls_routes(
    routes: &[proto::TlsRoute],
    cfg: &OperatorConfig,
    bound: Option<&str>,
) -> Result<Vec<(TlsRouteConfig, Way)>, EgressError> {
    let check = |(i, r): (usize, &proto::TlsRoute)| {
        let bad = |why: String| EgressError::Invalid(format!("TLS route {i}: {why}"));
        let host = name_or_wildcard(&r.host).ok_or_else(|| {
            bad(format!(
                "host {:?} is not a DNS name, nor a wildcard like *.example.com",
                r.host
            ))
        })?;
        // Behind such a name the server chooses the tenant by what only it can read.
        if is_shared_multi_tenant_cdn(wildcard(&host).unwrap_or(&host)) {
            return Err(bad(format!(
                "{host} belongs to a platform many customers share, so its name does not say \
                 whom the world talks to; an egress route may reach it"
            )));
        }
        let target = (host, port(r.port).map_err(bad)?);
        let way = cfg.way(&target, bound).map_err(bad)?;
        let (host, port) = target;
        Ok((TlsRouteConfig { host, port }, way))
    };
    routes.iter().enumerate().map(check).collect()
}

/// The servers whose connections of any other kind are passed through, and how each is reached.
/// What is left to others, and `bound`, as for [`tls_routes`].
pub(super) fn tcp_routes(
    routes: &[proto::TcpRoute],
    cfg: &OperatorConfig,
    bound: Option<&str>,
) -> Result<Vec<(TcpRouteConfig, Way)>, EgressError> {
    let check = |(i, r): (usize, &proto::TcpRoute)| {
        let bad = |why: String| EgressError::Invalid(format!("TCP route {i}: {why}"));
        let host =
            dns_name(&r.host).ok_or_else(|| bad(format!("host {:?} is not a DNS name", r.host)))?;
        if is_shared_multi_tenant_cdn(&host) {
            return Err(bad(format!(
                "{host} belongs to a platform many customers share, so its name does not say \
                 whom the world talks to"
            )));
        }
        // There is no usual one.
        let port = match r.port {
            0 => return Err(bad("it needs a port".into())),
            p => port(p).map_err(bad)?,
        };
        let target = (host, port);
        let way = cfg.tcp_way(&target, bound).map_err(bad)?;
        let (host, port) = target;
        Ok((TcpRouteConfig { host, port }, way))
    };
    routes.iter().enumerate().map(check).collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const SECRET: &str = "sk-live-0123456789abcdef";

    fn route(
        host: &str,
        port: u32,
        prefix: &str,
        methods: &[&str],
        cred: &str,
    ) -> proto::EgressRoute {
        proto::EgressRoute {
            host: host.into(),
            port,
            path_prefix: prefix.into(),
            methods: methods.iter().map(|m| (*m).into()).collect(),
            credential: cred.into(),
        }
    }

    fn invalid(routes: &[proto::EgressRoute]) -> String {
        match Routes::parse(routes) {
            Err(EgressError::Invalid(m)) => m,
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("accepted"),
        }
    }

    fn file() -> OperatorConfig {
        let json = format!(
            r#"{{"credentials": {{
                "openai": {{"kind": "bearer", "value": "{SECRET}", "host": "API.openai.com",
                           "path_prefix": "/v1", "methods": ["GET", "POST"]}},
                "other": {{"kind": "header", "header": "x-api-key", "value": "{SECRET}2",
                          "host": "api.other.com", "port": 8443}}}},
               "private_upstreams": ["llm.corp.internal:8443"]}}"#
        );
        OperatorConfig::parse(json.as_bytes()).unwrap()
    }

    fn resolve(r: proto::EgressRoute) -> Result<(RouteConfig, Addresses), EgressError> {
        let (r, way) = Routes::parse(&[r])?.resolve(&file(), None)?.remove(0);
        Ok((r, direct(way)))
    }

    fn direct(way: Way) -> Addresses {
        match way {
            Way::Direct(a) => a,
            Way::Proxy(_) => panic!("through a proxy"),
        }
    }

    fn strict() -> Addresses {
        Addresses {
            policy: SsrfPolicy::strict(),
            listed: vec![],
        }
    }

    fn private() -> Addresses {
        Addresses {
            policy: SsrfPolicy::allow_private(),
            ..strict()
        }
    }

    #[test]
    fn routes_get_defaults_and_bad_ones_are_refused() {
        let r = resolve(route("Example.COM.", 0, "", &["GET"], ""))
            .unwrap()
            .0;
        assert_eq!(
            (r.host.as_str(), r.port, r.path_prefix.as_str()),
            ("example.com", 443, "/")
        );
        assert!(r.credential.is_none());
        for host in [
            "",
            "127.0.0.1",
            "::1",
            "[::1]",
            "127.1",
            "2130706433",
            "0x7f000001",
            "a.0x1",
            "a b",
            "a/b",
            "a:1",
        ] {
            invalid(&[route(host, 0, "", &["GET"], "")]);
        }
        for (port, prefix, methods) in [
            (65_536, "", &["GET"][..]),
            (0, "v1", &["GET"]),
            (0, "/a/../b", &["GET"]),
            (0, "/a?b", &["GET"]),
            (0, "", &[]),
            (0, "", &["get"]),
            (0, "", &["CONNECT"]),
            (0, "", &["TRACE"]),
            (0, "", &["GET", "GET"]),
        ] {
            invalid(&[route("a.test", port, prefix, methods, "")]);
        }
    }

    #[test]
    fn duplicates_are_found_in_canonical_form_and_the_count_is_limited() {
        let m = invalid(&[
            route("a.test", 443, "/v1", &["GET", "POST"], ""),
            route("A.test.", 0, "/v1/", &["POST"], ""),
        ]);
        assert!(m.contains("route 1") && m.contains("POST"), "{m}");
        assert!(
            Routes::parse(&[
                route("a.test", 443, "/v1", &["GET"], ""),
                route("a.test", 443, "/v1", &["POST"], ""),
                route("a.test", 8443, "/v1", &["GET"], ""),
            ])
            .is_ok()
        );
        let many = |n: u32| {
            (0..n)
                .map(|i| route("a.test", i + 1, "", &["GET"], ""))
                .collect::<Vec<_>>()
        };
        assert!(Routes::parse(&many(64)).is_ok());
        invalid(&many(65));
    }

    #[test]
    fn a_credential_goes_only_where_the_operator_said() {
        let ok = resolve(route(
            "api.openai.com",
            443,
            "/v1/chat",
            &["POST"],
            "openai",
        ))
        .unwrap()
        .0;
        let c = ok.credential.unwrap();
        assert_eq!(
            (c.label.as_str(), c.header, c.value.as_str()),
            ("openai", None, SECRET)
        );
        // No methods and no prefix in the file: all of them.
        let ok = resolve(route("api.other.com", 8443, "", &["DELETE"], "other"))
            .unwrap()
            .0;
        assert_eq!(ok.credential.unwrap().header.as_deref(), Some("x-api-key"));

        let refused = |r: proto::EgressRoute| match resolve(r) {
            Err(EgressError::Invalid(m)) => m.replace("\"openai\"", "L").replace("\"nope\"", "L"),
            other => panic!("{:?}", other.map(|(r, _)| r)),
        };
        let unknown = refused(route("api.openai.com", 443, "/v1", &["GET"], "nope"));
        for r in [
            route("evil.test", 443, "/v1", &["GET"], "openai"),
            route("api.openai.com", 8443, "/v1", &["GET"], "openai"),
            route("api.openai.com", 443, "/", &["GET"], "openai"),
            route("api.openai.com", 443, "/v1beta", &["GET"], "openai"),
            route("api.openai.com", 443, "/v1", &["GET", "DELETE"], "openai"),
        ] {
            assert_eq!(refused(r), unknown);
        }
    }

    #[test]
    fn private_addresses_are_only_for_listed_upstreams() {
        let at = |host: &str, port| resolve(route(host, port, "", &["GET"], "")).unwrap().1;
        assert_eq!(at("llm.corp.internal", 8443), private());
        assert_eq!(at("llm.corp.internal", 443), strict());
        assert_eq!(at("other.internal", 8443), strict());
    }

    #[test]
    fn listed_addresses_are_for_one_upstream_and_never_a_metadata_service() {
        let parse = |ips: &str| {
            let json = format!(r#"{{"upstream_addresses": {{"Mirror.test:443": [{ips}]}}}}"#);
            OperatorConfig::parse(json.as_bytes())
        };
        let cfg = parse(r#""169.254.0.3", "::ffff:100.64.0.9""#).unwrap();
        let at = |host: &str, port| direct(cfg.way(&(host.into(), port), None).unwrap());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mirror = at("mirror.test", 443);
        for ok in ["169.254.0.3", "::ffff:169.254.0.3", "100.64.0.9", "1.1.1.1"] {
            assert!(mirror.allow(ip(ok)), "{ok}");
        }
        for no in ["169.254.0.4", "169.254.169.254", "100.64.0.8", "10.0.0.1"] {
            assert!(!mirror.allow(ip(no)), "{no}");
        }
        assert_eq!(at("mirror.test", 8443), strict());
        assert_eq!(at("a.test", 443), strict());

        for no in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "169.254.0.23",
            "100.100.100.200",
            "169.254.170.2",
            "169.254.170.23",
            "168.63.129.16",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:42::42",
            // `169.254.169.254` behind NAT64.
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(parse(&format!("\"{no}\"")).is_err(), "{no}");
            assert!(
                parse(&format!("\"169.254.0.3\", \"{no}\"")).is_err(),
                "{no}"
            );
        }
        for no in ["169.254.0.0/16", "a.test", "1.2.3"] {
            assert!(parse(&format!("\"{no}\"")).is_err(), "{no}");
        }
        parse(r#""fd00:1::1""#).unwrap();
    }

    #[test]
    fn everything_goes_through_the_proxy_but_what_is_listed_with_its_addresses() {
        let parse = |proxy: &str| {
            let json = format!(
                r#"{{"private_upstreams": ["git.corp.test:443"],
                    "upstream_addresses": {{"mirror.test:443": ["169.254.0.3"]}},
                    "owners": {{"a": {{"upstreams": ["x.test:443"]}}}},
                    "proxy": {{{proxy}}}}}"#
            );
            OperatorConfig::parse(json.as_bytes())
        };
        let cfg = parse(r#""address": "Proxy.corp.test:3128""#).unwrap();
        let way = |host: &str, port, bound| cfg.way(&(host.into(), port), bound);
        assert_eq!(direct(way("git.corp.test", 443, None).unwrap()), private());
        let Way::Direct(a) = way("mirror.test", 443, None).unwrap() else {
            panic!("through the proxy");
        };
        assert_eq!(a.listed.len(), 1);
        for (host, port) in [
            ("git.corp.test", 8443),
            ("mirror.test", 80),
            ("x.test", 443),
        ] {
            assert!(matches!(way(host, port, None), Ok(Way::Proxy(_))), "{host}");
        }
        // It changes nothing about who may go where.
        assert!(matches!(way("x.test", 443, Some("a")), Ok(Way::Proxy(_))));
        assert!(way("y.test", 443, Some("a")).is_err());

        for (address, at) in [
            ("p.test:80", At::Name("p.test".into(), 80)),
            (
                "10.20.30.40:3128",
                At::Address("10.20.30.40:3128".parse().unwrap()),
            ),
            (
                "[fd00:1::1]:3128",
                At::Address("[fd00:1::1]:3128".parse().unwrap()),
            ),
        ] {
            let cfg = parse(&format!(r#""address": "{address}""#)).unwrap();
            assert_eq!(cfg.proxy.unwrap().at, at);
        }
        for bad in [
            "",
            r#""address": "p.test""#,
            r#""address": "p.test:0""#,
            r#""address": "10.0.0.1:0""#,
            r#""address": "10.0.0.1""#,
            r#""address": "fd00:1::1:3128""#,
            r#""address": "http://p.test:3128""#,
            r#""address": "http://u:0123456789@p.test:3128""#,
            r#""address": "169.254.169.254:80""#,
            r#""address": "[fe80::1]:80""#,
            r#""address": "p.test:1", "username": "u""#,
            r#""address": "p.test:1", "password": "0123456789""#,
            r#""address": "p.test:1", "username": "u:0123456789", "password": "x""#,
            r#""address": "p.test:1", "username": "u", "password": "0123456789\n""#,
            r#""address": "p.test:1", "user": "u""#,
        ] {
            match parse(bad) {
                Err(EgressError::Config(m)) => assert!(!m.contains("0123456789"), "{m}"),
                _ => panic!("{bad}"),
            }
        }
    }

    #[test]
    fn an_owner_has_what_the_operator_listed_for_it() {
        let json = format!(
            r#"{{"credentials": {{
                "a": {{"kind": "bearer", "value": "{SECRET}", "host": "llm.test"}},
                "b": {{"kind": "bearer", "value": "{SECRET}", "host": "llm.test"}}}},
               "private_upstreams": ["git.test:443"],
               "owners": {{
                "team-a": {{"upstreams": ["LLM.test:443", "git.test:443"], "credentials": ["a", "gone"],
                           "tcp_upstreams": ["DB.test:5432", "git.test:443"]}},
                "team-b": {{"upstreams": ["b.test:8443", "llm.test:443"], "credentials": ["b"]}},
                "nothing": {{}}}}}}"#
        );
        let cfg = OperatorConfig::parse(json.as_bytes()).unwrap();
        let http = |bound, host: &str, label: &str| {
            let r = Routes::parse(&[route(host, 0, "", &["GET"], label)]).unwrap();
            match r.resolve(&cfg, bound) {
                Ok(_) => String::new(),
                Err(EgressError::Invalid(m)) => m.replace(&format!("{label:?}"), "L"),
                Err(e) => panic!("{e:?}"),
            }
        };
        let tls = |bound, host: &str, port| {
            let host = host.into();
            match tls_routes(&[proto::TlsRoute { host, port }], &cfg, bound) {
                Ok(mut r) => Ok(direct(r.remove(0).1)),
                Err(EgressError::Invalid(m)) => Err(m),
                Err(e) => panic!("{e:?}"),
            }
        };
        let tcp = |bound, host: &str, port| {
            let host = host.into();
            match tcp_routes(&[proto::TcpRoute { host, port }], &cfg, bound) {
                Ok(mut r) => Ok(direct(r.remove(0).1)),
                Err(EgressError::Invalid(m)) => Err(m),
                Err(e) => panic!("{e:?}"),
            }
        };
        let (a, b) = (Some("team-a"), Some("team-b"));
        assert_eq!(tls(a, "Git.test.", 0), Ok(private()));
        assert_eq!(tls(a, "llm.test", 443), Ok(strict()));
        assert_eq!(tls(b, "b.test", 8443), Ok(strict()));
        for (host, label) in [("llm.test", ""), ("git.test", ""), ("llm.test", "a")] {
            assert_eq!(http(a, host, label), "", "{host} {label}");
        }
        // Another port, another owner's, nobody's: all the same. So is an owner that has no entry.
        for (bound, host, port) in [
            (a, "git.test", 8443),
            (a, "b.test", 8443),
            (a, "x.test", 443),
            (b, "git.test", 443),
            (Some("nothing"), "llm.test", 443),
            (Some("team-c"), "llm.test", 443),
            (Some(""), "llm.test", 443),
        ] {
            let why = format!("TLS route 0: {host}:{port} is not allowed for this owner");
            assert_eq!(tls(bound, host, port), Err(why), "{bound:?}");
        }
        let why = "egress route 0: b.test:443 is not allowed for this owner";
        assert_eq!(http(a, "b.test", ""), why);
        // TCP routes have a list of their own; one says nothing about the other.
        assert_eq!(tcp(a, "db.test.", 5432), Ok(strict()));
        assert_eq!(tcp(a, "git.test", 443), Ok(private()));
        assert!(tls(a, "db.test", 5432).is_err());
        for (bound, host, port) in [
            (a, "llm.test", 443),
            (a, "db.test", 5433),
            (b, "db.test", 5432),
            (b, "llm.test", 443),
            (Some("team-c"), "db.test", 5432),
        ] {
            let why =
                format!("TCP route 0: {host}:{port} is not allowed for this owner over plain TCP");
            assert_eq!(tcp(bound, host, port), Err(why), "{bound:?}");
        }
        assert_eq!(tcp(None, "x.test", 22), Ok(strict()));
        // Another owner's credential, one that is gone, and one that never was.
        for label in ["b", "gone", "nope"] {
            let why = "egress route 0: no credential L for this target";
            assert_eq!(http(a, "llm.test", label), why, "{label}");
        }
        // The administrator is not limited, and without a file an owner has nothing.
        for label in ["a", "b"] {
            assert_eq!(http(None, "llm.test", label), "");
        }
        assert_eq!(tls(None, "x.test", 443), Ok(strict()));
        let none = OperatorConfig::default();
        let r = proto::TlsRoute {
            host: "llm.test".into(),
            port: 0,
        };
        assert!(tls_routes(std::slice::from_ref(&r), &none, a).is_err());
        assert!(tls_routes(&[r], &none, None).is_ok());
    }

    /// What wildcards in the list of an owner are for, and what they are not for.
    #[test]
    fn an_owners_wildcard_is_for_what_is_below_it_and_not_for_what_must_be_listed_by_name() {
        let json = r#"{
            "private_upstreams": ["db.corp.test:8443", "ci.corp.test:443"],
            "upstream_addresses": {"mirror.corp.test:443": ["169.254.0.3"]},
            "owners": {
                "a": {"upstreams": ["*.corp.test:443", "*.googleapis.com:443", "x.other.test:443"]},
                "b": {"upstreams": ["*.corp.test:443", "ci.corp.test:443",
                                    "storage.googleapis.com:443"]}
            }}"#;
        let cfg = OperatorConfig::parse(json.as_bytes()).unwrap();
        let tls = |bound, host: &str, port| {
            let host = host.into();
            tls_routes(&[proto::TlsRoute { host, port }], &cfg, Some(bound))
                .map(|mut r| direct(r.remove(0).1))
        };
        let http = |bound, host: &str, port| {
            let r = Routes::parse(&[route(host, port, "", &["GET"], "")]).unwrap();
            let r = r.resolve(&cfg, Some(bound));
            r.map(|mut r| direct(r.remove(0).1))
        };
        // Names below it, for routes of both kinds, and narrower wildcards.
        for host in ["git.corp.test", "a.b.corp.test", "oauth2.googleapis.com"] {
            assert_eq!(tls("a", host, 443).unwrap(), strict(), "{host}");
            assert_eq!(http("a", host, 443).unwrap(), strict(), "{host}");
        }
        for host in ["*.corp.test", "*.b.corp.test", "*.googleapis.com"] {
            assert_eq!(tls("a", host, 443).unwrap(), strict(), "{host}");
        }
        for (host, port) in [
            ("corp.test", 443),
            ("git.corp.test", 8443),
            ("acorp.test", 443),
            ("y.other.test", 443),
            // Inside, on this port or on another one.
            ("db.corp.test", 443),
            ("ci.corp.test", 443),
            ("mirror.corp.test", 443),
        ] {
            assert!(tls("a", host, port).is_err(), "{host}:{port}");
            assert!(http("a", host, port).is_err(), "{host}:{port}");
        }
        for host in ["*.other.test", "*.x.other.test"] {
            assert!(tls("a", host, 443).is_err(), "{host}");
        }
        // Buckets of anyone's: not for TLS routes at all, and for HTTP routes only by name.
        assert!(http("a", "storage.googleapis.com", 443).is_err());
        assert!(http("a", "b.storage.googleapis.com", 443).is_err());
        http("b", "storage.googleapis.com", 443).unwrap();
        assert!(tls("b", "storage.googleapis.com", 443).is_err());
        assert_eq!(tls("b", "ci.corp.test", 443).unwrap(), private());
        assert!(tls("b", "mirror.corp.test", 443).is_err());

        for bad in [
            r#""owners": {"a": {"upstreams": ["*.test:443"]}}"#,
            r#""owners": {"a": {"upstreams": ["*.svc.cluster.local:443"]}}"#,
            r#""owners": {"a": {"upstreams": ["*.github.io:443"]}}"#,
            r#""owners": {"a": {"upstreams": ["*.a.test"]}}"#,
            r#""owners": {"a": {"tcp_upstreams": ["*.a.test:22"]}}"#,
            r#""owners": {"a": {"tcp_upstreams": ["ssh.github.io:22"]}}"#,
            r#""private_upstreams": ["*.a.test:443"]"#,
            r#""upstream_addresses": {"*.a.test:443": ["10.0.0.1"]}"#,
            r#""credentials": {"c": {"kind": "bearer", "value": "0123456789abcdef",
                                     "host": "*.a.test"}}"#,
        ] {
            let file = OperatorConfig::parse(format!("{{{bad}}}").as_bytes());
            assert!(matches!(file, Err(EgressError::Config(_))), "{bad}");
        }
        invalid(&[route("*.corp.test", 443, "", &["GET"], "")]);
    }

    #[test]
    fn tls_routes_name_a_server_of_ones_own() {
        let parse = |host: &str, port| {
            let host = host.into();
            tls_routes(&[proto::TlsRoute { host, port }], &file(), None).map(|mut r| r.remove(0))
        };
        let (r, addresses) = parse("PyPI.org.", 0).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("pypi.org", 443));
        assert_eq!(direct(addresses), strict());
        let (_, addresses) = parse("llm.corp.internal", 8443).unwrap();
        assert_eq!(direct(addresses), private());
        // Nothing private for a wildcard.
        let (r, addresses) = parse("*.HF.co.", 0).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("*.hf.co", 443));
        assert_eq!(direct(addresses), strict());
        for (host, port) in [
            ("", 0),
            ("10.0.0.1", 0),
            ("0x7f000001", 0),
            ("*.test", 0),
            ("*.corp.internal", 0),
            ("a.*.test", 0),
            ("*.a.github.io", 0),
            ("a.test:443", 0),
            ("a.test", 65_536),
            ("x.cloudfront.net", 0),
            ("me.GitHub.io.", 0),
        ] {
            assert!(
                matches!(parse(host, port), Err(EgressError::Invalid(m)) if m.starts_with("TLS route 0: ")),
                "{host}:{port}"
            );
        }
    }

    #[test]
    fn tcp_routes_name_a_server_of_ones_own_and_its_port() {
        let parse = |host: &str, port| {
            let host = host.into();
            tcp_routes(&[proto::TcpRoute { host, port }], &file(), None).map(|mut r| r.remove(0))
        };
        let (r, addresses) = parse("Db.Example.com.", 5432).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("db.example.com", 5432));
        assert_eq!(direct(addresses), strict());
        let (_, addresses) = parse("llm.corp.internal", 8443).unwrap();
        assert_eq!(direct(addresses), private());
        for (host, port) in [
            ("", 22),
            ("10.0.0.1", 22),
            ("*.a.test", 22),
            ("a.test:22", 22),
            ("a.test", 0),
            ("a.test", 65_536),
            ("me.github.io", 22),
        ] {
            assert!(
                matches!(parse(host, port), Err(EgressError::Invalid(m)) if m.starts_with("TCP route 0: ")),
                "{host}:{port}"
            );
        }
    }

    #[test]
    fn a_bad_file_is_refused_without_quoting_it() {
        let cred = |body: &str| format!(r#"{{"credentials": {{"c": {{{body}}}}}}}"#);
        let long = "x".repeat(4097);
        for json in [
            "".to_owned(),
            format!("[\"{SECRET}\"]"),
            format!(r#"{{"credentials": "{SECRET}"}}"#),
            format!(r#"{{"{SECRET}": 1}}"#),
            cred(&format!(
                r#""kind": "{SECRET}", "value": "{SECRET}", "host": "a.test""#
            )),
            cred(&format!(r#""kind": "bearer", "value": "{SECRET}""#)),
            cred(&format!(
                r#""kind": "bearer", "value": "{SECRET}", "host": "a.test", "port": "{SECRET}""#
            )),
            cred(&format!(
                r#""kind": "bearer", "value": "{SECRET}", "host": "10.0.0.1""#
            )),
            cred(&format!(
                r#""kind": "bearer", "header": "x-a", "value": "{SECRET}", "host": "a.test""#
            )),
            cred(&format!(
                r#""kind": "header", "value": "{SECRET}", "host": "a.test""#
            )),
            cred(&format!(
                r#""kind": "header", "header": "host", "value": "{SECRET}", "host": "a.test""#
            )),
            cred(&format!(
                r#""kind": "bearer", "value": "{SECRET}\n", "host": "a.test""#
            )),
            cred(r#""kind": "bearer", "value": "tooshort", "host": "a.test""#),
            cred(&format!(
                r#""kind": "bearer", "value": "{long}", "host": "a.test""#
            )),
            r#"{"private_upstreams": ["10.0.0.1:443"]}"#.to_owned(),
            r#"{"private_upstreams": ["a.test"]}"#.to_owned(),
            r#"{"private_upstreams": ["a.test:0"]}"#.to_owned(),
            r#"{"upstream_addresses": {"a.test": ["10.0.0.1"]}}"#.to_owned(),
            r#"{"owners": {"a": {"upstreams": ["a.test"]}}}"#.to_owned(),
            r#"{"owners": {"a": {"tcp_upstreams": ["a.test"]}}}"#.to_owned(),
            r#"{"owners": {"a": {"upstream": ["a.test:443"]}}}"#.to_owned(),
        ] {
            match OperatorConfig::parse(json.as_bytes()) {
                Err(EgressError::Config(m)) => {
                    assert!(
                        !m.contains(SECRET) && !m.contains("tooshort") && !m.contains("xxxx"),
                        "{m}"
                    );
                }
                Err(e) => panic!("{e:?}"),
                Ok(_) => panic!("accepted {json}"),
            }
        }
    }

    #[test]
    fn only_a_private_regular_file_of_roots_is_read() {
        if aos_sandbox::linux_sys::current_euid_egid().0 != 0 {
            eprintln!("skipped: needs root to own the file");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw.json");
        let load = || OperatorConfig::load(&path).map(|_| ());
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        assert!(matches!(load(), Err(EgressError::Config(_))), "missing");
        std::fs::write(&path, "{}").unwrap();
        for (m, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o610, false),
        ] {
            mode(m);
            assert_eq!(load().is_ok(), ok, "{m:o}");
        }
        mode(0o600);
        std::os::unix::fs::chown(&path, Some(1), None).unwrap();
        assert!(load().is_err(), "not root's");
        std::os::unix::fs::chown(&path, Some(0), None).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(OperatorConfig::load(&link).is_err(), "symlink");
        assert!(OperatorConfig::load(dir.path()).is_err(), "directory");
        std::fs::write(&path, " ".repeat(1024 * 1024 + 1)).unwrap();
        assert!(load().is_err(), "too large");

        // The CA file is read with it.
        let ca = dir.path().join("ca.pem");
        std::fs::write(&path, format!(r#"{{"extra_ca_file": {ca:?}}}"#)).unwrap();
        assert!(load().is_err(), "no CA file");
        std::fs::write(&ca, "no certificate").unwrap();
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load().is_err(), "bad CA file");
        std::fs::write(&ca, include_bytes!("../../../aos-gw/tests/tls/ca.pem")).unwrap();
        load().unwrap();
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load().is_err(), "others can change the CA");
    }
}

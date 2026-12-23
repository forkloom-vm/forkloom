//! From the routes of a `CreateWorld` request and the operator's `--gateway-config` file to what
//! one gateway is told (R-023 design, sections 3.2 and 3.3).
//!
//! Nothing here puts a secret, or text that may be one, into an error message.

use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aos_gw::control::{CredentialConfig, MAX_ROUTES, RouteConfig, TlsRouteConfig};
use aos_gw::policy::{dns_name, path_matches_prefix};
use aos_gw::{
    AllowedMethod, CredentialInjection, RouteRule, SecretValue, SsrfPolicy,
    is_shared_multi_tenant_cdn,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::EgressError;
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

fn file_error(why: impl Into<String>) -> EgressError {
    EgressError::Config(why.into())
}

/// `--gateway-config` as written.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawFile {
    credentials: BTreeMap<String, RawCredential>,
    private_upstreams: Vec<String>,
    extra_ca_file: Option<PathBuf>,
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
    private_upstreams: HashSet<(String, u16)>,
    pub(super) extra_ca_pem: Option<String>,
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
        for u in raw.private_upstreams {
            let target = u
                .rsplit_once(':')
                .and_then(|(h, p)| Some((dns_name(h)?, p.parse().ok().filter(|p| *p != 0)?)))
                .ok_or_else(|| file_error(format!("private_upstreams: {u:?} is not host:port")))?;
            out.private_upstreams.insert(target);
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

impl OperatorConfig {
    /// Which addresses a route to `target` may resolve to.
    fn addresses(&self, target: &(String, u16)) -> SsrfPolicy {
        if self.private_upstreams.contains(target) {
            SsrfPolicy::allow_private()
        } else {
            SsrfPolicy::strict()
        }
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

    /// Attach the credentials, and say for each route which addresses it may resolve to.
    pub(super) fn resolve(
        self,
        cfg: &OperatorConfig,
    ) -> Result<Vec<(RouteConfig, SsrfPolicy)>, EgressError> {
        let mut out = Vec::with_capacity(self.0.len());
        for (i, (rule, label)) in self.0.into_iter().enumerate() {
            let credential = if label.is_empty() {
                None
            } else {
                // One message for both cases: which labels exist is not the caller's business.
                let c = cfg.credentials.get(&label).filter(|c| c.covers(&rule));
                let c = c.ok_or_else(|| {
                    EgressError::Invalid(format!(
                        "egress route {i}: no credential {label:?} for this target"
                    ))
                })?;
                Some(CredentialConfig {
                    label,
                    header: c.header.clone(),
                    value: c.value.clone(),
                })
            };
            let target = (rule.host, rule.upstream_port);
            let ssrf = cfg.addresses(&target);
            let route = RouteConfig {
                host: target.0,
                port: target.1,
                path_prefix: rule.path_prefix,
                methods: rule.allowed_methods,
                credential,
            };
            out.push((route, ssrf));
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

/// The servers whose TLS connections are passed through, each with the addresses it may resolve
/// to. Duplicates and numbers are left to [`aos_gw::control::GatewayConfig::policy`].
pub(super) fn tls_routes(
    routes: &[proto::TlsRoute],
    cfg: &OperatorConfig,
) -> Result<Vec<(TlsRouteConfig, SsrfPolicy)>, EgressError> {
    let check = |(i, r): (usize, &proto::TlsRoute)| {
        let bad = |why: String| EgressError::Invalid(format!("TLS route {i}: {why}"));
        let host =
            dns_name(&r.host).ok_or_else(|| bad(format!("host {:?} is not a DNS name", r.host)))?;
        // Behind such a name the server chooses the tenant by what only it can read.
        if is_shared_multi_tenant_cdn(&host) {
            return Err(bad(format!(
                "{host} belongs to a platform many customers share, so its name does not say \
                 whom the world talks to; an egress route may reach it"
            )));
        }
        let target = (host, port(r.port).map_err(bad)?);
        let addresses = cfg.addresses(&target);
        let (host, port) = target;
        Ok((TlsRouteConfig { host, port }, addresses))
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

    fn resolve(r: proto::EgressRoute) -> Result<(RouteConfig, SsrfPolicy), EgressError> {
        Ok(Routes::parse(&[r])?.resolve(&file())?.remove(0))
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
        assert_eq!(at("llm.corp.internal", 8443), SsrfPolicy::allow_private());
        assert_eq!(at("llm.corp.internal", 443), SsrfPolicy::strict());
        assert_eq!(at("other.internal", 8443), SsrfPolicy::strict());
    }

    #[test]
    fn tls_routes_name_a_server_of_ones_own() {
        let parse = |host: &str, port| {
            let host = host.into();
            tls_routes(&[proto::TlsRoute { host, port }], &file()).map(|mut r| r.remove(0))
        };
        let (r, addresses) = parse("PyPI.org.", 0).unwrap();
        assert_eq!((r.host.as_str(), r.port), ("pypi.org", 443));
        assert_eq!(addresses, SsrfPolicy::strict());
        let (_, addresses) = parse("llm.corp.internal", 8443).unwrap();
        assert_eq!(addresses, SsrfPolicy::allow_private());
        for (host, port) in [
            ("", 0),
            ("10.0.0.1", 0),
            ("0x7f000001", 0),
            ("*.a.test", 0),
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

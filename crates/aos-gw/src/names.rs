//! Wildcards for names (R-042 design, D11). `*.a.test` stands for every name below `a.test`, at any
//! depth, and not for `a.test` itself.
//!
//! The gateway and `agentd` decide with the same functions what a wildcard leads to.

use crate::l3_allowlist::is_shared_multi_tenant_cdn;
use crate::policy::dns_name;

/// Names below these are only known inside of a network, whose owner lists them one by one. A
/// wildcard for them would be a mistake: often others may choose what such a name leads to, as in
/// a Kubernetes cluster.
const INSIDE: [&str; 4] = ["local", "internal", "localhost", "arpa"];

/// The canonical form of a DNS name, or of a wildcard for names below one with at least two labels.
#[must_use]
pub fn name_or_wildcard(raw: &str) -> Option<String> {
    let Some(below) = raw.strip_prefix("*.") else {
        return dns_name(raw);
    };
    let below = dns_name(below)?;
    let (_, top) = below.rsplit_once('.')?;
    (!INSIDE.contains(&top)).then(|| format!("*.{below}"))
}

/// What the names a wildcard stands for are below; `None` for a name.
#[must_use]
pub fn wildcard(pattern: &str) -> Option<&str> {
    pattern.strip_prefix("*.")
}

/// Whether `pattern` stands for `name`, or for all that `name` stands for if that is a wildcard as
/// well. Both are canonical.
#[must_use]
pub fn covers(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix('*') {
        // This begins with a dot, so it ends whole labels, and something is before it.
        Some(end) => name.len() > end.len() && name.ends_with(end),
        None => pattern == name,
    }
}

/// Whether a TLS route for `host` leads to `name`, whatever `name` is. A wildcard leads to no
/// platform that many customers share: its name does not say whom one talks to there.
#[must_use]
pub fn leads_to(host: &str, name: &str) -> bool {
    let one_owner = || dns_name(name).as_deref() == Some(name) && !is_shared_multi_tenant_cdn(name);
    covers(host, name) && (wildcard(host).is_none() || one_owner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_is_the_whole_first_label_before_a_name_of_its_own() {
        for (raw, canonical) in [
            ("A.Test.", "a.test"),
            ("*.HF.co", "*.hf.co"),
            ("*.a.b.test.", "*.a.b.test"),
            ("*.internal.test", "*.internal.test"),
            ("db.corp.internal", "db.corp.internal"),
        ] {
            assert_eq!(name_or_wildcard(raw).as_deref(), Some(canonical), "{raw}");
        }
        for bad in [
            "*",
            "*.",
            "*.test",
            "*a.test",
            "a*.b.test",
            "a.*.test",
            "*.*.a.test",
            "**.a.test",
            ".a.test",
            "*..a.test",
            "*.10.0.0.1",
            "*.a.0x1",
            "*.a b.test",
            "*.a.test:443",
            "*.corp.internal",
            "*.svc.cluster.local",
            "*.x.localhost.",
            "*.168.192.in-addr.ARPA",
        ] {
            assert_eq!(name_or_wildcard(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_wildcard_stands_for_what_is_below_it() {
        for (pattern, name) in [
            ("a.test", "a.test"),
            ("*.a.test", "x.a.test"),
            ("*.a.test", "x.y.a.test"),
            ("*.a.test", "*.a.test"),
            ("*.a.test", "*.y.a.test"),
        ] {
            assert!(covers(pattern, name), "{pattern} {name}");
        }
        for (pattern, name) in [
            ("a.test", "x.a.test"),
            ("a.test", "*.a.test"),
            ("x.a.test", "*.a.test"),
            ("*.a.test", "a.test"),
            ("*.a.test", ".a.test"),
            ("*.a.test", "xa.test"),
            ("*.a.test", "x.evil-a.test"),
            ("*.a.test", "x.a.test.b"),
            ("*.y.a.test", "*.a.test"),
            ("*.y.a.test", "x.a.test"),
        ] {
            assert!(!covers(pattern, name), "{pattern} {name}");
        }
    }

    #[test]
    fn a_wildcard_route_leads_to_canonical_names_of_one_owner_only() {
        for (host, name) in [
            ("a.test", "a.test"),
            ("*.a.test", "x.y.a.test"),
            ("*.googleapis.com", "oauth2.googleapis.com"),
        ] {
            assert!(leads_to(host, name), "{host} {name}");
        }
        for (host, name) in [
            ("a.test", "b.test"),
            ("*.a.test", "a.test"),
            ("*.a.test", "*.a.test"),
            ("*.a.test", "*.x.a.test"),
            ("*.a.test", "X.a.test"),
            ("*.a.test", " x.a.test"),
            ("*.a.test", "x y.a.test"),
            ("*.a.test", "x\r\n.a.test"),
            ("*.a.test", "x_y.a.test"),
            ("*.a.test", "x..a.test"),
            ("*.a.test", "x.a.test."),
            ("*.googleapis.com", "storage.googleapis.com"),
            ("*.googleapis.com", "b.storage.googleapis.com"),
        ] {
            assert!(!leads_to(host, name), "{host} {name:?}");
        }
    }
}

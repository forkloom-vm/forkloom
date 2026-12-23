//! Platforms whose domains anybody can get content on. A TLS route to one would lead to whatever
//! its customers put there.

/// Suffixes refused in TLS routes. An organisation's own domain is allowed even when a CDN serves
/// it: a CDN that accepts another customer's name inside the connection (domain fronting) is a
/// risk the route's author takes. Specific hosts below these suffixes can still be HTTP routes.
pub const SHARED_MULTI_TENANT_CDN_SUFFIXES: &[&str] = &[
    "cloudfront.net",
    "fastly.net",
    "fastlylb.net",
    "akamaized.net",
    "akamaihd.net",
    "akamaiedge.net",
    "edgekey.net",
    "edgesuite.net",
    "workers.dev",
    "pages.dev",
    "r2.dev",
    "trycloudflare.com",
    "appspot.com",
    "cloudfunctions.net",
    "run.app",
    "web.app",
    "firebaseapp.com",
    "storage.googleapis.com",
    "azureedge.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "amazonaws.com",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "fly.dev",
    "ondigitalocean.app",
    "github.io",
    "gitlab.io",
    "ngrok.io",
    "ngrok-free.app",
    "cdn.jsdelivr.net",
    "unpkg.com",
];

/// Returns `true` if `canonical_domain` equals or is a subdomain of any known multi-tenant
/// shared CDN / PaaS suffix.
#[must_use]
pub fn is_shared_multi_tenant_cdn(canonical_domain: &str) -> bool {
    SHARED_MULTI_TENANT_CDN_SUFFIXES.iter().any(|suffix| {
        canonical_domain == *suffix
            || canonical_domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::is_shared_multi_tenant_cdn;

    #[test]
    fn a_suffix_covers_itself_and_whole_labels_before_it() {
        for shared in ["cloudfront.net", "d1.cloudfront.net", "a.b.github.io"] {
            assert!(is_shared_multi_tenant_cdn(shared), "{shared}");
        }
        for own in ["mycloudfront.net", "cloudfront.net.test", "github.com"] {
            assert!(!is_shared_multi_tenant_cdn(own), "{own}");
        }
    }
}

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
    "r2.cloudflarestorage.com",
    "trycloudflare.com",
    "appspot.com",
    "cloudfunctions.net",
    "run.app",
    "web.app",
    "firebaseapp.com",
    "storage.googleapis.com",
    "azureedge.net",
    "azurefd.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "dfs.core.windows.net",
    "web.core.windows.net",
    "blob.core.chinacloudapi.cn",
    "dfs.core.chinacloudapi.cn",
    "web.core.chinacloudapi.cn",
    "amazonaws.com",
    "amazonaws.com.cn",
    "myqcloud.com",
    "tencentcos.cn",
    "bcebos.com",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "fly.dev",
    "ondigitalocean.app",
    "digitaloceanspaces.com",
    "backblazeb2.com",
    "wasabisys.com",
    "github.io",
    "gitlab.io",
    "ngrok.io",
    "ngrok-free.app",
    "cdn.jsdelivr.net",
    "unpkg.com",
];

/// Clouds whose object storage has a name with the region in it, next to services of their own, such
/// as `oss-cn-hangzhou.aliyuncs.com`: the domain, and the label that the storage has. What follows
/// a `-` in that label does not matter.
const SHARED_STORAGE: [(&str, &str); 7] = [
    ("aliyuncs.com", "oss"),
    ("myhuaweicloud.com", "obs"),
    ("myhuaweicloud.eu", "obs"),
    ("volces.com", "tos"),
    ("ivolces.com", "tos"),
    ("bytepluses.com", "tos"),
    ("ibytepluses.com", "tos"),
];

/// Returns `true` if `canonical_domain` equals or is a subdomain of any known multi-tenant
/// shared CDN / PaaS suffix, or of the object storage of a cloud.
#[must_use]
pub fn is_shared_multi_tenant_cdn(canonical_domain: &str) -> bool {
    SHARED_MULTI_TENANT_CDN_SUFFIXES.iter().any(|suffix| {
        canonical_domain == *suffix
            || canonical_domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }) || SHARED_STORAGE.iter().any(|(cloud, storage)| {
        (canonical_domain.strip_suffix(cloud))
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|prefix| {
                let mut labels = prefix.split('.');
                labels.any(|l| l.split('-').next() == Some(storage))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::is_shared_multi_tenant_cdn;

    #[test]
    fn a_suffix_covers_itself_and_whole_labels_before_it() {
        for shared in [
            "cloudfront.net",
            "d1.cloudfront.net",
            "a.b.github.io",
            "b.s3.cn-north-1.amazonaws.com.cn",
            "b-1250000000.cos.ap-guangzhou.myqcloud.com",
            "b.cos-internal.accelerate.tencentcos.cn",
            "a.dfs.core.windows.net",
            "a.z13.web.core.windows.net",
            "a.azurefd.net",
            "a.r2.cloudflarestorage.com",
            "b.ams3.digitaloceanspaces.com",
            "s3.us-west-004.backblazeb2.com",
            "s3.eu-central-1.wasabisys.com",
        ] {
            assert!(is_shared_multi_tenant_cdn(shared), "{shared}");
        }
        for own in ["mycloudfront.net", "cloudfront.net.test", "github.com"] {
            assert!(!is_shared_multi_tenant_cdn(own), "{own}");
        }
    }

    #[test]
    fn storage_is_shared_and_what_else_the_cloud_offers_is_not() {
        for shared in [
            "oss-cn-hangzhou.aliyuncs.com",
            "b.oss-cn-hangzhou.aliyuncs.com",
            "b.oss-cn-hangzhou-internal.aliyuncs.com",
            "b.oss-accelerate.aliyuncs.com",
            "b.cn-hangzhou.oss.aliyuncs.com",
            "b.obs.cn-north-4.myhuaweicloud.com",
            "b.obs-website.cn-north-4.myhuaweicloud.com",
            "b.tos-cn-beijing.volces.com",
            "b.tos-s3-cn-beijing.volces.com",
            "b.tos-cn-beijing.ivolces.com",
            "b.tos-cn-hongkong.bytepluses.com",
            "b.tos-cn-hongkong.ibytepluses.com",
            "b.obs.eu-west-101.myhuaweicloud.eu",
        ] {
            assert!(is_shared_multi_tenant_cdn(shared), "{shared}");
        }
        for own in [
            "aliyuncs.com",
            "dashscope.aliyuncs.com",
            "boss.aliyuncs.com",
            "ossa.aliyuncs.com",
            "oss-cn-hangzhou.aliyuncs.com.test",
            "oss.xaliyuncs.com",
            "oss.test",
            "rds.cn-north-4.myhuaweicloud.com",
            "ark.cn-beijing.volces.com",
        ] {
            assert!(!is_shared_multi_tenant_cdn(own), "{own}");
        }
    }
}

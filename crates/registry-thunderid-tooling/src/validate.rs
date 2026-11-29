//! The pure identity validators, checked against the HTTP and OIDC contracts.

pub use registry_platform_config::identity_facts::ASSERTION_ISSUER_CLAIM;
pub(crate) use registry_platform_config::identity_facts::{valid_resource_uri, valid_scope_token};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_validators_agree_with_http_and_oidc() {
        assert_eq!(
            ASSERTION_ISSUER_CLAIM,
            registry_platform_oidc::ASSERTION_ISSUER_CLAIM
        );
        let long = format!("https://a.example/{}", "x".repeat(4100));
        let samples = [
            "",
            "urn:example:resource",
            "https://api.example/v1",
            "https://user:pw@api.example",
            "https://api.example/#frag",
            "https://api.example/%zz",
            "https://api.example/%4",
            "https://api.example/a b",
            " https://api.example",
            "not a uri",
            "no-scheme/path",
            "records:get",
            "a\"b",
            "a\\b",
            "caf\u{e9}",
            "\u{7f}",
            long.as_str(),
        ];
        for sample in samples {
            assert_eq!(
                valid_resource_uri(sample),
                registry_platform_httputil::valid_resource_uri(sample),
                "resource {sample:?}"
            );
            assert_eq!(
                valid_scope_token(sample),
                registry_platform_httputil::valid_scope_token(sample),
                "scope {sample:?}"
            );
        }
    }
}

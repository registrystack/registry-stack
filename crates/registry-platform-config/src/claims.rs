//! The access-token claim names that BReg, Evidence, identity facts,
//! `rstack dev` and the first-party exchange assertion refuse as authority.
//!
//! Two lists hold every rule the products share. [`PROTOCOL_CLAIMS`] are the
//! claims JWT, token exchange, JWT access tokens and OpenID Connect give a
//! meaning of their own. [`ISSUER_OWNED_CLAIMS`] and
//! [`ISSUER_OWNED_CLAIM_PREFIX`] name the claims a Registry Stack issuer
//! writes for itself: the task-grant members, the assertion issuer, the
//! posture mark and the frozen grant identity. BReg and Evidence refuse both
//! where they map a principal, purpose, row boundary or other authority claim.
//! Identity facts, `rstack dev` and the first-party exchange assertion refuse
//! them as attribute names.
//!
//! `sub` is a protocol claim, and a product may still read its principal
//! from it, because `sub` already names the principal. Assurance claims
//! (`acr`, `amr`, `auth_time`) are not in either list: a product may gate on
//! how and when the person signed in.

/// Claim names that JWT, token exchange, JWT access tokens and OpenID Connect
/// (RFC 7519, RFC 8693, RFC 9068, RFC 9396, OIDC Core) give a meaning of
/// their own. A product that read authority from one would read protocol as
/// policy.
pub const PROTOCOL_CLAIMS: [&str; 20] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "azp",
    "client_id",
    "scope",
    "scp",
    "cnf",
    "act",
    "may_act",
    "nonce",
    "at_hash",
    "c_hash",
    "sid",
    "sub_jwk",
    "authorization_details",
];

/// Every claim whose name starts with this prefix is a task-grant member the
/// issuer writes from a verified grant.
pub const ISSUER_OWNED_CLAIM_PREFIX: &str = "registry_grant_";

/// The named claims a Registry Stack issuer writes for itself, outside
/// [`ISSUER_OWNED_CLAIM_PREFIX`]. A deployment never supplies or maps one.
pub const ISSUER_OWNED_CLAIMS: [&str; 4] = [
    "registry_assertion_issuer",
    "registry_posture",
    "registry_approver",
    "identity",
];

/// Whether `name` is one of the [`PROTOCOL_CLAIMS`].
#[must_use]
pub fn is_protocol_claim(name: &str) -> bool {
    PROTOCOL_CLAIMS.contains(&name)
}

/// Whether `name` is issuer-owned: it starts with
/// [`ISSUER_OWNED_CLAIM_PREFIX`] or is one of the [`ISSUER_OWNED_CLAIMS`].
#[must_use]
pub fn is_issuer_owned_claim(name: &str) -> bool {
    name.starts_with(ISSUER_OWNED_CLAIM_PREFIX) || ISSUER_OWNED_CLAIMS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_claims_cover_token_protocol_members_and_leave_assurance_claims() {
        for name in [
            "sub", "azp", "act", "may_act", "scope", "scp", "nonce", "sid", "cnf",
        ] {
            assert!(is_protocol_claim(name), "{name}");
        }
        for name in [
            "acr",
            "amr",
            "auth_time",
            "email",
            "groups",
            "registry_purpose",
        ] {
            assert!(!is_protocol_claim(name), "{name}");
        }
    }

    #[test]
    fn issuer_owned_claims_cover_the_grant_prefix_and_named_members() {
        for name in [
            "registry_grant_id",
            "registry_grant_anything",
            "registry_assertion_issuer",
            "registry_posture",
            "registry_approver",
            "identity",
        ] {
            assert!(is_issuer_owned_claim(name), "{name}");
        }
        for name in [
            "registry_purpose",
            "registry_actor_kind",
            "registry_principal",
            "sub",
        ] {
            assert!(!is_issuer_owned_claim(name), "{name}");
        }
    }

    #[test]
    fn the_named_issuer_claims_are_issuer_owned() {
        use crate::identity_facts::{ASSERTION_ISSUER_CLAIM, POSTURE_CLAIM};
        assert!(is_issuer_owned_claim(ASSERTION_ISSUER_CLAIM));
        assert!(is_issuer_owned_claim(POSTURE_CLAIM));
    }

    #[test]
    fn the_two_lists_do_not_overlap() {
        assert!(PROTOCOL_CLAIMS
            .iter()
            .all(|name| !is_issuer_owned_claim(name)));
    }
}

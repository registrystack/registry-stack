use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, PublicJwk};

use registry_platform_config::identity_facts::{Admission, IdentityFacts};
use registry_platform_config::SecretProvider;

use super::*;

const CALL_CONTEXT_REF: &str = "secret:file/call-context.jwks.json";

fn facts() -> IdentityFacts {
    IdentityFacts::new(
        "breg",
        "https://id.registry.example",
        "urn:breg:example",
        Admission::Unrestricted,
    )
}

/// A synthetic public key, made for the test, under `kid`.
fn public_key(kid: &str) -> PublicJwk {
    let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)
        .expect("a test key")
        .public();
    key.kid = Some(kid.to_owned());
    key
}

fn write_key_set(root: &Path, name: &str, keys: &[&PublicJwk]) {
    let path = root.join(name);
    let document = serde_json::json!({ "keys": keys });
    std::fs::write(&path, serde_json::to_vec(&document).expect("json")).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
}

fn resolver(root: &Path) -> SecretResolver {
    SecretResolver::new([SecretProvider::File], root).expect("a file resolver")
}

fn call_context_ref() -> SecretReference {
    SecretReference::parse(CALL_CONTEXT_REF).expect("a reference")
}

fn local(name: &str) -> JwksSource {
    JwksSource::Static {
        document_ref: format!("secret:file/{name}"),
    }
}

fn reused(issuer_id: &str, kid: &str) -> Option<CallContextFacts> {
    Some(CallContextFacts::Reused {
        issuer_id: issuer_id.to_owned(),
        kid: Some(kid.to_owned()),
    })
}

#[test]
fn no_verifier_writes_no_member() {
    let root = tempfile::tempdir().expect("root");
    let office = local("office.jwks.json");
    assert_eq!(
        call_context_facts(None, [("farm-office", &office)], &resolver(root.path())),
        None
    );
}

#[test]
fn a_copied_key_under_another_file_and_kid_is_reused() {
    let root = tempfile::tempdir().expect("root");
    let signing = public_key("session-2026");
    let mut copied = signing.clone();
    copied.kid = Some("office-2026".to_owned());
    write_key_set(root.path(), "call-context.jwks.json", &[&signing]);
    write_key_set(
        root.path(),
        "office.jwks.json",
        &[&public_key("other"), &copied],
    );
    let office = local("office.jwks.json");
    let found = call_context_facts(
        Some(&call_context_ref()),
        [("farm-office", &office)],
        &resolver(root.path()),
    );
    assert_eq!(found, reused("farm-office", "office-2026"));

    let mut written = facts();
    written.call_context = found;
    let yaml = written.to_yaml().expect("yaml");
    let thumbprint = signing.jkt().expect("thumbprint");
    let x = signing.x.as_deref().expect("x");
    for value in [thumbprint.as_str(), x, "secret:", "jwks.json"] {
        assert!(!yaml.contains(value), "the facts carry {value}");
    }
}

#[test]
fn an_issuer_entry_on_the_call_context_file_itself_is_reused() {
    let root = tempfile::tempdir().expect("root");
    write_key_set(
        root.path(),
        "call-context.jwks.json",
        &[&public_key("session-2026")],
    );
    let same = local("call-context.jwks.json");
    let test_issuer = JwksSource::TestIssuer {
        document_ref: CALL_CONTEXT_REF.to_owned(),
    };
    for source in [&same, &test_issuer] {
        assert_eq!(
            call_context_facts(
                Some(&call_context_ref()),
                [("farm-office", source)],
                &resolver(root.path()),
            ),
            reused("farm-office", "session-2026")
        );
    }
}

#[test]
fn distinct_local_keys_compare_clean() {
    let root = tempfile::tempdir().expect("root");
    write_key_set(
        root.path(),
        "call-context.jwks.json",
        &[&public_key("shared-kid")],
    );
    write_key_set(
        root.path(),
        "office.jwks.json",
        &[&public_key("shared-kid")],
    );
    write_key_set(root.path(), "land.jwks.json", &[&public_key("land")]);
    let office = local("office.jwks.json");
    let land = local("land.jwks.json");
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office), ("land", &land)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::ComparedClean {})
    );
}

#[test]
fn keys_fetched_at_run_time_are_not_compared() {
    let root = tempfile::tempdir().expect("root");
    write_key_set(
        root.path(),
        "call-context.jwks.json",
        &[&public_key("session-2026")],
    );
    let discovery = JwksSource::Discovery {};
    let uri: JwksSource = serde_json::from_value(serde_json::json!({
        "type": "uri",
        "uri": "https://id.registry.example/jwks",
    }))
    .expect("a uri source");
    for source in [&discovery, &uri] {
        assert_eq!(
            call_context_facts(
                Some(&call_context_ref()),
                [("farm-office", source)],
                &resolver(root.path()),
            ),
            Some(CallContextFacts::NotCompared {})
        );
    }
}

#[test]
fn an_absent_mount_is_not_compared() {
    let root = tempfile::tempdir().expect("root");
    let office = local("office.jwks.json");
    // Neither key set is mounted.
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
    // The call context key set is mounted, the issuer's is not.
    write_key_set(
        root.path(),
        "call-context.jwks.json",
        &[&public_key("session-2026")],
    );
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
    // No resolver at all: nothing is read.
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &SecretResolver::disabled(),
        ),
        Some(CallContextFacts::NotCompared {})
    );
    // An unreadable key set is not compared either.
    std::fs::write(root.path().join("office.jwks.json"), b"not json").expect("write");
    std::fs::set_permissions(
        root.path().join("office.jwks.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("mode");
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
}

#[test]
fn a_match_outranks_an_issuer_that_was_not_compared() {
    let root = tempfile::tempdir().expect("root");
    let signing = public_key("session-2026");
    write_key_set(root.path(), "call-context.jwks.json", &[&signing]);
    write_key_set(root.path(), "land.jwks.json", &[&public_key("land")]);
    write_key_set(root.path(), "office.jwks.json", &[&signing]);
    let discovery = JwksSource::Discovery {};
    let unmounted = local("vehicles.jwks.json");
    let land = local("land.jwks.json");
    let office = local("office.jwks.json");
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [
                ("remote", &discovery),
                ("vehicles", &unmounted),
                ("land", &land),
                ("farm-office", &office),
            ],
            &resolver(root.path()),
        ),
        reused("farm-office", "session-2026")
    );
    // Without the match, the remote and unmounted entries leave it open.
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [
                ("remote", &discovery),
                ("vehicles", &unmounted),
                ("land", &land)
            ],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
}

#[test]
fn an_unsupported_key_does_not_hide_a_readable_match() {
    // A synthetic key this crate cannot read, beside the readable ones.
    let unsupported =
        serde_json::json!({"kty": "EC", "crv": "P-999", "x": "AA", "y": "AA", "kid": "legacy"});
    assert!(PublicJwk::parse(&unsupported.to_string()).is_err());
    let write = |root: &Path, name: &str, keys: &[&PublicJwk]| {
        let mut members = vec![unsupported.clone()];
        members.extend(
            keys.iter()
                .map(|key| serde_json::to_value(key).expect("json")),
        );
        let path = root.join(name);
        let document = serde_json::json!({ "keys": members });
        std::fs::write(&path, serde_json::to_vec(&document).expect("json")).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
    };
    let office = local("office.jwks.json");
    let signing = public_key("session-2026");

    // The issuer key set holds the call context key and an unsupported key.
    let root = tempfile::tempdir().expect("root");
    write_key_set(root.path(), "call-context.jwks.json", &[&signing]);
    write(root.path(), "office.jwks.json", &[&signing]);
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        reused("farm-office", "session-2026")
    );

    // The call context key set holds the unsupported key.
    let root = tempfile::tempdir().expect("root");
    write(root.path(), "call-context.jwks.json", &[&signing]);
    write_key_set(root.path(), "office.jwks.json", &[&signing]);
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        reused("farm-office", "session-2026")
    );

    // Without a readable match, the unsupported key leaves it open.
    let root = tempfile::tempdir().expect("root");
    write_key_set(root.path(), "call-context.jwks.json", &[&signing]);
    write(
        root.path(),
        "office.jwks.json",
        &[&public_key("office-2026")],
    );
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
    let root = tempfile::tempdir().expect("root");
    write(root.path(), "call-context.jwks.json", &[&signing]);
    write_key_set(
        root.path(),
        "office.jwks.json",
        &[&public_key("office-2026")],
    );
    assert_eq!(
        call_context_facts(
            Some(&call_context_ref()),
            [("farm-office", &office)],
            &resolver(root.path()),
        ),
        Some(CallContextFacts::NotCompared {})
    );
}

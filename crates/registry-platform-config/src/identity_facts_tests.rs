use super::*;

/// A document written before the call context member existed.
const WITHOUT_VERIFIER: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: breg
issuer: https://id.registry.example
audience: urn:breg:example
allowedClients: unrestricted
";

fn facts() -> IdentityFacts {
    IdentityFacts::new(
        "breg",
        "https://id.registry.example",
        "urn:breg:example",
        Admission::Unrestricted,
    )
}

fn codes(text: &str) -> Vec<String> {
    read("facts.yaml", text.as_bytes())
        .expect_err("the document is refused")
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

fn reused(issuer_id: &str, kid: &str) -> Option<CallContextFacts> {
    Some(CallContextFacts::Reused {
        issuer_id: issuer_id.to_owned(),
        kid: Some(kid.to_owned()),
    })
}

#[test]
fn the_call_context_member_round_trips() {
    for call_context in [
        CallContextFacts::ComparedClean {},
        CallContextFacts::NotCompared {},
        CallContextFacts::Reused {
            issuer_id: "farm-office".to_owned(),
            kid: Some("office-2026".to_owned()),
        },
        CallContextFacts::Reused {
            issuer_id: "farm-office".to_owned(),
            kid: None,
        },
    ] {
        let mut written = facts();
        written.call_context = Some(call_context);
        let yaml = written.to_yaml().expect("yaml");
        assert_eq!(read("facts.yaml", yaml.as_bytes()).expect("read"), written);
    }
    let mut written = facts();
    written.call_context = reused("farm-office", "office-2026");
    let yaml = written.to_yaml().expect("yaml");
    assert!(
        yaml.ends_with(
            "callContext:\n  type: reused\n  issuerId: farm-office\n  kid: office-2026\n"
        ),
        "{yaml}"
    );
}

#[test]
fn a_document_without_a_verifier_keeps_its_bytes() {
    let read_back = read("facts.yaml", WITHOUT_VERIFIER.as_bytes()).expect("read");
    assert_eq!(read_back.call_context, None);
    assert_eq!(read_back.to_yaml().expect("yaml"), WITHOUT_VERIFIER);
    assert_eq!(facts().to_yaml().expect("yaml"), WITHOUT_VERIFIER);
}

#[test]
fn a_call_context_member_that_does_not_fit_its_result_is_refused() {
    for (member, code) in [
        ("callContext:\n  type: reused\n", "config.missing-key"),
        (
            "callContext:\n  type: compared-clean\n  issuerId: farm-office\n",
            "config.unknown-key",
        ),
        (
            "callContext:\n  type: not-compared\n  kid: office-2026\n",
            "config.unknown-key",
        ),
        ("callContext:\n  type: fetched\n", "config.unknown-variant"),
        ("callContext: {}\n", "config.missing-key"),
        (
            "callContext:\n  issuerKeys: compared-clean\n",
            "config.missing-key",
        ),
    ] {
        let text = format!("{WITHOUT_VERIFIER}{member}");
        assert_eq!(codes(&text), [code], "{member}");
    }
    let text = format!("{WITHOUT_VERIFIER}callContext:\n  type: reused\n  issuerId: Farm Office\n");
    assert_eq!(codes(&text), ["identity.facts.invalid-id"]);
    let text = format!(
        "{WITHOUT_VERIFIER}callContext:\n  type: reused\n  issuerId: farm-office\n  kid: \"office 2026\"\n"
    );
    assert_eq!(codes(&text), ["identity.facts.invalid-id"]);
}

#[test]
fn a_refused_claim_name_says_which_list_refuses_it() {
    for (name, says, never) in [
        ("email", "profile", "grant"),
        ("groups", "profile", "grant"),
        ("acr", "sign-in", "grant"),
        ("nonce", "protocol", "grant"),
        ("act", "protocol", "grant"),
        ("registry_grant_extra", "issuer-owned", "profile"),
        ("identity", "issuer-owned", "profile"),
    ] {
        let mut written = facts();
        written.claims.insert(name.to_owned(), ClaimType::String);
        let yaml = written.to_yaml().expect("yaml");
        let report = read("facts.yaml", yaml.as_bytes()).expect_err("the claim is refused");
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "identity.facts.invalid-claim")
            .unwrap_or_else(|| panic!("{name}: {:?}", report.diagnostics()));
        assert!(
            diagnostic.message.contains(says),
            "{name}: {}",
            diagnostic.message
        );
        assert!(
            !diagnostic.message.contains(never),
            "{name}: {}",
            diagnostic.message
        );
        assert!(
            !diagnostic.suggested_action.contains(never),
            "{name}: {}",
            diagnostic.suggested_action
        );
    }
}

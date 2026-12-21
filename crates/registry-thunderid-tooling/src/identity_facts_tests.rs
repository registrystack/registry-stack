use super::*;

const BREG: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: breg
issuer: https://id.registry.example
audience: urn:breg:example
allowedClients:
  - case-portal
  - field-agent
claims:
  registry_actor_kind: string
  registry_purpose: string
accessProfiles:
  - id: case-read
    scopes: [records:get, records:search]
    purposes: [eligibility]
  - id: case-write
    scopes: [records:patch]
";

const EVIDENCE: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: evidence
issuer: https://id.registry.example
audience: urn:evidence:example
allowedClients: unrestricted
claims:
  registry_actor_kind: string
  evidence_tags: string-array
accessProfiles:
  - id: invoke
    scopes: [evidence:invoke]
    requesterClients: [field-agent]
assertionIssuers:
  - id: authority
    issuer: https://authority.example
    jwksUrl: https://authority.example/jwks
    mapping: institutional-grant
";

fn facts(text: &str) -> IdentityFacts {
    read("facts.yaml", text.as_bytes()).expect("facts read")
}

fn refusal(result: Result<MergedFacts, ToolingError>) -> &'static str {
    match result {
        Err(ToolingError::IdentityRefused { code, .. }) => code,
        other => panic!("expected an identity refusal, got {other:?}"),
    }
}

#[test]
fn a_facts_document_reads_and_round_trips() {
    let breg = facts(BREG);
    assert_eq!(breg.product, "breg");
    assert_eq!(
        breg.allowed_clients,
        Admission::Clients(vec!["case-portal".into(), "field-agent".into()])
    );
    assert_eq!(breg.access_profiles[0].purposes, ["eligibility"]);
    assert_eq!(facts(EVIDENCE).allowed_clients, Admission::Unrestricted);
    let written = breg.to_yaml().expect("facts write");
    assert_eq!(facts(&written), breg);
    assert!(written.starts_with("apiVersion: "));
}

#[test]
fn unknown_keys_wrong_kinds_and_empty_lists_are_refused() {
    for bad in [
        BREG.replace("kind: PlatformIdentityFacts", "kind: PlatformTaskConnection"),
        format!("{BREG}surprise: true\n"),
        BREG.replace(
            "allowedClients:\n  - case-portal\n  - field-agent\n",
            "allowedClients: []\n",
        ),
        BREG.replace("issuer: https://id.registry.example", "issuer: not-a-url"),
        BREG.replace("registry_purpose: string", "registry_purpose: number"),
    ] {
        assert!(
            read("facts.yaml", bad.as_bytes()).is_err(),
            "accepted:\n{bad}"
        );
    }
}

#[test]
fn protected_claims_and_dangling_exchange_issuers_are_refused() {
    let protected = BREG.replace("registry_purpose: string", "registry_grant_id: string");
    assert!(read("facts.yaml", protected.as_bytes()).is_err());
    let dangling = format!(
        "{BREG}    exchange:\n      assertionIssuerId: missing\n      bootstrapAudience: urn:casework:example\n      bootstrapScope: casework:grants:assert\n"
    );
    assert!(read("facts.yaml", dangling.as_bytes()).is_err());
}

#[test]
fn documents_merge_into_one_view() {
    let merged = merge(vec![facts(BREG), facts(EVIDENCE)]).expect("merge");
    assert_eq!(merged.issuer, "https://id.registry.example");
    assert_eq!(merged.products.len(), 2);
    assert_eq!(merged.products["breg"].audience, "urn:breg:example");
    assert_eq!(merged.claims["evidence_tags"], ClaimType::StringArray);
    assert_eq!(merged.claims["registry_actor_kind"], ClaimType::String);
    assert!(merged.assertion_issuers.contains_key("authority"));
}

#[test]
fn products_that_disagree_on_the_issuer_are_refused() {
    let other = EVIDENCE.replace(
        "issuer: https://id.registry.example",
        "issuer: https://other.example",
    );
    assert_eq!(
        refusal(merge(vec![facts(BREG), facts(&other)])),
        "identity.facts.issuer-mismatch"
    );
}

#[test]
fn a_claim_declared_with_two_types_is_refused() {
    let other = EVIDENCE.replace(
        "registry_actor_kind: string",
        "registry_actor_kind: string-array",
    );
    assert_eq!(
        refusal(merge(vec![facts(BREG), facts(&other)])),
        "identity.facts.claim-conflict"
    );
}

fn land() -> IdentityFacts {
    facts(
        &BREG
            .replace("urn:breg:example", "urn:breg:land")
            .replace("records:get, records:search", "records:lookup")
            .replace("case-write", "land-write"),
    )
}

const FARMERS: (&str, &str) = ("farmers", "urn:breg:example");
const LAND: (&str, &str) = ("land", "urn:breg:land");

fn named_merge(
    documents: Vec<IdentityFacts>,
    names: &[(&str, &str)],
) -> Result<MergedFacts, ToolingError> {
    let audiences = names
        .iter()
        .map(|&(name, audience)| (name.to_owned(), audience.to_owned()))
        .collect();
    merge_with_audiences(documents, None, &audiences)
}

#[track_caller]
fn assert_instance(instance: &ProductFacts, source: &IdentityFacts) {
    assert_eq!(instance.product, source.product);
    assert_eq!(instance.audience, source.audience);
    assert_eq!(instance.access_profiles.len(), source.access_profiles.len());
    for profile in &source.access_profiles {
        assert_eq!(instance.access_profiles.get(&profile.id), Some(profile));
    }
}

#[track_caller]
fn assert_refusal(
    result: Result<MergedFacts, ToolingError>,
    expected_code: &str,
    expected_location: &str,
    expected_message: &str,
) {
    let Err(ToolingError::IdentityRefused {
        code,
        location,
        message,
    }) = result
    else {
        panic!("expected an identity refusal");
    };
    assert_eq!(code, expected_code);
    assert_eq!(location, expected_location);
    assert_eq!(message, expected_message);
}

const DUPLICATE_INSTANCE: &str = "one product states its facts twice for one audience. Supply each facts file once, and give each instance of the product its own audience.";
const UNNAMED_INSTANCE: &str = "several identity facts documents state this product, and this one's audience has no name. Name the audience under audiences in the deployment file.";

#[test]
fn two_instances_of_one_product_merge_under_their_names() {
    let merged = named_merge(vec![facts(BREG), land()], &[FARMERS, LAND]).expect("two registers");
    assert_eq!(merged.products.len(), 2);
    assert_instance(&merged.products["farmers"], &facts(BREG));
    assert_instance(&merged.products["land"], &land());
}

#[test]
fn an_unnamed_instance_of_a_repeated_product_is_refused() {
    assert_refusal(
        merge(vec![facts(BREG), land()]),
        "identity.facts.instance-unnamed",
        "facts[0]/audience",
        UNNAMED_INSTANCE,
    );
    assert_refusal(
        named_merge(vec![facts(BREG), land()], &[FARMERS]),
        "identity.facts.instance-unnamed",
        "facts[1]/audience",
        UNNAMED_INSTANCE,
    );
}

#[test]
fn one_product_stated_twice_for_one_audience_is_refused() {
    for second in [facts(BREG), facts(&BREG.replace("case-read", "other-read"))] {
        for result in [
            merge(vec![facts(BREG), second.clone()]),
            named_merge(vec![facts(BREG), second], &[FARMERS]),
        ] {
            assert_refusal(
                result,
                "identity.facts.duplicate-product",
                "facts[1]/product",
                DUPLICATE_INSTANCE,
            );
        }
    }
}

#[test]
fn an_audience_name_no_facts_state_is_refused() {
    assert_refusal(
        named_merge(vec![facts(BREG)], &[LAND]),
        "identity.deployment.unknown-audience",
        "deployment/audiences/land",
        "audiences names an audience that no supplied identity facts document states. Correct the audience, or supply that product's identity facts.",
    );
}

#[test]
fn an_audience_name_that_another_product_uses_is_refused() {
    assert_refusal(
        named_merge(
            vec![facts(BREG), land(), facts(EVIDENCE)],
            &[("evidence", "urn:breg:example"), LAND],
        ),
        "identity.deployment.audience-name-taken",
        "deployment/audiences/evidence",
        "an audiences name is also the name of another product in the supplied identity facts. Choose a name no other product uses.",
    );
    let merged = named_merge(
        vec![facts(BREG), land()],
        &[("breg", "urn:breg:example"), LAND],
    )
    .expect("an instance may use its own product name");
    assert_instance(&merged.products["breg"], &facts(BREG));
    assert_instance(&merged.products["land"], &land());
}

#[test]
fn a_name_for_a_product_stated_once_does_not_change_its_reference() {
    let merged = named_merge(vec![facts(BREG)], &[FARMERS]).expect("one register");
    assert_eq!(merged.products.len(), 1);
    assert_instance(&merged.products["breg"], &facts(BREG));
}

#[test]
fn instances_that_declare_one_claim_with_two_types_are_refused() {
    let mut other = land();
    other
        .claims
        .insert("registry_purpose".into(), ClaimType::StringArray);
    assert_refusal(
        named_merge(vec![facts(BREG), other], &[FARMERS, LAND]),
        "identity.facts.claim-conflict",
        "facts[1]/claims",
        "one claim is declared with two types",
    );
}

#[test]
fn instances_that_trust_different_issuers_are_refused() {
    let mut other = land();
    other.issuer = "https://other.example".into();
    assert_refusal(
        named_merge(vec![facts(BREG), other], &[FARMERS, LAND]),
        "identity.facts.issuer-mismatch",
        "facts[1]/issuer",
        "the products trust different issuers",
    );
}

#[test]
fn two_instances_cannot_both_take_the_person_audience() {
    assert_refusal(
        person_merge(
            vec![breg_like(), person_member("breg", "records:patch")],
            Some(PERSON),
        ),
        "identity.facts.duplicate-product",
        "facts[1]/product",
        DUPLICATE_INSTANCE,
    );
}

#[test]
fn the_merge_of_instances_does_not_depend_on_document_order() {
    let forward = named_merge(vec![facts(BREG), land()], &[FARMERS, LAND]).expect("farmers first");
    let reverse = named_merge(vec![land(), facts(BREG)], &[FARMERS, LAND]).expect("land first");
    assert!(
        forward == reverse,
        "document order changed the merged facts"
    );
}

#[test]
fn two_evidence_services_merge_under_their_names() {
    let second = facts(&EVIDENCE.replace("urn:evidence:example", "urn:evidence:other"));
    let merged = named_merge(
        vec![facts(EVIDENCE), second.clone()],
        &[
            ("residence", "urn:evidence:example"),
            ("licence", "urn:evidence:other"),
        ],
    )
    .expect("two Evidence services");
    assert_eq!(merged.products.len(), 2);
    assert_instance(&merged.products["residence"], &facts(EVIDENCE));
    assert_instance(&merged.products["licence"], &second);
}

#[test]
fn two_products_on_one_non_person_audience_are_refused() {
    let same_audience = EVIDENCE
        .replace("product: evidence", "product: other")
        .replace("urn:evidence:example", "urn:breg:example");
    assert_refusal(
        merge(vec![facts(BREG), facts(&same_audience)]),
        "identity.facts.duplicate-audience",
        "facts[1]/audience",
        "two products share one audience",
    );
}

#[test]
fn an_assertion_issuer_is_shared_only_when_stated_identically() {
    let casework = EVIDENCE.replace("product: evidence", "product: casework").replace(
        "urn:evidence:example",
        "urn:casework:example",
    );
    assert!(merge(vec![facts(EVIDENCE), facts(&casework)]).is_ok());
    let different = casework.replace(
        "jwksUrl: https://authority.example/jwks",
        "jwksUrl: https://authority.example/other-jwks",
    );
    assert_eq!(
        refusal(merge(vec![facts(EVIDENCE), facts(&different)])),
        "identity.facts.assertion-issuer-conflict"
    );
    // Two products whose authorities derive one id are refused, never
    // merged: one entry would bind both products' exchanges to one issuer.
    let other_issuer = casework.replace(
        "issuer: https://authority.example\n",
        "issuer: https://authority.example/other\n",
    );
    assert_ne!(other_issuer, casework);
    assert_eq!(
        refusal(merge(vec![facts(EVIDENCE), facts(&other_issuer)])),
        "identity.facts.assertion-issuer-conflict"
    );
}

#[test]
fn merging_nothing_is_refused() {
    assert_eq!(refusal(merge(vec![])), "identity.facts.none");
}

const SELECTING: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: evidence
issuer: https://id.registry.example
audience: urn:evidence:example
allowedClients: unrestricted
claims:
  registry_actor_kind: string
  evidence_tags: string-array
accessProfiles:
  - id: invoke
    scopes: [evidence:invoke]
    selectedBy:
      registry_actor_kind: [agent]
      evidence_tags: [field, audit]
  - id: unselected
    scopes: [evidence:read]
";

#[test]
fn a_profile_states_the_claim_values_that_select_it() {
    let evidence = facts(SELECTING);
    let selected = &evidence.access_profiles[0].selected_by;
    assert_eq!(selected["registry_actor_kind"], ["agent"]);
    assert_eq!(selected["evidence_tags"], ["field", "audit"]);
    assert!(evidence.access_profiles[1].selected_by.is_empty());
    let written = evidence.to_yaml().expect("facts write");
    assert_eq!(facts(&written), evidence);
}

#[test]
fn selectors_must_name_declared_claims_in_their_declared_shape() {
    for bad in [
        SELECTING.replace(
            "      registry_actor_kind: [agent]\n",
            "      undeclared_claim: [agent]\n",
        ),
        SELECTING.replace("registry_actor_kind: [agent]", "registry_actor_kind: [agent, human]"),
        SELECTING.replace("evidence_tags: [field, audit]", "evidence_tags: []"),
        SELECTING.replace("evidence_tags: [field, audit]", "evidence_tags: [field, field]"),
        SELECTING.replace("registry_actor_kind: [agent]", "registry_actor_kind: agent"),
        SELECTING.replace("registry_actor_kind: [agent]", "registry_actor_kind: [\"a b\\n\"]"),
    ] {
        assert!(
            read("facts.yaml", bad.as_bytes()).is_err(),
            "accepted:\n{bad}"
        );
    }
}

#[test]
fn an_actor_kind_selector_names_a_kind_the_runtime_parses() {
    for kind in ["robot", "Service"] {
        let bad = SELECTING.replace(
            "registry_actor_kind: [agent]",
            &format!("registry_actor_kind: [{kind}]"),
        );
        let Err(ToolingError::FileRefused { report, .. }) = read("facts.yaml", bad.as_bytes())
        else {
            panic!("accepted:\n{bad}");
        };
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "identity.facts.unknown-actor-kind"),
            "refused for another reason:\n{bad}"
        );
    }
}

#[test]
fn a_profile_states_the_actor_kind_it_requires_of_the_declared_claim() {
    let requiring = BREG.replace(
        "  - id: case-write\n",
        "  - id: case-write\n    actorKind: service\n",
    );
    let breg = facts(&requiring);
    assert_eq!(breg.access_profiles[1].actor_kind, Some(ActorKind::Service));
    assert_eq!(breg.access_profiles[0].actor_kind, None);
    let written = breg.to_yaml().expect("facts write");
    assert_eq!(facts(&written), breg);
    for bad in [
        requiring.replace("actorKind: service", "actorKind: robot"),
        requiring.replace("actorKind: service", "actorKind: [service]"),
        requiring.replace("  registry_actor_kind: string\n", ""),
    ] {
        assert!(
            read("facts.yaml", bad.as_bytes()).is_err(),
            "accepted:\n{bad}"
        );
    }
}

/// Codes the reader refuses `text` with.
fn refused_codes(text: &str) -> Vec<String> {
    let Err(ToolingError::FileRefused { report, .. }) = read("facts.yaml", text.as_bytes()) else {
        panic!("accepted:\n{text}");
    };
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

#[test]
fn a_profile_states_the_actor_kinds_it_admits_and_the_claims_that_refuse_it() {
    let admitting = BREG
        .replace(
            "  registry_purpose: string\n",
            "  registry_purpose: string\n  registry_actor: string\n",
        )
        .replace(
            "  - id: case-write\n",
            "  - id: case-write\n    admittedActorKinds: [human, service]\n    refusedClaims: [registry_actor]\n",
        );
    let breg = facts(&admitting);
    assert_eq!(
        breg.access_profiles[1].admitted_actor_kinds,
        [ActorKind::Human, ActorKind::Service]
    );
    assert_eq!(breg.access_profiles[1].refused_claims, ["registry_actor"]);
    assert!(breg.access_profiles[0].admitted_actor_kinds.is_empty());
    assert!(breg.access_profiles[0].refused_claims.is_empty());
    let written = breg.to_yaml().expect("facts write");
    assert!(written.contains("admittedActorKinds:"));
    assert!(written.contains("refusedClaims:"));
    assert_eq!(facts(&written), breg);
    for (bad, code) in [
        (
            admitting.replace("[human, service]", "[human, robot]"),
            None,
        ),
        (
            admitting.replace("    admittedActorKinds: [human, service]\n", "    admittedActorKinds: [service]\n    actorKind: service\n"),
            Some("identity.facts.conflicting-actor-kinds"),
        ),
        (
            admitting.replace("  registry_actor_kind: string\n", ""),
            Some("identity.facts.undeclared-actor-kind"),
        ),
        (
            admitting.replace("refusedClaims: [registry_actor]", "refusedClaims: [undeclared]"),
            Some("identity.facts.invalid-refused-claims"),
        ),
        (
            admitting.replace(
                "refusedClaims: [registry_actor]",
                "refusedClaims: [registry_actor]\n    requiredClaims: [registry_actor]",
            ),
            Some("identity.facts.invalid-refused-claims"),
        ),
        (
            SELECTING.replace(
                "  - id: unselected\n",
                "    admittedActorKinds: [agent]\n  - id: unselected\n",
            ),
            Some("identity.facts.conflicting-actor-kinds"),
        ),
    ] {
        let codes = refused_codes(&bad);
        if let Some(code) = code {
            assert!(codes.contains(&code.to_owned()), "{codes:?}:\n{bad}");
        }
    }
}

#[test]
fn a_profile_states_the_declared_claims_every_token_for_it_must_carry() {
    let requiring = BREG
        .replace(
            "  registry_purpose: string\n",
            "  registry_purpose: string\n  registry_principal: string\n",
        )
        .replace(
            "  - id: case-write\n",
            "  - id: case-write\n    requiredClaims: [registry_principal]\n",
        );
    let breg = facts(&requiring);
    assert_eq!(breg.access_profiles[1].required_claims, ["registry_principal"]);
    assert!(breg.access_profiles[0].required_claims.is_empty());
    let written = breg.to_yaml().expect("facts write");
    assert!(written.contains("requiredClaims:"));
    assert_eq!(facts(&written), breg);
    for bad in [
        requiring.replace("  registry_principal: string\n", ""),
        requiring.replace("requiredClaims: [registry_principal]", "requiredClaims: [sub]"),
    ] {
        let Err(ToolingError::FileRefused { report, .. }) = read("facts.yaml", bad.as_bytes())
        else {
            panic!("accepted:\n{bad}");
        };
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "identity.facts.invalid-required-claims"),
            "refused for another reason:\n{bad}"
        );
    }
}

#[test]
fn one_product_may_require_a_claim_another_only_reads() {
    let breg = BREG
        .replace(
            "  registry_purpose: string\n",
            "  registry_purpose: string\n  evidence_audience: string\n",
        )
        .replace(
            "  - id: case-write\n",
            "  - id: case-write\n    requiredClaims: [evidence_audience]\n",
        );
    let evidence = EVIDENCE.replace(
        "  evidence_tags: string-array\n",
        "  evidence_tags: string-array\n  evidence_audience: string\n",
    );
    let merged = merge(vec![facts(&breg), facts(&evidence)]).expect("merges");
    assert_eq!(merged.claims["evidence_audience"], ClaimType::String);
    let conflicting = evidence.replace(
        "  evidence_audience: string\n",
        "  evidence_audience: string-array\n",
    );
    assert_eq!(
        refusal(merge(vec![facts(&breg), facts(&conflicting)])),
        "identity.facts.claim-conflict"
    );
}

#[test]
fn template_syntax_is_refused_wherever_a_string_is_copied() {
    for bad in [
        BREG.replace("purposes: [eligibility]", "purposes: [\"{{.SIGNING_KEY}}\"]"),
        BREG.replace("records:get", "records:{{get"),
        BREG.replace("urn:breg:example", "urn:breg:}}example"),
        // The same two characters spelled with YAML escapes.
        BREG.replace("purposes: [eligibility]", "purposes: [\"\\x7b\\x7bX\"]"),
        BREG.replace("case-portal", "case-{{portal"),
    ] {
        assert!(
            read("facts.yaml", bad.as_bytes()).is_err(),
            "accepted:\n{bad}"
        );
    }
}

#[test]
fn registered_and_protocol_claim_names_are_refused() {
    for name in registry_platform_config::claims::PROTOCOL_CLAIMS
        .into_iter()
        .chain(super::ISSUER_PROFILE_CLAIMS)
    {
        let bad = BREG.replace("registry_purpose: string", &format!("{name}: string"));
        assert!(
            read("facts.yaml", bad.as_bytes()).is_err(),
            "accepted claim {name}"
        );
        assert!(!valid_claim_name(name), "{name}");
    }
    assert!(valid_claim_name("registry_purpose"));
}

#[test]
fn a_selector_carries_up_to_the_largest_product_list() {
    let values = |count: usize| {
        (0..count)
            .map(|index| format!("tag{index}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let with = |count: usize| {
        SELECTING.replace("evidence_tags: [field, audit]", &format!("evidence_tags: [{}]", values(count)))
    };
    assert!(read("facts.yaml", with(32).as_bytes()).is_ok());
    assert!(read("facts.yaml", with(33).as_bytes()).is_err());
}

/// The `config.duplicate-item` diagnostics the reader refuses `text` with,
/// as (path, related path) pairs.
fn duplicates(text: &str) -> Vec<(String, Vec<String>)> {
    let Err(ToolingError::FileRefused { report, .. }) = read("facts.yaml", text.as_bytes()) else {
        panic!("accepted:\n{text}");
    };
    report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "config.duplicate-item")
        .map(|diagnostic| {
            (
                diagnostic.path.clone(),
                diagnostic.related.iter().map(|related| related.path.clone()).collect(),
            )
        })
        .collect()
}

/// Every list the format states as a set refuses a repeat at the repeat,
/// naming the first, as every set does (CFG-ID-6).
#[test]
fn every_set_list_refuses_a_repeat_at_the_repeat() {
    let sets = BREG
        .replace(
            "  registry_purpose: string\n",
            "  registry_purpose: string\n  registry_role: string-array\n  registry_actor: string\n  registry_principal: string\n",
        )
        .replace(
            "    purposes: [eligibility]\n",
            "    purposes: [eligibility]\n    requesterClients: [case-portal]\n    selectedBy:\n      registry_role: [officer]\n    requiredClaims: [registry_principal]\n    admittedActorKinds: [human]\n    refusedClaims: [registry_actor]\n",
        );
    facts(&sets);
    for (from, to, at) in [
        ("  - field-agent\n", "  - field-agent\n  - case-portal\n", "/allowedClients/2"),
        (
            "scopes: [records:get, records:search]",
            "scopes: [records:get, records:search, records:get]",
            "/accessProfiles/0/scopes/2",
        ),
        ("purposes: [eligibility]", "purposes: [eligibility, eligibility]", "/accessProfiles/0/purposes/1"),
        (
            "requesterClients: [case-portal]",
            "requesterClients: [case-portal, case-portal]",
            "/accessProfiles/0/requesterClients/1",
        ),
        (
            "registry_role: [officer]",
            "registry_role: [officer, officer]",
            "/accessProfiles/0/selectedBy/registry_role/1",
        ),
        (
            "requiredClaims: [registry_principal]",
            "requiredClaims: [registry_principal, registry_principal]",
            "/accessProfiles/0/requiredClaims/1",
        ),
        (
            "admittedActorKinds: [human]",
            "admittedActorKinds: [human, human]",
            "/accessProfiles/0/admittedActorKinds/1",
        ),
        (
            "refusedClaims: [registry_actor]",
            "refusedClaims: [registry_actor, registry_actor]",
            "/accessProfiles/0/refusedClaims/1",
        ),
    ] {
        assert!(sets.contains(from), "{from}");
        let first = format!("{}/0", at.rsplit_once('/').expect("an index").0);
        assert_eq!(
            duplicates(&sets.replace(from, to)),
            [(at.to_owned(), vec![first])],
            "{at}"
        );
    }
}

#[test]
fn an_http_issuer_follows_the_shared_loopback_rule() {
    for (host, loopback) in [
        ("127.0.0.1", true),
        ("127.0.0.2", true),
        ("[::1]", true),
        ("[::ffff:127.0.0.1]", true),
        ("localhost", false),
        ("LOCALHOST", false),
        ("a.localhost", false),
        ("localhost.", false),
        ("10.0.0.1", false),
        ("example.com", false),
    ] {
        assert_eq!(issuer_url(&format!("http://{host}:8091")), loopback, "{host}");
    }
    assert!(issuer_url("https://id.registry.example"));
}

const PERSON: &str = "urn:person:example";

/// A product whose facts name the person audience and list its clients.
fn person_member(product: &str, scope: &str) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: {product}\nissuer: https://id.registry.example\naudience: {PERSON}\nallowedClients:\n  - citizen-pages\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n  - id: read\n    scopes: [{scope}]\n"
    )
}

fn person_merge(
    documents: Vec<String>,
    audience: Option<&str>,
) -> Result<MergedFacts, ToolingError> {
    merge_with_person_audience(documents.iter().map(|text| facts(text)).collect(), audience)
}

fn breg_like() -> String {
    person_member("breg", "records:get")
}

fn store_like() -> String {
    person_member("documents", "documents:get")
}

#[test]
fn two_products_on_one_audience_are_refused_unless_the_deployment_declares_it() {
    assert_eq!(
        refusal(person_merge(vec![breg_like(), store_like()], None)),
        "identity.facts.duplicate-audience"
    );
    assert_eq!(
        refusal(person_merge(
            vec![breg_like(), store_like()],
            Some("urn:other:example")
        )),
        "identity.person-audience.unused"
    );
    let merged = person_merge(vec![breg_like(), store_like()], Some(PERSON)).expect("accepted");
    assert_eq!(merged.products["breg"].audience, PERSON);
    assert_eq!(merged.products["documents"].audience, PERSON);
}

#[test]
fn a_duplicate_audience_other_than_the_person_audience_stays_refused() {
    let third = EVIDENCE
        .replace("product: evidence", "product: third")
        .replace("urn:evidence:example", "urn:breg:example");
    let documents = vec![
        breg_like(),
        store_like(),
        BREG.replace("product: breg", "product: second"),
        third,
    ];
    assert_eq!(
        refusal(person_merge(documents, Some(PERSON))),
        "identity.facts.duplicate-audience"
    );
}

#[test]
fn the_person_audience_must_be_an_absolute_uri() {
    assert_eq!(
        refusal(person_merge(vec![breg_like()], Some("not a uri"))),
        "identity.person-audience.invalid"
    );
}

#[test]
fn casework_never_shares_the_person_audience() {
    let casework = person_member("casework", "cases:get");
    assert_eq!(
        refusal(person_merge(vec![breg_like(), casework], Some(PERSON))),
        "identity.person-audience.casework-member"
    );
}

#[test]
fn only_breg_and_documents_may_join_the_person_audience() {
    let other = person_member("registrar", "registrar:get");
    assert_eq!(
        refusal(person_merge(vec![breg_like(), other], Some(PERSON))),
        "identity.person-audience.not-a-member-product"
    );
}

/// Evidence facts as its generator writes them in this fixture: an
/// institutional-grant assertion issuer.
fn evidence_on_the_person_audience() -> String {
    EVIDENCE
        .replace("urn:evidence:example", PERSON)
        .replace("allowedClients: unrestricted", "allowedClients:\n  - citizen-pages")
}

#[test]
fn tool_shaped_evidence_facts_never_join_the_person_audience() {
    assert_eq!(
        refusal(person_merge(
            vec![breg_like(), evidence_on_the_person_audience()],
            Some(PERSON)
        )),
        "identity.person-audience.not-a-member-product"
    );
}

#[test]
fn a_member_with_an_exchange_profile_or_a_grant_issuer_is_refused_as_a_task_grant_product() {
    let exchange = "assertionIssuers:\n  - id: authority\n    issuer: https://authority.example\n    jwksUrl: https://authority.example/jwks\n    mapping: institutional-grant\n";
    let with_exchange = store_like().replace(
        "accessProfiles:\n  - id: read\n",
        "accessProfiles:\n  - id: read\n    exchange:\n      assertionIssuerId: authority\n      bootstrapAudience: urn:bootstrap:example\n      bootstrapScope: bootstrap:assert\n",
    ) + exchange;
    assert_eq!(
        refusal(person_merge(vec![breg_like(), with_exchange], Some(PERSON))),
        "identity.person-audience.task-grant-member"
    );
    let only_issuer = store_like() + exchange;
    assert_eq!(
        refusal(person_merge(vec![breg_like(), only_issuer], Some(PERSON))),
        "identity.person-audience.task-grant-member"
    );
}

#[test]
fn the_register_may_check_task_grants_in_the_person_audience() {
    let exchange = "assertionIssuers:\n  - id: authority\n    issuer: https://authority.example\n    jwksUrl: https://authority.example/jwks\n    mapping: institutional-grant\n";
    let breg_with_exchange = breg_like().replace(
        "accessProfiles:\n  - id: read\n",
        "accessProfiles:\n  - id: read\n    exchange:\n      assertionIssuerId: authority\n      bootstrapAudience: urn:bootstrap:example\n      bootstrapScope: bootstrap:assert\n",
    ) + exchange;
    assert!(person_merge(vec![breg_with_exchange, store_like()], Some(PERSON)).is_ok());
}

#[test]
fn an_exchange_bootstrap_resource_is_never_the_person_audience() {
    let bootstrap = EVIDENCE.replace(
        "accessProfiles:\n",
        &format!("accessProfiles:\n  - id: task\n    scopes: [evidence:task]\n    exchange:\n      assertionIssuerId: authority\n      bootstrapAudience: {PERSON}\n      bootstrapScope: bootstrap:assert\n"),
    );
    assert_eq!(
        refusal(person_merge(
            vec![breg_like(), store_like(), bootstrap],
            Some(PERSON)
        )),
        "identity.person-audience.bootstrap-audience"
    );
}

#[test]
fn a_person_audience_no_product_uses_is_refused() {
    assert_eq!(
        refusal(person_merge(
            vec![BREG.to_owned()],
            Some("urn:person:unused")
        )),
        "identity.person-audience.unused"
    );
}

#[test]
fn a_member_must_list_its_clients() {
    let open = store_like().replace("allowedClients:\n  - citizen-pages", "allowedClients: unrestricted");
    assert_eq!(
        refusal(person_merge(vec![breg_like(), open], Some(PERSON))),
        "identity.person-audience.unrestricted-member"
    );
}

#[test]
fn a_breg_member_must_list_its_clients() {
    let open = breg_like().replace(
        "allowedClients:\n  - citizen-pages",
        "allowedClients: unrestricted",
    );
    assert_eq!(
        refusal(person_merge(vec![open, store_like()], Some(PERSON))),
        "identity.person-audience.unrestricted-member"
    );
}

#[test]
fn two_members_never_share_a_scope_name() {
    let clash = person_member("documents", "records:get");
    assert_eq!(
        refusal(person_merge(vec![breg_like(), clash], Some(PERSON))),
        "identity.person-audience.shared-scope"
    );
}

#[test]
fn a_refusal_names_the_offending_member_and_a_remedy() {
    let open = store_like().replace("allowedClients:\n  - citizen-pages", "allowedClients: unrestricted");
    let error = person_merge(vec![breg_like(), open], Some(PERSON)).unwrap_err();
    let ToolingError::IdentityRefused { location, message, .. } = error else {
        panic!("expected a refusal");
    };
    assert_eq!(location, "facts[1]/allowedClients");
    assert!(message.contains("List"), "{message}");
}

#[test]
fn an_exchange_profile_alone_keeps_a_non_register_member_out() {
    // A first-party issuer is not a task-grant issuer, so only the exchange
    // profile marks the member.
    let with_exchange = store_like().replace(
        "accessProfiles:\n  - id: read\n",
        "accessProfiles:\n  - id: read\n    exchange:\n      assertionIssuerId: signer\n      bootstrapAudience: urn:bootstrap:example\n      bootstrapScope: bootstrap:assert\n",
    ) + "assertionIssuers:\n  - id: signer\n    issuer: https://signer.example\n    jwksUrl: https://signer.example/jwks\n    mapping: first-party\n";
    assert_eq!(
        refusal(person_merge(vec![breg_like(), with_exchange], Some(PERSON))),
        "identity.person-audience.task-grant-member"
    );
}

#[test]
fn a_typo_in_the_person_audience_is_reported_as_unused_not_as_a_duplicate() {
    assert_eq!(
        refusal(person_merge(
            vec![breg_like(), store_like()],
            Some("urn:person:exmaple")
        )),
        "identity.person-audience.unused"
    );
}

#[test]
fn no_product_scope_takes_a_standard_scope_name() {
    for name in ["openid", "profile", "email", "phone", "address", "roles"] {
        // On the person audience and on a product's own audience alike.
        for audience in [PERSON, "urn:documents:example"] {
            let text = person_member("documents", name).replace(PERSON, audience);
            let error = read("facts.yaml", text.as_bytes()).expect_err("refused");
            let codes: Vec<_> = error
                .report()
                .expect("a refused file")
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.code.clone())
                .collect();
            assert!(
                codes.contains(&"identity.facts.standard-scope-name".to_owned()),
                "{name} on {audience}: {codes:?}"
            );
        }
    }
    // Names that merely contain one are fine.
    let namespaced = person_member("documents", "profile:read");
    assert!(person_merge(vec![breg_like(), namespaced], Some(PERSON)).is_ok());
}

#[test]
fn product_wide_delegation_is_an_unknown_key() {
    let yaml = format!("{BREG}declaresDelegation: true\n");
    let error = read("facts.yaml", yaml.as_bytes()).unwrap_err();
    let diagnostics = error.report().unwrap().diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "config.unknown-key");
    assert_eq!(diagnostics[0].path, "/declaresDelegation");
}

#[test]
fn delegating_clients_must_be_admitted() {
    let yaml = format!("{BREG}delegatingClients: [case-portal, other-client]\n");
    let error = read("facts.yaml", yaml.as_bytes()).unwrap_err();
    let diagnostics = error.report().unwrap().diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "identity.facts.client-not-admitted");
    assert_eq!(diagnostics[0].path, "/delegatingClients/1");
}

#[test]
fn a_nonempty_delegating_clients_list_is_refused_outside_breg_and_casework() {
    let make = |product: &str, delegation_line: &str| {
        format!(
            "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: {product}\nissuer: https://id.registry.example\naudience: urn:{product}:example\n{delegation_line}allowedClients:\n  - app\naccessProfiles:\n  - id: read\n    scopes: [{product}:read]\n"
        )
    };
    for product in [
        "documents",
        "messaging",
        "scheduling",
        "evidence",
        "coordinator",
        "adapter",
        "render",
    ] {
        let yaml = make(product, "delegatingClients: [app]\n");
        let error = read("facts.yaml", yaml.as_bytes()).expect_err(product);
        let codes: Vec<_> = error
            .report()
            .expect("a refused file")
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect();
        assert!(
            codes.contains(&"identity.facts.delegation-unsupported".to_owned()),
            "{product}: {codes:?}"
        );
        let empty = make(product, "delegatingClients: []\n");
        let parsed = read("facts.yaml", empty.as_bytes()).expect(product);
        assert!(parsed.delegating_clients.is_empty(), "{product}");
    }
    for product in ["breg", "casework"] {
        let yaml = make(product, "delegatingClients: [app]\n");
        let parsed = read("facts.yaml", yaml.as_bytes()).expect(product);
        assert_eq!(parsed.delegating_clients, ["app"], "{product}");
    }
    // An omitted list exempts no client after merging.
    let breg_plain = read("breg.yaml", make("breg", "").as_bytes()).expect("plain breg");
    let merged = merge(vec![breg_plain]).expect("merge plain breg");
    assert!(merged.products["breg"].delegating_clients.is_empty());
}

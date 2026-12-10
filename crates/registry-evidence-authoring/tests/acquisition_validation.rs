use registry_evidence_authoring::project::EvidenceProject;
use serde_json::{json, Value};

fn project_value() -> Value {
    json!({
        "project": {"id": "acquisition-validation", "version": "1"},
        "lookups": {
            "person-by-id": {
                "maximumAggregateBytes": 64,
                "fields": {"person-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64}}
            }
        },
        "derivations": {
            "extract": {"interface": "source-extract/v1", "source": "functions/extract.rhai"},
            "derive": {"interface": "assertion-derive/v1", "source": "functions/derive.rhai"}
        },
        "sources": {
            "search": source(
                json!([{"role": "person", "profiles": ["person-by-id"]}]),
                "/search/{person-id}",
                json!({"person-id": {"selector": {"role": "person", "profile": "person-by-id", "field": "person-id"}}}),
                json!({"record-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64}, "search-state": {"type": "boolean"}})
            ),
            "member-a": source(
                json!([]),
                "/a",
                json!({}),
                json!({"registry-a": {"type": "boolean"}})
            ),
            "member-b": source(
                json!([]),
                "/b",
                json!({}),
                json!({"registry-b": {"type": "boolean"}})
            )
        },
        "assertionDefinitions": {
            "status": {
                "question": "What is the status?",
                "semantics": {"requirement": "urn:example:requirement:status", "kind": "criterion", "evidenceType": "urn:example:evidence:status", "referenceFrameworks": ["urn:example:framework"]},
                "purpose": "status-check",
                "grantCeiling": {"authorities": ["organizational"], "actorKinds": ["service"], "valueOrigins": ["request"], "audiences": ["urn:example:audience"]},
                "subjects": [{"role": "person", "selectors": ["person-by-id"]}],
                "acquisition": {"type": "single", "source": "search"},
                "derive": {"derivation": "derive"},
                "outputs": {"active": {"concept": "urn:example:active", "type": "boolean"}},
                "validitySeconds": 300,
                "subjectBinding": "audience-scoped",
                "representations": ["signed-jws"]
            }
        }
    })
}

fn source(selectors: Value, path: &str, path_bindings: Value, facts: Value) -> Value {
    json!({
        "type": "http-json",
        "connection": "records",
        "acquisitionPosture": "record-transformed",
        "selectors": selectors,
        "request": {"method": "GET", "path": path, "pathBindings": path_bindings, "fixedHeaders": []},
        "response": {"projection": ["/record"], "shape": {"type": "object", "required": ["record"], "properties": {"record": {"type": "boolean"}}}, "maximumBytes": 4096},
        "extract": {"function": "extract"},
        "facts": facts,
        "limits": {"attemptTimeoutMilliseconds": 2000, "maximumConcurrency": 4}
    })
}

fn fetch_set(value: &mut Value, members: Value) {
    value["acquisitionCapabilities"] = json!(["search-then-fetch-set"]);
    value["assertionDefinitions"]["status"]["acquisition"] = json!({
        "type": "search-then-fetch-set",
        "search": "search",
        "fetch": members,
        "maximumAcquisitionMilliseconds": 3000
    });
}

fn assert_retired_wire_refused(value: Value, member: &str) {
    let refusal = serde_json::from_value::<EvidenceProject>(value)
        .expect_err("the retired source/acquisition grammar must stay closed")
        .to_string();
    assert!(
        refusal.contains(member),
        "the refusal did not identify {member}: {refusal}"
    );
}

fn holder_presented_project() -> Value {
    json!({
        "project": {"id": "hp-validation", "version": "1"},
        "lookups": {
            "person-by-id": {
                "maximumAggregateBytes": 1408,
                "fields": {
                    "person-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64},
                    "expected-name": {"type": "string", "minimumBytes": 1, "maximumBytes": 200}
                }
            },
            "person-source": {
                "maximumAggregateBytes": 128,
                "fields": {
                    "person-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64}
                }
            }
        },
        "derivations": {
            "derive": {"interface": "assertion-derive/v1", "source": "functions/derive.rhai"}
        },
        "sources": {
            "registry-source": {
                "pack": {"id": "fixture-source", "version": "1"},
                "route": "lookup",
                "connection": "provider",
                "inputs": {"person-id": {"selector": {"role": "person", "profile": "person-source", "field": "person-id"}}},
                "acquisitionPosture": "record-transformed"
            },
            "presented": {
                "pack": {"id": "fixture-wallet", "version": "1"},
                "route": "exchange",
                "connection": "wallet",
                "inputs": {"person-id": {"selector": {"role": "person", "profile": "person-by-id", "field": "person-id"}}},
                "acquisitionPosture": "record-transformed"
            }
        },
        "assertionDefinitions": {
            "match": {
                "question": "Does the name match?",
                "semantics": {"requirement": "urn:example:requirement:match", "kind": "criterion", "evidenceType": "urn:example:evidence:match", "referenceFrameworks": ["urn:example:framework"]},
                "purpose": "identity-match",
                "grantCeiling": {"authorities": ["organizational"], "actorKinds": ["service"], "valueOrigins": ["request"], "audiences": ["urn:example:audience"]},
                "subjects": [{"role": "person", "selectors": ["person-by-id", "person-source"]}],
                "acquisition": {
                    "source": "registry-source",
                    "holderPresented": {
                        "source": "presented",
                        "lookups": ["person-by-id"],
                        "comparedClaim": "family_name",
                        "comparedSelector": {"role": "person", "profile": "person-by-id", "field": "expected-name"},
                        "normalisationProfile": "name-match-v1"
                    }
                },
                "derive": {"derivation": "derive"},
                "outputs": {"name-matches": {"concept": "urn:example:matches", "type": "boolean"}},
                "validitySeconds": 300,
                "subjectBinding": "audience-scoped",
                "representations": ["signed-jws"]
            }
        }
    })
}

fn assert_finding(value: Value, code: &str) {
    let project: EvidenceProject = serde_json::from_value(value).expect("the project parses");
    let findings = registry_evidence_authoring::project::validate_project(&project);
    assert!(
        findings.iter().any(|f| f.code == code),
        "expected finding {code}, got: {findings:?}"
    );
}

fn finding_codes(value: Value) -> Vec<&'static str> {
    let project: EvidenceProject = serde_json::from_value(value).expect("the project parses");
    registry_evidence_authoring::project::validate_project(&project)
        .into_iter()
        .map(|finding| finding.code)
        .collect()
}

fn compared_selector(value: &mut Value) -> &mut Value {
    &mut value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        ["comparedSelector"]
}

fn assert_no_findings(value: Value) {
    let project: EvidenceProject = serde_json::from_value(value).expect("the project parses");
    let findings = registry_evidence_authoring::project::validate_project(&project);
    assert!(
        findings.is_empty(),
        "expected no findings, got: {findings:?}"
    );
}

#[test]
fn former_valid_two_member_fetch_set_is_refused_by_the_pack_binding_shape() {
    let mut value = project_value();
    fetch_set(
        &mut value,
        json!([
            {"source": "member-a", "factInputs": ["record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    assert_retired_wire_refused(value, "acquisitionCapabilities");
}

#[test]
fn retired_fetch_set_cardinalities_are_both_refused_before_semantic_validation() {
    for members in [
        (vec!["member-a"], 1usize),
        (
            vec!["member-a", "member-b", "third", "fourth", "fifth"],
            5usize,
        ),
    ]
    .map(|(members, _)| members)
    {
        let mut value = project_value();
        for source_id in members.iter().skip(2) {
            value["sources"][*source_id] = source(
                json!([]),
                &format!("/{source_id}"),
                json!({}),
                json!({format!("{source_id}-fact"): {"type": "boolean"}}),
            );
        }
        fetch_set(
            &mut value,
            Value::Array(
                members
                    .into_iter()
                    .map(|source| json!({"source": source, "factInputs": ["record-id"]}))
                    .collect(),
            ),
        );
        assert_retired_wire_refused(value, "acquisitionCapabilities");
    }
}

#[test]
fn retired_fetch_member_fact_input_variants_are_all_refused() {
    for inputs in [
        (
            json!([]),
            "acquisition-fact-input-count",
            "/assertionDefinitions/status/acquisition/fetch/0/factInputs",
        ),
        (
            json!(["missing"]),
            "acquisition-fact-input",
            "/assertionDefinitions/status/acquisition/fetch/0/factInputs/0",
        ),
        (
            json!(["Bad_Fact"]),
            "acquisition-fact-input-name",
            "/assertionDefinitions/status/acquisition/fetch/0/factInputs/0",
        ),
    ]
    .map(|(inputs, _, _)| inputs)
    {
        let mut value = project_value();
        fetch_set(
            &mut value,
            json!([
                {"source": "member-a", "factInputs": inputs},
                {"source": "member-b", "factInputs": ["record-id"]}
            ]),
        );
        assert_retired_wire_refused(value, "acquisitionCapabilities");
    }

    let mut duplicate = project_value();
    fetch_set(
        &mut duplicate,
        json!([
            {"source": "member-a", "factInputs": ["record-id", "record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    assert!(
        serde_json::from_value::<EvidenceProject>(duplicate).is_err(),
        "the shared UniqueList reader must refuse duplicate factInputs"
    );
}

#[test]
fn retired_fetch_set_overlap_and_width_variants_are_refused() {
    let mut overlap = project_value();
    overlap["sources"]["member-a"]["facts"] =
        json!({"record-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64}});
    fetch_set(
        &mut overlap,
        json!([
            {"source": "member-a", "factInputs": ["record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    assert_retired_wire_refused(overlap, "acquisitionCapabilities");

    let mut too_wide = project_value();
    too_wide["sources"]["search"]["facts"] = facts("search", 22);
    too_wide["sources"]["search"]["facts"]["record-id"] =
        json!({"type": "string", "minimumBytes": 1, "maximumBytes": 64});
    too_wide["sources"]["member-a"]["facts"] = facts("first", 21);
    too_wide["sources"]["member-b"]["facts"] = facts("second", 21);
    fetch_set(
        &mut too_wide,
        json!([
            {"source": "member-a", "factInputs": ["record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    assert_retired_wire_refused(too_wide, "acquisitionCapabilities");
}

fn facts(prefix: &str, count: usize) -> Value {
    Value::Object(
        (0..count)
            .map(|index| (format!("{prefix}-{index}"), json!({"type": "boolean"})))
            .collect(),
    )
}

#[test]
fn retired_fetch_set_without_the_capability_is_still_refused() {
    let mut value = project_value();
    fetch_set(
        &mut value,
        json!([
            {"source": "member-a", "factInputs": ["record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    value
        .as_object_mut()
        .unwrap()
        .remove("acquisitionCapabilities");
    assert_retired_wire_refused(value, "fetch");
}

#[test]
fn retired_initial_selector_and_fetch_binding_variants_are_refused() {
    let mut no_search_selectors = project_value();
    no_search_selectors["sources"]["search"]["selectors"] = json!([]);
    assert_retired_wire_refused(no_search_selectors, "type");

    let mut narrowed = project_value();
    narrowed["sources"]["member-a"]["request"]["pathBindings"]["record-id"] =
        json!({"fact": {"field": "search-state"}});
    fetch_set(
        &mut narrowed,
        json!([
            {"source": "member-a", "factInputs": ["record-id"]},
            {"source": "member-b", "factInputs": ["record-id"]}
        ]),
    );
    assert_retired_wire_refused(narrowed, "acquisitionCapabilities");
}

#[test]
fn retired_single_and_search_then_fetch_variants_are_refused() {
    assert_retired_wire_refused(project_value(), "type");

    let mut classic = project_value();
    classic["sources"]["member-a"]["facts"] = classic["sources"]["search"]["facts"].clone();
    classic["assertionDefinitions"]["status"]["acquisition"] =
        json!({"type": "search-then-fetch", "search": "search", "fetch": "member-a"});
    assert_retired_wire_refused(classic, "fetch");
}

#[test]
fn complete_holder_presented_comparison_is_accepted() {
    assert_no_findings(holder_presented_project());
}

#[test]
fn compared_claim_without_selector_is_refused() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        .as_object_mut()
        .unwrap()
        .remove("comparedSelector");
    assert_finding(value, "comparison-paired");
}

#[test]
fn compared_selector_without_claim_is_refused() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        .as_object_mut()
        .unwrap()
        .remove("comparedClaim");
    assert_finding(value, "comparison-paired");
}

#[test]
fn normalisation_profile_without_claim_is_refused() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        .as_object_mut()
        .unwrap()
        .remove("comparedClaim");
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        .as_object_mut()
        .unwrap()
        .remove("comparedSelector");
    assert_finding(value, "comparison-paired");
}

#[test]
fn unknown_normalisation_profile_is_refused() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]
        ["normalisationProfile"] = json!("unknown-profile");
    assert_finding(value, "comparison-normalisation-profile");
}

#[test]
fn compared_selector_role_must_exist() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]["comparedSelector"]
        ["role"] = json!("nonexistent");
    assert_finding(value, "comparison-selector-role");
}

#[test]
fn compared_selector_profile_must_be_in_lookups() {
    // `person-source` is allowed by the role and declares the field, but it
    // is read on the source channel, so only the channel finding applies.
    let mut value = holder_presented_project();
    compared_selector(&mut value)["profile"] = json!("person-source");
    compared_selector(&mut value)["field"] = json!("person-id");
    assert_eq!(finding_codes(value), vec!["comparison-selector-channel"]);
}

#[test]
fn compared_selector_profile_must_be_allowed_by_the_role() {
    // An undeclared profile is neither allowed by the role nor listed among
    // the holder-presented lookups, so both findings name it.
    let mut value = holder_presented_project();
    compared_selector(&mut value)["profile"] = json!("other-profile");
    assert_eq!(
        finding_codes(value),
        vec!["comparison-selector-profile", "comparison-selector-channel"]
    );
}

#[test]
fn whitespace_only_compared_claim_is_refused() {
    for claim in [" ", "\t", "   "] {
        let mut value = holder_presented_project();
        value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]["comparedClaim"] =
            json!(claim);
        assert_eq!(
            finding_codes(value),
            vec!["comparison-claim-name"],
            "{claim:?}"
        );
    }
}

#[test]
fn reserved_compared_claims_are_refused() {
    assert_eq!(
        registry_evidence_authoring::project::RESERVED_COMPARED_CLAIMS.len(),
        11
    );
    for claim in registry_evidence_authoring::project::RESERVED_COMPARED_CLAIMS {
        let mut value = holder_presented_project();
        value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]["comparedClaim"] =
            json!(claim);
        assert_eq!(
            finding_codes(value),
            vec!["comparison-claim-reserved"],
            "{claim}"
        );
    }
}

#[test]
fn compared_selector_field_must_exist_in_the_profile() {
    let mut value = holder_presented_project();
    compared_selector(&mut value)["field"] = json!("no-such-field");
    assert_eq!(finding_codes(value), vec!["comparison-selector-field"]);
}

#[test]
fn compared_selector_field_must_carry_text() {
    for field in [
        json!({"type": "date"}),
        json!({"type": "integer", "minimum": 0, "maximum": 10}),
        json!({"type": "boolean"}),
    ] {
        let mut value = holder_presented_project();
        value["lookups"]["person-by-id"]["fields"]["expected-name"] = field.clone();
        assert_eq!(
            finding_codes(value),
            vec!["comparison-selector-field-type"],
            "{field}"
        );
    }
}

#[test]
fn text_compared_selector_fields_within_the_bound_are_accepted() {
    for field in [
        json!({"type": "uuid"}),
        json!({"type": "string", "minimumBytes": 1, "maximumBytes": 512}),
        json!({"type": "controlled-code", "codelist": "codelists/names.yaml", "codelistVersion": "1", "maximumBytes": 512}),
    ] {
        let mut value = holder_presented_project();
        value["lookups"]["person-by-id"]["fields"]["expected-name"] = field;
        assert_no_findings(value);
    }
}

#[test]
fn compared_selector_field_longer_than_the_comparison_bound_is_refused() {
    let maximum = registry_evidence_authoring::project::MAXIMUM_COMPARED_VALUE_BYTES;
    assert_eq!(maximum, 512);
    for field in [
        json!({"type": "string", "minimumBytes": 1, "maximumBytes": maximum + 1}),
        json!({"type": "controlled-code", "codelist": "codelists/names.yaml", "codelistVersion": "1", "maximumBytes": maximum + 1}),
    ] {
        let mut value = holder_presented_project();
        value["lookups"]["person-by-id"]["fields"]["expected-name"] = field.clone();
        assert_eq!(
            finding_codes(value),
            vec!["comparison-selector-field-bytes"],
            "{field}"
        );
    }
}

#[test]
fn every_holder_presented_lookup_of_the_compared_role_must_be_the_compared_profile() {
    let mut value = holder_presented_project();
    value["lookups"]["person-by-number"] = json!({
        "maximumAggregateBytes": 1408,
        "fields": {
            "person-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64},
            "expected-name": {"type": "string", "minimumBytes": 1, "maximumBytes": 200}
        }
    });
    let definition = &mut value["assertionDefinitions"]["match"];
    definition["subjects"][0]["selectors"] =
        json!(["person-by-id", "person-by-number", "person-source"]);
    definition["acquisition"]["holderPresented"]["lookups"] =
        json!(["person-by-id", "person-by-number"]);
    let project: EvidenceProject = serde_json::from_value(value).expect("the project parses");
    let findings = registry_evidence_authoring::project::validate_project(&project);
    let coverage = findings
        .iter()
        .find(|finding| finding.code == "comparison-selector-coverage")
        .unwrap_or_else(|| panic!("expected comparison-selector-coverage, got: {findings:?}"));
    assert_eq!(
        coverage.field.to_json_pointer(),
        "/assertionDefinitions/match/acquisition/holderPresented/comparedSelector/profile"
    );
    assert!(coverage.message.contains("person-by-number"));
}

#[test]
fn empty_compared_claim_is_refused() {
    let mut value = holder_presented_project();
    value["assertionDefinitions"]["match"]["acquisition"]["holderPresented"]["comparedClaim"] =
        json!("");
    assert_finding(value, "comparison-claim-name");
}

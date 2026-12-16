#![cfg(unix)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]

//! `evidencectl generate identity-facts` writes the identity facts of a
//! deployment from its target, authority and client registrations.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone")
}

fn evidencectl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(arguments)
        .output()
        .expect("run evidencectl")
}

fn generate(project: &Path, output: &Path) -> Output {
    generate_for(project, output, None)
}

fn generate_for(project: &Path, output: &Path, issuer: Option<&str>) -> Output {
    let project_path = project.to_string_lossy();
    let target_path = project.join("local-target.yaml");
    let target = target_path.to_string_lossy();
    let output = output.to_string_lossy();
    let mut arguments = vec![
        "--format",
        "json",
        "generate",
        "identity-facts",
        &project_path,
        "--target",
        &target,
        "--output",
        &output,
    ];
    if let Some(issuer) = issuer {
        arguments.extend(["--issuer", issuer]);
    }
    evidencectl(&arguments)
}

fn report(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).expect("json report")
}

fn golden(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/identity")
        .join(name);
    if std::env::var_os("REGISTRY_UPDATE_GOLDEN").is_some() {
        fs::write(&path, actual).unwrap();
    }
    assert_eq!(fs::read_to_string(path).unwrap(), actual);
}

/// Copies the example's authored files, assets included.
fn copy_project(into: &Path) {
    fn copy(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).expect("example directory") {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            let target = to.join(&name);
            if entry.file_type().unwrap().is_dir() {
                fs::create_dir_all(&target).unwrap();
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("example file");
            }
        }
    }
    copy(&example(), into);
}

fn copy_project_with_two_issuers(project: &Path) {
    copy_project(project);
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    let second = concat!(
        "      partner:\n",
        "        issuer: https://partner.invalid\n",
        "        audience: urn:example:resource:partner-evidence\n",
        "        jwksSource: {type: uri, uri: https://partner.invalid/jwks}\n",
        "        algorithms: [ES256]\n",
        "        allowedClients: [partner-client]\n",
        "        maximumTokenLifetimeSeconds: 300\n",
    );
    let marker = "    principalClaim: sub\n";
    assert!(text.contains(marker));
    fs::write(target, text.replace(marker, &format!("{second}{marker}"))).unwrap();
}

#[test]
fn two_entries_require_an_issuer_argument() {
    let project = tempfile::tempdir().unwrap();
    copy_project_with_two_issuers(project.path());
    let output = generate(project.path(), &project.path().join("facts.yaml"));
    let response = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{response}");
    assert!(
        response.contains("identity.facts.issuer-required"),
        "{response}"
    );
}

#[test]
fn an_unknown_issuer_argument_is_refused() {
    let project = tempfile::tempdir().unwrap();
    copy_project_with_two_issuers(project.path());
    let output = generate_for(
        project.path(),
        &project.path().join("facts.yaml"),
        Some("unknown"),
    );
    let response = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{response}");
    assert!(
        response.contains("identity.facts.unknown-issuer"),
        "{response}"
    );
}

#[test]
fn the_selected_issuer_supplies_the_identity_facts() {
    let project = tempfile::tempdir().unwrap();
    copy_project_with_two_issuers(project.path());
    let path = project.path().join("facts.yaml");
    report(&generate_for(project.path(), &path, Some("partner")));
    let facts = fs::read_to_string(path).unwrap();
    golden("facts-partner.yaml", &facts);
}

#[test]
fn the_standalone_example_states_its_oidc_settings_and_profile() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("facts.yaml");
    let reported = report(&generate(&example(), &output));
    assert_eq!(reported["command"], "generate identity-facts");
    assert_eq!(reported["output"], output.to_string_lossy().as_ref());
    assert_eq!(reported["product"], "evidence");
    assert_eq!(reported["claims"], 3);
    assert_eq!(reported["accessProfiles"], 1);
    assert_eq!(reported["assertionIssuers"], 0);
    let facts = fs::read_to_string(&output).unwrap();
    golden("facts-standalone.yaml", &facts);
    assert!(!facts.contains(&directory.path().to_string_lossy().to_string()));
    assert!(!facts.contains("secret:"));
}

#[test]
fn a_target_without_a_call_context_verifier_states_no_call_context() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&example(), &output));
    let facts = fs::read_to_string(&output).unwrap();
    assert!(!facts.contains("callContext"), "{facts}");
}

/// Target issuers fetch their keys at run time and the verifier's key set is
/// not mounted: the facts state the verifier as not compared, never a
/// refusal.
#[test]
fn a_call_context_verifier_whose_keys_are_unavailable_is_not_compared() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    let anchor = "\nconnections:\n";
    assert_eq!(text.matches(anchor).count(), 1);
    fs::write(
        &target,
        text.replace(
            anchor,
            "\n  callContext:\n    trustDomain: https://session.example.test\n    jwksSource:\n      type: static\n      documentRef: secret:file/session-call-context-jwks\nconnections:\n",
        ),
    )
    .unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let facts = fs::read_to_string(&output).unwrap();
    assert!(
        facts.ends_with("callContext:\n  issuerKeys: not-compared\n"),
        "{facts}"
    );
    for forbidden in ["secret:", "session-call-context"] {
        assert!(!facts.contains(forbidden), "{forbidden}: {facts}");
    }
}

#[test]
fn a_named_principal_claim_is_declared_and_required_on_every_token() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    assert!(text.contains("    principalClaim: sub\n"));
    fs::write(
        &target,
        text.replace(
            "    principalClaim: sub\n",
            "    principalClaim: requester_id\n",
        ),
    )
    .unwrap();
    let output = directory.path().join("facts.yaml");
    let reported = report(&generate(&project, &output));
    assert_eq!(reported["claims"], 4);
    let facts = fs::read_to_string(&output).unwrap();
    assert!(facts.contains("  requester_id: string\n"), "{facts}");
    assert!(
        facts.ends_with(
            "  requiredClaims:\n  - evidence_audience\n  - evidence_tags\n  - registry_actor_kind\n  - requester_id\n"
        ),
        "{facts}"
    );
}

/// Evidence reads the actor kind and the task grant from the claims its
/// target names, but the issuer writes them under the platform names only:
/// a renamed claim would leave every token without the claim Evidence reads.
#[test]
fn a_renamed_contextual_claim_is_refused() {
    for (member, renamed) in [
        ("actorKind", "actor_type"),
        ("purpose", "use_purpose"),
        ("grantId", "task_grant_id"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        fs::create_dir(&project).unwrap();
        copy_project(&project);
        let target = project.join("local-target.yaml");
        let text = fs::read_to_string(&target).unwrap();
        assert!(text.contains("    principalClaim: sub\n"));
        fs::write(
            &target,
            text.replace(
                "    principalClaim: sub\n",
                &format!("    principalClaim: sub\n    claims:\n      {member}: {renamed}\n"),
            ),
        )
        .unwrap();
        let output = directory.path().join("facts.yaml");
        let refused = generate(&project, &output);
        let stdout = String::from_utf8_lossy(&refused.stdout);
        assert!(!refused.status.success(), "{member}: {stdout}");
        assert!(
            stdout.contains("evidence.generate-identity-facts.claim-name-unsupported"),
            "{member}: {stdout}"
        );
        assert!(
            stdout.contains(&format!("authentication.oidc.claims.{member}")),
            "{stdout}"
        );
        assert!(
            !stdout.contains(renamed),
            "names no authored value: {stdout}"
        );
        assert!(!output.exists(), "a refused generate writes nothing");
    }
}

/// A claims block that names the platform defaults changes nothing.
#[test]
fn a_contextual_claim_named_as_the_default_is_accepted() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    fs::write(
        &target,
        text.replace(
            "    principalClaim: sub\n",
            "    principalClaim: sub\n    claims:\n      actorKind: registry_actor_kind\n      grantId: registry_grant_id\n",
        ),
    )
    .unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let unchanged = directory.path().join("unchanged.yaml");
    report(&generate(&example(), &unchanged));
    assert_eq!(
        fs::read_to_string(&output).unwrap(),
        fs::read_to_string(&unchanged).unwrap()
    );
}

#[test]
fn an_existing_output_is_refused_and_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("facts.yaml");
    fs::write(&output, "keep").unwrap();
    let refused = generate(&example(), &output);
    assert!(!refused.status.success());
    assert_eq!(fs::read_to_string(&output).unwrap(), "keep");
}

/// A project whose only profile is reached by presenting a task authority's
/// assertion, with one client registered for the exchange.
fn task_grant_project(project: &Path, bootstrap_resource: Option<&str>) {
    copy_project(project);
    // The example's own caller registers the profile this replaces. Its
    // document is the template for the exchange client.
    let caller_path = project.join("access/clients/example-caller.yaml");
    let caller = fs::read(&caller_path).unwrap();
    fs::remove_file(&caller_path).unwrap();
    let config_path = project.join("evidence.yaml");
    let mut config: Value = serde_norway::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["assertionDefinitions"]["adult-status"]["grantCeiling"]["actorKinds"] =
        serde_json::json!(["agent"]);
    config["assertionDefinitions"]["adult-status"]["grantCeiling"]["valueOrigins"] =
        serde_json::json!(["authenticated-grant"]);
    fs::write(config_path, serde_norway::to_string(&config).unwrap()).unwrap();

    let authority_path = project.join("dev-authority.yaml");
    let mut authority: Value =
        serde_norway::from_slice(&fs::read(&authority_path).unwrap()).unwrap();
    let mut profile = authority["accessProfiles"]["standalone-service"].clone();
    profile["actorKind"] = serde_json::json!("agent");
    profile["requesterTags"] = serde_json::json!(["age-checks"]);
    profile["requesterClients"] = serde_json::json!(["task-checker"]);
    profile["grantSourceIssuer"] = serde_json::json!("https://casework.example.test");
    profile["grants"] = Value::Array(vec![profile["grants"][0].clone()]);
    profile["grants"][0]["subjects"][0]["valueOrigin"] = serde_json::json!("authenticated-grant");
    profile["grants"][0]["subjects"][0]["valueClaims"] =
        serde_json::json!({"record-id":"grant.record_id"});
    authority["accessProfiles"] = serde_json::json!({"age-checks": profile});
    fs::write(authority_path, serde_norway::to_string(&authority).unwrap()).unwrap();

    let mut client: Value = serde_norway::from_slice(&caller).unwrap();
    client["clientId"] = serde_json::json!("task-checker");
    client["principal"] = serde_json::json!("urn:registrystack:evidence:local:client:task-checker");
    client["accessProfiles"] = serde_json::json!(["age-checks"]);
    client["exchange"] = serde_json::json!({
        "kind": "institutional-grant",
        "bootstrapScope": "casework:grants:assert",
    });
    if let Some(resource) = &bootstrap_resource {
        client["exchange"]["bootstrapResource"] = serde_json::json!(resource);
    }
    fs::write(
        project.join("access/clients/task-checker.yaml"),
        serde_norway::to_string(&client).unwrap(),
    )
    .unwrap();
}

#[test]
fn a_task_grant_profile_states_its_exchange_and_assertion_issuer() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    task_grant_project(&project, Some("urn:example:resource:casework"));
    let output = directory.path().join("facts.yaml");
    let reported = report(&generate(&project, &output));
    assert_eq!(reported["accessProfiles"], 1);
    assert_eq!(reported["assertionIssuers"], 1);
    let facts = fs::read_to_string(&output).unwrap();
    golden("facts-task-grant.yaml", &facts);
    // The id is the one Casework derives for the same authority.
    assert!(facts.contains("casework-example-test"));
    assert!(!facts.contains(&directory.path().to_string_lossy().to_string()));
}

#[test]
fn an_exchange_client_without_a_bootstrap_resource_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    task_grant_project(&project, None);
    let output = directory.path().join("facts.yaml");
    let refused = generate(&project, &output);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stdout).contains("--grant-bootstrap-resource"),
        "{}",
        String::from_utf8_lossy(&refused.stdout)
    );
    assert!(!output.exists(), "a refused generate writes nothing");
}

#[test]
fn each_profile_states_the_actor_kind_and_tags_that_select_it() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    fs::remove_file(project.join("access/clients/example-caller.yaml")).unwrap();
    let authority_path = project.join("dev-authority.yaml");
    let mut authority: Value =
        serde_norway::from_slice(&fs::read(&authority_path).unwrap()).unwrap();
    let mut second = authority["accessProfiles"]["standalone-service"].clone();
    second["requesterTags"] = serde_json::json!(["second-tag", "extra-tag"]);
    second["grants"] = Value::Array(vec![second["grants"][0].clone()]);
    authority["accessProfiles"]["second-service"] = second;
    fs::write(authority_path, serde_norway::to_string(&authority).unwrap()).unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let facts: Value = serde_norway::from_slice(&fs::read(&output).unwrap()).unwrap();
    let profiles: std::collections::BTreeMap<_, _> = facts["accessProfiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|profile| {
            (
                profile["id"].as_str().unwrap().to_owned(),
                profile["selectedBy"].clone(),
            )
        })
        .collect();
    assert_eq!(
        profiles["standalone-service"],
        serde_json::json!({"registry_actor_kind":["service"],"evidence_tags":["standalone-service"]})
    );
    assert_eq!(
        profiles["second-service"],
        serde_json::json!({"registry_actor_kind":["service"],"evidence_tags":["second-tag","extra-tag"]})
    );
}

/// The identity generator decides which profiles a client's claims select with
/// `selects`, over the `selectedBy` these facts state, and refuses a grant
/// whose `admittedActorKinds` leaves out the client's kind. Evidence decides
/// at runtime with its own profile filter. For the client's own token the two
/// decisions agree exactly, so a granted profile is never reported as
/// unreachable when Evidence would serve it, and never passed when Evidence
/// would refuse it. An exchanged token carries a task grant the facts cannot
/// state: there the generator's selection only has to cover the runtime's.
#[test]
fn the_generators_selection_covers_every_profile_the_runtime_selects() {
    use registry_thunderid_tooling::identity_generate::selects;
    use std::collections::BTreeMap;

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    fs::remove_file(project.join("access/clients/example-caller.yaml")).unwrap();
    let authority_path = project.join("dev-authority.yaml");
    let mut authority: Value =
        serde_norway::from_slice(&fs::read(&authority_path).unwrap()).unwrap();
    let template = authority["accessProfiles"]["standalone-service"].clone();
    let mut profiles = serde_json::Map::new();
    for (id, tags, kind) in [
        ("one-tag", vec!["a"], Some("service")),
        ("two-tags", vec!["a", "b"], Some("service")),
        ("any-actor", vec!["a"], None),
    ] {
        let mut profile = template.clone();
        profile["requesterTags"] = serde_json::json!(tags);
        match kind {
            Some(kind) => profile["actorKind"] = serde_json::json!(kind),
            None => {
                profile.as_object_mut().unwrap().remove("actorKind");
            }
        }
        profiles.insert(id.to_owned(), profile);
    }
    authority["accessProfiles"] = Value::Object(profiles);
    fs::write(authority_path, serde_norway::to_string(&authority).unwrap()).unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let facts: Value = serde_norway::from_slice(&fs::read(&output).unwrap()).unwrap();

    let mut selected_runtime = 0;
    let mut refused_by_kind = 0;
    for profile in facts["accessProfiles"].as_array().unwrap() {
        let id = profile["id"].as_str().unwrap();
        let selected_by: BTreeMap<String, Vec<String>> =
            serde_json::from_value(profile["selectedBy"].clone()).unwrap_or_default();
        let admitted: Vec<String> =
            serde_json::from_value(profile["admittedActorKinds"].clone()).unwrap_or_default();
        // The runtime reads the same profile from the authority document.
        let authored = &authority["accessProfiles"][id];
        let runtime_profile: registry_evidence::config::AuthorityProfile =
            serde_json::from_value(serde_json::json!({
                "kind": authored["authority"],
                "actorKind": authored.get("actorKind").cloned().unwrap_or(Value::Null),
                "requesterTags": authored["requesterTags"],
                "grants": [],
            }))
            .unwrap();
        for actor in ["human", "agent", "service"] {
            for tags in [
                vec![],
                vec!["a"],
                vec!["b"],
                vec!["a", "b"],
                vec!["a", "b", "c"],
            ] {
                for has_task_grant in [false, true] {
                    let claims = BTreeMap::from([
                        ("registry_actor_kind".to_owned(), serde_json::json!(actor)),
                        ("evidence_tags".to_owned(), serde_json::json!(tags)),
                    ]);
                    let runtime = registry_evidence::selector::authority_selected_by_principal(
                        &runtime_profile,
                        serde_json::from_value(serde_json::json!(actor)).unwrap(),
                        has_task_grant,
                        &tags.iter().map(|tag| (*tag).to_owned()).collect::<Vec<_>>(),
                    );
                    let selected = selects(&selected_by, &claims);
                    if has_task_grant {
                        assert!(
                            !runtime || selected,
                            "{id}: the runtime selects {actor} with {tags:?} and a task grant but the generator does not"
                        );
                    } else {
                        let admits =
                            admitted.is_empty() || admitted.iter().any(|kind| kind == actor);
                        assert_eq!(
                            selected && admits,
                            runtime,
                            "{id}: {actor} with {tags:?}: the generator and the runtime disagree"
                        );
                        refused_by_kind += usize::from(selected && !admits);
                    }
                    selected_runtime += usize::from(runtime);
                }
            }
        }
    }
    assert!(selected_runtime > 0, "the property is not vacuous");
    // An agent's own token reaches only the profiles that name agents, which
    // the facts state as the kinds the other profiles admit.
    assert!(refused_by_kind > 0, "the admitted kinds are exercised");
}

/// Evidence serves a token that names an acting person or agent only from a
/// delegated authority: every other profile refuses a token carrying the
/// target's actor claim, so the facts state that claim as refused there. The
/// unit tests cover a delegated profile, which the example's definitions do
/// not admit.
#[test]
fn a_profile_that_is_not_delegated_refuses_the_actor_claim() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    assert!(text.contains("    principalClaim: sub\n"));
    fs::write(
        &target,
        text.replace(
            "    principalClaim: sub\n",
            "    principalClaim: sub\n    actorClaim: evidence_actor\n",
        ),
    )
    .unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let facts: Value = serde_norway::from_slice(&fs::read(&output).unwrap()).unwrap();
    assert_eq!(facts["claims"]["evidence_actor"], "string");
    assert_eq!(
        facts["accessProfiles"][0]["refusedClaims"],
        serde_json::json!(["evidence_actor"])
    );
}

/// An agent's own token reaches only the profiles that name agents: a
/// profile that names no kind admits humans and services, and the facts say
/// so, so the generator refuses to grant it to an agent.
#[test]
fn a_profile_that_names_no_kind_admits_humans_and_services() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    copy_project(&project);
    let authority_path = project.join("dev-authority.yaml");
    let mut authority: Value =
        serde_norway::from_slice(&fs::read(&authority_path).unwrap()).unwrap();
    authority["accessProfiles"]["standalone-service"]
        .as_object_mut()
        .unwrap()
        .remove("actorKind");
    fs::write(
        &authority_path,
        serde_norway::to_string(&authority).unwrap(),
    )
    .unwrap();
    let output = directory.path().join("facts.yaml");
    report(&generate(&project, &output));
    let facts: Value = serde_norway::from_slice(&fs::read(&output).unwrap()).unwrap();
    let profile = &facts["accessProfiles"][0];
    assert_eq!(
        profile["admittedActorKinds"],
        serde_json::json!(["human", "service"])
    );
    assert!(profile["selectedBy"].get("registry_actor_kind").is_none());
}

#[test]
fn a_refused_target_check_lists_explicit_settings_after_posture() {
    let project = tempfile::tempdir().unwrap();
    copy_project(project.path());
    let target = project.path().join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    assert!(text.contains("        accessTokenType: at+jwt"));
    fs::write(
        &target,
        text.replace(
            "        accessTokenType: at+jwt",
            "        accessTokenType: JWT",
        ) + "\nunrelatedMember: invalid\n",
    )
    .unwrap();
    let output = evidencectl(&[
        "--format",
        "json",
        "check",
        "--posture",
        "development",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    assert!(!output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let report: Value = serde_json::from_str(&text).unwrap();
    let settings = report["explicitProductionSettings"]
        .as_array()
        .unwrap_or_else(|| panic!("explicit settings missing: {text}"));
    assert_eq!(settings.len(), 4, "{settings:?}");
    let pairs: Vec<(&str, &str)> = settings
        .iter()
        .map(|s| {
            (
                s["code"].as_str().unwrap_or_default(),
                s["pointer"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    for expected in [
        (
            "platform.posture.issuer-loopback-plaintext",
            "/authentication/oidc/issuers/primary/issuer",
        ),
        (
            "platform.posture.issuer-loopback-plaintext",
            "/authentication/oidc/issuers/primary/jwksSource/uri",
        ),
        (
            "platform.posture.jwt-access-token",
            "/authentication/oidc/issuers/primary/accessTokenType",
        ),
        (
            "platform.posture.unrestricted-clients",
            "/authentication/oidc/issuers/primary/allowedClients",
        ),
    ] {
        assert!(
            pairs.contains(&expected),
            "missing {expected:?} in {pairs:?}"
        );
    }
    assert!(settings
        .iter()
        .all(|s| s["file"] == target.to_string_lossy().as_ref()));
    assert!(
        text.find("\"posture\"").unwrap() < text.find("\"explicitProductionSettings\"").unwrap()
    );

    let human = evidencectl(&[
        "--format",
        "human",
        "check",
        "--posture",
        "development",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    assert!(!human.status.success());
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains(
            "Explicit production setting platform.posture.jwt-access-token at /authentication/oidc/issuers/primary/accessTokenType."
        ),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains(
            "Explicit production setting platform.posture.issuer-loopback-plaintext at /authentication/oidc/issuers/primary/issuer."
        ),
        "{human_stdout}"
    );
}

#[test]
fn uncompiled_target_check_refuses_allow_insecure_http_in_production() {
    let project = tempfile::tempdir().unwrap();
    copy_project(project.path());
    let target = project.path().join("local-target.yaml");
    let mut document: Value = serde_norway::from_slice(&fs::read(&target).unwrap()).unwrap();
    document["assuranceProfile"] = Value::String("production".to_owned());
    document["authentication"]["oidc"]["issuers"]["primary"]["allowInsecureHttp"] =
        Value::Bool(true);
    fs::write(&target, serde_norway::to_string(&document).unwrap()).unwrap();

    let output = evidencectl(&[
        "--format",
        "json",
        "check",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    assert!(
        !output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "platform.posture.insecure-issuer-http"
                    && diagnostic["path"]
                        == "/authentication/oidc/issuers/primary/allowInsecureHttp"
            }),
        "{report}"
    );

    document["assuranceProfile"] = Value::String("local".to_owned());
    fs::write(&target, serde_norway::to_string(&document).unwrap()).unwrap();
    let dev = evidencectl(&[
        "--format",
        "json",
        "check",
        "--posture",
        "development",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    assert!(
        dev.status.success(),
        "{}",
        String::from_utf8_lossy(&dev.stdout)
    );
    let dev_report: Value = serde_json::from_slice(&dev.stdout).unwrap();
    assert!(
        dev_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "platform.posture.insecure-issuer-http"
                    && diagnostic["path"]
                        == "/authentication/oidc/issuers/primary/allowInsecureHttp"
            }),
        "{dev_report}"
    );
}

#[test]
fn target_check_lists_the_compiled_unrestricted_client_default() {
    let project = tempfile::tempdir().unwrap();
    copy_project(project.path());
    let target = project.path().join("local-target.yaml");
    let mut document: Value = serde_norway::from_slice(&fs::read(&target).unwrap()).unwrap();
    document["authentication"]["oidc"]["issuers"]["primary"]
        .as_object_mut()
        .unwrap()
        .remove("allowedClients");
    fs::write(&target, serde_norway::to_string(&document).unwrap()).unwrap();
    let output = evidencectl(&[
        "--format",
        "json",
        "check",
        "--posture",
        "development",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["explicitProductionSettings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|setting| {
            setting["pointer"] == "/authentication/oidc/issuers/primary/allowedClients"
        }));
}

#[test]
fn target_check_reports_an_unreadable_target() {
    let project = tempfile::tempdir().unwrap();
    copy_project(project.path());
    let target = project.path().join("missing-target.yaml");
    let output = evidencectl(&[
        "--format",
        "json",
        "check",
        "--posture",
        "development",
        &project.path().to_string_lossy(),
        "--target",
        &target.to_string_lossy(),
    ]);
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!report["diagnostics"].as_array().unwrap().is_empty());
    assert!(report["diagnostics"]
        .to_string()
        .contains("missing-target.yaml"));
}

#[test]
fn an_empty_issuer_map_has_its_own_refusal() {
    let project = tempfile::tempdir().unwrap();
    copy_project(project.path());
    let target_path = project.path().join("local-target.yaml");
    let mut target: Value = serde_norway::from_slice(&fs::read(&target_path).unwrap()).unwrap();
    target["authentication"]["oidc"]["issuers"] = serde_json::json!({});
    fs::write(&target_path, serde_norway::to_string(&target).unwrap()).unwrap();
    let output = generate(project.path(), &project.path().join("facts.yaml"));
    let response = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success());
    assert!(response.contains("identity.facts.no-issuer"), "{response}");
}

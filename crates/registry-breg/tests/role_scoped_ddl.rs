// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "runtime")]

use std::collections::BTreeSet;

use registry_breg::contract::ModuleAssetSource;
use registry_breg::generated_ddl::{
    is_derived_policy_role_name_str, policy_role_name_str, DdlPolicyRole, DdlStatementKind,
    PolicyCommand, PolicyRoleKey, PolicyRoleKind, SOURCE_VIEW_REVISION_COLUMN,
};
use registry_breg::package::{
    prepare_package, CompiledRegistryMigrationBaseline, PackageBuildRequest,
    PackageMigrationPlanInput, PackageSourceFile, FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::ExpectedManagedCatalog;
use registry_breg::{
    compile_project, compile_project_with_assets, parse_project_json, parse_project_yaml,
    CompileProfile, CompiledRegistry,
};

const FACILITY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/examples/facility/registry.yaml"
));
const FACILITY_PLAN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/examples/facility/plans/correct-address.rhai"
));
const MINIMAL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/examples/minimal/registry.yaml"
));
const DELEGATED_ACCESS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/examples/delegated-access/registry.yaml"
));
const AREA_ACCESS: &str = include_str!("fixtures/area-access.yaml");

fn compile_facility() -> CompiledRegistry {
    let project = parse_project_yaml(FACILITY.as_bytes()).expect("valid facility yaml");
    let asset = ModuleAssetSource {
        module: None,
        path: "plans/correct-address.rhai".to_owned(),
        bytes: FACILITY_PLAN.to_vec(),
    };
    compile_project_with_assets(&project, &[], &[asset], CompileProfile::Authoring)
        .expect("valid compiled facility")
}

fn compile_yaml(yaml: &str) -> CompiledRegistry {
    let project = parse_project_yaml(yaml.as_bytes()).expect("valid yaml project");
    compile_project(&project, &[], CompileProfile::Authoring).expect("valid compiled registry")
}

fn compile_json(json: &[u8]) -> CompiledRegistry {
    let project = parse_project_json(json).expect("valid json project");
    compile_project(&project, &[], CompileProfile::Authoring).expect("valid compiled registry")
}

fn count_occurrences(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

#[test]
fn policy_role_names_fit_postgres_limit_and_round_trip_shape() {
    let short = policy_role_name_str("breg_rt", PolicyRoleKind::Record, "reader");
    assert!(short.len() <= 63);
    assert!(short.starts_with("breg_rt__p_"));
    assert!(is_derived_policy_role_name_str("breg_rt", &short));
    assert!(!is_derived_policy_role_name_str("other_rt", &short));

    let long_runtime = "r".repeat(60);
    let long = policy_role_name_str(&long_runtime, PolicyRoleKind::Proposal, "reviewer");
    assert!(long.len() <= 63);
    assert!(long.starts_with("breg_p_"));
    assert!(is_derived_policy_role_name_str(&long_runtime, &long));
}

#[test]
fn source_views_expose_revision_at_second_position_and_ddl_omits_role_bound_policies() {
    let registry = compile_facility();
    let source_views: Vec<_> = registry
        .ddl()
        .statements
        .iter()
        .filter(|s| s.kind == DdlStatementKind::View && s.id.ends_with(".source-view"))
        .collect();
    assert!(!source_views.is_empty());
    for view in source_views {
        let marker =
            format!("record_id AS \"id\", record_revision AS \"{SOURCE_VIEW_REVISION_COLUMN}\"");
        assert!(
            view.sql.contains(&marker),
            "source view {} missing revision at column 2: {}",
            view.id,
            view.sql
        );
    }

    // Only restrictive (Public) policies appear in role-neutral ddl.statements.
    let policy_statements: Vec<_> = registry
        .ddl()
        .statements
        .iter()
        .filter(|s| s.kind == DdlStatementKind::Policy)
        .collect();
    for statement in policy_statements {
        assert!(
            statement.sql.contains("AS RESTRICTIVE"),
            "non-restrictive policy leaked into ddl.statements: {}",
            statement.id
        );
    }
}

#[test]
fn facility_policies_use_role_scoped_keys_and_group_proposal_reads() {
    let registry = compile_facility();
    let mut record_policies = 0;
    let mut proposal_policies = 0;
    let mut action_policies = 0;
    let mut system_proposal_policies = 0;

    for table in &registry.ddl().tables {
        for policy in &table.policies {
            if policy.name.starts_with("registry_disclosure_") {
                assert_eq!(policy.applies_to, DdlPolicyRole::Public);
                assert!(!policy.permissive);
            } else if policy.name.starts_with("registry_spatial_bbox_rls_") {
                assert_eq!(policy.applies_to, DdlPolicyRole::SpatialBbox);
            } else if policy.name.starts_with("registry_rls_")
                || policy.name.starts_with("registry_create_returning_rls_")
                || policy.name.starts_with("registry_path_rls_")
            {
                assert_eq!(
                    policy.applies_to,
                    DdlPolicyRole::policy_role(PolicyRoleKey::record(&policy.access_profile)),
                    "policy {} should use record role for {}",
                    policy.name,
                    policy.access_profile
                );
                record_policies += 1;
            } else if policy.name.starts_with("registry_action_rls_")
                || policy.name.starts_with("registry_action_link_rls_")
            {
                assert_eq!(
                    policy.applies_to,
                    DdlPolicyRole::policy_role(PolicyRoleKey::action(&policy.access_profile)),
                    "policy {} should use action role for {}",
                    policy.name,
                    policy.access_profile
                );
                action_policies += 1;
            } else if policy.name.starts_with("registry_proposal_") {
                if policy.access_profile == "system-proposal-apply" {
                    assert_eq!(
                        policy.applies_to,
                        DdlPolicyRole::policy_role(PolicyRoleKey::system("system-proposal-apply"))
                    );
                    system_proposal_policies += 1;
                } else {
                    assert_eq!(
                        policy.applies_to,
                        DdlPolicyRole::policy_role(PolicyRoleKey::proposal(&policy.access_profile)),
                        "policy {} should use proposal role for {}",
                        policy.name,
                        policy.access_profile
                    );
                    proposal_policies += 1;
                }
            }
        }
    }
    assert!(record_policies > 0);
    assert!(proposal_policies > 0);
    let _ = action_policies;
    let _ = system_proposal_policies;

    // Verify proposal read/lock policies group equivalent (phase, authorityOperation) pairs.
    let mut start_select_expressions = Vec::new();
    for table in &registry.ddl().tables {
        for policy in &table.policies {
            if !policy.name.starts_with("registry_proposal_") {
                continue;
            }
            assert!(
                policy.name.len() <= 63,
                "policy name exceeds 63 bytes: {}",
                policy.name
            );
            let expr = policy.using_expression.as_deref().unwrap_or_default();
            if expr.contains("('preparation', 'start')") && policy.command == PolicyCommand::Select
            {
                start_select_expressions.push(expr);
                // Must use exact (phase, authorityOperation) tuple IN, never Cartesian product.
                assert!(
                    expr.contains("(_ctx.ctx ->> 'phase', _ctx.ctx ->> 'authorityOperation') IN ("),
                    "expected grouped tuple IN clause: {expr}"
                );
                // Must bind proposal_target_context once per scalar and use uuid-typed targetRecordId.
                assert!(
                    expr.contains("record_id = (SELECT CASE WHEN"),
                    "expected regex-guarded uuid equality on record_id: {expr}"
                );
                assert!(
                    !expr.contains("targetRecordId' = record_id::text"),
                    "legacy text cast remained: {expr}"
                );
                let subqueries = count_occurrences(expr, "SELECT ");
                assert!(
                    subqueries <= 6,
                    "Start policy has too many scalar subqueries ({subqueries}): {expr}"
                );
            }
        }
    }
    assert!(
        !start_select_expressions.is_empty(),
        "expected at least one grouped Start proposal policy in facility example"
    );
}

#[test]
fn membership_parties_and_mandate_policies_bind_every_admitted_profile() {
    let delegated = compile_yaml(DELEGATED_ACCESS);
    let mut saw_parties = false;
    for table in &delegated.ddl().tables {
        let Some(entity) = delegated.entities().get(&table.entity_id) else {
            continue;
        };
        let Some(decl) = entity.membership.as_ref() else {
            continue;
        };
        for policy in &table.policies {
            if policy.name.starts_with("registry_membership_parties_") {
                saw_parties = true;
                let expected: BTreeSet<PolicyRoleKey> =
                    decl.profiles.iter().map(PolicyRoleKey::record).collect();
                assert_eq!(
                    policy.applies_to,
                    DdlPolicyRole::PolicyRoles(expected),
                    "parties policy must include every profile in declaration.profiles"
                );
            }
        }
    }
    assert!(saw_parties, "expected a parties policy in delegated-access");

    let agent = compile_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"mandate-role-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://mandate-test.example.test"},
          "datasets":{"ds": {}},
          "recordTypes":{
            "org":{"primaryDataset":"ds","route":"orgs","mutationMode":"mutable",
              "fields":[{"id":"name","type":"string","maximumLength":64,"required":true,"classification":"internal"}]
            },
            "guardianship":{"primaryDataset":"ds","route":"guardianships","mutationMode":"mutable","classification":"restricted",
              "membership":{"key":"org","principal":"guardian","active":"active","profiles":["guardian"]},
              "fields":[
                {"id":"org","type":"reference","target":"org","required":true,"classification":"internal"},
                {"id":"guardian","type":"string","maximumLength":128,"required":true,"classification":"restricted"},
                {"id":"active","type":"boolean","required":true,"classification":"internal"}
              ]
            }
          },
          "accessProfiles":{
            "registrar":{"principalClaim":"sub","actorKind":"human","requiredScopes":["org:write"],
              "permissions":{"records":[
                {"recordType":"org","operations":["create","get","list"],"readableFields":["name"],"writableFields":["name"],"rowBoundaries":"unrestricted"},
                {"recordType":"guardianship","operations":["create","get","list","patch"],"readableFields":["org","guardian","active"],"writableFields":["org","guardian","active"],"rowBoundaries":"unrestricted"}
              ]}},
            "checker":{"principalClaim":"sub","actorKind":"service","requiredScopes":["mandate:check"],"requesterClients":["checker-svc"],
              "permissions":{"mandateChecks":["guardianship"]}},
            "guardian":{"principalClaim":"sub","actorKind":"human","requiredScopes":["org:read"],
              "permissions":{"records":[{"recordType":"org","operations":["get","list"],"readableFields":["name"],"rowBoundaries":[{"field":"id","membership":"guardianship"}]}]}}
          }
        }"#,
    );
    let mut saw_mandate = false;
    for table in &agent.ddl().tables {
        for policy in &table.policies {
            if policy.name.starts_with("registry_membership_mandate_") {
                saw_mandate = true;
                let expected: BTreeSet<PolicyRoleKey> = agent
                    .access()
                    .mandate_checks
                    .iter()
                    .filter(|grant| grant.sources.contains(&table.entity_id))
                    .map(|grant| PolicyRoleKey::record(&grant.profile.id))
                    .collect();
                assert_eq!(
                    policy.applies_to,
                    DdlPolicyRole::PolicyRoles(expected),
                    "mandate policy must include every profile referencing this source"
                );
            }
        }
    }
    assert!(saw_mandate, "expected a mandate policy");
}

#[test]
fn record_policy_hoists_context_checks_and_leaves_probes_outside_scalar() {
    let registry = compile_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"scalar-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://scalar-test.example.test"},
          "datasets":{"ds": {}},
          "recordTypes":{
            "item":{
              "primaryDataset":"ds","route":"items","mutationMode":"mutable",
              "fields":[
                {"id":"region","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"title","type":"string","maximumLength":64,"required":true,"classification":"internal"}
              ]
            }
          },
          "accessProfiles":{
            "open-reader":{"principalClaim":"sub","requiredScopes":"unrestricted",
              "permissions":{"records":[{"recordType":"item","operations":["list","get"],"readableFields":["region","title"],"rowBoundaries":"unrestricted"}]}},
            "scoped-reader":{"principalClaim":"sub","requiredScopes":"unrestricted",
              "permissions":{"records":[{"recordType":"item","operations":["list","get"],"readableFields":["region","title"],"rowBoundaries":[{"field":"region","operator":"equals","claim":"region"}]}]}}
          }
        }"#,
    );
    let table = &registry.ddl().tables[0];
    let open = table
        .policies
        .iter()
        .find(|p| p.access_profile == "open-reader" && p.command == PolicyCommand::Select)
        .expect("open-reader select policy");
    let open_expr = open.using_expression.as_deref().unwrap();
    assert!(
        open_expr.contains("FROM (SELECT NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb AS rb) AS _ctx"),
        "expected hoisted rb context binding: {open_expr}"
    );
    assert_eq!(
        count_occurrences(open_expr, "registry.row_boundaries"),
        1,
        "unrestricted policy should read row_boundaries once: {open_expr}"
    );
    assert!(
        open_expr.ends_with("AND (record_lifecycle = 'active')"),
        "record_lifecycle check stays outside scalar: {open_expr}"
    );

    let scoped = table
        .policies
        .iter()
        .find(|p| p.access_profile == "scoped-reader" && p.command == PolicyCommand::Select)
        .expect("scoped-reader select policy");
    let scoped_expr = scoped.using_expression.as_deref().unwrap();
    assert!(
        scoped_expr.contains("CASE WHEN"),
        "bounded value scalar must guard shape with CASE WHEN: {scoped_expr}"
    );
    assert!(
        scoped_expr.contains("jsonb_typeof(_ctx.rb) = 'array'"),
        "context shape checks remain present: {scoped_expr}"
    );
    assert!(
        scoped_expr.contains("(_ctx.rb -> 0) - 'field' - 'operator' - 'values'"),
        "object keys check remains present: {scoped_expr}"
    );
    assert!(
        scoped_expr.ends_with("AND (record_lifecycle = 'active')"),
        "record_lifecycle check stays outside scalar: {scoped_expr}"
    );
}

#[test]
fn membership_probes_track_exact_action_and_proposal_invoking_roles() {
    let registry = compile_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"probe-roles","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://probe-roles.example.test"},
          "datasets":{"ds": {}},
          "recordTypes":{
            "org":{"primaryDataset":"ds","route":"orgs","mutationMode":"mutable",
              "fields":[{"id":"name","type":"string","maximumLength":64,"required":true,"classification":"internal"}]
            },
            "membership":{"primaryDataset":"ds","route":"memberships","mutationMode":"mutable","classification":"restricted",
              "fields":[
                {"id":"org","type":"reference","target":"org","required":true,"classification":"internal"},
                {"id":"principal","type":"string","maximumLength":128,"required":true,"classification":"restricted"},
                {"id":"active","type":"boolean","required":true,"classification":"internal"}
              ],
              "membership":{"key":"org","principal":"principal","active":"active","profiles":["clerk"]}
            },
            "item":{"primaryDataset":"ds","route":"items","mutationMode":"mutable",
              "fields":[
                {"id":"org","type":"reference","target":"org","required":true,"classification":"internal"},
                {"id":"note","type":"string","maximumLength":64,"required":false,"classification":"internal"}
              ]
            }
          },
          "actions":{
            "update-item":{
              "execution":{"mode":"immediate"},
              "inputs":[{"id":"item","type":"reference","target":"item","required":true,"classification":"internal"}],
              "plan":{"type":"fixed","effects":[{"id":"e1","operation":"patch","target":{"fromInput":"item"},"set":{"note":{"value":"ok"}}}]}
            }
          },
          "accessProfiles":{
            "admin":{"principalClaim":"sub","requiredScopes":["org:admin"],
              "permissions":{"records":[
                {"recordType":"org","operations":["create","get","list"],"readableFields":["name"],"writableFields":["name"],"rowBoundaries":"unrestricted"},
                {"recordType":"membership","operations":["create","get","list","patch"],"readableFields":["org","principal","active"],"writableFields":["org","principal","active"],"rowBoundaries":"unrestricted"}
              ]}},
            "clerk":{"principalClaim":"sub","requiredScopes":["item:update"],
              "permissions":{"actions":[
                {"action":"update-item","operations":["invoke"],"targets":[{"recordType":"item","rowBoundaries":[{"field":"org","membership":"membership"}]}],"results":["e1"]}
              ]}}
          }
        }"#,
    );
    let membership_table = registry
        .ddl()
        .tables
        .iter()
        .find(|t| t.entity_id == "membership")
        .expect("membership table");
    let target_probe_policy = membership_table
        .policies
        .iter()
        .find(|p| p.name.starts_with("registry_membership_target_"))
        .expect("target membership probe policy");
    assert_eq!(
        target_probe_policy.applies_to,
        DdlPolicyRole::policy_role(PolicyRoleKey::action("clerk")),
        "immediate action target probe must bind action:clerk, not record:clerk"
    );
}

#[test]
fn migration_plan_recreates_views_from_legacy_baseline_and_replaces_for_current_additive() {
    let fp = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    let build = |source: &str, from: Option<String>, input: PackageMigrationPlanInput| {
        prepare_package(PackageBuildRequest {
            from_package_digest: from,
            compiler_source_revision: "local-directory-0.1.0".to_owned(),
            schema_fingerprint: fp.to_owned(),
            project: PackageSourceFile {
                path: "source/project.yaml".to_owned(),
                bytes: source.as_bytes().to_vec(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: b"journeys: []".to_vec(),
            },
            migration_plan: input,
        })
        .expect("package prepares")
    };

    let base = build(MINIMAL, None, PackageMigrationPlanInput::InitialCompiledDdl);
    let base_digest = base.package_digest().expect("base package digest");
    let current_baseline =
        CompiledRegistryMigrationBaseline::from_compiled(&base_digest, base.registry());
    let mut legacy_baseline = current_baseline.clone();
    legacy_baseline.generated_ddl_sha256 = None;

    let legacy_upgrade = build(
        MINIMAL,
        Some(base_digest.clone()),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(legacy_baseline),
        },
    );
    assert!(
        legacy_upgrade
            .manifest()
            .migration_plan
            .statements
            .iter()
            .any(|s| s.id == "registry.read-views.drop" && s.sql.contains("RESTRICT")),
        "upgrading from legacy baseline must emit registry.read-views.drop RESTRICT"
    );

    let successor = MINIMAL.replace(
        "        maximumLength: 40\n        classification: internal\n\nactions:",
        "        maximumLength: 40\n        classification: internal\n      - id: note\n        type: string\n        maximumLength: 40\n        classification: internal\n\nactions:",
    );
    let additive_upgrade = build(
        &successor,
        Some(base_digest),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(current_baseline),
        },
    );
    assert!(
        !additive_upgrade
            .manifest()
            .migration_plan
            .statements
            .iter()
            .any(|s| s.id == "registry.read-views.drop"),
        "same-release optional field addition keeps CREATE OR REPLACE VIEW"
    );
    assert!(
        additive_upgrade
            .manifest()
            .migration_plan
            .statements
            .iter()
            .any(|s| s.kind == DdlStatementKind::View
                && s.sql.starts_with("CREATE OR REPLACE VIEW registry_source.")),
        "expected CREATE OR REPLACE VIEW for additive field"
    );
}

/// A wider direct grant cannot widen an Action or a Proposal of the same
/// profile, because no permissive policy on their targets serves two kinds of
/// role, and none on any Record type serves every role.
#[test]
fn area_boundaries_of_each_write_path_serve_their_own_policy_role() {
    let registry = compile_yaml(AREA_ACCESS);
    let mut owner_policies = Vec::new();
    for table in &registry.ddl().tables {
        for policy in table.policies.iter().filter(|policy| policy.permissive) {
            match &policy.applies_to {
                // A profile's own probe reads the membership source under each
                // role that calls the probe.
                DdlPolicyRole::PolicyRoles(_) if table.entity_id == "assignment" => {}
                DdlPolicyRole::PolicyRoles(keys) => {
                    let kinds: BTreeSet<_> = keys.iter().map(|key| key.kind).collect();
                    assert_eq!(kinds.len(), 1, "{} serves one kind of role", policy.name);
                }
                DdlPolicyRole::Owner => owner_policies.push(policy.name.as_str()),
                other => panic!("{} on {} serves {other:?}", policy.name, table.entity_id),
            }
        }
    }
    assert!(
        !owner_policies.is_empty(),
        "the move count reads as its owner"
    );
    for name in owner_policies {
        assert!(
            !registry
                .ddl()
                .statements
                .iter()
                .any(|statement| statement.sql.contains(name)),
            "{name} is not installed for every role"
        );
    }

    let case = registry
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "case")
        .unwrap();
    let update_expressions = |key: PolicyRoleKey| -> Vec<&str> {
        case.policies
            .iter()
            .filter(|policy| policy.command == PolicyCommand::Update)
            .filter(|policy| {
                matches!(&policy.applies_to, DdlPolicyRole::PolicyRoles(keys) if keys.contains(&key))
            })
            .filter_map(|policy| policy.using_expression.as_deref())
            .collect()
    };
    let direct = update_expressions(PolicyRoleKey::record("worker"));
    assert!(!direct.is_empty());
    for expression in direct {
        assert!(!expression.contains("within_"), "{expression}");
    }
    for key in [
        PolicyRoleKey::action("worker"),
        PolicyRoleKey::proposal("worker"),
    ] {
        let governed = update_expressions(key.clone());
        assert!(!governed.is_empty(), "{key:?} updates a case");
        for expression in governed {
            assert!(
                expression.contains("registry_context.\"within_target_"),
                "{key:?}: {expression}"
            );
        }
    }
}

/// The runtime login reads no closure row, so it counts a moved subtree through
/// a function of the closure's owner, which answers only for a node the
/// transaction moved.
#[test]
fn a_moved_subtree_is_counted_by_the_closure_owner() {
    let registry = compile_yaml(AREA_ACCESS);
    let name = registry_breg::hierarchy::moved_nodes_function_name("unit");
    let functions: Vec<_> = registry
        .ddl()
        .functions
        .iter()
        .filter(|function| function.name == name)
        .collect();
    let [function] = functions.as_slice() else {
        panic!("one function counts the moved nodes: {functions:?}");
    };
    assert!(function.runtime_execute);
    assert_eq!(function.arguments, "uuid");

    let created: Vec<_> = registry
        .ddl()
        .statements
        .iter()
        .filter(|statement| {
            statement.kind == DdlStatementKind::Function && statement.sql.contains(&name)
        })
        .collect();
    assert_eq!(created.len(), 1);
    let sql = &created[0].sql;
    assert!(
        sql.contains("SECURITY DEFINER SET search_path = pg_catalog"),
        "{sql}"
    );
    let guard = sql
        .find("requires a moved node from this transaction")
        .expect("the function refuses a node this transaction did not move");
    let read = sql
        .find(&registry_breg::hierarchy::closure_table_name("unit"))
        .expect("the function reads the closure");
    assert!(guard < read, "{sql}");
}

/// The catalog a successor computes for its predecessor holds the grants of the
/// predecessor's own list filters. A `within` filter that only the successor
/// has reads the closure table, which the predecessor never granted.
#[test]
fn a_predecessor_catalog_leaves_out_the_grants_of_a_successor_only_filter() {
    let readable = "          readableFields: [title, unit]\n          writableFields: [title, unit]\n  reader:";
    assert_eq!(AREA_ACCESS.matches(readable).count(), 1);
    let filtered = readable.replace(
        "          writableFields",
        "          filterableFields: [unit]\n          writableFields",
    );
    let predecessor = compile_yaml(AREA_ACCESS);
    let successor = compile_yaml(&AREA_ACCESS.replace(readable, &filtered));
    let own = ExpectedManagedCatalog::compiled(&predecessor);
    assert_ne!(ExpectedManagedCatalog::compiled(&successor), own);
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("fixture", &predecessor);
    assert_eq!(
        ExpectedManagedCatalog::compiled(&successor.with_migration_baseline_schema(&baseline)),
        own
    );
}

/// A policy that serves several Proposal steps holds the boundary of each of
/// them. Two steps whose boundaries differ in the listed fields, or in how
/// they match the same membership, therefore keep separate policies.
#[test]
fn each_proposal_step_keeps_the_boundary_its_own_grant_declares() {
    const START: &str = "operations: [start]
          targets:
            - recordType: case
              rowBoundaries:
                - { within: unit, fields: [unit], membership: assignment }";
    assert_eq!(AREA_ACCESS.matches(START).count(), 1);
    let two_fields = AREA_ACCESS.replace(
        "- { id: unit, type: reference, target: unit, required: true, classification: internal }
actions:",
        "- { id: unit, type: reference, target: unit, required: true, classification: internal }
      - { id: origin, type: reference, target: unit, required: false, classification: internal }
actions:",
    );
    assert_ne!(two_fields, AREA_ACCESS);

    for (name, project, start, start_reads, start_misses) in [
        (
            "one more field",
            two_fields.as_str(),
            "{ within: unit, fields: [unit, origin], membership: assignment }",
            vec!["within_target_", "f_case_origin_"],
            vec![],
        ),
        (
            "exact membership",
            AREA_ACCESS,
            "{ field: unit, membership: assignment }",
            vec!["membership_target_"],
            vec!["within_target_"],
        ),
    ] {
        let widened = START.replace(
            "{ within: unit, fields: [unit], membership: assignment }",
            start,
        );
        let registry = compile_yaml(&project.replace(START, &widened));
        let case = registry
            .ddl()
            .tables
            .iter()
            .find(|table| table.entity_id == "case")
            .unwrap();
        let proposal = PolicyRoleKey::proposal("worker");
        let (mut start_policies, mut other_policies) = (0, 0);
        for policy in case.policies.iter().filter(|policy| {
            matches!(&policy.applies_to, DdlPolicyRole::PolicyRoles(keys) if keys.contains(&proposal))
        }) {
            for expression in [&policy.using_expression, &policy.check_expression]
                .into_iter()
                .flatten()
                .filter(|expression| expression.as_str() != "false")
            {
                if expression.contains("'start'") {
                    start_policies += 1;
                    for part in &start_reads {
                        assert!(expression.contains(part), "{name} {}: {expression}", policy.name);
                    }
                    for part in &start_misses {
                        assert!(!expression.contains(part), "{name} {}: {expression}", policy.name);
                    }
                    for step in ["'submit'", "'apply'"] {
                        assert!(!expression.contains(step), "{name} {}: {expression}", policy.name);
                    }
                } else {
                    other_policies += 1;
                    assert!(
                        expression.contains("within_target_"),
                        "{name} {}: {expression}",
                        policy.name
                    );
                    for part in ["f_case_origin_", "membership_target_"] {
                        assert!(!expression.contains(part), "{name} {}: {expression}", policy.name);
                    }
                }
            }
        }
        assert!(start_policies > 0, "{name}: Start reads its target");
        assert!(other_policies > 0, "{name}: the lifecycle reads its target");
    }
}

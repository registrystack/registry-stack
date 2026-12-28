// SPDX-License-Identifier: Apache-2.0

//! Pins the generated DDL and compiled revision of every authored fixture
//! that declares no consent record. Row-probe policies are one builder shared
//! by membership and consent boundaries, so a change to that builder must not
//! move the SQL or revision of a project that declares no consent. A
//! deliberate DDL or artifact change updates these digests in the same commit
//! that explains it.
//!
//! The cursor envelope bound in generated OpenAPI is part of the compiled
//! artifact revision. Increasing that bound preserves the SQL and action
//! fingerprints but deliberately moves the fixture revisions pinned below.
//!
//! BReg's record-type contract respelling changes serialized effect targets and
//! commit guards in `immediate_actions::definition_revision`. The resulting
//! Action revision is embedded in generated SQL contractFingerprint checks, so
//! the three Action fixtures deliberately receive new SQL digests as well as
//! Action pins. The membership-only fixture retains its exact SQL digest.
//! Updated BReg metadata/schema/event artifacts also move every fixture's
//! compiled artifact revision. These remain exact pins, not drift exemptions.
//! Removing the retired planner Problem and the attachment uploader member
//! from OpenAPI moves artifact revisions without changing SQL or Action pins.
//! The portable Action contract and its schema are now packaged alongside the
//! compiled inventory. Their addition changes the three Action fixture artifact
//! revisions while preserving their SQL and Action definition fingerprints.
//! The membershipRecordType spelling, optional exact Review policy selection in
//! the Action contract schema, and normalized Python SDK EOF also change artifact
//! revisions while preserving the exact SQL and Action fingerprints below.
//! Proposal and ingestion run paging, the closed application status recovery
//! vocabulary, and the per-version submission read with its
//! `proposal.submission_expired` Problem likewise move artifact revisions only.
//! The terminal `rejected` Proposal state, the derived `turn` and its list
//! filter, the served `decision`, and the `rejected` and `review-returned`
//! events likewise move artifact revisions only.
//! Declared row-local constraint locations in the Problem schema likewise move
//! artifact revisions only; the SQL and Action fingerprints remain unchanged.
//! The statistical release refusal code `negative-value` in the Problem schema
//! likewise moves artifact revisions only.
//! The explicit cross-major PostgreSQL text collation, grouped immediate-action
//! policies, and policy definition markers deliberately move every fixture's
//! SQL digest and compiled artifact revision. Action contract fingerprints stay
//! unchanged because their authored contracts did not change.
//! The specific `proposal.review_result_mismatch` Problem likewise changes
//! artifact revisions without changing SQL or Action fingerprints.
//! Immediate Action availability routes and schemas, and the `action.guard_failed`
//! Problem, likewise move artifact revisions only.
//! Publishing the field-encryption outage Problem on immediate Action invoke and
//! availability operations likewise moves Action fixture artifact revisions only.
//! Retaining native datasets and project access-profile display in the effective
//! model also moves artifact revisions. SQL and Action fingerprints stay fixed.
//! Active-reference lifecycle columns, keys, and foreign keys deliberately move
//! these fixtures' SQL digests and artifact revisions. Their authored Action
//! contracts and definition fingerprints remain unchanged.
//! Validating active references with owner visibility of both the source and
//! target likewise changes SQL digests and artifact revisions only.
//! Proposal draft schemas, pending manual queue filtering, guard reason
//! extensions, and the idempotency key-reuse Problem are compiled artifacts.
//! Their contract bytes affect artifact revisions while leaving these fixtures'
//! SQL and unchanged Action definition fingerprints intact.
//! Optional empty preconditions in unconditioned immediate Action schemas are
//! also part of the artifact revision, without changing SQL or Action identity.
//! The complete `atField` and `notAfterField` pair for invalid timer windows is
//! likewise part of the generated Problem schema. It moves every fixture's
//! artifact revision while preserving the SQL and Action fingerprints below.
//! Event-record and display-grouping metadata, package-recovery vocabulary,
//! Registry Record response spellings, batch response shapes, the bounded-write
//! Problem, and generated SDK contract alignment likewise move artifact
//! revisions only. SQL and Action fingerprints stay fixed.
//! Declared Manifest projection authorities and the public service's competent
//! authority likewise move the revisions of the fixtures that project a
//! Manifest. SQL and Action fingerprints stay fixed.
//! Writing `accessProfiles` as a map keyed by id changes the authored module
//! bytes, so it moves the revisions of the fixtures that lock a module. SQL and
//! Action fingerprints stay fixed.
//! The `query.filter_required` and `request.access_reason_required` Problems
//! in the generated Problem schema likewise move artifact revisions only. The
//! `query.filter_required` example appears only on a list operation where an
//! admitted profile requires a filter. A registry with no disclosure
//! condition, required filter or access reason keeps its exact SQL and Action
//! fingerprints.
//! The record attachment Problems `attachment.too-large`,
//! `attachment.content-type`, `attachment.digest-mismatch` and
//! `attachment.slot-write-once` in the generated Problem schema likewise move
//! artifact revisions only. SQL and Action fingerprints stay fixed.
//! The Standard Webhooks review completion contract changes the OpenAPI
//! document and artifact revisions. The SQL and Action pins stay fixed.
//! Publishing `requiredFilters` on each OpenAPI query profile likewise moves
//! artifact revisions only. SQL and Action fingerprints stay fixed.
//! Aligning Registry Manifest's projected metadata with the shared envelope and
//! camelCase member names likewise moves the revisions of the fixtures that
//! project a Manifest. SQL and Action fingerprints stay fixed.
//! Proposal attachment, addition, status, refusal, and ask OpenAPI contracts
//! likewise move artifact revisions only. SQL and Action fingerprints stay
//! fixed.
//! The `WWW-Authenticate: Bearer` header documented on every bearer 401
//! changes the OpenAPI document and artifact revisions. The SQL and Action
//! pins stay fixed.
//! The unified `#3522` predicate language, `422 field.rule-failed`, and
//! `410 proposal.evaluation-contract-retired` move artifact revisions across
//! all fixtures. Only `facility-registry-actions` moves its SQL digest and
//! `register-facility` fingerprint because its commit guard now uses `when`.
//! Publishing field rules in the served schemas (`#3523`), the `rule` and
//! `constraint` members of the Problem schema, and the dry-run availability
//! answers likewise move artifact revisions only. SQL and Action fingerprints
//! stay fixed.
//!
//! Selection by fit, `profile.not-authorized`, and `access-profile.ambiguous`
//! in the generated OpenAPI document likewise move artifact revisions only.
//! SQL and Action pins stay fixed.
//! The `limit` and `cursor` list query parameters, and the development-only
//! `failedCheck` Problem member, likewise change only the generated OpenAPI
//! document and artifact revisions. SQL and Action pins stay fixed.
//! The generated project SDK passes `limit` to the native list calls, which
//! changes the packaged SDK and artifact revisions. SQL and Action pins stay
//! fixed.
//! The shared OpenAPI Problem schema adds `proposal.form-undeclared`,
//! `proposal.form-limit-reached`, and `proposal.message-limit-reached`.
//! Every fixture includes that schema in `generated/openapi.json`, so the
//! canonical artifact inventory produces a different revision for each fixture
//! even when it declares no Proposal Actions. DDL and Action definition
//! fingerprints are computed independently of OpenAPI.
//! Effective PATCH request schemas in OpenAPI move the compiled revisions of
//! Organization Membership Access, Facility, and Household Contact. Asset
//! Registration exposes no PATCH operation and retains its exact revision.
//! DDL and Action fingerprints stay fixed.
//! The portable Action contract schema gains Proposal submit guards and
//! declared subjects. The schema bytes move the three Action fixture artifact
//! revisions, while their DDL and Action fingerprints stay fixed.
//! Batch Record Get routes contribute to the OpenAPI bytes hashed into every
//! fixture revision. Proposal list projections contribute where that route is
//! exposed.
//! Acting-for enforcement adds `acting-for.not-held`,
//! `membership.validity-overlap`, `request.acting-for-invalid`, and
//! `request.acting-for-not-applicable` to the shared OpenAPI Problem schema and
//! optional `actingFor` to Proposal submissions, moving every fixture's
//! artifact revision while leaving non-membership DDL digests and Action
//! contract fingerprints unchanged. For `organization-membership-access`, the
//! membership probe function and RLS policy deliberately add the
//! `registry.acting_for` narrowing predicate and the `membership_parties_*`
//! function and policy for `GET /v1/acting-for/parties`, moving that fixture's
//! DDL digest and pre-index baseline digest as well. That route refuses only
//! delegated tokens, and its OpenAPI 403 description says so, which moves only
//! that fixture's artifact revision.
//! The party-scope refusal codes in the shared OpenAPI Problem schema affect
//! all four artifact revisions. The Registry-Acting-For response header also
//! affects the membership fixture. DDL and Action fingerprints stay fixed.
//! The party discovery description covers all non-delegated callers. Its
//! OpenAPI bytes change only the membership fixture's artifact revision.
//! The three Action fixtures project Manifest datasets without authored
//! policies. Omitting the default ODRL offers changes their DCAT bytes and
//! compiled revisions while preserving SQL and Action fingerprints.
//! Projecting `requiredFilters` in the shared OpenAPI Problem schema as
//! `{fields, minimumLength?}` objects and binding `requiredFilters` to
//! `400 query.filter-required` changes `generated/openapi.json` for all four
//! fixtures and moves their compiled artifact revisions. DDL digests,
//! membership inventory bytes, policies, and Action definition fingerprints
//! stay fixed.
//! Public health and readiness probe routes with `runtime.not-ready`,
//! OpenAPI/metadata/record-schema discovery routes, unconditional GIS metadata
//! routes, and explicitly open partial `Problem` `allOf` branches change
//! `generated/openapi.json` for all four fixtures, while narrowed immediate
//! Action problem schemas and gated Action problem examples/headers also change
//! `generated/openapi.json` for the three Action fixtures. Together they move
//! all four compiled artifact revisions while DDL digests, membership inventory
//! bytes, policies, and Action definition fingerprints stay fixed.
//! `BRegActingForPartiesPageV1` includes the required top-level `register`
//! string naming the accepted register audience. That OpenAPI schema change
//! moves only the membership fixture's compiled artifact revision while DDL
//! digests, membership inventory bytes, policies, and Action definition
//! fingerprints stay fixed.
//! Stated actors and mandate checks add `call-context.invalid`,
//! `call-context.required`, `request.acting-for-statement-not-accepted`, and
//! `request.acting-for-statement-required` to the shared OpenAPI Problem schema,
//! reword the `request.acting-for-invalid` example detail to cover
//! `Registry-Acting-For-Actor`, publish `POST /v1/mandate-checks` in every
//! document, and describe the `register` member of
//! `BRegActingForPartiesPageV1`. Those `generated/openapi.json` bytes move all
//! four compiled artifact revisions. No fixture grants `mandateChecks` or
//! `actingFor`, so DDL digests, membership inventory bytes, policies, and Action
//! definition fingerprints stay fixed.
//! A compiler-owned index on the row-boundary fields of each profile that
//! lists, followed by the record id, adds index statements to the three Action
//! fixtures, whose listing profiles declare claim row boundaries. It moves their SQL digests and
//! artifact revisions only: with those statements removed, each DDL digest is
//! the earlier pin. The membership fixture declares membership entries only and
//! keeps its exact SQL, and Action definition fingerprints stay fixed.
//! The statistical release refusal codes `code-removed-from-list`,
//! `period-served-by-earlier-series`, and `code-outside-period-list`, the
//! `statistics.table-not-published` problem code, and the v2 `RegistryMetadata`
//! statistical dataset schema in the shared OpenAPI document likewise move
//! artifact revisions only; DDL digests, membership inventory bytes, policies,
//! and Action definition fingerprints stay fixed.
//! Statistical code labels in the dataset metadata schema likewise change only
//! the generated OpenAPI document and artifact revisions. SQL and Action pins
//! stay fixed.
//! The `proposal.start-authority-refused` Problem in the shared OpenAPI Problem
//! schema likewise moves all four compiled artifact revisions. An Action
//! input's `pattern` joins the Action definition fingerprint only when it is
//! declared, and no fixture here declares one, so DDL digests and Action
//! definition fingerprints stay fixed.
//! Receipt lookup on immediate Actions changes the OpenAPI request shape
//! for the three Action fixtures. Only their compiled revisions move.
//! The `mutation.proposal-required` code and its `actions` member in the shared
//! OpenAPI Problem schema likewise move all four compiled artifact revisions
//! only.
//! The `hierarchy.cycle`, `hierarchy.move-too-large`, and `hierarchy.too-deep`
//! codes in the same schema likewise move all four compiled artifact revisions
//! only.
//! Role-scoped PostgreSQL row policies remove role-dependent `CREATE POLICY`
//! statements from the role-independent `statements` list, record
//! `appliesTo.policy_roles` in `tables[].policies[]`, and wrap row-boundary
//! context checks in InitPlan subqueries. Those changes move every fixture's
//! DDL digest, artifact revision, and the membership pre-index script digest
//! while preserving every Action definition fingerprint and membership access
//! inventory byte.
//! `continuesFrom` on an Action and the unread database as a reason for `503`
//! in `GET /v1/registry` change `generated/openapi.json` for all four fixtures.
//! Only their compiled revisions move.
//! `400 idempotency.key-invalid`, the `Idempotency-Key` parameter, and the inline
//! Action availability on the operations that serve it change
//! `generated/openapi.json` likewise. Only the compiled revisions move.
//! Receipt observation, the `action.receipt-absent` Problem and the new
//! filing, approval and owner binding schemas change the OpenAPI bytes of
//! all four fixtures. DDL and Action definition fingerprints stay fixed.
//! The answer limit and the UUID spelling of batch Get, and the UUID spelling
//! of the Proposal List `id` filter, are now described in
//! `generated/openapi.json`. Only the compiled revisions move.

use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::CompiledRegistry;
use sha2::{Digest, Sha256};

struct Fixture {
    name: &'static str,
    project: &'static [u8],
    module: Option<&'static [u8]>,
    ddl_sha256: &'static str,
    revision: &'static str,
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        name: "organization-membership-access",
        project: include_bytes!(
            "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ),
        module: None,
        ddl_sha256: include_str!("golden/membership-ddl.sha256"),
        revision: include_str!("golden/membership-revision.txt"),
    },
    Fixture {
        name: "asset-registration-actions",
        project: include_bytes!(
            "../../../products/breg/fixtures/asset-registration-actions/registry.yaml"
        ),
        module: Some(include_bytes!(
            "../../../products/breg/fixtures/asset-registration-actions/modules/asset-registration-actions-core/module.yaml"
        )),
        ddl_sha256: "27e14fd494f04f3be67087657d73ffce484e198f8ad326947e6e62a3373dff7a",
        revision: "sha256:b713b0dcd38c028b9e295d5eb6750af13e4e4b80aa9331b8e870c94996960e65",
    },
    Fixture {
        name: "facility-registry-actions",
        project: include_bytes!(
            "../../../products/breg/fixtures/facility-registry-actions/registry.yaml"
        ),
        module: Some(include_bytes!(
            "../../../products/breg/fixtures/facility-registry-actions/modules/facility-registry-actions-core/module.yaml"
        )),
        ddl_sha256: "5b0b804d39c17b6812179ff177ddba5b31bcfecfbcabb49deb983e334e6306cd",
        revision: "sha256:2b7b19a0c6f03860dd749bf5d789340d3da3875b454d081850d0fa3d94750d0b",
    },
    Fixture {
        name: "household-contact-actions",
        project: include_bytes!(
            "../../../products/breg/fixtures/household-contact-actions/registry.yaml"
        ),
        module: Some(include_bytes!(
            "../../../products/breg/fixtures/household-contact-actions/modules/household-contact-actions-core/module.yaml"
        )),
        ddl_sha256: "86c5f334c1235a8ec4223e5e892a3f075f324975374e9ae171db5ede37fa74d7",
        revision: "sha256:06c9398b91d9409af13df6649d419239f5203e30bd71be56ac21a6e4d75a0bcb",
    },
];

fn compile(fixture: &Fixture) -> CompiledRegistry {
    let project = parse_project_yaml(fixture.project).expect("fixture project parses");
    let modules = fixture
        .module
        .map(|module| vec![parse_module_yaml(module).expect("fixture module parses")])
        .unwrap_or_default();
    compile_project(&project, &modules, CompileProfile::Authoring).expect("fixture compiles")
}

fn ddl_sha256(registry: &CompiledRegistry) -> String {
    let bytes = serde_json::to_vec(registry.ddl()).expect("DDL inventory serializes");
    sha256(&bytes)
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn fixtures_without_consent_keep_their_exact_ddl_and_revision() {
    let mut drift = Vec::new();
    for fixture in FIXTURES {
        let registry = compile(fixture);
        let ddl = ddl_sha256(&registry);
        if ddl != fixture.ddl_sha256.trim_end()
            || registry.revision() != fixture.revision.trim_end()
        {
            drift.push(format!(
                "{}: ddl_sha256 {ddl}, revision {}",
                fixture.name,
                registry.revision()
            ));
        }
    }
    assert!(drift.is_empty(), "{}", drift.join("\n"));
}

/// Idempotent retries match a stored request against its action's contract
/// fingerprint. These values are regression pins over the committed fixture
/// projects: a change that moves one orphans the retries stored under the
/// earlier value, so it is deliberate and updates the pin in the same commit
/// that explains it.
#[test]
fn fixtures_keep_their_action_contract_fingerprints() {
    let mut fingerprints = Vec::new();
    for fixture in FIXTURES {
        for action in &compile(fixture).actions().actions {
            fingerprints.push(format!(
                "{}/{}: {}",
                fixture.name, action.id, action.definition_revision
            ));
        }
    }
    assert_eq!(fingerprints, ACTION_FINGERPRINTS);
}

const ACTION_FINGERPRINTS: &[&str] = &[
    "asset-registration-actions/register-asset-with-inspection: sha256:5a9937ab9d8654a366e89e31a098b93312bbacddbe74a2dbff09915aedbc5fcb",
    "facility-registry-actions/register-facility: sha256:802753a93d3fdc4b7d8ce04931996d5d42a5c678523787df831af0b2961e6d3a",
    "facility-registry-actions/transfer-facility: sha256:5f346eabb7d4a8f9bf959432ae47de3aaecaa07962d6fec954452848a31e84d4",
    "household-contact-actions/register-household-contact: sha256:cb90f8518169dafc15d6d66ca467e9f1093b5d04afe68c970d91b966e7f7c905",
];

/// Every open Proposal stores the `definition_revision` of its Action, and an
/// activation whose candidate revision differs blocks that Proposal. A release
/// must therefore leave the revision of an unchanged Proposal Action exactly
/// where the previous release put it. These values are the ones the released
/// v0.60.0 `bregctl explain actions` reports for the same sources. Change one
/// only together with the example source it pins, never for a compiler change
/// alone.
#[test]
fn examples_keep_their_proposal_action_revisions() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/examples");
    let mut revisions = Vec::new();
    for example in [
        "facility",
        "household-head",
        "minimal",
        "required-attachment",
        "reviewed-change",
    ] {
        let directory = root.join(example);
        let project = parse_project_yaml(
            &std::fs::read(directory.join("registry.yaml")).expect("example project reads"),
        )
        .expect("example project parses");
        let assets = project
            .functions
            .iter()
            .map(|function| registry_breg::contract::ModuleAssetSource {
                module: None,
                path: function.source.clone(),
                bytes: std::fs::read(directory.join(&function.source))
                    .expect("example function reads"),
            })
            .collect::<Vec<_>>();
        let registry =
            compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
                .expect("example compiles");
        for action in &registry.actions().actions {
            if action.execution.is_proposal() {
                revisions.push(format!(
                    "{example}/{}: {}",
                    action.id, action.definition_revision
                ));
            }
        }
    }
    assert_eq!(revisions, PROPOSAL_ACTION_REVISIONS);
}

const PROPOSAL_ACTION_REVISIONS: &[&str] = &[
    "facility/correct-address: sha256:e116144f0d8b680c97dc9ad6d3aa78b5e2f686f5de1bf68e09386b8a05c6716e",
    "facility/deactivate-facility: sha256:12c710b28677c9efb1494822fd3c23c226ebb3bc81a0e40788e38a23f7f5834f",
    "household-head/propose-application: sha256:d1aea1fe1187354adc8c2c08179fc8f83d4b7cdfdf5fb2a3b3616a73bca21145",
    "minimal/register-contact: sha256:2a81cd7c0637d4bfd3043ca4643134bde20a92d9e14ba15cd966a8e00d3e40da",
    "required-attachment/correct-name: sha256:582d1b2d623f25e5fa340d1b9a0701f7713c72276ecd7b08ce52a2a284b587fe",
    "reviewed-change/correct-name: sha256:8c20c8db0e414153871ec1777a73e78fcb0fc081b75a7f4cbbd7386b2dd900e4",
];

#[test]
fn membership_fixture_compiles_to_the_recorded_ddl_and_access_inventory() {
    let fixture = FIXTURES
        .iter()
        .find(|fixture| fixture.name == "organization-membership-access")
        .expect("membership fixture is listed");
    let registry = compile(fixture);
    let ddl = serde_json::to_string_pretty(registry.ddl()).expect("DDL serializes") + "\n";
    let access = serde_json::to_string_pretty(registry.access())
        .expect("access inventory serializes")
        + "\n";
    if std::env::var("REGISTRY_BREG_WRITE_DDL_GOLDEN").as_deref() == Ok("1") {
        let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
        for (name, contents) in [
            ("membership-ddl.json", ddl),
            (
                "membership-ddl.sha256",
                format!("{}\n", ddl_sha256(&registry)),
            ),
            (
                "membership-revision.txt",
                format!("{}\n", registry.revision()),
            ),
        ] {
            std::fs::write(golden.join(name), contents).expect("membership golden writes");
        }
    } else {
        assert_eq!(ddl, include_str!("golden/membership-ddl.json"));
    }
    assert_eq!(access, include_str!("golden/membership-access.json"));
}

#[test]
fn a_record_type_without_membership_compiles_to_the_same_bytes() {
    let fixture = &FIXTURES[1];
    let registry = compile(fixture);
    assert_eq!(registry.revision(), fixture.revision);
    for entity in registry.entities().values() {
        assert!(serde_json::to_value(entity)
            .unwrap()
            .get("membership")
            .is_none());
    }
}

#[test]
fn targets_without_membership_entries_generate_the_same_policies() {
    for fixture in &FIXTURES[1..] {
        let registry = compile(fixture);
        assert_eq!(registry.revision(), fixture.revision);
        assert_eq!(ddl_sha256(&registry), fixture.ddl_sha256);
        let actions = serde_json::to_value(registry.actions()).unwrap();
        assert!(!actions.to_string().contains("membershipBoundaries"));
    }
}

const MEMBERSHIP_INDEX_ID: &str = "entity.membership.membership.key-index";

#[test]
fn a_membership_record_type_generates_its_unique_live_appointment_index() {
    let registry = compile(&FIXTURES[0]);
    let index = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == MEMBERSHIP_INDEX_ID)
        .unwrap();
    assert_eq!(index.sql, concat!(
        "CREATE UNIQUE INDEX \"breg_membership_key_b9ee6c3037\" ON registry_data.\"breg_e_membership_a36e7273b8ef4eb1\" ",
        "(\"breg_f_membership_organization_bfa076d486640343\", \"breg_f_membership_principal_dbfb37e169be4783\") ",
        "WHERE \"breg_f_membership_active_6e662651da1918d2\" IS TRUE AND record_lifecycle = 'active'"
    ));
    assert!(registry
        .ddl()
        .statements
        .iter()
        .any(|statement| statement.id == "entity.membership.index.reference:organization"));
}

#[test]
fn a_record_type_without_membership_generates_no_membership_index() {
    for fixture in &FIXTURES[1..] {
        let registry = compile(fixture);
        assert!(registry
            .ddl()
            .statements
            .iter()
            .all(|statement| !statement.id.ends_with(".membership.key-index")));
    }
}

#[cfg(feature = "runtime")]
#[test]
fn an_unchanged_membership_declaration_acquires_its_index_over_a_pre_index_baseline() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, compiled_registry_change_set_from_baseline,
        CompiledRegistryMigrationBaseline,
    };
    let registry = compile(&FIXTURES[0]);
    let mut baseline = CompiledRegistryMigrationBaseline::from_compiled("prior", &registry);
    let mut old_ddl = registry.ddl().clone();
    old_ddl
        .statements
        .retain(|statement| statement.id != MEMBERSHIP_INDEX_ID);
    let old_digest = format!("sha256:{}", sha256(old_ddl.script().as_bytes()));
    assert_eq!(
        old_digest,
        "sha256:5837d14fa5045f740d58adb8945d6b084857b85cdd8349398941fe09f9be7cdc"
    );
    baseline.generated_ddl_sha256 = Some(old_digest);
    let changes = compiled_registry_change_set_from_baseline(&baseline, &registry, "prior");
    assert!(changes.changes.is_empty());
    let plan = change_set_to_applicable_migration_plan(&changes).unwrap();
    let statement = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == MEMBERSHIP_INDEX_ID)
        .unwrap();
    assert!(plan.statements.contains(statement));
    let probe = plan
        .statements
        .iter()
        .find(|statement| statement.id.starts_with("registry_context.membership_"))
        .unwrap();
    assert!(probe.sql.starts_with("CREATE OR REPLACE FUNCTION"));
}

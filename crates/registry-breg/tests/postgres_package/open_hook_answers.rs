// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::migration::{apply_verified_package_with_report, ActivationPlan, ApplyOutcome};
use registry_breg::open_work_report::OpenHookAnswers;
use registry_breg::package::{
    prepare_package_with_project_assets, VerifiedPackage, VerifiedPredecessorPackage,
};
use registry_breg::unattended::unattended_reasons;

const CHECKED: &str = "events.neutral-record.checked.webhook";
const REFUSED_ANSWERS: &str = "breg.unattended.open-hook-answers-refused";

const PENDING: &str = "state = 'pending', attempt = 0,
     next_attempt_at = transaction_timestamp(), attempt_started_at = NULL,
     lease_expires_at = NULL, lease_token = NULL";
const LEASED: &str = "state = 'leased', attempt = 1, next_attempt_at = NULL,
     attempt_started_at = transaction_timestamp(),
     lease_expires_at = transaction_timestamp() + interval '1 hour',
     lease_token = gen_random_uuid()";
const DELIVERED: &str = "state = 'delivered', attempt = 1, next_attempt_at = NULL,
     attempt_started_at = NULL, lease_expires_at = NULL, lease_token = NULL,
     delivered_at = transaction_timestamp()";
const DEAD_LETTERED: &str = "state = 'dead-lettered', attempt = 1, next_attempt_at = NULL,
     attempt_started_at = NULL, lease_expires_at = NULL, lease_token = NULL,
     dead_lettered_at = transaction_timestamp()";

/// Three hooks on the same change. The first asks a service that can answer
/// with a change, the second only tells one, and the third runs a program of
/// the package.
fn project(fields: Value) -> Value {
    let hook = |id: &str, principal: Option<&str>, handler: Value| {
        let mut hook = json!({
            "phase": "after", "id": id, "trigger": "created",
            "projection": ["code"], "handler": handler
        });
        if let Some(principal) = principal {
            hook["principal"] = json!(principal);
        }
        hook
    };
    let url = json!({"type": "url", "destinationId": "neutral-events"});
    let profile = |scopes: Value, operations: Value| {
        json!({
            "principalClaim": "principal", "requiredScopes": scopes,
            "permissions": {"records": [{
                "recordType": "neutral-record", "operations": operations,
                "readableFields": ["code"], "rowBoundaries": "unrestricted"
            }]}
        })
    };
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "neutral-registry", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://authoring.example.test"
        },
        "package": {"sourceRevision": SOURCE_REVISION},
        "datasets": {"neutral-registry": {}},
        "recordTypes": {"neutral-record": {
            "primaryDataset": "neutral-registry", "route": "neutral-records",
            "mutationMode": "create-only", "classification": "internal",
            "fields": fields,
            "hooks": [
                hook("checked", Some("checker"), url.clone()),
                hook("told", None, url),
                hook("derived", Some("checker"), json!({
                    "type": "rhai", "script": "hooks/derive.rhai",
                    "abi": "registry.hook-handler/v1"
                })),
            ]
        }},
        "accessProfiles": {
            "reader": profile(json!(["records:read"]), json!(["get", "list"])),
            "checker": profile(json!("unrestricted"), json!(["get"])),
        }
    })
}

async fn publish(
    database: &TestDatabase,
    project: &Value,
    active: Option<&VerifiedPredecessorPackage>,
) -> (TempRoot, VerifiedPackage) {
    let root = TempRoot::create();
    let request = PackageBuildRequest {
        from_package_digest: active.map(|active| active.package_digest().to_owned()),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: fingerprint(1),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: serde_json::to_vec(project).expect("the project encodes"),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: match active {
            None => PackageMigrationPlanInput::InitialCompiledDdl,
            Some(active) => PackageMigrationPlanInput::SuccessorFromBaseline {
                prior_baseline: Box::new(active.migration_baseline().clone()),
            },
        },
    };
    let script = PackageSourceFile {
        path: "hooks/derive.rhai".to_owned(),
        bytes: b"fn handle(ctx) { () }".to_vec(),
    };
    let prepared =
        prepare_package_with_project_assets(request, vec![script]).expect("the package prepares");
    let measured = measure_fresh_compiled_schema(database, prepared.registry()).await;
    prepared
        .publish_to_directory(root.path())
        .expect("the package publishes");
    rewrite_unsigned(root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&measured);
    });
    let package = load_package(root.path(), &local_context()).expect("the package loads");
    (root, package)
}

/// The register, its active package and a successor with one more optional
/// field, which applies with no person present.
struct Register {
    database: TestDatabase,
    initial: VerifiedPackage,
    predecessor: VerifiedPredecessorPackage,
    active: ExpectedRegistryIdentity,
    successor: VerifiedPackage,
    destinations: EventDestinationCompatibilityInventory,
}

impl Register {
    async fn activated() -> Self {
        let database = TestDatabase::create(1).await;
        let code = json!({"id": "code", "type": "string", "maximumLength": 8, "classification": "internal"});
        let note = json!({"id": "note", "type": "string", "maximumLength": 16, "classification": "internal"});
        let (root, initial) = publish(&database, &project(json!([code])), None).await;
        let predecessor = load_predecessor_package(root.path(), &local_context())
            .expect("it loads as a predecessor");
        // The schema of a package is measured in a database without one.
        let (_root, successor) =
            publish(&database, &project(json!([code, note])), Some(&predecessor)).await;
        let active = apply_package(
            &database,
            &initial,
            ApplyPrecondition::InitialActivation,
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .await
        .expect("the initial package activates");
        let destinations = EventDestinationCompatibilityFixture::create()
            .inventory(successor.registry(), "/events/v1");
        Self {
            database,
            initial,
            predecessor,
            active,
            successor,
            destinations,
        }
    }

    fn request<'a>(
        &'a self,
        build: impl FnOnce(
            ApplyPrecondition<'a>,
            ApplyRoles<'a>,
            ApplyTimeouts,
        ) -> ApplyVerifiedPackageRequest<'a>,
    ) -> ApplyVerifiedPackageRequest<'a> {
        build(
            ApplyPrecondition::Successor {
                current: &self.active,
            },
            ApplyRoles::new(&self.database.migration_role, &self.database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(30))
                .expect("test apply timeouts are bounded"),
        )
        .with_event_destination_compatibility_inventory(&self.destinations)
        .with_verified_predecessor(&self.predecessor)
    }

    async fn plan(&self) -> ActivationPlan {
        plan_verified_package(self.request(|precondition, roles, timeouts| {
            ApplyVerifiedPackageRequest::plan(
                &self.database.migration_config,
                &self.successor,
                ActivationDeployment::new("local", INSTANCE, DATABASE),
                precondition,
                roles,
                timeouts,
            )
        }))
        .await
        .expect("the successor plans")
    }

    async fn apply(&self, expected: &ActivationPlan) -> Result<ApplyOutcome, MigrationError> {
        apply_verified_package_with_report(
            self.request(|precondition, roles, timeouts| {
                ApplyVerifiedPackageRequest::new(
                    &self.database.migration_config,
                    &self.successor,
                    ActivationDeployment::new("local", INSTANCE, DATABASE),
                    precondition,
                    roles,
                    timeouts,
                    self.database.activation_audit(),
                )
            })
            .with_expected_plan(expected),
        )
        .await
    }

    /// The codes and the messages of the reasons for a person.
    fn reasons(&self, plan: &ActivationPlan) -> Vec<(&'static str, String)> {
        unattended_reasons(plan, &self.successor, Some(&self.predecessor))
            .into_iter()
            .map(|reason| (reason.code, reason.message))
            .collect()
    }

    /// An event for the compiled delivery of `hook`, as a change under
    /// `activation` captures it.
    async fn capture(&self, hook: &str, activation: &str, state: &str) -> Uuid {
        let event = Uuid::new_v4();
        let delivery = self
            .initial
            .registry()
            .event_deliveries()
            .deliveries
            .iter()
            .find(|delivery| delivery.event_id == hook)
            .expect("the package compiles the hook");
        let (kind, digest, timeout, attempts) = match &delivery.handler {
            Some(handler) => (
                "rhai",
                handler.digest.as_str(),
                i64::from(delivery.attempt_timeout_ms),
                i16::from(delivery.maximum_attempts),
            ),
            None => (
                "url",
                self.destinations
                    .binding_digest("neutral-events")
                    .expect("the destination is activated"),
                4000,
                4,
            ),
        };
        let retry_delays = delivery
            .retry_delays_ms
            .iter()
            .copied()
            .map(i64::from)
            .collect::<Vec<_>>();
        let payload = br#"{"code":"old"}"#.as_slice();
        let admin = &self.database.admin;
        admin
            .execute(
                "INSERT INTO registry_internal.registry_outbox
                     (event_id, event_type, trigger, entity_id, record_reference,
                      record_revision, package_revision, schema_fingerprint, payload,
                      payload_expires_at)
                 VALUES ($1, $2, 'created', 'neutral-record', 'record-reference', 1,
                         $3, $4, $5, transaction_timestamp() + interval '7 days')",
                &[
                    &event,
                    &hook,
                    &activation,
                    &self.active.schema_fingerprint,
                    &payload,
                ],
            )
            .await
            .expect("the outbox row inserts");
        admin
            .execute(
                "INSERT INTO registry_internal.registry_webhook_deliveries
                     (event_id, compiled_delivery_id, handler_kind, logical_destination_id,
                      destination_binding_digest, package_revision, schema_fingerprint,
                      data_schema, classification_ceiling, authentication_profile,
                      delivery_mode, attempt_timeout_ms, initial_backoff_ms,
                      maximum_backoff_ms, exponential_backoff_multiplier, maximum_attempts,
                      retry_delays_ms, maximum_payload_bytes, payload_digest,
                      deployed_attempt_timeout_ms, deployed_maximum_attempts, dead_letter,
                      operator_replay)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'internal', 'hmac-sha256-v1',
                         'after-commit', $9, $10, $11, 2, $12, $13, 1024, $14, $15, $16,
                         'required', true)",
                &[
                    &event,
                    &delivery.id,
                    &kind,
                    &delivery.destination_id,
                    &digest,
                    &activation,
                    &self.active.schema_fingerprint,
                    &delivery.data_schema,
                    &i64::from(delivery.attempt_timeout_ms),
                    &i64::from(delivery.initial_backoff_ms),
                    &i64::from(delivery.maximum_backoff_ms),
                    &i16::from(delivery.maximum_attempts),
                    &retry_delays,
                    &Sha256::digest(payload).to_vec(),
                    &timeout,
                    &attempts,
                ],
            )
            .await
            .expect("the delivery inserts");
        admin
            .execute(
                "INSERT INTO registry_internal.registry_webhook_delivery_state
                     (event_id, compiled_delivery_id, generation, state, attempt, next_attempt_at)
                 VALUES ($1, $2, 1, 'pending', 0, transaction_timestamp())",
                &[&event, &delivery.id],
            )
            .await
            .expect("the delivery state inserts");
        self.turn(event, state).await;
        event
    }

    async fn turn(&self, event: Uuid, state: &str) {
        let turned = self
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_internal.registry_webhook_delivery_state
                        SET {state}, updated_at = transaction_timestamp()
                      WHERE event_id = $1"
                ),
                &[&event],
            )
            .await
            .expect("the delivery changes its state");
        assert_eq!(turned, 1);
    }

    /// An apply that expects `plan` starts no activation and writes nothing.
    async fn assert_refused(&self, plan: &ActivationPlan, change: &str) {
        let before = registry_state_snapshot(&self.database.admin).await;
        let audited = self.database.activation_audit_entries().len();
        assert_eq!(
            self.apply(plan).await.expect_err(change),
            MigrationError::PlanOutdated,
            "{change}"
        );
        assert_eq!(
            registry_state_snapshot(&self.database.admin).await,
            before,
            "{change}"
        );
        assert_eq!(self.database.activation_audit_entries().len(), audited);
    }
}

fn checked(unfinished: u64, dead_lettered: u64) -> Vec<OpenHookAnswers> {
    vec![OpenHookAnswers {
        compiled_delivery_id: CHECKED.to_owned(),
        unfinished,
        dead_lettered,
    }]
}

/// BReg refuses the answer to an event from before an activation. An event that
/// waits for such an answer needs a person, also when it arrives between the
/// plan and the apply. An event whose answer changes nothing or stays valid
/// does not, and neither does one that waiting does not end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_whose_answer_the_activation_refuses_needs_a_person() {
    let register = Register::activated().await;
    let active = register.active.activation_id.clone();
    let ordinary = register.plan().await;
    assert_eq!(ordinary.activation, PlannedActivation::Successor);
    assert_eq!(ordinary.open_hook_answers, []);
    assert_eq!(register.reasons(&ordinary), []);

    let earlier = Uuid::new_v4().to_string();
    for (hook, activation, state) in [
        ("told", &active, PENDING),
        ("told", &active, LEASED),
        ("derived", &active, PENDING),
        ("checked", &active, DELIVERED),
        // The activation before this one ended the time for its answer.
        ("checked", &earlier, PENDING),
    ] {
        register.capture(hook, activation, state).await;
        assert_eq!(register.plan().await, ordinary, "{hook}: {state}");
    }

    // A dead letter is named, and an unattended apply leaves it behind.
    register.capture("checked", &active, DEAD_LETTERED).await;
    let with_dead_letter = register.plan().await;
    assert_eq!(with_dead_letter.open_hook_answers, checked(0, 1));
    assert_eq!(register.reasons(&with_dead_letter), []);

    let first = register.capture("checked", &active, PENDING).await;
    register
        .assert_refused(&ordinary, "an event arrives after the plan")
        .await;
    register.turn(first, LEASED).await;
    register
        .assert_refused(&ordinary, "an event is sent after the plan")
        .await;
    let leased = register.plan().await;
    assert_eq!(leased.open_hook_answers, checked(1, 1));
    let second = register.capture("checked", &active, PENDING).await;
    let waiting = register.plan().await;
    assert_eq!(waiting.open_hook_answers, checked(2, 1));
    let reasons = register.reasons(&waiting);
    let [(REFUSED_ANSWERS, message)] = reasons.as_slice() else {
        panic!("{reasons:?}");
    };
    for part in ["2 event(s)", CHECKED, "1 dead letter(s)"] {
        assert!(message.contains(part), "{part}: {message}");
    }

    register.turn(first, DELIVERED).await;
    register.turn(second, DELIVERED).await;
    assert_eq!(register.plan().await, with_dead_letter);
    let ApplyOutcome::Activated(applied) = register
        .apply(&ordinary)
        .await
        .expect("no event waits for an answer")
    else {
        panic!("a successor is an activation");
    };
    assert_ne!(applied.identity.activation_id, active);
    register.database.cleanup().await;
}

/// A repair activates the same package under another activation, so it refuses
/// the same answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_of_the_active_package_names_the_answers_it_refuses() {
    let register = Register::activated().await;
    let table = &register.initial.registry().entities()["neutral-record"].physical_table;
    register
        .database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_data.{table} FROM {}",
            register.database.runtime_role.as_str()
        ))
        .await
        .expect("the administrator takes a grant away");
    register
        .capture("checked", &register.active.activation_id, PENDING)
        .await;
    let planned = plan_verified_package(
        ApplyVerifiedPackageRequest::plan(
            &register.database.migration_config,
            &register.initial,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            ApplyPrecondition::RoleChange {
                current: &register.active,
            },
            ApplyRoles::new(
                &register.database.migration_role,
                &register.database.runtime_role,
            ),
            ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(30))
                .expect("test apply timeouts are bounded"),
        )
        .with_event_destination_compatibility_inventory(&register.destinations),
    )
    .await
    .expect("the repair plans");
    assert_eq!(planned.activation, PlannedActivation::RoleChange);
    assert_eq!(planned.open_hook_answers, checked(1, 0));
    register.database.cleanup().await;
}

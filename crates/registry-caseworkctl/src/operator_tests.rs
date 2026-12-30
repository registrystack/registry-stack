//! Operator refusals retain exact recovery and never disclose credentials or change references.
use super::*;
use registry_casework::{ActivationError, ActivationRefusal, StoreError};

#[test]
fn activation_refusals_keep_each_code_and_audit_failures_distinguish_commit() {
    let error = anyhow::Error::new(ActivationError::Refused(vec![
        ActivationRefusal {
            code: "casework.activation.schema-newer".into(),
            path: "database".into(),
            message: "the schema is newer than this binary supports".into(),
        },
        ActivationRefusal {
            code: "casework.activation.retired-schema".into(),
            path: "database".into(),
            message: "preserve the retired database".into(),
        },
    ]));
    let (exit, diagnostics) = activation_failure(&error).unwrap();
    assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(diagnostics[0].code, "casework.activation.schema-newer");
    assert!(diagnostics[0].suggested_action.contains("supports"));
    let refusal = anyhow::Error::new(ActivationError::Store(StoreError::AuditUnavailable));
    let (exit, diagnostics) = activation_failure(&refusal).unwrap();
    assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
    assert_eq!(diagnostics[0].code, "casework.activation.audit-unavailable");
    assert!(diagnostics[0].message.contains("not applied"));
    let committed = anyhow::Error::new(ActivationError::AppliedUnaudited {
        activation_id: uuid::Uuid::new_v4(),
        package_digest: format!("sha256:{}", "a".repeat(64)),
    });
    let (exit, diagnostics) = activation_failure(&committed).unwrap();
    assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
    assert_eq!(diagnostics[0].code, "casework.activation.applied-unaudited");
    assert!(diagnostics[0]
        .suggested_action
        .contains("package is active"));
    assert!(diagnostics[0].suggested_action.contains("status"));
}

#[test]
fn unreadable_ledger_names_apply_without_echoing_database_schema() {
    for error in [
        anyhow::Error::new(StoreError::LedgerUnreadable {
            schema: "PRIVATE_SCHEMA_CANARY".into(),
        }),
        anyhow::Error::new(ActivationError::Store(StoreError::LedgerUnreadable {
            schema: "PRIVATE_SCHEMA_CANARY".into(),
        })),
    ] {
        let (exit, diagnostics) = activation_failure(&error).unwrap();
        assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(diagnostics[0].code, "casework.activation.ledger-unreadable");
        assert!(diagnostics[0]
            .suggested_action
            .contains("caseworkctl apply"));
        assert!(!serde_json::to_string(&diagnostics)
            .unwrap()
            .contains("PRIVATE_SCHEMA_CANARY"));
    }
}

#[cfg(all(feature = "postgres-test", unix))]
fn execute(url: &str, sql: &str) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
                .await
                .expect("connect disposable operator database");
            tokio::spawn(async move { connection.await.expect("operator database connection") });
            client.batch_execute(sql).await.expect("operator test SQL");
        });
}

/// A packaged standalone deployment in its own schema of the disposable
/// database.
#[cfg(all(feature = "postgres-test", unix))]
struct OperatorDeployment {
    base: String,
    schema: String,
    secret: String,
    scoped: String,
    project: PathBuf,
    config: PathBuf,
    _directory: tempfile::TempDir,
}

#[cfg(all(feature = "postgres-test", unix))]
impl Drop for OperatorDeployment {
    fn drop(&mut self) {
        execute(&self.base, &format!("DROP SCHEMA {} CASCADE", self.schema));
        std::env::remove_var(&self.secret);
    }
}

#[cfg(all(feature = "postgres-test", unix))]
impl OperatorDeployment {
    fn new() -> Self {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let base = std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
            .expect("disposable review database required");
        let schema = format!("operator_{}", uuid::Uuid::new_v4().simple());
        execute(&base, &format!("CREATE SCHEMA {schema}"));
        let separator = if base.contains('?') { '&' } else { '?' };
        let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
        let secret =
            format!("CASEWORKCTL_OPERATOR_{}", uuid::Uuid::new_v4().simple()).to_ascii_uppercase();
        std::env::set_var(&secret, &scoped);
        let directory = canonical_tempdir();
        let project = directory.path().join("standalone");
        let deployment = Self {
            base,
            schema,
            secret: secret.clone(),
            scoped,
            config: project.join("runtime.yaml"),
            project: project.clone(),
            _directory: directory,
        };
        project::init(&project, "standalone-decision").unwrap();
        project::package(
            &project,
            &project.join(project::LOCAL_PACKAGE_DIRECTORY),
            None,
        )
        .unwrap();
        let secrets = project.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let audit_key = secrets.join("casework-audit-key");
        std::fs::write(&audit_key, "0".repeat(64)).unwrap();
        std::fs::set_permissions(&audit_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(project.join("state"))
            .unwrap();
        let mut runtime = registry_platform_yaml::Reader::new("runtime.example.yaml")
            .scan(&std::fs::read(project.join("runtime.example.yaml")).unwrap())
            .unwrap()
            .expect("the maintained runtime fixture is not empty")
            .to_json_value();
        runtime["secretProviders"]["environment"] = json!({});
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["operator-test"]);
        runtime["database"] = json!({"runtimeUrlRef":format!("secret:env/{secret}"),"migrationUrlRef":format!("secret:env/{secret}"),"transport": "loopback-plaintext"});
        std::fs::write(
            &deployment.config,
            serde_norway::to_string(&runtime).unwrap(),
        )
        .unwrap();
        deployment
    }

    fn runtime(&self) -> Value {
        registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(&std::fs::read(&self.config).unwrap())
            .unwrap()
            .expect("the deployment has a runtime file")
            .to_json_value()
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.project.join("state/audit.caseworkctl.ndjson")).unwrap()
    }

    fn invoke(&self, command: &[&str], posture: &str, extra: &[&str]) -> (ExitCode, Value) {
        let mut args = vec![
            OsString::from("caseworkctl"),
            OsString::from("--format"),
            OsString::from("json"),
        ];
        args.extend(command.iter().map(OsString::from));
        args.extend([
            OsString::from("--runtime-config"),
            self.config.as_os_str().to_owned(),
            OsString::from("--posture"),
            OsString::from(posture),
        ]);
        args.extend(extra.iter().map(OsString::from));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = main_entry_with_posture_resolver(args, &mut stdout, &mut stderr, |flag| {
            registry_platform_config::declared_from(flag, None)
        });
        assert!(
            stderr.is_empty(),
            "JSON diagnostics must be part of the report on stdout"
        );
        let report: Value = serde_json::from_slice(&stdout).expect("typed JSON operator report");
        assert_eq!(report["kind"], "CaseworkReport");
        #[cfg(feature = "schema")]
        {
            let documents = crate::schema::report_documents().unwrap();
            let schema: Value = serde_json::from_str(&documents["report.schema.json"]).unwrap();
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .unwrap();
            if let Err(errors) = validator.validate(&report) {
                panic!(
                    "operator report schema mismatch at {}",
                    errors
                        .map(|error| error.instance_path.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );
            };
        }

        assert!(!report.to_string().contains(&self.scoped));
        assert!(!report.to_string().contains("CHANGE_REFERENCE_CANARY"));
        (exit, report)
    }
}

#[cfg(all(feature = "postgres-test", unix))]
#[test]
fn apply_reports_a_schema_newer_than_this_binary_with_its_own_refusal() {
    let deployment = OperatorDeployment::new();
    let scoped = &deployment.scoped;
    let invoke = |command: &str, posture: &str, extra: &[&str]| {
        deployment.invoke(&[command], posture, extra)
    };
    let (exit, plan) = invoke("plan", "development", &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{plan:?}");
    assert_eq!(plan["plan"]["planKind"], "initial");
    assert_eq!(plan["plan"]["appliesUnattended"], false);
    assert_eq!(
        plan["plan"]["unattendedReasons"][0]["code"],
        "casework.unattended.initial-activation"
    );
    let (exit, applied) = invoke(
        "apply",
        "development",
        &["--operator-reference", "CHANGE_REFERENCE_CANARY"],
    );
    assert_eq!(exit, ExitCode::SUCCESS, "{applied:?}");
    assert!(!applied["schemaVersionsApplied"]
        .as_array()
        .unwrap()
        .is_empty());
    let audit = deployment.audit();
    assert!(!audit.is_empty());
    for line in audit.lines() {
        let line: Value = serde_json::from_str(line).unwrap();
        assert_eq!(line["posture"], "development");
    }
    let (exit, status) = invoke("status", "development", &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{status:?}");
    let (exit, replan) = invoke("plan", "development", &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{replan:?}");
    assert_eq!(replan["plan"]["changesPending"], false);
    assert_eq!(replan["plan"]["appliesUnattended"], true);
    assert_eq!(replan["plan"]["unattendedReasons"], json!([]));
    assert_eq!(
        status["posture"],
        json!({"value": "development", "source": "flag"})
    );
    let (exit, opposite_status) = invoke("status", "production", &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{opposite_status:?}");
    assert_eq!(
        opposite_status["diagnostics"][0]["code"],
        "platform.activation.posture-mismatch"
    );
    assert_eq!(
        opposite_status["activation"]["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (exit, opposite_doctor) = invoke("doctor", "production", &[]);
    assert_eq!(
        exit,
        ExitCode::from(DOMAIN_REFUSAL_EXIT),
        "{opposite_doctor:?}"
    );
    assert!(opposite_doctor["activation"]["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|refusal| refusal["code"] == "platform.activation.posture-mismatch"));
    let supported = status["activation"]["supportedSchemaVersion"]
        .as_i64()
        .unwrap();
    execute(
        scoped,
        &format!(
            "INSERT INTO casework_schema_migrations(version,applied_at) VALUES({},now())",
            supported + 1
        ),
    );
    let (exit, refused) = invoke("apply", "development", &[]);
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{refused:?}");
    assert_eq!(refused["status"], "domain-refusal");
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "casework.activation.schema-newer"
    );
    assert_eq!(refused["diagnostics"][0]["path"], "database");
    assert_eq!(
        refused["diagnostics"][0]["message"],
        StoreError::SchemaNewer {
            found: supported + 1,
            supported
        }
        .to_string()
    );
    assert!(refused["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("supports"));
    let (exit, plan) = invoke("plan", "development", &[]);
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{plan:?}");
    assert_eq!(
        plan["diagnostics"][0]["code"],
        "casework.activation.schema-newer"
    );
}

/// Submit one review as the standalone requester, under the package the
/// project directory holds now.
#[cfg(all(feature = "postgres-test", unix))]
fn submit_review(deployment: &OperatorDeployment, id: &str) -> String {
    use registry_casework_core as core;
    let project = project::load_and_check_policy(&deployment.project).unwrap();
    let store = registry_casework::PostgresStore::connect_runtime(
        &registry_casework::DatabaseConfig {
            runtime_url_ref: format!("secret:env/{}", deployment.secret),
            migration_url_ref: format!("secret:env/{}", deployment.secret),
            ca_bundle_ref: None,
            transport: Some(
                registry_platform_config::Gated::everywhere(
                    registry_platform_config::DatabaseTransport::LoopbackPlaintext,
                )
                .unwrap(),
            ),
        },
        &registry_platform_config::SecretResolver::new(
            [registry_platform_config::SecretProvider::Environment],
            deployment.project.clone(),
        )
        .unwrap(),
        None,
    )
    .unwrap()
    .with_audit(registry_casework::CaseworkAudit::capture().0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let store = if project.hooks.is_empty() {
        store
    } else {
        let hooks = runtime.block_on(task_hooks(deployment, &project, &store));
        store.with_task_hooks(hooks)
    };
    let policy = project.compile_policy("decision").unwrap().binding();
    let request: core::ReviewCreateRequest = serde_json::from_value(json!({
        "policy": policy,
        "subject": {
            "source": "standalone", "type": "decision", "id": id, "version": "1",
            "digest": core::ContentDigest::for_bytes(id.as_bytes()),
        },
        "requesterReference": id,
        "context": {"mode": "submitted", "snapshot": {"summary": "Decide", "reference": id}},
    }))
    .unwrap();
    let producer = &project.trusted_producers[0];
    let requester = core::ActorContext {
        principal: core::IssuerPrincipal {
            issuer: producer.issuer.clone(),
            subject: producer.subject.clone(),
        },
        profile_id: producer.profile.clone(),
        role: core::CaseworkActsAs::Requester,
    };
    runtime.block_on(async {
        registry_casework::CaseworkService::new(store, project, Vec::new())
            .unwrap()
            .create_review_request(&requester, request, id)
            .await
            .unwrap()
            .accepted
            .request_id
            .to_string()
    })
}

/// The task hooks the deployment's runtime file binds.
#[cfg(all(feature = "postgres-test", unix))]
async fn task_hooks(
    deployment: &OperatorDeployment,
    project: &registry_casework_core::CaseworkProject,
    store: &registry_casework::PostgresStore,
) -> registry_casework::TaskHooks {
    let (client, connection) = tokio_postgres::connect(&deployment.scoped, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    let active = client
        .query_one(
            "SELECT database_id,package_digest FROM casework_activations ORDER BY applied_at DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    registry_casework::TaskHooks::activate(
        &project.hook_declarations(),
        &serde_json::from_value(deployment.runtime()["destinations"]["hooks"].clone()).unwrap(),
        &registry_platform_config::SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            deployment.project.join("secrets"),
        )
        .unwrap(),
        registry_casework::TaskHookIdentity {
            posture: registry_platform_config::Posture::Development,
            database_id: active.get(0),
            package_digest: active.get(1),
            project_id: project.project.id.to_string(),
        },
        store.task_hook_schema().await.unwrap(),
        std::time::Duration::from_secs(86_400),
    )
    .unwrap()
}

/// An event captured for one receiver is held, and reported, once the runtime
/// file names another.
#[cfg(all(feature = "postgres-test", unix))]
#[test]
fn plan_and_doctor_warn_of_events_held_for_an_earlier_receiver() {
    use std::os::unix::fs::PermissionsExt;
    let deployment = OperatorDeployment::new();
    let policy = deployment.project.join("casework.yaml");
    let authored = std::fs::read_to_string(&policy).unwrap();
    std::fs::write(
        &policy,
        format!(
            "{}\nhooks:
  task-opened:
    phase: after
    trigger: task.opened
    projection: [queue]
    handler: {{type: url, destinationId: officer-notices}}
",
            authored.trim_end()
        ),
    )
    .unwrap();
    let package = deployment.project.join("next-package");
    project::package(&deployment.project, &package, None).unwrap();
    let key = deployment.project.join("secrets/officer-notices-key");
    std::fs::write(&key, [0x42_u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let configure = |url: Option<&str>| {
        let mut runtime = deployment.runtime();
        runtime["package"]["root"] = json!(package);
        let hooks = url.map_or(json!({}), |url| {
            json!({"officer-notices": {
                "url": url, "hmacSha256KeyRef": "secret:file/officer-notices-key",
            }})
        });
        runtime["destinations"] = json!({ "hooks": hooks });
        std::fs::write(
            &deployment.config,
            serde_norway::to_string(&runtime).unwrap(),
        )
        .unwrap();
    };

    // A hook whose receiver is not configured is refused before anything runs.
    configure(None);
    let (exit, report) = deployment.invoke(&["plan"], "development", &[]);
    assert_ne!(exit, ExitCode::SUCCESS, "{report:?}");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|found| found["code"] == "casework.runtime.unbound-hook-destination"));

    configure(Some("https://first.example.test/tasks"));
    let (exit, report) = deployment.invoke(&["apply"], "development", &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report:?}");
    submit_review(&deployment, "waiting");
    let held = |command: &str| {
        let (exit, report) = deployment.invoke(&[command], "development", &[]);
        assert_eq!(exit, ExitCode::SUCCESS, "{command}: {report:?}");
        report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|found| found["code"] == "casework.hooks.deliveries-blocked")
            .cloned()
            .collect::<Vec<_>>()
    };
    for command in ["plan", "doctor"] {
        assert!(held(command).is_empty(), "{command}");
    }

    configure(Some("https://second.example.test/tasks"));
    for command in ["plan", "doctor"] {
        let found = held(command);
        assert_eq!(found.len(), 1, "{command}: {found:?}");
        assert_eq!(found[0]["severity"], "warning");
        assert_eq!(
            found[0]["path"],
            "runtime.yaml:/destinations/hooks/officer-notices"
        );
        assert!(found[0]["message"]
            .as_str()
            .unwrap()
            .contains("1 task event"));
        assert!(!found[0].to_string().contains("example.test"));
    }
}

/// The rule needs the package and the runtime file, so every command that
/// reads both says it.
#[cfg(all(feature = "postgres-test", unix))]
#[test]
fn every_activation_command_names_the_entry_where_officers_sign_in_at_another_address() {
    let deployment = OperatorDeployment::new();
    let policy = deployment.project.join("casework.yaml");
    let authored = std::fs::read_to_string(&policy).unwrap();
    let next = authored
        .replace("excludeInitiator: false", "excludeInitiator: true")
        .replace(
            "    sourceNamespaces: [standalone]\n",
            "    trustedInitiatorIssuer: https://applicants.example.test\n    trustedInitiatorPrincipalClaim: sub\n    sourceNamespaces: [standalone]\n",
        );
    assert_ne!(next, authored);
    std::fs::write(&policy, next).unwrap();
    let package = deployment.project.join("next-package");
    project::package(&deployment.project, &package, None).unwrap();
    let mut runtime = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&std::fs::read(&deployment.config).unwrap())
        .unwrap()
        .expect("the deployment has a runtime file")
        .to_json_value();
    runtime["package"]["root"] = json!(package);
    std::fs::write(
        &deployment.config,
        serde_norway::to_string(&runtime).unwrap(),
    )
    .unwrap();

    for command in ["plan", "apply", "doctor"] {
        let (exit, report) = deployment.invoke(&[command], "development", &[]);
        assert_eq!(exit, ExitCode::SUCCESS, "{command}: {report:?}");
        let warnings: Vec<_> = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|found| found["code"] == "casework.runtime.initiator-issuer-differs")
            .collect();
        let [warning] = warnings.as_slice() else {
            panic!("{command}: one entry differs: {report:?}");
        };
        assert_eq!(warning["severity"], "warning");
        assert_eq!(
            warning["path"],
            "runtime.yaml:/authentication/oidc/issuers/main/issuer"
        );
    }
}

/// The whole operator path: a package that strands a review is planned with
/// the count to accept, refused without it, applied with it, reported by
/// doctor, and the review is ended by one audited command.
#[cfg(all(feature = "postgres-test", unix))]
#[test]
fn blocked_reviews_are_planned_accepted_and_cancelled_by_an_operator() {
    let deployment = OperatorDeployment::new();
    let development = "development";
    let (exit, applied) = deployment.invoke(&["apply"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{applied:?}");
    let blocked = submit_review(&deployment, "stranded");
    let (exit, plan) = deployment.invoke(&["plan"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{plan:?}");
    assert_eq!(
        plan["plan"]["effects"]["openWork"]["reviews"]["continues"],
        1
    );
    assert!(plan.get("applyCommand").is_none(), "{plan:?}");

    // The next package serves the policy from another queue.
    let policy = deployment.project.join("casework.yaml");
    let authored = std::fs::read_to_string(&policy).unwrap();
    let next = authored
        .replace(
            "  decisions:\n    label: Decisions awaiting review",
            "  triage:\n    label: Decisions to triage",
        )
        .replace("queue: decisions", "queue: triage");
    assert_ne!(next, authored);
    std::fs::write(&policy, next).unwrap();
    let package = deployment.project.join("next-package");
    project::package(&deployment.project, &package, None).unwrap();
    let mut runtime = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&std::fs::read(&deployment.config).unwrap())
        .unwrap()
        .expect("the deployment has a runtime file")
        .to_json_value();
    runtime["package"]["root"] = json!(package);
    std::fs::write(
        &deployment.config,
        serde_norway::to_string(&runtime).unwrap(),
    )
    .unwrap();

    let (exit, plan) = deployment.invoke(&["plan"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{plan:?}");
    let reviews = &plan["plan"]["effects"]["openWork"]["reviews"];
    assert_eq!(reviews["blocked"], 1);
    assert_eq!(reviews["blockedBy"][0]["requestIds"], json!([blocked]));
    let apply_command = plan["applyCommand"].as_str().unwrap();
    assert_eq!(
        apply_command,
        format!(
            "caseworkctl apply --runtime-config {} --posture development --accept-blocked 1",
            deployment.config.display()
        )
    );
    let warned = |report: &Value| {
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == "casework.open-work.blocked")
            .cloned()
    };
    let warning = warned(&plan).expect("plan warns about blocked reviews");
    assert_eq!(warning["severity"], "warning");
    assert!(warning["message"]
        .as_str()
        .unwrap()
        .contains("queue decisions"));
    assert!(warning["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("caseworkctl review-recovery cancel-review"));

    let (exit, refused) = deployment.invoke(&["apply"], development, &[]);
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{refused:?}");
    let refusal = &refused["diagnostics"][0];
    assert_eq!(refusal["code"], "casework.activation.open-work-blocked");
    assert!(refusal["message"]
        .as_str()
        .unwrap()
        .contains("would block 1 item(s)"));
    let action = refusal["suggestedAction"].as_str().unwrap();
    assert!(action.contains("caseworkctl plan"), "{action}");
    assert!(action.contains(apply_command), "{action}");
    assert!(warned(&refused).is_some(), "{refused:?}");
    let (exit, applied) = deployment.invoke(&["apply"], development, &["--accept-blocked", "1"]);
    assert_eq!(exit, ExitCode::SUCCESS, "{applied:?}");
    assert_eq!(applied["effects"]["openWork"]["reviews"]["blocked"], 1);
    assert_eq!(applied["change"], "activate");
    assert_eq!(applied["applied"], true);
    assert!(warned(&applied).is_some(), "{applied:?}");

    // A repeat changes nothing, so it needs no acceptance and still says what
    // is blocked today.
    let (exit, unchanged) = deployment.invoke(&["apply"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{unchanged:?}");
    assert_eq!(unchanged["change"], "none");
    assert_eq!(unchanged["applied"], false);
    assert_eq!(
        unchanged["activeActivationId"],
        applied["activation"]["activationId"]
    );
    assert_eq!(unchanged["activatedAt"], applied["activation"]["appliedAt"]);
    assert_eq!(unchanged["nextStep"], "Restart the service unless you know that it was restarted after this activation finished. Then run `caseworkctl doctor --runtime-config FILE`.");
    assert!(unchanged.get("restartRequired").is_none());
    assert_eq!(warned(&unchanged), warned(&applied));
    let (exit, status) = deployment.invoke(&["status"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "{status:?}");
    assert_eq!(status["activation"]["history"].as_array().unwrap().len(), 2);
    let (exit, doctor) = deployment.invoke(&["doctor"], development, &[]);
    assert_eq!(exit, ExitCode::SUCCESS, "blocked work is not a fault");
    assert!(warned(&doctor).is_some(), "{doctor:?}");

    let continuing = submit_review(&deployment, "continuing");
    let cancel = |request_id: &str| {
        deployment.invoke(
            &["review-recovery", "cancel-review"],
            development,
            &[
                "--request-id",
                request_id,
                "--operator-reference",
                "CHANGE_REFERENCE_CANARY",
            ],
        )
    };
    let refusal = |request_id: &str| {
        let (exit, report) = cancel(request_id);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:?}");
        assert_eq!(report["command"], "review-recovery-cancel-review");
        report["diagnostics"][0]["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        refusal(&continuing),
        "casework.review-recovery.review-not-blocked"
    );
    let (exit, cancelled) = cancel(&blocked);
    assert_eq!(exit, ExitCode::SUCCESS, "{cancelled:?}");
    assert_eq!(cancelled["requestId"], json!(blocked));
    assert_eq!(cancelled["reviewStatus"], "cancelled");
    assert_eq!(cancelled["status"], "complete");
    assert_eq!(refusal(&blocked), "casework.review-recovery.review-settled");
    assert_eq!(
        refusal(&uuid::Uuid::new_v4().to_string()),
        "casework.review-recovery.review-not-found"
    );
    let audit = deployment.audit();
    assert!(audit.contains("casework.review-cancelled"));
    assert!(audit.contains("operatorReferenceHash"));
    assert!(!audit.contains("CHANGE_REFERENCE_CANARY"));
    let (_, doctor) = deployment.invoke(&["doctor"], development, &[]);
    assert!(warned(&doctor).is_none(), "{doctor:?}");
}

#[test]
fn cancelling_a_review_needs_a_named_operator_and_an_exact_request() {
    let id = uuid::Uuid::new_v4().to_string();
    for (case, extra, named) in [
        (
            "no reference",
            vec!["--request-id", &id],
            "--operator-reference",
        ),
        (
            "invalid reference",
            vec!["--request-id", &id, "--operator-reference", "two words"],
            "--operator-reference",
        ),
        (
            "no request",
            vec!["--operator-reference", "OPS-1042"],
            "--request-id",
        ),
        (
            "invalid request",
            vec!["--request-id", "all", "--operator-reference", "OPS-1042"],
            "--request-id",
        ),
    ] {
        let mut args = vec![
            "caseworkctl",
            "--format",
            "json",
            "review-recovery",
            "cancel-review",
            "--runtime-config",
            "/unused/runtime.yaml",
        ];
        args.extend(extra);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = main_entry_with_posture_resolver(
            args.into_iter().map(OsString::from),
            &mut stdout,
            &mut stderr,
            |flag| registry_platform_config::declared_from(flag, None),
        );
        assert_eq!(exit, ExitCode::from(report::USAGE_EXIT), "{case}");
        let report = String::from_utf8(stdout).unwrap();
        assert!(report.contains(named), "{case}: {report}");
    }
}

#[test]
fn plan_refusals_preserve_actionable_schema_recovery() {
    let diagnostic = crate::report::operator_refusal_diagnostic(
        "casework.activation.schema-newer",
        "database",
        "newer schema",
    );
    assert!(diagnostic
        .suggested_action
        .contains("supports this database schema"));
}

#[test]
fn invalid_posture_is_reported_as_usage() {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let exit = main_entry_from(
        [
            "caseworkctl",
            "--format",
            "json",
            "check",
            ".",
            "--posture",
            "bogus",
        ]
        .map(OsString::from),
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::from(report::USAGE_EXIT));
    assert!(stderr.is_empty());
    let report: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report["status"], "usage-error");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.posture.invalid-value"
    );
}

#[test]
fn production_check_refuses_unrestricted_clients() {
    let root = canonical_tempdir();
    let project = root.path().join("project");
    project::init(&project, "standalone-decision").unwrap();
    let runtime = project.join("runtime.example.yaml");
    let source = std::fs::read_to_string(&runtime).unwrap();
    let listed = "        allowedClients:\n        - casework-client\n";
    assert!(source.contains(listed), "{source}");
    std::fs::write(
        &runtime,
        source.replace(listed, "        allowedClients: unrestricted\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let result = project::check_runtime_config(
        &project,
        &runtime,
        false,
        false,
        project::check(&project, false, false),
        DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Flag,
        },
    );
    let error = result.unwrap_err();
    assert!(configuration_report(&error)
        .unwrap()
        .diagnostics()
        .iter()
        .any(|diagnostic| {
            diagnostic.code == "casework.posture.unrestricted-clients"
                && diagnostic.path == "/authentication/oidc/issuers/main/allowedClients"
                && diagnostic.severity == registry_platform_yaml::Severity::Error
        }));
}

#[test]
fn check_rejects_contradictory_posture_flags() {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let exit = main_entry_from(
        [
            "caseworkctl",
            "--format",
            "json",
            "check",
            ".",
            "--production",
            "--posture",
            "development",
        ]
        .map(OsString::from),
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::from(report::USAGE_EXIT));
    assert!(stderr.is_empty());
    let value: Value = serde_json::from_slice(&stdout).unwrap();
    let diagnostic = &value["diagnostics"][0];
    assert_eq!(diagnostic["code"], "platform.posture.conflict");
    assert_eq!(
        diagnostic["message"],
        "--production and --posture development contradict each other"
    );
    assert_eq!(diagnostic["suggestedAction"], "Use one of them.");
}

#[test]
fn a_check_acceptance_cannot_hide_a_development_setting() {
    let root = canonical_tempdir();
    let project = root.path().join("project");
    project::init(&project, "standalone-decision").unwrap();
    let runtime = project.join("runtime.example.yaml");
    let source = std::fs::read_to_string(&runtime).unwrap();
    let listed = "        allowedClients:\n        - casework-client\n";
    assert!(source.contains(listed), "{source}");
    std::fs::write(
        &runtime,
        source.replace(listed, "        allowedClients: unrestricted\n"),
    )
    .unwrap();
    std::fs::write(
        project.join("check-acceptances.yaml"),
        r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: casework.posture.unrestricted-clients
    scope:
      file: runtime.example.yaml
      path: /authentication/oidc/issuers/main/allowedClients
    reason: A local acceptance must not hide this warning.
"#,
    )
    .unwrap();
    let result = project::check_runtime_config(
        &project,
        &project.join("runtime.example.yaml"),
        false,
        false,
        project::check(&project, false, false),
        DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    );
    let error = result.unwrap_err();
    let diagnostics = configuration_report(&error).unwrap().diagnostics();
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "config.check-acceptance-not-acceptable"));
    assert!(diagnostics.iter().any(|diagnostic| diagnostic.code
        == "casework.posture.unrestricted-clients"
        && diagnostic.severity == registry_platform_yaml::Severity::Warning));
}

const MAX_OPERATOR_REFERENCE_CHARS: usize = 64;
const OPERATOR_REFERENCE_GUIDANCE: &str =
    "1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit";

fn run_apply(
    format: &str,
    runtime_config: &std::path::Path,
    extra: &[&str],
) -> (Vec<OsString>, ExitCode, Vec<u8>, Vec<u8>) {
    let mut args = Vec::from(
        [
            "caseworkctl",
            "--format",
            format,
            "apply",
            "--runtime-config",
        ]
        .map(OsString::from),
    );
    args.push(runtime_config.as_os_str().to_owned());
    args.extend(extra.iter().copied().map(OsString::from));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let exit = main_entry_with_posture_resolver(args.clone(), &mut stdout, &mut stderr, |flag| {
        registry_platform_config::declared_from(flag, None)
    });
    (args, exit, stdout, stderr)
}

#[test]
fn apply_accepts_shared_operator_references_unmodified_and_spaced_backups() {
    let root = canonical_tempdir();
    let missing = root.path().join("missing-runtime.yaml");
    let max_op = format!(
        "A.b_c:d/e#f-{}",
        "9".repeat(MAX_OPERATOR_REFERENCE_CHARS - 12)
    );
    let max_backup = format!(
        "snapshot {}",
        "x".repeat(registry_casework::MAX_BACKUP_REFERENCE_BYTES - 9)
    );
    assert_eq!(max_op.len(), MAX_OPERATOR_REFERENCE_CHARS);
    assert_eq!(
        max_backup.len(),
        registry_casework::MAX_BACKUP_REFERENCE_BYTES
    );
    let backups = [max_backup.as_str(), " snapshot 1 "];
    let max_backups = [max_backup.as_str(); registry_casework::MAX_BACKUP_REFERENCES];

    for (case, operator, case_backups) in [
        ("absent", None, backups.as_slice()),
        ("1-lower", Some("a"), backups.as_slice()),
        ("1-digit", Some("7"), backups.as_slice()),
        ("1-upper", Some("Z"), backups.as_slice()),
        (
            "mixed-case-punctuation",
            Some("A.b_c:d/e#f-g"),
            backups.as_slice(),
        ),
        ("64-char", Some(max_op.as_str()), backups.as_slice()),
        ("max-16-backups", Some("OPS-1042"), max_backups.as_slice()),
    ] {
        let mut extra = Vec::with_capacity(case_backups.len() * 2 + 2);
        for backup in case_backups {
            extra.extend(["--backup-reference", *backup]);
        }
        if let Some(value) = operator {
            extra.extend(["--operator-reference", value]);
        }
        let (args, exit, stdout, stderr) = run_apply("json", &missing, &extra);
        let Ok(Cli {
            command:
                Command::Apply {
                    operator_reference,
                    backup_reference,
                    ..
                },
            ..
        }) = Cli::try_parse_from(args)
        else {
            panic!("expected valid apply parse: {case}");
        };
        assert!(
            operator_reference.as_ref().map(AsRef::<str>::as_ref) == operator
                && backup_reference
                    .iter()
                    .map(String::as_str)
                    .eq(case_backups.iter().copied()),
            "parsed apply args altered: {case}"
        );
        assert!(stderr.is_empty(), "json stderr: {case}");
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{case}");
        let Ok(report) = serde_json::from_slice::<Value>(&stdout) else {
            panic!("invalid json: {case}");
        };
        assert!(
            report["ok"] == false
                && report["command"] == "apply"
                && report["status"] == "domain-refusal"
                && report["diagnostics"][0]["code"] != "casework.usage.invalid",
            "{case}"
        );
    }
}

#[test]
fn apply_refuses_invalid_operator_reference_at_usage_before_config_load() {
    let canary = "sentinel-7f3a9c";
    let root = canonical_tempdir();
    let missing = root.path().join("missing-runtime.yaml");
    let too_long = format!(
        "A{canary}{}",
        "9".repeat(MAX_OPERATOR_REFERENCE_CHARS - canary.len())
    );
    assert_eq!(too_long.len(), MAX_OPERATOR_REFERENCE_CHARS + 1);
    let has_guidance = |text: &str| {
        text.contains("--operator-reference")
            && text.contains(OPERATOR_REFERENCE_GUIDANCE)
            && !text.contains(canary)
    };

    for (case, value) in [
        ("lead-dot", ".sentinel-7f3a9c"),
        ("lead-underscore", "_sentinel-7f3a9c"),
        ("lead-colon", ":sentinel-7f3a9c"),
        ("lead-slash", "/sentinel-7f3a9c"),
        ("lead-hash", "#sentinel-7f3a9c"),
        ("lead-hyphen", "-sentinel-7f3a9c"),
        ("blank", ""),
        ("65-char", too_long.as_str()),
        ("internal-space", "change sentinel-7f3a9c"),
        ("lead-space", " sentinel-7f3a9c"),
        ("trail-space", "sentinel-7f3a9c "),
        ("lead-tab", "\tsentinel-7f3a9c"),
        ("trail-tab", "sentinel-7f3a9c\t"),
        ("newline", "sentinel-7f3a9c\n42"),
        ("cr", "sentinel-7f3a9c\r"),
        ("nul", "sentinel-7f3a9c\u{0}42"),
        ("non-ascii-trail", "sentinel-7f3a9c-é"),
        ("non-ascii-lead", "Ösentinel-7f3a9c"),
        ("non-ascii-zwsp", "sentinel-7f3a9c\u{200b}"),
        ("disallowed-punct", "sentinel-7f3a9c@42"),
    ] {
        let eq = format!("--operator-reference={value}");
        let extra = if value.starts_with('-') {
            vec![eq.as_str()]
        } else {
            vec!["--operator-reference", value]
        };
        for format in ["human", "json"] {
            let (_, exit, stdout, stderr) = run_apply(format, &missing, &extra);
            assert_eq!(
                exit,
                ExitCode::from(report::USAGE_EXIT),
                "{case} ({format})"
            );
            let text = if format == "human" {
                assert!(stdout.is_empty(), "human stdout: {case}");
                String::from_utf8_lossy(&stderr)
            } else {
                assert!(stderr.is_empty(), "json stderr: {case}");
                String::from_utf8_lossy(&stdout)
            };
            assert!(has_guidance(&text), "{case} ({format})");
            if format == "json" {
                let Ok(report) = serde_json::from_slice::<Value>(&stdout) else {
                    panic!("invalid json: {case}");
                };
                let diag = &report["diagnostics"][0];
                assert!(
                    report["ok"] == false
                        && report["command"] == "usage"
                        && report["status"] == "usage-error"
                        && report["kind"] == "CaseworkReport"
                        && diag["code"] == "casework.usage.invalid"
                        && diag["message"].as_str().is_some_and(&has_guidance)
                        && diag["suggestedAction"]
                            .as_str()
                            .is_some_and(|action| action.contains("--help")),
                    "usage json envelope: {case}"
                );
            }
        }
    }
}

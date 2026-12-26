// SPDX-License-Identifier: Apache-2.0
//! A separately built BReg service, activated through public operator commands.
//! Only fixture-owned databases and roles are provisioned or removed here.

#![allow(dead_code)]

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig, StaticToken};
use registry_platform_testing::TestAuthorizationServer;
use serde_json::{json, Value};

fn binary(variable: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is required; run products/coordinator/scripts/test-breg-action.py")
    }));
    assert!(
        path.is_file(),
        "{variable} must name an existing executable"
    );
    path
}

fn operator(binary: &Path, args: &[&std::ffi::OsStr], log: &Path) {
    let output = Command::new(binary)
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("independent BReg operator starts");
    let mut bytes = output.stdout;
    bytes.extend_from_slice(&output.stderr);
    crate::support::private_file(log, &bytes);
    assert!(
        output.status.success(),
        "BReg operator failed; inspect {}",
        log.display()
    );
}

fn document(path: &Path, value: Value) {
    crate::support::private_file(path, serde_norway::to_string(&value).unwrap().as_bytes());
}

fn read(path: &Path) -> Value {
    registry_platform_yaml::Reader::new("breg.yaml")
        .scan(&std::fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

/// One more client and the registry source it needs, for a single test.
pub struct Extension {
    pub client: &'static str,
    pub extend: fn(&mut Value),
}

/// A maintained BReg project served unchanged, with one empty-list journey of
/// its own for the schema test.
pub struct Project {
    pub registry: Value,
    pub journeys: Value,
    /// Every client its access profiles admit.
    pub clients: &'static [&'static str],
}

/// Drops the policy roles `bregctl provision` granted to the runtime role.
pub(crate) fn drop_policy_roles(runtime_role: &str) -> String {
    format!(
        "DO $$ DECLARE policy_role text; BEGIN \
           FOR policy_role IN \
             SELECT granted.rolname \
               FROM pg_catalog.pg_auth_members membership \
               JOIN pg_catalog.pg_roles member ON member.oid = membership.member \
               JOIN pg_catalog.pg_roles granted ON granted.oid = membership.roleid \
              WHERE member.rolname = '{runtime_role}' \
                AND granted.rolname ~ '^({runtime_role}__p|breg_p)_[0-9a-f]{{16}}$' \
           LOOP EXECUTE pg_catalog.format('DROP ROLE %I', policy_role); END LOOP; \
         END $$"
    )
}

pub struct Breg {
    pub root: PathBuf,
    pub base_url: String,
    admin_url: String,
    databases: [String; 2],
    roles: [String; 2],
    child: Option<Child>,
    metrics: Option<std::net::SocketAddr>,
    /// The runtime files of the packages that were active, the current one last.
    served: Vec<PathBuf>,
}

impl Breg {
    pub async fn start(issuer: &TestAuthorizationServer) -> Self {
        Self::start_with(issuer, None, None, None, None).await
    }

    pub async fn start_citizen(
        issuer: &TestAuthorizationServer,
        project: Value,
        task_status: Value,
        status_key: &[u8],
    ) -> Self {
        Self::start_with(
            issuer,
            Some((project, task_status, status_key.to_vec())),
            None,
            None,
            None,
        )
        .await
    }

    pub async fn start_extended(issuer: &TestAuthorizationServer, extension: Extension) -> Self {
        Self::start_with(issuer, None, None, Some(extension), None).await
    }

    pub async fn start_events(issuer: &TestAuthorizationServer, origin: &str) -> Self {
        Self::start_with(issuer, None, Some(origin), None, None).await
    }

    pub async fn start_project(issuer: &TestAuthorizationServer, project: Project) -> Self {
        Self::start_with(issuer, None, None, None, Some(project)).await
    }

    async fn start_with(
        issuer: &TestAuthorizationServer,
        citizen_project: Option<(Value, Value, Vec<u8>)>,
        event_origin: Option<&str>,
        extension: Option<Extension>,
        provided: Option<Project>,
    ) -> Self {
        let citizen = citizen_project.is_some();
        let ctl = binary("COORDINATOR_BREGCTL_BIN");
        let admin_url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("owned disposable local PostgreSQL URL is required");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        // Keep private logs on failure. Successful fixtures remove this tree.
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap()
            .keep();
        let mut service = Self {
            root,
            base_url: String::new(),
            admin_url,
            databases: [
                format!("coord_breg_test_{suffix}"),
                format!("coord_breg_live_{suffix}"),
            ],
            roles: [
                format!("coord_breg_migrate_{suffix}"),
                format!("coord_breg_runtime_{suffix}"),
            ],
            child: None,
            metrics: None,
            served: Vec::new(),
        };
        let password = uuid::Uuid::new_v4().simple().to_string();
        let (admin, connection) =
            tokio_postgres::connect(&service.admin_url, tokio_postgres::NoTls)
                .await
                .unwrap();
        let root_connection = tokio::spawn(connection);
        for role in &service.roles {
            admin.batch_execute(&format!(
                "CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
            )).await.expect("fixture administrator creates owned role");
        }
        for (index, database) in service.databases.iter().enumerate() {
            service.create_database(&admin, database).await;
            let mut url = url::Url::parse(&service.admin_url).unwrap();
            url.set_path(&format!("/{database}"));
            for (role_index, role) in service.roles.iter().enumerate() {
                url.set_username(role).unwrap();
                url.set_password(Some(&password)).unwrap();
                crate::support::private_file(
                    &service.root.join(format!("database-{index}-{role_index}")),
                    url.as_str().as_bytes(),
                );
            }
        }
        root_connection.abort();
        let project = service.root.join("project");
        std::fs::create_dir_all(project.join("tests")).unwrap();
        std::fs::create_dir_all(project.join("scripts")).unwrap();
        crate::support::private_file(
            &project.join("scripts/update-item.rhai"),
            br#"fn plan(ctx) {
    if ctx.inputs.label == "Refuse" {
        return #{refusal: #{code: "label-not-eligible", field: "label"}};
    }
    #{effects: [#{id: "item", set: #{label: ctx.inputs.label}}]}
}
"#,
        );
        let mut registry = json!({
            "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
            "project":{"id":"coordinator-action-proof", "canonicalBaseIri":"https://synthetic.example.test/action-proof", "version":"1", "defaultLanguage":"en"},
            "package":{"sourceRevision":"coordinator-native-action-proof"},
            "recordTypes":{"item":{"primaryDataset":"synthetic-items", "route":"items", "mutationMode":"mutable", "classification":"internal",
                "fields":[{"id":"owner", "type":"string", "required":true, "maximumLength":80, "classification":"internal"},
                    {"id":"label", "type":"string", "required":true, "minimumLength":1, "maximumLength":80, "classification":"internal"}]}},
            "datasets":{"synthetic-items": {}},
            "actionPlans":{"update-item-plan": {"runtime":"rhai","source":"scripts/update-item.rhai","entrypoint":"plan","abi":"registry.action-plan/v1"}},
            "actions":{"update-item": { "execution":{"mode":"immediate"}, "inputs":[
                {"id":"target", "apiName":"targetId", "type":"reference", "target":"item", "required":true, "classification":"internal"},
                {"id":"label", "type":"string", "required":true, "minimumLength":1, "maximumLength":80, "classification":"internal"}],
                "plan":{"type":"scripted", "actionPlan":"update-item-plan", "inputs":["target","label"],
                    "refusals":[{"code":"label-not-eligible", "label":"The label is not eligible."}],
                    "writes":[{"id":"item", "target":{"fromInput":"target"}, "operation":"patch", "fields":["label"]}]}}},
            "accessProfiles":{
                "writer": {"default":true, "principalClaim":"sub", "requiredScopes":["applications:read"], "actorKind":"service", "requesterClients":["application-reader"],
                    "permissions":{"records":[{"recordType":"item", "operations":["create","get","list"], "readableFields":["owner","label"], "writableFields":["owner","label"],
                        "rowBoundaries":[{"field":"owner", "claim":"sub", "operator":"equals"}]}],
                        "actions":[{"action":"update-item", "operations":["invoke"], "targets":[{"recordType":"item", "rowBoundaries":[{"field":"owner", "claim":"sub", "operator":"equals"}]}], "results":["item"]}]}},
                "reader": {"principalClaim":"sub", "requiredScopes":["applications:read"], "actorKind":"service", "requesterClients":["application-reader"],
                    "permissions":{"records":[{"recordType":"item", "operations":["get"], "readableFields":["owner","label"], "rowBoundaries":[{"field":"owner", "claim":"sub", "operator":"equals"}]}]}}
            }
        });
        // The scripted update may return no effect. A fixed write guarantees
        // a receipt for the record reviewed by a guarded workflow.
        let fixed_patch = json!({"type":"fixed","effects":[{"id":"item","target":{"fromInput":"target"},"operation":"patch","set":{"label":{"fromInput":"label"}}}]});
        registry["actions"]["set-label"] = json!({
            "execution":{"mode":"immediate"},
            "inputs":registry["actions"]["update-item"]["inputs"],
            "plan":fixed_patch
        });
        let actions = registry["accessProfiles"]["writer"]["permissions"]["actions"]
            .as_array_mut()
            .unwrap();
        let mut set_label = actions[0].clone();
        set_label["action"] = json!("set-label");
        actions.push(set_label);
        for (id, automatic) in [("propose-item", true), ("manual-item", false)] {
            let mut policy =
                json!({"review":{"type":"none"},"retention":{"mode":"operator-erase"}});
            if !automatic {
                policy["application"] = json!({"mode":"manual"});
            }
            registry["actions"][id] = json!({
                "execution":{"mode":"proposal","proposal":policy},
                "inputs":[{"id":"target","apiName":"targetId","type":"reference","target":"item","required":true,"classification":"internal"},
                    {"id":"label","type":"string","required":true,"minimumLength":1,"maximumLength":80,"classification":"internal"}],
                "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
                "plan":fixed_patch
            });
            registry["accessProfiles"]["writer"]["permissions"]["actions"].as_array_mut().unwrap().push(json!({
                "action":id,"operations":["start"],"targets":[{"recordType":"item","rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]}]
            }));
        }
        registry["accessProfiles"]["writer"]["permissions"]["proposals"] = json!([
            {"action":"propose-item","operations":["get","submit","cancel"],"party":"owner","targets":[{"recordType":"item","rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]}]},
            {"action":"manual-item","operations":["get","list","submit","cancel","apply"],"party":"owner","targets":[{"recordType":"item","rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]}]}
        ]);
        let mut task_status = None;
        if let Some((citizen_project, status, status_key)) = citizen_project {
            registry = citizen_project;
            task_status = Some(status);
            crate::support::private_file(&service.root.join("status-key"), &status_key);
        }
        if event_origin.is_some() {
            registry["actions"]["manual-item"]["execution"]["proposal"]["hooks"] = json!([
                {"id":"notify-submitted","transitions":["submitted"],"handler":{"type":"url","destinationId":"coordinator"}}
            ]);
            crate::support::private_file(&service.root.join("event-key"), &[0x5a; 32]);
            // The applicant edits a draft and submits it. Only the change that
            // first records a submission time is announced.
            registry["recordTypes"]["application"] = json!({
                "primaryDataset":"synthetic-items","route":"applications","mutationMode":"mutable","classification":"internal",
                "fields":[{"id":"owner","type":"string","required":true,"maximumLength":80,"classification":"internal"},
                    {"id":"status","type":"string","required":true,"maximumLength":32,"classification":"internal"},
                    {"id":"submitted-at","type":"timestamp","classification":"internal"}],
                "hooks":[{"id":"application-submitted","phase":"after","trigger":"patched","projection":["status"],
                    "when":{"before":{"field":"submitted-at","isNull":true},"after":{"field":"status","equals":"submitted"}},
                    "handler":{"type":"url","destinationId":"application-start"}}]
            });
            registry["accessProfiles"]["writer"]["permissions"]["records"].as_array_mut().unwrap().push(json!({
                "recordType":"application","operations":["create","patch","get"],
                "readableFields":["owner","status","submitted-at"],"writableFields":["owner","status","submitted-at"],
                "rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]
            }));
            registry["accessProfiles"]["reader"]["permissions"]["records"].as_array_mut().unwrap().push(json!({
                "recordType":"application","operations":["get"],"readableFields":["owner","status"],
                "rowBoundaries":[{"field":"owner","claim":"sub","operator":"equals"}]
            }));
            crate::support::private_file(&service.root.join("application-key"), &[0x5c; 32]);
        }
        if let Some(extension) = &extension {
            (extension.extend)(&mut registry);
        }
        if let Some(provided) = &provided {
            registry = provided.registry.clone();
        }
        document(&project.join("registry.yaml"), registry);
        operator(
            &ctl,
            &[
                "generate".as_ref(),
                "actions".as_ref(),
                project.as_os_str(),
                "--output".as_ref(),
                service.root.join("action-contracts").as_os_str(),
            ],
            &service.root.join("action-contracts.log"),
        );
        let journeys = match &provided {
            Some(provided) => provided.journeys.clone(),
            None => json!({
                "apiVersion":"id.registrystack.org/formats/breg/journeys/v1", "kind":"BRegJourneys",
                "journeys":[{"id":"fixture-empty", "steps":[{"id":"list", "recordType":if citizen {"person-address"} else {"item"}, "accessProfile":"writer",
                    "claims":{"principal":"coordinator-reader", "scopes":["applications:read"], "actorKind":"service", "requesterClient":"application-reader", "directClaims":if citizen {json!({})} else {json!({"sub":"coordinator-reader"})}},
                    "request":{"type":"list"}, "expect":{"outcome":"success", "status":200, "count":0}}]}]
            }),
        };
        let claims = &journeys["journeys"][0]["steps"][0]["claims"];
        let claim = |name: &str| claims[name].as_str().unwrap().to_owned();
        let token = issuer.issue_access_token(
            &claim("requesterClient"),
            &claim("principal"),
            "urn:example:applications",
            claims["scopes"][0].as_str().unwrap(),
            chrono::Utc::now().timestamp() + 300,
        );
        let (journey, step) = (
            journeys["journeys"][0]["id"].clone(),
            journeys["journeys"][0]["steps"][0]["id"].clone(),
        );
        document(&project.join("tests/journeys.yaml"), journeys);
        crate::support::private_file(&service.root.join("fixture-token"), token.as_bytes());
        document(
            &service.root.join("credentials.yaml"),
            json!({
                "apiVersion":"id.registrystack.org/formats/breg/schema-test-credentials/v1", "kind":"BRegSchemaTestCredentials",
                "bindings":[{"journeyId":journey, "stepId":step, "credential":{"type":"bearer", "tokenRef":"secret:file/fixture-token"}}]
            }),
        );
        let jwks = registry_platform_httputil::reqwest_client()
            .get(issuer.jwks_uri())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        crate::support::private_file(&service.root.join("jwks"), &jwks);
        crate::support::private_file(
            &service.root.join("audit-key"),
            b"synthetic-audit-key-of-at-least-32-bytes",
        );
        crate::support::private_file(
            &service.root.join("cursor-key"),
            b"synthetic-cursor-key-of-at-least-32-bytes",
        );
        std::fs::create_dir(service.root.join("empty-package")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let metrics_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics = metrics_listener.local_addr().unwrap();
        service.metrics = event_origin.map(|_| metrics);
        let runtime = |database: usize, package: &Path| {
            let mut config = json!({
                "apiVersion":"id.registrystack.org/formats/breg/runtime/v1", "kind":"BRegRuntimeConfig",
            "listener":{"bind":address.to_string()},
                "identity":{"environment":"test", "instanceId":"coordinator-action-proof", "databaseId":"coordinator-action-proof"},
                "secretProviders":{"file":{"root":service.root}},
                "database":{"runtimeUrlRef":format!("secret:file/database-{database}-1"), "migrationUrlRef":format!("secret:file/database-{database}-0"), "transport": "loopback-plaintext",
                    "pool":{"maximumConnections":4}, "roles":{"migration":service.roles[0], "runtime":service.roles[1]}},
                "package":{"root":package},
                "authentication":{"oidc":{"issuers":{"primary":{"issuer":issuer.issuer(), "audience":"urn:example:applications", "allowedAlgorithm":"ES256", "accessTokenType":"at+jwt", "scopeClaim":"scope", "scopeSeparator":" ", "allowedClients":["application-reader"],
                    "maximumTokenLifetimeSeconds":3600, "leewayMilliseconds":0, "jwksSource":{"type":"static", "documentRef":"secret:file/jwks"}}}}, "authorityClaims":{"principal":"sub"}},
                "audit":{"hashKeyRef":"secret:file/audit-key", "path":service.root.join("audit/breg.jsonl"), "retentionDays": 90},
                "cursor":{"secretRef":"secret:file/cursor-key"}
            });
            if citizen {
                config["authentication"]["authorityClaims"]["purpose"] = json!("registry_purpose");
                config["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] = json!([
                    "application-reader",
                    "citizen-gateway",
                    "citizen-review-page"
                ]);
                config["authentication"]["authorityClaims"]["trustedActors"] =
                    json!({"citizen-gateway":"6f1c2d8e-3b4a-4e59-9c7d-2a8b5e0f1d34"});
            }
            if let Some(provided) = &provided {
                config["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] =
                    json!(provided.clients);
            }
            if let Some(extension) = &extension {
                config["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(extension.client));
            }
            if let Some(status) = &task_status {
                config["taskGrantStatus"] = status.clone();
            }
            if let Some(origin) = event_origin {
                config["metricsListener"] = json!({"bind":metrics.to_string()});
                config["destinations"] = json!({"hooks":{"coordinator":{
                    "origin":format!("{origin}/"),"path":"/v1/events/proposal-event-proof/submitted",
                    "networkProfile":"loopback-http","dnsFamily":"dual-stack-strict",
                    "allowedPrivateCidrs":[],"hmacSha256KeyRef":"secret:file/event-key",
                    "classificationCeiling":"internal","deliveryCeilings":{"attemptTimeoutMilliseconds":1000,"maximumAttempts":3}
                }}});
                let mut start = config["destinations"]["hooks"]["coordinator"].clone();
                start["path"] = json!("/v1/events/application-start-proof/submitted");
                start["hmacSha256KeyRef"] = json!("secret:file/application-key");
                config["destinations"]["hooks"]["application-start"] = start;
            }
            config
        };
        let rehearsal = service.root.join("rehearsal.yaml");
        document(&rehearsal, runtime(0, &service.root.join("empty-package")));
        let admin_url = service.root.join("admin-url");
        crate::support::private_file(&admin_url, service.admin_url.as_bytes());
        operator(
            &ctl,
            &[
                "provision".as_ref(),
                project.as_os_str(),
                "--runtime-config".as_ref(),
                rehearsal.as_os_str(),
                "--admin-url-file".as_ref(),
                admin_url.as_os_str(),
            ],
            &service.root.join("provision-rehearsal.log"),
        );
        let receipt = service.root.join("receipt.json");
        operator(
            &ctl,
            &[
                "test".as_ref(),
                project.as_os_str(),
                "--runtime-config".as_ref(),
                rehearsal.as_os_str(),
                "--credentials".as_ref(),
                service.root.join("credentials.yaml").as_os_str(),
                "--output".as_ref(),
                receipt.as_os_str(),
            ],
            &service.root.join("test.log"),
        );
        let build = service.root.join("build");
        operator(
            &ctl,
            &[
                "package".as_ref(),
                project.as_os_str(),
                "--test-receipt".as_ref(),
                receipt.as_os_str(),
                "--output".as_ref(),
                build.as_os_str(),
            ],
            &service.root.join("package.log"),
        );
        let live = service.root.join("live.yaml");
        let package = build.join("package");
        document(&live, runtime(1, &package));
        operator(
            &ctl,
            &[
                "provision".as_ref(),
                "--package".as_ref(),
                package.as_os_str(),
                "--runtime-config".as_ref(),
                live.as_os_str(),
                "--admin-url-file".as_ref(),
                admin_url.as_os_str(),
            ],
            &service.root.join("provision-live.log"),
        );
        drop((listener, metrics_listener));
        operator(
            &ctl,
            &[
                "apply".as_ref(),
                "--runtime-config".as_ref(),
                live.as_os_str(),
                "--package".as_ref(),
                package.as_os_str(),
                "--initial".as_ref(),
            ],
            &service.root.join("apply.log"),
        );
        crate::support::private_file(&service.root.join("service.log"), b"");
        service.base_url = format!("http://{address}");
        service.serve(&live).await;
        service
    }

    /// One empty fixture database, as a deployment hands it to BReg.
    async fn create_database(&self, admin: &tokio_postgres::Client, database: &str) {
        admin
            .batch_execute(&format!("CREATE DATABASE {database}"))
            .await
            .unwrap();
        let mut url = url::Url::parse(&self.admin_url).unwrap();
        url.set_path(&format!("/{database}"));
        let (owner, connection) = tokio_postgres::connect(url.as_str(), tokio_postgres::NoTls)
            .await
            .unwrap();
        let database_connection = tokio::spawn(connection);
        owner.batch_execute(&format!(
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC; GRANT CONNECT, TEMPORARY ON DATABASE {database} TO {}; GRANT CONNECT ON DATABASE {database} TO {}",
            self.roles[0], self.roles[1]
        )).await.unwrap();
        // This is deployment provisioning, not BReg runtime behavior.
        // It follows BReg postgres::roles::provision_managed_schemas.
        for schema in [
            "registry_internal",
            "registry_data",
            "registry_source",
            "registry_derived",
            "registry_context",
        ] {
            owner.batch_execute(&format!("CREATE SCHEMA {schema} AUTHORIZATION {}; REVOKE ALL ON SCHEMA {schema} FROM PUBLIC", self.roles[0])).await.unwrap();
        }
        database_connection.abort();
    }

    /// Start BReg with this runtime file and wait until it is ready.
    async fn serve(&mut self, runtime: &Path) {
        self.served.push(runtime.to_path_buf());
        let log_path = self.root.join("service.log");
        let log = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        self.child = Some(
            Command::new(binary("COORDINATOR_BREG_BIN"))
                .arg("--runtime-config")
                .arg(runtime)
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(Stdio::from(log))
                .spawn()
                .unwrap(),
        );
        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(
                self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "BReg exited; inspect {}",
                log_path.display()
            );
            if http
                .get(format!("{}/ready", self.base_url))
                .timeout(Duration::from_secs(2))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "BReg not ready; inspect {}",
                log_path.display()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Change the project, activate it as a successor and serve it at the same
    /// address. The change must need no reviewed migration.
    pub async fn activate(&mut self, change: fn(&mut Value)) {
        let ctl = binary("COORDINATOR_BREGCTL_BIN");
        let project = self.root.join("project");
        let source = project.join("registry.yaml");
        let mut registry = read(&source);
        change(&mut registry);
        document(&source, registry);

        // A successor is rehearsed on an empty database.
        let (admin, connection) = tokio_postgres::connect(&self.admin_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        let admin_connection = tokio::spawn(connection);
        let rehearsed = &self.databases[0];
        admin
            .batch_execute(&format!("DROP DATABASE {rehearsed} WITH (FORCE)"))
            .await
            .unwrap();
        self.create_database(&admin, rehearsed).await;
        admin_connection.abort();

        let live = self.served.last().unwrap().clone();
        let mut runtime = read(&live);
        let baseline = PathBuf::from(runtime["package"]["root"].as_str().unwrap());
        let step = |name: &str| {
            self.root
                .join(format!("successor-{}-{name}", self.served.len()))
        };
        let rehearsal = self.root.join("rehearsal.yaml");
        let admin_url = self.root.join("admin-url");
        operator(
            &ctl,
            &[
                "provision".as_ref(),
                project.as_os_str(),
                "--baseline-package".as_ref(),
                baseline.as_os_str(),
                "--runtime-config".as_ref(),
                rehearsal.as_os_str(),
                "--admin-url-file".as_ref(),
                admin_url.as_os_str(),
            ],
            &step("provision-rehearsal.log"),
        );
        let receipt = step("receipt.json");
        operator(
            &ctl,
            &[
                "test".as_ref(),
                project.as_os_str(),
                "--baseline-package".as_ref(),
                baseline.as_os_str(),
                "--runtime-config".as_ref(),
                rehearsal.as_os_str(),
                "--credentials".as_ref(),
                self.root.join("credentials.yaml").as_os_str(),
                "--output".as_ref(),
                receipt.as_os_str(),
            ],
            &step("test.log"),
        );
        let build = step("build");
        operator(
            &ctl,
            &[
                "package".as_ref(),
                project.as_os_str(),
                "--baseline-package".as_ref(),
                baseline.as_os_str(),
                "--test-receipt".as_ref(),
                receipt.as_os_str(),
                "--output".as_ref(),
                build.as_os_str(),
            ],
            &step("package.log"),
        );
        let package = build.join("package");
        operator(
            &ctl,
            &[
                "provision".as_ref(),
                "--package".as_ref(),
                package.as_os_str(),
                "--runtime-config".as_ref(),
                live.as_os_str(),
                "--admin-url-file".as_ref(),
                admin_url.as_os_str(),
            ],
            &step("provision-live.log"),
        );
        let (applied, successor) = (step("apply.log"), step("live.yaml"));
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        // Apply runs under the runtime file of the active package.
        operator(
            &ctl,
            &[
                "apply".as_ref(),
                "--runtime-config".as_ref(),
                live.as_os_str(),
                "--package".as_ref(),
                package.as_os_str(),
            ],
            &applied,
        );
        runtime["package"]["root"] = json!(package);
        document(&successor, runtime);
        self.serve(&successor).await;
    }

    /// The event contract BReg publishes for one hook, as an adopter reads it.
    pub fn hook_sample(&self, event: &str) -> Value {
        let log = self.root.join("hook-sample.json");
        operator(
            &binary("COORDINATOR_BREGCTL_BIN"),
            &[
                "hook".as_ref(),
                "sample".as_ref(),
                self.root.join("project").as_os_str(),
                "--event".as_ref(),
                event.as_ref(),
            ],
            &log,
        );
        let mut report: Value = serde_json::from_slice(&std::fs::read(log).unwrap()).unwrap();
        report["request"]["body"].take()
    }

    /// Stored hook deliveries by state, from the metrics an operator scrapes.
    /// States without a delivery are left out.
    pub async fn hook_deliveries(&self) -> Vec<(String, u64)> {
        let metrics = registry_platform_httputil::reqwest_client()
            .get(format!("http://{}/metrics", self.metrics.unwrap()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let counts: Vec<_> = metrics
            .lines()
            .filter_map(|line| line.strip_prefix("breg_hook_deliveries{state=\""))
            .map(|sample| sample.split_once("\"} ").unwrap())
            .map(|(state, count)| (state.to_owned(), count.parse().unwrap()))
            .collect();
        assert_eq!(counts.len(), 5, "BReg reports every delivery state");
        counts.into_iter().filter(|(_, count)| *count > 0).collect()
    }

    pub fn client(&self, issuer: &TestAuthorizationServer) -> BaseRegistryClient {
        self.client_at(issuer, &self.base_url)
    }

    pub fn client_at(
        &self,
        issuer: &TestAuthorizationServer,
        base_url: &str,
    ) -> BaseRegistryClient {
        let token = issuer.issue_access_token(
            "application-reader",
            "coordinator-reader",
            "urn:example:applications",
            "applications:read",
            chrono::Utc::now().timestamp() + 300,
        );
        Self::client_with(base_url, token)
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Independent test observer authenticates directly; the gateway still exchanges each inbound token"
    )]
    pub fn client_with(base_url: &str, token: String) -> BaseRegistryClient {
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(base_url.parse().unwrap())
                .with_token_provider(std::sync::Arc::new(StaticToken::new(token).unwrap()))
                .with_maximum_mutation_retries(0),
        )
        .unwrap()
    }

    pub fn finish(self) {
        let root = self.root.clone();
        drop(self);
        std::fs::remove_dir_all(root).unwrap();
    }
}

impl Drop for Breg {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let admin_url = self.admin_url.clone();
        let databases = self.databases.clone();
        let roles = self.roles.clone();
        // Cleanup also runs on assertion failure, on a separate runtime because
        // Drop can run inside Tokio. FORCE targets only generated fixture DBs.
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let (admin, connection) =
                        tokio_postgres::connect(&admin_url, tokio_postgres::NoTls).await?;
                    let task = tokio::spawn(connection);
                    for database in databases {
                        admin
                            .batch_execute(&format!(
                                "DROP DATABASE IF EXISTS {database} WITH (FORCE)"
                            ))
                            .await?;
                    }
                    admin.batch_execute(&drop_policy_roles(&roles[1])).await?;
                    for role in roles {
                        admin
                            .batch_execute(&format!("DROP ROLE IF EXISTS {role}"))
                            .await?;
                    }
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("fixture-owned BReg database cleanup failed");
        }
    }
}

pub struct LostResponse {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    pub base_url: String,
}

impl LostResponse {
    pub fn submit_proposal(origin: &str, proposal_id: &str) -> Self {
        Self::start_for(
            origin,
            &format!("/v1/proposals/{proposal_id}/submit?accessProfile=writer"),
            false,
        )
    }
    pub fn start_action(origin: &str, action: &str) -> Self {
        Self::start_action_for_profile(origin, action, "writer")
    }

    pub fn start_action_for_profile(origin: &str, action: &str, profile: &str) -> Self {
        Self::start_for(
            origin,
            &format!("/v1/actions/{action}?accessProfile={profile}"),
            false,
        )
    }

    pub fn observe_action(origin: &str) -> Self {
        Self::observe_action_for(origin, "update-item")
    }

    pub fn observe_action_for(origin: &str, action: &str) -> Self {
        Self::observe_action_for_profile(origin, action, "writer")
    }

    pub fn observe_action_for_profile(origin: &str, action: &str, profile: &str) -> Self {
        Self::start_for(
            origin,
            &format!("/v1/actions/{action}?accessProfile={profile}"),
            true,
        )
    }

    pub fn start_notice(origin: &str) -> Self {
        Self::start_for(origin, "/v1/messages", false)
    }

    pub fn start_appointment(origin: &str) -> Self {
        Self::start_for(origin, "/v1/appointments", false)
    }

    pub(crate) fn start_for(origin: &str, mutation_path: &str, observe_only: bool) -> Self {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/scripts/test-breg-action.py");
        let mut command = Command::new("python3");
        command
            .arg(script)
            .arg("--proxy-origin")
            .arg(origin)
            .arg("--mutation-path")
            .arg(mutation_path);
        if observe_only {
            command.arg("--observe-only");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut base_url = String::new();
        output.read_line(&mut base_url).unwrap();
        assert!(
            base_url.starts_with("http://127.0.0.1:"),
            "lost-response proxy starts"
        );
        Self {
            child,
            input,
            output,
            base_url: base_url.trim().into(),
        }
    }

    pub fn set_available(&mut self, available: bool) {
        let state = if available { "up" } else { "down" };
        writeln!(self.input, "{state}").unwrap();
        self.input.flush().unwrap();
        let mut reply = String::new();
        self.output.read_line(&mut reply).unwrap();
        assert_eq!(reply.trim(), state);
    }

    pub fn observations(&mut self) -> Value {
        writeln!(self.input, "observations").unwrap();
        self.input.flush().unwrap();
        let mut result = String::new();
        self.output.read_line(&mut result).unwrap();
        serde_json::from_str(&result).unwrap()
    }
}

impl Drop for LostResponse {
    fn drop(&mut self) {
        let _ = writeln!(self.input, "close");
        let _ = self.input.flush();
        let _ = self.child.wait();
    }
}

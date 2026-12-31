// SPDX-License-Identifier: Apache-2.0
//! An Evidence issuer changes its signing key while a run is open. The first
//! installation pins only the key before the change.
use super::{
    direct_http::{receive, Installation},
    size_limits::{activate, begin, command, stage, until, Paths},
    *,
};
use crate::evidence::{
    installation_fixture,
    tests::{
        clocks::{ahead, Issuer, EARLIER_KEY},
        project, round_project,
    },
};
use registry_breg_client::REGISTRY_RECORD_PROFILE_IDENTIFIER;
use tokio::{io::AsyncWriteExt, net::TcpListener};

/// The register of the submitted record. It answers its reader's two questions.
struct Register {
    listener: TcpListener,
    record: Value,
}

fn revision() -> String {
    cfg::sha256_uri(b"register")
}

impl Register {
    async fn start(subject: &Value) -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            record: json!({"subjectBinding":subject,"given":"synthetic","family":"synthetic",
                "birth":"2000-01-01","filedByIssuer":"https://identity.invalid","claim":"sub",
                "person":"private-applicant","filedAt":"2025-01-01T00:00:00Z"}),
        }
    }

    fn metadata(&self) -> Value {
        let (mut fields, mut names) = (Vec::new(), Vec::new());
        for (index, name) in self.record.as_object().unwrap().keys().enumerate() {
            let id = format!("field-{index}");
            let mut schema = json!({"type":"string"});
            if name == "birth" {
                schema["format"] = json!("date");
            }
            fields.push(json!({"id":id,"apiName":name,"label":name,"schema":schema,
                "required":true,"nullable":false,"readOnly":true,"removable":false}));
            names.push(id);
        }
        let filing = installation_fixture()["read"]["filingDigest"].clone();
        json!({"id":"source","version":"1.0.0","revision":revision(),"metadataVersion":"2",
            "recordTypes":[{"id":"request","datasetIdentifier":"data","route":"requests",
                "operations":[{"operation":"get","accessProfile":"granted"}],
                "readableFields":names,"schema":"/v1/schemas/request"}],
            "operations":[{"id":"records.request.get","method":"GET",
                "path":"/v1/records/requests/{record_id}","operation":"get",
                "sourceRecordType":"request","responseRecordType":"request",
                "accessProfile":"granted","requiredCapabilities":[],"recordTypeLabel":"Requests",
                "identifier":{"apiName":"id","location":"envelope"},"titleFields":[],
                "fields":fields,"readableFields":names,"readableRequestFields":[],
                "createWritableFields":[],"patchWritableFields":[],"selectors":[],"query":null,
                "request":{"queryParameters":["accessProfile","$select"]},
                "trustedFilingDigests":[filing]}]})
    }

    async fn serve(&self) {
        loop {
            let (mut socket, _) = self.listener.accept().await.unwrap();
            let head = receive(&mut socket).await;
            let target = head.split(' ').nth(1).unwrap();
            let path = target.split('?').next().unwrap();
            let (reply, headers) = if let Some(id) = path.strip_prefix("/v1/records/requests/") {
                let record = json!({"recordId":id,"revisionId":"4","domainData":self.record});
                let meta =
                    json!({"registryId":"source","datasetId":"data","recordTypeId":"request"});
                let link = format!("<{REGISTRY_RECORD_PROFILE_IDENTIFIER}>; rel=\"profile\", </v1/schemas/request>; rel=\"describedby\"");
                (
                    json!({"data":record,"meta":meta}),
                    format!("ETag: \"breg-record-4\"\r\nLink: {link}\r\n"),
                )
            } else {
                assert_eq!(path, "/v1/registry");
                (self.metadata(), String::new())
            };
            let reply = reply.to_string();
            let head = format!("HTTP/1.1 200 OK\r\ntraceparent: 00-0123456789abcdef0123456789abcdef-0123456789abcdef-01\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n", reply.len());
            socket.write_all((head + &reply).as_bytes()).await.unwrap();
        }
    }
}

/// One office whose procedure reads the submitted record and asks the issuer.
struct Office {
    installation: Installation,
    providers: Value,
}

impl Office {
    fn new(register: &Register, issuer: &Issuer, project: registry_flow_core::Project) -> Self {
        let provider = |alias: &str, listener: &TcpListener, operation: &str, variant: Value| {
            let contract = &project.plan.contracts[alias];
            json!({"provider":contract.provider,"audience":alias,"contractRef":format!("secret:file/{alias}.json"),
                "expectedDigest":project.plan.provider_digests[alias],
                "endpoint":format!("http://{}", listener.local_addr().unwrap()),
                "operations":{(operation):{"role":"worker","profile":"granted",
                    "tokenRef":"secret:file/token","attemptTimeoutMilliseconds":2000,
                    "variants":[variant]}}})
        };
        let read = json!({"settings":{},"register":{"source":"source","registryRevision":revision(),
            "read":{"recordType":"request","route":"requests","dataset":"data","recordId":"id",
                "revision":"version","status":"found",
                "fields":{"binding":"subjectBinding","given":"given","family":"family","birth":"birth"},
                "filing":{"subject":"filing","initiator":"applicant",
                    "issuer":"https://identity.invalid","principalClaim":"sub",
                    "issuerField":"filedByIssuer","claimField":"claim","subjectField":"person",
                    "firstSubmittedAt":"filedAt",
                    "subjectFields":["subjectBinding","given","family","birth"]}}}});
        let check = json!({"settings":{"evidence":"reviewed"}});
        let providers = json!({
            "book":provider("book", &register.listener, "read", read),
            "verifier":provider("verifier", &issuer.listener, "check", check)});
        let contracts = project.sources().clone();
        let installation = Installation::new(project, "worker", "breg");
        for (alias, name) in [("book", "breg.source"), ("verifier", "evidence.authority")] {
            let contract = &contracts[&format!("contracts/providers/{name}.json")];
            installation.write(&format!("{alias}.json"), contract);
        }
        installation.write("token", "synthetic");
        installation.write(
            "service.yaml",
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  worker: {actorKind: service, accessProfiles: {breg: [granted], evidence: [granted]}}
",
        );
        Self {
            installation,
            providers,
        }
    }

    /// An installation that pins these keys and revokes these IDs.
    fn deployment(&self, name: &str, keys: &[&Value], revoked: &[&Value]) -> Paths {
        let set = json!({"keys":keys}).to_string();
        let file = format!("{name}-keys");
        self.installation.write(&file, &set);
        let mut evidence = installation_fixture();
        evidence["jwksRef"] = json!(format!("secret:file/{file}"));
        evidence["jwksDigest"] = json!(cfg::sha256_uri(set.as_bytes()));
        evidence["revokedKeyIds"] = json!(revoked);
        let mut providers = self.providers.clone();
        providers["verifier"]["operations"]["check"]["variants"][0]["evidence"] = evidence;
        let token = self.installation.path("token");
        let file = format!("{name}.yaml");
        self.installation.write(
            &file,
            json!({"apiVersion":ENVELOPE_V2.api_version,"kind":ENVELOPE_V2.kind,
                "capabilityVersion":2,"providers":providers,"hooks":{},
                "secretProviders":{"file":{"root":token.parent().unwrap()}}})
            .to_string(),
        );
        (
            self.installation.runtime(name),
            self.installation.path(&file),
        )
    }
}

/// One run that was opened under the first installation, which pins only the
/// key before the change. The issuer already signs with the later key.
struct Case {
    _peers: tokio::runtime::Runtime,
    _keys: tempfile::TempDir,
    office: Office,
    first: Paths,
    before: Value,
    later: Value,
    run: uuid::Uuid,
}

impl Case {
    fn open() -> Self {
        let peers = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let keys = tempfile::tempdir().unwrap();
        let issuer = Arc::new(peers.block_on(Issuer::start(keys.path())));
        let register = Arc::new(peers.block_on(Register::start(&issuer.facts["subject"])));
        let office = Office::new(&register, &issuer, project(&installation_fixture(), None));
        let later = json!(issuer.key.public());
        peers.spawn(async move { register.serve().await });
        peers.spawn(async move { issuer.serve(ahead(0)).await });

        let before: Value = serde_json::from_str(EARLIER_KEY).unwrap();
        let first = office.deployment("first", &[&before], &[]);
        let input = json!({"id":uuid::Uuid::new_v4(),"version":4});
        let run = stage(begin(&first, "service", input));
        Self {
            _peers: peers,
            _keys: keys,
            office,
            first,
            before,
            later,
            run,
        }
    }

    /// Activate an installation with both keys. It revokes the later one if so
    /// asked.
    fn with_both(&self, name: &str, prior: &[Paths], revoked: bool) -> Paths {
        let refused = &[&self.later["kid"]][..usize::from(revoked)];
        let active = self
            .office
            .deployment(name, &[&self.before, &self.later], refused);
        stage(activate(&active, prior));
        active
    }

    /// Serve until the run has this state in the ledger.
    fn reaches(&self, active: &Paths, prior: &[Paths], state: &str, reason: Option<&str>) {
        stage(async {
            tokio::select! {
                ended = command(active, prior, |prior| Operation::Serve { prior }) => panic!("{ended}"),
                () = until(active, self.run, state, reason) => {}
            }
        });
    }

    fn is_held(&self, active: &Paths, prior: &[Paths]) {
        self.reaches(active, prior, "blocked", Some("untrusted-key"));
    }
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn an_evidence_round_uses_the_filing_read_before_the_merge() {
    stage(async {
        let keys = tempfile::tempdir().unwrap();
        let issuer = Issuer::start(keys.path()).await;
        let register = Register::start(&issuer.facts["subject"]).await;
        let office = Office::new(
            &register,
            &issuer,
            round_project(&installation_fixture(), true),
        );
        let paths = office.deployment("rounds", &[&json!(issuer.key.public())], &[]);
        let exercise = async {
            let input = json!({"id":uuid::Uuid::new_v4(),"version":4});
            let run = begin(&paths, "service", input).await;
            let db = load(&paths.0, &paths.1)
                .unwrap()
                .database(false)
                .await
                .unwrap();
            let session = db.protected_session().await.unwrap();
            tokio::select! {
                ended = command(&paths, &[], |prior| Operation::Serve { prior }) => panic!("{ended}"),
                () = until(&paths, run, "blocked", None) => {
                    let row = session.query_one("SELECT reason FROM flow_runs WHERE run_id=$1", &[&run]).await.unwrap();
                    panic!("the installed check was blocked: {:?}", row.get::<_, Option<String>>(0));
                }
                () = until(&paths, run, "completed", None) => {}
            }
            let row = session
                .query_one(
                    "SELECT outcome, e.request#>'{protected,occurrence,scope}', e.output->>'status',
                         filing.request#>'{protected,occurrence,scope}'
                     FROM flow_runs JOIN flow_effects e USING (run_id)
                     JOIN flow_effects filing USING (run_id)
                     WHERE run_id=$1 AND e.request#>>'{protected,step}'='check'
                     AND filing.request#>>'{protected,step}'='load'",
                    &[&run],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, &str>(0), "finish");
            assert_eq!(
                row.get::<_, Value>(1),
                json!([{"kind":"pass","site":"again","pass":1}])
            );
            assert_eq!(row.get::<_, &str>(2), "verified");
            assert_eq!(row.get::<_, Value>(3), json!([]));
        };
        tokio::select! {
            () = register.serve() => unreachable!(),
            () = issuer.serve(ahead(0)) => unreachable!(),
            () = exercise => {}
        }
    });
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn an_open_run_ends_with_an_answer_signed_by_the_later_key() {
    let case = Case::open();
    let prior = std::slice::from_ref(&case.first);
    let active = case.with_both("active", prior, false);
    case.reaches(&active, prior, "completed", None);
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn an_open_run_is_held_when_the_later_key_is_revoked() {
    let case = Case::open();
    let prior = std::slice::from_ref(&case.first);
    let active = case.with_both("active", prior, true);
    case.is_held(&active, prior);
}

/// The run was still open when the operator stopped trusting the later key.
#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn an_open_run_is_held_when_the_next_installation_revokes_the_later_key() {
    let case = Case::open();
    let trusted = case.with_both("trusted", std::slice::from_ref(&case.first), false);
    let prior = [case.first.clone(), trusted];
    let active = case.with_both("active", &prior, true);
    case.is_held(&active, &prior);
}

/// Only the active installation adds a key, not one that was active before.
#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn an_open_run_is_held_when_the_next_installation_drops_the_later_key() {
    let case = Case::open();
    let trusted = case.with_both("trusted", std::slice::from_ref(&case.first), false);
    let prior = [case.first.clone(), trusted];
    let active = case.office.deployment("active", &[&case.before], &[]);
    stage(activate(&active, &prior));
    case.is_held(&active, &prior);
}

/// Replace the ledger by a copy, or keep a copy of it. No host runs.
fn copy_ledger(from: &str, to: &str) {
    let mut url = url::Url::parse(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap()).unwrap();
    url.set_path("postgres");
    stage(async {
        let (client, connection) = tokio_postgres::connect(url.as_str(), tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        for sql in [
            format!("DROP DATABASE IF EXISTS \"{to}\" WITH (FORCE)"),
            format!("SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE datname='{from}'"),
            format!("CREATE DATABASE \"{to}\" TEMPLATE \"{from}\""),
        ] {
            client.batch_execute(&sql).await.unwrap();
        }
    });
}

/// The snapshot is older than the change. The later installation must be
/// activated in it again before a run trusts the later key.
#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL"]
fn a_restored_ledger_trusts_no_key_that_it_has_not_activated() {
    let case = Case::open();
    let url = url::Url::parse(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap()).unwrap();
    let ledger = url.path().trim_start_matches('/');
    let snapshot = format!("{ledger}_snapshot");
    copy_ledger(ledger, &snapshot);
    let prior = std::slice::from_ref(&case.first);
    let active = case.with_both("active", prior, false);

    copy_ledger(&snapshot, ledger);
    let served = stage(async {
        let cli = Cli {
            posture: Some("development".into()),
            runtime: active.0.clone(),
            command: Operation::Serve {
                prior: vec![case.first.0.clone()],
            },
        };
        run_with_prior(cli, &active.1, std::slice::from_ref(&case.first.1)).await
    });
    assert_eq!(served.err(), Some(Error::Incompatible));
    case.is_held(&case.first, &[]);
}

// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]

use async_trait::async_trait;
use futures::future::BoxFuture;
use registry_adapter::{
    payments::{
        config::{PaymentBinding, PaymentsConfig, RegistryOperation},
        model::{BillSnapshot, CollectionProviderCommand, PreparedRegistryAction},
        provider_mapping::ProviderAcceptance,
        registry::{BillState, BillView, RegistryPort},
        service::{PaymentService, ProviderPort, ProviderSubmission},
        store::{migrate, PaymentStore},
    },
    serve::Caller,
};
use registry_payment_protocol::{
    CollectionState, Money, PaymentProblemCode as Error, RequestCollection,
};
use registry_payment_simulator_connector::{ConnectorError, Observation};
use registry_platform_testing::ReservedPort;
use serde_json::{json, Map, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::oneshot;
use uuid::Uuid;

fn config() -> PaymentsConfig {
    serde_json::from_value(json!({"connections":[{
    "id":"fees","institutionId":"ministry","serviceId":"permit","allowedClients":["payment-service"],"requiredScope":"payments:collections",
    "binding":{"simulation":true,"currency":"USD","currencyScale":2,"providerCredentialRef":"secret:env/SIMULATOR_TOKEN","providerCredentialIdentity":"producer","replayWindowSeconds":3600,
      "provider":{"type":"simulator","connection":{"baseUrl":"http://127.0.0.1:8099/","tenant":"pilot","biller":"ministry","billerName":"Ministry","callbackUrl":"https://programme.example.test/callback","payerFiBic":"SIMBANK"}},
      "registry":{"baseUrl":"http://127.0.0.1:8080/","recordType":"service-fee-bill","recordRoute":"service-fee-bills","readProfile":"reporter","bindProfile":"binder","receiptProfile":"reporter","bindAction":"bind-payment-attempt","receiptAction":"record-payment-receipt","credentialRef":"secret:env/REPORTER_TOKEN","credentialIdentity":"payment-adapter"}
    }}]})).unwrap()
}
fn mifos_config() -> PaymentsConfig {
    let mut value = serde_json::to_value(config()).unwrap();
    value["connections"][0]["binding"]["simulation"] = json!(false);
    value["connections"][0]["binding"]["currency"] = json!("KES");
    value["connections"][0]["binding"]["provider"] = json!({
        "type": "mifos",
        "connection": {
            "channelBaseUrl": "https://channel.example.test/",
            "bulkBaseUrl": "https://bulk.example.test/",
            "operationsBaseUrl": "https://operations.example.test/",
            "tenant": "pilot",
            "paymentScheme": "mpesa"
        },
        "payer": {"financialAddressKey": "MSISDN", "payerIdKey": "ACCOUNTID"},
        "transactionType": {
            "scenario": "MPESA", "subScenario": "BUYGOODS",
            "initiator": "PAYEE", "initiatorType": "BUSINESS"
        }
    });
    serde_json::from_value(value).unwrap()
}
fn caller() -> Caller {
    Caller {
        reference: "workflow-service".into(),
        issuer: "https://issuer.example.test".into(),
        client_id: "payment-service".into(),
        scopes: vec!["payments:collections".into()],
        scope_claim: "scope".into(),
    }
}
fn bill() -> BillView {
    BillView {
        snapshot: BillSnapshot {
            bill_id: Uuid::new_v4(),
            bill_version: 1,
            bill_digest: "a".repeat(64),
            institution_id: "ministry".into(),
            service_id: "permit".into(),
            request_id: "request1".into(),
            tariff_id: "permit-fee".into(),
            tariff_version: 1,
            tariff_digest: "b".repeat(64),
            payer_id: "payer1".into(),
            payer_financial_address: "synthetic-payer".into(),
            money: Money {
                value: "25.00".into(),
                currency: "USD".into(),
                scale: 2,
            },
            simulation: true,
        },
        state: BillState::DueUnbound,
        attempt_id: None,
        binding_revision: None,
        payer_decision: None,
        receipt_id: None,
        provider_reference: None,
        receipt_digest: None,
    }
}

struct Registry {
    pool: deadpool_postgres::Pool,
    conflicting_readback: AtomicBool,
    decision_keys: Mutex<Vec<String>>,
    bill: Mutex<BillView>,
    /// Another request, which runs to its end before the first read returns.
    overtaken_by: Mutex<Option<BoxFuture<'static, ()>>>,
    fail_read: AtomicBool,
    lose_bind: AtomicBool,
    lose_report: AtomicBool,
    fail_invoke: AtomicBool,
    binds: AtomicUsize,
    reports: AtomicUsize,
    /// The logical identity each prepare and invoke acted as, by operation.
    identities: Mutex<Vec<(&'static str, String)>>,
}

impl Registry {
    fn act_as(&self, binding: &PaymentBinding, operation: RegistryOperation) {
        let (_, identity) = binding.registry.credential(operation).unwrap();
        self.identities
            .lock()
            .unwrap()
            .push((operation.as_str(), identity.to_owned()));
    }
}
#[async_trait]
impl RegistryPort for Registry {
    async fn read_bill(&self, _: &PaymentBinding, id: Uuid) -> Result<BillView, Error> {
        let other = self.overtaken_by.lock().unwrap().take();
        if let Some(other) = other {
            other.await;
        }
        if self.fail_read.swap(false, Ordering::SeqCst) {
            return Err(Error::Unavailable);
        }
        let bill = self.bill.lock().unwrap().clone();
        assert_eq!(id, bill.snapshot.bill_id);
        Ok(bill)
    }
    async fn prepare(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        key: &str,
        inputs: Map<String, Value>,
    ) -> Result<PreparedRegistryAction, Error> {
        self.act_as(binding, operation);
        Ok(PreparedRegistryAction {
            action: match operation {
                RegistryOperation::Bind => "bind",
                RegistryOperation::Receipt => "report",
                RegistryOperation::Failure => "report-decision",
                RegistryOperation::Read => unreachable!(),
            }
            .into(),
            key: key.into(),
            evidence: serde_json::to_string(&inputs).unwrap(),
            inputs,
        })
    }
    async fn invoke(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        prepared: &PreparedRegistryAction,
    ) -> Result<(), Error> {
        self.act_as(binding, operation);
        if operation == RegistryOperation::Failure {
            self.decision_keys
                .lock()
                .unwrap()
                .push(prepared.key.clone());
        }
        if self.fail_invoke.swap(false, Ordering::SeqCst) {
            return Err(Error::Unavailable);
        }
        assert_eq!(
            serde_json::from_str::<Map<String, Value>>(&prepared.evidence).unwrap(),
            prepared.inputs
        );
        let mut bill = self.bill.lock().unwrap();
        assert_eq!(prepared.inputs["billId"], json!(bill.snapshot.bill_id));
        if operation == RegistryOperation::Failure {
            assert_eq!(prepared.inputs["paymentAttemptId"], json!(bill.attempt_id));
            assert_eq!(
                prepared.inputs["providerBindingRevision"],
                json!(bill.binding_revision)
            );
            assert!(bill.payer_decision.is_none());
            bill.payer_decision = Some(prepared.inputs["payerDecision"].as_str().unwrap().into());
            if self.conflicting_readback.swap(false, Ordering::SeqCst) {
                bill.receipt_id = Some("unexpected-receipt".into());
            }
            if self.lose_report.swap(false, Ordering::SeqCst) {
                self.fail_read.store(true, Ordering::SeqCst);
                return Err(Error::OutcomeUnknown);
            }
            return Ok(());
        }
        assert_eq!(prepared.inputs["amountMinor"], json!(2500));
        if operation == RegistryOperation::Receipt {
            self.reports.fetch_add(1, Ordering::SeqCst);
            assert_eq!(bill.state, BillState::AttemptBound);
            bill.state = BillState::Paid;
            bill.receipt_id = Some(prepared.inputs["paymentReceiptId"].as_str().unwrap().into());
            bill.provider_reference = Some(
                prepared.inputs["providerReference"]
                    .as_str()
                    .unwrap()
                    .into(),
            );
            bill.receipt_digest = Some(prepared.inputs["receiptDigest"].as_str().unwrap().into());
            if self.lose_report.swap(false, Ordering::SeqCst) {
                self.fail_read.store(true, Ordering::SeqCst);
                return Err(Error::OutcomeUnknown);
            }
        } else {
            self.binds.fetch_add(1, Ordering::SeqCst);
            assert_eq!(bill.state, BillState::DueUnbound);
            bill.state = BillState::AttemptBound;
            bill.attempt_id =
                Some(serde_json::from_value(prepared.inputs["paymentAttemptId"].clone()).unwrap());
            bill.binding_revision = Some(
                prepared.inputs["providerBindingRevision"]
                    .as_str()
                    .unwrap()
                    .into(),
            );
            if self.lose_bind.swap(false, Ordering::SeqCst) {
                self.fail_read.store(true, Ordering::SeqCst);
                return Err(Error::OutcomeUnknown);
            }
        }
        Ok(())
    }
}
struct Provider {
    registry: Arc<Registry>,
    commands: Mutex<Vec<CollectionProviderCommand>>,
    tenants: Mutex<Vec<String>>,
    return_urls: Mutex<Vec<Option<String>>>,
    lose_ack: AtomicBool,
    confirmed: AtomicBool,
    failed: AtomicBool,
    sends: AtomicUsize,
    /// The next send reports that it has begun and then waits for its answer.
    pause: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}
#[async_trait]
impl ProviderPort for Provider {
    async fn submit(
        &self,
        binding: &PaymentBinding,
        command: &CollectionProviderCommand,
    ) -> Result<ProviderSubmission, ConnectorError> {
        assert_eq!(
            self.registry.bill.lock().unwrap().state,
            BillState::AttemptBound,
            "binding must commit before provider dispatch"
        );
        self.sends.fetch_add(1, Ordering::SeqCst);
        let pause = self.pause.lock().unwrap().take();
        if let Some((sending, may_answer)) = pause {
            sending.send(()).unwrap();
            may_answer.await.unwrap();
        }
        self.tenants.lock().unwrap().push(provider_tenant(binding));
        if let registry_adapter::payments::config::CollectionProvider::Simulator { connection } =
            binding.provider(development().as_ref()).unwrap()
        {
            self.return_urls
                .lock()
                .unwrap()
                .push(connection.return_url.clone());
        }
        let mut commands = self.commands.lock().unwrap();
        if !commands.contains(command) {
            commands.push(command.clone());
        }
        if self.lose_ack.swap(false, Ordering::SeqCst) {
            return Err(ConnectorError::Unknown);
        }
        let transfer_id = match command {
            CollectionProviderCommand::Simulator(command) => format!("transfer-{}", command.rtp_id),
            CollectionProviderCommand::Mifos(command) => {
                format!("transfer-{}", command.correlation_id)
            }
            CollectionProviderCommand::Http(_) => return Err(ConnectorError::Configuration),
        };
        Ok(ProviderSubmission {
            transfer_id,
            acceptance: None,
        })
    }
    async fn observe(
        &self,
        binding: &PaymentBinding,
        _: &CollectionProviderCommand,
        _: &str,
        _: Option<&ProviderAcceptance>,
    ) -> Result<Observation, ConnectorError> {
        self.tenants.lock().unwrap().push(provider_tenant(binding));
        let confirmed = self.confirmed.load(Ordering::SeqCst);
        let failed = self.failed.load(Ordering::SeqCst);
        Ok(Observation {
            state: if failed {
                CollectionState::Failed
            } else if confirmed {
                CollectionState::Confirmed
            } else {
                CollectionState::Pending
            },
            provider_reference: confirmed.then(|| "SIM-payment-1".into()),
            failure_reason: failed.then(|| "payer-rejected".into()),
            observed_at: 1,
        })
    }
}

fn provider_tenant(binding: &PaymentBinding) -> String {
    match binding.provider(development().as_ref()).unwrap() {
        registry_adapter::payments::config::CollectionProvider::Simulator { connection } => {
            connection.tenant.clone()
        }
        registry_adapter::payments::config::CollectionProvider::Mifos { connection, .. } => {
            connection.tenant.clone()
        }
        registry_adapter::payments::config::CollectionProvider::Http { settings, .. } => settings
            .get("tenant")
            .and_then(Value::as_str)
            .unwrap_or("http")
            .to_owned(),
    }
}
async fn setup() -> (PaymentStore, Arc<Registry>, Arc<Provider>) {
    let url = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("postgres-test requires ADAPTER_TEST_DATABASE_URL");
    let manager = deadpool_postgres::Manager::new(url.parse().unwrap(), tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager)
        .max_size(24)
        .build()
        .unwrap();
    {
        let mut client = pool.get().await.unwrap();
        migrate(&mut client).await.unwrap();
    }
    let store = PaymentStore::new(
        pool.clone(),
        format!("payment-service-{}", Uuid::new_v4()),
        registry_platform_config::Posture::Development,
    )
    .with_development(development());
    let registry = Arc::new(Registry {
        pool,
        conflicting_readback: AtomicBool::new(false),
        decision_keys: Mutex::new(Vec::new()),
        bill: Mutex::new(bill()),
        overtaken_by: Mutex::default(),
        fail_read: AtomicBool::new(false),
        lose_bind: AtomicBool::new(false),
        lose_report: AtomicBool::new(false),
        fail_invoke: AtomicBool::new(false),
        binds: AtomicUsize::new(0),
        reports: AtomicUsize::new(0),
        identities: Mutex::new(Vec::new()),
    });
    let provider = Arc::new(Provider {
        registry: registry.clone(),
        commands: Mutex::new(Vec::new()),
        tenants: Mutex::new(Vec::new()),
        return_urls: Mutex::new(Vec::new()),
        lose_ack: AtomicBool::new(false),
        confirmed: AtomicBool::new(false),
        failed: AtomicBool::new(false),
        sends: AtomicUsize::new(0),
        pause: Mutex::default(),
    });
    (store, registry, provider)
}

async fn decision_events(registry: &Registry, attempt: Uuid) -> Vec<String> {
    registry.pool.get().await.unwrap()
        .query("SELECT kind FROM adapter_payment_events WHERE attempt_id=$1 AND kind LIKE 'decision.%' ORDER BY sequence", &[&attempt])
        .await.unwrap().iter().map(|row| row.get(0)).collect()
}

#[tokio::test]
async fn a_conflicting_receipt_on_decision_readback_never_completes_the_report() {
    let (store, registry, provider) = setup().await;
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service =
        PaymentService::new(decision_config(), store, registry.clone(), provider.clone()).unwrap();
    let accepted = service
        .request("fees", &caller(), "first", &request)
        .await
        .unwrap();
    provider.failed.store(true, Ordering::SeqCst);
    service
        .read("fees", &caller(), accepted.collection_id)
        .await
        .unwrap();
    registry.conflicting_readback.store(true, Ordering::SeqCst);
    for key in ["retry", "fresh"] {
        assert_eq!(
            service
                .request("fees", &caller(), key, &request)
                .await
                .unwrap_err(),
            Error::Conflict
        );
    }
    assert_eq!(
        decision_events(&registry, accepted.collection_id).await,
        ["decision.prepared"]
    );
}

/// The other request saves and binds its attempt after this one has found no
/// attempt and before it reads the bill. It sends the attempt, or it stops after
/// the bind and leaves the send to this one.
#[tokio::test]
async fn an_overtaken_request_continues_with_the_saved_collection() {
    for stops_after_bind in [false, true] {
        let (store, registry, provider) = setup().await;
        let request = RequestCollection {
            bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
            bill_version: 1,
        };
        let service = || {
            PaymentService::new(config(), store.clone(), registry.clone(), provider.clone())
                .unwrap()
        };
        registry.lose_bind.store(stops_after_bind, Ordering::SeqCst);
        let first: BoxFuture<'static, ()> = {
            let (service, provider) = (service(), provider.clone());
            let request = request.clone();
            Box::pin(async move {
                let answer = service.request("fees", &caller(), "first", &request).await;
                if stops_after_bind {
                    assert_eq!(answer.unwrap_err(), Error::OutcomeUnknown);
                    assert_eq!(provider.sends.load(Ordering::SeqCst), 0);
                } else {
                    answer.unwrap();
                }
            })
        };
        *registry.overtaken_by.lock().unwrap() = Some(first);

        let second = service()
            .request("fees", &caller(), "second", &request)
            .await
            .unwrap();

        assert_eq!(
            registry.bill.lock().unwrap().attempt_id,
            Some(second.collection_id)
        );
        assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
        assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
    }
}

/// The other request has bound the bill and still waits for the provider, so it
/// holds the lock of the collection.
#[tokio::test]
async fn a_request_that_meets_a_collection_at_work_can_be_repeated() {
    let (store, registry, provider) = setup().await;
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service = || {
        PaymentService::new(config(), store.clone(), registry.clone(), provider.clone()).unwrap()
    };
    let (start, started) = oneshot::channel();
    let (sending, is_sending) = oneshot::channel();
    let (go_on, may_answer) = oneshot::channel();
    *provider.pause.lock().unwrap() = Some((sending, may_answer));
    *registry.overtaken_by.lock().unwrap() = Some(Box::pin(async move {
        start.send(()).unwrap();
        is_sending.await.unwrap();
    }));

    let (first, second) = (service(), service());
    let caller = caller();
    let (first, met) = tokio::join!(
        async {
            started.await.unwrap();
            first.request("fees", &caller, "first", &request).await
        },
        async {
            let answer = second.request("fees", &caller, "second", &request).await;
            go_on.send(()).unwrap();
            answer
        }
    );
    assert_eq!(met.unwrap_err(), Error::Unavailable);
    let repeated = second
        .request("fees", &caller, "second", &request)
        .await
        .unwrap();

    assert_eq!(repeated, first.unwrap());
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_bill_bound_to_an_unknown_attempt_is_refused() {
    let (store, registry, provider) = setup().await;
    let request = {
        let mut bill = registry.bill.lock().unwrap();
        bill.state = BillState::AttemptBound;
        bill.attempt_id = Some(Uuid::new_v4());
        bill.binding_revision = Some("another-revision".into());
        RequestCollection {
            bill_id: bill.snapshot.bill_id,
            bill_version: 1,
        }
    };
    let service = PaymentService::new(config(), store, registry.clone(), provider.clone()).unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "only", &request)
            .await
            .unwrap_err(),
        Error::Conflict
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 0);
}

fn decision_config() -> PaymentsConfig {
    let mut config = config();
    config.connections[0].binding.registry.failure_report = Some(serde_json::from_value(json!({
        "action":"report-decision","profile":"decisions","credentialRef":"secret:env/DECISION_TOKEN","credentialIdentity":"decision-reporter"
    })).unwrap());
    config
}

#[tokio::test]
async fn retry_reports_only_the_retained_failure_and_recovers_a_lost_acknowledgement() {
    let (store, registry, provider) = setup().await;
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let mut config = decision_config();
    let service = PaymentService::new(
        config.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    let accepted = service
        .request("fees", &caller(), "first", &request)
        .await
        .unwrap();
    service
        .read("fees", &caller(), accepted.collection_id)
        .await
        .unwrap();
    service
        .request("fees", &caller(), "pending", &request)
        .await
        .unwrap();
    provider.failed.store(true, Ordering::SeqCst);
    service
        .read("fees", &caller(), accepted.collection_id)
        .await
        .unwrap();
    assert!(registry.bill.lock().unwrap().payer_decision.is_none());
    registry.fail_invoke.store(true, Ordering::SeqCst);
    assert_eq!(
        service
            .request("fees", &caller(), "retry", &request)
            .await
            .unwrap_err(),
        Error::Unavailable
    );
    drop(service);
    config.connections[0].binding.registry.failure_report = None;
    let restarted = PaymentService::new(
        config.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    registry.lose_report.store(true, Ordering::SeqCst);
    assert_eq!(
        restarted
            .request("fees", &caller(), "retry", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    drop(restarted);
    let recovered = PaymentService::new(config, store, registry.clone(), provider.clone()).unwrap();
    assert_eq!(
        recovered
            .request("fees", &caller(), "retry", &request)
            .await
            .unwrap(),
        accepted
    );
    registry.fail_read.store(true, Ordering::SeqCst);
    assert_eq!(
        recovered
            .request("fees", &caller(), "fresh", &request)
            .await
            .unwrap(),
        accepted
    );
    assert!(registry.fail_read.load(Ordering::SeqCst));
    let key = format!("payment-decision-{}", accepted.collection_id);
    assert_eq!(*registry.decision_keys.lock().unwrap(), [key.clone(), key]);
    assert_eq!(
        decision_events(&registry, accepted.collection_id).await,
        ["decision.prepared", "decision.recovered"]
    );
    assert_eq!(
        registry.bill.lock().unwrap().payer_decision.as_deref(),
        Some("payer-rejected")
    );
    assert_eq!(
        registry
            .identities
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, identity)| *op == "failure" && identity == "decision-reporter")
            .count(),
        3
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
    assert_eq!(registry.reports.load(Ordering::SeqCst), 0);
    assert_eq!(registry.bill.lock().unwrap().state, BillState::AttemptBound);
}

#[tokio::test]
async fn definitive_failure_never_releases_the_bill_for_another_collection() {
    let (store, registry, provider) = setup().await;
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service =
        PaymentService::new(config(), store.clone(), registry.clone(), provider.clone()).unwrap();
    let accepted = service
        .request("fees", &caller(), "first", &request)
        .await
        .unwrap();
    provider.failed.store(true, Ordering::SeqCst);
    assert_eq!(
        service
            .read("fees", &caller(), accepted.collection_id)
            .await
            .unwrap()
            .state,
        CollectionState::Failed
    );
    drop(service);
    let recovered =
        PaymentService::new(config(), store, registry.clone(), provider.clone()).unwrap();
    for key in ["first", "different-workflow-key"] {
        assert_eq!(
            recovered
                .request("fees", &caller(), key, &request)
                .await
                .unwrap(),
            accepted
        );
    }
    assert!(recovered
        .record_receipt("fees", &caller(), "report", accepted.collection_id)
        .await
        .is_err());
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
    assert_eq!(provider.commands.lock().unwrap().len(), 1);
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert_eq!(registry.reports.load(Ordering::SeqCst), 0);
    assert_eq!(registry.bill.lock().unwrap().state, BillState::AttemptBound);
}

#[tokio::test]
async fn lost_bind_provider_and_receipt_responses_recover_without_new_effects() {
    let (store, registry, provider) = setup().await;
    registry.lose_bind.store(true, Ordering::SeqCst);
    provider.lose_ack.store(true, Ordering::SeqCst);
    registry.lose_report.store(true, Ordering::SeqCst);
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service =
        PaymentService::new(config(), store.clone(), registry.clone(), provider.clone()).unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "request-key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 0);
    let id = store
        .find_bill("ministry", "permit", request.bill_id, 1)
        .await
        .unwrap()
        .unwrap()
        .id;
    assert_eq!(
        service.read("fees", &caller(), id).await.unwrap().state,
        CollectionState::Unknown
    );
    assert_eq!(
        service
            .request_receipt("fees", &caller(), "request-key", &request)
            .await
            .unwrap_err(),
        Error::ReceiptUnresolved
    );
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert_eq!(
        provider.sends.load(Ordering::SeqCst),
        0,
        "reads never dispatch"
    );
    drop(service);
    let mut changed = config();
    let mut provider_binding =
        serde_json::to_value(&changed.connections[0].binding.provider).unwrap();
    provider_binding["connection"]["tenant"] = json!("new-tenant");
    changed.connections[0].binding.provider = serde_json::from_value(provider_binding).unwrap();
    let service = PaymentService::new(
        changed.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "request-key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    drop(service);
    let service = PaymentService::new(
        changed.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    let accepted = service
        .request("fees", &caller(), "request-key", &request)
        .await
        .unwrap();
    assert_eq!(accepted.collection_id, id);
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert_eq!(provider.sends.load(Ordering::SeqCst), 2);
    assert_eq!(provider.commands.lock().unwrap().len(), 1);
    assert_eq!(
        service
            .request("fees", &caller(), "another-run", &request)
            .await
            .unwrap(),
        accepted
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 2);
    assert_eq!(
        service
            .request_receipt("fees", &caller(), "request-key", &request)
            .await
            .unwrap(),
        accepted
    );
    assert_eq!(
        service.read("fees", &caller(), id).await.unwrap().state,
        CollectionState::Pending
    );
    assert_eq!(
        service
            .record_receipt("fees", &caller(), "receipt-key", id)
            .await
            .unwrap_err(),
        Error::Conflict
    );
    assert_eq!(registry.reports.load(Ordering::SeqCst), 0);
    provider.confirmed.store(true, Ordering::SeqCst);
    assert_eq!(
        service.read("fees", &caller(), id).await.unwrap().state,
        CollectionState::Confirmed
    );
    assert_eq!(
        service
            .record_receipt("fees", &caller(), "receipt-key", id)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    drop(service);
    let service =
        PaymentService::new(changed, store.clone(), registry.clone(), provider.clone()).unwrap();
    let receipt = service
        .record_receipt("fees", &caller(), "receipt-key", id)
        .await
        .unwrap();
    assert!(receipt.simulation);
    assert_eq!(receipt.provider_reference, "SIM-payment-1");
    assert_eq!(registry.reports.load(Ordering::SeqCst), 1);
    assert_eq!(
        service
            .record_receipt("fees", &caller(), "another-report-key", id)
            .await
            .unwrap(),
        receipt
    );
    assert_eq!(registry.reports.load(Ordering::SeqCst), 1);
    assert!(
        provider
            .tenants
            .lock()
            .unwrap()
            .iter()
            .all(|s| s == "pilot"),
        "old attempts use the original tenant after config change"
    );
    let mut other = caller();
    other.reference = "different-service".into();
    assert_eq!(
        service.read("fees", &other, id).await.unwrap_err(),
        Error::NotFound
    );
    other = caller();
    other.scopes.clear();
    assert_eq!(
        service.read("fees", &other, id).await.unwrap_err(),
        Error::Forbidden
    );
    let changed_request = RequestCollection {
        bill_id: Uuid::new_v4(),
        bill_version: 1,
    };
    assert_eq!(
        service
            .request("fees", &caller(), "request-key", &changed_request)
            .await
            .unwrap_err(),
        Error::Conflict
    );
}

#[tokio::test]
async fn uncertain_attempt_is_held_after_its_original_replay_window() {
    let (store, registry, provider) = setup().await;
    provider.lose_ack.store(true, Ordering::SeqCst);
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service =
        PaymentService::new(config(), store.clone(), registry.clone(), provider.clone()).unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    let mut saved = store
        .find_bill("ministry", "permit", request.bill_id, 1)
        .await
        .unwrap()
        .unwrap();
    saved.first_send_at = Some(time::OffsetDateTime::now_utc().unix_timestamp() - 3601);
    store.save(&saved, "test.clock-advanced").await.unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::RecoveryHeld
    );
    assert_eq!(
        service
            .request("fees", &caller(), "fresh-run", &request)
            .await
            .unwrap_err(),
        Error::RecoveryHeld
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
    assert_eq!(provider.commands.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_service_refuses_live_collection_connections() {
    let (store, registry, provider) = setup().await;
    for config in [
        mifos_config(),
        second_provider_config("http://127.0.0.1:9/", b"second-provider-pack"),
    ] {
        assert!(matches!(
            PaymentService::new(config, store.clone(), registry.clone(), provider.clone()),
            Err(Error::Unavailable)
        ));
    }
}

fn generic_provider_config(origin: &str, pack_bytes: &[u8], id: &str) -> PaymentsConfig {
    serde_json::from_value(json!({"connections":[{
        "id":"fees","institutionId":"ministry","serviceId":"permit",
        "allowedClients":["payment-service"],"requiredScope":"payments:collections",
        "binding":{
          "providerPack":{"id":id,"version":"1","digest":registry_platform_config::sha256_uri(pack_bytes)},
          "simulation":false,"currency":"KES","currencyScale":2,
          "providerCredentialRef":"secret:file/provider-token","providerCredentialIdentity":"second-provider-operator",
          "replayWindowSeconds":3600,
          "provider":{"type":"http","submitBaseUrl":origin,"statusBaseUrl":origin,"settings":{"tenant":"pilot-beta"}},
          "registry":{"baseUrl":"http://127.0.0.1:8080/","recordType":"service-fee-bill","recordRoute":"service-fee-bills","readProfile":"reporter","bindProfile":"binder","receiptProfile":"reporter","bindAction":"bind-payment-attempt","receiptAction":"record-payment-receipt","credentialRef":"secret:env/UNUSED_REGISTRY_TOKEN","credentialIdentity":"payment-adapter"}
        }}]})).unwrap()
}

fn second_provider_config(origin: &str, pack_bytes: &[u8]) -> PaymentsConfig {
    generic_provider_config(origin, pack_bytes, "second-provider")
}

fn development() -> Option<registry_platform_config::DevelopmentWitness> {
    use registry_adapter::payments::config::{API_VERSION, KIND};
    use registry_platform_config::{
        DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
    };
    let loader = RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: API_VERSION,
            kind: KIND,
        },
        DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        },
    );
    loader
        .parse_str::<PaymentsConfig>(
            &format!("apiVersion: {API_VERSION}\nkind: {KIND}\nconnections: []\n"),
            |_| None,
        )
        .unwrap()
        .development
}

fn split_config(binder: &str, reporter: &str) -> PaymentsConfig {
    let mut value = serde_json::to_value(config()).unwrap();
    let registry = &mut value["connections"][0]["binding"]["registry"];
    registry["bindCredential"] =
        json!({"credentialRef": "secret:env/BINDER_TOKEN", "credentialIdentity": binder});
    registry["receiptCredential"] =
        json!({"credentialRef": "secret:env/RECEIPT_TOKEN", "credentialIdentity": reporter});
    serde_json::from_value(value).unwrap()
}

fn acted(registry: &Registry) -> Vec<(&'static str, String)> {
    registry.identities.lock().unwrap().clone()
}

#[tokio::test]
async fn binding_and_receipt_act_as_their_own_recorded_identities_across_restarts() {
    let (store, registry, provider) = setup().await;
    registry.lose_bind.store(true, Ordering::SeqCst);
    registry.lose_report.store(true, Ordering::SeqCst);
    provider.lose_ack.store(true, Ordering::SeqCst);
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let configured = split_config("payment-binder", "payment-reporter");
    let service = PaymentService::new(
        configured.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown,
        "the bind acknowledgement is lost"
    );
    drop(service);
    // A restart whose shared pair now names another identity keeps the
    // binder recorded in the attempt for the binding operation.
    let mut restarted = configured.clone();
    restarted.connections[0]
        .binding
        .registry
        .credential_identity = "rotated-shared".into();
    let service = PaymentService::new(
        restarted.clone(),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown,
        "the provider acknowledgement is lost"
    );
    let accepted = service
        .request("fees", &caller(), "key", &request)
        .await
        .unwrap();
    provider.confirmed.store(true, Ordering::SeqCst);
    service
        .read("fees", &caller(), accepted.collection_id)
        .await
        .unwrap();
    assert_eq!(
        service
            .record_receipt("fees", &caller(), "receipt", accepted.collection_id)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown,
        "the receipt acknowledgement is lost"
    );
    drop(service);
    let service =
        PaymentService::new(restarted, store, registry.clone(), provider.clone()).unwrap();
    let receipt = service
        .record_receipt("fees", &caller(), "receipt", accepted.collection_id)
        .await
        .unwrap();
    assert!(receipt.simulation);
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert_eq!(registry.reports.load(Ordering::SeqCst), 1);
    assert_eq!(
        provider.commands.lock().unwrap().len(),
        1,
        "one provider effect"
    );
    assert_eq!(
        acted(&registry),
        [
            ("bind", "payment-binder".to_owned()),
            ("bind", "payment-binder".to_owned()),
            ("receipt", "payment-reporter".to_owned()),
            ("receipt", "payment-reporter".to_owned()),
        ]
    );
}

#[tokio::test]
async fn a_binding_retry_keeps_its_recorded_identity_after_the_connection_changes() {
    let (store, registry, provider) = setup().await;
    registry.fail_invoke.store(true, Ordering::SeqCst);
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service = PaymentService::new(
        split_config("payment-binder", "payment-reporter"),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::Unavailable
    );
    assert_eq!(registry.bill.lock().unwrap().state, BillState::DueUnbound);
    drop(service);
    registry.fail_invoke.store(false, Ordering::SeqCst);
    let service = PaymentService::new(
        split_config("another-binder", "payment-reporter"),
        store,
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    service
        .request("fees", &caller(), "key", &request)
        .await
        .unwrap();
    assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    assert!(
        acted(&registry)
            .iter()
            .all(|(operation, identity)| *operation == "bind" && identity == "payment-binder"),
        "the retry runs under the identity the attempt recorded"
    );
}

#[tokio::test]
async fn a_receipt_retry_keeps_its_recorded_identity_after_the_connection_changes() {
    let (store, registry, provider) = setup().await;
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service = PaymentService::new(
        split_config("payment-binder", "payment-reporter"),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    let accepted = service
        .request("fees", &caller(), "key", &request)
        .await
        .unwrap();
    provider.confirmed.store(true, Ordering::SeqCst);
    service
        .read("fees", &caller(), accepted.collection_id)
        .await
        .unwrap();
    registry.fail_invoke.store(true, Ordering::SeqCst);
    assert_eq!(
        service
            .record_receipt("fees", &caller(), "receipt", accepted.collection_id)
            .await
            .unwrap_err(),
        Error::Unavailable
    );
    drop(service);
    registry.fail_invoke.store(false, Ordering::SeqCst);
    let service = PaymentService::new(
        split_config("payment-binder", "another-reporter"),
        store,
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    service
        .record_receipt("fees", &caller(), "receipt", accepted.collection_id)
        .await
        .unwrap();
    assert_eq!(registry.reports.load(Ordering::SeqCst), 1);
    assert!(
        acted(&registry)
            .iter()
            .filter(|(operation, _)| *operation == "receipt")
            .all(|(_, identity)| identity == "payment-reporter"),
        "the retry runs under the identity the attempt recorded"
    );
}

fn with_return_url(url: &str) -> PaymentsConfig {
    let mut value = serde_json::to_value(config()).unwrap();
    value["connections"][0]["binding"]["provider"]["connection"]["returnUrl"] = json!(url);
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn a_provider_retry_sends_the_return_url_of_the_original_configuration() {
    let (store, registry, provider) = setup().await;
    provider.lose_ack.store(true, Ordering::SeqCst);
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let service = PaymentService::new(
        with_return_url("https://portal.example.test/first"),
        store.clone(),
        registry.clone(),
        provider.clone(),
    )
    .unwrap();
    assert_eq!(
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap_err(),
        Error::OutcomeUnknown
    );
    drop(service);
    for current in [
        with_return_url("https://portal.example.test/second"),
        config(),
    ] {
        let service =
            PaymentService::new(current, store.clone(), registry.clone(), provider.clone())
                .unwrap();
        service
            .request("fees", &caller(), "key", &request)
            .await
            .unwrap();
    }
    assert_eq!(
        *provider.return_urls.lock().unwrap(),
        [
            Some("https://portal.example.test/first".to_owned()),
            Some("https://portal.example.test/first".to_owned()),
        ],
        "the retry resends the persisted return URL; the accepted retry is not resent"
    );
}

const RETURN_URL: &str = "https://portal.example.test/payments/return";

/// One `payment-simulator serve` under uv, stopped when dropped.
struct PythonSimulator {
    child: std::process::Child,
    port: u16,
    token: String,
    _state: tempfile::TempDir,
    _port: ReservedPort,
}

impl Drop for PythonSimulator {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            eprintln!("stopping the payment simulator failed: {error}");
        }
        if let Err(error) = self.child.wait() {
            eprintln!("waiting for the payment simulator failed: {error}");
        }
    }
}

async fn start_python_simulator() -> PythonSimulator {
    use std::os::unix::fs::PermissionsExt as _;
    let state = tempfile::tempdir().unwrap();
    let token = format!("synthetic-provider-{}", Uuid::new_v4().simple());
    let token_file = state.path().join("token");
    std::fs::write(&token_file, &token).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let reserved = ReservedPort::new();
    let port = reserved.port();
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/payment-simulator");
    // Sync the locked environment first and start its entry point directly:
    // killing `uv run` would leave the simulator it started still running.
    let synced = std::process::Command::new("uv")
        .arg("--directory")
        .arg(&directory)
        .args(["sync", "--locked", "--quiet"])
        .status()
        .expect("uv syncs the locked payment simulator");
    assert!(synced.success(), "uv sync --locked failed: {synced}");
    let child = std::process::Command::new(directory.join(".venv/bin/payment-simulator"))
        .args(["serve", "--database"])
        .arg(state.path().join("payments.sqlite"))
        .arg("--token-file")
        .arg(&token_file)
        .args(["--port", &port.to_string(), "--return-url", RETURN_URL])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("uv runs the locked payment simulator");
    let simulator = PythonSimulator {
        child,
        port,
        token,
        _state: state,
        _port: reserved,
    };
    for _ in 0..240 {
        if let Ok((200, _, _)) = http(port, "GET", "/openapi.json", None).await {
            return simulator;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("the payment simulator did not become ready");
}

/// One HTTP/1.1 exchange on loopback: status, raw headers and body.
async fn http(
    port: u16,
    method: &str,
    path: &str,
    form: Option<&str>,
) -> std::io::Result<(u16, String, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let body = form.unwrap_or_default();
    let content = if form.is_some() {
        format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        )
    } else {
        String::new()
    };
    socket
        .write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{content}Connection: close\r\n\r\n{body}")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await?;
    let response = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_default();
    Ok((status, head.to_ascii_lowercase(), body.to_owned()))
}

fn simulator_return_config(port: u16) -> PaymentsConfig {
    let mut value = serde_json::to_value(config()).unwrap();
    let binding = &mut value["connections"][0]["binding"];
    binding["providerCredentialRef"] = json!("secret:file/provider-token");
    binding["provider"]["connection"]["baseUrl"] = json!(format!("http://127.0.0.1:{port}/"));
    binding["provider"]["connection"]["returnUrl"] = json!(RETURN_URL);
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn checkout_checks_the_original_principal_connection_and_bill_before_observing() {
    let (store, registry, provider) = setup().await;
    let mut config = simulator_return_config(8099);
    let mut other = config.connections[0].clone();
    other.id = "other".into();
    config.connections.push(other);
    let service = PaymentService::new(config, store, registry.clone(), provider.clone()).unwrap();
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let accepted = service
        .request("fees", &caller(), "request", &request)
        .await
        .unwrap();
    let id = accepted.collection_id;
    let mut stranger = caller();
    stranger.reference = "another-service".into();
    for (connection, actor, bill) in [
        ("other", caller(), request.clone()),
        ("fees", stranger, request.clone()),
        (
            "fees",
            caller(),
            RequestCollection {
                bill_id: Uuid::new_v4(),
                ..request
            },
        ),
        (
            "fees",
            caller(),
            RequestCollection {
                bill_version: 2,
                ..request
            },
        ),
    ] {
        assert_eq!(
            service
                .checkout(connection, &actor, id, &bill)
                .await
                .unwrap_err(),
            Error::NotFound
        );
    }
    assert_eq!(provider.tenants.lock().unwrap().len(), 1);
    registry.bill.lock().unwrap().attempt_id = Some(Uuid::new_v4());
    assert_eq!(
        service
            .checkout("fees", &caller(), id, &request)
            .await
            .unwrap_err(),
        Error::Conflict
    );
}

#[tokio::test]
async fn a_noninteractive_collection_does_not_gain_checkout_on_reconfiguration() {
    let (store, registry, provider) = setup().await;
    let service =
        PaymentService::new(config(), store.clone(), registry.clone(), provider.clone()).unwrap();
    let request = RequestCollection {
        bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
        bill_version: 1,
    };
    let id = service
        .request("fees", &caller(), "request", &request)
        .await
        .unwrap()
        .collection_id;
    let service = PaymentService::new(
        simulator_return_config(8099),
        store,
        registry,
        provider.clone(),
    )
    .unwrap();
    assert!(service
        .checkout("fees", &caller(), id, &request)
        .await
        .unwrap()
        .destination
        .is_none());
    assert_eq!(
        service.read("fees", &caller(), id).await.unwrap().state,
        CollectionState::Pending
    );
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[ignore = "needs uv and the locked Python payment simulator in tools/payment-simulator"]
async fn a_configured_return_url_waits_for_the_payer_and_the_outcome_comes_from_the_provider() {
    use registry_adapter::payments::service::SyntheticProvider;
    use registry_platform_config::{SecretProvider, SecretResolver};
    use std::os::unix::fs::PermissionsExt as _;
    let simulator = start_python_simulator().await;
    let secrets = tempfile::tempdir().unwrap();
    let token_file = secrets.path().join("provider-token");
    std::fs::write(&token_file, &simulator.token).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let resolver = Arc::new(SecretResolver::new([SecretProvider::File], secrets.path()).unwrap());
    for (decision, status, state, failure) in [
        ("pay", "paid", CollectionState::Confirmed, None),
        (
            "decline",
            "failed",
            CollectionState::Failed,
            Some("payer-rejected"),
        ),
        (
            "cancel",
            "cancelled",
            CollectionState::Failed,
            Some("payer-cancelled"),
        ),
    ] {
        let (store, registry, _) = setup().await;
        let provider = Arc::new(
            SyntheticProvider::new(resolver.clone(), None).with_development(development()),
        );
        let service = PaymentService::new(
            simulator_return_config(simulator.port),
            store.clone(),
            registry.clone(),
            provider,
        )
        .unwrap();
        let request = RequestCollection {
            bill_id: registry.bill.lock().unwrap().snapshot.bill_id,
            bill_version: 1,
        };
        // The first acknowledgement never reached the owning service.
        service
            .request("fees", &caller(), decision, &request)
            .await
            .unwrap();
        let accepted = service
            .request_receipt("fees", &caller(), decision, &request)
            .await
            .unwrap();
        let id = accepted.collection_id;
        let first = service
            .checkout("fees", &caller(), id, &request)
            .await
            .unwrap();
        let destination = first.destination.as_deref().expect("pending checkout");
        let path = destination
            .strip_prefix(&format!("http://127.0.0.1:{}", simulator.port))
            .unwrap();
        let transfer = path.strip_prefix("/pay/").unwrap();
        assert_eq!(
            http(simulator.port, "GET", path, None).await.unwrap().0,
            200
        );
        assert!(!serde_json::to_string(&accepted).unwrap().contains(transfer));
        assert_eq!(
            service
                .record_receipt("fees", &caller(), "early", id)
                .await
                .unwrap_err(),
            Error::Conflict
        );
        // The simulator's own worker does not advance a collection that
        // waits for its payer.
        for _ in 0..2 {
            assert_eq!(
                service.read("fees", &caller(), id).await.unwrap().state,
                CollectionState::Pending,
                "{decision}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        }
        assert_eq!(
            service
                .checkout("fees", &caller(), id, &request)
                .await
                .unwrap(),
            first
        );
        let (code, _, page) = http(simulator.port, "GET", path, None).await.unwrap();
        assert_eq!(code, 200, "{decision}");
        let form_token = page
            .split("name=\"token\" value=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("the hosted page carries its form token")
            .to_owned();
        let (code, headers, _) = http(
            simulator.port,
            "POST",
            path,
            Some(&format!("token={form_token}&decision={decision}")),
        )
        .await
        .unwrap();
        assert_eq!(code, 303, "{decision}");
        let location = headers
            .lines()
            .find_map(|line| line.strip_prefix("location: "))
            .expect("the decision redirects the browser")
            .to_owned();
        assert!(
            location.starts_with(&format!("{RETURN_URL}?")),
            "{decision}: {location}"
        );
        assert!(location.contains(&format!("status={status}")), "{location}");
        assert!(
            location.contains(&format!(
                "transferrequestid={}",
                transfer.to_ascii_lowercase()
            )),
            "{location}"
        );
        // The browser return is only a hint. The Adapter has no route that
        // accepts it, so a forged `status=paid` on the return URL cannot
        // reach its state: the collection state below comes only from the
        // authenticated provider status read.
        assert!(service
            .checkout("fees", &caller(), id, &request)
            .await
            .unwrap()
            .destination
            .is_none());
        assert_eq!(
            service
                .request("fees", &caller(), "retry", &request)
                .await
                .unwrap(),
            accepted
        );
        let observed = service.read("fees", &caller(), id).await.unwrap();
        assert!(!serde_json::to_string(&observed).unwrap().contains(transfer));
        assert_eq!(observed.state, state, "{decision}");
        assert_eq!(observed.failure_reason.as_deref(), failure, "{decision}");
        let receipt = service
            .record_receipt("fees", &caller(), "receipt", id)
            .await;
        if state == CollectionState::Confirmed {
            let receipt = receipt.unwrap();
            assert!(receipt.provider_reference.starts_with("SIM-"));
            assert_eq!(
                service
                    .record_receipt("fees", &caller(), "again", id)
                    .await
                    .unwrap(),
                receipt
            );
            assert_eq!(registry.reports.load(Ordering::SeqCst), 1);
        } else {
            assert_eq!(receipt.unwrap_err(), Error::Conflict, "{decision}");
            assert_eq!(registry.reports.load(Ordering::SeqCst), 0, "{decision}");
            assert_eq!(registry.bill.lock().unwrap().state, BillState::AttemptBound);
        }
        assert_eq!(registry.binds.load(Ordering::SeqCst), 1);
    }
}

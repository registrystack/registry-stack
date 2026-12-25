// SPDX-License-Identifier: Apache-2.0
//! Restricted BReg bill reads and exact prepared Actions through its public client.

use super::{
    config::{PaymentBinding, RegistryBinding, RegistryOperation},
    model::{Attempt, BillSnapshot, PreparedRegistryAction},
};
use async_trait::async_trait;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegActionTargetConditionsRequest, BRegIdempotencyKey,
    BRegPreparedAction, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig,
    StaticToken,
};
use registry_payment_protocol::{
    Money, PaymentProblemCode as Error, RegistryReceipt, MAX_MINOR_UNITS,
};
use registry_platform_config::SecretResolver;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BillState {
    DueUnbound,
    AttemptBound,
    Paid,
    Issued,
}

#[derive(Clone)]
pub struct BillView {
    pub snapshot: BillSnapshot,
    pub state: BillState,
    pub attempt_id: Option<Uuid>,
    pub binding_revision: Option<String>,
    pub payer_decision: Option<String>,
    pub receipt_id: Option<String>,
    pub provider_reference: Option<String>,
    pub receipt_digest: Option<String>,
}

impl BillView {
    pub fn decode(id: Uuid, data: BTreeMap<String, Value>) -> Result<Self, Error> {
        let string = |key: &str| {
            data.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Unavailable)
        };
        let integer = |key: &str| {
            data.get(key)
                .and_then(Value::as_u64)
                .filter(|v| *v <= MAX_MINOR_UNITS)
                .ok_or(Error::Unavailable)
        };
        let optional = |key: &str| match data.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
            _ => Err(Error::Unavailable),
        };
        let minor = integer("amountMinor")?;
        let scale = u8::try_from(integer("currencyScale")?).map_err(|_| Error::Unavailable)?;
        if scale > 6 || minor == 0 {
            return Err(Error::Unavailable);
        }
        let factor = 10_u64.pow(u32::from(scale));
        let value = if scale == 0 {
            minor.to_string()
        } else {
            format!(
                "{}.{:0width$}",
                minor / factor,
                minor % factor,
                width = usize::from(scale)
            )
        };
        let money = Money {
            value,
            currency: string("currency")?,
            scale,
        };
        money.minor_units().map_err(|_| Error::Unavailable)?;
        let snapshot = BillSnapshot {
            bill_id: id,
            bill_version: integer("billVersion")?,
            bill_digest: string("billDigest")?,
            institution_id: string("institutionId")?,
            service_id: string("serviceId")?,
            request_id: string("requestId")?,
            tariff_id: string("tariffId")?,
            tariff_version: integer("tariffVersion")?,
            tariff_digest: string("tariffDigest")?,
            payer_id: string("payerId")?,
            payer_financial_address: string("payerFinancialAddress")?,
            money,
            simulation: data
                .get("simulation")
                .and_then(Value::as_bool)
                .ok_or(Error::Unavailable)?,
        };
        let state = match string("paymentState")?.as_str() {
            "due-unbound" => BillState::DueUnbound,
            "attempt-bound" => BillState::AttemptBound,
            "paid" => BillState::Paid,
            "issued" => BillState::Issued,
            _ => return Err(Error::Unavailable),
        };
        let attempt_id = optional("paymentAttemptId")?
            .map(|v| Uuid::parse_str(&v).map_err(|_| Error::Unavailable))
            .transpose()?;
        Ok(Self {
            snapshot,
            state,
            attempt_id,
            binding_revision: optional("providerBindingRevision")?,
            payer_decision: optional("payerDecision")?,
            receipt_id: optional("paymentReceiptId")?,
            provider_reference: optional("providerReference")?,
            receipt_digest: optional("receiptDigest")?,
        })
    }

    pub fn matches_binding(&self, attempt: &Attempt) -> bool {
        self.snapshot == attempt.bill
            && self.attempt_id == Some(attempt.id)
            && self.binding_revision.as_deref() == Some(&attempt.binding_revision)
            && matches!(
                self.state,
                BillState::AttemptBound | BillState::Paid | BillState::Issued
            )
    }

    pub fn matches_unpaid_binding(&self, attempt: &Attempt) -> bool {
        self.matches_binding(attempt)
            && self.state == BillState::AttemptBound
            && self.receipt_id.is_none()
            && self.provider_reference.is_none()
            && self.receipt_digest.is_none()
    }

    pub fn matches_receipt(
        &self,
        attempt: &Attempt,
        receipt: &RegistryReceipt,
        digest: &str,
    ) -> bool {
        self.matches_binding(attempt)
            && matches!(self.state, BillState::Paid | BillState::Issued)
            && self.receipt_id.as_deref() == Some(&receipt.receipt_id)
            && self.provider_reference.as_deref() == Some(&receipt.provider_reference)
            && self.receipt_digest.as_deref() == Some(digest)
    }
}

pub fn binding_inputs(attempt: &Attempt) -> Result<Map<String, Value>, Error> {
    let bill = &attempt.bill;
    let value = json!({"billId":bill.bill_id,"billVersion":bill.bill_version,"billDigest":bill.bill_digest,
        "institutionId":bill.institution_id,"serviceId":bill.service_id,"requestId":bill.request_id,
        "tariffId":bill.tariff_id,"tariffVersion":bill.tariff_version,"tariffDigest":bill.tariff_digest,
        "payerId":bill.payer_id,"payerFinancialAddress":bill.payer_financial_address,
        "amountMinor":bill.money.minor_units().map_err(|_| Error::Unavailable)?,"currency":bill.money.currency,"currencyScale":bill.money.scale,
        "simulation":bill.simulation,"paymentAttemptId":attempt.id,"providerBindingRevision":attempt.binding_revision});
    value.as_object().cloned().ok_or(Error::Unavailable)
}

#[async_trait]
pub trait RegistryPort: Send + Sync {
    async fn read_bill(&self, binding: &PaymentBinding, id: Uuid) -> Result<BillView, Error>;
    async fn prepare(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        key: &str,
        inputs: Map<String, Value>,
    ) -> Result<PreparedRegistryAction, Error>;
    async fn invoke(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        prepared: &PreparedRegistryAction,
    ) -> Result<(), Error>;
}

pub struct BregBridge {
    peer_policy: registry_platform_httputil::PeerPolicy,
    resolver: Arc<SecretResolver>,
}
impl BregBridge {
    pub fn new(
        resolver: Arc<SecretResolver>,
        peer_policy: registry_platform_httputil::PeerPolicy,
    ) -> Self {
        Self {
            resolver,
            peer_policy,
        }
    }
    /// A client acting as the credential configured for this one operation.
    fn client(
        &self,
        binding: &RegistryBinding,
        operation: RegistryOperation,
    ) -> Result<BaseRegistryClient, Error> {
        let (reference, _) = binding.credential(operation).ok_or(Error::RecoveryHeld)?;
        let secret = self.resolver.resolve(reference.as_str()).map_err(|_| {
            tracing::warn!(
                code = "adapter.payment.registry-credential-unresolved",
                operation = operation.as_str(),
                credential_ref = reference.as_str(),
                "the BReg credential reference for this payment operation does not resolve; restore it so retained attempts can continue"
            );
            Error::Unavailable
        })?;
        let token = std::str::from_utf8(secret.expose_secret()).map_err(|_| Error::Unavailable)?;
        let provider = StaticToken::new(token.to_owned()).map_err(|_| Error::Unavailable)?;
        let url = url::Url::parse(&binding.base_url).map_err(|_| Error::Unavailable)?;
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new(url, self.peer_policy)
                .with_token_provider(Arc::new(provider))
                .with_attempt_timeout(Duration::from_secs(15))
                .with_connect_timeout(Duration::from_secs(5))
                .with_maximum_response_bytes(65_536)
                .with_maximum_mutation_retries(0),
        )
        .map_err(|_| Error::Unavailable)
    }
}

fn action_binding(
    registry: &RegistryBinding,
    operation: RegistryOperation,
) -> Result<(&String, &String), Error> {
    match operation {
        RegistryOperation::Bind => Ok((&registry.bind_action, &registry.bind_profile)),
        RegistryOperation::Receipt => Ok((&registry.receipt_action, &registry.receipt_profile)),
        RegistryOperation::Failure => {
            let report = registry
                .failure_report
                .as_ref()
                .ok_or(Error::RecoveryHeld)?;
            Ok((&report.action, &report.profile))
        }
        RegistryOperation::Read => Err(Error::RecoveryHeld),
    }
}

#[async_trait]
impl RegistryPort for BregBridge {
    async fn read_bill(&self, binding: &PaymentBinding, id: Uuid) -> Result<BillView, Error> {
        let client = self.client(&binding.registry, RegistryOperation::Read)?;
        let options = BRegRecordOptions::default()
            .access_profile(&binding.registry.read_profile)
            .map_err(|_| Error::Unavailable)?;
        let response = client
            .get_record(&binding.registry.record_route, &id.to_string(), &options)
            .await
            .map_err(|_| Error::Unavailable)?
            .value;
        if response.meta.record_type_id != binding.registry.record_type
            || response.data.record_id != id.to_string()
        {
            return Err(Error::Unavailable);
        }
        BillView::decode(id, response.data.domain_data)
    }

    async fn prepare(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        key: &str,
        inputs: Map<String, Value>,
    ) -> Result<PreparedRegistryAction, Error> {
        let (action, profile) = action_binding(&binding.registry, operation)?;
        let client = self.client(&binding.registry, operation)?;
        let metadata = client
            .registry_contract(Some(profile))
            .await
            .map_err(|_| Error::Unavailable)?
            .value;
        let selected = metadata
            .select_action(action, profile)
            .map_err(|_| Error::Unavailable)?;
        let key = BRegIdempotencyKey::parse(key).map_err(|_| Error::Unavailable)?;
        let conditions = if selected.required_condition_keys().is_empty() {
            None
        } else {
            let references = selected
                .required_condition_keys()
                .iter()
                .map(|key| inputs.get(key).cloned().map(|v| (key.clone(), v)))
                .collect::<Option<Map<_, _>>>()
                .ok_or(Error::Unavailable)?;
            let request = BRegActionTargetConditionsRequest::new(&selected, references)
                .map_err(|_| Error::Unavailable)?;
            Some(
                client
                    .action_target_conditions(&selected, &request)
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .value,
            )
        };
        let request =
            BRegActionInvocationRequest::new(&selected, inputs.clone(), conditions.as_ref())
                .map_err(|_| Error::Unavailable)?;
        let evidence = client
            .prepare_action(&selected, &request, &key)
            .map_err(|_| Error::Unavailable)?;
        let evidence = std::str::from_utf8(evidence.as_bytes())
            .map_err(|_| Error::Unavailable)?
            .to_owned();
        Ok(PreparedRegistryAction {
            action: action.clone(),
            key: key.as_str().to_owned(),
            inputs,
            evidence,
        })
    }

    async fn invoke(
        &self,
        binding: &PaymentBinding,
        operation: RegistryOperation,
        prepared: &PreparedRegistryAction,
    ) -> Result<(), Error> {
        let (action, profile) = action_binding(&binding.registry, operation)?;
        let client = self.client(&binding.registry, operation)?;
        if action != &prepared.action {
            return Err(Error::RecoveryHeld);
        }
        let metadata = client
            .registry_contract(Some(profile))
            .await
            .map_err(|_| Error::Unavailable)?
            .value;
        let selected = metadata
            .select_action(action, profile)
            .map_err(|_| Error::RecoveryHeld)?;
        let key = BRegIdempotencyKey::parse(&prepared.key).map_err(|_| Error::RecoveryHeld)?;
        let saved = BRegPreparedAction::from_slice(prepared.evidence.as_bytes())
            .map_err(|_| Error::RecoveryHeld)?;
        let request = client
            .recover_action(&selected, &saved, &prepared.inputs, &key)
            .map_err(|_| Error::RecoveryHeld)?;
        client
            .invoke_action(&selected, &request, &key)
            .await
            .map_err(|_| Error::OutcomeUnknown)?;
        Ok(())
    }
}

#[cfg(test)]
mod peer_policy_tests {
    use super::*;
    use registry_breg_client::BaseRegistryClientError;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource, SecretProvider};

    #[tokio::test]
    async fn payment_registry_bridge_follows_the_declared_peer_policy() {
        const RECORD: &str = "00000000-0000-4000-8000-000000000001";
        const TRACE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let app = axum::Router::new().fallback(|| async {
                (
                    [
                        ("registry-posture", "development"),
                        ("traceparent", TRACE),
                        ("etag", "\"breg-record-000000000001\""),
                        ("link", "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/bill>; rel=\"describedby\""),
                    ],
                    axum::Json(json!({
                        "data": {"recordId": RECORD, "revisionId": "1", "domainData": {}},
                        "meta": {"registryId": "billing", "datasetId": "bills", "recordTypeId": "bill"}
                    })),
                )
            });
            axum::serve(listener, app).await.unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        std::fs::write(&token, "synthetic-billing-token").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(token, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let resolver = Arc::new(SecretResolver::new([SecretProvider::File], root.path()).unwrap());
        let binding: RegistryBinding = serde_json::from_value(json!({
            "baseUrl": endpoint, "recordType": "bill", "recordRoute": "bills",
            "readProfile": "billing", "bindProfile": "billing", "receiptProfile": "billing",
            "bindAction": "bind-payment", "receiptAction": "record-receipt",
            "credentialRef": "secret:file/token", "credentialIdentity": "billing"
        }))
        .unwrap();
        let runtime_root = root.path().canonicalize().unwrap();
        let config_file = runtime_root.join("payments.yaml");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&runtime_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let api_version = crate::payments::config::API_VERSION;
        let kind = crate::payments::config::KIND;
        std::fs::write(
            &config_file,
            format!("apiVersion: {api_version}\nkind: {kind}\nconnections: []\n"),
        )
        .unwrap();
        std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        for posture in [Posture::Production, Posture::Development] {
            let declared = DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            };
            let loaded = crate::payments::http::load_config(&config_file, declared)
                .loaded
                .unwrap();
            let bridge = BregBridge::new(
                resolver.clone(),
                crate::payments::http::payment_peer_policy(loaded.posture.posture()),
            );
            let result = bridge
                .client(&binding, RegistryOperation::Read)
                .unwrap()
                .get_record("bills", RECORD, &BRegRecordOptions::default())
                .await;
            match posture {
                Posture::Production => assert!(matches!(
                    result,
                    Err(BaseRegistryClientError::DevelopmentPeer)
                )),
                Posture::Development => assert!(result.is_ok(), "{result:?}"),
            }
        }
        server.abort();
    }
}

#[cfg(test)]
mod credential_selection_tests {
    use super::*;
    use registry_platform_config::SecretProvider;
    use std::sync::Mutex;

    const RECORD: &str = "00000000-0000-4000-8000-000000000001";

    /// Serve one record and keep the bearer token of every request.
    async fn recording_registry() -> (String, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let kept = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
            let kept = kept.clone();
            async move {
                kept.lock().unwrap().push(
                    headers["authorization"]
                        .to_str()
                        .unwrap()
                        .trim_start_matches("Bearer ")
                        .to_owned(),
                );
                (
                    [
                        ("registry-posture", "development"),
                        ("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
                        ("etag", "\"breg-record-000000000001\""),
                        ("link", "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/bill>; rel=\"describedby\""),
                    ],
                    axum::Json(json!({
                        "data": {"recordId": RECORD, "revisionId": "1", "domainData": {}},
                        "meta": {"registryId": "billing", "datasetId": "bills", "recordTypeId": "bill"}
                    })),
                )
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (endpoint, seen)
    }

    fn resolver_with(tokens: &[(&str, &str)]) -> (tempfile::TempDir, Arc<SecretResolver>) {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        for (name, value) in tokens {
            let path = root.path().join(name);
            std::fs::write(&path, value).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let resolver = Arc::new(SecretResolver::new([SecretProvider::File], root.path()).unwrap());
        (root, resolver)
    }

    fn binding(endpoint: &str, split: Value) -> RegistryBinding {
        let mut value = json!({
            "baseUrl": endpoint, "recordType": "bill", "recordRoute": "bills",
            "readProfile": "reader", "bindProfile": "binder", "receiptProfile": "reporter",
            "bindAction": "bind-payment", "receiptAction": "record-receipt",
            "credentialRef": "secret:file/shared", "credentialIdentity": "payment-adapter"
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(split.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }

    /// A collection binding whose registry part is `registry`.
    fn payment_binding(registry: &RegistryBinding) -> PaymentBinding {
        serde_json::from_value(json!({
            "simulation": true, "currency": "USD", "currencyScale": 2,
            "providerCredentialRef": "secret:file/provider", "providerCredentialIdentity": "producer",
            "replayWindowSeconds": 3600,
            "provider": {"type": "simulator", "connection": {
                "baseUrl": "http://127.0.0.1:9/", "tenant": "pilot", "biller": "ministry",
                "billerName": "Ministry", "callbackUrl": "https://programme.example.test/callback",
                "payerFiBic": "SIMBANK"}},
            "registry": serde_json::to_value(registry).unwrap()
        }))
        .unwrap()
    }

    /// Drive each bridge operation once. The recording registry answers with
    /// a record, so the Action calls stop after their first request: only the
    /// bearer each one sent matters here.
    async fn drive_every_operation(registry: &RegistryBinding, resolver: Arc<SecretResolver>) {
        let bridge = BregBridge::new(
            resolver,
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
        );
        let binding = payment_binding(registry);
        let id = Uuid::parse_str(RECORD).unwrap();
        let _ = bridge.read_bill(&binding, id).await;
        for operation in [
            RegistryOperation::Bind,
            RegistryOperation::Receipt,
            RegistryOperation::Failure,
        ] {
            let _ = bridge
                .prepare(&binding, operation, "payment-key", Map::new())
                .await;
        }
        for (operation, action) in [
            (RegistryOperation::Bind, "bind-payment"),
            (RegistryOperation::Receipt, "record-receipt"),
            (RegistryOperation::Failure, "record-decision"),
        ] {
            let prepared = PreparedRegistryAction {
                action: action.into(),
                key: "payment-key".into(),
                inputs: Map::new(),
                evidence: String::new(),
            };
            let _ = bridge.invoke(&binding, operation, &prepared).await;
        }
    }

    #[tokio::test]
    async fn each_registry_operation_sends_its_own_configured_credential() {
        let (endpoint, seen) = recording_registry().await;
        let (_root, resolver) = resolver_with(&[
            ("shared", "shared-token"),
            ("binder", "binder-token"),
            ("reporter", "reporter-token"),
            ("decision", "decision-token"),
        ]);
        let split = binding(
            &endpoint,
            json!({
                "failureReport": {"action":"record-decision","profile":"decision-reporter","credentialRef":"secret:file/decision","credentialIdentity":"decision-reporter"},
                "bindCredential": {"credentialRef": "secret:file/binder", "credentialIdentity": "payment-binder"},
                "receiptCredential": {"credentialRef": "secret:file/reporter", "credentialIdentity": "payment-reporter"}
            }),
        );
        drive_every_operation(&split, resolver.clone()).await;
        assert_eq!(
            *seen.lock().unwrap(),
            [
                "shared-token",
                "binder-token",
                "reporter-token",
                "decision-token",
                "binder-token",
                "reporter-token",
                "decision-token"
            ],
            "the bill read keeps the shared pair, bind, receipt and decision use their own roles"
        );
        seen.lock().unwrap().clear();
        let single = binding(&endpoint, json!({}));
        drive_every_operation(&single, resolver).await;
        assert_eq!(
            *seen.lock().unwrap(),
            ["shared-token"; 5],
            "a binding without blocks acts as one identity"
        );
    }

    #[tokio::test]
    async fn a_prepared_payment_action_is_held_under_a_later_register_that_lists_its_own() {
        let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
        let metadata = |registry_revision: String, continues_from: Value| {
            json!({
                "id": "billing", "version": "1", "revision": registry_revision,
                "metadataVersion": "2", "recordTypes": [], "operations": [],
                "actions": [{
                    "id": "bind-payment", "apiName": "bindPayment", "revision": revision("b"),
                    "continuesFrom": continues_from, "display": {},
                    "execution": {"mode": "immediate"}, "inputMode": "fixed",
                    "route": "/v1/actions/bind-payment", "inputs": [], "referenceInputs": [],
                    "requiredConditionKeys": [], "resultEffects": [],
                    "access": {"selectedProfile": "binder"},
                    "routes": {"invoke": {
                        "method": "POST", "path": "/v1/actions/bind-payment",
                        "operationId": "actions.bind-payment.invoke", "requiresIdempotencyKey": true,
                        "inputSchema": "action-bind-payment-invoke-input",
                        "responseSchema": "action-bind-payment-invoke-response"
                    }},
                    "bounds": {"maximumTargets": 4, "maximumFieldMutations": 8, "maximumSnapshotBytes": 1024}
                }]
            })
        };
        let replies = Arc::new(Mutex::new(std::collections::VecDeque::from([
            metadata(revision("1"), json!([])),
            metadata(
                revision("2"),
                json!([{"registryRevision": revision("1"), "revision": revision("b")}]),
            ),
        ])));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (queue, kept) = (replies.clone(), seen.clone());
        let app = axum::Router::new().fallback(move |method: axum::http::Method| {
            kept.lock().unwrap().push(method);
            let reply = queue.lock().unwrap().pop_front().unwrap_or_default();
            async move {
                (
                    [
                        ("registry-posture", "development"),
                        (
                            "traceparent",
                            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                        ),
                        ("cache-control", "no-store"),
                        ("vary", "authorization, accept"),
                    ],
                    axum::Json(reply),
                )
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (_root, resolver) = resolver_with(&[("shared", "shared-token")]);
        let binding = payment_binding(&binding(&endpoint, json!({})));
        let bridge = BregBridge::new(
            resolver,
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
        );
        let prepared = bridge
            .prepare(&binding, RegistryOperation::Bind, "payment-key", Map::new())
            .await
            .unwrap();
        assert!(matches!(
            bridge
                .invoke(&binding, RegistryOperation::Bind, &prepared)
                .await,
            Err(Error::RecoveryHeld)
        ));
        assert_eq!(
            *seen.lock().unwrap(),
            [axum::http::Method::GET, axum::http::Method::GET],
            "the held command sent no payment binding"
        );
        assert!(replies.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unresolvable_operation_credential_never_falls_back_to_the_shared_one() {
        let (endpoint, seen) = recording_registry().await;
        let (_root, resolver) = resolver_with(&[("shared", "shared-token")]);
        let split = binding(
            &endpoint,
            json!({"receiptCredential": {"credentialRef": "secret:file/missing", "credentialIdentity": "payment-reporter"}}),
        );
        let bridge = BregBridge::new(
            resolver,
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
        );
        assert!(matches!(
            bridge.client(&split, RegistryOperation::Receipt),
            Err(Error::Unavailable)
        ));
        assert!(seen.lock().unwrap().is_empty());
    }
}

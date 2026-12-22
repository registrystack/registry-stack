// SPDX-License-Identifier: Apache-2.0
//! A person's BReg draft with one attached file, for journeys in which a
//! suggestion about that file may arrive after the file was replaced.
//! Include `support/mod.rs` as `support` and `support/breg_service.rs` as
//! `breg_service` beside this module.

use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposal, BRegProposalGetBinding, BRegRecordFormat, BaseRegistryClient,
};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{
    fixtures, TestActorKind, TestAuthorizationServer, TestAuthorizationServerBuilder, TestClient,
};
use serde_json::{json, Map, Value};

use crate::breg_service::{Breg, Extension};

const ACTION: &str = "describe-item";
const SLOT: &str = "source";
const PERSON_CLIENT: &str = "draft-editor";
const PERSON: &str = "draft-owner";
/// The only profile that may edit the draft.
pub const PERSON_PROFILE: &str = "editor";
/// The profile Coordinator's own identity reaches.
pub const COORDINATOR_PROFILE: &str = "writer";
const AUDIENCE: &str = "urn:example:applications";
const EDIT_SCOPE: &str = "drafts:edit";

/// The draft exactly as the person opened it. Keep it with every suggestion
/// requested for it. The validator stays with the person who opened it.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub proposal_id: String,
    pub revision: u64,
    pub sha256: String,
    if_match: String,
}

pub struct DocumentDraft {
    pub breg: Breg,
    client: BaseRegistryClient,
    get: BRegProposalGetBinding,
    proposal_id: String,
    target: String,
    person_token: String,
    coordinator_token: String,
}

/// An issuer that knows Coordinator's BReg client and the person's. A journey
/// adds the clients its other services need before starting it.
pub fn issuer() -> TestAuthorizationServerBuilder {
    let (_, public) = fixtures::ed25519_pair();
    TestAuthorizationServer::builder()
        .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
        .client(
            TestClient::new("application-reader")
                .with_public_jwk(public.clone())
                .with_resource(AUDIENCE)
                .with_actor_kind(TestActorKind::Service)
                .with_service_subject("coordinator-reader"),
        )
        .client(
            TestClient::new(PERSON_CLIENT)
                .with_public_jwk(public)
                .with_resource(AUDIENCE)
                .with_actor_kind(TestActorKind::Human),
        )
}

fn extend(registry: &mut Value) {
    let own = json!([{"field":"owner","claim":"sub","operator":"equals"}]);
    let targets = json!([{"recordType":"item","rowBoundaries":own}]);
    let mut action = registry["actions"]["manual-item"].clone();
    action["execution"]["proposal"]["attachments"] = json!([
        {"id":SLOT,"required":true,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"internal"}
    ]);
    registry["actions"][ACTION] = action;
    registry["accessProfiles"][PERSON_PROFILE] = json!({
        "principalClaim":"sub","requiredScopes":[EDIT_SCOPE],"actorKind":"human","requesterClients":[PERSON_CLIENT],
        "permissions":{
            "records":[{"recordType":"item","operations":["create","get"],"readableFields":["owner","label"],
                "writableFields":["owner","label"],"rowBoundaries":own}],
            "actions":[{"action":ACTION,"operations":["start"],"targets":targets}],
            "proposals":[{"action":ACTION,"operations":["get","edit","submit","cancel","apply"],"party":"owner",
                "readableInputs":["target","label"],"readableAttachments":[SLOT],"writableAttachments":[SLOT],
                "targets":targets}]
        }
    });
}

fn key() -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(uuid::Uuid::new_v4().to_string()).unwrap()
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

impl DocumentDraft {
    /// Start BReg, then have the person start a draft and attach `file`.
    pub async fn start(issuer: &TestAuthorizationServer, label: &str, file: &[u8]) -> Self {
        let breg = Breg::start_extended(
            issuer,
            Extension {
                client: PERSON_CLIENT,
                extend,
            },
        )
        .await;
        let expires = chrono::Utc::now().timestamp() + 1800;
        let person_token =
            issuer.issue_access_token(PERSON_CLIENT, PERSON, AUDIENCE, EDIT_SCOPE, expires);
        // Coordinator also holds the editing scope here, so a refusal is about
        // its identity and not a missing scope.
        let coordinator_token = issuer.issue_access_token(
            "application-reader",
            "coordinator-reader",
            AUDIENCE,
            &format!("applications:read {EDIT_SCOPE}"),
            expires,
        );
        let client = Breg::client_with(&breg.base_url, person_token.clone());
        let metadata = client
            .registry_contract(Some(PERSON_PROFILE))
            .await
            .unwrap()
            .value;
        let BRegDirectWrite::Create(create) = metadata
            .select_direct_write("records.item.create", PERSON_PROFILE)
            .unwrap()
        else {
            panic!("native Create binding")
        };
        let target = client
            .create_record(
                &create,
                &BRegCreateRequest::new(object(json!({"owner":PERSON,"label":"Registered"})))
                    .unwrap(),
                &key(),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap()
            .value
            .data
            .record_id;
        let action = metadata.select_action(ACTION, PERSON_PROFILE).unwrap();
        let request = BRegActionInvocationRequest::new(
            &action,
            object(json!({"targetId":target,"label":label})),
            None,
        )
        .unwrap();
        let started = client
            .start_proposal(&action, &request, &key())
            .await
            .unwrap()
            .value;
        let get = metadata.select_proposal_get(PERSON_PROFILE).unwrap();
        let draft = Self {
            breg,
            client,
            get,
            proposal_id: started.id().to_owned(),
            target,
            person_token,
            coordinator_token,
        };
        draft.replace_file(file).await;
        draft
    }

    async fn read(&self) -> BRegProposal {
        self.client
            .get_proposal(&self.get, &self.proposal_id)
            .await
            .unwrap()
            .value
    }

    /// The whole draft as BReg serves it to the person, to show that a
    /// refused edit changed nothing.
    pub async fn view(&self) -> Value {
        serde_json::to_value(self.read().await).unwrap()
    }

    pub async fn label(&self) -> String {
        self.view().await["input"]["label"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Check the selection again under the person's current grant. The client
    /// verifies the response length, content type and digest before returning bytes.
    pub async fn file_for(&self, opened: &Opened) -> Option<Vec<u8>> {
        let proposal = self.read().await;
        if self.opened(&proposal) != *opened {
            return None;
        }
        let file = self
            .client
            .download_proposal_attachment(&proposal, SLOT)
            .await
            .unwrap();
        Some(file.value.as_bytes().to_vec())
    }

    /// The person opens the draft as it stands now.
    pub async fn open(&self) -> Opened {
        self.opened(&self.read().await)
    }

    fn opened(&self, proposal: &BRegProposal) -> Opened {
        let view = serde_json::to_value(proposal).unwrap();
        Opened {
            proposal_id: self.proposal_id.clone(),
            revision: view["revision"].as_u64().unwrap(),
            sha256: view["attachments"][SLOT]["value"]["sha256"]
                .as_str()
                .unwrap()
                .to_owned(),
            if_match: view["links"]["edit"]["ifMatch"]
                .as_str()
                .unwrap()
                .to_owned(),
        }
    }

    /// The person attaches `file` in place of any file already there.
    pub async fn replace_file(&self, file: &[u8]) -> Opened {
        let current = self.read().await;
        self.client
            .upload_proposal_attachment(&current, SLOT, "text/plain", file, &key())
            .await
            .unwrap();
        self.open().await
    }

    /// The person saves `label`, typed or confirmed from a suggestion, against
    /// the draft they had open. The original validator is always sent, never a
    /// newer one. Answers the HTTP status and body.
    pub async fn save(&self, opened: &Opened, label: &str) -> (u16, Value) {
        self.edit(&self.person_token, PERSON_PROFILE, opened, label)
            .await
    }

    /// The same edit under Coordinator's own identity.
    pub async fn save_as_coordinator(
        &self,
        profile: &str,
        opened: &Opened,
        label: &str,
    ) -> (u16, Value) {
        self.edit(&self.coordinator_token, profile, opened, label)
            .await
    }

    async fn edit(&self, token: &str, profile: &str, opened: &Opened, label: &str) -> (u16, Value) {
        let response = registry_platform_httputil::reqwest_client()
            .post(format!(
                "{}/v1/proposals/{}/edit?accessProfile={profile}",
                self.breg.base_url, opened.proposal_id
            ))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .header("if-match", &opened.if_match)
            .header("idempotency-key", key().as_str())
            .body(json!({"input":{"targetId":self.target,"label":label}}).to_string())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        (status, body)
    }

    pub fn finish(self) {
        self.breg.finish();
    }
}

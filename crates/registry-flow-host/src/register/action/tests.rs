// SPDX-License-Identifier: Apache-2.0
//! A prepared action and the account that Flow uses. No register listens at the
//! address of this installation, so an answer here was given without asking it.
use super::*;
use crate::caller::tokens::{Account, FLOW, OTHER, RENEWED};
use registry_platform_httputil::{client::BearerToken, PeerPolicy};

fn host(account: Arc<Account>) -> Register {
    let config: Config = serde_json::from_value(json!({
        "source":"ledger","registryRevision":ContentDigest::for_bytes(b"register"),"action":{
            "name":"open_slot","definitionRevision":ContentDigest::for_bytes(b"action"),
            "inputs":{"label":"label"},"targets":{},
            "effects":{"slot":{"recordType":"slot","recordId":"slot"}}
        }
    }))
    .unwrap();
    let export = serde_json::from_value(json!({
        "activity":"run-registry-action","recipient":"ledger","purpose":"open",
        "settings":{"action":"open_slot"},"exclusiveKey":"label",
        "inputs":{"label":{"type":"reference"}},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["committed"]},
                   "slot":{"type":"reference","basis":"confirmed"}},
        "origins":{},
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
            "maximumAttempts":3,"retryDelaySeconds":1,"windowSeconds":3600,"evidenceSeconds":3600}
    }))
    .unwrap();
    Register {
        config,
        process: "filing".into(),
        step: "create".into(),
        operation: "register.open".into(),
        export,
        binding: Binding {
            destination: "ledger".into(),
            audience: "ledger".into(),
            role: "writer".into(),
            kind: registry_flow::Kind::Exclusive,
            owner_expiry: false,
            maximum_attempts: 3,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 1000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: true,
        },
        profile: "writer".into(),
        client: BaseRegistryClient::new(
            BaseRegistryClientConfig::new(
                "http://127.0.0.1:9".parse().unwrap(),
                PeerPolicy::AcceptDevelopmentPeer,
            )
            .with_token_provider(account.clone()),
        )
        .unwrap(),
        token: account,
        group: None,
        proofs: BTreeMap::new(),
        readers: BTreeMap::new(),
    }
}

/// A request that was prepared with the given token.
fn prepared(host: &Register, token: &str) -> Invocation {
    let mut request = Invocation {
        run: Uuid::from_u128(1),
        step: "create".into(),
        operation: "register.open".into(),
        operation_key: Uuid::from_u128(2).to_string(),
        destination: "ledger".into(),
        audience: "ledger".into(),
        service_role: "writer".into(),
        binding_revision: "1".into(),
        call: json!({"action":"open_slot","step":"create","operation":"register.open",
            "values":{"label":"North"}}),
        protected: json!({"process":"filing"}),
        deadline_seconds: None,
    };
    let action = host.config.action.as_ref().unwrap();
    let command = action.command(host, &request).unwrap();
    let caller = Caller::of(BearerToken::new(token).unwrap());
    request.protected["prepared"] = serde_json::to_value(Preparation {
        scope: action.scope(host, &request, &command, "{}").unwrap(),
        command: "{}".into(),
        caller: caller.id().cloned(),
    })
    .unwrap();
    request
}

const MODES: [Mode; 3] = [Mode::Dispatch, Mode::Lookup, Mode::Close];

#[tokio::test]
async fn no_answer_of_another_account_counts_for_a_prepared_action() {
    let account = Account::new(FLOW);
    let host = host(account.clone());
    let request = prepared(&host, FLOW);
    account.replace(OTHER);
    // The attempt gives the reason, so the check before it does not refuse.
    host.access(&request).await.unwrap();
    for mode in MODES {
        assert!(matches!(
            host.observe(&request, mode, None).await,
            Observation::OtherAccount
        ));
    }
    for same in [FLOW, RENEWED] {
        account.replace(same);
        for mode in MODES {
            assert!(!matches!(
                host.observe(&request, mode, None).await,
                Observation::OtherAccount
            ));
        }
    }
}

#[tokio::test]
async fn any_other_difference_of_a_prepared_action_is_no_change_of_the_account() {
    let account = Account::new(OTHER);
    let host = host(account);
    let mut request = prepared(&host, FLOW);
    request.protected["prepared"]["scope"] = json!(ContentDigest::for_bytes(b"other"));
    assert!(!matches!(
        host.observe(&request, Mode::Lookup, None).await,
        Observation::OtherAccount
    ));
}

#[tokio::test]
async fn a_prepared_action_that_names_no_account_asks_the_register() {
    let account = Account::new(OTHER);
    let host = host(account);
    let mut request = prepared(&host, FLOW);
    let kept = request.protected["prepared"].as_object_mut().unwrap();
    kept.remove("caller");
    assert!(!matches!(
        host.observe(&request, Mode::Lookup, None).await,
        Observation::OtherAccount
    ));
}

#[tokio::test]
async fn an_action_is_not_prepared_with_a_token_that_names_nobody() {
    let account = Account::new("opaque");
    let host = host(account);
    let mut request = prepared(&host, FLOW);
    let protected = request.protected.as_object_mut().unwrap();
    protected.remove("prepared");
    assert!(matches!(host.prepare(&request).await, Err(Error::Denied)));
}

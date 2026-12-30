// SPDX-License-Identifier: Apache-2.0
//! Two people can have one subject and sign in at two issuers. The store that
//! verifies call contexts asks for the issuer, and each person opens only the
//! letter that Flow gave to them.
use super::*;
use registry_documents_client::{ActorKind, ExternalId, GranteeRef};
use registry_flow_delivery::documents::{AccessRequest, ContentRef, Ready, Store};
use registry_platform_config::sha256_uri;
use support::{Session, ISSUER};

const PROVIDER: &str = "https://provider.example.test";
const DOCUMENTS: &str = "documents.municipal";

fn letter(run: &str) -> Vec<u8> {
    format!("%PDF-1.7 a letter for {run}").into_bytes()
}

async fn keep(
    journal: &Handoff<'_>,
    store: &Store,
    issuer: &Issuer,
    run: &'static str,
    budget: TimeDelta,
) -> Ready {
    let bytes = letter(run);
    let effect = effect(run, "store", DOCUMENTS);
    let content = ContentRef::file(
        &sha256_uri(b"application"),
        &sha256_uri(run.as_bytes()),
        &sha256_uri(&bytes),
        bytes.len() as u64,
        "application/pdf",
    )
    .unwrap();
    let key = effect.key("file").unwrap();
    journal.stage_file(&key, &content, bytes).await.unwrap();
    let request = store.prepare_document(effect, &content, None).unwrap();
    let mut mode = Mode::First;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = journal
                .archive(&key, &request, store, &issuer.store(), mode, budget)
                .await
                .unwrap();
            if let Some(Status::Ready(ready)) = status {
                return ready;
            }
            mode = Mode::Lookup;
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap()
}

fn access(
    store: &Store,
    run: &'static str,
    ready: &Ready,
    sign_in_issuer: Option<&str>,
) -> AccessRequest {
    let reader = GranteeRef {
        sign_in_issuer: sign_in_issuer.map(|issuer| ExternalId::new(issuer).unwrap()),
        subject: ExternalId::new("mara").unwrap(),
        kind: ActorKind::Human,
    };
    store
        .prepare_release(effect(run, "grant", DOCUMENTS), reader, ready)
        .unwrap()
}

#[tokio::test]
async fn two_people_with_one_subject_open_only_their_own_letter() {
    let issuer = Issuer::new();
    let session = Session::new();
    let docs = Deployment::session_documents(&issuer, &session).await;
    let (db, schema) = support::flow_database().await;
    let journal = Handoff::new(&db);
    let budget = TimeDelta::hours(1);
    let token = issuer.store();
    let custody = docs.independent_store(None);
    let granting = docs.independent_store(Some(48));
    let give = |request: AccessRequest, mode: Mode| {
        let (journal, granting, token) = (&journal, &granting, &token);
        async move {
            journal
                .release(&request, granting, token, mode, budget)
                .await
        }
    };

    let mut letters = Vec::new();
    for (run, sign_in_issuer) in [("home", ISSUER), ("outside", PROVIDER)] {
        let ready = keep(&journal, &custody, &issuer, run, budget).await;
        let count = docs.count("documents_grants").await;

        // The installation says nothing about the sign-in. The store refuses
        // the request, also when Flow asks again, and nothing is recorded.
        let unnamed = || access(&granting, run, &ready, None);
        for _ in 0..2 {
            assert_eq!(
                give(unnamed(), Mode::First).await.err(),
                Some(Failure::SignInIssuerMissing)
            );
            assert!(!journal.attempted(unnamed().key()).await.unwrap());
        }
        assert!(give(unnamed(), Mode::Lookup).await.unwrap().is_none());
        assert_eq!(docs.count("documents_grants").await, count);

        // The same step goes on once an operator names the issuer.
        let named = || access(&granting, run, &ready, Some(sign_in_issuer));
        assert_eq!(named().key(), unnamed().key());
        assert_eq!(named().digest(), unnamed().digest());
        let grant = give(named(), Mode::First).await.unwrap().unwrap();
        // The store records no issuer for somebody from home.
        assert_eq!(
            grant
                .recipient()
                .sign_in_issuer
                .as_ref()
                .map(ExternalId::as_str),
            (sign_in_issuer != ISSUER).then_some(sign_in_issuer)
        );

        // The answer was lost before Flow saved it. Flow finds the grant again.
        assert_eq!(
            db.execute(
                "UPDATE flow_delivery_attempts SET receipt=NULL WHERE operation_key=$1",
                &[&named().key()],
            )
            .await
            .unwrap(),
            1
        );
        let found = give(named(), Mode::Lookup).await.unwrap().unwrap();
        assert_eq!(found.id(), grant.id());

        // Nobody else gets a second grant under this step.
        let namesake = access(
            &granting,
            run,
            &ready,
            Some("https://other-provider.example.test"),
        );
        assert_eq!(
            give(namesake, Mode::Lookup).await.err(),
            Some(Failure::InvalidEvidence)
        );
        assert_eq!(docs.count("documents_grants").await, count + 1);
        letters.push((run, sign_in_issuer, grant));
    }

    let reader = issuer.reader("mara");
    for (_, sign_in_issuer, _) in &letters {
        for (run, owner, grant) in &letters {
            let (status, bytes) = docs
                .open(
                    &session,
                    &reader,
                    ("mara", sign_in_issuer),
                    grant.document(),
                    grant.version(),
                )
                .await;
            if owner == sign_in_issuer {
                assert_eq!((status, bytes), (200, letter(run)));
            } else {
                assert_eq!(status, 404, "{sign_in_issuer} must not open {run}");
            }
        }
    }
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    docs.finish().await;
}

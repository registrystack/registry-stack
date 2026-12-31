// SPDX-License-Identifier: Apache-2.0

//! A cancel while the answer of Document Store is missing, and a Document Store
//! that is away. A lost answer is lost between the owner's commit and Flow's
//! journal.
use super::*;
use registry_documents_client::{ActorKind, ExternalId, GrantState, GranteeRef};
use registry_flow_delivery::documents::{
    AccessRequest, ContentRef, Grant, Ready, Reservation, Store,
};
use registry_platform_config::sha256_uri;
use registry_platform_httputil::client::BearerToken;

const PDF: &[u8] = b"%PDF-1.7\n% a synthetic certificate\n%%EOF\n";

struct Case<'a> {
    db: &'a tokio_postgres::Client,
    docs: &'a Deployment,
    journal: Handoff<'a>,
    storing: Store,
    granting: Store,
    token: BearerToken,
    budget: TimeDelta,
}

impl Case<'_> {
    /// Stage the bytes of one run and prepare its reservation.
    async fn staged(&self, run: &'static str) -> (String, Reservation) {
        let source = effect(run, "file", "documents.municipal")
            .key("file")
            .unwrap();
        let content = ContentRef::file(
            &sha256_uri(run.as_bytes()),
            &source,
            &sha256_uri(PDF),
            PDF.len() as u64,
            "application/pdf",
        )
        .unwrap();
        self.journal
            .stage_file(&source, &content, PDF.to_vec())
            .await
            .unwrap();
        let request = self
            .storing
            .prepare_document(effect(run, "store", "documents.municipal"), &content, None)
            .unwrap();
        (source, request)
    }

    fn access(&self, run: &'static str, ready: &Ready) -> AccessRequest {
        let reader = GranteeRef {
            issuer: None,
            sign_in_issuer: None,
            subject: ExternalId::new("reader").unwrap(),
            kind: ActorKind::Human,
        };
        self.granting
            .prepare_release(effect(run, "grant", "documents.municipal"), reader, ready)
            .unwrap()
    }

    async fn store(
        &self,
        (source, request): &(String, Reservation),
        mode: Mode,
    ) -> Result<Option<Status>, Failure> {
        self.journal
            .archive(
                source,
                request,
                &self.storing,
                &self.token,
                mode,
                self.budget,
            )
            .await
    }

    async fn close_store(
        &self,
        (source, request): &(String, Reservation),
    ) -> Result<Option<Status>, Failure> {
        self.journal
            .close_archive(source, request, &self.storing, &self.token, self.budget)
            .await
    }

    /// Go on with a store step until its document is ready.
    async fn stored(&self, staged: &(String, Reservation)) -> Ready {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match self.store(staged, Mode::Repeat).await.unwrap() {
                    Some(Status::Ready(ready)) => break ready,
                    _ => sleep(Duration::from_millis(100)).await,
                }
            }
        })
        .await
        .unwrap()
    }

    async fn give(&self, request: &AccessRequest) -> Result<Option<Grant>, Failure> {
        self.journal
            .release(
                request,
                &self.granting,
                &self.token,
                Mode::First,
                self.budget,
            )
            .await
    }

    async fn close_access(&self, request: &AccessRequest) -> Result<Option<Grant>, Failure> {
        self.granting.settle_grant(request, &self.token).await
    }

    /// Dispatch, but let Flow fail before it can write down the answer.
    async fn lose<T>(&self, call: impl std::future::Future<Output = Result<T, Failure>>) {
        self.db
            .batch_execute(
                "ALTER TABLE flow_delivery_attempts ADD CONSTRAINT dropped_reply
                 CHECK (receipt IS NULL) NOT VALID",
            )
            .await
            .unwrap();
        assert!(matches!(call.await, Err(Failure::Unavailable)));
        self.db
            .batch_execute("ALTER TABLE flow_delivery_attempts DROP CONSTRAINT dropped_reply")
            .await
            .unwrap();
    }
}

pub(super) async fn check_cancelled_steps() {
    let issuer = Issuer::new();
    let verifier = support::Verifier::start().await;
    verifier.approve(&sha256_uri(PDF));
    let docs = Deployment::verified_documents(&issuer, &verifier).await;
    let (db, schema) = support::flow_database().await;
    let store = |hours| {
        Store::independent(
            docs.documents_client(),
            "documents.municipal",
            "city-office",
            Deployment::policy(),
            hours,
        )
        .unwrap()
    };
    let case = Case {
        db: &db,
        docs: &docs,
        journal: Handoff::new(&db),
        storing: store(None),
        granting: store(Some(48)),
        token: issuer.store(),
        budget: TimeDelta::hours(1),
    };
    let ready = cancelled_store(&case).await;
    cancelled_access(&case, &ready).await;
    owner_away(&case).await;
    other_account(&case, &issuer).await;

    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    docs.finish().await;
}

/// Document Store is away. A request that never left is asked again under the
/// same key once it is back. After the reservation that is no longer so.
async fn owner_away(case: &Case<'_>) {
    let away = |hours| {
        Store::independent(
            support::documents_client(&support::closed_origin()),
            "documents.municipal",
            "city-office",
            Deployment::policy(),
            hours,
        )
        .unwrap()
    };
    let documents = case.docs.count("documents_documents").await;
    let grants = case.docs.count("documents_grants").await;
    let (storing, granting) = (away(None), away(Some(48)));
    let staged = case.staged("away").await;
    let (source, request) = &staged;
    let archive = |store, mode| {
        case.journal
            .archive(source, request, store, &case.token, mode, case.budget)
    };
    assert_eq!(
        archive(&storing, Mode::First).await.err(),
        Some(Failure::NotSent)
    );
    assert_eq!(
        archive(&storing, Mode::Repeat).await.err(),
        Some(Failure::NotSent)
    );
    // A lookup never says so. An earlier request may have been taken.
    assert_eq!(
        archive(&storing, Mode::Lookup).await.err(),
        Some(Failure::Unavailable)
    );
    assert_eq!(case.docs.count("documents_documents").await, documents);

    // The reservation was made and its answer was lost. Read it back, and then
    // lose the connection before the upload.
    case.lose(archive(&case.storing, Mode::Repeat)).await;
    assert!(matches!(
        archive(&case.storing, Mode::Lookup).await,
        Ok(Some(Status::AwaitingContent))
    ));
    assert_eq!(
        archive(&storing, Mode::Repeat).await.err(),
        Some(Failure::Unavailable)
    );
    let ready = case.stored(&staged).await;
    assert_eq!(case.docs.count("documents_documents").await, documents + 1);

    let access = case.access("away", &ready);
    let release = |store, mode| {
        case.journal
            .release(&access, store, &case.token, mode, case.budget)
    };
    for mode in [Mode::First, Mode::Repeat] {
        assert_eq!(release(&granting, mode).await.err(), Some(Failure::NotSent));
    }
    assert_eq!(
        release(&granting, Mode::Lookup).await.err(),
        Some(Failure::Unavailable)
    );
    let given = release(&case.granting, Mode::Repeat).await.unwrap();
    assert_eq!(given.unwrap().recipient().subject.as_str(), "reader");
    assert_eq!(case.docs.count("documents_grants").await, grants + 1);

    // A cancel comes while Document Store is away. Once it is back, the check
    // closes both keys and makes nothing.
    let stopped = case.staged("stopped").await;
    let (source, request) = &stopped;
    let first = case.journal.archive(
        source,
        request,
        &storing,
        &case.token,
        Mode::First,
        case.budget,
    );
    assert_eq!(first.await.err(), Some(Failure::NotSent));
    assert!(matches!(case.close_store(&stopped).await, Ok(None)));
    assert_eq!(
        case.store(&stopped, Mode::Repeat).await.err(),
        Some(Failure::Expired)
    );
    assert_eq!(case.docs.count("documents_documents").await, documents + 1);

    let stopped = case.access("stopped", &ready);
    let first = case
        .journal
        .release(&stopped, &granting, &case.token, Mode::First, case.budget);
    assert_eq!(first.await.err(), Some(Failure::NotSent));
    assert!(matches!(case.close_access(&stopped).await, Ok(None)));
    assert_eq!(case.docs.count("documents_grants").await, grants + 1);
}

/// Stage a document whose first request finds nobody at `away`.
async fn not_sent(case: &Case<'_>, away: &Store, run: &'static str) -> (String, Reservation) {
    let staged = case.staged(run).await;
    let (source, request) = &staged;
    let first = case
        .journal
        .archive(source, request, away, &case.token, Mode::First, case.budget);
    assert_eq!(first.await.err(), Some(Failure::NotSent));
    staged
}

/// Document Store was away for the first request, and Flow uses another account
/// when it is back. The caller has prepared the step again under that account.
async fn other_account(case: &Case<'_>, issuer: &Issuer) {
    let away = Store::independent(
        support::documents_client(&support::closed_origin()),
        "documents.municipal",
        "city-office",
        Deployment::policy(),
        None,
    )
    .unwrap();
    let with = |token| Case {
        db: case.db,
        docs: case.docs,
        journal: Handoff::new(case.db),
        storing: Store::independent(
            case.docs.documents_client(),
            "documents.municipal",
            "city-office",
            Deployment::policy(),
            None,
        )
        .unwrap(),
        granting: Store::independent(
            case.docs.documents_client(),
            "documents.municipal",
            "city-office",
            Deployment::policy(),
            Some(48),
        )
        .unwrap(),
        token,
        budget: case.budget,
    };

    // The same office at a sign-in service that moved stores it once.
    let contents = case.docs.count("documents_contents").await;
    let moved = with(issuer.other_store(true));
    let staged = not_sent(case, &away, "moved").await;
    moved.stored(&staged).await;
    assert!(matches!(
        moved.store(&staged, Mode::Repeat).await,
        Ok(Some(Status::Ready(_)))
    ));
    assert_eq!(case.docs.count("documents_contents").await, contents + 1);

    // Another office gets the reservation in its own custody. Flow sends no
    // file there, and a cancel ends the step.
    let archive = with(issuer.other_store(false));
    let staged = not_sent(case, &away, "archive").await;
    for _ in 0..2 {
        assert_eq!(
            archive.store(&staged, Mode::Repeat).await.err(),
            Some(Failure::Refused)
        );
        assert!(matches!(
            archive.store(&staged, Mode::Lookup).await,
            Ok(None)
        ));
    }
    assert!(matches!(archive.close_store(&staged).await, Ok(None)));
    assert_eq!(case.docs.count("documents_contents").await, contents + 1);

    // The step goes on when Flow uses the first office again.
    let staged = not_sent(case, &away, "returned").await;
    assert_eq!(
        archive.store(&staged, Mode::Repeat).await.err(),
        Some(Failure::Refused)
    );
    case.stored(&staged).await;
    assert_eq!(case.docs.count("documents_contents").await, contents + 2);

    // A row that counts its account goes on with it, and with no other.
    let staged = not_sent(case, &away, "counted").await;
    let counted = |token: &BearerToken| {
        let value = serde_json::to_value((staged.1.digest(), token.caller_digest())).unwrap();
        sha256_uri(&registry_platform_canonical_json::canonicalize_json(&value).unwrap())
    };
    let binding = counted(&case.token);
    let value = serde_json::to_value((&binding, staged.1.upload_key())).unwrap();
    let upload = sha256_uri(&registry_platform_canonical_json::canonicalize_json(&value).unwrap());
    for (key, binding) in [(staged.1.key(), &binding), (staged.1.upload_key(), &upload)] {
        case.db
            .execute(
                "UPDATE flow_delivery_attempts SET binding=$2 WHERE operation_key=$1",
                &[&key, binding],
            )
            .await
            .unwrap();
    }
    assert_eq!(
        moved.store(&staged, Mode::Repeat).await.err(),
        Some(Failure::Binding)
    );
    case.stored(&staged).await;
    assert_eq!(case.docs.count("documents_contents").await, contents + 3);
}

async fn cancelled_store(case: &Case<'_>) -> Ready {
    // The request never left. The closed key refuses a worker that is late.
    let late = case.staged("late").await;
    for _ in 0..2 {
        assert!(matches!(case.close_store(&late).await, Ok(None)));
    }
    assert!(matches!(
        case.store(&late, Mode::First).await,
        Err(Failure::Expired)
    ));
    assert_eq!(case.docs.count("documents_documents").await, 0);

    // The owner reserved and the answer was lost. The cancel finds the
    // reservation, and sends no file.
    let reserved = case.staged("reserved").await;
    case.lose(case.store(&reserved, Mode::First)).await;
    for _ in 0..2 {
        assert!(matches!(
            case.close_store(&reserved).await,
            Ok(Some(Status::Pending))
        ));
    }
    assert_eq!(case.docs.count("documents_documents").await, 1);
    assert_eq!(case.docs.count("documents_contents").await, 0);

    // The owner has the whole document and Flow has none of its answers. The
    // cancel reports the document.
    let lost = case.staged("lost").await;
    case.lose(case.store(&lost, Mode::First)).await;
    case.stored(&lost).await;
    case.db
        .batch_execute("UPDATE flow_delivery_attempts SET receipt = NULL")
        .await
        .unwrap();
    let Ok(Some(Status::Ready(ready))) = case.close_store(&lost).await else {
        panic!("the cancelled step reports its document")
    };
    assert_eq!(case.docs.count("documents_documents").await, 2);
    assert_eq!(case.docs.count("documents_contents").await, 1);

    // One second past the deadline another worker's upload can still end.
    let lapsing = case.staged("lapsing").await;
    case.lose(case.store(&lapsing, Mode::First)).await;
    case.docs
        .set(
            "UPDATE documents_versions SET upload_expires_at = reserved_at + interval '1 second'
             WHERE upload_state = 'reserved'",
        )
        .await;
    sleep(Duration::from_millis(2100)).await;
    assert!(matches!(
        case.close_store(&lapsing).await,
        Ok(Some(Status::Pending))
    ));

    // Well past the deadline nothing can be stored any more.
    let lapsed = case.staged("lapsed").await;
    case.lose(case.store(&lapsed, Mode::First)).await;
    case.docs
        .set(
            "UPDATE documents_versions SET reserved_at = reserved_at - interval '1 hour',
             upload_expires_at = reserved_at - interval '10 minutes'
             WHERE upload_state = 'reserved'",
        )
        .await;
    assert!(matches!(case.close_store(&lapsed).await, Ok(None)));

    // Flow read a later deadline than the owner now applies. The cancel waits
    // for the later one and reports no error.
    let refused = case.staged("refused").await;
    case.lose(case.store(&refused, Mode::First)).await;
    assert!(matches!(
        case.store(&refused, Mode::Lookup).await,
        Ok(Some(Status::AwaitingContent))
    ));
    case.docs
        .set(
            "UPDATE documents_versions SET reserved_at = reserved_at - interval '1 hour',
             upload_expires_at = reserved_at - interval '10 minutes'
             WHERE upload_state = 'reserved'",
        )
        .await;
    assert!(matches!(
        case.close_store(&refused).await,
        Ok(Some(Status::Pending))
    ));
    assert_eq!(case.docs.count("documents_contents").await, 1);

    // The owner made something and no longer keeps the answer. That is never
    // the same as a closed key.
    let forgotten = case.staged("forgotten").await;
    case.lose(case.store(&forgotten, Mode::First)).await;
    forget_answers(case).await;
    assert!(matches!(
        case.close_store(&forgotten).await,
        Err(Failure::Expired)
    ));
    ready
}

async fn cancelled_access(case: &Case<'_>, ready: &Ready) {
    let late = case.access("late", ready);
    for _ in 0..2 {
        assert!(matches!(case.close_access(&late).await, Ok(None)));
    }
    assert!(matches!(case.give(&late).await, Err(Failure::Expired)));
    assert_eq!(case.docs.count("documents_grants").await, 0);

    let lost = case.access("lost", ready);
    case.lose(case.give(&lost)).await;
    let given = case
        .close_access(&lost)
        .await
        .unwrap()
        .expect("the lost access");
    assert_eq!(given.recipient().subject.as_str(), "reader");
    assert!(given.state() == GrantState::Active);
    assert_eq!(case.docs.count("documents_grants").await, 1);

    // Access that ended before the cancel is reported as ended.
    let ended = case.access("ended", ready);
    case.lose(case.give(&ended)).await;
    case.docs
        .set(
            "UPDATE documents_grants SET issued_at = issued_at - interval '3 days',
             expires_at = expires_at - interval '3 days'",
        )
        .await;
    let ended = case.close_access(&ended).await.unwrap().unwrap();
    assert!(ended.state() == GrantState::Expired);
    let revoked = case.access("revoked", ready);
    case.lose(case.give(&revoked)).await;
    let grant = case.close_access(&revoked).await.unwrap().unwrap();
    case.docs
        .documents_client()
        .revoke_grant(&case.token, grant.id())
        .await
        .unwrap();
    let grant = case.close_access(&revoked).await.unwrap().unwrap();
    assert!(grant.state() == GrantState::Revoked);

    let forgotten = case.access("forgotten", ready);
    case.lose(case.give(&forgotten)).await;
    forget_answers(case).await;
    assert!(matches!(
        case.close_access(&forgotten).await,
        Err(Failure::Expired)
    ));

    // The custodian removed the document. No new access is possible, but a
    // cancel can still name it to close a key.
    case.docs
        .documents_client()
        .request_erasure(&case.token, ready.document())
        .await
        .unwrap();
    // The answer of its store step may be lost too. The cancel says that the
    // document was removed, not that there never was one.
    let lost = case.staged("lost").await;
    assert!(matches!(
        case.close_store(&lost).await,
        Ok(Some(Status::Removed))
    ));
    let subject = sha256_uri(b"lost");
    let (document, version) = (ready.document(), ready.version());
    assert!(matches!(
        case.granting
            .ready(&case.token, document, version, &subject, None)
            .await,
        Err(Failure::Denied)
    ));
    let known = case
        .granting
        .known(&case.token, document, version, &subject, None)
        .await
        .unwrap();
    assert!(known == *ready);
    let removed = case.access("removed", &known);
    assert!(matches!(case.close_access(&removed).await, Ok(None)));
}

/// End the period in which the owner keeps its answers.
async fn forget_answers(case: &Case<'_>) {
    case.docs
        .set(
            "UPDATE documents_idempotency SET created_at = created_at - interval '1 year',
             expires_at = created_at - interval '1 day'",
        )
        .await;
}

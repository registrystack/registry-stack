// SPDX-License-Identifier: Apache-2.0
use super::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn intent() -> Intent {
    Intent {
        binding: id(1),
        attempt: id(2),
        scope: id(3),
        generation: id(4),
        selection: id(5),
        target: [6; 32],
        work: [7; 32],
        valid_before: 4_000,
    }
}

fn claims() -> ActionClaimContext {
    ActionClaimContext::new(
        "attach".into(),
        "actor".into(),
        "operator".into(),
        None,
        BTreeSet::from(["created".into(), "updated".into()]),
    )
    .unwrap()
    .with_acting_for(Some(id(8)))
}

fn bound(claims: &ActionClaimContext, key: &str, request: u8) -> ResolvedIdempotencyBinding {
    resolve_action_binding(
        &AuditProfile::unkeyed_dev_only(),
        &IdempotencyPolicy::default(),
        &ActionIdempotencyBinding {
            key,
            context: claims,
            method: HttpMethod::Post,
            route: "/v1/actions/attach",
            package_revision: "current",
            action_contract_fingerprint: "contract",
            target_authority: &BTreeMap::new(),
            result_effects: claims.result_effects(),
            canonical_request_digest: [request; 32],
            answer_digest: None,
        },
    )
    .unwrap()
}

fn attempt(intent: Intent, slot: Uuid, key: &str, request: u8) -> Attempt {
    let claims = claims();
    let binding = bound(&claims, key, request);
    let plan = Plan {
        link: "created".into(),
        entity: "edge".into(),
        subject_effect: "updated".into(),
        subject_field: "parent".into(),
        scope_field: "local".into(),
        changes: BTreeMap::from([("updated".into(), ("subject".into(), id(12), 6))]),
    };
    Attempt::new(intent, id(9), slot, &binding, &claims, "current", plan).unwrap()
}

fn initial() -> Attempt {
    attempt(intent(), id(10), "first", 11)
}

#[test]
fn commitment_binds_command_slot_and_every_original_input() {
    let first = initial();
    let record = first.start(false);
    assert!(first
        .restore(std::slice::from_ref(&record))
        .unwrap()
        .pending());
    for change in [
        attempt(intent(), id(90), "first", 11),
        attempt(intent(), id(10), "other", 11),
        attempt(intent(), id(10), "first", 22),
        attempt(
            Intent {
                work: [8; 32],
                ..intent()
            },
            id(10),
            "first",
            11,
        ),
        attempt(
            Intent {
                valid_before: 4001,
                ..intent()
            },
            id(10),
            "first",
            11,
        ),
    ] {
        assert!(matches!(
            change.restore(std::slice::from_ref(&record)),
            Err(MutationError::Conflict)
        ));
    }
}

#[test]
fn deadlines_are_exclusive_and_cannot_be_extended_by_renewal() {
    let a = initial();
    assert!(a.current(3999, 5000).is_ok());
    for (now, current) in [(4000, 5000), (20, 20), (0, 5000), (1, 0), (9, i64::MAX)] {
        assert!(a.current(now, current).is_err());
    }
}

#[test]
fn a_generic_terminal_audit_cannot_certify_prevention() {
    let a = initial();
    let unrelated = AuditEntry::response(
        crate::audit::AUDIT_SCHEMA,
        id(33).to_string(),
        json!({
            "requestId": id(33).to_string(), "phase": "terminal",
            "actionId": "attach", "activationId": "current",
            "outcome": "unresolved", "method": "POST", "resultCount": 0
        }),
    );
    assert!(matches!(
        a.stop_fact(Reason::Cancelled, &unrelated),
        Err(MutationError::Unavailable)
    ));
}

#[test]
fn early_stop_survives_restart_and_audit_obligation() {
    let a = initial();
    let stop = a.stop_fact(Reason::Cancelled, &audit(1)).unwrap();
    let mut rows = vec![a.start(true), stop.clone()];
    assert!(!a.restore(&rows).unwrap().pending());
    assert_eq!(
        a.restore(&rows).unwrap().visible(None).unwrap(),
        Resolution::Unknown
    );
    assert!(a.restore(&rows[..1]).is_err());
    assert!(a.restore(&rows[1..]).is_err());
    assert!(a.publication(&stop, &audit(2)).is_err());
    rows.push(a.publication(&stop, &audit(1)).unwrap());
    rows.reverse();
    assert_eq!(
        a.restore(&rows).unwrap().visible(None).unwrap(),
        Resolution::Stopped(Reason::Cancelled)
    );
    rows.push(a.stop_fact(Reason::Expired, &audit(3)).unwrap());
    assert!(a.restore(&rows).is_err());
}

fn audit(n: u128) -> AuditEntry {
    AuditEntry::response(
        crate::audit::AUDIT_SCHEMA,
        id(n).to_string(),
        json!({
            "requestId": id(n).to_string(), "phase": "terminal", "actionId": "attach",
            "outcome": "returned", "method": "POST", "activationId": "current", "resultCount": 0
        }),
    )
}

fn commit_audit(application: Uuid) -> AuditEntry {
    let profile = AuditProfile::unkeyed_dev_only();
    let reference = action_application_reference(&profile, "current", application).unwrap();
    AuditEntry::response(
        crate::audit::AUDIT_SCHEMA,
        id(22).to_string(),
        json!({
            "requestId": id(22).to_string(),
            "phase": "terminal", "outcome": "committed", "actionId": "attach",
            "activationId": "current", "applicationReference": reference,
        }),
    )
}

fn result_map() -> Map<String, Value> {
    Map::from_iter([
        (
            "created".into(),
            action_result_json("edge", &id(15).to_string(), 1),
        ),
        (
            "updated".into(),
            action_result_json("subject", &id(12).to_string(), 7),
        ),
    ])
}

fn held(results: &Map<String, Value>) -> HeldResponse {
    HeldResponse::from_json(
        200,
        &json!({
            "action": "attach",
            "applicationId": id(13).to_string(),
            "actingFor": id(8).to_string(),
            "results": results,
        }),
        BTreeMap::new(),
    )
    .unwrap()
}

#[test]
fn only_the_exact_native_association_can_be_reported_after_publication() {
    let a = initial();
    let map = result_map();
    let native = a.check_native(id(13), &map, &held(&map)).unwrap();
    let profile = AuditProfile::unkeyed_dev_only();
    let entry = commit_audit(id(13));
    let link = a.link_fact(&native, id(14), &entry, &profile).unwrap();
    let mut rows = vec![a.start(false), link.clone()];
    let restored = a.restore(&rows).unwrap();
    store::NativeKey::Applied(id(13)).check(&restored).unwrap();
    assert!(store::NativeKey::Applied(id(14)).check(&restored).is_err());
    assert!(store::NativeKey::Prevented.check(&restored).is_err());
    assert_eq!(
        a.restore(&rows).unwrap().visible(Some(&native)).unwrap(),
        Resolution::Unknown
    );
    rows.push(a.publication(&link, &entry).unwrap());
    let restored = a.restore(&rows).unwrap();
    assert_eq!(restored.visible(None).unwrap(), Resolution::Unknown);
    assert_eq!(
        restored.visible(Some(&native)).unwrap(),
        Resolution::Linked(id(14))
    );
    assert!(a.check_native(id(99), &map, &held(&map)).is_err());
    for (name, field, value) in [
        ("created", "recordType", json!("other")),
        ("created", "revision", json!(2)),
        ("updated", "revision", json!(6)),
        ("updated", "recordId", json!(id(17).to_string())),
    ] {
        let mut changed = map.clone();
        changed.get_mut(name).unwrap()[field] = value;
        assert!(a.check_native(id(13), &changed, &held(&changed)).is_err());
    }
    rows[1] = a.link_fact(&native, id(15), &entry, &profile).unwrap();
    assert!(a.restore(&rows).is_err());
    rows[0] = a.start(true);
    assert!(a.restore(&rows[..2]).is_err());
}

#[test]
fn an_exact_receipt_still_requires_the_right_written_relationship_and_predecessor() {
    let a = initial();
    let results = result_map();
    let native = a.check_native(id(13), &results, &held(&results)).unwrap();
    let created = CurrentRow {
        record_uuid: id(15),
        record_id: id(15).to_string(),
        record_revision: 1,
        predecessor_revision: None,
        record_lifecycle: "active".into(),
        before_data: None,
        data: Map::from_iter([
            ("parent".into(), json!(id(12).to_string())),
            ("local".into(), json!(intent().scope.to_string())),
        ]),
    };
    let subject = CurrentRow {
        record_uuid: id(12),
        record_id: id(12).to_string(),
        record_revision: 7,
        predecessor_revision: Some(6),
        record_lifecycle: "active".into(),
        before_data: Some(Map::new()),
        data: Map::new(),
    };
    let edge = ("edge".to_owned(), id(15));
    let target = ("subject".to_owned(), id(12));
    let mut rows = BTreeMap::from([(edge.clone(), created), (target.clone(), subject)]);
    a.check_posting(&native, &rows).unwrap();
    for field in ["parent", "local"] {
        let mut changed = rows.clone();
        changed
            .get_mut(&edge)
            .unwrap()
            .data
            .insert(field.into(), json!(id(99).to_string()));
        assert!(a.check_posting(&native, &changed).is_err());
    }
    rows.get_mut(&target).unwrap().predecessor_revision = Some(5);
    assert!(a.check_posting(&native, &rows).is_err());
    rows.remove(&target);
    assert!(a.check_posting(&native, &rows).is_err());
}

#[test]
fn a_different_application_cannot_supply_the_audit_obligation() {
    let a = initial();
    let results = result_map();
    let native = a.check_native(id(13), &results, &held(&results)).unwrap();
    let profile = AuditProfile::unkeyed_dev_only();
    assert!(a
        .link_fact(&native, id(14), &commit_audit(id(98)), &profile)
        .is_err());
    assert!(a.link_fact(&native, id(14), &audit(1), &profile).is_err());
    assert!(a
        .stop_fact(Reason::PreconditionRefused, &commit_audit(id(13)))
        .is_err());
}

#[test]
fn current_native_command_and_party_must_still_match() {
    let a = initial();
    let actor = claims();
    let other_party = claims().with_acting_for(Some(id(99)));
    let binding = bound(&actor, "first", 11);
    let changed = bound(&actor, "first", 12);
    let current = store::Current {
        claims: &actor,
        native: &binding,
        upper: 200,
        limit: 500,
    };
    a.check_current(&current).unwrap();
    assert!(a
        .check_current(&store::Current {
            native: &changed,
            ..current
        })
        .is_err());
    assert!(a
        .check_current(&store::Current {
            claims: &other_party,
            ..current
        })
        .is_err());
}

#[test]
fn the_frozen_version_one_intent_keeps_its_exact_digest() {
    let parse = |s| Uuid::parse_str(s).unwrap();
    let intent = Intent {
        binding: parse("00000001-0000-4000-8000-000000000001"),
        attempt: parse("0000000b-0000-4000-8000-00000000000b"),
        scope: parse("00000002-0000-4000-8000-000000000002"),
        generation: parse("00000015-0000-4000-8000-000000000015"),
        selection: parse("0000001f-0000-4000-8000-00000000001f"),
        target: hex::decode("d33dafe64e1f6081ea186840a2c70c5dade68562d46b3d65c8441b5a51021e3a")
            .unwrap()
            .try_into()
            .unwrap(),
        work: hex::decode("5617329b282667e1b9c189affb5f459f13e39f828ca1bbf1b65e638cd806f20e")
            .unwrap()
            .try_into()
            .unwrap(),
        valid_before: 2_000_000_000_123,
    };
    let a = attempt(intent, id(10), "first", 11);
    assert_eq!(
        a.matched.intent_digest,
        "sha256:b030f4fae3c40a68d6bf2db92b97981d022e9834893ab3ca453a14b2a3a922e5"
    );
}

#[test]
fn owner_markers_are_private_and_are_never_successful_action_receipts() {
    let a = initial();
    let first = a.start(false);
    let stop = a.stop_fact(Reason::Cancelled, &audit(1)).unwrap();
    let published = a.publication(&stop, &audit(1)).unwrap();
    assert_eq!(first.key, a.start(true).key);
    assert_ne!(first.key, stop.key);
    assert_ne!(stop.key, published.key);
    for row in [first, stop, published] {
        let bytes = row.data.to_string();
        assert!(bytes.len() <= 4096);
        for plaintext in ["actor", "operator", "attach", "subject", "first"] {
            assert!(!bytes.contains(plaintext));
        }
    }
    let draft = include_str!("draft.sql");
    assert!(!draft.contains("GRANT "));
    assert!(draft.contains("response_status IS NULL AND response_body IS NULL"));
    assert!(draft.contains("response_status IS NOT NULL AND response_headers IS NOT NULL"));
    assert!(draft.contains("receipt_expires_at IS NULL AND receipt_dropped_at IS NULL"));
}

#[test]
fn generation_is_unique_across_slots_even_after_stop() {
    let a = initial();
    let b = attempt(
        Intent {
            attempt: id(77),
            scope: id(78),
            ..intent()
        },
        id(79),
        "next",
        30,
    );
    assert_ne!(a.slot, b.slot);
    for fenced in [true, false] {
        let first = a.start(fenced);
        let other = b.start(false);
        let generation_key = |f: &Fact| {
            let intent = &f.data["original"]["intent"];
            (
                intent["key"]["binding"].clone(),
                intent["generation"].clone(),
            )
        };
        assert_eq!(generation_key(&first), generation_key(&other));
        let independent = attempt(
            Intent {
                generation: id(92),
                ..intent()
            },
            id(79),
            "third",
            31,
        );
        assert_ne!(
            generation_key(&first),
            generation_key(&independent.start(false))
        );
    }
    let index = schema::INDEXES
        .iter()
        .find(|index| index.name == "registry_association_binding_generation")
        .unwrap()
        .statement;
    assert!(index.contains("{original,intent,key,binding}"));
    assert!(index.contains("{original,intent,generation}"));
    assert!(index.contains("IN ('prepared','fenced')"));
    assert!(!index.contains("slot"));
}

// Compile the transaction calls with native types and the Send bound used by
// the Action worker. No database or constructed transaction is involved.
#[test]
fn bookkeeping_futures_fit_the_native_action_worker() {
    use std::future::Future;
    fn worker<T>(_: impl Future<Output = Result<T>> + Send) {}
    let _prepare =
        |tx: GuardedTransaction<'_>, a: &Attempt, binding: &ResolvedIdempotencyBinding| {
            worker(a.prepare(tx, &a.matched, binding, || Err(MutationError::Unavailable)));
        };
    let _recover = |tx: GuardedTransaction<'_>,
                    a: &Attempt,
                    binding: &ResolvedIdempotencyBinding,
                    audit: &RegistryAudit,
                    posture: registry_platform_config::Posture| {
        worker(a.recover_publication(tx, &a.matched, binding, audit, posture));
    };
    let _check = |tx: &mut GuardedTransaction<'_>,
                  a: &Attempt,
                  held: &HeldResponse,
                  written: &BTreeMap<(String, Uuid), CurrentRow>,
                  entry: &AuditEntry,
                  profile: &AuditProfile,
                  binding: &ResolvedIdempotencyBinding,
                  settlement: store::Settlement<'_>,
                  accepted: &recovery::Accepted,
                  replay: &MutationOutcome| {
        worker(a.lock(tx, &a.matched, binding));
        worker(async {
            a.lock(tx, &a.matched, binding)
                .await?
                .resolve(Some(replay))
                .await
        });
        let refuse = || Err(MutationError::Unavailable);

        worker(a.record_stop(tx, &a.matched, Reason::Cancelled, settlement));
        worker(async {
            let mut locked = a.lock(tx, &a.matched, binding).await?;
            let _native_guard: &mut GuardedTransaction<'_> =
                locked.require_prepared(refuse).await?;
            locked
                .record_link(held, written, entry, profile, refuse)
                .await
        });
        worker(async {
            a.lock(tx, &a.matched, binding)
                .await?
                .record_publication(accepted)
                .await
        });
    };
}

#[test]
fn readback_keeps_the_original_match_and_never_acknowledges_preparation() {
    let a = initial();
    let recorded = a.restore(&[a.start(false)]).unwrap();
    let answer = a.observe(recorded.visible(None).unwrap());
    assert_eq!(answer.kind, Resolution::Pending);
    assert_eq!(answer.matched.binding, intent().binding);
    assert_eq!(answer.matched.attempt, intent().attempt);
    assert_eq!(answer.matched.intent_digest, a.matched.intent_digest);
    let changed = attempt(
        Intent {
            work: [9; 32],
            ..intent()
        },
        id(10),
        "first",
        11,
    );
    assert!(changed.matched != answer.matched);
}

#[test]
fn settlement_needs_the_original_binding_and_exact_native_response_journal_entry() {
    let a = initial();
    let claims = claims();
    let binding = bound(&claims, "first", 11);
    let profile = AuditProfile::unkeyed_dev_only();
    let correlation = RequestCorrelation::breg_created();
    a.check_binding(&binding).unwrap();
    assert!(a.check_binding(&bound(&claims, "different", 11)).is_err());
    assert!(a.check_binding(&bound(&claims, "first", 12)).is_err());
    let entry = terminal_entry(
        &profile,
        TerminalAudit {
            context: None,
            outcome: TerminalAuditOutcome::Returned,
            method: HttpMethod::Post,
            operation_id: "operation".into(),
            entity_id: None,
            action_id: Some(a.action.clone()),
            package_revision: a.activation.clone(),
            selected_access_profile: claims.access_profile().to_owned(),
            purpose_present: false,
            principal_reference: Some(binding.principal_reference.clone()),
            record_reference: None,
            record_revision: None,
            result_count: Some(0),
            field_set_reference: None,
            acting_for: claims.acting_for(),
            memberships: vec![],
            hierarchy_move: None,
            correlation: correlation.clone(),
        },
    )
    .unwrap();
    let settlement = store::Settlement {
        binding: &binding,
        operation: "operation",
        correlation: &correlation,
        entry: &entry,
    };
    settlement.check().unwrap();
    let fact = a.stop_fact(Reason::Cancelled, &entry).unwrap();
    let restored = a.restore(&[a.start(false), fact]).unwrap();
    assert_eq!(restored.visible(None).unwrap(), Resolution::Unknown);
    store::NativeKey::Prevented.check(&restored).unwrap();
    assert!(store::NativeKey::Vacant.check(&restored).is_err());
    assert!(store::NativeKey::Applied(id(13)).check(&restored).is_err());
    let different = RequestCorrelation::breg_created();
    assert!(store::Settlement {
        correlation: &different,
        ..settlement
    }
    .check()
    .is_err());
    assert!(store::Settlement {
        operation: "unrelated",
        ..settlement
    }
    .check()
    .is_err());
    for (key, value) in [
        ("principalReference", json!("other")),
        ("traceId", json!("other")),
        ("resultCount", json!(1)),
        ("resultCount", json!(false)),
        ("method", json!("GET")),
        ("activationId", json!("other")),
        ("applicationReference", json!(null)),
    ] {
        let mut body = entry.record().clone();
        body[key] = value;
        let wrong = AuditEntry::response(
            crate::audit::AUDIT_SCHEMA,
            entry.correlation().to_owned(),
            body,
        );
        assert!(
            store::Settlement {
                entry: &wrong,
                ..settlement
            }
            .check()
            .is_err()
                || a.stop_fact(Reason::Cancelled, &wrong).is_err()
        );
    }
}

fn owner_audit_profile() -> AuditProfile {
    let mut key = zeroize::Zeroizing::new(vec![0; 32]);
    getrandom::fill(key.as_mut_slice()).expect("generate an audit key for this owner fixture");
    AuditProfile::production_from_secret_bytes(key).expect("valid keyed owner audit profile")
}

#[cfg(feature = "postgres-test")]
#[path = "postgres.rs"]
mod postgres;

#[test]
fn association_requires_the_complete_named_disclosure_at_each_check() {
    let full = claims();
    let original = bound(&full, "first", 11);
    for effects in [
        BTreeSet::new(),
        BTreeSet::from(["created".into()]),
        BTreeSet::from(["updated".into()]),
        BTreeSet::from(["updated".into(), "other".into()]),
        BTreeSet::from(["created".into(), "updated".into(), "other".into()]),
    ] {
        let narrowed = ActionClaimContext::new(
            "attach".into(),
            "actor".into(),
            "operator".into(),
            None,
            effects,
        )
        .unwrap()
        .with_acting_for(Some(id(8)));
        assert!(Attempt::new(
            intent(),
            id(9),
            id(10),
            &bound(&narrowed, "first", 11),
            &narrowed,
            "current",
            initial().plan,
        )
        .is_err());
        assert!(initial()
            .check_current(&store::Current {
                claims: &narrowed,
                native: &original,
                upper: 1,
                limit: 2,
            })
            .is_err());
    }
}

#[tokio::test]
async fn only_a_retained_exact_pair_can_recover_publication() {
    use registry_platform_audit::{
        AuditDestination, AuditSegments, AuditWriter, FileDestination, MIN_AUDIT_ROTATE_BYTES,
    };
    use registry_platform_config::Posture;
    let a = initial();
    let request_id = id(64).to_string();
    let mut request = json!({
        "phase":"attempt", "method":"POST", "operationId":"attach", "traceId":"trace",
        "requestId":request_id, "actionId":"attach", "activationId":"current",
        "selectedAccessProfile":"operator", "purposePresent":false, "principalReference":"principal"
    });
    let mut terminal = request.clone();
    terminal["phase"] = json!("terminal");
    terminal["outcome"] = json!("returned");
    terminal["resultCount"] = json!(0);
    let begin = |record| AuditEntry::request(crate::audit::AUDIT_SCHEMA, &request_id, record);
    let end = |record| AuditEntry::response(crate::audit::AUDIT_SCHEMA, &request_id, record);
    let first = begin(request.clone());
    let last = end(terminal.clone());
    let fact = a.stop_fact(Reason::Cancelled, &last).unwrap();
    let posture = Posture::Production;
    let memory = RegistryAudit::new(
        owner_audit_profile(),
        AuditWriter::from_line_sink(Box::new(std::io::sink()), posture),
    );
    memory.writer().append(first.clone()).await.unwrap();
    memory.writer().append(last.clone()).await.unwrap();
    assert!(recovery::accepted(&a, fact.clone(), &memory, posture)
        .await
        .is_err());
    request["selectedAccessProfile"] = json!("another");
    terminal["resultCount"] = json!(1);
    for entries in [
        vec![],
        vec![first.clone()],
        vec![last.clone()],
        vec![last.clone(), first.clone()],
        vec![first.clone(), first.clone(), last.clone()],
        vec![first.clone(), last.clone(), last.clone()],
        vec![first.clone(), end(terminal)],
        vec![begin(request), last.clone()],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let file =
            AuditDestination::File(FileDestination::new(directory.path().join("stream")).unwrap());
        let writer = AuditWriter::open(file.clone(), posture).await.unwrap();
        for entry in entries {
            writer.append(entry).await.unwrap();
        }
        drop(writer);
        let journal = RegistryAudit::new(
            owner_audit_profile(),
            AuditWriter::open(file, posture).await.unwrap(),
        );
        assert!(recovery::accepted(&a, fact.clone(), &journal, posture)
            .await
            .is_err());
    }

    // Put the two halves in different segments with a real writer rotation.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stream");
    let file = AuditDestination::File(
        FileDestination::new(path.clone())
            .unwrap()
            .with_rotate_bytes(MIN_AUDIT_ROTATE_BYTES)
            .unwrap(),
    );
    let profile = owner_audit_profile();
    let journal = RegistryAudit::new(
        profile.clone(),
        AuditWriter::open(file.clone(), posture).await.unwrap(),
    );
    journal.writer().append(first).await.unwrap();
    for n in [65, 66] {
        journal
            .writer()
            .append(AuditEntry::request(
                "fixture",
                id(n).to_string(),
                json!({"padding":"x".repeat(530_000)}),
            ))
            .await
            .unwrap();
    }
    journal.writer().append(last).await.unwrap();
    assert!(recovery::accepted(&a, fact.clone(), &journal, posture)
        .await
        .is_err());
    drop(journal);
    assert_eq!(AuditSegments::new(&path).sealed(2).unwrap().len(), 1);
    let journal = RegistryAudit::new(profile, AuditWriter::open(file, posture).await.unwrap());
    assert!(
        recovery::accepted(&a, fact.clone(), &journal, Posture::Development)
            .await
            .is_err()
    );
    let accepted = recovery::accepted(&a, fact.clone(), &journal, posture)
        .await
        .unwrap();
    let marker = accepted.marker(&fact).unwrap();
    let mut changed = fact.clone();
    changed.binding.push('x');
    assert!(accepted.marker(&changed).is_err());
    assert_eq!(
        a.restore(&[a.start(true), fact, marker.clone()])
            .unwrap()
            .visible(None)
            .unwrap(),
        Resolution::Stopped(Reason::Cancelled)
    );
    assert_eq!(journal.writer().durable_writes(), 0);
}

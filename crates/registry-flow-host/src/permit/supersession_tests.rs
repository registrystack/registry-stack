// SPDX-License-Identifier: Apache-2.0
use super::register::Change;
use super::*;
use registry_review_protocol::ReviewCancelResponse;

#[test]
fn withdrawal_requires_the_exact_submitted_revision_and_its_verified_predecessor() {
    let owner = office_owner();
    for projection in [call::CURRENT, call::ATTENDANCE] {
        let mut r = admitted();
        r.call["projection"] = json!(projection);
        let call::Call::Read(input) = owner.call(&r).unwrap() else {
            panic!()
        };
        let mut record = corrected(&r);
        let fields = &mut record.data.domain_data;
        fields.insert("status".into(), json!("withdrawn"));
        fields.insert("replacesRevision".into(), Value::Null);
        let Observation::Confirmed {
            output, evidence, ..
        } = owner.project(&r, &input, record.clone()).unwrap()
        else {
            panic!()
        };
        assert_eq!(output, json!({"status":"withdrawn"}));
        assert_eq!(evidence["recordId"], input.record_id);
        assert_eq!(evidence["reviewedRevision"], 2);
        assert_eq!(evidence["revision"], 3);
        for revision in ["2", "4", "03"] {
            let mut other = record.clone();
            other.data.revision_id = revision.into();
            assert!(owner.project(&r, &input, other).is_err());
        }
        let mut other = record.clone();
        other.data.record_id = Uuid::new_v4().to_string();
        assert!(owner.project(&r, &input, other).is_err());
        let mut missing = record.clone();
        missing.data.domain_data.remove("replacesRevision");
        assert!(owner.project(&r, &input, missing).is_err());
        r.protected["producer"]["predecessor"] = json!({"revision":1});
        assert!(owner.project(&r, &input, record.clone()).is_err());
        record
            .data
            .domain_data
            .insert("replacesRevision".into(), json!(1));
        let Observation::Confirmed {
            output, evidence, ..
        } = owner.project(&r, &input, record.clone()).unwrap()
        else {
            panic!()
        };
        assert_eq!(output, json!({"status":"withdrawn"}));
        assert_eq!(evidence["replacesRevision"], 1);
        r.protected["producer"]["predecessor"] = json!("absent");
        assert!(owner.project(&r, &input, record).is_err());
    }
}

fn corrected(r: &Invocation) -> RegistryRecordSingleResponse {
    let mut later = submission(r);
    later.data.revision_id = "3".into();
    later
        .data
        .domain_data
        .insert("attendance".into(), json!(180));
    later
        .data
        .domain_data
        .insert("replacesRevision".into(), json!(2));
    later
}

#[test]
fn a_correction_needs_both_the_admitted_lineage_and_the_newer_owner_revision() {
    let owner = office_owner();
    for projection in [call::ATTENDANCE, call::CURRENT] {
        let mut r = admitted();
        r.call["projection"] = json!(projection);
        let call::Call::Read(input) = owner.call(&r).unwrap() else {
            panic!()
        };
        let mut later = corrected(&r);
        if projection == call::CURRENT {
            let mut proof = later.clone();
            proof
                .data
                .domain_data
                .retain(|name, _| name == "replacesRevision");
            later.data.domain_data.remove("replacesRevision");
            assert!(owner.project(&r, &input, later.clone()).is_err());
            register::bind_lineage(&mut later, proof).unwrap();
        }
        let Observation::Confirmed {
            output, evidence, ..
        } = owner.project(&r, &input, later.clone()).unwrap()
        else {
            panic!("expected a confirmed correction for {projection}")
        };
        assert_eq!(output, json!({"status":"superseded"}));
        assert_eq!(
            evidence,
            json!({"recordId":input.record_id,"reviewedRevision":2,
            "revision":3,"replacesRevision":2})
        );
        for value in [Value::Null, json!(0), json!(1), json!(3), json!("2")] {
            let mut wrong = later.clone();
            wrong
                .data
                .domain_data
                .insert("replacesRevision".into(), value);
            assert!(owner.project(&r, &input, wrong).is_err());
        }
        for status in ["withdrawn", "issued", "draft"] {
            let mut wrong = later.clone();
            wrong
                .data
                .domain_data
                .insert("status".into(), json!(status));
            assert!(owner.project(&r, &input, wrong).is_err());
        }
        r.protected["producer"]["predecessor"] = json!("absent");
        assert!(owner.project(&r, &input, later).is_err());
    }
}

#[test]
fn the_private_read_must_match_the_reduced_read_exactly() {
    let mut later = corrected(&admitted());
    let mut proof = later.clone();
    proof
        .data
        .domain_data
        .retain(|name, _| name == "replacesRevision");
    assert!(register::bind_lineage(&mut later, proof.clone()).is_err());
    later.data.domain_data.remove("replacesRevision");
    let mut wrong = proof.clone();
    wrong.data.revision_id = "4".into();
    assert!(register::bind_lineage(&mut later, wrong).is_err());
    let mut wrong = proof.clone();
    wrong.data.record_id = Uuid::new_v4().to_string();
    assert!(register::bind_lineage(&mut later, wrong).is_err());
    let mut wrong = proof.clone();
    wrong.meta.registry_id = "other".into();
    assert!(register::bind_lineage(&mut later, wrong).is_err());
    let mut wrong = proof.clone();
    wrong
        .data
        .domain_data
        .insert("venue".into(), json!("East Hall"));
    assert!(register::bind_lineage(&mut later, wrong).is_err());
    proof.data.domain_data.clear();
    assert!(register::bind_lineage(&mut later, proof).is_err());
    assert!(!later.data.domain_data.contains_key("replacesRevision"));
}

#[test]
fn replacement_and_withdrawal_settle_the_original_question_or_decision_differently() {
    let owner = office_owner();
    let r = action(&owner, 240);
    let call::Call::Issue(input) = owner.call(&r).unwrap() else {
        panic!()
    };
    assert!(owner.command(&r, &input).is_ok());
    let original = owner.submission(&r, &input.application).unwrap();
    let read = original.input().unwrap();
    let mut load = admitted();
    load.call["values"]["recordId"] = json!(read.record_id);
    let Observation::Confirmed {
        evidence: replacement,
        ..
    } = owner.project(&load, &read, corrected(&load)).unwrap()
    else {
        panic!()
    };
    load.run = r.run;
    load.protected = r.protected.clone();
    let mut withdrawn = corrected(&load);
    for (name, value) in [
        ("status", json!("withdrawn")),
        ("replacesRevision", Value::Null),
        ("attendance", json!(240)),
    ] {
        withdrawn.data.domain_data.insert(name.into(), value);
    }
    let Observation::Confirmed {
        evidence: withdrawal,
        ..
    } = owner.project(&load, &read, withdrawn.clone()).unwrap()
    else {
        panic!()
    };
    assert_eq!(withdrawal["application"], input.application);
    for (name, value) in [
        ("attendance", json!(241)),
        ("socialLevel", json!(4)),
        ("venue", json!("West Hall")),
        ("submitterSubject", json!("other")),
        ("firstSubmittedAt", json!("2026-12-01T10:16:00Z")),
    ] {
        let mut wrong = withdrawn.clone();
        wrong.data.domain_data.insert(name.into(), value);
        assert!(owner.project(&load, &read, wrong).is_err(), "{name}");
    }
    for step in ["question_places", "question_fire", "assess"] {
        let prior = &r.protected["steps"][step];
        let round: round::Round =
            serde_json::from_value(prior["acceptance"]["binding"].clone()).unwrap();
        let pin = owner.answers.get(&round.receipt.accepted.policy.id);
        let expected = if step == "assess" {
            json!({"status":"superseded"})
        } else {
            json!({"status":"superseded","subject":input.application})
        };
        let mut result = approval(&round);
        result.status = ReviewResultStatus::Superseded;
        result.outcome = None;
        let Observation::Confirmed { output, .. } =
            round.terminal_for(result.clone(), None, pin).unwrap()
        else {
            panic!()
        };
        assert_eq!(output, expected);

        result.status = ReviewResultStatus::Cancelled;
        let cancel = ReviewCancelResponse::Cancelled {
            result: result.clone(),
        };
        let Observation::Confirmed {
            output, evidence, ..
        } = PermitOwner::closed(
            &round,
            Some(Change::Superseded(replacement.clone())),
            cancel.clone(),
            pin,
        )
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(output, expected);
        assert_eq!(evidence["replacement"], replacement);
        let mut stale = r.clone();
        stale.protected["steps"][step]["evidence"] = evidence;
        stale.protected["steps"][step]["output"] = output;
        assert!(owner.command(&stale, &input).is_err());

        let source = || Some(Change::Withdrawn(withdrawal.clone()));
        let Observation::Confirmed {
            output, evidence, ..
        } = PermitOwner::closed(&round, source(), cancel.clone(), pin).unwrap()
        else {
            panic!()
        };
        let mut closed = expected;
        closed["status"] = json!("withdrawn");
        assert_eq!(output, closed);
        assert_eq!(evidence["withdrawal"], withdrawal);
        assert!(evidence["replacement"].is_null());
        stale.protected["steps"][step]["evidence"] = evidence;
        stale.protected["steps"][step]["output"] = output;
        assert!(owner.command(&stale, &input).is_err());
        let mut foreign = result.clone();
        foreign.subject.version = "3".into();
        let wrong = ReviewCancelResponse::Cancelled { result: foreign };
        assert!(PermitOwner::closed(&round, source(), wrong, pin).is_err());
        assert!(matches!(
            PermitOwner::closed(&round, None, cancel, pin),
            Ok(Observation::Closed { .. })
        ));
        let unrelated = ReviewCancelResponse::AlreadyTerminal { result };
        assert!(PermitOwner::closed(&round, source(), unrelated.clone(), pin).is_err());
        assert!(PermitOwner::closed(
            &round,
            Some(Change::Superseded(replacement.clone())),
            unrelated,
            pin
        )
        .is_err());
    }
}

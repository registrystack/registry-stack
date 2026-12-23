// SPDX-License-Identifier: Apache-2.0
//! Questions that the owner of a procedure wrote. No pack supplies their
//! subject digest, and one general policy serves many procedures. The mark
//! `ownWork` on the Operation lets the engine supply what an owner cannot: the
//! piece of work the request is for, and a digest over what the office is
//! asked. Writing either by hand is refused.
use crate::{definition::authored, CoordinatorError, Result};
use registry_platform_config::sha256_uri;
use serde_json::{json, Map, Value};

/// The office's policy no longer fits this procedure. Restore the policy, then
/// repeat the same request.
pub(crate) const OFFICE_POLICY_CHANGED: &str = "office-policy-changed";
/// Casework holds this question about this version of the record with another
/// text or other facts. A new version of the record is a new question.
///
/// Casework compares the content first and repeats its acceptance of ours, also
/// for a request that a newer version superseded. It erases a request only some
/// time after it ended. So this refusal proves that Casework holds no open
/// request of this run: ours never arrived, or it ended and was erased. An
/// earlier attempt without a reply left nothing open, and the step is no longer
/// uncertain.
pub(crate) const QUESTION_CHANGED: &str = "question-changed";
/// Casework took this question about this version of the record before, and no
/// longer repeats its reply. The office may have answered, or may still be
/// working on it. If our service identity changed since an earlier attempt,
/// that request can be ours, so it proves nothing about an open one.
pub(crate) const ANSWER_EXPIRED: &str = "review-result-expired";
/// This Casework does not know which piece of work a request is for. Upgrade
/// it, then repeat the same request.
pub(crate) const CASEWORK_TOO_OLD: &str = "casework-too-old";
/// Casework does not read a request that fits this Coordinator's contract, so
/// the two are different versions. It stored nothing. Bring both to versions
/// that fit, then repeat the same request.
pub(crate) const CASEWORK_CONTRACT_DIFFERS: &str = "casework-contract-differs";

/// The only round Coordinator sends. A question that is asked again is asked
/// about a newer version of the record.
const FIRST_ROUND: u32 = 1;

/// The request contract an author writes against: the sent one without the
/// members that only the engine fills in. Casework trusts the piece of work that
/// Coordinator names, so no author can write `work`, with the mark or without.
pub(crate) fn authored_input(sent: &Value, own_work: bool) -> Result<Value> {
    let mut input = sent.clone();
    if !own_work {
        remove(&mut input, "", "work");
        return Ok(input);
    }
    let subject = subject_schema(&input).ok_or_else(changed_contract)?;
    let removed = remove(&mut input, "", "work")
        && remove(&mut input, &subject, "digest")
        // The two calls above prove that both members were there. Nothing else
        // may read the subject, or it would lose its digest as well.
        && references(sent, &format!("#{subject}")) <= 1;
    removed.then_some(input).ok_or_else(changed_contract)
}

/// The pointer of the subject's schema, through one local reference.
fn subject_schema(input: &Value) -> Option<String> {
    let place = "/properties/subject";
    match input.pointer(place)?.get("$ref") {
        Some(target) => Some(target.as_str()?.strip_prefix('#')?.to_owned()),
        None => Some(place.to_owned()),
    }
}

fn remove(input: &mut Value, place: &str, member: &str) -> bool {
    let Some(object) = input.pointer_mut(place) else {
        return false;
    };
    if let Some(required) = object.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|name| name != member);
    }
    object
        .get_mut("properties")
        .and_then(Value::as_object_mut)
        .is_some_and(|properties| properties.remove(member).is_some())
}

fn references(schema: &Value, target: &str) -> usize {
    match schema {
        Value::Object(object) => object
            .iter()
            .map(|(key, value)| {
                usize::from(key == "$ref" && value == target) + references(value, target)
            })
            .sum(),
        Value::Array(items) => items.iter().map(|item| references(item, target)).sum(),
        _ => 0,
    }
}

fn changed_contract() -> CoordinatorError {
    CoordinatorError::new(
        "definition.abi",
        "the review request contract does not name the members that ownWork fills in",
    )
}

fn by_hand(member: &str, field: &str) -> CoordinatorError {
    authored(
        "mapping.own-work",
        field,
        &format!("the request sets {member}, which only ownWork fills in"),
        &format!("Remove {member} from the request."),
    )
}

/// Refuse a computed request that names a piece of work itself. A function or
/// a value taken as a whole can carry a member that no schema showed before.
pub(crate) fn refuse_work(request: &Value, step: &str) -> Result<()> {
    match request.get("work") {
        Some(_) => Err(by_hand("work", &format!("steps.{step}.input"))),
        None => Ok(()),
    }
}

/// Fill in the piece of work and the digest of what the office is asked.
///
/// The digest covers the subject without its digest, the question and the
/// submitted display values, so a corrected question on the same version of
/// the record is a different request, which Casework refuses.
pub(crate) fn complete(mut request: Value, procedure: &str, step: &str) -> Result<Value> {
    let field = format!("steps.{step}.input");
    refuse_work(&request, step)?;
    if request["subject"].get("digest").is_some() {
        return Err(by_hand("subject.digest", &field));
    }
    let digest = {
        let asked = [
            ("subject", request.get("subject")),
            ("title", request.get("title")),
            ("snapshot", request.pointer("/context/snapshot")),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_owned(), value?.clone())))
        .collect::<Map<_, _>>();
        let bytes = registry_platform_canonical_json::canonicalize_json(&Value::Object(asked))
            .map_err(|_| {
                authored(
                    "mapping.own-work",
                    &field,
                    "the request holds a value without one canonical form",
                    "Send text and whole numbers in the subject, title and snapshot.",
                )
            })?;
        sha256_uri(&bytes)
    };
    let subject = request.get_mut("subject").and_then(Value::as_object_mut);
    // The full contract names a missing or misshapen subject at its place.
    if let Some(subject) = subject {
        subject.insert("digest".into(), digest.into());
    }
    if let Some(request) = request.as_object_mut() {
        request.insert(
            "work".into(),
            json!({"procedure":procedure,"step":step,"round":FIRST_ROUND}),
        );
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{contracts, protocol::Operation};
    use registry_review_protocol::ReviewCreateRequest;

    fn asked() -> Value {
        json!({
            "policy":{"id":"public-places-answer"},
            "subject":{"source":"events","type":"event","id":"event-7","version":"3"},
            "requesterReference":"EV-2026-0007",
            "title":"Is the place free on this day?",
            "context":{"mode":"submitted","snapshot":{
                "event-place":"Market square","instructions":"If nobody answers, call the caretaker."}},
            "resultConstraints":{"result":{"oneOf":[
                {"const":"free","title":"Yes, it is free"},{"const":"taken","title":"No, it is taken"}]}}
        })
    }

    fn sent() -> Value {
        complete(asked(), "small-event", "work-2").unwrap()
    }

    #[test]
    fn the_engine_supplies_the_work_and_the_digest_of_what_is_asked() {
        let request = sent();
        assert_eq!(
            request["work"],
            json!({"procedure":"small-event","step":"work-2","round":1})
        );
        let mut rest = request.clone();
        rest.as_object_mut().unwrap().remove("work");
        rest["subject"].as_object_mut().unwrap().remove("digest");
        assert_eq!(rest, asked(), "nothing else changes");
        contracts::contract(Operation::SubmitReviewRequest)
            .check_input(&request)
            .unwrap();
        serde_json::from_value::<ReviewCreateRequest>(request)
            .unwrap()
            .check()
            .unwrap();
    }

    #[test]
    fn the_digest_follows_the_question_and_what_is_shown_but_not_the_work() {
        let digest = |request: Value, step: &str| {
            complete(request, "small-event", step).unwrap()["subject"]["digest"].clone()
        };
        let first = digest(asked(), "work-2");
        assert_eq!(digest(asked(), "work-9"), first);
        for (place, value) in [
            ("/subject/version", "4"),
            ("/title", "Is the place free all day?"),
            ("/context/snapshot/event-place", "Harbour"),
            ("/context/snapshot/instructions", "Call the caretaker."),
        ] {
            let mut changed = asked();
            *changed.pointer_mut(place).unwrap() = json!(value);
            assert_ne!(digest(changed, "work-2"), first, "{place}");
        }
    }

    #[test]
    fn a_request_that_sets_either_member_by_hand_is_refused() {
        let mut with_work = asked();
        with_work["work"] = json!({"procedure":"small-event","step":"work-2"});
        let mut with_digest = asked();
        with_digest["subject"]["digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        for (request, member) in [(with_work, "work"), (with_digest, "subject.digest")] {
            let error = complete(request.clone(), "small-event", "work-2").unwrap_err();
            assert_eq!(error.code, "mapping.own-work");
            assert!(error.message.contains(member), "{}", error.message);
            assert_eq!(error.field.as_deref(), Some("steps.work-2.input"));
            let contract = &contracts::contract(Operation::SubmitReviewRequest).input;
            let authored = authored_input(contract, true).unwrap();
            let schema = crate::definition::compile_schema(&authored).unwrap();
            assert!(!schema.is_valid(&request), "{member}");
        }
    }

    #[test]
    fn the_authored_contract_differs_only_in_the_two_members() {
        let sent = &contracts::contract(Operation::SubmitReviewRequest).input;
        let authored = authored_input(sent, true).unwrap();
        let schema = crate::definition::compile_schema(&authored).unwrap();
        assert!(schema.is_valid(&asked()));
        let mut restored = authored.clone();
        restored["properties"]["work"] = sent["properties"]["work"].clone();
        let subject = subject_schema(sent).unwrap();
        *restored.pointer_mut(&subject).unwrap() = sent.pointer(&subject).unwrap().clone();
        assert_eq!(&restored, sent);
        // A contract from before `work` cannot carry the mark.
        assert!(authored_input(&authored, true).is_err());
    }

    #[test]
    fn a_request_without_the_mark_cannot_name_a_piece_of_work_either() {
        let sent = &contracts::contract(Operation::SubmitReviewRequest).input;
        let authored = authored_input(sent, false).unwrap();
        let mut restored = authored.clone();
        restored["properties"]["work"] = sent["properties"]["work"].clone();
        assert_eq!(&restored, sent, "nothing else changes");
        let schema = crate::definition::compile_schema(&authored).unwrap();
        let mut request = self::sent();
        assert!(!schema.is_valid(&request));
        let error = refuse_work(&request, "ask").unwrap_err();
        assert_eq!(error.code, "mapping.own-work");
        assert_eq!(error.field.as_deref(), Some("steps.ask.input"));
        request.as_object_mut().unwrap().remove("work");
        assert!(schema.is_valid(&request));
        refuse_work(&request, "ask").unwrap();
    }

    #[test]
    fn every_identifier_coordinator_allows_fits_the_piece_of_work() {
        // A project identifier and a step name both hold at most 64 bytes.
        let longest = "a".repeat(64);
        assert!(crate::definition::valid_name(&longest));
        assert!(!crate::definition::valid_name(&"a".repeat(65)));
        assert!(registry_platform_yaml::LocalId::new(longest.as_str()).is_ok());
        assert!(registry_platform_yaml::LocalId::new("a".repeat(65)).is_err());
        let request = complete(asked(), &longest, &longest).unwrap();
        serde_json::from_value::<ReviewCreateRequest>(request)
            .unwrap()
            .check()
            .unwrap();
    }
}

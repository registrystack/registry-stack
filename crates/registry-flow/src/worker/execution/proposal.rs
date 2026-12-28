// SPDX-License-Identifier: Apache-2.0
//! A submitted hook is a hint. Only the authenticated receipt of this exact
//! prepared Submit may associate the submission with its initiating caller.
use super::*;
use registry_flow_core::{proposal::Verb, Activity, Operation};
use registry_platform_config::sha256_uri;

#[cfg(test)]
mod tests {
    use super::*;
    const SOURCE: &str = "urn:registrystack:registry:records:instance:test";
    const OWNER: &str = "breg.records";
    const ID: &str = "4dd88c9f-5271-4d34-a730-4b3b265ebf3e";

    fn submit() -> (Invocation, Operation) {
        let operation = serde_json::from_value(json!({
            "activity":"proposal-operation","purpose":"filing","recipient":"store",
            "settings":{"action":"amend","version":"R2"},"proposal":{"command":"submit"},
            "inputs":{},"outputs":{},"origins":{"proposalId":{"group":"handle","field":"id","provider":OWNER}},
            "recovery":{"method":"lookup","settlement":"by-key","protection":"none",
                "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600}
        })).unwrap();
        let values = json!({"proposalId":ID,"submissionVersion":3,"revision":7});
        let mut prior = values.clone();
        prior["source"] = json!("records");
        prior["action"] = json!("amend");
        prior["actionRevision"] = json!(sha256_uri(b"action"));
        let request = Invocation {
            run: Uuid::new_v4(),
            step: "occurrence".into(),
            operation: "register.file".into(),
            operation_key: Uuid::new_v4().to_string(),
            destination: OWNER.into(),
            audience: "records".into(),
            service_role: "clerk".into(),
            binding_revision: "binding".into(),
            deadline_seconds: None,
            call: json!({"action":"amend","version":"R2","values":values}),
            protected: json!({"roles":{"handle":["read"]},"steps":{"read":{"evidence":prior}},
                "prepared":{"prior":"draft","command":"opaque approved bytes",
                    "actor":sha256_uri(b"clerk"),"scope":sha256_uri(b"authorized")}}),
        };
        (request, operation)
    }

    fn hint() -> VerifiedEvent {
        serde_json::from_value(json!({
            "source":SOURCE,"eventId":"submission","eventType":"proposal.submitted","schema":"event",
            "objectType":"proposal","reference":format!("/v1/proposals/{ID}"),"revision":8,
            "actionId":"amend","submissionVersion":3,"actionRevision":sha256_uri(b"action"),
            "effectDigest":sha256_uri(b"effect"),"digest":"signed"
        })).unwrap()
    }

    fn receipt(req: &Invocation) -> (Value, Value) {
        let output =
            json!({"status":"committed","proposalId":ID,"submissionVersion":3,"revision":8});
        (
            json!({"operationKey":req.operation_key,"bindingRevision":req.binding_revision,
            "source":"records","action":"amend","actionRevision":sha256_uri(b"action"),
            "state":"submitted","effectDigest":sha256_uri(b"effect"),"proposalId":ID,
            "submissionVersion":3,"revision":8}),
            output,
        )
    }

    #[test]
    fn one_owner_action_version_and_purpose_across_runs() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let (other, _) = submit();
        let again = prospective(&other, &op, SOURCE).unwrap();
        assert_eq!(claim.correlation, again.correlation);
        assert_ne!(claim.proof, again.proof);
        let event = hint();
        let signed = submitted(&event, OWNER, "filing").unwrap();
        assert_eq!(claim.correlation, signed.correlation);
        for (field, value) in [
            ("source", json!("different")),
            ("actionId", json!("other")),
            (
                "reference",
                json!(format!("/v1/proposals/{}", Uuid::new_v4())),
            ),
            ("submissionVersion", json!(2)),
        ] {
            let mut changed = serde_json::to_value(&event).unwrap();
            changed[field] = value;
            let altered: VerifiedEvent = serde_json::from_value(changed).unwrap();
            assert_ne!(
                submitted(&altered, OWNER, "filing").unwrap().correlation,
                claim.correlation
            );
        }
        for (owner, purpose) in [(OWNER, "another"), ("other.records", "filing")] {
            assert_ne!(
                submitted(&event, owner, purpose).unwrap().correlation,
                claim.correlation
            );
        }
        assert_ne!(
            prospective(&req, &op, "").unwrap().correlation,
            claim.correlation
        );
    }

    #[test]
    fn unprepared_or_crossed_producer_cannot_reserve() {
        let (req, op) = submit();
        for (path, value) in [
            ("/prepared/actor", Value::Null),
            ("/prepared/scope", Value::Null),
            ("/prepared/prior", json!("submitted")),
            ("/prepared/command", json!("")),
            ("/roles/handle", json!(["read", "second"])),
            ("/steps/read/evidence/submissionVersion", json!(4)),
            ("/steps/read/evidence/action", json!("other")),
        ] {
            let mut changed = req.clone();
            *changed.protected.pointer_mut(path).unwrap() = value;
            assert!(prospective(&changed, &op, SOURCE).is_err(), "{path}");
        }
    }

    #[test]
    fn only_a_proved_successor_can_match_the_hint() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let (evidence, output) = receipt(&req);
        let verified = outcome(&req, &claim.proof, &evidence, &output)
            .unwrap()
            .unwrap();
        assert_eq!(verified, submitted(&hint(), OWNER, "filing").unwrap().proof);
        for (key, value) in [
            ("operationKey", json!("other")),
            ("bindingRevision", json!("new")),
            ("actionRevision", json!(sha256_uri(b"new"))),
            ("source", json!("other")),
            ("state", json!("draft")),
            ("effectDigest", Value::Null),
            ("submissionVersion", json!(4)),
            ("revision", json!(9)),
            ("proposalId", json!("other")),
        ] {
            let mut changed = evidence.clone();
            changed[key] = value;
            assert!(
                outcome(&req, &claim.proof, &changed, &output).is_err(),
                "{key}"
            );
        }
        let mut changed = req.clone();
        changed.protected["prepared"]["actor"] = json!(sha256_uri(b"another caller"));
        assert!(outcome(&changed, &claim.proof, &evidence, &output).is_err());
        for (key, value) in [
            ("effectDigest", json!(sha256_uri(b"other"))),
            ("revision", json!(9)),
            ("actionRevision", json!(sha256_uri(b"new"))),
        ] {
            let mut changed = serde_json::to_value(hint()).unwrap();
            changed[key] = value;
            let event: VerifiedEvent = serde_json::from_value(changed).unwrap();
            assert_ne!(submitted(&event, OWNER, "filing").unwrap().proof, verified);
        }
    }

    #[test]
    fn only_an_original_key_prevention_releases_the_claim() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let held = json!({"key":req.operation_key,"prevented":true});
        assert!(outcome(&req, &claim.proof, &held, &json!({}))
            .unwrap()
            .is_none());
        let mut proof = receipt(&req).0;
        let refusal = json!({"status":"conflict"});
        assert!(outcome(&req, &claim.proof, &proof, &refusal).is_err());
        proof["prevented"] = json!(true);
        assert!(outcome(&req, &claim.proof, &proof, &refusal)
            .unwrap()
            .is_none());
        let mismatched = json!({"key":"other","prevented":true});
        assert!(outcome(&req, &claim.proof, &mismatched, &json!({})).is_err());
    }
}

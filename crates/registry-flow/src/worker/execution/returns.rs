// SPDX-License-Identifier: Apache-2.0
//! The office owns correction eligibility. The worker remembers a single
//! original result and reserves its successor without disclosing either.
use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    fn proof() -> Value {
        json!({"operationKey":"first","procedure":"change",
            "occurrence":{"step":"before"},"workId":Uuid::from_u128(1),
            "round":1,"returnReview":{"version":1},"requesterReference":"first",
            "acceptance":{"binding":{}},"evidence":{"result":{
                "requestId":Uuid::from_u128(2),"resultId":Uuid::from_u128(3),
                "submissionDigest":"digest","status":"changes-requested",
                "subject":{"version":"7","id":"one","type":"item","source":"register"}}}})
    }

    #[test]
    fn successor_keeps_one_exact_result_and_original_identity() {
        let prior = proof();
        let mut next=json!({"procedure":"change","occurrence":{"step":"renamed"}});
        carry(&mut next,prior.clone(),7).unwrap();
        assert_eq!(next["round"],2);
        assert_eq!(next["workId"],prior["workId"]);
        assert_eq!(next["requesterReference"],"first");
        assert_eq!(next["returnReview"]["previous"]["resultId"],prior["evidence"]["result"]["resultId"]);
        assert_eq!(next["returnPredecessor"]["occurrence"]["step"],"before");
        assert!(next["returnReview"]["previous"].get("evidence").is_none());
    }

    #[test]
    fn never_turn_a_missing_or_wrong_predecessor_into_a_new_review() {
        for (path,bad) in [("/procedure",json!("different")),("/round",json!(u32::MAX)),
            ("/evidence/result/status",json!("rejected")),("/evidence/result/subject/version",json!("5")),
            ("/acceptance",Value::Null),("/requesterReference",Value::Null)] {
            let mut prior = proof();
            *prior.pointer_mut(path).unwrap()=bad;
            let mut next=json!({"procedure":"change"});
            assert!(carry(&mut next,prior,7).is_err(),"{path}");
        }
    }
}

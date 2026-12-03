// SPDX-License-Identifier: Apache-2.0
//! The Proposal document names the party a party-bound grant admitted.
use registry_breg_client::{BRegProposal, BRegProposalPartyRole};
use serde_json::{json, Value};

fn proposal(party: Option<&str>) -> Value {
    let mut value = json!({"id":"00000000-0000-4000-8000-000000000001","actionId":"apply-for-licence",
        "actionRevision":format!("sha256:{}","a".repeat(64)),"submissionVersion":1,"revision":2,
        "state":"submitted","turn":"official","effectDigest":format!("sha256:{}","b".repeat(64)),"links":{}});
    if let Some(party) = party {
        value["partyRole"] = json!(party);
    }
    value
}

fn decode(value: &Value) -> Result<BRegProposal, registry_breg_client::BaseRegistryClientError> {
    BRegProposal::from_slice(&serde_json::to_vec(value).unwrap())
}

#[test]
fn party_role_decodes_and_stays_closed() {
    assert_eq!(
        decode(&proposal(Some("subject"))).unwrap().party_role(),
        Some(BRegProposalPartyRole::Subject)
    );
    assert_eq!(
        decode(&proposal(Some("owner"))).unwrap().party_role(),
        Some(BRegProposalPartyRole::Owner)
    );
    // An officer's read carries none.
    assert_eq!(decode(&proposal(None)).unwrap().party_role(), None);
    assert!(decode(&proposal(Some("representative"))).is_err());
}

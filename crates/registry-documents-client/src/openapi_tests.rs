// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Document Store contract allows, read by this client.

use registry_documents_core::*;
use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

const fn open<T: DeserializeOwned + Serialize>() -> ClientReads {
    ClientReads::Open(|body| serde_json::to_value(serde_json::from_slice::<T>(body).ok()?).ok())
}

#[test]
fn the_client_reads_every_published_answer() {
    let document = serde_json::from_str(include_str!(
        "../../../products/documents/generated/registry-documents.openapi.json"
    ))
    .unwrap();
    assert_client_decodes_openapi(
        &document,
        &[
            ("DocumentGrantPage", open::<DocumentGrantPage>()),
            ("DocumentGrantView", open::<DocumentGrantView>()),
            ("DocumentPage", open::<DocumentPage>()),
            ("DocumentPolicyList", open::<DocumentPolicyList>()),
            ("DocumentView", open::<DocumentView>()),
            ("ErasureJobPage", open::<ErasureJobPage>()),
            ("ErasureJobView", open::<ErasureJobView>()),
            ("GrantReceipt", open::<Receipt<DocumentGrantView>>()),
            ("GrantSettlement", open::<Settlement<DocumentGrantView>>()),
            ("HookDeliveryPage", open::<HookDeliveryPage>()),
            ("HookDeliveryView", open::<HookDeliveryView>()),
            ("ReservationReceipt", open::<Receipt<ReservationView>>()),
            (
                "ReservationSettlement",
                open::<Settlement<ReservationView>>(),
            ),
            ("ReservationView", open::<ReservationView>()),
            ("VerificationJobPage", open::<VerificationJobPage>()),
            ("VerificationJobView", open::<VerificationJobView>()),
            // Only the status of the readiness probe is read.
            ("Readiness", ClientReads::Never),
        ],
    );
}

/// The parts an answer shares with a request stay strict in the request only.
#[test]
fn a_shared_part_refuses_a_later_member_in_a_request_only() {
    let grantee: Value = json!({"subject": "s", "kind": "human", "memberOfALaterRelease": true});
    assert!(serde_json::from_value::<GranteeRef>(grantee.clone()).is_err());
    let custodian: Value = json!({"subject": "s", "memberOfALaterRelease": true});
    assert!(serde_json::from_value::<CustodianRef>(custodian.clone()).is_err());

    let mut grant = json!({
        "id": "g",
        "documentId": "d",
        "versionId": "v",
        "grantee": grantee,
        "state": "active",
        "issuedAt": "i",
        "expiresAt": "e",
    });
    serde_json::from_value::<DocumentGrantView>(grant.clone()).expect("the grant is read");
    grant["grantee"]["kind"] = json!(null);
    assert!(serde_json::from_value::<DocumentGrantView>(grant).is_err());

    let mut document = json!({
        "id": "d",
        "policy": {
            "id": "letters",
            "version": "1",
            "digest": format!("sha256:{}", "0".repeat(64)),
            "memberOfALaterRelease": true,
        },
        "custodian": custodian,
        "version": {
            "id": "v",
            "status": "awaiting-content",
            "mediaType": "application/pdf",
            "expectedDigest": format!("sha256:{}", "0".repeat(64)),
            "length": 1,
            "reservedAt": "r",
        },
        "actions": [],
    });
    serde_json::from_value::<DocumentView>(document.clone()).expect("the document is read");
    document["custodian"]["subject"] = json!(null);
    assert!(serde_json::from_value::<DocumentView>(document).is_err());
}

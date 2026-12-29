// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Notifications contract allows, read by this client.

use registry_notifications_core::{
    MessageReceipt, MessageSettlement, MessageView, TemplatePreview, TemplateReference,
};
use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

fn read<T: DeserializeOwned + Serialize>(body: &[u8]) -> Option<Value> {
    serde_json::to_value(serde_json::from_slice::<T>(body).ok()?).ok()
}

const fn open<T: DeserializeOwned + Serialize>() -> ClientReads {
    ClientReads::Open(read::<T>)
}

#[test]
fn the_client_reads_every_published_answer() {
    let document = serde_json::from_str(include_str!(
        "../../../products/notifications/generated/registry-notifications.openapi.json"
    ))
    .unwrap();
    assert_client_decodes_openapi(
        &document,
        &[
            ("MessageReceipt", open::<MessageReceipt>()),
            (
                "MessageSettlement",
                ClientReads::Closed(read::<MessageSettlement>),
            ),
            ("MessageView", open::<MessageView>()),
            ("TemplatePreview", open::<TemplatePreview>()),
            // Only the status of the readiness probe is read.
            ("ReadyStatus", ClientReads::Never),
        ],
    );
}

/// The parts an answer shares with a request stay strict in the request only.
#[test]
fn a_shared_part_refuses_a_later_member_in_a_request_only() {
    let later: Value = json!({"id": "reminder", "version": "1", "memberOfALaterRelease": true});
    assert!(serde_json::from_value::<TemplateReference>(later.clone()).is_err());
    let mut preview = json!({
        "template": later,
        "locale": "en",
        "channel": "sms",
        "packageDigest": "sha256:0",
        "parts": {"text": "t", "memberOfALaterRelease": true},
    });
    serde_json::from_value::<TemplatePreview>(preview.clone()).expect("the preview is read");
    preview["template"]["version"] = json!(null);
    assert!(serde_json::from_value::<TemplatePreview>(preview).is_err());
}

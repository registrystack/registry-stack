//! The static OpenAPI document. A handful of routes do not justify a
//! generator; the JSON file is the contract, and the serve tests pin its routes.
//!
//! The document describes every route, the seal route included. A
//! deployment without a `signing` block does not mount `/v1/seal/{documentType}`,
//! so it serves the document without that path ([`served`]).

use std::sync::OnceLock;

/// The seal route, present only in a deployment that declares seals.
pub const SEAL_PATH: &str = "/v1/seal/{documentType}";

/// The OpenAPI document a deployment serves: the whole contract when it
/// seals, and the contract without the seal route when it does not.
pub fn served(sealing: bool) -> &'static str {
    static WITHOUT_SEALING: OnceLock<String> = OnceLock::new();
    if sealing {
        return OPENAPI_JSON;
    }
    WITHOUT_SEALING.get_or_init(|| {
        let mut document: serde_json::Value =
            serde_json::from_str(OPENAPI_JSON).expect("the OpenAPI document is JSON");
        document["paths"]
            .as_object_mut()
            .expect("the OpenAPI document has paths")
            .remove(SEAL_PATH);
        serde_json::to_string_pretty(&document).expect("the OpenAPI document serializes")
    })
}

pub const OPENAPI_JSON: &str = include_str!(
    "../../../products/document-generation/generated/registry-document-generation.openapi.json"
);

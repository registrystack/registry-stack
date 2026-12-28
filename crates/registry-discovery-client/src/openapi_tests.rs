// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Discovery contract allows, read by this client.

use registry_discovery::{EvidenceTypeResolveResponse, ServiceSearchResponse};
use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use serde::{de::DeserializeOwned, Serialize};

use super::strict_decode;
use crate::wire::{EvidenceTypeResolveWire, ServiceSearchWire};

const fn open<Wire: DeserializeOwned, Answer: From<Wire> + Serialize>() -> ClientReads {
    ClientReads::Open(|body| {
        serde_json::to_value(Answer::from(strict_decode::<Wire>(body).ok()?)).ok()
    })
}

#[test]
fn the_client_reads_every_published_answer() {
    let document =
        serde_json::from_str(include_str!("../../registry-discovery/openapi.json")).unwrap();
    assert_client_decodes_openapi(
        &document,
        &[
            (
                "EvidenceTypeResolveResponse",
                open::<EvidenceTypeResolveWire, EvidenceTypeResolveResponse>(),
            ),
            (
                "ServiceSearchResponse",
                open::<ServiceSearchWire, ServiceSearchResponse>(),
            ),
            // This client has no method for these operations.
            ("CatalogResponse", ClientReads::Never),
            ("GET /health", ClientReads::Never),
            ("GET /ready", ClientReads::Never),
            ("OperationsResponse", ClientReads::Never),
            ("ParticipantsResponse", ClientReads::Never),
        ],
    );
}

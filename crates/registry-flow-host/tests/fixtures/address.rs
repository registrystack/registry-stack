// SPDX-License-Identifier: Apache-2.0
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::Value;

pub const RECEIVER: &[u8] =
    include_bytes!("address-change/contracts/providers/breg.local_office.json");
pub const SOURCE: &[u8] = include_bytes!("address-change/contracts/providers/breg.residents.json");

pub fn install() -> Value {
    const FORMAT: FormatSpec = FormatSpec {
        kind: "FlowInstallation",
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(
                "id.registrystack.org/formats/flow/installation/v1alpha2",
            )],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    let bytes = include_bytes!("../../../../products/flow/examples/installation/installation.yaml");
    let mut site = Reader::new("installation.yaml")
        .read(bytes, &Expect::one(&FORMAT))
        .unwrap()
        .to_json_value();
    let body = site.as_object_mut().unwrap();
    body.remove("apiVersion");
    body.remove("kind");
    site
}

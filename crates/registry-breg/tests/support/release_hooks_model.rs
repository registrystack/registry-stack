// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};

/// One monthly flow dataset, `births`, that one profile publishes, carrying
/// `hooks` as its release hooks.
pub fn source(hooks: Value) -> Value {
    json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"release-observers","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://registry.example.test","timezone":"UTC"},
        "datasets":{"directory": {}},
        "recordTypes":{"record": {"primaryDataset":"directory","route":"records","mutationMode":"mutable",
            "fields":[
                {"id":"active","type":"boolean","required":true,"classification":"internal"},
                {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"internal"},
                {"id":"event-date","type":"date","required":true,"classification":"internal"}]}},
        "vocabularies":{"category": {"values":["a","b"]}},
        "accessProfiles":{"publisher": {"principalClaim":"principal","requiredScopes":["statistics.publish"],"permissions":{"records":[{
            "recordType":"record","operations":["list"],
            "readableFields":["active","category","event-date"],
            "filterableFields":["active","category","event-date"],"allowCount":true,"rowBoundaries":"unrestricted"
        }],"datasets":[{"dataset":"births","operations":["publish","read-releases"]}]}}},
        "statisticalDatasets":{"births": {"recordType":"record","population":{"field":"active","equals":true},
            "period":{"type":"flow","field":"event-date","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["category"],"disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,
                "contributor":{"type":"each-record"}},
            "hooks":hooks}}})
}

pub fn url_hook() -> Value {
    json!({"id":"release-notice","label":"Release notice","handler":{"type":"url","destinationId":"observer"}})
}

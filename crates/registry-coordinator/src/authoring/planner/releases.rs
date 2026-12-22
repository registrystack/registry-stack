// SPDX-License-Identifier: Apache-2.0
//! Review alternative installed releases of the same classified activity.
use super::{classification::Classification, InstalledOffer, Read};
use serde_json::{json, Value};
use std::collections::BTreeSet;

impl Classification {
    fn same_table(&self, other: &Self) -> bool {
        self.on_result == other.on_result
            && self.findings == other.findings
            && self
                .rows
                .iter()
                .map(|row| &row.when)
                .eq(other.rows.iter().map(|row| &row.when))
            && self.observations.len() == other.observations.len()
            && self.observations.iter().all(|(name, observation)| {
                other.observations.get(name).is_some_and(|candidate| {
                    observation.label == candidate.label
                        && observation.path.0 == candidate.path.0
                        && observation.codes.values().collect::<BTreeSet<_>>()
                            == candidate.codes.values().collect::<BTreeSet<_>>()
                })
            })
    }
}

// Both services have already proved the exact enum at each named observation
// path. Substitute just those enums for comparison, retaining every other
// field, requirement, constraint and annotation in the response contract.
fn same_response(current: &Read, proposed: &Read, table: &Classification) -> bool {
    let (Some(current), Some(proposed)) = (&current.response_schema, &proposed.response_schema)
    else {
        return false;
    };
    let current = current.0.as_value();
    let mut candidate = proposed.0.as_value().clone();
    for observation in table.observations.values() {
        let Some(field) = observation.path.0.strip_prefix("/body/") else {
            return false;
        };
        let path = format!("/properties/body/properties/{field}/enum");
        let (Some(expected), Some(actual)) = (current.pointer(&path), candidate.pointer_mut(&path))
        else {
            return false;
        };
        actual.clone_from(expected);
    }
    current == &candidate
}

impl InstalledOffer<'_> {
    pub(super) fn release(&self) -> Value {
        json!(self.service.release)
    }

    // The caller pairs offers by their unqualified name. A matching role
    // alone does not establish that both selectors use the same input slot.
    pub(super) fn compatible(&self, proposed: &InstalledOffer<'_>) -> bool {
        let (Some(pin), Some(other)) = (&self.service.release, &proposed.service.release) else {
            return false;
        };
        let (work, next) = (self.work, proposed.work);
        let (Some(table), Some(candidate)) = (&work.classification, &next.classification) else {
            return false;
        };
        let (read, target) = (self.read(), proposed.read());
        pin.different_version_of(other)
            && work.expose.is_none()
            && next.expose.is_none()
            && work.kind == next.kind
            && work.label == next.label
            && work.inputs == next.inputs
            && work.query == next.query
            && work.operation == next.operation
            && self.decision() == proposed.decision()
            && self.exits == proposed.exits
            && read.uses == target.uses
            && read.connection == target.connection
            && read.path == target.path
            && read.completions == target.completions
            && work.inputs.values().all(|role| {
                self.service
                    .types
                    .get(role)
                    .zip(proposed.service.types.get(role))
                    .is_some_and(|(a, b)| a.0.as_value() == b.0.as_value())
            })
            && table.same_table(candidate)
            && same_response(read, target, table)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{checked_offers, packs, CoordinatorService};
    use registry_platform_yaml::{Reader, Report};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::fs;

    fn service() -> Value {
        let source = include_bytes!(
            "../../../../../products/coordinator/starters/water-office/packs/river/sampling.yaml"
        );
        let mut value = Reader::new("sampling.yaml")
            .scan(source)
            .unwrap()
            .unwrap()
            .to_json_value();
        value.as_object_mut().unwrap().remove("starts");
        let offer = &mut value["offers"]["assess"];
        offer["kind"] = json!("check-report");
        offer["inputs"]["second"] = json!("sample-ref");
        let op = &mut value["operations"]["reading"];
        op["completions"] = json!({"report":{"type":"bounded-poll","intervalSeconds":60,"pendingResult":"pending"}});
        op["responseSchema"]["properties"]["body"]["properties"]["state"]["enum"] =
            json!(["recorded", "pending"]);
        value
    }

    fn digest(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    fn compare(proposed: &Value, publisher: &str, id: &str, version: &str) -> bool {
        let root = tempfile::tempdir().unwrap();
        let mut dependencies = json!({"apiVersion":"id.registrystack.org/formats/coordinator/dependencies/v1",
            "kind":"CoordinatorDependencies","releases":{}});
        for (alias, value, publisher, id, version) in [
            ("current", &service(), "district", "sampling", "1.0.0"),
            ("alternative", proposed, publisher, id, version),
        ] {
            let dir = root.path().join("packs").join(alias);
            fs::create_dir_all(&dir).unwrap();
            let bytes = serde_json::to_vec(value).unwrap();
            fs::write(dir.join("service.yaml"), &bytes).unwrap();
            let pack = serde_json::to_vec(&json!({
                "apiVersion":"id.registrystack.org/formats/coordinator/pack/v1","kind":"CoordinatorPack",
                "releaseKind":"service","publisher":publisher,"id":id,"version":version,
                "entry":"service.yaml","members":{"service.yaml":digest(&bytes)}
            })).unwrap();
            fs::write(dir.join("pack.yaml"), &pack).unwrap();
            dependencies["releases"][alias] =
                json!({"publisher":publisher,"id":id,"version":version,"digest":digest(&pack)});
        }
        fs::write(
            root.path().join("dependencies.yaml"),
            dependencies.to_string(),
        )
        .unwrap();
        let installed = packs::installed_services(root.path(), &mut Report::default()).unwrap();
        let (_, offers) = checked_offers(&installed.services).unwrap();
        let current = &offers["current.assess"];
        let alternative = &offers["alternative.assess"];
        assert_eq!(
            alternative.release(),
            dependencies["releases"]["alternative"]
        );
        assert!(!current.compatible(current));
        current.compatible(alternative)
    }

    #[test]
    fn only_verified_versions_of_the_same_release_can_change_translation_and_defaults() {
        let mut new = service();
        new["operations"]["reading"]["responseSchema"]["properties"]["body"]["properties"]
            ["measurement"]["enum"] = json!(["Z", "B", "A"]);
        let class = &mut new["offers"]["assess"]["classification"];
        class["observations"]["reading"]["codes"] =
            json!({"Z":"in-range","B":"borderline","A":"out-of-range"});
        class["rows"][0]["finding"] = json!("repeat");
        class["rows"][1]["finding"] = json!("routine");
        assert!(compare(&new, "district", "sampling", "2.0.0"));
        assert!(!compare(&new, "other", "sampling", "2.0.0"));
        assert!(!compare(&new, "district", "other", "2.0.0"));
        assert!(!compare(&new, "district", "sampling", "1.0.0"));
        assert!(!compare(&service(), "district", "sampling", "1.0.0"));
        let mut forged = service();
        forged.as_object_mut().unwrap().remove("apiVersion");
        forged.as_object_mut().unwrap().remove("kind");
        forged["release"] = json!({"publisher":"district","id":"sampling","version":"2.0.0","digest":digest(b"fake")});
        assert!(serde_json::from_value::<CoordinatorService>(forged).is_err());
    }

    #[test]
    fn other_contract_changes_are_never_substitutable() {
        let unchanged = service();
        assert!(compare(&unchanged, "district", "sampling", "2.0.0"));
        for (pointer, replacement) in [
            ("/offers/assess/label", json!("Different")),
            ("/offers/assess/query/sample/slot", json!("second")),
            ("/types/sample-ref/properties/sample/maxLength", json!(32)),
            ("/operations/reading/connection", json!("changed")),
            ("/operations/reading/path", json!("samples/other")),
            (
                "/operations/reading/completions/report/intervalSeconds",
                json!(90),
            ),
            (
                "/operations/reading/responseSchema/properties/status/const",
                json!(201),
            ),
            (
                "/offers/assess/classification/observations/reading/label",
                json!("Different"),
            ),
        ] {
            let mut new = unchanged.clone();
            *new.pointer_mut(pointer).unwrap() = replacement;
            assert!(!compare(&new, "district", "sampling", "2.0.0"), "{pointer}");
        }
        let mut new = unchanged.clone();
        new["operations"]["reading"]["responseSchema"]["properties"]["body"]["properties"]
            ["extra"] = json!({"type":"string"});
        assert!(!compare(&new, "district", "sampling", "2.0.0"));
        let mut new = unchanged;
        new["offers"]["assess"]["classification"]["rows"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(!compare(&new, "district", "sampling", "2.0.0"));
    }
}

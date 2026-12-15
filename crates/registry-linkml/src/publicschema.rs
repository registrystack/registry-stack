//! The embedded PublicSchema reference model and its annotation conventions.
//!
//! PublicSchema (<https://publicschema.org>) is a reference data model for
//! social protection and civil registration systems, published as a LinkML
//! composite under CC BY 4.0. This module embeds the domain files of one
//! pinned snapshot, recorded in `publicschema/PIN.yaml`, so tooling can list
//! its concepts and properties offline. `publicschema/sync-snapshot.sh`
//! refreshes the snapshot from a checkout.
//!
//! The conventions below read PublicSchema's own annotations: the languages
//! it labels in, the convergence evidence behind a property, the sensitivity
//! it assigns, and the property groups it presents a class by. They are
//! observations about the published model, not registry semantics.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_yaml::{EnvelopeRule, Expect, FormatSpec, Reader, Report};
use serde::Deserialize;

use crate::model::{ClassDef, EnumDef, Model, PermissibleValue, SlotDef};
use crate::reader::{read_bundle, ReadError};

/// The embedded files, root first, as `(path under publicschema/, contents)`.
const FILES: &[(&str, &str)] = &[
    (
        "schema/publicschema.yaml",
        include_str!("../publicschema/schema/publicschema.yaml"),
    ),
    (
        "schema/assessment.yaml",
        include_str!("../publicschema/schema/assessment.yaml"),
    ),
    (
        "schema/biometric.yaml",
        include_str!("../publicschema/schema/biometric.yaml"),
    ),
    (
        "schema/categories.yaml",
        include_str!("../publicschema/schema/categories.yaml"),
    ),
    (
        "schema/civil_status.yaml",
        include_str!("../publicschema/schema/civil_status.yaml"),
    ),
    (
        "schema/common.yaml",
        include_str!("../publicschema/schema/common.yaml"),
    ),
    (
        "schema/consent.yaml",
        include_str!("../publicschema/schema/consent.yaml"),
    ),
    (
        "schema/core.yaml",
        include_str!("../publicschema/schema/core.yaml"),
    ),
    (
        "schema/credentials.yaml",
        include_str!("../publicschema/schema/credentials.yaml"),
    ),
    (
        "schema/document.yaml",
        include_str!("../publicschema/schema/document.yaml"),
    ),
    (
        "schema/identity.yaml",
        include_str!("../publicschema/schema/identity.yaml"),
    ),
    (
        "schema/misc.yaml",
        include_str!("../publicschema/schema/misc.yaml"),
    ),
    (
        "schema/payment.yaml",
        include_str!("../publicschema/schema/payment.yaml"),
    ),
    (
        "schema/program.yaml",
        include_str!("../publicschema/schema/program.yaml"),
    ),
    (
        "schema/vocabularies.yaml",
        include_str!("../publicschema/schema/vocabularies.yaml"),
    ),
    (
        "schema/value_types.yaml",
        include_str!("../publicschema/schema/value_types.yaml"),
    ),
    (
        "schema/registry.yaml",
        include_str!("../publicschema/schema/registry.yaml"),
    ),
    (
        "schema/physical_assets.yaml",
        include_str!("../publicschema/schema/physical_assets.yaml"),
    ),
    (
        "schema/organizations.yaml",
        include_str!("../publicschema/schema/organizations.yaml"),
    ),
    (
        "schema/ownership.yaml",
        include_str!("../publicschema/schema/ownership.yaml"),
    ),
    (
        "schema/regulation.yaml",
        include_str!("../publicschema/schema/regulation.yaml"),
    ),
    (
        "schema/public_services.yaml",
        include_str!("../publicschema/schema/public_services.yaml"),
    ),
    (
        "schema/education.yaml",
        include_str!("../publicschema/schema/education.yaml"),
    ),
    (
        "schema/work.yaml",
        include_str!("../publicschema/schema/work.yaml"),
    ),
    (
        "schema/transport.yaml",
        include_str!("../publicschema/schema/transport.yaml"),
    ),
    (
        "schema/environment.yaml",
        include_str!("../publicschema/schema/environment.yaml"),
    ),
    (
        "schema/tax.yaml",
        include_str!("../publicschema/schema/tax.yaml"),
    ),
    (
        "schema/elections.yaml",
        include_str!("../publicschema/schema/elections.yaml"),
    ),
    (
        "schema/land.yaml",
        include_str!("../publicschema/schema/land.yaml"),
    ),
    (
        "schema/agriculture_holdings.yaml",
        include_str!("../publicschema/schema/agriculture_holdings.yaml"),
    ),
    (
        "schema/animals.yaml",
        include_str!("../publicschema/schema/animals.yaml"),
    ),
    (
        "schema/plants.yaml",
        include_str!("../publicschema/schema/plants.yaml"),
    ),
    (
        "schema/agriculture_operations.yaml",
        include_str!("../publicschema/schema/agriculture_operations.yaml"),
    ),
];

const PIN_YAML: &str = include_str!("../publicschema/PIN.yaml");

/// The attribution notice the vocabulary licence asks for.
pub const LICENSE_NOTICE: &str = include_str!("../publicschema/LICENSE-VOCABULARY");

/// The languages PublicSchema labels its definitions in, `en` first because
/// English is the language of `title` itself.
pub const LANGUAGES: [&str; 3] = ["en", "fr", "es"];

/// Which upstream commit the embedded snapshot was copied from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Pin {
    pub repository: String,
    pub commit: String,
    pub commit_date: String,
    pub version: String,
    pub license: String,
    /// Where the licence is published, for the link attribution must carry.
    pub license_url: String,
    pub files: Vec<String>,
}

/// The pin record carries no envelope: `sync-snapshot.sh` writes it beside the
/// embedded files and this crate alone reads it.
const PIN_FORMAT: FormatSpec = FormatSpec {
    kind: "PublicSchemaPin",
    envelope: EnvelopeRule::Exempt {
        reason: "the snapshot pin record sync-snapshot.sh writes beside the embedded files",
    },
    removed_keys: &[],
};

/// Reads the pin record written beside the snapshot.
pub fn pin() -> Result<Pin, Report> {
    read_pin(PIN_YAML)
}

fn read_pin(text: &str) -> Result<Pin, Report> {
    Reader::new("publicschema/PIN.yaml")
        .decode::<Pin>(text.as_bytes(), &Expect::one(&PIN_FORMAT))
        .map(|decoded| decoded.value)
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    fn codes(report: &Report) -> Vec<&str> {
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect()
    }

    const RECORD: &str = "repository: https://github.com/PublicSchema/publicschema.org\n\
        commit: e5cfbbc0161e4d2c802d1acd752ec193253f7820\n\
        commitDate: 2026-09-24\n\
        version: \"0.3.0\"\n\
        license: CC-BY-4.0\n\
        licenseUrl: https://creativecommons.org/licenses/by/4.0/\n\
        files: [schema/publicschema.yaml]\n";

    #[test]
    fn the_pin_record_reads_through_the_shared_reader() {
        let pin = read_pin(RECORD).unwrap_or_else(|report| panic!("{report}"));
        assert_eq!(pin.commit, "e5cfbbc0161e4d2c802d1acd752ec193253f7820");
        assert_eq!(pin.commit_date, "2026-09-24");
        assert_eq!(pin.version, "0.3.0");
        assert_eq!(pin.files, ["schema/publicschema.yaml"]);
    }

    #[test]
    fn a_pin_record_with_an_unknown_or_repeated_key_is_refused() {
        let unknown = read_pin(&format!("{RECORD}branch: main\n")).expect_err("an unknown key");
        assert_eq!(codes(&unknown), ["config.unknown-key"], "{unknown}");
        let repeated = read_pin(&format!("{RECORD}commit: abc1234\n")).expect_err("a repeated key");
        assert_eq!(codes(&repeated), ["yaml.duplicate-key"], "{repeated}");
    }
}

/// A ready-made selection shipped beside the snapshot, for `bregctl init
/// --from publicschema --selection-preset <name>`.
///
/// The crate ships the bytes only; the selection format belongs to `bregctl`,
/// which is why a starter is not parsed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Starter {
    pub name: &'static str,
    pub contents: &'static str,
}

const STARTERS: &[Starter] = &[Starter {
    name: "household",
    contents: include_str!("../publicschema/starters/household.yaml"),
}];

/// The starters shipped with the snapshot, in name order.
pub fn starters() -> &'static [Starter] {
    STARTERS
}

/// Reads the embedded snapshot into a model. The snapshot is fixed at build
/// time, so a failure here is a defect in the crate, not in the caller.
pub fn model() -> Result<Model, ReadError> {
    read_bundle(FILES)
}

/// A property's convergence evidence: how many of the systems PublicSchema
/// mapped carry it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Convergence {
    pub system_count: u32,
    pub total_systems: u32,
    #[serde(default)]
    pub notes: Option<String>,
}

impl Convergence {
    /// The share of mapped systems that carry the property, zero when none
    /// were mapped.
    pub fn share(&self) -> f64 {
        if self.total_systems == 0 {
            0.0
        } else {
            f64::from(self.system_count) / f64::from(self.total_systems)
        }
    }
}

/// One of the groups a class presents its properties under.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PropertyGroup {
    pub category: String,
    pub properties: Vec<String>,
}

/// How PublicSchema rates a property's sensitivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    Sensitive,
    Restricted,
}

/// An annotation that is present but not in the shape the convention
/// describes.
#[derive(Debug, thiserror::Error)]
pub enum ConventionError {
    #[error("`{owner}`: annotation `{key}` is not the JSON the convention expects: {source}")]
    Json {
        owner: String,
        key: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("`{owner}`: annotation `sensitivity` is `{value}`, not `sensitive` or `restricted`")]
    Sensitivity { owner: String, value: String },
}

/// Something with a title and annotations, which is every definition in the
/// model.
pub trait Labeled {
    fn name(&self) -> &str;
    fn title(&self) -> Option<&str>;
    fn annotations(&self) -> &BTreeMap<String, String>;
}

impl Labeled for ClassDef {
    fn name(&self) -> &str {
        &self.name
    }
    fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }
}

impl Labeled for SlotDef {
    fn name(&self) -> &str {
        &self.name
    }
    fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }
}

impl Labeled for EnumDef {
    fn name(&self) -> &str {
        &self.name
    }
    fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }
}

impl Labeled for PermissibleValue {
    fn name(&self) -> &str {
        &self.text
    }
    fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }
}

/// The label of `item` in `language`: `title` for English, the `label_<lang>`
/// annotation otherwise.
pub fn label<'a>(item: &'a impl Labeled, language: &str) -> Option<&'a str> {
    if language == "en" {
        item.title()
    } else {
        item.annotations()
            .get(&format!("label_{language}"))
            .map(String::as_str)
    }
}

/// True when PublicSchema marks the class as featured on its site.
pub fn featured(class: &ClassDef) -> bool {
    class.annotations.get("featured").map(String::as_str) == Some("true")
}

/// True when PublicSchema declares the class to be a value carried inline
/// rather than a record relationship target.
pub fn inline_only(class: &ClassDef) -> bool {
    class.annotations.get("inline_only").map(String::as_str) == Some("true")
}

/// The convergence evidence behind `item`, when PublicSchema records any.
pub fn convergence(item: &impl Labeled) -> Result<Option<Convergence>, ConventionError> {
    json_annotation(item, "convergence_json")
}

/// The property groups a class presents itself by, when it declares any.
pub fn property_groups(class: &ClassDef) -> Result<Vec<PropertyGroup>, ConventionError> {
    Ok(json_annotation(class, "property_groups_json")?.unwrap_or_default())
}

/// The sensitivity PublicSchema assigns to a property, when it assigns one.
pub fn sensitivity(slot: &SlotDef) -> Result<Option<Sensitivity>, ConventionError> {
    parse_sensitivity(
        slot,
        slot.annotations.get("sensitivity").map(String::as_str),
    )
}

/// Read class usage before inherited usage and the shared slot annotation.
pub fn sensitivity_in_class(
    model: &Model,
    class: &ClassDef,
    slot: &SlotDef,
) -> Result<Option<Sensitivity>, ConventionError> {
    if let Some(value) = class.slot_sensitivity.get(&slot.name) {
        return parse_sensitivity(slot, Some(value.as_str()));
    }
    // Follow LinkML's class-ancestor order: discover direct mixins and the
    // superclass before walking their parents, with the last discovered first.
    let mut seen = BTreeSet::from([class.name.as_str()]);
    let mut pending = vec![class];
    while let Some(context) = pending.pop() {
        for name in context.mixins.iter().chain(&context.is_a) {
            if seen.insert(name.as_str()) {
                let ancestor = &model.classes[name];
                if let Some(value) = ancestor.slot_sensitivity.get(&slot.name) {
                    return parse_sensitivity(slot, Some(value.as_str()));
                }
                pending.push(ancestor);
            }
        }
    }
    sensitivity(slot)
}

fn parse_sensitivity(
    slot: &SlotDef,
    value: Option<&str>,
) -> Result<Option<Sensitivity>, ConventionError> {
    match value {
        None => Ok(None),
        Some("sensitive") => Ok(Some(Sensitivity::Sensitive)),
        Some("restricted") => Ok(Some(Sensitivity::Restricted)),
        Some(value) => Err(ConventionError::Sensitivity {
            owner: slot.name.clone(),
            value: value.to_owned(),
        }),
    }
}

/// The bespoke type PublicSchema gives a string-ranged property whose text
/// has more structure than a string, such as `geojson_geometry`.
pub fn bespoke_type(slot: &SlotDef) -> Option<&str> {
    slot.annotations.get("bespoke_type").map(String::as_str)
}

fn json_annotation<T: serde::de::DeserializeOwned>(
    item: &impl Labeled,
    key: &'static str,
) -> Result<Option<T>, ConventionError> {
    item.annotations()
        .get(key)
        .map(|json| {
            serde_json::from_str(json).map_err(|source| ConventionError::Json {
                owner: item.name().to_owned(),
                key,
                source,
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(annotations: &[(&str, &str)]) -> ClassDef {
        ClassDef {
            name: "Thing".into(),
            uri: "https://example.org/Thing".into(),
            title: Some("Thing".into()),
            description: None,
            is_a: None,
            mixins: Vec::new(),
            is_abstract: false,
            slots: Vec::new(),
            slot_sensitivity: BTreeMap::new(),
            annotations: annotations
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            schema: "test".into(),
        }
    }

    fn slot(annotations: &[(&str, &str)]) -> SlotDef {
        SlotDef {
            name: "thing".into(),
            uri: "https://example.org/thing".into(),
            title: Some("Thing".into()),
            description: None,
            range: crate::model::Range::Type("string".into()),
            multivalued: false,
            required: false,
            identifier: false,
            annotations: annotations
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            schema: "test".into(),
        }
    }

    #[test]
    fn starters_are_named_uniquely_and_declare_the_selection_kind() {
        let starters = starters();
        assert!(!starters.is_empty());
        let names: Vec<&str> = starters.iter().map(|starter| starter.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted, "starters are unique and in name order");
        for starter in starters {
            #[allow(
                clippy::disallowed_methods,
                reason = "test reading this crate's own embedded starter for two keys; bregctl reads the ModelSelection format through its own reader"
            )]
            let document: serde_norway::Value =
                serde_norway::from_str(starter.contents).expect("a starter is YAML");
            assert_eq!(
                document["kind"].as_str(),
                Some("BRegModelSelection"),
                "{} declares the selection kind",
                starter.name
            );
            assert_eq!(document["model"].as_str(), Some("publicschema"));
        }
    }

    #[test]
    fn labels_come_from_title_or_language_annotations() {
        let class = class(&[("label_fr", "Chose")]);
        assert_eq!(label(&class, "en"), Some("Thing"));
        assert_eq!(label(&class, "fr"), Some("Chose"));
        assert_eq!(label(&class, "es"), None);
    }

    #[test]
    fn featured_is_the_literal_true() {
        assert!(featured(&class(&[("featured", "true")])));
        assert!(!featured(&class(&[("featured", "false")])));
        assert!(!featured(&class(&[])));
    }

    #[test]
    fn inline_only_is_the_literal_true() {
        assert!(inline_only(&class(&[("inline_only", "true")])));
        assert!(!inline_only(&class(&[("inline_only", "false")])));
        assert!(!inline_only(&class(&[("inline_only", "value")])));
        assert!(!inline_only(&class(&[])));
    }

    #[test]
    fn convergence_parses_the_json_annotation() {
        let slot = slot(&[(
            "convergence_json",
            r#"{"notes": "Present in 5 of 6.", "system_count": 5, "total_systems": 6}"#,
        )]);
        let convergence = convergence(&slot).unwrap().unwrap();
        assert_eq!(convergence.system_count, 5);
        assert_eq!(convergence.total_systems, 6);
        assert_eq!(convergence.notes.as_deref(), Some("Present in 5 of 6."));
        assert!((convergence.share() - 5.0 / 6.0).abs() < 1e-9);
        assert_eq!(super::convergence(&super::tests::slot(&[])).unwrap(), None);
        assert_eq!(
            Convergence {
                system_count: 0,
                total_systems: 0,
                notes: None
            }
            .share(),
            0.0
        );
    }

    #[test]
    fn malformed_convention_json_is_an_error() {
        let slot = slot(&[("convergence_json", "{not json")]);
        let error = convergence(&slot).unwrap_err();
        assert!(error.to_string().starts_with(
            "`thing`: annotation `convergence_json` is not the JSON the convention expects"
        ));
    }

    #[test]
    fn property_groups_parse_or_default_to_none() {
        let class = class(&[(
            "property_groups_json",
            r#"[{"category": "identity", "properties": ["name", "identifiers"]}]"#,
        )]);
        let groups = property_groups(&class).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].category, "identity");
        assert_eq!(groups[0].properties, ["name", "identifiers"]);
        assert!(property_groups(&super::tests::class(&[]))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn sensitivity_recognises_the_two_levels() {
        assert_eq!(
            sensitivity(&slot(&[("sensitivity", "sensitive")])).unwrap(),
            Some(Sensitivity::Sensitive)
        );
        assert_eq!(
            sensitivity(&slot(&[("sensitivity", "restricted")])).unwrap(),
            Some(Sensitivity::Restricted)
        );
        assert_eq!(sensitivity(&slot(&[])).unwrap(), None);
        assert_eq!(
            sensitivity(&slot(&[("sensitivity", "public")]))
                .unwrap_err()
                .to_string(),
            "`thing`: annotation `sensitivity` is `public`, not `sensitive` or `restricted`"
        );
    }

    #[test]
    fn bespoke_type_is_passed_through() {
        assert_eq!(
            bespoke_type(&slot(&[("bespoke_type", "geojson_geometry")])),
            Some("geojson_geometry")
        );
        assert_eq!(bespoke_type(&slot(&[])), None);
    }
}

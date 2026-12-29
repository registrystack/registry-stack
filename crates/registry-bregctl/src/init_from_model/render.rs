// SPDX-License-Identifier: Apache-2.0
//! Renders a plan into the files of a registry project.
//!
//! The files describe the derived registry, its development fixtures and run,
//! and the echoed selection. Every project-specific value comes from the plan:
//! this module decides layout and wording only. The YAML is written by hand
//! rather than serialized, so the project carries the comments a reader
//! needs and keeps the key order a reader expects.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{json, Map, Value};

mod issued_permissions;

use super::fixture_id;
use super::resolve::{
    FieldKind, Plan, PlannedField, Text, ENTITY_JOURNEY_STEPS, FIXTURE_MAX_STEPS_PER_JOURNEY,
    JURISDICTION, URI_MAX_LENGTH,
};
use super::selection::Selection;
use crate::{FIXTURE_JOURNEYS_PATH, INIT_RUNTIME_EXAMPLE};

/// Where the project keeps the selection it was derived from.
pub(crate) const SELECTION_PATH: &str = "model/selection.yaml";

/// The registry-wide operator profile the project grants everything to.
pub(crate) const OPERATOR_PROFILE: &str = "operator";
/// The optional read-only profile generated from the reporting selection.
pub(crate) const READER_PROFILE: &str = "reader";

/// The placeholder identity the plain `init` runtime example carries, which
/// the derived project replaces with its own registry identifier.
const RUNTIME_EXAMPLE_PLACEHOLDER: &str = "generic-registry";

/// Every file of the project, keyed by its path inside the destination.
pub(crate) fn render(plan: &Plan, selection: &Selection) -> BTreeMap<String, Vec<u8>> {
    let mut files = project_files(plan);
    files.insert(
        SELECTION_PATH.to_owned(),
        selection_echo(selection).into_bytes(),
    );
    files
}

pub(super) fn project_files(plan: &Plan) -> BTreeMap<String, Vec<u8>> {
    let (native_journeys, stack_journeys) = if plan.issued_permissions {
        issued_permissions::journeys(plan)
    } else {
        (journeys(plan), development_journeys(plan))
    };
    BTreeMap::from([
        ("README.md".to_owned(), readme(plan).into_bytes()),
        ("registry.yaml".to_owned(), registry(plan).into_bytes()),
        ("dev.yaml".to_owned(), development_plan(plan).into_bytes()),
        ("service.yaml".to_owned(), service(plan).into_bytes()),
        ("dev-journeys.yaml".to_owned(), stack_journeys.into_bytes()),
        (
            "runtime.example.yaml".to_owned(),
            runtime_example(plan).into_bytes(),
        ),
        (
            FIXTURE_JOURNEYS_PATH.to_owned(),
            native_journeys.into_bytes(),
        ),
    ])
}

fn development_plan(plan: &Plan) -> String {
    let mut yaml = Yaml::default();
    yaml.line(0, "# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/dev/dev.v1alpha1.schema.json");
    yaml.line(
        0,
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1",
    );
    yaml.line(0, "kind: RStackDev");
    yaml.entry(0, "issuer", &base_iri(plan));
    yaml.line(0, "audiences:");
    yaml.entry(1, "breg", &format!("urn:example:{}", plan.registry_id));
    yaml.line(0, "people:");
    if plan.issued_permissions {
        issued_permissions::development_people(&mut yaml);
    } else {
        let callers = [
            Some((OPERATOR_PROFILE, operator_principal(plan))),
            plan.reporting
                .is_some()
                .then(|| (READER_PROFILE, reader_principal(plan))),
        ];
        for (profile, subject) in callers.into_iter().flatten() {
            yaml.block_key(1, profile);
            yaml.entry(2, "subject", &subject);
            yaml.entry(2, "client", profile);
            yaml.string_list(2, "roles", &[profile]);
        }
    }
    yaml.line(0, "journeyFile: dev-journeys.yaml");
    yaml.finish()
}

fn service(plan: &Plan) -> String {
    let mut yaml = Yaml::default();
    yaml.line(0, "# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/service/service.v1alpha1.schema.json");
    yaml.entry(
        0,
        "apiVersion",
        registry_platform_config::service_roles::API_VERSION,
    );
    yaml.entry(0, "kind", registry_platform_config::service_roles::KIND);
    yaml.line(0, "products:");
    yaml.line(1, "breg:");
    yaml.line(2, "projects:");
    yaml.line(3, "breg:");
    yaml.line(4, "path: .");
    yaml.line(0, "roles:");
    let profiles = if plan.issued_permissions {
        [
            Some(issued_permissions::RECORDER_PROFILE),
            Some(READER_PROFILE),
        ]
    } else {
        [
            Some(OPERATOR_PROFILE),
            plan.reporting.is_some().then_some(READER_PROFILE),
        ]
    };
    for profile in profiles.into_iter().flatten() {
        yaml.block_key(1, profile);
        yaml.line(2, "actorKind: service");
        if plan.issued_permissions {
            yaml.string_list(2, "claims", &[super::resolve::JURISDICTION]);
        }
        yaml.line(2, "accessProfiles:");
        yaml.string_list(3, "breg", &[profile]);
    }
    yaml.finish()
}

fn development_journeys(plan: &Plan) -> String {
    let mut yaml = Yaml::default();
    yaml.line(0, "# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/journeys/journeys.v1alpha1.schema.json");
    yaml.line(
        0,
        "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1",
    );
    yaml.line(0, "kind: RStackJourneys");
    yaml.line(0, "journeys:");
    yaml.line(1, "- id: read-starter");
    yaml.line(2, "steps:");
    yaml.line(3, "- id: list-records");
    yaml.line(4, "product: breg");
    yaml.line(4, "as: operator");
    yaml.line(4, "method: GET");
    yaml.entry(
        4,
        "path",
        &format!("/v1/records/{}", plan.entities[0].route),
    );
    yaml.line(4, "expect:");
    yaml.line(5, "status: 200");
    yaml.finish()
}

/// The fields whose model sensitivity raises their classification above the
/// Record's. BReg reports a finding on the generated profile that reads them.
fn sensitive_note(plan: &Plan) -> Option<String> {
    let sensitive = plan
        .entities
        .iter()
        .flat_map(|entity| {
            entity
                .fields
                .iter()
                .filter(move |field| field.classification > entity.classification)
                .map(move |field| format!("`{}.{}`", entity.id, field.id))
        })
        .collect::<Vec<_>>();
    if sensitive.is_empty() {
        return None;
    }
    let names = sensitive.join(", ");
    let model = plan.model.display_name;
    let profile = if plan.issued_permissions {
        READER_PROFILE
    } else {
        OPERATOR_PROFILE
    };
    let (noun, pronoun) = if sensitive.len() == 1 {
        ("the field", "it")
    } else {
        ("the fields", "them")
    };
    Some(format!(
        "`check` also reports `breg.access.profile-higher-classification` for {names}: {model} \
         marks {noun} sensitive, so the derivation classified {pronoun} `restricted` inside \
         a differently classified Record type, and `{profile}` reads {pronoun}. Keep the \
         finding as a reminder of what that profile discloses, or raise the entity's \
         classification in {SELECTION_PATH} and derive again."
    ))
}

fn base_iri(plan: &Plan) -> String {
    format!("https://{}.example.invalid", plan.registry_id)
}

fn operate_scope(plan: &Plan) -> String {
    format!("registry:{}:operate", plan.registry_id)
}

fn read_scope(plan: &Plan) -> String {
    format!("registry:{}:read", plan.registry_id)
}

fn operator_principal(plan: &Plan) -> String {
    format!("{}-operator", plan.registry_id)
}

fn reader_principal(plan: &Plan) -> String {
    format!("{}-reader", plan.registry_id)
}

fn registry(plan: &Plan) -> String {
    let mut yaml = Yaml::default();
    let base = base_iri(plan);
    let id = &plan.registry_id;
    let title = &plan.registry_title;
    yaml.line(
        0,
        "# yaml-language-server: $schema=https://id.registrystack.org/schemas/breg/project/project.v1.schema.json",
    );
    if plan.model.attribution.is_none() {
        yaml.comment(
            0,
            &format!(
                "Derived from a local {} file. README.md records its SHA-256 digest. \
                 Review the fields and access profiles, then run `bregctl check` after each change.",
                plan.model.display_name
            ),
        );
    } else {
        yaml.comment(
            0,
            &format!(
                "{title}: a registry project derived from {} {} by `bregctl init --from publicschema`. \
                 The selection it was derived from is echoed in {SELECTION_PATH}, and README.md \
                 explains each rule the derivation applied. Everything below is ordinary project \
                 source: edit it as you would a project written by hand, and run `bregctl check` \
                 after each change.",
                plan.model.display_name, plan.model.version
            ),
        );
    }
    yaml.line(
        0,
        "apiVersion: id.registrystack.org/formats/breg/project/v1",
    );
    yaml.line(0, "kind: BRegProject");
    yaml.blank();
    yaml.comment(
        0,
        "Registry identity. `canonicalBaseIri` is the stable base of the IRIs this registry \
         publishes, so point it at a hostname you control before a production package. Names \
         under `.example.invalid` never resolve.",
    );
    yaml.line(0, "project:");
    yaml.entry(1, "id", id);
    yaml.line(1, "version: 0.1.0");
    yaml.line(1, "defaultLanguage: en");
    yaml.entry(1, "canonicalBaseIri", &base);
    yaml.blank();
    yaml.comment(
        0,
        "Package identity names the reviewed source revision a package is built from. A \
         package carries no environment: the same package directory is applied unchanged to \
         every environment, and each runtime file names its own `identity.environment` and \
         `identity.instanceId`.",
    );
    yaml.line(0, "package:");
    yaml.entry(1, "sourceRevision", &format!("{id}-0.1.0"));
    yaml.blank();
    yaml.comment(
        0,
        &format!(
            "The Registry Manifest projection is the catalogue description this registry \
             publishes about itself. Every entity, and every field other than a structured \
             one, carries the {} concept it was derived from, so a catalogue reader can tell \
             what most fields mean without reading this file; a structured field's value is \
             not projected, so its concept is visible only in the entity's own `fields:` \
             below. `accessProfile` and `classificationCeiling` bound what the projection may \
             describe; they never grant access to a caller.",
            plan.model.display_name
        ),
    );
    yaml.line(0, "datasets:");
    yaml.block_key(1, id);
    yaml.entry(2, "label", title);
    yaml.line(0, "manifestProjection:");
    yaml.entry(
        1,
        "accessProfile",
        if plan.issued_permissions {
            READER_PROFILE
        } else {
            OPERATOR_PROFILE
        },
    );
    yaml.entry(
        1,
        "classificationCeiling",
        plan.classification_ceiling.as_str(),
    );
    yaml.line(1, "catalog:");
    yaml.entry(2, "baseUrl", &base);
    yaml.entry(2, "title", &format!("{title} Catalogue"));
    yaml.entry(
        2,
        "description",
        &format!("Portable metadata for the records of {title}; replace it with your own."),
    );
    yaml.line(2, "publisher:");
    yaml.entry(3, "id", &format!("{id}-authority"));
    yaml.entry(3, "name", &format!("{title} Authority"));
    yaml.entry(3, "iri", &format!("{base}/authority"));
    yaml.line(1, "authorities:");
    yaml.list_entry(2, "id", &format!("{id}-authority"));
    yaml.entry(3, "name", &format!("{title} Authority"));
    yaml.entry(3, "iri", &format!("{base}/authority"));
    yaml.line(1, "datasets:");
    yaml.list_entry(2, "id", id);
    yaml.entry(3, "title", title);
    yaml.entry(
        3,
        "description",
        &format!(
            "The records of {title}, derived from {} {}; replace it with your own.",
            plan.model.display_name, plan.model.version
        ),
    );
    yaml.entry(3, "owner", &format!("{title} Authority"));
    yaml.line(3, "status: under-development");
    yaml.line(1, "dataServices:");
    yaml.list_entry(2, "id", &format!("{id}-api"));
    yaml.entry(3, "title", &format!("{title} API"));
    yaml.entry(3, "endpointUrl", &base);
    yaml.string_list(3, "servesDatasets", &[id]);
    yaml.line(1, "entities:");
    for entity in &plan.entities {
        yaml.list_entry(2, "id", &entity.id);
        yaml.text(3, "title", &entity.title);
        if !entity.description.is_empty() {
            yaml.text(3, "description", &entity.description);
        }
        yaml.entry(3, "conceptUri", &entity.concept_uri);
        yaml.line(3, "identifiers:");
        yaml.list_entry(4, "field", &entity.identifier.id);
        yaml.line(5, "kind: local");
        // A field the projection cannot describe is left out, and an entity
        // with none leaves out `fields`: an empty value would be null.
        let projected = entity
            .all_fields()
            .filter(|field| {
                field.concept_uri.is_some()
                    && (matches!(field.kind, FieldKind::Reference { .. })
                        || field.kind.manifest_scalar())
            })
            .collect::<Vec<_>>();
        if !projected.is_empty() {
            yaml.line(3, "fields:");
        }
        for field in projected {
            match (&field.kind, &field.concept_uri) {
                (FieldKind::Reference { .. }, Some(uri)) => {
                    yaml.list_entry(4, "id", &field.id);
                    yaml.entry(5, "relationshipRole", &field.property);
                    yaml.entry(5, "relationshipConceptUri", uri);
                }
                (kind, Some(uri)) if kind.manifest_scalar() => {
                    yaml.list_entry(4, "id", &field.id);
                    yaml.string_list(5, "concepts", &[uri]);
                }
                _ => {}
            }
        }
    }
    if !plan.vocabularies.is_empty() {
        yaml.line(1, "vocabularies:");
        for vocabulary in &plan.vocabularies {
            yaml.list_entry(2, "id", &vocabulary.id);
            yaml.entry(3, "schemeIri", &vocabulary.scheme_iri);
            yaml.entry(3, "version", &plan.model.version);
            yaml.entry(3, "externalReference", &vocabulary.scheme_iri);
            yaml.line(3, "concepts:");
            for code in &vocabulary.values {
                yaml.list_entry(4, "code", &code.code);
                if let Some(iri) = &code.iri {
                    yaml.entry(5, "iri", iri);
                }
                if !code.label.is_empty() {
                    yaml.text(5, "label", &code.label);
                }
            }
        }
    }
    yaml.line(1, "publicServices:");
    yaml.list_entry(2, "id", &format!("{id}-service"));
    yaml.entry(3, "title", &format!("{title} Service"));
    yaml.entry(3, "competentAuthority", &format!("{id}-authority"));
    yaml.blank();

    if !plan.vocabularies.is_empty() {
        yaml.comment(
            0,
            &format!(
                "A vocabulary is a closed code list: a `vocabulary-code` field accepts only these \
                 values, and the compiler refuses any other value at authoring time. Each list \
                 below carries the values of one {} enumeration, in the model's order; the \
                 catalogue entry above carries their labels.",
                plan.model.display_name
            ),
        );
        yaml.line(0, "vocabularies:");
        for vocabulary in &plan.vocabularies {
            yaml.block_key(1, &vocabulary.id);
            let values = vocabulary
                .values
                .iter()
                .map(|code| code.code.as_str())
                .collect::<Vec<_>>();
            yaml.string_list(2, "values", &values);
        }
        yaml.blank();
    }

    yaml.comment(
        0,
        if plan.issued_permissions {
            "One entity per selected concept. Each issued Record has a caller-supplied code \
             unique within its jurisdiction. The jurisdiction field binds the verified claim."
        } else if plan.model.attribution.is_none() {
            "The first field of each Record type is its required, unique string identifier. The caller supplies it at creation. Review these fields and the operator's access before loading records."
        } else {
            "One entity per selected concept. The first field of each is its identifier: the model \
         has no identifying property of its own, so the derivation adds one, required and \
         unique, that the caller supplies when a record is created. Every other field is a \
         selected property, under the model's name in kebab case. Each field `operator` may \
         filter by is indexed: the unique identifier and a reference are indexed already, and \
         every other one gets an `indexes` entry."
        },
    );
    yaml.line(0, "recordTypes:");
    for entity in &plan.entities {
        yaml.comment(1, &format!("{} ({})", entity.concept, entity.concept_uri));
        yaml.block_key(1, &entity.id);
        yaml.entry(2, "primaryDataset", id);
        yaml.entry(2, "route", &entity.route);
        yaml.line(
            2,
            if plan.issued_permissions {
                "mutationMode: create-only"
            } else {
                "mutationMode: mutable"
            },
        );
        yaml.entry(2, "classification", entity.classification.as_str());
        yaml.line(2, "fields:");
        for field in entity.all_fields() {
            field_source(&mut yaml, 3, field);
        }
        yaml.line(2, "constraints:");
        yaml.line(3, "- type: unique");
        if plan.issued_permissions {
            yaml.string_list(4, "fields", &[JURISDICTION, &entity.identifier.id]);
        } else {
            yaml.string_list(4, "fields", &[entity.identifier.id.as_str()]);
        }
        let indexed: Vec<&PlannedField> = entity
            .fields
            .iter()
            .filter(|field| {
                field.kind.filterable()
                    && !matches!(field.kind, FieldKind::Reference { .. })
                    && !(plan.issued_permissions && field.id == JURISDICTION)
            })
            .collect();
        if !indexed.is_empty() {
            yaml.line(2, "indexes:");
            for field in indexed {
                yaml.list_entry(3, "id", &format!("by-{}", field.id));
                yaml.string_list(4, "fields", &[field.id.as_str()]);
            }
        }
    }
    yaml.blank();

    if plan.issued_permissions {
        issued_permissions::registry_sections(&mut yaml, plan);
        if let Some(note) = sensitive_note(plan) {
            yaml.comment(0, &note);
        }
        return yaml.finish();
    }

    yaml.comment(
        0,
        "A token selects one profile per request, and that profile decides everything the \
         request may touch. `operator` may create, read, list, and patch every entity; it is \
         the default profile the schema journeys use first. Its required scope and purpose \
         restrict collection access to the registry operations team. Add `rowBoundaries` when \
         different callers on that team must see different rows. \
         `breg.access.profile-writable-row-boundary` reports a patch that can move a record \
         between values allowed by an `in` boundary. Keep boundary fields writable for \
         create; use a separate patch permission if those fields must not change.",
    );
    if let Some(note) = sensitive_note(plan) {
        yaml.comment(0, &note);
    }
    yaml.line(0, "accessProfiles:");
    yaml.block_key(1, OPERATOR_PROFILE);
    yaml.line(2, "default: true");
    yaml.line(2, "principalClaim: registry_principal");
    let operate_scope = operate_scope(plan);
    yaml.string_list(2, "requiredScopes", &[operate_scope.as_str()]);
    yaml.string_list(2, "requiredPurposes", &["registry-operations"]);
    yaml.line(2, "permissions:");
    yaml.line(3, "records:");
    for entity in &plan.entities {
        let all: Vec<&str> = entity.all_fields().map(|field| field.id.as_str()).collect();
        let filterable: Vec<&str> = entity
            .all_fields()
            .filter(|field| field.kind.filterable())
            .map(|field| field.id.as_str())
            .collect();
        yaml.list_entry(4, "recordType", &entity.id);
        yaml.line(5, "rowBoundaries: unrestricted");
        yaml.string_list(5, "operations", &["create", "get", "list", "patch"]);
        yaml.string_list(5, "readableFields", &all);
        yaml.string_list(5, "writableFields", &all);
        yaml.string_list(5, "filterableFields", &filterable);
    }
    if let Some(reporting) = &plan.reporting {
        yaml.blank();
        yaml.comment(
            1,
            "Reporting uses the fields and purpose you selected. It admits whole-collection reads. \
             Add `rowBoundaries` if reporting callers must be separated by tenant or jurisdiction.",
        );
        yaml.block_key(1, READER_PROFILE);
        yaml.line(2, "principalClaim: registry_principal");
        let read_scope = read_scope(plan);
        yaml.string_list(2, "requiredScopes", &[read_scope.as_str()]);
        yaml.string_list(2, "requiredPurposes", &[reporting.purpose.as_str()]);
        yaml.line(2, "permissions:");
        yaml.line(3, "records:");
        for grant in &reporting.records {
            let readable: Vec<&str> = grant.readable_fields.iter().map(String::as_str).collect();
            yaml.list_entry(4, "recordType", &grant.record_type);
            yaml.line(5, "rowBoundaries: unrestricted");
            yaml.string_list(5, "operations", &["get", "list"]);
            yaml.string_list(5, "readableFields", &readable);
            if let Some(identifier) = &grant.filterable_identifier {
                yaml.string_list(5, "filterableFields", &[identifier.as_str()]);
            }
        }
    }
    yaml.finish()
}

fn field_source(yaml: &mut Yaml, indent: usize, field: &PlannedField) {
    let classification = field.classification.as_str();
    yaml.list_entry(indent, "id", &field.id);
    match &field.kind {
        FieldKind::Boolean => yaml.line(indent + 1, "type: boolean"),
        FieldKind::String {
            min_length,
            max_length,
        } => {
            yaml.line(indent + 1, "type: string");
            if field.required {
                yaml.line(indent + 1, "required: true");
            }
            if *min_length > 0 {
                yaml.line(indent + 1, &format!("minimumLength: {min_length}"));
            }
            yaml.line(indent + 1, &format!("maximumLength: {max_length}"));
        }
        FieldKind::Uri => {
            yaml.line(indent + 1, "type: string");
            yaml.line(indent + 1, "minimumLength: 1");
            yaml.line(indent + 1, &format!("maximumLength: {URI_MAX_LENGTH}"));
        }
        FieldKind::Int64 => yaml.line(indent + 1, "type: int64"),
        FieldKind::Decimal { precision, scale } => {
            yaml.line(indent + 1, "type: decimal");
            if field.required {
                yaml.line(indent + 1, "required: true");
            }
            yaml.line(indent + 1, &format!("precision: {precision}"));
            yaml.line(indent + 1, &format!("scale: {scale}"));
        }
        FieldKind::Date => yaml.line(indent + 1, "type: date"),
        FieldKind::Timestamp => yaml.line(indent + 1, "type: timestamp"),
        FieldKind::VocabularyCode { vocabulary } => {
            yaml.line(indent + 1, "type: vocabulary-code");
            if field.required {
                yaml.line(indent + 1, "required: true");
            }
            yaml.entry(indent + 1, "vocabulary", vocabulary);
        }
        FieldKind::Reference { target } => {
            yaml.line(indent + 1, "type: reference");
            if field.required {
                yaml.line(indent + 1, "required: true");
            }
            yaml.entry(indent + 1, "target", target);
        }
        FieldKind::Structured { max_bytes, schema } => {
            yaml.line(indent + 1, "type: structured");
            if field.required {
                yaml.line(indent + 1, "required: true");
            }
            yaml.line(indent + 1, &format!("classification: {classification}"));
            yaml.line(indent + 1, &format!("maximumBytes: {max_bytes}"));
            yaml.line(indent + 1, "schema:");
            for line in schema_lines(schema) {
                yaml.line(indent + 2, &line);
            }
            return;
        }
    }
    if field.required
        && !matches!(
            &field.kind,
            FieldKind::String { .. }
                | FieldKind::Decimal { .. }
                | FieldKind::VocabularyCode { .. }
                | FieldKind::Reference { .. }
        )
    {
        yaml.line(indent + 1, "required: true");
    }
    yaml.line(indent + 1, &format!("classification: {classification}"));
}

/// The width a schema line stays within, so a code list wraps instead of
/// running past the edge of an editor or filling a page with one code per
/// line.
#[cfg(test)]
const SCHEMA_LINE_WIDTH: usize = 88;

/// A JSON Schema as block YAML, with scalar lists written one item per line.
fn schema_lines(schema: &Value) -> Vec<String> {
    serde_norway::to_string(schema)
        .expect("a JSON Schema serializes as YAML")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn runtime_example(plan: &Plan) -> String {
    String::from_utf8(INIT_RUNTIME_EXAMPLE.to_vec())
        .expect("the runtime example is UTF-8")
        .replace(RUNTIME_EXAMPLE_PLACEHOLDER, &plan.registry_id)
}

/// The capture id a create step for `entity_id` registers, and the id a
/// later step's `recordCapture` names to read the same record back.
fn capture_id(entity_id: &str) -> String {
    fixture_id("example-", entity_id)
}

/// Opens the journey that carries the operator and reader steps starting at
/// `index`: `first-records` for the first, `first-records-2` for the next,
/// and so on when a selection is large enough to need more than one.
fn open_journey(yaml: &mut Yaml, index: usize) {
    let id = if index == 1 {
        "first-records".to_owned()
    } else {
        format!("first-records-{index}")
    };
    yaml.line(1, &format!("- id: {id}"));
    yaml.line(2, "steps:");
}

fn journeys(plan: &Plan) -> String {
    let mut yaml = Yaml::default();
    yaml.line(
        0,
        "# yaml-language-server: $schema=https://id.registrystack.org/schemas/breg/journeys/journeys.v1.schema.json",
    );
    yaml.comment(
        0,
        "Project journeys: the requests `bregctl test` replays over real HTTP, with real \
         credentials, against a throwaway database before a package is built. Every entity, \
         profile, field, and claim below is resolved against the compiled project first, so a \
         journey can never reach past what a profile already allows. The claims below are \
         synthetic; credentials never belong here.",
    );
    yaml.comment(
        0,
        "The operator creates one record per entity, in an order that lets each reference \
         point at a record created before it, then reads and lists each one. A reference \
         whose target has no record in the same journey yet is left out of the create, so the \
         journey stays valid for a cycle of references too, and for a target created in an \
         earlier journey. A selection large enough to exceed one journey's step bound is split \
         across journeys named `first-records`, `first-records-2`, and so on.",
    );
    yaml.line(
        0,
        "apiVersion: id.registrystack.org/formats/breg/journeys/v1",
    );
    yaml.line(0, "kind: BRegJourneys");
    yaml.line(0, "journeys:");

    let mut journey_index = 1usize;
    let mut steps_in_journey = 0usize;
    let mut created: BTreeSet<&str> = BTreeSet::new();
    open_journey(&mut yaml, journey_index);

    for entity in plan.creation_order() {
        if steps_in_journey + ENTITY_JOURNEY_STEPS > FIXTURE_MAX_STEPS_PER_JOURNEY {
            journey_index += 1;
            steps_in_journey = 0;
            created.clear();
            open_journey(&mut yaml, journey_index);
        }
        let capture = capture_id(&entity.id);
        let mut identifier_value = format!("{}-1", entity.id);
        identifier_value.truncate(super::resolve::IDENTIFIER_MAX_LENGTH as usize);
        yaml.line(3, &format!("- id: {}", fixture_id("create-", &entity.id)));
        yaml.entry(4, "recordType", &entity.id);
        yaml.entry(4, "accessProfile", OPERATOR_PROFILE);
        operator_claims(&mut yaml, plan);
        yaml.line(4, "request:");
        yaml.line(5, "type: create");
        yaml.line(5, "data:");
        for field in entity.all_fields() {
            let Some(value) = example_value(plan, field, &identifier_value, &created) else {
                continue;
            };
            yaml.value(6, &field.id, &value);
        }
        yaml.line(4, "expect:");
        yaml.line(5, "outcome: success");
        yaml.line(5, "status: 201");
        yaml.line(5, "fields:");
        yaml.entry(6, &entity.identifier.id, &identifier_value);
        yaml.entry(4, "capture", &capture);
        yaml.line(3, &format!("- id: {}", fixture_id("get-", &entity.id)));
        yaml.entry(4, "recordType", &entity.id);
        yaml.entry(4, "accessProfile", OPERATOR_PROFILE);
        operator_claims(&mut yaml, plan);
        yaml.line(4, "request:");
        yaml.line(5, "type: get");
        yaml.entry(5, "recordCapture", &capture);
        yaml.line(4, "expect:");
        yaml.line(5, "outcome: success");
        yaml.line(5, "status: 200");
        yaml.line(5, "fields:");
        yaml.entry(6, &entity.identifier.id, &identifier_value);
        yaml.line(3, &format!("- id: {}", fixture_id("list-", &entity.route)));
        yaml.entry(4, "recordType", &entity.id);
        yaml.entry(4, "accessProfile", OPERATOR_PROFILE);
        operator_claims(&mut yaml, plan);
        yaml.line(4, "request:");
        yaml.line(5, "type: list");
        yaml.line(4, "expect:");
        yaml.line(5, "outcome: success");
        yaml.line(5, "status: 200");
        yaml.line(5, "count: 1");
        created.insert(entity.id.as_str());
        steps_in_journey += ENTITY_JOURNEY_STEPS;
    }

    if let Some(reporting) = &plan.reporting {
        let read_scope = read_scope(plan);
        for grant in &reporting.records {
            if steps_in_journey + 1 > FIXTURE_MAX_STEPS_PER_JOURNEY {
                journey_index += 1;
                steps_in_journey = 0;
                open_journey(&mut yaml, journey_index);
            }
            yaml.line(
                3,
                &format!(
                    "- id: {}",
                    fixture_id("read-", &format!("{}-as-{READER_PROFILE}", grant.route))
                ),
            );
            yaml.entry(4, "recordType", &grant.record_type);
            yaml.entry(4, "accessProfile", READER_PROFILE);
            yaml.line(4, "claims:");
            yaml.entry(5, "principal", &reader_principal(plan));
            yaml.string_list(5, "scopes", &[read_scope.as_str()]);
            yaml.entry(5, "purpose", &reporting.purpose);
            yaml.line(4, "request:");
            yaml.line(5, "type: list");
            yaml.line(4, "expect:");
            yaml.line(5, "outcome: success");
            yaml.line(5, "status: 200");
            yaml.line(5, "count: 1");
            steps_in_journey += 1;
        }
    }
    yaml.finish()
}

fn operator_claims(yaml: &mut Yaml, plan: &Plan) {
    yaml.line(4, "claims:");
    yaml.entry(5, "principal", &operator_principal(plan));
    let operate_scope = operate_scope(plan);
    yaml.string_list(5, "scopes", &[operate_scope.as_str()]);
    yaml.line(5, "purpose: registry-operations");
}

/// The YAML of an example value for `field` in a create request, or `None`
/// when the field is a reference whose target has no record yet.
fn example_value(
    plan: &Plan,
    field: &PlannedField,
    identifier_value: &str,
    created: &BTreeSet<&str>,
) -> Option<Value> {
    Some(match &field.kind {
        FieldKind::Boolean => json!(true),
        FieldKind::String { max_length, .. } => {
            let value = if field.required {
                identifier_value.to_owned()
            } else {
                "example".to_owned()
            };
            json!(value.chars().take(*max_length as usize).collect::<String>())
        }
        FieldKind::Uri => json!(format!("https://example.invalid/{}", field.id)),
        FieldKind::Int64 => json!(1),
        FieldKind::Decimal { .. } => json!("1.5"),
        FieldKind::Date => json!("2024-01-01"),
        FieldKind::Timestamp => json!("2024-01-01T00:00:00Z"),
        FieldKind::VocabularyCode { vocabulary } => {
            let first = plan
                .vocabularies
                .iter()
                .find(|candidate| &candidate.id == vocabulary)
                .and_then(|vocabulary| vocabulary.values.first())?;
            Value::String(first.code.clone())
        }
        FieldKind::Reference { target } => {
            if !created.contains(target.as_str()) {
                return None;
            }
            json!({"recordCapture": capture_id(target)})
        }
        FieldKind::Structured { schema, .. } => example_structured(schema),
    })
}

/// A value the schema accepts: every required property with a value of its
/// declared type, and otherwise the first free-text property carrying a word.
fn example_structured(schema: &Value) -> Value {
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut object = Map::new();
    for name in &required {
        let Some(property) = properties.get(*name) else {
            continue;
        };
        object.insert((*name).to_owned(), example_of_schema(property));
    }
    if required.is_empty() {
        if let Some((name, property)) = properties.iter().find(|(_, property)| {
            property.get("type") == Some(&json!("string")) && property.get("enum").is_none()
        }) {
            object.insert(name.clone(), example_of_schema(property));
        }
    }
    Value::Object(object)
}

fn example_of_schema(property: &Value) -> Value {
    if let Some(first) = property
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
    {
        return first.clone();
    }
    match property.get("type").and_then(Value::as_str) {
        Some("string") => json!("example"),
        Some("integer") => json!(1),
        Some("number") => json!(1.5),
        Some("boolean") => json!(true),
        Some("array") => {
            if property.get("items").is_some() {
                json!([])
            } else {
                json!([0, 0])
            }
        }
        _ => Value::Object(Map::new()),
    }
}

fn selection_echo(selection: &Selection) -> String {
    let mut yaml = Yaml::default();
    yaml.comment(
        0,
        "The selection this project was derived from. It is not read by any command: keep it \
         beside the project so a reader can tell which concepts and properties were chosen, or \
         pass it to `bregctl init <new-directory> --from publicschema --selection <this file>` \
         to derive a fresh project from it after editing.",
    );
    yaml.raw(&selection.to_yaml());
    yaml.finish()
}

/// The README section naming the entities no field connects to another,
/// and the concepts of the model that would connect them. Nothing is
/// written when every entity is linked.
fn write_unlinked(out: &mut String, plan: &Plan) {
    let unlinked = plan.unlinked_entities();
    if unlinked.is_empty() {
        return;
    }
    let model = plan.model.display_name;
    let _ = writeln!(out, "## What is not linked");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "No field connects {} to another entity. A registry of unrelated collections is a \
         legitimate choice; to link them instead, select a concept that refers to both sides \
         and derive again: add it under `entities` in `{}` with the referring properties, and \
         pass the file back with `--selection`.",
        quoted_list(&unlinked, "or"),
        SELECTION_PATH
    );
    let _ = writeln!(out);
    let entity_of = |concept: &str| -> Vec<&str> {
        plan.entities
            .iter()
            .filter(|entity| entity.concept == concept)
            .map(|entity| entity.id.as_str())
            .collect()
    };
    // Only the connectors that would reach an entity nothing links are
    // named; one that only joins entities already linked is not the point.
    let mut touched: Vec<&str> = Vec::new();
    let mut named = false;
    for connector in &plan.connectors {
        let links: Vec<(Vec<&str>, &str)> = connector
            .links
            .iter()
            .map(|link| {
                let ids: Vec<&str> = link
                    .fits
                    .iter()
                    .flat_map(|concept| entity_of(concept))
                    .collect();
                (ids, link.property.as_str())
            })
            .collect();
        let reaches: Vec<&str> = links
            .iter()
            .flat_map(|(ids, _)| ids.iter().copied())
            .filter(|id| unlinked.contains(id))
            .collect();
        if reaches.is_empty() {
            continue;
        }
        for id in reaches {
            if !touched.contains(&id) {
                touched.push(id);
            }
        }
        let phrases: Vec<String> = links
            .iter()
            .map(|(ids, property)| format!("{} through `{property}`", quoted_list(ids, "or")))
            .collect();
        let _ = writeln!(
            out,
            "- `{}` links {}.",
            connector.concept,
            list(&phrases, "and")
        );
        named = true;
    }
    let apart: Vec<&str> = unlinked
        .iter()
        .copied()
        .filter(|id| !touched.contains(id))
        .collect();
    if !apart.is_empty() {
        if named {
            let _ = writeln!(out);
        }
        let _ = writeln!(
            out,
            "Nothing in {model} connects {} to the others.",
            quoted_list(&apart, "or")
        );
    }
    let _ = writeln!(out);
}

/// `a`, `a and b`, `a, b, and c`.
fn list(items: &[String], conjunction: &str) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [first, second] => format!("{first} {conjunction} {second}"),
        [rest @ .., last] => format!("{}, {conjunction} {last}", rest.join(", ")),
    }
}

/// [`list`] with each item in backticks.
fn quoted_list(items: &[&str], conjunction: &str) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("`{item}`")).collect();
    list(&quoted, conjunction)
}

// Local titles are data, including punctuation that could open a link or
// end a Markdown table cell. The resolver already collapsed whitespace.
fn table_label(label: &str) -> String {
    let mut escaped = String::new();
    for c in label.chars() {
        if c.is_ascii_punctuation() {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

fn readme(plan: &Plan) -> String {
    let mut out = String::new();
    let model = plan.model.display_name;
    let version = &plan.model.version;
    let revision = &plan.model.revision;
    let _ = writeln!(out, "# {}", plan.registry_title);
    let _ = writeln!(out);
    if let Some(attribution) = &plan.model.attribution {
        let _ = writeln!(
            out,
            "A registry project derived from {model} {version} by `bregctl init --from publicschema`. \
             Everything in it is ordinary project source: edit the files as you would a project \
             written by hand, and run `bregctl check .` after each change."
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "## Attribution");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "The concepts, properties, and code lists in this project are derived from {model} \
             {version}, revision {revision} ({}), licensed under {} ({}). The derivation selects, \
             renames, and retypes definitions, so this project is a modified form of the model. \
             Keep this notice with the project and with any package built from it.",
            attribution.repository, attribution.license, attribution.license_url
        );
    } else {
        let _ = writeln!(
            out,
            "Derived from a local {model} file with SHA-256 `{revision}`. Keep the original \
             file and its licence. To review changes, run `bregctl init <new-directory> \
             --from <file>` and compare the two projects. This command does not update \
             existing projects."
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Entities");
    let _ = writeln!(out);
    for entity in &plan.entities {
        let _ = writeln!(
            out,
            "### `{}` from {} `{}`",
            entity.id, model, entity.concept
        );
        let _ = writeln!(out);
        if let Some(description) = entity
            .description
            .get("en")
            .filter(|_| plan.model.attribution.is_some())
        {
            let _ = writeln!(out, "{description}");
            let _ = writeln!(out);
        }
        let _ = writeln!(
            out,
            "Route `/v1/records/{}`, classified `{}`, identified by `{}`.",
            entity.route,
            entity.classification.as_str(),
            entity.identifier.id
        );
        let _ = writeln!(out);
        let local = plan.model.attribution.is_none();
        if local {
            let _ = writeln!(out, "| Field | Property | Type | Classification | Label |");
            let _ = writeln!(out, "|---|---|---|---|---|");
        } else {
            let _ = writeln!(out, "| Field | Property | Type | Classification |");
            let _ = writeln!(out, "|---|---|---|---|");
        }
        for field in entity.all_fields() {
            let _ = write!(
                out,
                "| `{}` | `{}` | {} | `{}` |",
                field.id,
                field.property,
                describe(&field.kind),
                field.classification.as_str()
            );
            if local {
                let label = field.title.get("en").unwrap_or(&field.property);
                let _ = write!(out, " {} |", table_label(label));
            }
            out.push('\n');
        }
        let _ = writeln!(out);
    }
    if plan.model.attribution.is_some() {
        write_unlinked(&mut out, plan);
        write_selection_rules(&mut out, plan);
    } else {
        let _ = writeln!(out, "## Review the import\n");
        let _ = writeln!(
            out,
            "All Records and fields start as `restricted`. Check the operator's grants before \
             entering data. Each Record has one required, unique string identifier, taken \
             from a LinkML identifier when declared or added as a local code.\n"
        );
        let _ = writeln!(
            out,
            "Review field lengths, number precision, required values and references in \
             `registry.yaml`. Lists use a structured object with a `values` array of up \
             to 50 items and a 4096-byte limit. Replace placeholder IRIs before publication.\n"
        );
    }
    write_access_and_files(&mut out, plan);
    out
}

fn write_selection_rules(out: &mut String, plan: &Plan) {
    let model = plan.model.display_name;
    let _ = writeln!(out, "## How the project was derived");
    let _ = writeln!(out);
    let uniqueness = if plan.issued_permissions {
        "within each jurisdiction"
    } else {
        "within its Record type"
    };
    let _ = writeln!(
        out,
        "- Each selected concept became an entity, named by the concept in kebab case and \
         routed under its plural. The identifier field is added by the derivation, because \
         the model has no identifying property. It is required, unique {uniqueness}, and supplied by the \
         caller when a record is created, as the journeys show."
    );
    let _ = writeln!(
        out,
        "- Each selected property became a field of the same name in kebab case. Text is a \
         bounded `string` and numbers are `int64` or `decimal`. Dates, timestamps and \
         booleans keep their type. Set `required: true` on a selected property to require a value."
    );
    let _ = writeln!(
        out,
        "- A property whose values come from an enumeration became a `vocabulary-code` field \
         over a closed vocabulary listing every value, when the enumeration has at most {} \
         values. A larger enumeration became a bounded `string` carrying the code alone. The \
         selection's `vocabularies` list overrides either choice per enumeration.",
        super::resolve::INLINE_VOCABULARY_THRESHOLD
    );
    let _ = writeln!(
        out,
        "- A single-valued property whose value is another selected concept became a \
         `reference` to that entity. With its concept unselected, its scalar and enumerated \
         members became a closed `structured` object; nested concepts were left out. \
         Multivalued scalars and enumerations became bounded `structured` lists. A \
         multivalued class is accepted only when the model marks it `inline_only: true`, \
         it has one complete scalar/enumerated shape without identity or nested concepts, \
         and no selected record target. Every item retains its required members. Lists \
         use an object with a `values` array and at most 50 items. The whole field is bounded \
         to 4096 bytes for scalar/enumerated lists or 16384 bytes for value-object lists. \
         Other multivalued relationships require their own records."
    );
    let _ = writeln!(
        out,
        "- Fields inherit the Record classification, which defaults to `internal`. This includes \
         the caller-supplied identifying code. A property {model} marks as sensitive or restricted \
         is `restricted`, including a structured field that contains such a property. The \
         Registry Manifest projection's ceiling is the highest classification present."
    );
    let _ = writeln!(
        out,
        "- An explicit `target` on a single URI property selects a local Record reference. \
         Use `representation: uri` to carry a single Organization or Location's absolute URI as \
         bounded text. The selection validates the representation. The native Record uses BReg's \
         string rules, with a limit of 1 to {URI_MAX_LENGTH} characters. The URI is inert data."
    );
    let _ = writeln!(
        out,
        "- Every entity, and every field other than a structured one, carries its {model} \
         concept IRI in the Registry Manifest projection, and each vocabulary carries the \
         enumeration's IRI and labels, so a catalogue reader can tell what most fields mean \
         without reading `registry.yaml`. A structured field's value is not projected, so its \
         concept is visible only by reading the entity's fields in `registry.yaml` directly."
    );
    let _ = writeln!(out);
}

fn write_access_and_files(out: &mut String, plan: &Plan) {
    let _ = writeln!(out, "## Access profiles");
    let _ = writeln!(out);
    if plan.issued_permissions {
        let _ = writeln!(
            out,
            "- `recorder` invokes the immediate Action for each create-only Record type. \
             A verified `jurisdiction` claim must match the new Record and each linked Record."
        );
        let _ = writeln!(
            out,
            "- `{READER_PROFILE}` may get or list Records in its verified jurisdiction. Both \
             grants have explicit scopes and purposes."
        );
        let _ = writeln!(
            out,
            "\nThe sample actors and claim values in `dev.yaml` are synthetic. Review authority \
             values, source-reference fields, permitted fields and issuer claim mapping in the \
             native project before any production use."
        );
    } else {
        let _ = writeln!(
            out,
            "- `{OPERATOR_PROFILE}` may create, read, list, and patch every entity and every \
             field. It is the default profile used by `tests/journeys.yaml`."
        );
        if plan.reporting.is_some() {
            let _ = writeln!(
                out,
                "- `{READER_PROFILE}` may read and list the Record types and fields named in \
                 `reporting` in `{SELECTION_PATH}`."
            );
        } else if plan.model.attribution.is_some() {
            let _ = writeln!(
                out,
                "- To generate a reporting profile, add `reporting` to a selection with the \
                 purpose and exact fields the reader needs."
            );
        }
        let _ = writeln!(
            out,
            "\nThe generated profiles bind whole-collection access to explicit scopes and purposes. If \
             separate callers within a profile must see different rows, add `rowBoundaries` \
             for the field that carries the registry's tenant or jurisdiction before packaging."
        );
    }
    if !plan.issued_permissions {
        let _ = writeln!(
            out,
            "\nThis model-derived project declares no lookup or lookup grant. To add \
             Evidence later, start the development run and run `bregctl prepare-source . --run-id RUN_ID` to \
             select the existing unique identifier, readable facts, explicit row scope, and a \
             dedicated client. It previews that bounded policy successor, `--apply` prepares it, and \
             the next `rstack dev` activates it while retaining records. Then add the source to an \
             Evidence project with `bregctl generate evidence-source` and `evidencectl source import`."
        );
    }
    if let Some(note) = sensitive_note(plan) {
        let _ = writeln!(out, "\n{note}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Files");
    let _ = writeln!(out);
    let _ = writeln!(out, "| File | Purpose |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(
        out,
        "| `registry.yaml` | The registry project: identity, catalogue projection, \
         vocabularies, entities, and access profiles. |"
    );
    if plan.issued_permissions {
        let _ = writeln!(
            out,
            "| `tests/journeys.yaml` | Native schema-test requests that check recording, concealment, refusal and readback. |\n\
             | `dev-journeys.yaml` | The same proof over the HTTP service that `rstack dev` starts. |"
        );
    } else {
        let _ = writeln!(
            out,
            "| `tests/journeys.yaml` | `bregctl test` creates, reads and lists one record per entity. |\n\
             | `dev-journeys.yaml` | `rstack dev` lists records of the first Record type. |"
        );
    }
    let _ = writeln!(
        out,
        "| `dev.yaml` | Local callers and the journey file for `rstack dev`. |\n| `service.yaml` | The registry project, roles and their access profiles. |"
    );
    let _ = writeln!(
        out,
        "| `{}` | Tells an AI coding tool how to find the documentation of the installed version; \
         not read by any command. |",
        crate::agent_rules::PATH
    );
    let _ = writeln!(
        out,
        "| `runtime.example.yaml` | An example runtime configuration for a deployment; not \
         read by any command. |"
    );
    if plan.model.attribution.is_some() {
        let _ = writeln!(
            out,
            "| `{SELECTION_PATH}` | The selection this project was derived from; edit and pass \
         it back with `--selection` to derive a fresh project. |"
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Next steps");
    let _ = writeln!(out);
    if plan.issued_permissions {
        let _ = writeln!(
            out,
            "1. Run `bregctl check --deny-warnings .` and resolve any findings."
        );
        let _ = writeln!(
            out,
            "2. Review `dev.yaml` and run `rstack dev start --strict .` to rehearse and serve the registry locally."
        );
    } else {
        let _ = writeln!(out, "1. Run `bregctl check .` and review any findings.");
        let _ = writeln!(
            out,
            "2. Review `dev.yaml` and run `rstack dev start .` to serve the registry locally."
        );
    }
    let _ = writeln!(
        out,
        "3. Adjust the fields: tighten a length, add `required: true` where a record cannot \
         do without a value, and add a `lookups` entry for each exact-match question \
         a caller may ask."
    );
    let _ = writeln!(
        out,
        "4. Replace `canonicalBaseIri` in `registry.yaml` before you build a production \
         package. The reserved `.example.invalid` name never resolves."
    );
    let _ = writeln!(
        out,
        "5. Package the unchanged project with `bregctl package --posture development`, or set \
         `REGISTRY_STACK_POSTURE=development`. Run it unchanged with `rstack dev`."
    );
}

/// A sentence describing a field type, for the README.
fn describe(kind: &FieldKind) -> String {
    match kind {
        FieldKind::Boolean => "boolean".to_owned(),
        FieldKind::String {
            min_length,
            max_length,
        } => {
            if *min_length > 0 {
                format!("string, {min_length} to {max_length} characters")
            } else {
                format!("string, up to {max_length} characters")
            }
        }
        FieldKind::Uri => format!("URI carried as a string, 1 to {URI_MAX_LENGTH} characters"),
        FieldKind::Int64 => "int64".to_owned(),
        FieldKind::Decimal { precision, scale } => {
            format!("decimal, precision {precision}, scale {scale}")
        }
        FieldKind::Date => "date".to_owned(),
        FieldKind::Timestamp => "timestamp".to_owned(),
        FieldKind::VocabularyCode { vocabulary } => {
            format!("vocabulary-code from `{vocabulary}`")
        }
        FieldKind::Reference { target } => format!("reference to `{target}`"),
        FieldKind::Structured { max_bytes, schema } => {
            let shape = if schema
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|required| required.iter().any(|name| name == "values"))
            {
                "a list"
            } else if schema
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|required| required.iter().any(|name| name == "coordinates"))
            {
                "a geometry"
            } else {
                "an object"
            };
            format!("structured, {shape} of up to {max_bytes} bytes")
        }
    }
}

/// A block-YAML writer: two-space indentation, wrapped comments, and scalars
/// quoted only when YAML would read them as something else.
#[derive(Default)]
struct Yaml {
    out: String,
}

impl Yaml {
    fn line(&mut self, indent: usize, text: &str) {
        for _ in 0..indent {
            self.out.push_str("  ");
        }
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn blank(&mut self) {
        self.out.push('\n');
    }

    fn block_key(&mut self, indent: usize, key: &str) {
        self.line(indent, &format!("{}:", scalar(key)));
    }

    fn inline_value(&mut self, indent: usize, key: &str, rendered: &str) {
        self.line(indent, &format!("{}: {rendered}", scalar(key)));
    }

    fn entry(&mut self, indent: usize, key: &str, value: &str) {
        self.inline_value(indent, key, &scalar(value));
    }

    fn list_entry(&mut self, indent: usize, key: &str, value: &str) {
        self.line(indent, &format!("- {}: {}", scalar(key), scalar(value)));
    }

    /// A scalar sequence as one item per line under `key`.
    fn string_list(&mut self, indent: usize, key: &str, values: &[&str]) {
        if values.is_empty() {
            self.inline_value(indent, key, "[]");
            return;
        }
        self.block_key(indent, key);
        for value in values {
            self.line(indent + 1, &format!("- {}", scalar(value)));
        }
    }

    /// A JSON-compatible value under `key`, retaining empty collections in
    /// their concise YAML spelling and expanding every non-empty collection.
    fn value(&mut self, indent: usize, key: &str, value: &Value) {
        match value {
            Value::String(value) => self.entry(indent, key, value),
            Value::Array(values) if values.is_empty() => {
                self.inline_value(indent, key, "[]");
            }
            Value::Object(values) if values.is_empty() => {
                self.inline_value(indent, key, "{}");
            }
            Value::Array(_) | Value::Object(_) => {
                self.block_key(indent, key);
                let rendered = serde_norway::to_string(value)
                    .expect("a JSON-compatible fixture value serializes as YAML");
                for line in rendered.lines() {
                    self.line(indent + 1, line);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {
                let rendered = serde_norway::to_string(value)
                    .expect("a JSON-compatible fixture value serializes as YAML");
                self.inline_value(indent, key, rendered.trim_end());
            }
        }
    }

    /// A localized text as a block mapping under `key`.
    fn text(&mut self, indent: usize, key: &str, text: &Text) {
        self.block_key(indent, key);
        for (language, value) in text {
            self.entry(indent + 1, language, value);
        }
    }

    /// A comment wrapped at about eighty columns.
    fn comment(&mut self, indent: usize, text: &str) {
        let width = 78usize.saturating_sub(indent * 2 + 2);
        let mut line = String::new();
        for word in text.split_whitespace() {
            if !line.is_empty() && line.len() + 1 + word.len() > width {
                self.line(indent, &format!("# {line}"));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            self.line(indent, &format!("# {line}"));
        }
    }

    /// Text already in YAML, appended as it is.
    fn raw(&mut self, text: &str) {
        self.out.push_str(text);
        if !text.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn finish(self) -> String {
        self.out
    }
}

/// Words YAML reads as a boolean or null rather than a string.
const RESERVED_WORDS: &[&str] = &[
    "true", "false", "null", "yes", "no", "on", "off", "y", "n", "~",
];

/// `value` as a YAML scalar: plain when every YAML reader agrees it is that
/// string, JSON-quoted otherwise. A plain scalar here starts with a letter,
/// carries only letters, digits, spaces, and `_ . / : -`, never a `:` before a
/// space or at the end, and is not a word YAML reads as something else.
pub(crate) fn scalar(value: &str) -> String {
    let plain = value
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, ' ' | '_' | '.' | '/' | ':' | '-')
        })
        && !value.ends_with(' ')
        && !value.ends_with(':')
        && !value.contains(": ")
        && !RESERVED_WORDS.contains(&value.to_ascii_lowercase().as_str());
    if plain {
        value.to_owned()
    } else {
        serde_json::to_string(value).expect("a string serializes")
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use std::path::PathBuf;

    use registry_breg::fixtures::validate_fixture_journeys;
    use registry_linkml::publicschema;

    use super::super::resolve::{resolve, Classification, ModelFacts, PlannedEntity};
    use super::*;
    use crate::{compile, ProfileArg};

    fn starter_plan(name: &str) -> (Plan, Selection) {
        let starter = publicschema::starters()
            .iter()
            .find(|starter| starter.name == name)
            .expect("the starter ships");
        let selection = Selection::parse(name, starter.contents.as_bytes()).expect("parses");
        let model = publicschema::model().expect("the snapshot reads");
        let plan = resolve(&selection, &model).expect("the starter resolves");
        (plan, selection)
    }

    /// The files written under a fresh directory, returned with the directory's
    /// canonical path: the compiler refuses a symbolic link on the way to a
    /// project, and a platform's temporary root may be one.
    fn write_project(files: &BTreeMap<String, Vec<u8>>) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let path = root.path().canonicalize().expect("a canonical path");
        for (relative, bytes) in files {
            let target = path.join(relative);
            std::fs::create_dir_all(target.parent().expect("a parent")).expect("directories");
            std::fs::write(target, bytes).expect("a file");
        }
        (root, path)
    }

    fn yaml(files: &BTreeMap<String, Vec<u8>>, path: &str) -> Value {
        serde_norway::from_slice(&files[path]).expect("valid YAML")
    }

    fn yaml_value(source: &str) -> Value {
        serde_norway::from_str(source).expect("valid YAML")
    }

    fn assert_block_collections(path: &str, bytes: &[u8]) {
        let text = std::str::from_utf8(bytes).expect("generated YAML is UTF-8");
        let mut chars = text.char_indices().peekable();
        let mut quote = None;
        let mut comment = false;
        while let Some((offset, character)) = chars.next() {
            if comment {
                if character == '\n' {
                    comment = false;
                }
                continue;
            }
            match quote {
                Some('\'') if character == '\'' => {
                    if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                        chars.next();
                    } else {
                        quote = None;
                    }
                }
                Some('"') if character == '\\' => {
                    chars.next();
                }
                Some('"') if character == '"' => quote = None,
                Some(_) => {}
                None if matches!(character, '\'' | '"') => quote = Some(character),
                None if character == '#' => comment = true,
                None if character == '{' => {
                    let empty = chars
                        .clone()
                        .find(|(_, next)| !next.is_whitespace())
                        .is_some_and(|(_, next)| next == '}');
                    assert!(
                        empty,
                        "{path} contains a flow mapping at byte {offset}:\n{text}"
                    );
                }
                None if character == '[' => {
                    let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
                    let line_end = text[offset..]
                        .find('\n')
                        .map_or(text.len(), |index| offset + index);
                    let line = &text[line_start..line_end];
                    let mut nested = false;
                    let mut inner_quote = None;
                    let mut closing = None;
                    for (inner_offset, next) in chars.clone() {
                        match inner_quote {
                            Some('\'') if next == '\'' => inner_quote = None,
                            Some('"') if next == '\\' => {}
                            Some('"') if next == '"' => inner_quote = None,
                            Some(_) => {}
                            None if matches!(next, '\'' | '"') => inner_quote = Some(next),
                            None if matches!(next, '{' | '[') => nested = true,
                            None if next == ']' => {
                                closing = Some(inner_offset);
                                break;
                            }
                            None => {}
                        }
                    }
                    assert!(
                        !nested
                            && closing.is_some_and(|closing| closing < line_end)
                            && line.chars().count() <= SCHEMA_LINE_WIDTH,
                        "{path} contains a nested, multiline, or long flow sequence at byte {offset}:\n{text}"
                    );
                }
                None => {}
            }
        }
    }

    #[test]
    fn generated_yaml_uses_block_collections() {
        let (plan, selection) = starter_plan("household");
        for (path, bytes) in render(&plan, &selection)
            .iter()
            .filter(|(path, _)| path.ends_with(".yaml"))
        {
            assert_block_collections(path, bytes);
        }
    }

    #[test]
    fn scalars_are_plain_only_when_yaml_reads_them_back_unchanged() {
        assert_eq!(scalar("given-name"), "given-name");
        assert_eq!(scalar("Head of unit"), "Head of unit");
        assert_eq!(
            scalar("https://publicschema.org/Sex"),
            "https://publicschema.org/Sex"
        );
        assert_eq!(scalar("0.3.0"), "\"0.3.0\"");
        assert_eq!(scalar("2024-01-01"), "\"2024-01-01\"");
        assert_eq!(scalar("yes"), "\"yes\"");
        assert_eq!(scalar("No"), "\"No\"");
        assert_eq!(scalar("a: b"), "\"a: b\"");
        assert_eq!(scalar("trailing:"), "\"trailing:\"");
        assert_eq!(scalar("Ménage"), "\"Ménage\"");
        assert_eq!(scalar("with, comma"), "\"with, comma\"");
        assert_eq!(scalar("#hash"), "\"#hash\"");
        assert_eq!(scalar(""), "\"\"");
        for value in [
            "given-name",
            "Head of unit",
            "0.3.0",
            "yes",
            "a: b",
            "Ménage",
            "with, comma",
            "https://publicschema.org/Sex",
            "[bracket]",
            "{brace}",
            "quote \" inside",
        ] {
            let document = format!(
                "key: {}\nflow: {{inner: {}}}\n",
                scalar(value),
                scalar(value)
            );
            let read: Value = serde_norway::from_str(&document).expect("parses");
            assert_eq!(read["key"], value, "{document}");
            assert_eq!(read["flow"]["inner"], value, "{document}");
        }
    }

    #[test]
    fn a_schema_prints_as_block_yaml_that_reads_back_with_code_lists_wrapped() {
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["values"],
            "properties": {
                "values": {
                    "type": "array",
                    "maxItems": 50,
                    "items": {"type": "string", "enum": (0..60).map(|n| format!("code-{n}")).collect::<Vec<_>>()}
                },
                "empty": {},
                "nested": {"type": "array", "items": [{"type": "string"}, {"type": "integer"}]}
            }
        });
        let lines = schema_lines(&schema);
        assert!(
            lines.iter().all(|line| line.len() <= SCHEMA_LINE_WIDTH + 2),
            "{lines:#?}"
        );
        assert!(lines.iter().any(|line| line.contains("- code-0")));
        assert!(lines.contains(&"  empty: {}".to_owned()), "{lines:#?}");
        let document = format!(
            "schema:\n{}",
            lines
                .iter()
                .map(|line| format!("  {line}\n"))
                .collect::<String>()
        );
        let read: Value = serde_norway::from_str(&document).expect("parses");
        assert_eq!(read["schema"], schema);
        assert_block_collections("schema.yaml", document.as_bytes());
    }

    #[test]
    fn authored_identifier_reads_back_in_create_data_and_both_expectations() {
        let selection = Selection::parse(
            "people",
            b"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: people
  title: People
recordTypes:
  - concept: Person
    identifierField: 'true'
",
        )
        .expect("the selection parses");
        let model = publicschema::model().expect("the snapshot reads");
        let plan = resolve(&selection, &model).expect("the selection resolves");
        let files = render(&plan, &selection);
        let (_root, path) = write_project(&files);
        let authoring = compile(&path, ProfileArg::Authoring, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        let bytes = &files[FIXTURE_JOURNEYS_PATH];
        validate_fixture_journeys(bytes, &authoring).unwrap_or_else(|error| panic!("{error}"));

        let document = registry_platform_yaml::Reader::new(FIXTURE_JOURNEYS_PATH)
            .scan(bytes)
            .expect("the shared reader accepts the fixture")
            .expect("a fixture document");
        for pointer in [
            "/journeys/0/steps/0/request/data",
            "/journeys/0/steps/0/expect/fields",
            "/journeys/0/steps/1/expect/fields",
        ] {
            assert_eq!(
                document.pointer(pointer).expect(pointer).to_json_value(),
                json!({"true": "person-1"}),
                "{pointer}"
            );
        }
    }

    #[test]
    fn a_long_record_name_uses_the_same_identifier_throughout_the_journey() {
        let (mut plan, _) = synthetic_plan(1);
        plan.entities[0].id = "a".repeat(63);
        let field = &plan.entities[0].identifier.id;
        let document: Value = serde_norway::from_str(&journeys(&plan)).unwrap();
        let steps = &document["journeys"][0]["steps"];
        let sent = &steps[0]["request"]["data"][field];
        assert!(sent.as_str().unwrap().len() <= 64);
        for index in [0, 1] {
            assert_eq!(sent, &steps[index]["expect"]["fields"][field]);
        }
    }

    #[test]
    fn fixture_values_quote_authored_keys_for_every_value_kind() {
        let examples = [
            json!("text"),
            json!(null),
            json!(true),
            json!(2),
            json!([]),
            json!({}),
            json!(["text"]),
            json!({"ordinary": false}),
        ];
        for value in examples {
            let mut yaml = Yaml::default();
            yaml.value(0, "null", &value);
            let source = yaml.finish();
            let parsed = registry_platform_yaml::Reader::new(FIXTURE_JOURNEYS_PATH)
                .scan(source.as_bytes())
                .expect("the shared reader accepts the fixture value")
                .expect("a fixture value");
            assert_eq!(parsed.to_json_value(), json!({"null": value}), "{source}");
        }
    }

    #[test]
    fn the_starter_project_compiles_in_both_profiles_and_its_journeys_validate() {
        let (plan, selection) = starter_plan("household");
        let files = render(&plan, &selection);
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            vec![
                "README.md",
                "dev-journeys.yaml",
                "dev.yaml",
                SELECTION_PATH,
                "registry.yaml",
                "runtime.example.yaml",
                "service.yaml",
                FIXTURE_JOURNEYS_PATH,
            ]
        );
        let (_root, path) = write_project(&files);
        let authoring = compile(&path, ProfileArg::Authoring, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        compile(&path, ProfileArg::Production, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        let findings = authoring
            .findings()
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            findings,
            [
                (
                    "breg.access.profile-higher-classification",
                    "recordTypes[id=group-membership].accessProfiles[id=operator].readableFields[field=person]",
                ),
                (
                    "breg.access.profile-higher-classification",
                    "recordTypes[id=person].accessProfiles[id=operator].readableFields[field=marital-status]",
                ),
            ]
        );
        assert!(sensitive_note(&plan)
            .expect("sensitive fields appear in the generated help")
            .contains("`person.marital-status`"));
        validate_fixture_journeys(&files[FIXTURE_JOURNEYS_PATH], &authoring)
            .unwrap_or_else(|error| panic!("{error}"));
    }

    /// A plan with `entity_count` unrelated, `internal` entities, each
    /// carrying only its generated identifier: enough to drive the steps the
    /// operator and reader replay, without resolving a selection against the
    /// model.
    fn synthetic_plan(entity_count: usize) -> (Plan, Selection) {
        let model = ModelFacts {
            display_name: "Test Model",
            version: "0.0.0".to_owned(),
            revision: "0000000000000000000000000000000000synth".to_owned(),
            attribution: Some(super::super::resolve::Attribution {
                repository: "https://example.invalid/model".to_owned(),
                license: "Apache-2.0".to_owned(),
                license_url: "https://example.invalid/license".to_owned(),
            }),
        };
        let entities: Vec<PlannedEntity> = (0..entity_count)
            .map(|index| {
                let id = format!("entity-{index}");
                PlannedEntity {
                    route: format!("entities-{index}"),
                    concept: format!("Entity{index}"),
                    concept_uri: format!("https://example.invalid/Entity{index}"),
                    title: Text::from([("en".to_owned(), format!("Entity {index}"))]),
                    description: Text::from([(
                        "en".to_owned(),
                        format!("Entity {index}, used only to size a journey."),
                    )]),
                    classification: Classification::Internal,
                    identifier: PlannedField {
                        id: format!("{id}-code"),
                        property: "identifier".to_owned(),
                        concept_uri: None,
                        title: Text::from([("en".to_owned(), "Identifier".to_owned())]),
                        description: Text::from([(
                            "en".to_owned(),
                            "The code that identifies a record.".to_owned(),
                        )]),
                        classification: Classification::Internal,
                        required: true,
                        kind: FieldKind::String {
                            min_length: 1,
                            max_length: 64,
                        },
                    },
                    fields: Vec::new(),
                    id,
                }
            })
            .collect();
        let plan = Plan {
            registry_id: "synthetic-registry".to_owned(),
            registry_title: "Synthetic Registry".to_owned(),
            model,
            entities,
            reporting: None,
            issued_permissions: false,
            vocabularies: Vec::new(),
            classification_ceiling: Classification::Internal,
            connectors: Vec::new(),
        };
        let selection = Selection {
            api_version: super::super::selection::API_VERSION.to_owned(),
            kind: super::super::selection::KIND.to_owned(),
            model: super::super::selection::ModelName::Publicschema,
            mode: None,
            model_version: None,
            model_revision: None,
            registry: super::super::selection::RegistrySelection {
                id: plan.registry_id.clone(),
                title: plan.registry_title.clone(),
            },
            entities: Vec::new(),
            vocabularies: Vec::new(),
            reporting: None,
        };
        (plan, selection)
    }

    #[test]
    fn fixture_ids_fold_underscores_and_stay_within_the_fixture_bound() {
        assert_eq!(
            fixture_id("create-", "person_record"),
            "create-person-record"
        );
        assert_eq!(capture_id("person_record"), "example-person-record");
        let long_name = "a".repeat(64);
        let over_long = fixture_id("read-", &format!("{long_name}-as-reader"));
        assert!(
            over_long.len() <= super::super::FIXTURE_ID_MAX_BYTES,
            "{over_long}"
        );
        assert!(over_long.starts_with("read-"), "{over_long}");
        // Two long names sharing a prefix must not collide once truncated.
        let other_long = format!("{}b", "a".repeat(63));
        let first = fixture_id("read-", &format!("{long_name}-as-reader"));
        let second = fixture_id("read-", &format!("{other_long}-as-reader"));
        assert_ne!(first, second);
        assert!(
            second.len() <= super::super::FIXTURE_ID_MAX_BYTES,
            "{second}"
        );
    }

    #[test]
    fn a_selection_large_enough_to_exceed_one_journeys_step_bound_is_split_across_several() {
        // 43 operator-only Record types produce 3 steps
        // each (create, get, list): 129, past the
        // fixture's 128-step-per-journey bound.
        let (plan, selection) = synthetic_plan(43);
        let files = render(&plan, &selection);
        let (_root, path) = write_project(&files);
        let authoring = compile(&path, ProfileArg::Authoring, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        let document = yaml(&files, FIXTURE_JOURNEYS_PATH);
        let journeys = document["journeys"].as_array().expect("journeys");
        assert!(journeys.len() > 1, "{journeys:#?}");
        let total_steps: usize = journeys
            .iter()
            .map(|journey| {
                let steps = journey["steps"].as_array().expect("steps").len();
                assert!(steps <= FIXTURE_MAX_STEPS_PER_JOURNEY, "{journey:#?}");
                steps
            })
            .sum();
        assert_eq!(total_steps, 43 * 3);
        validate_fixture_journeys(&files[FIXTURE_JOURNEYS_PATH], &authoring)
            .unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn an_entity_id_with_an_underscore_gets_a_fixture_safe_step_and_capture_id() {
        let starter = publicschema::starters()
            .iter()
            .find(|starter| starter.name == "household")
            .expect("the starter ships");
        let mut selection =
            Selection::parse("household", starter.contents.as_bytes()).expect("parses");
        let person = selection
            .entities
            .iter_mut()
            .find(|entity| entity.concept == "Person")
            .expect("person is selected");
        person.id = Some("person_record".to_owned());
        let model = publicschema::model().expect("the snapshot reads");
        let plan = resolve(&selection, &model).expect("resolves with the renamed id");
        let files = render(&plan, &selection);
        let (_root, path) = write_project(&files);
        let authoring = compile(&path, ProfileArg::Authoring, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        // `entity:` legitimately carries the real, underscored entity id;
        // only step and capture ids are held to the fixture's stricter
        // hyphen-only stable-id grammar.
        let document = yaml(&files, FIXTURE_JOURNEYS_PATH);
        let steps = document["journeys"][0]["steps"].as_array().expect("steps");
        for step in steps {
            let id = step["id"].as_str().expect("a step id");
            assert!(!id.contains('_'), "{id}");
            if let Some(capture) = step["capture"].as_str() {
                assert!(!capture.contains('_'), "{capture}");
            }
            if let Some(record_ref) = step["request"]["recordCapture"].as_str() {
                assert!(!record_ref.contains('_'), "{record_ref}");
            }
            if let Some(data) = step["request"]["data"].as_object() {
                for value in data.values() {
                    if let Some(record_ref) = value.get("recordCapture").and_then(Value::as_str) {
                        assert!(!record_ref.contains('_'), "{record_ref}");
                    }
                }
            }
        }
        validate_fixture_journeys(&files[FIXTURE_JOURNEYS_PATH], &authoring)
            .unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn a_public_records_fields_inherit_classification_until_model_sensitivity_raises_it() {
        let (mut plan, _) = synthetic_plan(1);
        plan.entities[0].classification = Classification::Public;
        plan.entities[0].identifier.classification = Classification::Public;
        plan.entities[0].fields.push(PlannedField {
            id: "name".to_owned(),
            property: "name".to_owned(),
            concept_uri: None,
            title: Text::from([("en".to_owned(), "Name".to_owned())]),
            description: Text::new(),
            classification: Classification::Public,
            required: false,
            kind: FieldKind::String {
                min_length: 1,
                max_length: 64,
            },
        });
        plan.entities[0].fields.push(PlannedField {
            id: "note".to_owned(),
            property: "note".to_owned(),
            concept_uri: None,
            title: Text::from([("en".to_owned(), "Note".to_owned())]),
            description: Text::new(),
            classification: Classification::Restricted,
            required: false,
            kind: FieldKind::String {
                min_length: 1,
                max_length: 64,
            },
        });
        plan.classification_ceiling = Classification::Restricted;

        let note = sensitive_note(&plan).expect("the sensitive field is explained");
        assert!(note.contains("`entity-0.note`"), "{note}");
        assert!(!note.contains("`entity-0.name`"), "{note}");
        assert!(!note.contains("`entity-0.entity-0-code`"), "{note}");

        // A wrapped `#` comment breaks a long sentence across lines, so
        // compare against the flattened text rather than the raw one.
        let flatten = |text: &str| -> String {
            text.lines()
                .map(|line| line.trim_start_matches('#').trim())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let registry_text = flatten(&registry(&plan));
        assert!(
            registry_text.contains("Test Model marks the field sensitive"),
            "{registry_text}"
        );
        let readme_text = flatten(&readme(&plan));
        assert!(
            readme_text.contains("Test Model marks the field sensitive"),
            "{readme_text}"
        );
    }

    #[test]
    fn the_registry_carries_the_plan() {
        let (plan, selection) = starter_plan("household");
        let files = render(&plan, &selection);
        let registry = yaml(&files, "registry.yaml");
        assert_eq!(registry["project"]["id"], "household-registry");
        assert_eq!(
            registry["package"],
            yaml_value("sourceRevision: household-registry-0.1.0")
        );
        assert_eq!(
            registry["manifestProjection"]["classificationCeiling"],
            "restricted"
        );
        let entities = registry["recordTypes"].as_object().expect("entities");
        assert_eq!(entities.len(), 3);
        let person = &entities["person"];
        assert!(person.get("id").is_none());
        assert_eq!(person["route"], "persons");
        let fields = person["fields"].as_array().expect("fields");
        assert_eq!(fields[0]["id"], "person-code");
        assert_eq!(fields[0]["required"], true);
        assert_eq!(fields[0]["minimumLength"], 1);
        let marital = fields
            .iter()
            .find(|field| field["id"] == "marital-status")
            .expect("marital-status");
        assert_eq!(marital["type"], "vocabulary-code");
        assert_eq!(marital["classification"], "restricted");
        let household = &entities["household"];
        let address = household["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["id"] == "address")
            .expect("address")
            .clone();
        assert_eq!(address["type"], "structured");
        assert_eq!(address["schema"]["additionalProperties"], false);
        assert_eq!(address["schema"]["properties"]["city"]["type"], "string");
        let membership = &entities["group-membership"];
        let person_ref = membership["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["id"] == "person")
            .expect("person")
            .clone();
        assert_eq!(person_ref["type"], "reference");
        assert_eq!(person_ref["target"], "person");
        let manifest_entities = registry["manifestProjection"]["entities"]
            .as_array()
            .expect("manifest entities");
        assert_eq!(
            manifest_entities[0]["conceptUri"],
            "https://publicschema.org/Person"
        );
        assert_eq!(manifest_entities[0]["title"]["fr"], "Personne");
        // A structured field, `household.address`, is not representable in
        // the manifest projection, so it carries no field or concept there,
        // while an ordinary scalar field of the same entity still does.
        let household_manifest_fields = manifest_entities[1]["fields"]
            .as_array()
            .expect("household manifest fields");
        assert!(!household_manifest_fields
            .iter()
            .any(|field| field["id"] == "address"));
        assert!(household_manifest_fields
            .iter()
            .any(|field| field["id"] == "name"));
        let manifest_vocabularies = registry["manifestProjection"]["vocabularies"]
            .as_array()
            .expect("manifest vocabularies");
        let sex = manifest_vocabularies
            .iter()
            .find(|vocabulary| vocabulary["id"] == "sex")
            .expect("sex");
        assert_eq!(sex["schemeIri"], "https://publicschema.org/Sex");
        let first_sex = &plan
            .vocabularies
            .iter()
            .find(|vocabulary| vocabulary.id == "sex")
            .expect("sex")
            .values[0];
        assert_eq!(sex["concepts"][0]["code"], first_sex.code);
        assert_eq!(
            sex["concepts"][0]["iri"],
            format!("https://publicschema.org/Sex/{}", first_sex.code)
        );
        let profiles = registry["accessProfiles"].as_object().expect("profiles");
        assert!(profiles.contains_key(OPERATOR_PROFILE));
        assert!(!profiles.contains_key(READER_PROFILE));
    }

    #[test]
    fn the_reporting_selection_refuses_contextually_sensitive_subjects() {
        let source = "apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: public-services
  title: Public services
recordTypes:
  - concept: ServiceApplication
    properties:
      - name: subject_uri
  - concept: AdministrativeDecision
    properties:
      - name: subject_uri
  - concept: ServiceCapacityObservation
    properties:
      - name: subject_uri
";
        let report_on = |record_type| {
            let authored = format!(
                "{source}reporting:\n  purpose: registry-reporting\n  records:\n    - recordType: {record_type}\n      readableFields: [subject-uri]\n"
            );
            Selection::parse("public-services", authored.as_bytes()).expect("the selection parses")
        };
        let model = publicschema::model().expect("the snapshot reads");
        for record_type in ["service-application", "administrative-decision"] {
            let refusal = resolve(&report_on(record_type), &model)
                .expect_err("a protected subject is refused even when named explicitly");
            assert_eq!(refusal.code, "init.selection.reporting");
            assert_eq!(refusal.path, "/reporting/records/0/readableFields/0");
        }
        let selection = report_on("service-capacity-observation");
        let plan = resolve(&selection, &model).expect("the selection resolves");
        let files = render(&plan, &selection);
        let (_root, path) = write_project(&files);
        compile(&path, ProfileArg::Authoring, "init").unwrap_or_else(|failure| {
            panic!("{}", serde_json::to_string_pretty(&failure).unwrap())
        });
        let registry = yaml(&files, "registry.yaml");
        let permissions = registry["accessProfiles"][READER_PROFILE]["permissions"]["records"]
            .as_array()
            .expect("reader permissions");
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0]["recordType"], "service-capacity-observation");
        assert_eq!(
            permissions[0]["readableFields"],
            yaml_value("[subject-uri]")
        );
        assert_eq!(permissions[0]["operations"], yaml_value("[get, list]"));
    }

    #[test]
    fn the_plan_and_journeys_open_with_their_schema_modeline() {
        let (plan, selection) = starter_plan("household");
        let files = render(&plan, &selection);
        for (path, schema) in [
            ("dev.yaml", "rstack/dev/dev.v1alpha1"),
            ("service.yaml", "rstack/service/service.v1alpha1"),
            ("tests/journeys.yaml", "breg/journeys/journeys.v1"),
        ] {
            let text = String::from_utf8(files[path].clone()).expect("UTF-8");
            let expected = format!(
                "# yaml-language-server: $schema=https://id.registrystack.org/schemas/{schema}.schema.json"
            );
            assert_eq!(text.lines().next(), Some(expected.as_str()), "{path}");
        }
    }

    #[test]
    fn the_development_plan_binds_the_profiles_the_journeys_use() {
        let (plan, selection) = starter_plan("household");
        let files = render(&plan, &selection);
        let development = yaml(&files, "dev.yaml");
        let people = development["people"].as_object().expect("people");
        assert_eq!(people.len(), 1);
        let operator = &people[OPERATOR_PROFILE];
        assert_eq!(operator["subject"], "household-registry-operator");
        assert_eq!(operator["roles"][0], OPERATOR_PROFILE);
        assert!(operator.get("grants").is_none());
        let service = yaml(&files, "service.yaml");
        assert!(development.get("products").is_none());
        assert_eq!(service["products"]["breg"]["projects"]["breg"]["path"], ".");
        assert_eq!(
            service["roles"][OPERATOR_PROFILE]["accessProfiles"]["breg"][0],
            OPERATOR_PROFILE
        );
        assert!(service["roles"].get(READER_PROFILE).is_none());
        let journeys = yaml(&files, FIXTURE_JOURNEYS_PATH);
        let steps = journeys["journeys"][0]["steps"].as_array().expect("steps");
        assert_eq!(steps[0]["id"], "create-person");
        assert_eq!(
            steps[0]["claims"]["principal"],
            "household-registry-operator"
        );
        assert_eq!(steps[0]["request"]["data"]["person-code"], "person-1");
        let first_sex = &plan
            .vocabularies
            .iter()
            .find(|vocabulary| vocabulary.id == "sex")
            .expect("sex")
            .values[0]
            .code;
        assert_eq!(&steps[0]["request"]["data"]["sex"], first_sex);
        let membership = steps
            .iter()
            .find(|step| step["id"] == "create-group-membership")
            .expect("membership create");
        assert_eq!(
            membership["request"]["data"]["person"]["recordCapture"],
            "example-person"
        );
        assert!(steps
            .iter()
            .all(|step| step["accessProfile"] == OPERATOR_PROFILE));
        let runtime = String::from_utf8(files["runtime.example.yaml"].clone()).expect("UTF-8");
        assert!(runtime.contains("instanceId: household-registry-1"));
        assert!(!runtime.contains(RUNTIME_EXAMPLE_PLACEHOLDER));
        let echoed = Selection::parse(SELECTION_PATH, &files[SELECTION_PATH]).expect("parses");
        assert_eq!(echoed, selection);
        let readme = String::from_utf8(files["README.md"].clone()).expect("UTF-8");
        assert!(readme.contains("## Attribution"));
        assert!(readme.contains(&plan.model.revision));
        let attribution = plan.model.attribution.as_ref().unwrap();
        assert!(readme.contains(&attribution.repository));
        assert!(readme.contains(&attribution.license_url));
        assert!(readme.contains("bregctl prepare-source"));
        assert!(readme.contains("declares no lookup or lookup grant"));
        assert!(
            !readme.contains("assigned by the registry") && !readme.contains("registry assigns"),
            "the identifier is supplied by the caller"
        );
        let registry = String::from_utf8(files["registry.yaml"].clone()).expect("UTF-8");
        let comments: String = registry
            .lines()
            .filter_map(|line| line.trim().strip_prefix("# "))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!comments.contains("registry assigns"));
        assert!(comments.contains("the caller supplies"), "{comments}");
    }

    /// The guidance names commands that exist: `bregctl prepare-source`
    /// for the lookup successor, then the export and import that add the
    /// source to an Evidence project.
    #[test]
    fn the_readme_adds_evidence_with_prepare_source_then_import() {
        let (plan, _) = starter_plan("household");
        let text = readme(&plan);
        assert!(
            text.contains("`bregctl prepare-source . --run-id RUN_ID`"),
            "{text}"
        );
        assert!(
            text.contains("`bregctl generate evidence-source`"),
            "{text}"
        );
        assert!(text.contains("`evidencectl source import`"), "{text}");
        assert!(!text.contains("source add"), "{text}");
    }

    #[test]
    fn the_readme_names_what_no_field_links_and_the_concepts_that_would() {
        let document = "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
             kind: BRegModelSelection\nmodel: publicschema\nregistry:\n  id: example\n  title: Example\n\
             recordTypes:\n  - concept: Household\n    properties:\n      - name: name\n\
             \x20 - concept: Person\n    properties:\n      - name: given_name\n\
             \x20 - concept: School\n    properties:\n      - name: name\n";
        let selection = Selection::parse("test", document.as_bytes()).expect("parses");
        let model = publicschema::model().expect("the snapshot reads");
        let plan = resolve(&selection, &model).expect("resolves");
        let text = readme(&plan);
        let section = text
            .split("## What is not linked")
            .nth(1)
            .expect("the section is written")
            .split("## How the project was derived")
            .next()
            .expect("the section ends");
        assert!(
            section.contains(
                "No field connects `household`, `person`, or `school` to another entity."
            ),
            "{section}"
        );
        assert!(
            section.contains("- `GroupMembership` links `household` through `group` and `person` through `person`."),
            "{section}"
        );
        assert!(
            section.contains("- `FunctioningProfile` links `person` through `respondent` and `household` or `person` through `subject`."),
            "{section}"
        );
        assert!(
            section.contains("Nothing in PublicSchema connects `school` to the others."),
            "{section}"
        );
        assert!(section.contains("`model/selection.yaml`"), "{section}");

        let (linked, _) = starter_plan("household");
        assert!(!readme(&linked).contains("## What is not linked"));

        let document = "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
             kind: BRegModelSelection\nmodel: publicschema\nregistry:\n  id: example\n  title: Example\n\
             recordTypes:\n  - concept: Household\n    properties:\n      - name: name\n\
             \x20 - concept: Person\n    properties:\n      - name: given_name\n\
             \x20 - concept: GroupMembership\n    properties:\n      - name: person\n      - name: group\n\
             \x20 - concept: School\n    properties:\n      - name: name\n";
        let selection = Selection::parse("test", document.as_bytes()).expect("parses");
        let plan = resolve(&selection, &model).expect("resolves");
        let text = readme(&plan);
        let section = text
            .split("## What is not linked")
            .nth(1)
            .expect("the section is written")
            .split("## How the project was derived")
            .next()
            .expect("the section ends");
        assert!(
            section.contains("No field connects `school` to another entity."),
            "{section}"
        );
        assert!(
            !section.contains("- `"),
            "a connector joining only linked entities is not named: {section}"
        );
        assert!(
            section.contains("Nothing in PublicSchema connects `school` to the others."),
            "{section}"
        );
    }

    #[test]
    fn creation_order_places_targets_before_their_references() {
        let (plan, _) = starter_plan("household");
        let order: Vec<&str> = plan
            .creation_order()
            .iter()
            .map(|entity| entity.id.as_str())
            .collect();
        assert_eq!(order, vec!["person", "household", "group-membership"]);
    }

    #[test]
    fn a_directory_of_files_is_written_where_the_paths_say() {
        let (plan, selection) = starter_plan("household");
        let (_root, path) = write_project(&render(&plan, &selection));
        assert!(path.join(SELECTION_PATH).is_file());
        assert!(path.join(FIXTURE_JOURNEYS_PATH).is_file());
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Derive every concrete class in one local model. File imports never use the
//! embedded snapshot's selections, conventions for grants, or attribution.

use std::path::Path;

use registry_breg::{
    compiler::compile_project, contract::parse_project_yaml, fixtures::validate_fixture_journeys,
    CompileProfile, Diagnostic,
};
use registry_linkml::{ClassDef, Model, Range};
use sha2::{Digest, Sha256};

use super::resolve::{self, field_id, kebab_case, ModelFacts, Plan};
use super::selection::{EntitySelection, PropertySelection, RegistrySelection};
use super::{json_schema, linkml};
use crate::diagnostic;

const MAX_MODEL_BYTES: u64 = 1024 * 1024;
type ModelReader = fn(&[u8]) -> Result<Model, String>;

pub(super) fn load(path: &Path) -> Result<Plan, Diagnostic> {
    let (format, read): (_, ModelReader) = match path.extension().and_then(|s| s.to_str()) {
        Some("yaml" | "yml" | "linkml") => ("LinkML", linkml::read),
        Some("json") => ("JSON Schema", json_schema::read),
        _ => return Err(invalid("Use publicschema, a LinkML file (.yaml, .yml or .linkml), or a JSON Schema file (.json).")),
    };
    let bytes =
        crate::read_bounded_source_file(path, "init.model.unreadable", "model", MAX_MODEL_BYTES)?;
    let model = read(&bytes).map_err(|reason| invalid(&format!("{format}: {reason}")))?;
    let digest = crate::hex_lower(&Sha256::digest(&bytes));
    let facts = ModelFacts {
        display_name: format,
        version: format!("sha256-{}", &digest[..12]),
        revision: digest,
        attribution: None,
    };
    let registry = RegistrySelection {
        id: kebab_case(&model.name),
        title: model.name.clone(),
    };
    let mut entities = Vec::new();
    let mut fields = 0;
    let mut list_codes = 0;
    for class in model.classes.values().filter(|class| !class.is_abstract) {
        let record = record_type(&model, class)?;
        fields += 1 + record.properties.len();
        // Each list carries a copy of its enum, including inherited slots.
        for property in &record.properties {
            let slot = &model.slots[&property.name];
            if let Range::Enum(name) = &slot.range {
                if slot.multivalued {
                    list_codes += model.enums[name].values.len();
                }
            }
        }
        if fields > 1024 || list_codes > 4096 {
            return Err(invalid("Limit the model to 1024 derived fields and 4096 enum codes across lists, including inherited fields."));
        }
        entities.push(record);
    }
    if entities.is_empty() {
        return Err(invalid(
            "Declare at least one concrete class to derive a Record type.",
        ));
    }
    let mut plan = resolve::derive(&model, facts, &registry, &entities, &[], None, false)?;
    for (record, selected) in plan.entities.iter_mut().zip(&entities) {
        // A generated code has no source concept, even when an unrelated
        // property happens to be named "identifier".
        record.identifier.concept_uri = None;
        if selected.identifier_field.is_some() {
            let slot = model
                .induced_slots(&record.concept)
                .map_err(|e| resolve::model_error("model", &e))?
                .into_iter()
                .find(|slot| slot.identifier)
                .expect("selected an identifier");
            record.identifier.property.clone_from(&slot.name);
            record.identifier.concept_uri = Some(slot.uri.clone());
            record.identifier.title = resolve::labels(slot);
        }
    }
    Ok(plan)
}

fn invalid(message: &str) -> Diagnostic {
    diagnostic("init.model.invalid", "model", message)
}

fn record_type(model: &Model, class: &ClassDef) -> Result<EntitySelection, Diagnostic> {
    let mut identifier_field = None;
    let mut properties = Vec::new();
    for slot in model
        .induced_slots(&class.name)
        .map_err(|e| resolve::model_error("model", &e))?
    {
        let id = field_id(&slot.name);
        if let Some(reason) = resolve::identifier_refusal(&id, "a field name") {
            return Err(invalid(&reason));
        }
        if slot.identifier {
            if identifier_field.is_some()
                || slot.multivalued
                || !matches!(&slot.range, Range::Type(name) if name == "string")
            {
                return Err(invalid(
                    "Use at most one single-valued string identifier per class.",
                ));
            }
            identifier_field = Some(id);
            continue;
        }
        if let Range::Class(name) = &slot.range {
            if slot.multivalued
                || !model
                    .concrete_descendants(name)
                    .is_ok_and(|classes| classes.len() == 1)
            {
                return Err(invalid("Use a single-valued reference to exactly one concrete Record type. Model a many-valued relationship as its own class."));
            }
        }
        properties.push(PropertySelection {
            name: slot.name.clone(),
            required: slot.required,
            target: None,
            representation: None,
        });
    }
    Ok(EntitySelection {
        concept: class.name.clone(),
        id: None,
        route: None,
        identifier_field,
        classification: Some("restricted".into()),
        properties,
    })
}

/// Catch compiler limits and unrepresentable examples before creating a directory.
pub(super) fn validate(registry: &[u8], journeys: &[u8]) -> Result<(), Diagnostic> {
    let project = parse_project_yaml(registry).map_err(crate::first_diagnostic)?;
    let compiled = compile_project(&project, &[], CompileProfile::Authoring)
        .map_err(crate::first_diagnostic)?;
    validate_fixture_journeys(journeys, &compiled).map_err(|_| invalid("The generated examples cannot be replayed. Reduce the number of fields or simplify their types."))?;
    Ok(())
}

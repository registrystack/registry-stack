// SPDX-License-Identifier: Apache-2.0
//! Local associations and schema help come from the same checked-in owner artifacts.
//! No request URI, project modeline or schema reference is a fetch instruction.

use crate::yaml::YamlValue;
use serde_json::{json, Value};
use tower_lsp_server::ls_types::Position;

use super::{Failure, Request, Response, Snapshot, BUILD, PROTOCOL};

struct Association {
    product: &'static str,
    file: &'static str,
    json: &'static str,
}

macro_rules! association {
    ($product:literal, $file:literal, $artifact:literal) => {
        Association {
            product: $product,
            file: $file,
            json: include_str!(concat!("../../../../", $artifact)),
        }
    };
}

const INVENTORY: &[Association] = &[
    association!(
        "service",
        "service.yaml",
        "products/platform/generated/dev/service.v1alpha1.schema.json"
    ),
    association!(
        "breg",
        "registry.yaml",
        "products/breg/generated/authoring/registry-project.schema.json"
    ),
    association!(
        "breg",
        "module.yaml",
        "products/breg/generated/authoring/registry-module.schema.json"
    ),
    association!(
        "casework",
        "casework.yaml",
        "products/casework/generated/project/project.schema.json"
    ),
    association!(
        "booking",
        "booking.yaml",
        "products/booking/generated/project/project.schema.json"
    ),
    association!(
        "notifications",
        "notifications.yaml",
        "products/notifications/generated/authoring/project.schema.json"
    ),
    association!(
        "evidence",
        "evidence.yaml",
        "crates/registry-evidencectl/schemas/authoring/project.schema.json"
    ),
    association!(
        "document-generation",
        "document-generation.yaml",
        "products/document-generation/schemas/project.schema.json"
    ),
    association!(
        "discovery",
        "origins.yaml",
        "products/discovery/schemas/origins.schema.json"
    ),
    association!(
        "manifest",
        "metadata.yaml",
        "products/manifest/schemas/metadata.schema.json"
    ),
    association!(
        "flow",
        "flow.yaml",
        "products/flow/generated/authoring/project.schema.json"
    ),
    association!(
        "flow",
        "flow.yaml",
        "products/flow/generated/authoring/project.v1alpha2.schema.json"
    ),
];

impl Association {
    fn schema(&self) -> Result<Value, Failure> {
        serde_json::from_str(self.json).map_err(|_invalid_embedded_schema| Failure::Unavailable)
    }

    fn metadata(&self, schema: &Value) -> Value {
        json!({"product": self.product, "file":self.file,
               "uri":schema["$id"], "format":schema["properties"]["apiVersion"]["const"]})
    }

    fn matches(&self, path: &str) -> bool {
        path.rsplit('/').next() == Some(self.file)
    }
}

pub(super) fn product(path: &str) -> Option<&'static str> {
    INVENTORY
        .iter()
        .find(|entry| entry.matches(path))
        .map(|entry| entry.product)
}

pub(super) fn inventory(bundle: bool) -> Result<Value, Failure> {
    let mut metadata = vec![];
    let mut schemas = serde_json::Map::new();
    for entry in INVENTORY {
        let schema = entry.schema()?;
        let uri = schema["$id"].as_str().ok_or(Failure::Unavailable)?;
        metadata.push(entry.metadata(&schema));
        if bundle {
            schemas.insert(uri.to_owned(), schema);
        }
    }
    if bundle {
        return Ok(json!({"protocol":PROTOCOL,"build":BUILD,"schemas":schemas}));
    }
    let formats: Vec<_> = metadata.iter().map(|item| &item["format"]).collect();
    Ok(json!({
        "protocol":PROTOCOL,"build":BUILD,
        "operations":super::OPERATIONS,"formats":formats,"schemas":metadata,
        "languages":["yaml","json","rhai","bpmn","dmn"],"capabilities":super::capabilities(),
        "positionEncoding":"utf-16","modes":["disk","snapshot"],"hostActions":["prepare","review"],
        "limits":{"files":super::MAX_FILES,"fileBytes":super::MAX_FILE_BYTES,
            "sourceBytes":super::MAX_BYTES,"results":super::MAX_RESULTS}
    }))
}

pub(super) fn query(
    request: &Request,
    snapshot: &Snapshot,
    answer: &mut Response,
) -> Result<(), Failure> {
    let cursor = request.position.as_ref().ok_or(Failure::Invalid)?;
    if cursor.file != snapshot.selection && product(&snapshot.selection) != Some("service") {
        return Err(Failure::Unavailable);
    }
    let text = snapshot.source(&cursor.file)?.text()?;
    let parsed =
        crate::yaml::parse_yaml(&text).map_err(|_may_quote_source| Failure::Unavailable)?;
    let format = parsed
        .value
        .get_scalar("apiVersion")
        .map(|s| s.value.as_str());
    let mut candidates = INVENTORY.iter().filter(|entry| entry.matches(&cursor.file));
    let multiple = candidates.clone().count() > 1;
    for entry in &mut candidates {
        let schema = entry.schema()?;
        let mut fact = entry.metadata(&schema);
        match format {
            Some(version) if fact["format"] != version => continue,
            None if multiple => return Err(Failure::Unavailable),
            _ => {}
        }
        fact["kind"] = json!("schema");
        fact["provider"] = json!("bundled");
        let point = Position::new(cursor.line, cursor.character);
        if let Some((name, property)) = property_at(&parsed.value, &schema, &schema, point) {
            fact["property"] = json!(name);
            fact["schema"] = property;
        }
        answer.facts.push(fact);
        answer.coverage.relationships.push("schema".into());
        return Ok(());
    }
    Err(Failure::Unavailable)
}

// Match a key or scalar along a supported schema path. A dynamic mapping key is
// never a property name to disclose. Only the trusted schema contributes prose.
fn property_at(
    node: &YamlValue,
    root: &Value,
    schema: &Value,
    point: Position,
) -> Option<(String, Value)> {
    let schema = resolve(root, schema)?;
    match node {
        YamlValue::Mapping(pairs) => {
            for pair in pairs {
                let property = schema
                    .get("properties")
                    .and_then(|values| values.get(&pair.key.value));
                let Some(child) = property
                    .or_else(|| schema.get("additionalProperties").filter(|p| p.is_object()))
                else {
                    continue;
                };
                let covers =
                    |r: tower_lsp_server::ls_types::Range| r.start <= point && point < r.end;
                if property.is_some()
                    && (covers(pair.key.range)
                        || pair
                            .value
                            .as_scalar()
                            .is_some_and(|scalar| covers(scalar.range)))
                {
                    let resolved = resolve(root, child)?;
                    let mut summary = serde_json::Map::new();
                    for key in [
                        "title",
                        "description",
                        "examples",
                        "type",
                        "enum",
                        "const",
                        "format",
                        "minimum",
                        "maximum",
                        "minLength",
                        "maxLength",
                        "minItems",
                        "maxItems",
                        "pattern",
                        "uniqueItems",
                    ] {
                        if let Some(value) = child.get(key).or_else(|| resolved.get(key)) {
                            summary.insert(key.to_owned(), value.clone());
                        }
                    }
                    return Some((pair.key.value.clone(), Value::Object(summary)));
                }
                if let Some(result) = property_at(&pair.value, root, child, point) {
                    return Some(result);
                }
            }
            None
        }
        YamlValue::Sequence(items) => {
            let item_schema = schema.get("items")?;
            items
                .iter()
                .find_map(|item| property_at(item, root, item_schema, point))
        }
        _ => None,
    }
}

fn resolve<'a>(root: &'a Value, mut current: &'a Value) -> Option<&'a Value> {
    for _ in 0..8 {
        let Some(reference) = current.get("$ref") else {
            return Some(current);
        };
        let pointer = reference.as_str()?.strip_prefix('#')?;
        current = root.pointer(pointer)?;
    }
    None
}

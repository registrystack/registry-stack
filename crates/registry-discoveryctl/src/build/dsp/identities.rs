// SPDX-License-Identifier: Apache-2.0
//! Correlate DSP wire objects with the subjects assigned by the pinned JSON-LD
//! processor. The same spelling can denote different IRIs in different scopes.

use super::{
    load_pinned_dsp_context, sha256_digest, valid_identifier, valid_uri_identifier, BuildError,
    JsonLdParser, NamedOrBlankNode, Term, Value, MAX_DSP_QUADS,
};

#[derive(Clone, Copy)]
pub(super) enum Resource {
    Catalog,
    Dataset,
    Distribution,
    Leaf,
}

// The JSON-LD reader emits RDF without source positions. In a second, bounded
// pass, label the resources consumed by Discovery with their source positions.
// The original graph remains authoritative for metadata and offer checks.
pub(super) fn expand_ids(
    value: &Value,
    kind: Resource,
    body: &[u8],
    base: &str,
) -> Result<Value, BuildError> {
    // A document-specific predicate keeps source labels separate from wire claims.
    let predicate = format!("urn:{}", sha256_digest(body));
    let mut tagged = value.clone();
    let mut pointers = Vec::new();
    tag(&mut tagged, kind, "", &predicate, &mut pointers)?;
    let bytes = serde_json::to_vec(&tagged).map_err(|_| BuildError::Description)?;
    drop(tagged);
    let parser = JsonLdParser::new()
        .with_base_iri(base)
        .map_err(|_| BuildError::Description)?
        .for_slice(&bytes)
        .with_load_document_callback(load_pinned_dsp_context);
    let mut subjects = vec![None; pointers.len()];
    for (index, quad) in parser.enumerate() {
        if index >= MAX_DSP_QUADS + pointers.len() {
            return Err(BuildError::Description);
        }
        let quad = quad.map_err(|_| BuildError::Description)?;
        if quad.predicate.as_str() != predicate {
            continue;
        }
        let (NamedOrBlankNode::NamedNode(subject), Term::Literal(slot)) =
            (quad.subject, quad.object)
        else {
            return Err(BuildError::Description);
        };
        let position = slot
            .value()
            .parse::<usize>()
            .map_err(|_| BuildError::Description)?;
        let entry = subjects.get_mut(position).ok_or(BuildError::Description)?;
        if !valid_uri_identifier(subject.as_str()) || entry.replace(subject.into_string()).is_some()
        {
            return Err(BuildError::Description);
        }
    }
    let mut expanded = value.clone();
    for (pointer, subject) in pointers.into_iter().zip(subjects) {
        let target = expanded
            .pointer_mut(&pointer)
            .ok_or(BuildError::Description)?;
        let iri = Value::String(subject.ok_or(BuildError::Description)?);
        if target.is_string() {
            // A scalar accessService is a reference, not a DSP retrieval key.
            *target = iri;
        } else {
            target["@id"] = iri;
        }
    }
    Ok(expanded)
}

fn tag(
    node: &mut Value,
    kind: Resource,
    pointer: &str,
    predicate: &str,
    pointers: &mut Vec<String>,
) -> Result<(), BuildError> {
    // DSP admits both an inline DataService and a plain string reference.
    // Give the latter explicit @id semantics at its original position.
    if node.is_string() {
        *node = serde_json::json!({"@id": node.take()});
    }
    if matches!(kind, Resource::Dataset | Resource::Leaf) {
        if !node["@id"].as_str().is_some_and(valid_identifier) || pointers.len() >= MAX_DSP_QUADS {
            return Err(BuildError::Description);
        }
        node[predicate] = Value::String(pointers.len().to_string());
        pointers.push(pointer.to_owned());
    }
    let children: &[(&str, Resource)] = match kind {
        Resource::Catalog => &[("service", Resource::Leaf), ("dataset", Resource::Dataset)],
        Resource::Dataset => &[
            ("hasPolicy", Resource::Leaf),
            ("distribution", Resource::Distribution),
        ],
        Resource::Distribution => {
            let child = node
                .get_mut("accessService")
                .ok_or(BuildError::Description)?;
            tag(
                child,
                Resource::Leaf,
                &format!("{pointer}/accessService"),
                predicate,
                pointers,
            )?;
            &[("hasPolicy", Resource::Leaf)]
        }
        Resource::Leaf => &[],
    };
    // Keep only the fields needed to resolve identities. Re-serializing
    // multilingual descriptions can reorder language annotations relative
    // to a compact "value" alias and change how the JSON-LD reader reads it.
    node.as_object_mut()
        .ok_or(BuildError::Description)?
        .retain(|key, _| {
            matches!(key.as_str(), "@context" | "@type" | "@id")
                || key == predicate
                || (matches!(kind, Resource::Distribution) && key == "accessService")
                || children.iter().any(|(name, _)| key == name)
        });
    for &(key, child_kind) in children {
        if let Some(items) = node.get_mut(key).and_then(Value::as_array_mut) {
            for (index, child) in items.iter_mut().enumerate() {
                tag(
                    child,
                    child_kind,
                    &format!("{pointer}/{key}/{index}"),
                    predicate,
                    pointers,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn expanded_id(node: &Value) -> Result<&str, BuildError> {
    node.get("@id")
        .and_then(Value::as_str)
        .filter(|iri| valid_uri_identifier(iri))
        .ok_or(BuildError::Description)
}

#[test]
fn expanded_subject_keeps_multilingual_wire_descriptions() {
    // TRUE Connector returns the value alias before the language tag.
    let bytes = br#"{
        "@context":["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type":"Catalog","@id":"urn:catalog",
        "service":[{"@type":"DataService","@id":"dspace:provider",
                    "description":[{"value":"Lookup","@language":"en"}]}]
    }"#;
    let base = "https://connector.example/catalog/request";
    super::expand_dsp_jsonld(bytes, base).unwrap();
    let wire = serde_json::from_slice(bytes).unwrap();
    let expanded = expand_ids(&wire, Resource::Catalog, bytes, base).unwrap();
    assert_eq!(
        expanded["service"][0]["@id"],
        "https://w3id.org/dspace/2025/1/provider"
    );
    assert_eq!(
        expanded["service"][0]["description"],
        wire["service"][0]["description"]
    );
}

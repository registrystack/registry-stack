// SPDX-License-Identifier: Apache-2.0
//! Acyclic schema publication for a compiled Proposal review projection.
use crate::contract::{FieldTypeSource, ProposalContextValueSource};
use crate::diagnostics::Diagnostic;
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledEntity, CompiledProposalReview,
    CompiledRegistry,
};
use registry_platform_canonical_json::canonicalize_json;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct CompiledReviewContextSchema {
    pub id: String,
    pub revision: String,
    pub digest: String,
    pub schema: Value,
    /// Exact canonical UTF-8 bytes covered by `digest`.
    pub bytes: Vec<u8>,
}

pub fn compile_schema(
    registry: &CompiledRegistry,
    action: &CompiledAction,
) -> Result<Option<CompiledReviewContextSchema>, Diagnostic> {
    compile_schema_from_parts(registry.registry_id(), registry.entities(), action)
}

pub fn compile_schema_from_parts(
    registry_id: &str,
    entities: &BTreeMap<String, CompiledEntity>,
    action: &CompiledAction,
) -> Result<Option<CompiledReviewContextSchema>, Diagnostic> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Ok(None);
    };
    let Some(context) = &proposal.review_context else {
        return Ok(None);
    };
    let invalid = || {
        Diagnostic::error(
            "breg.proposal.context-schema-invalid",
            format!("actions[id={}].execution.proposal.reviewContext", action.id),
            "review-context fields must retain their compiled input, document, Record or frozen-change binding",
        )
    };
    let mut properties = Map::new();
    let mut classifications = Map::new();
    let mut bindings = Map::new();
    for (name, projection) in &context.fields {
        let (schema, classification, binding) = match projection {
            ProposalContextValueSource::AdditionalForm { form } => {
                let declared = proposal.additional_forms.get(form).ok_or_else(&invalid)?;
                let contract =
                    crate::artifacts::additional_form_contract(&action.id, form, &declared.inputs);
                let classification = declared
                    .inputs
                    .iter()
                    .map(|input| input.classification)
                    .max()
                    .ok_or_else(&invalid)?;
                (
                    json!({"type":"array","maxItems":32,"items":{
                        "type":"object","additionalProperties":false,
                        "required":["id","addedAt","input"],
                        "properties":{"id":{"type":"string","format":"uuid"},"addedAt":{"type":"string","format":"date-time"},
                                      "input":contract["schema"]}
                    }}),
                    classification,
                    json!({"kind":"additional-form","form":form,"contractDigest":contract["digest"]}),
                )
            }
            ProposalContextValueSource::Additions { slot } => {
                let declared = proposal
                    .additions
                    .as_ref()
                    .filter(|declared| &declared.id == slot)
                    .ok_or_else(&invalid)?;
                let mut item = document_schema(slot, true, false);
                item["properties"]["download"]["properties"]["path"]["pattern"] = json!(
                    r"^/v1/proposals/[0-9a-f-]{36}/additions/[0-9a-f-]{36}\?submissionVersion=[1-9][0-9]{0,9}&reviewContextField=[a-z][a-zA-Z0-9]{0,63}&effectDigest=sha256%3A[0-9a-f]{64}&contextSchemaDigest=sha256%3A[0-9a-f]{64}$"
                );
                (
                    json!({"type":"array","maxItems":declared.maximum_count,"items":item}),
                    declared.classification,
                    json!({"kind":"live-additions","slot":slot,"classification":declared.classification,
                        "contentTypes":declared.content_types,"maximumBytes":declared.maximum_bytes,
                        "maximumCount":declared.maximum_count,"transport":"breg-review-context-document/v1"}),
                )
            }
            ProposalContextValueSource::Document { slot } => {
                let declared = proposal.attachments.get(slot).ok_or_else(&invalid)?;
                (
                    document_schema(slot, declared.required, !declared.document_types.is_empty()),
                    declared.classification,
                    json!({"kind":"frozen-document","slot":slot,"required":declared.required,
                        "classification":declared.classification,"contentTypes":declared.content_types,
                        "maximumBytes":declared.maximum_bytes,"transport":"breg-review-context-document/v1"}),
                )
            }
            ProposalContextValueSource::Input { input } => {
                let input = action
                    .inputs
                    .iter()
                    .find(|field| &field.id == input)
                    .ok_or_else(&invalid)?;
                (
                    crate::artifacts::field_value_schema(&input.field_type, !input.required),
                    input.classification,
                    json!({"kind":"input","input":input.id,"fieldType":input.field_type,"required":input.required}),
                )
            }
            ProposalContextValueSource::Record { input, field } => {
                let input = action
                    .inputs
                    .iter()
                    .find(|field| &field.id == input)
                    .ok_or_else(&invalid)?;
                let FieldTypeSource::Reference { target, .. } = &input.field_type else {
                    return Err(invalid());
                };
                let declared = entities
                    .get(target)
                    .and_then(|record| record.fields.get(field))
                    .filter(|field| field.encryption.is_none())
                    .ok_or_else(&invalid)?;
                (
                    crate::artifacts::field_value_schema(
                        &declared.field_type,
                        !(input.required && declared.required),
                    ),
                    declared.classification.max(input.classification),
                    json!({"kind":"current-record","input":input.id,"recordType":target,"field":field,"fieldType":declared.field_type,"required":input.required && declared.required}),
                )
            }
            ProposalContextValueSource::Changes {
                record_type,
                fields,
            } => {
                let record = entities.get(record_type).ok_or_else(&invalid)?;
                let mut selected = Map::new();
                let mut meanings = Map::new();
                let mut classification = None;
                for field in fields {
                    let declared = record
                        .fields
                        .get(field)
                        .filter(|field| field.encryption.is_none())
                        .ok_or_else(&invalid)?;
                    selected.insert(
                        field.clone(),
                        crate::artifacts::field_value_schema(
                            &declared.field_type,
                            !declared.required,
                        ),
                    );
                    meanings.insert(field.clone(), json!({"fieldType":declared.field_type,"required":declared.required,"classification":declared.classification}));
                    classification = Some(classification.map_or(
                        declared.classification,
                        |prior: crate::contract::Classification| prior.max(declared.classification),
                    ));
                }
                let snapshot = json!({"type":"object","additionalProperties":false,"properties":selected,"required":fields});
                (
                    json!({"type":"array","maxItems":crate::proposal_workflow::MAX_PROPOSAL_TARGETS,
                        "items":{"type":"object","additionalProperties":false,
                            "required":["recordId","operation","before","after"],"properties":{
                                "recordId":{"type":"string","format":"uuid"},
                                "operation":{"type":"string","enum":["create","patch"]},
                                "before":{"anyOf":[snapshot.clone(),{"type":"null"}]},"after":snapshot}}}),
                    classification.ok_or_else(&invalid)?,
                    json!({"kind":"frozen-changes","recordType":record_type,"fields":meanings}),
                )
            }
        };
        properties.insert(name.clone(), schema);
        classifications.insert(name.clone(), json!(classification));
        bindings.insert(name.clone(), binding);
    }
    let id = format!(
        "urn:registry:breg:review-context:{}:{}:{}",
        registry_id, action.id, context.id
    );
    let source_namespace = match &proposal.review {
        CompiledProposalReview::Required { source, .. } => source.as_str(),
        CompiledProposalReview::None => registry_id,
    };
    // Resolve source and reference targets into the meaning revision. A UUID
    // field's JSON shape alone does not say which Record type it identifies.
    // Policy pins and the Action revision depend on this interface downstream;
    // neither participates in this schema's own revision or file digest.
    let mut schema = json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema", "$id":id,
        "type":"object", "additionalProperties":false,
        "properties":properties, "required":context.fields.keys().collect::<Vec<_>>(),
        "x-registry-review-context":{"registryId":registry_id,"sourceNamespace":source_namespace,"actionId":action.id,"contextId":context.id,"projection":context.fields,"bindings":bindings,"classifications":classifications},
    });
    let revision = digest(&canonicalize_json(&schema).map_err(|_| invalid())?);
    schema["x-registry-definition-revision"] = json!(revision);
    let bytes = canonicalize_json(&schema).map_err(|_| invalid())?;
    Ok(Some(CompiledReviewContextSchema {
        id,
        revision,
        digest: digest(&bytes),
        schema,
        bytes,
    }))
}

fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        crate::immediate_actions::hex_lower(&Sha256::digest(bytes))
    )
}

fn document_schema(slot: &str, required: bool, typed: bool) -> Value {
    let mut value = json!({"type":"object","additionalProperties":false,
    "required":["type","slotId","sha256","contentType","byteSize","download"],
    "properties":{
        "type":{"const":"document"},"slotId":{"const":slot},
        "sha256":{"type":"string","pattern":"^[a-f0-9]{64}$","minLength":64,"maxLength":64},
        "contentType":{"type":"string","minLength":3,"maxLength":255,"pattern":"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$"},
        "byteSize":{"type":"integer","minimum":1,"maximum":crate::contract::MAX_ATTACHMENT_BYTES},
        "download":{"type":"object","additionalProperties":false,
            "required":["method","operation","accessProfile","path"],"properties":{
                "method":{"const":"GET"},"operation":{"const":"get-review-context"},
                "accessProfile":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                "path":{"type":"string","minLength":1,"maxLength":2048,
                    "pattern":"^/v1/proposals/[0-9a-f-]{36}/attachments/[a-z][a-z0-9_-]{0,63}\\?submissionVersion=[1-9][0-9]{0,9}&reviewContextField=[a-z][a-zA-Z0-9]{0,63}&effectDigest=sha256%3A[0-9a-f]{64}&contextSchemaDigest=sha256%3A[0-9a-f]{64}$"}
            }}
    }});
    // Only a slot that declares types gains the member, so every other review
    // context keeps the schema its open reviews were accepted under. The
    // declared types are not listed: a new one must not change this schema.
    if typed {
        value["properties"]["documentType"] = json!({"type":"string","minLength":1,"maxLength":64,
            "pattern":"^[a-z][a-z0-9_-]{0,63}$",
            "description":"The document the applicant stated this file is. The reviewer confirms it."});
    }
    if required {
        value
    } else {
        json!({"anyOf":[value,{"type":"null"}]})
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Pure authoring checks for bounded binary attachment slots.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    ActionInputSource, AttachmentSlotSource, RecordAttachmentSlotSource, MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENT_CONTENT_TYPES, MAX_ATTACHMENT_DOCUMENT_TYPES, MAX_ATTACHMENT_SLOTS,
};
use crate::diagnostics::Diagnostic;
use crate::logical_names::reserved_logical_name;
use crate::model::{CompiledAttachmentSlot, CompiledRecordAttachmentSlot};

/// The members every slot declaration shares, whoever owns the slot.
struct SlotShape<'a> {
    id: &'a String,
    maximum_bytes: u32,
    content_types: &'a [String],
}

pub(crate) fn validate_slots(
    slots: &[AttachmentSlotSource],
    field_names: &BTreeSet<String>,
    base: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let shapes = slots
        .iter()
        .map(|slot| SlotShape {
            id: &slot.id,
            maximum_bytes: slot.maximum_bytes,
            content_types: &slot.content_types,
        })
        .collect::<Vec<_>>();
    validate_shapes(&shapes, "a Proposal", field_names, base, errors);
}

pub(crate) fn validate_additions(
    slot: &crate::contract::AdditionSlotSource,
    attachments: &[AttachmentSlotSource],
    field_names: &BTreeSet<String>,
    base: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let mut names = field_names.clone();
    names.extend(attachments.iter().map(|attachment| attachment.id.clone()));
    let mut diagnostics = Vec::new();
    validate_slots(
        &[AttachmentSlotSource {
            id: slot.id.clone(),
            label: None,
            description: None,
            required: false,
            required_when: None,
            allowed_when: None,
            document_types: None,
            maximum_bytes: slot.maximum_bytes,
            content_types: slot.content_types.clone(),
            classification: slot.classification,
        }],
        &names,
        base,
        &mut diagnostics,
    );
    for mut diagnostic in diagnostics {
        diagnostic.code = diagnostic
            .code
            .replace("breg.attachment.", "breg.addition.");
        diagnostic.path = diagnostic.path.replace(&format!("{base}[0]"), base);
        diagnostic.message = diagnostic.message.replace("attachment", "addition");
        errors.push(diagnostic);
    }
    if !(1..=32).contains(&slot.maximum_count) {
        errors.push(Diagnostic::error(
            "breg.addition.maximum-count-bounds-invalid",
            format!("{base}.maximumCount"),
            "addition maximumCount must be between 1 and 32",
        ));
    }
}

/// Validates the document types of a Proposal's slots, and the conditions that
/// decide when each slot needs or accepts a file. A condition reads the
/// Action's inputs and the Proposal's other slots.
pub(crate) fn validate_slot_rules(
    slots: &[AttachmentSlotSource],
    inputs: &[ActionInputSource],
    base: &str,
    errors: &mut Vec<Diagnostic>,
) {
    for slot in slots {
        let path = format!("{base}[id={}]", slot.id);
        let Some(types) = &slot.document_types else {
            continue;
        };
        if !(1..=MAX_ATTACHMENT_DOCUMENT_TYPES).contains(&types.len()) {
            errors.push(Diagnostic::error(
                "breg.attachment.document-types-bounds-invalid",
                format!("{path}.documentTypes"),
                "documentTypes holds between one and sixteen document types; remove it from a slot that accepts any document",
            ));
        }
        let mut ids = BTreeSet::new();
        for document_type in types {
            if !ids.insert(&document_type.id) {
                errors.push(Diagnostic::error(
                    "breg.attachment.document-type-duplicate",
                    format!("{path}.documentTypes[id={}]", document_type.id),
                    "document type ids must be unique within a slot",
                ));
            }
        }
    }
    let catalog = crate::predicate::site::catalog_for_slots(slots, inputs);
    let mut rules = Vec::new();
    for slot in slots {
        for (kind, expr) in [
            ("requiredWhen", slot.required_when.as_ref()),
            ("allowedWhen", slot.allowed_when.as_ref()),
        ] {
            let Some(expr) = expr else {
                continue;
            };
            let rule_path = format!("{base}[id={}].{kind}", slot.id);
            if slot.required {
                errors.push(Diagnostic::error(
                    "breg.field-rule.required-conflict",
                    &rule_path,
                    &format!(
                        "attachment slot `{}` declares `required: true` and cannot also declare `{kind}`: remove `required: true` or `{kind}`",
                        slot.id
                    ),
                ));
            }
            crate::predicate::site::check_proposal_slot_rule(expr, &catalog, &rule_path, errors);
            rules.push((slot.id.as_str(), kind, expr));
        }
    }
    let ids = slots.iter().map(|slot| slot.id.as_str()).collect();
    crate::predicate::site::check_field_rule_cycles(
        rules,
        &ids,
        |owner, kind| format!("{base}[id={owner}].{kind}"),
        |owner| format!("{base}[id={owner}]"),
        "attachment slot",
        errors,
    );
}

/// Validates a record type's slots. Each must also declare `writeOnce: true`,
/// the only mode a record slot has.
pub(crate) fn validate_record_slots(
    slots: &[RecordAttachmentSlotSource],
    field_names: &BTreeSet<String>,
    base: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let shapes = slots
        .iter()
        .map(|slot| SlotShape {
            id: &slot.id,
            maximum_bytes: slot.maximum_bytes,
            content_types: &slot.content_types,
        })
        .collect::<Vec<_>>();
    validate_shapes(&shapes, "a record type", field_names, base, errors);
    for (index, slot) in slots.iter().enumerate() {
        if !slot.write_once {
            errors.push(Diagnostic::error(
                "breg.attachment.write-once-required",
                format!("{base}[{index}].writeOnce"),
                "a record attachment slot must declare writeOnce: true",
            ));
        }
    }
}

fn validate_shapes(
    slots: &[SlotShape<'_>],
    owner: &str,
    field_names: &BTreeSet<String>,
    base: &str,
    errors: &mut Vec<Diagnostic>,
) {
    if slots.len() > MAX_ATTACHMENT_SLOTS {
        errors.push(Diagnostic::error(
            "breg.attachment.slots-bounds-invalid",
            base,
            &format!("{owner} supports at most eight attachment slots"),
        ));
    }
    let mut ids = BTreeSet::new();
    for (index, slot) in slots.iter().enumerate() {
        let path = format!("{base}[{index}]");
        super::validate_id(slot.id, &format!("{path}.id"), errors);
        if reserved_logical_name(slot.id) || field_names.contains(slot.id) {
            errors.push(Diagnostic::error(
                "breg.attachment.id-collision",
                format!("{path}.id"),
                "an attachment ID must not collide with a stored, derived, API, or server-owned field name",
            ));
        }
        if !ids.insert(slot.id) {
            errors.push(Diagnostic::error(
                "breg.attachment.id-duplicate",
                format!("{path}.id"),
                "an attachment slot ID is duplicated",
            ));
        }
        if slot.maximum_bytes == 0 || slot.maximum_bytes > MAX_ATTACHMENT_BYTES {
            errors.push(Diagnostic::error(
                "breg.attachment.maximum-bytes-bounds-invalid",
                format!("{path}.maximumBytes"),
                "attachment maximumBytes must be between 1 and 16777216 (16 MiB)",
            ));
        }
        if slot.content_types.is_empty() || slot.content_types.len() > MAX_ATTACHMENT_CONTENT_TYPES
        {
            errors.push(Diagnostic::error(
                "breg.attachment.content-types-bounds-invalid",
                format!("{path}.contentTypes"),
                "an attachment slot requires between one and sixteen content types",
            ));
        }
        let mut types = BTreeSet::new();
        for (type_index, content_type) in slot.content_types.iter().enumerate() {
            let type_path = format!("{path}.contentTypes[{type_index}]");
            if !valid_content_type(content_type) {
                errors.push(Diagnostic::error(
                    "breg.attachment.content-type-invalid",
                    &type_path,
                    "an attachment content type must be a lowercase concrete type/subtype without parameters or wildcards",
                ));
            }
            if !types.insert(content_type) {
                errors.push(Diagnostic::error(
                    "breg.attachment.content-type-duplicate",
                    type_path,
                    "attachment content types must be unique",
                ));
            }
        }
    }
}

fn valid_content_type(value: &str) -> bool {
    let Some((kind, subtype)) = value.split_once('/') else {
        return false;
    };
    [kind, subtype].into_iter().all(|component| {
        !component.is_empty()
            && component.len() <= 127
            && (component.as_bytes()[0].is_ascii_lowercase()
                || component.as_bytes()[0].is_ascii_digit())
            && component.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(
                        byte,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    })
}

pub(crate) fn compile_slots(
    slots: &[AttachmentSlotSource],
) -> BTreeMap<String, CompiledAttachmentSlot> {
    slots
        .iter()
        .map(|slot| {
            (
                slot.id.clone(),
                CompiledAttachmentSlot {
                    id: slot.id.clone(),
                    label: slot.label.clone(),
                    description: slot.description.clone(),
                    required: slot.required,
                    required_when: slot.required_when.clone(),
                    allowed_when: slot.allowed_when.clone(),
                    document_types: slot.document_types.clone().unwrap_or_default(),
                    maximum_bytes: slot.maximum_bytes,
                    content_types: slot.content_types.clone(),
                    classification: slot.classification,
                },
            )
        })
        .collect()
}

pub(crate) fn compile_record_slots(
    slots: &[RecordAttachmentSlotSource],
) -> BTreeMap<String, CompiledRecordAttachmentSlot> {
    slots
        .iter()
        .map(|slot| {
            (
                slot.id.clone(),
                CompiledRecordAttachmentSlot {
                    id: slot.id.clone(),
                    maximum_bytes: slot.maximum_bytes,
                    content_types: slot.content_types.clone(),
                    classification: slot.classification,
                },
            )
        })
        .collect()
}

// SPDX-License-Identifier: Apache-2.0
//! Project bounded, duplicate-checked HTTP responses into the closed Proposal
//! models also used for caller-held inputs.
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

type Projection = fn(&mut Value) -> Result<(), ()>;

pub(super) fn decode<T: DeserializeOwned>(bytes: &[u8], project: Projection) -> Result<T, ()> {
    let value = crate::strict_json::from_slice(bytes).map_err(|_| ())?;
    decode_value(value, project)
}

pub(super) fn decode_value<T: DeserializeOwned>(
    mut value: Value,
    project: Projection,
) -> Result<T, ()> {
    project(&mut value)?;
    serde_json::from_value(value).map_err(|_| ())
}

fn members<'a>(value: &'a mut Value, fields: &[&str]) -> Result<&'a mut Map<String, Value>, ()> {
    let object = value.as_object_mut().ok_or(())?;
    object.retain(|name, _| fields.contains(&name.as_str()));
    Ok(object)
}

fn array(project: Projection) -> impl FnOnce(&mut Value) -> Result<(), ()> {
    move |value| {
        value
            .as_array_mut()
            .ok_or(())?
            .iter_mut()
            .try_for_each(project)
    }
}

fn map(project: Projection) -> impl FnOnce(&mut Value) -> Result<(), ()> {
    move |value| {
        value
            .as_object_mut()
            .ok_or(())?
            .values_mut()
            .try_for_each(project)
    }
}

fn links(relations: &'static [&'static str]) -> impl FnOnce(&mut Value) -> Result<(), ()> {
    move |value| members(value, relations)?.values_mut().try_for_each(link)
}

fn string(value: &mut Value) -> Result<(), ()> {
    value.is_string().then_some(()).ok_or(())
}

fn optional(
    project: impl FnOnce(&mut Value) -> Result<(), ()>,
) -> impl FnOnce(&mut Value) -> Result<(), ()> {
    move |value| {
        if value.is_null() {
            Ok(())
        } else {
            project(value)
        }
    }
}

// Each projection declares the members its target uses, then visits the known
// nested shapes. Required fields and scalar types are still checked by Serde.
macro_rules! projection {
    ($vis:vis $name:ident { $($field:literal),* $(,)? }) => {
        $vis fn $name(value: &mut Value) -> Result<(), ()> {
            members(value, &[$($field),*]).map(|_| ())
        }
    };
    ($vis:vis $name:ident { $($field:literal $(=> $project:expr)?),* $(,)? }) => {
        $vis fn $name(value: &mut Value) -> Result<(), ()> {
            let object = members(value, &[$($field),*])?;
            $(projection!(@field object, $field $(, $project)?);)*
            Ok(())
        }
    };
    (@field $object:ident, $field:literal) => {};
    (@field $object:ident, $field:literal, $project:expr) => {
        if let Some(value) = $object.get_mut($field) {
            ($project)(value)?;
        }
    };
}

projection!(pub(super) proposal {
    "id", "actionId", "actionRevision", "submittedActionRevision", "input",
    "submissionVersion", "revision", "state" => string, "title", "blockedReason", "createdAt",
    "firstSubmittedAt", "effectDigest", "verifiedOwner" => optional(verified_owner),
    "links" => links(&["self", "reviewContext", "reviewStatus", "submit", "edit", "revise",
        "rebase", "retry", "cancel", "apply"]),
    "attachments" => map(attachment),
    "additions" => map(addition_slot),
    "additionalForms" => map(form),
    "formEntryId",
    "messages" => optional(thread),
    "asks" => array(ask),
    "application" => optional(application),
    "applicationStatus" => optional(application_status),
    "turn" => string,
    "partyRole" => string,
    "actingFor" => string,
    "status" => string,
    "decision" => optional(decision),
    "handoffRefusal" => optional(handoff_refusal),
});
projection!(verified_owner { "version", "digest", "targetRevision" });
projection!(pub(super) page {
    "items" => array(list_item), "nextCursor" => string, "notFound" => array(string),
});

fn list_item(value: &mut Value) -> Result<(), ()> {
    if let Some(thread) = value.get("messages") {
        thread_summary(thread)?;
    }
    let targets = value.as_object_mut().ok_or(())?.remove("targets");
    proposal(value)?;
    if let Some(mut targets) = targets {
        array(target)(&mut targets)?;
        value["targets"] = targets;
    }
    Ok(())
}

projection!(target { "input", "recordType", "id", "title" });

fn thread_summary(value: &Value) -> Result<(), ()> {
    let object = value.as_object().ok_or(())?;
    if object.contains_key("items") || object.contains_key("links") {
        return Err(());
    }
    Ok(())
}
projection!(link {
    "method", "path", "accessProfile", "operation", "ifMatch",
    "availability" => optional(availability),
});
projection!(availability {
    "available", "observedRevision", "reason" => optional(string), "recovery" => optional(string),
});
projection!(attachment {
    "id", "label", "description", "documentTypes" => array(attachment_document_type), "required", "maximumBytes", "contentTypes", "classification",
    "links" => links(&["download", "upload", "remove"]),
    "value" => optional(attachment_value),
});
projection!(attachment_document_type { "id", "label" });
projection!(attachment_value {
    "submissionVersion", "sha256", "contentType", "documentType", "byteSize", "uploadedAt", "verificationStatus",
});
projection!(addition_slot {
    "id", "maximumBytes", "maximumCount", "contentTypes", "classification",
    "items" => array(addition), "links" => links(&["add"]),
});
projection!(addition {
    "id", "submissionVersion", "sha256", "byteSize", "contentType", "addedAt", "verificationStatus",
    "links" => links(&["download"]),
});
projection!(form {
    "id", "maximumCount", "items" => optional(array(applicant_form_entry)), "links" => links(&["add"]),
});
fn applicant_form_entry(value: &mut Value) -> Result<(), ()> {
    form_entry_shape(value)?;
    form_entry(value)
}

projection!(form_entry {
    "id", "submissionVersion", "addedAt", "input", "contractChanged",
});
projection!(pub(super) thread {
    "count", "unread", "lastSentAt", "readerSide" => string, "items" => optional(array(message)),
    "links" => links(&["message", "markRead", "list"]),
});
projection!(pub(super) message_page {
    "items" => array(message), "nextCursor" => string, "links" => links(&["message", "markRead", "list"]),
});
projection!(message {
    "id", "from" => string, "partyRole" => string, "mine", "sentAt", "text",
});
projection!(ask {
    "id", "text", "wants" => array(want), "askedAt", "dueAt", "state" => string,
    "answer" => optional(answer), "links" => links(&["answer"]),
});
projection!(answer { "text", "additions", "formEntries", "answeredAt" });

fn want(value: &mut Value) -> Result<(), ()> {
    let kind = value.get("kind").and_then(Value::as_str);
    if value.get("formId").is_some() || (kind != Some("form") && value.get("form").is_some()) {
        return Err(());
    }
    let fields = match kind {
        Some("answer" | "document") => &["kind"][..],
        Some("form") => &["kind", "form"][..],
        _ => return Err(()),
    };
    members(value, fields)?;
    Ok(())
}

projection!(application {
    "applicationId", "submissionVersion", "effectDigest", "appliedBy", "appliedAt",
    "resultLinks" => array(result_reference),
});
projection!(result_reference { "recordType", "recordId", "revision" });
projection!(application_status {
    "state" => string, "mode" => string, "reason" => optional(string),
    "recovery" => optional(string), "automaticRetry" => optional(automatic_retry),
});
projection!(automatic_retry { "scheduled", "attempts", "maximumAttempts" });
projection!(decision { "status" => string, "decidedAt", "publicReason" });
projection!(handoff_refusal { "code" => string });

projection!(pub(super) review {
    "id", "actionId", "actionRevision", "submissionVersion", "revision", "effectDigest",
    "subject" => subject, "context" => context, "reviewable", "requestId",
    "progressCode" => optional(string), "authority", "policy" => optional(policy),
    "result" => optional(review_result), "handoff" => optional(handoff),
});
pub(super) fn review_status(value: &mut Value) -> Result<(), ()> {
    if value
        .get("context")
        .and_then(|context| context.get("additionalForms"))
        .is_some()
    {
        return Err(());
    }
    review(value)
}

pub(super) fn review_context(value: &mut Value) -> Result<(), ()> {
    if ["requestId", "result", "handoff", "progressCode"]
        .iter()
        .any(|key| value.get(key).is_some())
    {
        return Err(());
    }
    review(value)
}

projection!(subject { "source", "subjectType", "id", "version", "digest" });
fn context(value: &mut Value) -> Result<(), ()> {
    // The retired local ID cannot stand alongside the producer's contract ID.
    if value.get("id").is_some() {
        return Err(());
    }
    context_members(value)
}

projection!(context_members {
    "reference", "contract" => optional(exact_context_contract), "fields",
    "asks" => array(review_ask), "additionalForms", "messages" => optional(thread),
});

fn exact_context_contract(value: &mut Value) -> Result<(), ()> {
    // Keep the attested contract intact for the closed typed decoder.
    value.is_object().then_some(()).ok_or(())
}
projection!(policy { "id", "version", "digest" });
projection!(handoff { "state" => string, "reason" => optional(string) });
projection!(review_result { "state", "resultId", "completedAt", "availableUntil" });
projection!(review_ask {
    "id", "text", "wants" => array(want), "askedAt", "dueAt", "state" => string,
    "answer" => optional(review_answer),
});
projection!(review_answer {
    "text", "documents" => array(review_answer_document),
    "formEntries" => array(cited_form_entry), "answeredAt",
});
projection!(review_form_entry { "id", "addedAt", "input", "contractChanged" });

fn cited_form_entry(value: &mut Value) -> Result<(), ()> {
    form_entry_shape(value)?;
    review_form_entry(value)
}

fn form_entry_shape(value: &Value) -> Result<(), ()> {
    let object = value.as_object().ok_or(())?;
    let id = object.get("id").and_then(Value::as_str).ok_or(())?;
    let added_at = object.get("addedAt").and_then(Value::as_str).ok_or(())?;
    let valid_entry = match (object.get("input"), object.get("contractChanged")) {
        (Some(Value::Object(input)), None) => (1..=16).contains(&input.len()),
        (None, Some(Value::Bool(true))) => true,
        _ => false,
    };
    (super::canonical_proposal_id(id) && super::proposal_instant(added_at).is_some() && valid_entry)
        .then_some(())
        .ok_or(())
}
projection!(review_answer_document {
    "id", "sha256", "contentType", "byteSize", "verificationStatus",
    "download" => optional(review_answer_download),
});
projection!(review_answer_download { "method", "operation", "accessProfile", "path" });

projection!(pub(super) task_context { "request", "proposal" => task_review_context });

fn task_review_context(value: &mut Value) -> Result<(), ()> {
    let context = value.get("context").and_then(Value::as_object).ok_or(())?;
    if ["asks", "messages", "additionalForms"]
        .iter()
        .any(|key| context.contains_key(*key))
    {
        return Err(());
    }
    review_context(value)
}

fn batch_review_context(value: &mut Value) -> Result<(), ()> {
    let context = value.get("context").and_then(Value::as_object).ok_or(())?;
    if context.contains_key("asks") {
        return Err(());
    }
    if let Some(thread) = context.get("messages") {
        thread_summary(thread)?;
    }
    review_context(value)
}
// The task request is an exact echo. Its closed model is shared with the
// outgoing request and its fields never pass through an additive projection.

projection!(pub(super) review_batch { "items" => array(review_batch_item) });
projection!(review_batch_item { "status" => string, "id", "context" => batch_review_context });

pub(super) fn retained_submission(value: &mut Value) -> Result<(), ()> {
    if value.get("review").is_none() || value.get("application").is_none() {
        return Err(());
    }
    submission(value)
}

projection!(submission {
    "id", "actionId", "actingFor" => string, "submissionVersion", "current", "effectDigest",
    "review" => optional(review_result), "application" => optional(submission_application),
    "decision" => optional(decision), "handoffRefusal" => optional(handoff_refusal),
    "submitGuards" => array(submit_guard),
});
projection!(submit_guard { "id", "kind", "basis", "label", "sourceLabel" });
projection!(submission_application {
    "state" => string, "mode" => optional(string), "reason" => optional(string),
    "recovery" => optional(string), "automaticRetry" => optional(automatic_retry),
    "applicationId", "appliedBy", "appliedAt",
});

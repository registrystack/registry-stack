// SPDX-License-Identifier: Apache-2.0
//! First-class Proposal operations derived from the compiled Action policies.
use super::*;
use crate::contract::MAX_PROPOSAL_MESSAGE_COUNT;
use crate::model::{CompiledActionExecution, ProposalOperation};
use crate::problem::ProblemCode;

pub(crate) fn append_proposal_openapi(
    paths: &mut Map<String, Value>,
    actions: &CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
    visible: Option<&BTreeSet<(String, String, ProposalOperation)>>,
) -> Result<(), Diagnostic> {
    let mut options = ProposalSchemaOptions::default();
    for action in &actions.actions {
        if let CompiledActionExecution::Proposal { proposal } = &action.execution {
            let required = ProposalSchemaOptions::for_policy(proposal);
            options.additions |= required.additions;
            options.deferred_identifiers |= required.deferred_identifiers;
        }
    }
    let forms_enabled = actions.actions.iter().any(|action| {
        matches!(&action.execution, CompiledActionExecution::Proposal { proposal } if !proposal.additional_forms.is_empty())
    });
    let mut form_profiles = BTreeSet::new();
    let mut form_inputs = Vec::new();
    let mut message_profiles = BTreeSet::new();
    let mut permissions: BTreeMap<ProposalOperation, (BTreeSet<String>, Vec<Value>)> =
        BTreeMap::new();
    // A manual application writes as the applier, so the apply operation may
    // be refused when a profile it describes may apply a Proposal whose plan
    // can be refused as that profile.
    let mut apply_may_refuse_write = false;
    // Every record slot is write-once, so applying a Proposal that promotes
    // a file can meet a slot an earlier write already filled.
    let mut apply_may_fill_written_slot = false;
    let mut submit_problems = BTreeSet::new();
    let mut submit_refusals = BTreeMap::new();
    let mut submit_attachment_examples = BTreeMap::new();
    let mut apply_problems = BTreeSet::new();
    // Track the actual grants reaching each shared Proposal `(path, method)`
    // across all Proposal Actions so acting-for and statement headers reflect
    // only the grants that can reach that route.
    let mut route_grants: BTreeMap<(String, &'static str), super::ActingForGrantSummary> =
        BTreeMap::new();
    for action in &actions.actions {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        for grant in &proposal.permissions {
            let permitted = |operation: ProposalOperation| {
                grant.operations.contains(&operation)
                    && visible.is_none_or(|keys| {
                        keys.contains(&(action.id.clone(), grant.profile_id.clone(), operation))
                    })
            };
            let is_statement = grant.acting_for.is_some();
            // Answer and Message require a human acting for themselves,
            // without a task grant, before the handler binds a party.
            let admits_self = !is_statement
                && grant.task_grant.is_none()
                && matches!(
                    grant.actor_kind,
                    None | Some(crate::contract::ActorKindSource::Human)
                );
            let usable_party =
                crate::acting_for::explain_grant(entities, grant.acting_for_targets())
                    .is_some_and(|explanation| explanation.usable);
            let mut record_grant = |path: String, method: &'static str, usable_party: bool| {
                route_grants
                    .entry((path, method))
                    .or_default()
                    .record(is_statement, usable_party);
            };
            for operation in &grant.operations {
                if matches!(
                    operation,
                    ProposalOperation::GetApplicationActor
                        | ProposalOperation::Add
                        | ProposalOperation::Answer
                        | ProposalOperation::Message
                ) {
                    continue;
                }
                if !permitted(*operation) {
                    continue;
                }
                if let Some((path, method)) = proposal_operation_route(*operation) {
                    // Rebase admits a party only when the same profile's Start
                    // grant on this Action admits one too. A grant whose pair
                    // is unusable still counts as ordinary, with no party.
                    let party = usable_party
                        && (*operation != ProposalOperation::Rebase
                            || action
                                .permissions
                                .iter()
                                .find(|start| {
                                    start.profile_id == grant.profile_id
                                        && start.operations.contains(&Operation::Start)
                                })
                                .and_then(|start| {
                                    crate::acting_for::explain_grant(
                                        entities,
                                        start.acting_for_targets(),
                                    )
                                })
                                .is_some_and(|explanation| explanation.usable));
                    record_grant(path, method, party);
                }
                if *operation == ProposalOperation::Get {
                    record_grant(
                        "/v1/proposals/{proposal_id}/submissions/{submission_version}".to_owned(),
                        "get",
                        usable_party,
                    );
                } else if *operation == ProposalOperation::GetReviewContext {
                    record_grant(
                        "/v1/proposals/review-context".to_owned(),
                        "get",
                        usable_party,
                    );
                }
                let (profiles, inputs) = permissions.entry(*operation).or_default();
                profiles.insert(grant.profile_id.clone());
                if matches!(
                    operation,
                    ProposalOperation::Edit | ProposalOperation::Revise | ProposalOperation::Rebase
                ) {
                    let input = openapi_action_input_schema(action);
                    if !inputs.contains(&input) {
                        inputs.push(input);
                    }
                }
            }
            apply_may_refuse_write |= permitted(ProposalOperation::Apply)
                && (action_may_refuse_disclosure_write(action, entities, &grant.profile_id)
                    || grant.targets.iter().any(|target| {
                        // Apply admits a Create by its frozen after-state and
                        // a Patch by its current row. Only a Patch can cross
                        // the row boundary after admission.
                        target.row_boundaries.iter().any(|boundary| {
                            action.target_uses.iter().any(|effect| {
                                effect.operation == Operation::Patch
                                    && effect.entity_id == target.entity_id
                                    && effect.fields.contains(&boundary.field)
                            })
                        })
                    }));
            apply_may_fill_written_slot |=
                permitted(ProposalOperation::Apply) && !proposal.promotions.is_empty();
            let field_guard = action
                .requires
                .iter()
                .any(|guard| !guard.referenced_fields().is_empty());
            if permitted(ProposalOperation::Apply) {
                if field_guard {
                    apply_problems.insert(ProblemCode::ActionGuardFailed);
                }
                if matches!(
                    proposal.review,
                    crate::model::CompiledProposalReview::Required { .. }
                ) {
                    apply_problems.insert(ProblemCode::ProposalReviewResultMismatch);
                }
                if !action.evidence.is_empty() || !action.commit_evidence.is_empty() {
                    apply_problems.insert(ProblemCode::ActionEvidenceFailed);
                }
                if action_writes_record_type(action, entities, |entity| entity.hierarchy.is_some())
                {
                    apply_problems.extend([
                        ProblemCode::HierarchyCycle,
                        ProblemCode::HierarchyTooDeep,
                        ProblemCode::HierarchyMoveTooLarge,
                    ]);
                }
                if action_writes_record_type(action, entities, record_may_fail_field_rule) {
                    apply_problems.insert(ProblemCode::FieldRuleFailed);
                }
            }
            if permitted(ProposalOperation::Submit) {
                if submit_may_fail_field_rule(action, entities) {
                    submit_problems.insert(ProblemCode::FieldRuleFailed);
                }
                for (slot, definition) in &proposal.attachments {
                    for (code, applies) in [
                        (ProblemCode::AttachmentVerificationPending, true),
                        // A draft can hold a file from before a package added
                        // or retired document types.
                        (ProblemCode::AttachmentDocumentType, true),
                        (
                            ProblemCode::AttachmentRequired,
                            definition.required || definition.required_when.is_some(),
                        ),
                        (
                            ProblemCode::AttachmentVerificationRejected,
                            !definition.required,
                        ),
                        (
                            ProblemCode::AttachmentNotAllowed,
                            definition.allowed_when.is_some(),
                        ),
                    ] {
                        if applies {
                            submit_problems.insert(code);
                            submit_attachment_examples
                                .entry(code)
                                .or_insert_with(|| slot.clone());
                        }
                    }
                }
                if field_guard {
                    submit_problems.insert(ProblemCode::ActionGuardFailed);
                }
                if let Some(handler) = &action.handler {
                    submit_problems.insert(ProblemCode::ActionHandlerFailed);
                    if !handler.refusals.is_empty() {
                        submit_problems.insert(ProblemCode::ActionRefused);
                        submit_refusals.extend(handler.refusals.clone());
                    }
                }
            }
            let document_fields = proposal
                .review_context
                .as_ref()
                .into_iter()
                .flat_map(|context| context.fields.iter())
                .filter_map(|(field, source)| match source {
                    crate::contract::ProposalContextValueSource::Document { slot }
                        if permitted(ProposalOperation::GetReviewContext)
                            && grant.readable_context_fields.contains(field) =>
                    {
                        Some((field, slot))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let slot_ids = grant
                .readable_attachments
                .iter()
                .chain(grant.writable_attachments.iter())
                .chain(document_fields.iter().map(|(_, slot)| *slot))
                .collect::<BTreeSet<_>>();
            for slot_id in slot_ids {
                let Some(slot) = proposal.attachments.get(slot_id) else {
                    continue;
                };
                let path = format!("/v1/proposals/{{proposal_id}}/attachments/{slot_id}");
                let methods = [
                    (
                        "get",
                        (permitted(ProposalOperation::Get)
                            && grant.readable_attachments.contains(slot_id))
                            || document_fields.iter().any(|(_, slot)| *slot == slot_id),
                    ),
                    (
                        "patch",
                        permitted(ProposalOperation::Edit)
                            && grant.writable_attachments.contains(slot_id),
                    ),
                    (
                        "delete",
                        permitted(ProposalOperation::Edit)
                            && grant.writable_attachments.contains(slot_id),
                    ),
                ];
                for (method, permitted) in methods {
                    if !permitted {
                        continue;
                    }
                    let mut operation = operation_document(
                        &format!("proposals.attachments.{slot_id}.{method}"),
                        method,
                        &BTreeSet::from([grant.profile_id.clone()]),
                        false,
                        options,
                    );
                    if method == "get" {
                        operation["parameters"].as_array_mut().unwrap().push(json!({"name":"submissionVersion","in":"query","required":true,"schema":{"type":"integer","minimum":1,"maximum":u32::MAX}}));
                        for (name, schema) in [
                            (
                                "reviewContextField",
                                json!({"type":"string","pattern":"^[a-z][a-zA-Z0-9]{0,63}$"}),
                            ),
                            (
                                "effectDigest",
                                json!({"type":"string","pattern":"^sha256:[a-f0-9]{64}$"}),
                            ),
                            (
                                "contextSchemaDigest",
                                json!({"type":"string","pattern":"^sha256:[a-f0-9]{64}$"}),
                            ),
                        ] {
                            operation["parameters"].as_array_mut().unwrap().push(json!({"name":name,"in":"query","required":false,"schema":schema,
                                "description":"All three review-context query members are required together and select only get-review-context authority. Omit all three for ordinary get authority."}));
                        }
                        // Any type, unlike the record download's slot types: a carried-forward
                        // file keeps the type it was stored with.
                        operation["responses"]["200"]["content"] = json!({"*/*":{"schema":{"type":"string","contentMediaType":"application/octet-stream","maxLength":crate::contract::MAX_ATTACHMENT_BYTES}}});
                    } else if method == "patch" {
                        let content=slot.content_types.iter().map(|mime|(mime.clone(),json!({"schema":{"type":"string","format":"binary","maxLength":slot.maximum_bytes}}))).collect::<Map<_,_>>();
                        operation["requestBody"] = json!({"required":true,"content":content});
                        if !slot.document_types.is_empty() {
                            operation["parameters"].as_array_mut().unwrap().push(json!({
                                "name":DOCUMENT_TYPE_HEADER_NAME,"in":"header","required":true,
                                "schema":{"type":"string","enum":slot.document_types.iter().map(|item| &item.id).collect::<Vec<_>>()},
                                "description":"The document the applicant states this file is. BReg stores the statement and does not check it."}));
                        }
                    }
                    merge_operation(paths, path.clone(), method, operation)?;
                    record_grant(path.clone(), method, usable_party);
                }
            }
            if permitted(ProposalOperation::Message) {
                message_profiles.insert(grant.profile_id.clone());
                if admits_self {
                    record_grant(
                        "/v1/proposals/{proposal_id}/messages".to_owned(),
                        "get",
                        usable_party,
                    );
                    record_grant(
                        "/v1/proposals/{proposal_id}/messages".to_owned(),
                        "post",
                        usable_party,
                    );
                    record_grant(
                        "/v1/proposals/{proposal_id}/messages/read".to_owned(),
                        "post",
                        usable_party,
                    );
                }
            }
            if permitted(ProposalOperation::Add) {
                for id in &grant.writable_forms {
                    let form = &proposal.additional_forms[id];
                    let schema =
                        additional_form_contract(&action.id, id, &form.inputs)["schema"].clone();
                    if !form_inputs.contains(&schema) {
                        form_inputs.push(schema);
                    }
                    form_profiles.insert(grant.profile_id.clone());
                }
                if !grant.writable_forms.is_empty() {
                    record_grant(
                        "/v1/proposals/{proposal_id}/additional-forms/{form_id}".to_owned(),
                        "post",
                        usable_party,
                    );
                }
            }
            if permitted(ProposalOperation::Answer) {
                let mut document = operation_document(
                    "proposals.answer",
                    "post",
                    &BTreeSet::from([grant.profile_id.clone()]),
                    false,
                    options,
                );
                document["parameters"].as_array_mut().expect("parameters").push(json!({
                    "name":"ask_id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}));
                document["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
                    "type":"object","additionalProperties":false,
                    "anyOf":[{"required":["text"]},{"required":["additions"],"properties":{"additions":{"minItems":1}}},{"required":["formEntries"],"properties":{"formEntries":{"minItems":1}}}],
                    "properties":{
                        "text":{"type":"string","minLength":1,"maxLength":2000},
                        "formEntries":{"type":"array","maxItems":32,"uniqueItems":true,"items":{"type":"string","format":"uuid"}},
                        "additions":{"type":"array","maxItems":32,"uniqueItems":true,"items":{"type":"string","format":"uuid"}}}}}}});
                merge_operation(
                    paths,
                    "/v1/proposals/{proposal_id}/asks/{ask_id}/answer".to_owned(),
                    "post",
                    document,
                )?;
                if admits_self {
                    record_grant(
                        "/v1/proposals/{proposal_id}/asks/{ask_id}/answer".to_owned(),
                        "post",
                        usable_party,
                    );
                }
            }
            if let Some(slot) = &proposal.additions {
                let profiles = BTreeSet::from([grant.profile_id.clone()]);
                if permitted(ProposalOperation::Add)
                    && grant.writable_attachments.contains(&slot.id)
                {
                    let path = format!("/v1/proposals/{{proposal_id}}/additions/{}", slot.id);
                    let mut document = operation_document(
                        &format!("proposals.additions.{}.post", slot.id),
                        "post",
                        &profiles,
                        false,
                        options,
                    );
                    let content = slot.content_types.iter().map(|media|(media.clone(),json!({"schema":{"type":"string","format":"binary","maxLength":slot.maximum_bytes}}))).collect::<Map<_,_>>();
                    document["requestBody"] = json!({"required":true,"content":content});
                    document["responses"]["400"] =
                        json!({"description":"Empty file body (`request.invalid`)"});
                    document["responses"]["409"] = json!({"description":"The slot count limit was reached (`attachment.limit-reached`), the Proposal was rejected (`proposal.rejected`), or the idempotency key is bound to different bytes (`idempotency.key-reused`)"});
                    document["responses"]["413"] = json!({"description":"The file exceeds maximumBytes (`attachment.too-large`)"});
                    document["responses"]["415"] = json!({"description":"The slot does not accept this media type (`attachment.content-type`)"});
                    merge_operation(paths, path.clone(), "post", document)?;
                    record_grant(path, "post", usable_party);
                }
                let reviewer = permitted(ProposalOperation::GetReviewContext) && (matches!(proposal.review, crate::model::CompiledProposalReview::Required { .. }) || proposal.review_context.as_ref().is_some_and(|context|
                    context.fields.iter().any(|(name, field)| grant.readable_context_fields.contains(name)
                        && matches!(field, crate::contract::ProposalContextValueSource::Additions { slot: mapped } if mapped == &slot.id))));
                if (permitted(ProposalOperation::Get)
                    && grant.readable_attachments.contains(&slot.id))
                    || reviewer
                {
                    append_addition_download_path(paths, &profiles, options)?;
                    record_grant(
                        "/v1/proposals/{proposal_id}/additions/{addition_id}".to_owned(),
                        "get",
                        usable_party,
                    );
                }
            }
        }
    }
    for (operation, (profiles, inputs)) in permissions {
        let Some((path, method)) = proposal_operation_route(operation) else {
            continue;
        };
        let mut document = operation_document(
            &format!("proposals.{}", operation.as_str()),
            method,
            &profiles,
            operation == ProposalOperation::List,
            options,
        );
        if operation == ProposalOperation::List {
            let parameters = document["parameters"].as_array_mut().unwrap();
            let uuid = json!({"type":"string","format":"uuid"});
            parameters.push(json!({
                "name":"id","in":"query","style":"form","explode":true,
                "description":"Restrict to 1 to 100 distinct Proposal UUIDs, repeated as id parameters. Any UUID spelling is accepted, and two spellings of one UUID count as a repeat.",
                "schema":{"type":"array","minItems":1,"maxItems":100,"uniqueItems":true,"items":uuid}
            }));
            parameters.push(json!({
                "name":"include","in":"query","schema":{"const":"targets"},
                "description":"Serve target references present in the visible input, with titles independently authorized under the selected Record Get profile."
            }));
            for name in [
                "action",
                "owner",
                "target",
                "state",
                "turn",
                "cursor",
                "limit",
                "pendingManualApplication",
            ] {
                let schema = match name {
                    "pendingManualApplication" => json!({"type":"boolean","default":false}),
                    "limit" => json!({"type":"integer","minimum":1,"maximum":100}),
                    "owner" => json!({"const":"caller"}),
                    "target" => json!({"type":"string","format":"uuid"}),
                    "state" => {
                        json!({"enum":["draft","submitted","applied","cancelled","rejected"]})
                    }
                    "turn" => json!({"enum":["party","official","nobody"]}),
                    _ => json!({"type":"string"}),
                };
                let mut parameter = json!({"name":name,"in":"query","schema":schema});
                if name == "limit" {
                    parameter["description"] = json!("The maximum items per page. Defaults to 50, or to the submitted ID count for an ID lookup. A short page may have a continuation at the authorization or byte ceiling.");
                }
                parameters.push(parameter);
            }
            let mut item = proposal_schema_for(options);
            item["properties"]["targets"] = json!({
                "type":"array","items":{"type":"object","additionalProperties":false,
                    "required":["input","recordType","id"],
                    "properties":{"input":{"type":"string"},"recordType":{"type":"string"},
                        "id":uuid,"title":{"type":"string","minLength":1}}}
            });
            document["responses"]["200"]["content"]["application/json"]["schema"] = json!({
                "type":"object","additionalProperties":false,"required":["items"],
                "properties":{
                    "items":{"type":"array","maxItems":100,"items":item},
                    "nextCursor":{"type":"string","format":"uuid","description":"An authorized Proposal ID after which to continue."},
                    "notFound":{"type":"array","maxItems":100,"uniqueItems":true,"items":uuid,
                        "description":"With id filters, requested IDs not returned in this page's cursor interval. A final page accounts for all remaining IDs."}
                }
            });
        } else if matches!(
            operation,
            ProposalOperation::GetReviewStatus | ProposalOperation::GetReviewContext
        ) {
            if operation == ProposalOperation::GetReviewStatus {
                document["parameters"].as_array_mut().unwrap().push(json!({
                    "name":"include","in":"query","required":false,
                    "schema":{"const":"progress"},
                    "description":"Request the institution's optional applicant-visible progress code. The code is returned only when the selected caller-owned grant enables readableReviewProgress."
                }));
            } else {
                document["parameters"].as_array_mut().unwrap().push(json!({
                    "name":"include","in":"query","required":false,
                    "schema":{"const":"answers"},
                    "description":"Request live applicant answers for a displayed human review context. Admission and preflight reads omit this option and receive no intrinsic asks."
                }));
            }
            document["responses"]["200"]["content"]["application/json"]["schema"] =
                review_document_schema(operation == ProposalOperation::GetReviewContext);
        } else if operation == ProposalOperation::GetTaskGrantContext {
            document["parameters"]
                .as_array_mut()
                .expect("operation parameters")
                .retain(|parameter| {
                    matches!(
                        parameter["name"].as_str(),
                        Some("accessProfile" | "proposal_id")
                    )
                });
            document["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":task_context_request_schema()}}});
            document["responses"]["200"]["content"]["application/json"]["schema"] = json!({"type":"object","additionalProperties":false,"required":["request","proposal"],"properties":{"request":task_context_request_schema(),"proposal":task_review_document_schema()}});
            document["responses"]
                .as_object_mut()
                .expect("operation responses")
                .remove("409");
        } else if method == "post" {
            if operation == ProposalOperation::Apply {
                append_problem_codes(
                    &mut document,
                    &apply_problems.iter().copied().collect::<Vec<_>>(),
                );
            }
            if operation == ProposalOperation::Apply && apply_may_refuse_write {
                append_problem_codes(&mut document, &[ProblemCode::WriteOutsideBoundary]);
            }
            if operation == ProposalOperation::Apply && apply_may_fill_written_slot {
                document["responses"]["409"] = json!({"description":"The Proposal was rejected, the idempotency key was reused with a different request, or the plan promotes a file into a record slot that already holds one (`attachment.slot-write-once`)"});
                append_problem_codes(&mut document, &[ProblemCode::AttachmentSlotWriteOnce]);
            }
            let schema = match operation {
                ProposalOperation::Apply => proposal_apply_input_schema(),
                ProposalOperation::Edit | ProposalOperation::Rebase => json!({"anyOf":inputs}),
                ProposalOperation::Revise => {
                    let mut alternatives = inputs;
                    alternatives.push(json!({"type":"object","additionalProperties":false}));
                    json!({"anyOf":alternatives})
                }
                _ => json!({"type":"object","additionalProperties":false}),
            };
            document["requestBody"] =
                json!({"required":true,"content":{"application/json":{"schema":schema}}});
            if operation == ProposalOperation::Submit {
                append_problem_codes(
                    &mut document,
                    &submit_problems.iter().copied().collect::<Vec<_>>(),
                );
                for (code, slot) in &submit_attachment_examples {
                    document["responses"][code.status().to_string()]["content"]
                        ["application/problem+json"]["examples"][code.code()]["value"]
                        ["fieldPath"] = json!(format!("/attachments/{slot}"));
                }
                if !submit_refusals.is_empty() {
                    let examples = &mut document["responses"]["422"]["content"]
                        ["application/problem+json"]["examples"];
                    for (code, label) in &submit_refusals {
                        let mut example =
                            problem_example("422", ProblemCode::ActionRefused.code(), label);
                        example["refusalCode"] = json!(code);
                        examples[format!("action.refused/{code}")] = json!({"value":example});
                    }
                }
            }
        }
        if operation == ProposalOperation::Get {
            let mut submission =
                operation_document("proposals.get-submission", "get", &profiles, false, options);
            submission["parameters"].as_array_mut().unwrap().push(json!({"name":"submission_version","in":"path","required":true,"schema":{"type":"integer","minimum":1,"maximum":u32::MAX}}));
            submission["responses"]["200"]["content"]["application/json"]["schema"] =
                proposal_submission_schema(options.deferred_identifiers);
            submission["responses"]["410"] = json!({"description":"The submission's review result and application receipt are no longer retained"});
            merge_operation(
                paths,
                "/v1/proposals/{proposal_id}/submissions/{submission_version}".to_owned(),
                "get",
                submission,
            )?;
        }
        if operation == ProposalOperation::GetReviewContext {
            let mut batch = operation_document(
                "proposals.get-review-context-batch",
                "get",
                &profiles,
                true,
                options,
            );
            batch["description"] = json!("One bounded transport exchange under each item's current get-review-context authority. Ordered visible or concealed results; operational failures refuse the whole batch. Maximum response is 8 MiB.");
            batch["parameters"].as_array_mut().unwrap().push(json!({"name":"ids","in":"query","required":true,
                "description":"One to 100 distinct canonical Proposal UUIDs, in response order.",
                "style":"form","explode":false,"schema":{"type":"array","minItems":1,"maxItems":100,"uniqueItems":true,"items":{"type":"string","format":"uuid"}}}));
            batch["responses"]["200"]["content"]["application/json"]["schema"] = json!({
            "type":"object","additionalProperties":false,"required":["items"],"properties":{"items":{
                "type":"array","minItems":1,"maxItems":100,"items":{"oneOf":[
                    {"type":"object","additionalProperties":false,"required":["id","status","context"],"properties":{
                        "id":{"type":"string","format":"uuid"},"status":{"const":"visible"},"context":compact_review_document_schema()}},
                    {"type":"object","additionalProperties":false,"required":["id","status"],"properties":{
                        "id":{"type":"string","format":"uuid"},"status":{"const":"concealed"}}}
                ]}}}});
            merge_operation(
                paths,
                "/v1/proposals/review-context".to_owned(),
                "get",
                batch,
            )?;
        }
        merge_operation(paths, path, method, document)?;
    }
    if !form_profiles.is_empty() {
        let mut add =
            operation_document("proposals.add-form", "post", &form_profiles, false, options);
        add["parameters"].as_array_mut().expect("operation parameters").push(json!({
            "name":"form_id","in":"path","required":true,"schema":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"}
        }));
        add["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
            "type":"object","additionalProperties":false,"required":["input"],"properties":{"input":{"anyOf":form_inputs}}
        }}}});
        merge_operation(
            paths,
            "/v1/proposals/{proposal_id}/additional-forms/{form_id}".to_owned(),
            "post",
            add,
        )?;
    }
    if !message_profiles.is_empty() {
        append_message_openapi(paths, &message_profiles, options, forms_enabled)?;
    }
    if forms_enabled {
        for (path, operations) in paths
            .iter_mut()
            .filter(|(path, _)| path.starts_with("/v1/proposals"))
        {
            for operation in operations
                .as_object_mut()
                .expect("path operations")
                .values_mut()
            {
                let Some(schema) =
                    operation.pointer_mut("/responses/200/content/application~1json/schema")
                else {
                    continue;
                };
                if path == "/v1/proposals" {
                    if let Some(item) = schema.pointer_mut("/properties/items/items") {
                        append_proposal_forms_schema(item);
                    }
                } else if schema.pointer("/properties/actionRevision").is_some()
                    && schema.pointer("/properties/links").is_some()
                {
                    append_proposal_forms_schema(schema);
                } else if path.ends_with("/review-context") {
                    if let Some(properties) = schema.pointer_mut("/properties/context/properties") {
                        properties["additionalForms"] = json!({"type":"object","maxProperties":8,"additionalProperties":{"type":"string"}});
                    }
                }
            }
        }
    }
    for ((path, method), summary) in route_grants {
        let mode = summary.header_mode(true, true);
        if mode == super::ActingForHeaderMode::None {
            continue;
        }
        let Some(operation) = paths
            .get_mut(&path)
            .and_then(Value::as_object_mut)
            .and_then(|operations| operations.get_mut(method))
        else {
            continue;
        };
        let mut parameters = operation["parameters"]
            .as_array_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        super::append_acting_for_headers(&mut parameters, &mut operation["responses"], mode);
        operation["parameters"] = Value::Array(parameters);
        append_acting_for_problems(operation, mode);
    }
    Ok(())
}

fn proposal_operation_route(operation: ProposalOperation) -> Option<(String, &'static str)> {
    match operation {
        ProposalOperation::List => Some(("/v1/proposals".to_owned(), "get")),
        ProposalOperation::Get => Some(("/v1/proposals/{proposal_id}".to_owned(), "get")),
        ProposalOperation::GetReviewContext => Some((
            "/v1/proposals/{proposal_id}/review-context".to_owned(),
            "get",
        )),
        ProposalOperation::GetReviewStatus => Some((
            "/v1/proposals/{proposal_id}/review-status".to_owned(),
            "get",
        )),
        ProposalOperation::GetTaskGrantContext => Some((
            "/v1/proposals/{proposal_id}/task-grant-context".to_owned(),
            "post",
        )),
        ProposalOperation::GetApplicationActor => None,
        _ => Some((
            format!("/v1/proposals/{{proposal_id}}/{}", operation.as_str()),
            "post",
        )),
    }
}

fn append_message_openapi(
    paths: &mut Map<String, Value>,
    profiles: &BTreeSet<String>,
    options: ProposalSchemaOptions,
    forms: bool,
) -> Result<(), Diagnostic> {
    let path = "/v1/proposals/{proposal_id}/messages";
    let mut list = operation_document("proposals.list-messages", "get", profiles, false, options);
    list["parameters"].as_array_mut().expect("query parameters").extend([
        json!({"name":"cursor","in":"query","schema":{"type":"string","pattern":"^[1-9][0-9]*$"}}),
        json!({"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":50,"default":20}}),
    ]);
    list["responses"]["200"]["content"]["application/json"]["schema"] = json!({
        "type":"object","additionalProperties":false,"required":["items","links"],
        "properties":{"items":{"type":"array","maxItems":50,"items":proposal_message_schema()},
            "nextCursor":{"type":"string","pattern":"^[1-9][0-9]*$"},
            "links":proposal_messages_schema(false)["properties"]["links"].clone()}
    });
    merge_operation(paths, path.to_owned(), "get", list)?;
    let mut proposal = proposal_schema_for(options);
    if forms {
        append_proposal_forms_schema(&mut proposal);
    }
    proposal["properties"]["messages"] = proposal_messages_schema(false);
    let mut review = review_document_schema(true);
    review["properties"]["context"]["properties"]["messages"] = proposal_messages_schema(false);
    if forms {
        review["properties"]["context"]["properties"]["additionalForms"] =
            json!({"type":"object","maxProperties":8,"additionalProperties":{"type":"string"}});
    }
    for (id, suffix, member, member_schema) in [
        (
            "proposals.message",
            "",
            "text",
            json!({"type":"string","minLength":1,"maxLength":2000,"x-maximum-utf8-bytes":2000}),
        ),
        (
            "proposals.mark-messages-read",
            "/read",
            "through",
            json!({"type":"string","format":"uuid"}),
        ),
    ] {
        let mut operation = operation_document(id, "post", profiles, false, options);
        if !suffix.is_empty() {
            operation["parameters"]
                .as_array_mut()
                .expect("command parameters")
                .retain(|parameter| parameter["in"] != "header");
            let responses = operation["responses"].as_object_mut().expect("responses");
            responses.remove("409");
            responses.remove("412");
            responses.insert(
                "204".into(),
                json!({"description":"The read position was recorded"}),
            );
        }
        operation["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{
            "type":"object","additionalProperties":false,"required":[member],"properties":{(member):member_schema}
        }}}});
        // A caller without Get is answered with the review context, or with
        // the thread alone while no review context is readable.
        operation["responses"]["200"]["content"]["application/json"]["schema"] =
            json!({"oneOf":[proposal,review,proposal_messages_schema(false)]});
        merge_operation(paths, format!("{path}{suffix}"), "post", operation)?;
    }
    for (path, operations) in paths
        .iter_mut()
        .filter(|(path, _)| path.starts_with("/v1/proposals"))
    {
        for operation in operations
            .as_object_mut()
            .expect("path operations")
            .values_mut()
        {
            let Some(schema) =
                operation.pointer_mut("/responses/200/content/application~1json/schema")
            else {
                continue;
            };
            if path == "/v1/proposals" {
                if let Some(item) = schema.pointer_mut("/properties/items/items") {
                    item["properties"]["messages"] = proposal_messages_schema(true);
                }
            } else if schema.pointer("/properties/actionRevision").is_some()
                && schema.pointer("/properties/links").is_some()
            {
                schema["properties"]["messages"] = proposal_messages_schema(false);
            } else if path.ends_with("/review-context") {
                if let Some(properties) = schema.pointer_mut("/properties/context/properties") {
                    properties["messages"] = proposal_messages_schema(false);
                }
                if path == "/v1/proposals/review-context" {
                    if let Some(properties) = schema.pointer_mut("/properties/items/items/oneOf/0/properties/context/properties/context/properties") {
                        let mut messages = proposal_messages_schema(true);
                        messages["properties"]["readerSide"] = json!({
                            "enum":["party","official"],
                            "description":"The reader's side whose read position supplied unread."
                        });
                        properties["messages"] = messages;
                    }
                } else if let Some(parameter) =
                    operation["parameters"]
                        .as_array_mut()
                        .and_then(|parameters| {
                            parameters
                                .iter_mut()
                                .find(|parameter| parameter["name"] == "include")
                        })
                {
                    parameter["schema"] = json!({"type":"array","maxItems":2,"uniqueItems":true,
                        "items":{"enum":["answers","messages"]}});
                    parameter["style"] = json!("form");
                    parameter["explode"] = json!(true);
                }
            }
        }
    }
    Ok(())
}

fn proposal_message_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["id","from","mine","sentAt"],
        "properties":{"id":{"type":"string","format":"uuid"},"from":{"enum":["party","official"]},
            "partyRole":{"enum":["owner","subject"]},"mine":{"type":"boolean"},
            "sentAt":{"type":"string","format":"date-time"},
            "text":{"type":"string","maxLength":2000,"description":"Render the text as plain text. Escape it before placing it in HTML."}},
        "if":{"properties":{"from":{"const":"party"}}},
        "then":{"required":["partyRole"]},"else":{"not":{"required":["partyRole"]}}
    })
}

pub(crate) fn proposal_messages_schema(summary: bool) -> Value {
    let mut schema = json!({"type":"object","additionalProperties":false,"required":["count","unread"],
        "properties":{"count":{"type":"integer","minimum":0,"maximum":2 * MAX_PROPOSAL_MESSAGE_COUNT},
            "unread":{"type":"integer","minimum":0,"maximum":MAX_PROPOSAL_MESSAGE_COUNT},"lastSentAt":{"type":"string","format":"date-time"}}
    });
    if !summary {
        schema["properties"]["items"] =
            json!({"type":"array","maxItems":20,"items":proposal_message_schema()});
        let links = [("message","POST",true),("markRead","POST",false),("list","GET",false)]
            .into_iter().map(|(name,method,keyed)| {
                let mut link = json!({"type":"object","additionalProperties":false,
                    "required":["method","path","accessProfile","operation","availability"],
                    "properties":{"method":{"const":method},"path":{"type":"string"},"accessProfile":{"type":"string"},
                        "operation":{"const":"message"},"availability":availability_schema()}
                });
                if keyed {
                    link["required"].as_array_mut().expect("link required members").push(json!("ifMatch"));
                    link["properties"]["ifMatch"] = json!({"type":"string"});
                }
                (name.to_owned(),link)
            }).collect::<Map<_,_>>();
        schema["properties"]["links"] =
            json!({"type":"object","additionalProperties":false,"properties":links});
    }
    schema
}

fn task_context_request_schema() -> Value {
    let digest = json!({"type":"string","pattern":"^sha256:[0-9a-f]{64}$"});
    json!({"type":"object","additionalProperties":false,
    "required":["expected","requestId","taskId","taskRevision","policy","purpose","fields"],
    "properties":{
        "expected":{"type":"object","additionalProperties":false,"required":["actionId","subject","contract"],"properties":{
            "actionId":{"type":"string"},
            "subject":{"type":"object","additionalProperties":false,"required":["source","subjectType","id","version","digest"],"properties":{
                "source":{"type":"string","maxLength":512},"subjectType":{"const":"proposal"},"id":{"type":"string","format":"uuid"},"version":{"type":"string","maxLength":128},"digest":digest.clone()}},
            "contract":{"type":"object","additionalProperties":false,"required":["id","revision","schemaDigest"],"properties":{
                "id":{"type":"string","pattern":"^urn:registry:breg:review-context:","maxLength":2048},"revision":digest.clone(),"schemaDigest":digest.clone()}}
        }},
        "requestId":{"type":"string","format":"uuid"},"taskId":{"type":"string","format":"uuid"},"taskRevision":{"type":"integer","minimum":1},
        "policy":{"type":"object","additionalProperties":false,"required":["id","version","digest"],"properties":{"id":{"type":"string"},"version":{"type":"string"},"digest":digest}},
        "purpose":{"type":"string","minLength":1,"maxLength":128},
        "fields":{"type":"array","minItems":1,"maxItems":128,"uniqueItems":true,"items":{"type":"string","pattern":"^[a-z][a-zA-Z0-9]{0,63}$"}}
    }})
}

fn proposal_submission_schema(deferred_identifiers: bool) -> Value {
    let review = json!({"type":"object","additionalProperties":false,"required":["state"],"properties":{
        "state":{"enum":["pending","approved","rejected","changes-requested","answered","cancelled","superseded","expired"]},
        "resultId":{"type":"string","format":"uuid"},"completedAt":{"type":"string","format":"date-time"},
        "availableUntil":{"type":"string","format":"date-time"}}});
    let mut application_status = proposal_application_status_schema(deferred_identifiers);
    application_status["properties"]["state"] = json!({"enum":[
        "awaiting-review","pending","applying","blocked","cancelled","rejected"
    ]});
    let mut applied_receipt = json!({"type":"object","additionalProperties":false,
    "required":["state","applicationId"],"properties":{
        "state":{"const":"applied"},
        "applicationId":{"type":"string","format":"uuid"}
    }});
    append_application_actor_schema(&mut applied_receipt);
    let submit_guard = json!({
        "type":"object",
        "additionalProperties":false,
        "required":["id","kind","basis","label","sourceLabel"],
        "properties":{
            "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
            "kind":{"const":"identity"},
            "basis":{"const":"attested"},
            "label":{"type":"string"},
            "sourceLabel":{"type":"string"}
        }
    });
    json!({"type":"object","additionalProperties":false,
    "required":["id","actionId","submissionVersion","current","effectDigest","review","application"],
    "properties":{"id":{"type":"string","format":"uuid"},"actionId":{"type":"string"},
        "actingFor":{"type":"string","format":"uuid"},
        "submissionVersion":{"type":"integer","minimum":1,"maximum":u32::MAX},
        "current":{"type":"boolean"},
        "effectDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
        "review":{"anyOf":[review,{"type":"null"}]},
        "application":{"anyOf":[applied_receipt,application_status,{"type":"null"}]},
        "decision":crate::artifacts::proposal_decision_schema(),
        "handoffRefusal":crate::artifacts::proposal_handoff_refusal_schema(),
        // Optional in every package: a submission keeps the receipt it
        // was frozen with after a successor removes its guard.
        "submitGuards":{
            "type":"array","minItems":1,
            "maxItems":crate::contract::MAXIMUM_SUBMIT_IDENTITY_GUARDS,
            "items":submit_guard
        }}})
}

fn append_application_actor_schema(application: &mut Value) {
    application["properties"]["appliedBy"] = json!({"type":"string","pattern":"^hmac-sha256:[0-9a-f]{64}$","description":"Keyed actor pseudonym, present with appliedAt only when the selected profile holds get-application-actor."});
    application["properties"]["appliedAt"] = json!({"type":"string","format":"date-time","description":"Application time, present with appliedBy only when the selected profile holds get-application-actor."});
    application["dependentRequired"] = json!({"appliedBy":["appliedAt"],"appliedAt":["appliedBy"]});
}

const DOCUMENT_TYPE_HEADER_NAME: &str = "Registry-Document-Type";

fn openapi_merge_error() -> Diagnostic {
    Diagnostic::error(
        "breg.artifact.openapi-merge-failed",
        "artifacts.openapi",
        "the generated Proposal OpenAPI operations could not be merged",
    )
}

fn merge_operation(
    paths: &mut Map<String, Value>,
    path: String,
    method: &str,
    mut operation: Value,
) -> Result<(), Diagnostic> {
    append_operation_problems(&mut operation, method);
    let entry = paths.entry(path).or_insert_with(|| json!({}));
    let entry = entry.as_object_mut().ok_or_else(openapi_merge_error)?;
    if let Some(current) = entry.get(method) {
        let profiles = current["x-registry-accessProfiles"]
            .as_array()
            .ok_or_else(openapi_merge_error)?
            .iter()
            .chain(
                operation["x-registry-accessProfiles"]
                    .as_array()
                    .ok_or_else(openapi_merge_error)?,
            )
            .cloned()
            .collect::<Vec<_>>();
        let mut profiles = profiles
            .into_iter()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        operation["x-registry-accessProfiles"] = json!(&profiles);
        operation["parameters"][0]["schema"]["enum"] = json!(std::mem::take(&mut profiles));
        for pointer in ["/requestBody/content", "/responses/200/content"] {
            if let Some(previous) = current.pointer(pointer).and_then(Value::as_object) {
                if let Some(content) = operation
                    .pointer_mut(pointer)
                    .and_then(Value::as_object_mut)
                {
                    for (media_type, representation) in previous {
                        if let Some(next) = content.get_mut(media_type) {
                            if next["schema"] != representation["schema"] {
                                next["schema"] = json!({"anyOf":[next["schema"].clone(),representation["schema"].clone()]});
                            }
                        } else {
                            content.insert(media_type.clone(), representation.clone());
                        }
                    }
                }
            }
        }
        merge_document_type_header(current, &mut operation);
        // Profile-specific Actions can contribute different refusal codes.
        // Preserve every response and example when the shared route is merged.
        for (status, previous) in current["responses"]
            .as_object()
            .ok_or_else(openapi_merge_error)?
        {
            if status.starts_with('2') {
                continue;
            }
            let responses = operation["responses"]
                .as_object_mut()
                .ok_or_else(openapi_merge_error)?;
            if let Some(next) = responses.get_mut(status) {
                if let Some(examples) =
                    previous["content"]["application/problem+json"]["examples"].as_object()
                {
                    next["content"]["application/problem+json"]["examples"]
                        .as_object_mut()
                        .ok_or_else(openapi_merge_error)?
                        .extend(examples.clone());
                }
            } else {
                responses.insert(status.clone(), previous.clone());
            }
        }
    }
    for (status, response) in operation["responses"]
        .as_object_mut()
        .ok_or_else(openapi_merge_error)?
    {
        if status.starts_with('2') {
            continue;
        }
        let problem = &mut response["content"]["application/problem+json"];
        let codes = problem["examples"]
            .as_object()
            .ok_or_else(openapi_merge_error)?
            .values()
            .map(|example| {
                example["value"]["code"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(openapi_merge_error)
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if codes.is_empty() {
            return Err(openapi_merge_error());
        }
        problem["schema"] = problem_code_schema(&codes);
    }
    entry.insert(method.to_owned(), operation);
    Ok(())
}

/// Two Actions may use one slot name with other document types, or without any.
/// The shared upload accepts what either accepts, and needs the header only
/// when both do.
fn merge_document_type_header(current: &Value, operation: &mut Value) {
    fn header(operation: &Value) -> Option<&Value> {
        operation["parameters"]
            .as_array()?
            .iter()
            .find(|parameter| parameter["name"] == DOCUMENT_TYPE_HEADER_NAME)
    }
    let (previous, next) = (header(current), header(operation));
    let Some(mut merged) = previous.or(next).cloned() else {
        return;
    };
    let types = [previous, next]
        .into_iter()
        .flatten()
        .flat_map(|parameter| parameter["schema"]["enum"].as_array().into_iter().flatten())
        .fold(Vec::new(), |mut types, id| {
            if !types.contains(&id) {
                types.push(id);
            }
            types
        });
    merged["schema"]["enum"] = json!(types);
    merged["required"] = json!([previous, next]
        .iter()
        .all(|parameter| parameter.is_some_and(|parameter| parameter["required"] == true)));
    let parameters = operation["parameters"]
        .as_array_mut()
        .expect("operation parameters");
    parameters.retain(|parameter| parameter["name"] != DOCUMENT_TYPE_HEADER_NAME);
    parameters.push(merged);
}

fn problem_code_schema(codes: &BTreeSet<String>) -> Value {
    json!({"allOf":[{"$ref":"#/components/schemas/Problem"},
        {"type":"object","properties":{"code":{"enum":codes}}}]})
}

fn append_problem_codes(operation: &mut Value, codes: &[ProblemCode]) {
    for code in codes {
        let status = code.status().to_string();
        let response = operation["responses"]
            .as_object_mut()
            .expect("responses")
            .entry(status.clone())
            .or_insert_with(|| json!({"description":"Problem response"}));
        let mut headers = json!({"traceparent":traceparent_header("Trace context for this problem response."),"Cache-Control":no_store_header()});
        if code.status() == 401 {
            headers["WWW-Authenticate"] = crate::artifacts::bearer_challenge_header();
        }
        response["headers"] = headers;
        let content = response
            .as_object_mut()
            .expect("response")
            .entry("content")
            .or_insert_with(|| json!({}));
        let problem = content
            .as_object_mut()
            .expect("content")
            .entry("application/problem+json")
            .or_insert_with(
                || json!({"schema":{"$ref":"#/components/schemas/Problem"},"examples":{}}),
            );
        let mut example = problem_example(&status, code.code(), code.description());
        let mut allowed = problem["schema"]["allOf"][1]["properties"]["code"]["enum"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        allowed.insert(code.code().to_owned());
        problem["schema"] = problem_code_schema(&allowed);
        if matches!(
            code,
            ProblemCode::AttachmentRequired
                | ProblemCode::AttachmentNotAllowed
                | ProblemCode::AttachmentDocumentType
                | ProblemCode::AttachmentVerificationPending
                | ProblemCode::AttachmentVerificationRejected
        ) {
            example["fieldPath"] = json!("/attachments/file");
        } else if *code == ProblemCode::ActionRefused {
            // The caller adds examples using the Action's declared codes and labels.
            continue;
        }
        problem["examples"][code.code()] = json!({"value":example});
    }
}

pub(super) fn append_acting_for_problems(operation: &mut Value, mode: ActingForHeaderMode) {
    if mode != ActingForHeaderMode::None {
        append_problem_codes(operation, &[ProblemCode::ActingForNotHeld]);
    }
    if mode.accepts_statement() {
        append_problem_codes(operation, &[ProblemCode::RequestActingForStatementRequired]);
    }
}

pub(super) fn append_access_reason_problems(operation: &mut Value, required: bool) {
    if required {
        append_problem_codes(operation, &[ProblemCode::RequestAccessReasonRequired]);
    }
}

pub(super) fn append_operation_problems(operation: &mut Value, method: &str) {
    let id = operation["operationId"]
        .as_str()
        .expect("operation id")
        .to_owned();
    let upload = method == "patch" && id.starts_with("proposals.attachments.")
        || method == "post" && id.starts_with("proposals.additions.");
    let addition = method == "post" && id.starts_with("proposals.additions.");
    let start = id.ends_with(".start");
    let read_body = id == "proposals.get-task-grant-context";
    let mutation = method != "get" && !read_body;
    let mut codes = vec![
        ProblemCode::AccessProfileAmbiguous,
        ProblemCode::AuthenticationRefused,
        ProblemCode::CallContextInvalid,
        ProblemCode::ProfileNotAuthorized,
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
        ProblemCode::ResourceNotFound,
        ProblemCode::ServiceUnavailable,
        ProblemCode::SourceUnavailable,
        ProblemCode::RequestTimeout,
    ];
    if id == "proposals.message" {
        codes.push(ProblemCode::ProposalMessageLimitReached);
    }
    if id == "proposals.list-messages" {
        codes.extend([
            ProblemCode::QueryCursorInvalid,
            ProblemCode::QueryInvalid,
            ProblemCode::RequestInvalid,
        ]);
    }
    if id == "proposals.list" {
        codes.push(ProblemCode::QueryInvalid);
    }
    if read_body {
        codes.extend([
            ProblemCode::RequestInvalid,
            ProblemCode::UnsupportedMediaType,
        ]);
    }
    if id == "proposals.mark-messages-read" {
        codes.extend([
            ProblemCode::RequestInvalid,
            ProblemCode::UnsupportedMediaType,
        ]);
    } else if mutation {
        codes.extend([
            ProblemCode::RequestInvalid,
            ProblemCode::IdempotencyKeyInvalid,
            ProblemCode::PreconditionFailed,
            ProblemCode::MutationConflict,
            ProblemCode::IdempotencyConflict,
            ProblemCode::IdempotencyExpired,
        ]);
        if !start {
            codes.extend([
                ProblemCode::ProposalRejected,
                ProblemCode::PreconditionRequired,
            ]);
        }
        if upload {
            codes.extend([
                ProblemCode::AttachmentTooLarge,
                ProblemCode::AttachmentContentType,
            ]);
        } else if method != "delete" {
            codes.push(ProblemCode::UnsupportedMediaType);
        }
        if upload || id.starts_with("proposals.attachments.") {
            codes.push(ProblemCode::AttachmentDocumentType);
        }
        if addition {
            codes.push(ProblemCode::AttachmentLimitReached);
        }
        if id == "proposals.add-form" {
            codes.extend([
                ProblemCode::ProposalFormLimitReached,
                ProblemCode::ProposalFormUndeclared,
            ]);
        }
    }
    if id == "proposals.get-submission" {
        codes.push(ProblemCode::ProposalSubmissionExpired);
    }
    if start
        || matches!(
            id.as_str(),
            "proposals.edit"
                | "proposals.revise"
                | "proposals.rebase"
                | "proposals.submit"
                | "proposals.apply"
        )
    {
        codes.push(ProblemCode::ActingForTargetOutsideParty);
    }
    if matches!(id.as_str(), "proposals.submit" | "proposals.apply") {
        codes.push(ProblemCode::ActingForTransferRefused);
    }
    if id == "proposals.apply" {
        codes.push(ProblemCode::ProposalEvaluationContractRetired);
    }
    // Submit binds the subject of an Action that declares one, and checks the
    // Records its stored input names under the active Action.
    if id == "proposals.submit" {
        codes.extend([
            ProblemCode::ProposalSubjectNotCaller,
            ProblemCode::ProposalSubjectChanged,
            ProblemCode::ProposalStartAuthorityRefused,
        ]);
    }
    append_problem_codes(operation, &codes);
}

fn append_addition_download_path(
    paths: &mut Map<String, Value>,
    profiles: &BTreeSet<String>,
    options: ProposalSchemaOptions,
) -> Result<(), Diagnostic> {
    let mut operation = operation_document(
        "proposals.additions.download",
        "get",
        profiles,
        false,
        options,
    );
    operation["parameters"].as_array_mut().expect("parameters").push(json!({"name":"addition_id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}));
    operation["parameters"].as_array_mut().expect("parameters").push(json!({"name":"submissionVersion","in":"query","required":true,"schema":{"type":"integer","minimum":1,"maximum":u32::MAX}}));
    for (name, schema) in [
        ("reviewAskId", json!({"type":"string","format":"uuid"})),
        (
            "reviewContextField",
            json!({"type":"string","pattern":"^[a-z][a-zA-Z0-9]{0,63}$"}),
        ),
        (
            "effectDigest",
            json!({"type":"string","pattern":"^sha256:[a-f0-9]{64}$"}),
        ),
        (
            "contextSchemaDigest",
            json!({"type":"string","pattern":"^sha256:[a-f0-9]{64}$"}),
        ),
    ] {
        operation["parameters"].as_array_mut().expect("parameters").push(json!({"name":name,"in":"query","required":false,"schema":schema,
            "description":"Use exactly one of reviewContextField or reviewAskId together with effectDigest and contextSchemaDigest for get-review-context authority. reviewAskId admits only a file cited by an answer in the current review binding. Omit all four for Get authority."}));
    }
    operation["responses"]["200"]["content"] = json!({"*/*":{"schema":{"type":"string","contentMediaType":"application/octet-stream","maxLength":crate::contract::MAX_ATTACHMENT_BYTES}}});
    merge_operation(
        paths,
        "/v1/proposals/{proposal_id}/additions/{addition_id}".to_owned(),
        "get",
        operation,
    )?;
    Ok(())
}

fn operation_document(
    id: &str,
    method: &str,
    profiles: &BTreeSet<String>,
    collection: bool,
    options: ProposalSchemaOptions,
) -> Value {
    let mut profile = access_profile_parameter();
    profile["schema"]["enum"] = json!(profiles);
    let mut parameters = vec![profile];
    if !collection {
        parameters.push(json!({"name":"proposal_id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}));
    }
    if method != "get" {
        parameters.push(
            json!({"name":"If-Match","in":"header","required":true,"schema":{"type":"string"}}),
        );
        parameters.push(json!({
            "name": "Idempotency-Key",
            "in": "header",
            "required": true,
            "schema": {"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!-~]+$"}
        }));
    }
    let mut response_schema = proposal_schema_for(options);
    if id == "proposals.get" {
        append_application_actor_schema(&mut response_schema["properties"]["application"]);
    }
    let mut document = json!({"operationId":id,"x-registry-accessProfiles":profiles,"security":bearer_security(),"parameters":parameters,
        "responses":{"200":{"description":"Authorized Proposal operation","content":{"application/json":{"schema":response_schema}}},"404":{"description":"Resource unavailable to this caller"}}});
    if method != "get" && id != "proposals.get-task-grant-context" {
        document["responses"]["412"] =
            json!({"description":"Observed authority or lifecycle condition changed"});
    }
    if matches!(id, "proposals.submit" | "proposals.apply") {
        document["responses"]["412"]["description"] = json!("Observed authority or lifecycle condition changed, or a Record revision guard failed (`precondition.failed`); a failed field commit guard answers `action.guard-failed` when the selected profile can read it");
    }
    if method != "get" && !collection {
        document["responses"]["409"] = json!({"description":"The Proposal was rejected, or the idempotency key was reused with a different request"});
    }
    document
}

fn task_review_document_schema() -> Value {
    let mut schema = compact_review_document_schema();
    schema["properties"]["policy"] = review_policy_binding_schema();
    schema
}

fn compact_review_document_schema() -> Value {
    let mut schema = review_document_schema(true);
    schema["properties"]["context"]["properties"]
        .as_object_mut()
        .expect("context properties")
        .remove("asks");
    schema
}

fn review_policy_binding_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["id","version","digest"],
        "properties":{"id":{"type":"string"},"version":{"type":"string"},"digest":{"type":"string"}}})
}

fn review_document_schema(context: bool) -> Value {
    let mut properties = json!({"id":{"type":"string","format":"uuid"},"actionId":{"type":"string"},"actionRevision":{"type":"string"},"submissionVersion":{"type":"integer","minimum":1},"revision":{"type":"integer","minimum":1},"effectDigest":{"type":"string"},"subject":{"type":"object","additionalProperties":false,"required":["source","subjectType","id","version","digest"],"properties":{"source":{"type":"string"},"subjectType":{"const":"proposal"},"id":{"type":"string","format":"uuid"},"version":{"type":"string"},"digest":{"type":"string"}}},"context":{"type":"object","additionalProperties":false,"required":["reference"],"properties":{"reference":{"type":"string"}}},"authority":{"type":"string"},"reviewable":{"type":"boolean"},"result":{"type":"object","additionalProperties":false,"required":["state"],"properties":{"state":{"enum":["pending","approved","rejected","changes-requested","answered","cancelled","superseded","expired"]},"resultId":{"type":"string","format":"uuid"},"completedAt":{"type":"string","format":"date-time"},"availableUntil":{"type":"string","format":"date-time"}}}});
    properties["policy"] = json!({"oneOf":[
        {"type":"object","additionalProperties":false,"required":["id"],
            "properties":{"id":{"type":"string"}}},
        review_policy_binding_schema()
    ]});
    properties["context"]["properties"]["contract"] = json!({
        "type":"object","additionalProperties":false,
        "required":["id","revision","schemaDigest"],
        "properties":{
            "id":{"type":"string","pattern":"^urn:registry:breg:review-context:","maxLength":2048},
            "revision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "schemaDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
        }
    });
    if context {
        properties["context"]["properties"]["fields"] = json!({"type":"object"});
        properties["context"]["properties"]["asks"] = proposal_asks_schema(true);
        properties["context"]["required"] = json!(["reference", "contract", "fields"]);
    } else {
        properties["requestId"] = json!({"type":"string","format":"uuid"});
        properties["progressCode"] = json!({
            "type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$","maxLength":64,
            "description":"Institution-defined applicant-visible progress. Absent when the institution conceals the current stage, progress was not requested or granted, the provider is unavailable, or the accepted review round is no longer live."
        });
        properties["handoff"] = json!({
            "type":"object","additionalProperties":false,"required":["state"],
            "properties":{
                "state":{"enum":["pending","accepted","failed","withdrawn"]},
                "reason":{"enum":["remote-refused","producer-identity-mismatch","review-acceptance-changed","review-policy-changed","submission-recovery-expired","operator-closed","unspecified"]}
            }
        });
    }
    json!({"type":"object","additionalProperties":false,"required":["id","actionId","actionRevision","submissionVersion","revision","effectDigest","subject","context","reviewable"],"properties":properties})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_problem_example_merge_returns_without_panicking() {
        let mut paths = Map::new();
        paths.insert(
            "/test".into(),
            json!({"post":{
                "x-registry-accessProfiles":["clerk"],
                "requestBody":{},"responses":{"422":{"content":{"application/problem+json":{
                    "examples":{"action.refused":{"value":{"code":"action.refused"}}}
                }}}}
            }}),
        );
        let mut incoming = operation_document(
            "proposals.edit",
            "post",
            &BTreeSet::from(["officer".into()]),
            false,
            ProposalSchemaOptions::default(),
        );
        incoming["responses"]["422"] = json!({"description":"missing examples"});
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            merge_operation(&mut paths, "/test".into(), "post", incoming)
        }));
        assert!(
            result.is_ok(),
            "a malformed merge must return an error instead of panicking"
        );
        assert!(result.unwrap().is_err());
    }

    fn application_actor_document() -> Value {
        let digest = format!("sha256:{}", "a".repeat(64));
        json!({
            "id":"00000000-0000-4000-8000-000000000001",
            "actionId":"correct-name",
            "actionRevision":digest,
            "submissionVersion":1,
            "revision":2,
            "state":"applied",
            "turn":"nobody",
            "createdAt":"2026-10-16T01:00:00.000000Z",
            "effectDigest":digest,
            "application":{
                "applicationId":"00000000-0000-4000-8000-000000000002",
                "submissionVersion":1,
                "effectDigest":digest,
                "appliedBy":format!("hmac-sha256:{}", "b".repeat(64)),
                "appliedAt":"2026-10-16T01:02:03Z",
                "resultLinks":[],
            },
            "links":{},
        })
    }

    fn response_schema(operation: &Value) -> Value {
        operation["responses"]["200"]["content"]["application/json"]["schema"].clone()
    }

    fn accepts(schema: &Value, value: &Value) -> bool {
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(schema)
            .unwrap()
            .is_valid(value)
    }

    #[test]
    fn application_actor_schema_is_limited_to_get_and_submission() {
        let profiles = BTreeSet::from(["reader".to_owned()]);
        let disclosed = application_actor_document();
        let get = operation_document(
            "proposals.get",
            "get",
            &profiles,
            false,
            ProposalSchemaOptions::default(),
        );
        let apply = operation_document(
            "proposals.apply",
            "post",
            &profiles,
            false,
            ProposalSchemaOptions::default(),
        );

        assert!(accepts(&response_schema(&get), &disclosed));
        assert!(!accepts(&proposal_schema(), &disclosed));
        assert!(!accepts(&response_schema(&apply), &disclosed));

        for field in ["appliedBy", "appliedAt"] {
            let mut partial = disclosed.clone();
            partial["application"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                !accepts(&response_schema(&get), &partial),
                "missing {field}"
            );
        }
    }

    #[test]
    fn submission_application_actor_requires_an_applied_receipt() {
        let schema = &proposal_submission_schema(false)["properties"]["application"];
        let actor = format!("hmac-sha256:{}", "b".repeat(64));

        assert!(accepts(
            schema,
            &json!({
                "state":"applied",
                "applicationId":"00000000-0000-4000-8000-000000000002",
                "appliedBy":actor,
                "appliedAt":"2026-10-16T01:02:03Z",
            }),
        ));
        assert!(!accepts(
            schema,
            &json!({
                "state":"pending",
                "mode":"manual",
                "appliedBy":format!("hmac-sha256:{}", "b".repeat(64)),
                "appliedAt":"2026-10-16T01:02:03Z",
            }),
        ));
    }

    #[test]
    fn submission_schema_accepts_only_bounded_attested_submit_guard_receipts() {
        let schema = proposal_submission_schema(false);
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let mut submission = json!({
            "id":"00000000-0000-4000-8000-000000000001",
            "actionId":"register-applicant",
            "submissionVersion":1,
            "current":true,
            "effectDigest":format!("sha256:{}", "a".repeat(64)),
            "review":null,
            "application":null,
            "submitGuards":[{
                "id":"applicant-identity",
                "kind":"identity",
                "basis":"attested",
                "label":"Applicant identity",
                "sourceLabel":"National eID"
            }]
        });
        assert!(validator.is_valid(&submission));

        submission["submitGuards"][0]["applicant"] = json!("must-not-be-disclosed");
        assert!(!validator.is_valid(&submission));
        submission["submitGuards"][0]
            .as_object_mut()
            .unwrap()
            .remove("applicant");
        submission["submitGuards"] = json!([]);
        assert!(!validator.is_valid(&submission));
    }

    fn compile_fixture(
        source: &[u8],
        assets: &[crate::contract::ModuleAssetSource],
    ) -> crate::CompiledRegistry {
        let project = crate::contract::parse_project_yaml(source).unwrap();
        crate::compiler::compile_project_with_assets(
            &project,
            &[],
            assets,
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap()
    }

    fn facility_registry() -> crate::CompiledRegistry {
        let assets = [crate::contract::ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".to_owned(),
            bytes: include_bytes!(
                "../../../products/breg/examples/facility/plans/correct-address.rhai"
            )
            .to_vec(),
        }];
        compile_fixture(
            include_bytes!("../../../products/breg/examples/facility/registry.yaml"),
            &assets,
        )
    }

    fn assert_filtered_proposal_paths_bearer_security(paths: &Map<String, Value>) {
        let bearer = bearer_security();
        for (path, item) in paths {
            for (method, operation) in item.as_object().expect("path item") {
                assert_eq!(
                    operation["security"], bearer,
                    "{method} {path} must declare bearerAuth security"
                );
            }
        }
    }

    #[test]
    fn static_proposal_operations_declare_bearer_security_on_existing_fixtures() {
        let bearer = bearer_security();
        let review_completion = json!([{"reviewCompletion": []}]);
        let fixtures = [
            ("facility", facility_registry()),
            (
                "minimal",
                compile_fixture(
                    include_bytes!("../../../products/breg/examples/minimal/registry.yaml"),
                    &[],
                ),
            ),
            (
                "household-head",
                compile_fixture(
                    include_bytes!("../../../products/breg/examples/household-head/registry.yaml"),
                    &[],
                ),
            ),
            (
                "required-attachment",
                compile_fixture(
                    include_bytes!(
                        "../../../products/breg/examples/required-attachment/registry.yaml"
                    ),
                    &[],
                ),
            ),
        ];
        for (name, registry) in fixtures {
            let api: Value = serde_json::from_slice(
                &registry.artifacts().entries()["generated/openapi.json"].bytes,
            )
            .unwrap();
            let paths = api["paths"].as_object().unwrap();
            let review_sec = &paths["/v1/review-completions"]["post"]["security"];
            assert_eq!(*review_sec, review_completion, "{name}: review completion");
            assert_ne!(*review_sec, bearer, "{name}: review completion");
            let mut checked = 0;
            for (path, item) in paths {
                for (method, operation) in item.as_object().unwrap() {
                    let id = operation["operationId"].as_str().unwrap_or_default();
                    if path.starts_with("/v1/proposals") || id.ends_with(".start") {
                        assert_eq!(operation["security"], bearer, "{name}: {method} {path}");
                        checked += 1;
                    }
                }
            }
            assert!(checked > 0, "{name}: expected Proposal operations");
        }
    }

    #[test]
    fn filtered_proposal_builder_declares_bearer_security_and_preserves_visibility() {
        let registry = facility_registry();
        let build = |visible: &BTreeSet<(String, String, ProposalOperation)>| {
            let mut paths = Map::new();
            append_proposal_openapi(
                &mut paths,
                registry.actions(),
                registry.entities(),
                Some(visible),
            )
            .unwrap();
            paths
        };

        assert!(build(&BTreeSet::new()).is_empty());

        let narrow_paths = build(&BTreeSet::from([
            (
                "correct-address".into(),
                "facility-correction-applier".into(),
                ProposalOperation::List,
            ),
            (
                "correct-address".into(),
                "facility-correction-applier".into(),
                ProposalOperation::Get,
            ),
        ]));
        assert_eq!(
            narrow_paths
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "/v1/proposals",
                "/v1/proposals/{proposal_id}",
                "/v1/proposals/{proposal_id}/submissions/{submission_version}",
            ])
        );
        assert_filtered_proposal_paths_bearer_security(&narrow_paths);

        let merged_paths = build(&BTreeSet::from([
            (
                "correct-address".into(),
                "facility-correction-author".into(),
                ProposalOperation::Get,
            ),
            (
                "correct-address".into(),
                "proposal-reviewer".into(),
                ProposalOperation::GetReviewContext,
            ),
        ]));
        assert_eq!(
            merged_paths
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "/v1/proposals/review-context",
                "/v1/proposals/{proposal_id}",
                "/v1/proposals/{proposal_id}/attachments/supporting-document",
                "/v1/proposals/{proposal_id}/review-context",
                "/v1/proposals/{proposal_id}/submissions/{submission_version}",
            ])
        );
        assert_filtered_proposal_paths_bearer_security(&merged_paths);
        let attachment = merged_paths
            ["/v1/proposals/{proposal_id}/attachments/supporting-document"]
            .as_object()
            .unwrap();
        assert_eq!(attachment.keys().collect::<Vec<_>>(), vec!["get"]);
        assert_eq!(
            attachment["get"]["x-registry-accessProfiles"],
            json!(["facility-correction-author", "proposal-reviewer"])
        );
    }

    /// A Proposal operation and the problem codes it adds to
    /// `PROPOSAL_BASE_400`. `NOT_HELD` is the 403 that moves with the
    /// `Registry-Acting-For` header; `STATEMENT_REQUIRED` moves with the
    /// actor and `Registry-Run-*` headers.
    type ProposalProblemCase = (&'static str, &'static str, &'static [&'static str]);

    const PROPOSAL_BASE_400: &[&str] = &[
        "access-profile.ambiguous",
        "call-context.invalid",
        "request.acting-for-invalid",
        "request.acting-for-not-applicable",
        "request.acting-for-statement-not-accepted",
    ];
    const STATEMENT_REQUIRED: &str = "request.acting-for-statement-required";
    const NOT_HELD: &str = ProblemCode::ActingForNotHeld.code();
    const STATEMENT_HEADERS: [&str; 4] = [
        "Registry-Acting-For-Actor",
        "Registry-Run-Id",
        "Registry-Run-Step",
        "Registry-Run-Attempt",
    ];
    const BASE_ACTION: &str = "propose-application";

    fn base_proposal_grant(
        profile: &mut crate::contract::ProjectAccessProfileSource,
    ) -> &mut crate::contract::ProposalPermissionSource {
        profile
            .permissions
            .proposals
            .iter_mut()
            .find(|grant| grant.action == BASE_ACTION)
            .unwrap()
    }

    /// The household-head example with three Proposal Actions sharing one
    /// shape, a stating `coordinator`, and two ordinary non-human profiles
    /// that hold usable party-bound Answer grants. The compiler admits Answer
    /// for a service and for a task-grant agent, but Message only for people.
    fn statement_proposal_registry() -> crate::CompiledRegistry {
        let mut project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/household-head/registry.yaml"
        ))
        .unwrap();
        let membership_profiles = &mut project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "household-headship")
            .unwrap()
            .membership
            .as_mut()
            .unwrap()
            .profiles;
        for id in ["coordinator", "answering-service", "answering-agent"] {
            membership_profiles.insert(id.to_owned());
        }

        let base_action = project
            .actions
            .iter_mut()
            .find(|action| action.id == BASE_ACTION)
            .unwrap();
        let crate::contract::ActionExecutionSource::Proposal { proposal } =
            &mut base_action.execution
        else {
            panic!("{BASE_ACTION} is a Proposal Action");
        };
        proposal.messages = Some(crate::contract::ProposalMessagesSource { maximum_count: 200 });
        let base_action = base_action.clone();
        for id in ["ordinary-application", "stated-application"] {
            let mut action = base_action.clone();
            action.id = id.to_owned();
            project.actions.push(action);
        }

        let clone_get_only = |profile: &mut crate::contract::ProjectAccessProfileSource,
                              action_id: &str| {
            let mut start = profile
                .permissions
                .actions
                .iter()
                .find(|grant| grant.action == BASE_ACTION)
                .unwrap()
                .clone();
            start.action = action_id.to_owned();
            profile.permissions.actions.push(start);
            let mut proposal = base_proposal_grant(profile).clone();
            proposal.action = action_id.to_owned();
            proposal.operations = [ProposalOperation::Get].into_iter().collect();
            profile.permissions.proposals.push(proposal);
        };

        let head = project
            .access_profiles
            .iter_mut()
            .find(|profile| profile.id == "household-head")
            .unwrap();
        // The non-human profiles read Records only: a task-grant profile
        // may hold no direct Record mutation.
        let mut template = head.clone();
        for grant in &mut template.permissions.entities {
            grant.operations = [Operation::Get].into_iter().collect();
            grant.writable_fields.clear();
            grant.revision_access = false;
            grant.provenance_fields.clear();
        }
        let mut coordinator = template.clone();

        let head_proposal = base_proposal_grant(head);
        head_proposal.operations.remove(&ProposalOperation::Cancel);
        head_proposal.operations.insert(ProposalOperation::Answer);
        head_proposal.operations.insert(ProposalOperation::Message);
        clone_get_only(head, "ordinary-application");

        for (id, actor_kind, task_grant) in [
            (
                "answering-service",
                crate::contract::ActorKindSource::Service,
                None,
            ),
            (
                "answering-agent",
                crate::contract::ActorKindSource::Agent,
                Some(crate::contract::TaskGrantSource {
                    source_issuer: "https://tasks.households.example.gov".to_owned(),
                }),
            ),
        ] {
            let mut profile = template.clone();
            profile.id = id.to_owned();
            profile.actor_kind = Some(actor_kind);
            profile.task_grant = task_grant;
            profile.requester_clients = [format!("{id}-client")].into();
            profile.required_scopes = [format!("registry:households:{id}")].into();
            profile.required_purposes = ["household-support".to_owned()].into();
            base_proposal_grant(&mut profile).operations =
                [ProposalOperation::Get, ProposalOperation::Answer]
                    .into_iter()
                    .collect();
            project.access_profiles.push(profile);
        }

        let filing = Some(crate::contract::ActingForSource {
            source_label: "filing".to_owned(),
        });
        coordinator.id = "coordinator".to_owned();
        coordinator.actor_kind = Some(crate::contract::ActorKindSource::Service);
        coordinator.requester_clients = ["coordinator-client".to_owned()].into();
        coordinator.required_scopes = ["registry:households:coordinate".to_owned()].into();
        for grant in &mut coordinator.permissions.entities {
            grant.acting_for = filing.clone();
        }
        for grant in &mut coordinator.permissions.actions {
            grant.acting_for = filing.clone();
        }
        let coord_proposal = base_proposal_grant(&mut coordinator);
        coord_proposal.operations = [
            ProposalOperation::Get,
            ProposalOperation::List,
            ProposalOperation::Submit,
            ProposalOperation::Cancel,
            ProposalOperation::Answer,
        ]
        .into_iter()
        .collect();
        coord_proposal.acting_for = filing;
        clone_get_only(&mut coordinator, "stated-application");
        project.access_profiles.push(coordinator);

        crate::compiler::compile_project_with_assets(
            &project,
            &[],
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap()
    }

    fn openapi_and_problem_validator(
        registry: &crate::CompiledRegistry,
    ) -> (Value, jsonschema::JSONSchema) {
        let api: Value =
            serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
                .unwrap();
        let problem = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&api["components"]["schemas"]["Problem"])
            .unwrap();
        (api, problem)
    }

    fn assert_proposal_problem_cases(
        problem_validator: &jsonschema::JSONSchema,
        paths: &Map<String, Value>,
        label: &str,
        cases: &[ProposalProblemCase],
    ) {
        for &(path, method, extra_codes) in cases {
            let context = format!("{label} {method} {path}");
            let party = extra_codes.contains(&NOT_HELD);
            let statement = extra_codes.contains(&STATEMENT_REQUIRED);
            let mut expected: BTreeSet<&str> = PROPOSAL_BASE_400
                .iter()
                .chain(extra_codes)
                .copied()
                .filter(|code| *code != NOT_HELD)
                .collect();
            let operation = paths
                .get(path)
                .and_then(|item| item.get(method))
                .unwrap_or_else(|| panic!("{context}: missing operation"));
            if method != "get"
                && !matches!(
                    operation["operationId"].as_str(),
                    Some("proposals.get-task-grant-context" | "proposals.mark-messages-read")
                )
            {
                expected.insert(ProblemCode::IdempotencyKeyInvalid.code());
            }
            let headers: BTreeSet<&str> = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|parameter| parameter["in"] == "header")
                .map(|parameter| parameter["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                headers.contains("Registry-Acting-For"),
                party,
                "{context}: Registry-Acting-For header"
            );
            // Answer and Message admit only a person acting for themselves,
            // so their cases never list STATEMENT_REQUIRED.
            for name in STATEMENT_HEADERS {
                assert_eq!(
                    headers.contains(name),
                    statement,
                    "{context}: {name} header"
                );
            }
            let forbidden = &operation["responses"]["403"]["content"]["application/problem+json"];
            let codes = forbidden["schema"]["allOf"][1]["properties"]["code"]["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("{context}: missing narrowed 403 code enum"));
            assert_eq!(
                codes.iter().any(|item| item == NOT_HELD),
                party,
                "{context}: {NOT_HELD} enum"
            );
            let example = forbidden["examples"].get(NOT_HELD);
            assert_eq!(example.is_some(), party, "{context}: {NOT_HELD} example");
            if let Some(example) = example {
                let value = &example["value"];
                assert_eq!(value["status"], 403, "{context}: {NOT_HELD}");
                assert_eq!(value["code"], NOT_HELD, "{context}: {NOT_HELD}");
                assert!(problem_validator.is_valid(value), "{context}: {NOT_HELD}");
            }
            let media = &operation["responses"]["400"]["content"]["application/problem+json"];
            let schema_codes: BTreeSet<&str> = media["schema"]["allOf"][1]["properties"]["code"]
                ["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("{context}: missing narrowed 400 code enum"))
                .iter()
                .map(|value| value.as_str().expect("code enum string"))
                .collect();
            assert_eq!(schema_codes, expected, "{context}: 400 code enum mismatch");

            let examples = media["examples"]
                .as_object()
                .unwrap_or_else(|| panic!("{context}: missing 400 examples"));
            let example_codes: BTreeSet<&str> = examples.keys().map(String::as_str).collect();
            assert_eq!(
                example_codes, expected,
                "{context}: 400 example keys mismatch"
            );
            for (code, entry) in examples {
                let value = &entry["value"];
                assert_eq!(value["code"], code.as_str(), "{context}: {code}");
                assert_eq!(value["status"], 400, "{context}: {code}");
                assert!(
                    problem_validator.is_valid(value),
                    "{context}: {code} example must validate against Problem schema"
                );
            }
        }
    }

    #[test]
    fn proposal_400_responses_narrow_to_reachable_acting_for_and_call_context_codes() {
        const STATEMENT_CASES: &[ProposalProblemCase] = &[
            (
                "/v1/actions/ordinary-application/proposals",
                "post",
                &["request.invalid", NOT_HELD],
            ),
            (
                "/v1/actions/propose-application/proposals",
                "post",
                &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/actions/stated-application/proposals",
                "post",
                &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals",
                "get",
                &["query.invalid", NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals/{proposal_id}",
                "get",
                &[NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals/{proposal_id}/submissions/{submission_version}",
                "get",
                &[NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals/{proposal_id}/submit",
                "post",
                &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals/{proposal_id}/cancel",
                "post",
                &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
            ),
            (
                "/v1/proposals/{proposal_id}/edit",
                "post",
                &["request.invalid", NOT_HELD],
            ),
            (
                "/v1/proposals/{proposal_id}/apply",
                "post",
                &["request.invalid", NOT_HELD],
            ),
            // Shared by the household head, the stating coordinator and both
            // non-human profiles: only the head's grant reaches the headers.
            (
                "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                "post",
                &["request.invalid", NOT_HELD],
            ),
            (
                "/v1/proposals/{proposal_id}/messages",
                "get",
                &[
                    "query.cursor-invalid",
                    "query.invalid",
                    "request.invalid",
                    NOT_HELD,
                ],
            ),
            (
                "/v1/proposals/{proposal_id}/messages",
                "post",
                &["request.invalid", NOT_HELD],
            ),
            (
                "/v1/proposals/{proposal_id}/messages/read",
                "post",
                &["request.invalid", NOT_HELD],
            ),
        ];
        const FACILITY_CASES: &[ProposalProblemCase] = &[
            (
                "/v1/actions/correct-address/proposals",
                "post",
                &["request.invalid"],
            ),
            ("/v1/proposals", "get", &["query.invalid"]),
            ("/v1/proposals/{proposal_id}", "get", &[]),
            (
                "/v1/proposals/{proposal_id}/submissions/{submission_version}",
                "get",
                &[],
            ),
            ("/v1/proposals/{proposal_id}/review-context", "get", &[]),
            ("/v1/proposals/review-context", "get", &[]),
            ("/v1/proposals/{proposal_id}/review-status", "get", &[]),
            (
                "/v1/proposals/{proposal_id}/attachments/supporting-document",
                "get",
                &[],
            ),
        ];

        for (label, registry, cases) in [
            (
                "statement static",
                statement_proposal_registry(),
                STATEMENT_CASES,
            ),
            ("facility static", facility_registry(), FACILITY_CASES),
        ] {
            let (api, problem) = openapi_and_problem_validator(&registry);
            assert_proposal_problem_cases(
                &problem,
                api["paths"].as_object().unwrap(),
                label,
                cases,
            );
        }
    }

    #[test]
    fn filtered_proposal_400_responses_gate_statement_required_to_visible_grants() {
        struct FilteredScenario {
            label: &'static str,
            start_action: &'static str,
            profile: &'static str,
            visible_ops: &'static [ProposalOperation],
            cases: &'static [ProposalProblemCase],
        }
        const SCENARIOS: &[FilteredScenario] = &[
            FilteredScenario {
                label: "ordinary filtered",
                start_action: "propose-application",
                profile: "household-head",
                visible_ops: &[
                    ProposalOperation::Get,
                    ProposalOperation::List,
                    ProposalOperation::Submit,
                    ProposalOperation::Answer,
                    ProposalOperation::Message,
                ],
                cases: &[
                    (
                        "/v1/actions/propose-application/proposals",
                        "post",
                        &["request.invalid", NOT_HELD],
                    ),
                    ("/v1/proposals", "get", &["query.invalid", NOT_HELD]),
                    ("/v1/proposals/{proposal_id}", "get", &[NOT_HELD]),
                    (
                        "/v1/proposals/{proposal_id}/submissions/{submission_version}",
                        "get",
                        &[NOT_HELD],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/submit",
                        "post",
                        &["request.invalid", NOT_HELD],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                        "post",
                        &["request.invalid", NOT_HELD],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/messages",
                        "get",
                        &[
                            "query.cursor-invalid",
                            "query.invalid",
                            "request.invalid",
                            NOT_HELD,
                        ],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/messages",
                        "post",
                        &["request.invalid", NOT_HELD],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/messages/read",
                        "post",
                        &["request.invalid", NOT_HELD],
                    ),
                ],
            },
            FilteredScenario {
                label: "stating filtered",
                start_action: "propose-application",
                profile: "coordinator",
                visible_ops: &[
                    ProposalOperation::Get,
                    ProposalOperation::List,
                    ProposalOperation::Submit,
                    ProposalOperation::Cancel,
                    ProposalOperation::Answer,
                ],
                cases: &[
                    (
                        "/v1/actions/propose-application/proposals",
                        "post",
                        &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals",
                        "get",
                        &["query.invalid", NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals/{proposal_id}",
                        "get",
                        &[NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/submissions/{submission_version}",
                        "get",
                        &[NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/submit",
                        "post",
                        &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/cancel",
                        "post",
                        &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
                    ),
                    (
                        "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                        "post",
                        &["request.invalid"],
                    ),
                ],
            },
            FilteredScenario {
                label: "stating start-only filtered",
                start_action: "stated-application",
                profile: "coordinator",
                visible_ops: &[],
                cases: &[(
                    "/v1/actions/stated-application/proposals",
                    "post",
                    &["request.invalid", NOT_HELD, STATEMENT_REQUIRED],
                )],
            },
            // Usable ordinary party grants that the Answer handler refuses
            // because the caller is not a person acting for themselves.
            FilteredScenario {
                label: "service answer filtered",
                start_action: "propose-application",
                profile: "answering-service",
                visible_ops: &[ProposalOperation::Answer],
                cases: &[(
                    "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                    "post",
                    &["request.invalid"],
                )],
            },
            FilteredScenario {
                label: "task-grant agent answer filtered",
                start_action: "propose-application",
                profile: "answering-agent",
                visible_ops: &[ProposalOperation::Answer],
                cases: &[(
                    "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                    "post",
                    &["request.invalid"],
                )],
            },
        ];

        let registry = statement_proposal_registry();
        let (_, problem) = openapi_and_problem_validator(&registry);
        for scenario in SCENARIOS {
            let action = registry
                .actions()
                .actions
                .iter()
                .find(|action| action.id == scenario.start_action)
                .unwrap();
            let route = registry
                .actions()
                .routes
                .iter()
                .find(|route| {
                    route.action_id == scenario.start_action && route.operation == Operation::Start
                })
                .unwrap();
            let visible: BTreeSet<_> = scenario
                .visible_ops
                .iter()
                .map(|&op| {
                    (
                        scenario.start_action.to_owned(),
                        scenario.profile.to_owned(),
                        op,
                    )
                })
                .collect();
            let mut paths = Map::new();
            paths.insert(
                route.path.clone(),
                json!({
                    "post": openapi_action_operation(
                        route,
                        action,
                        registry.entities(),
                        OpenApiAccessProfiles::Selected(scenario.profile),
                    )
                }),
            );
            append_proposal_openapi(
                &mut paths,
                registry.actions(),
                registry.entities(),
                Some(&visible),
            )
            .unwrap();
            assert_proposal_problem_cases(&problem, &paths, scenario.label, scenario.cases);
        }
    }
}

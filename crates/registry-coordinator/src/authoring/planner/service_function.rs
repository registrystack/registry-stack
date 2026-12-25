// SPDX-License-Identifier: Apache-2.0
//! One institutional service function, in one of two forms.
//!
//! An `after-disposition` function runs only after a reviewed, guarded BReg disposition on the
//! exact unchanged record read. It forwards only the posted disposition
//! reference (`recordId`, successor `revision`, and `applicationId`), never
//! reviewed display facts, hidden facts, or review fingerprints. Its typed
//! receipt proves only that the function returned a matching receipt for that
//! record and revision.
//!
//! An `order` requests work from named input fields. Its
//! receipt proves only that the service accepted that exact order, never that
//! the work was done. Later work receives the receipt as its own role. Its
//! `approval` says whether an office has to decide first.
use super::{
    disposition::Disposition, invalid, question::Purpose, record, record_read::NEXT_EXIT,
    request::Source, CoordinatorService, InstalledOffer, Offer, Uses, Work,
};
use crate::{authoring::FieldName, CoordinatorError, Result};
use registry_platform_yaml::LocalId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Exit taken when the service function returns a declared business refusal
/// with `outcomeUnknown: false`.
pub(super) const REFUSED_EXIT: &str = "refused";

/// Exact keys predicted by an author for a post-disposition service function.
/// `applicationId` is system-owned correlation data sourced from the posted
/// disposition receipt at runtime.
pub(super) const REFERENCE_FIELDS: [&str; 2] = ["recordId", "revision"];

/// The function's own reference for what it accepted.
pub(super) const RECEIPT_ID: &str = "receiptId";

/// The words for each field of a receipt, which no service names itself.
pub(super) const RECEIPT_LABELS: [(&str, &str); 3] = [
    (RECEIPT_ID, "Receipt number"),
    ("recordId", "Record"),
    ("revision", "Version of the record"),
];

/// One institutional service function. Its type names what allows the call.
#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub(super) enum ServiceFunction {
    /// Call the function after a reviewed disposition is recorded.
    AfterDisposition {
        /// Disposition offer in this service whose completed write authorizes the call.
        after: LocalId,
        /// Non-empty, finite list of declared business refusal codes routed to `refused`.
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        refusals: Vec<String>,
        /// The accepted result means that the applicant has been told. This only
        /// silences a warning of the author report. It proves no delivery.
        #[serde(default)]
        tells_applicant: bool,
    },
    /// Order work from the inputs of this activity.
    Order {
        /// Fields of the order, each a required string field of an input role. The
        /// service must return every one unchanged with its receipt.
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "super::request::query_schema")
        )]
        request: BTreeMap<FieldName, Source>,
        /// Role supplied on `next` once the order is accepted. A closed record with
        /// only `receiptId`, a uuid. It says nothing about fulfilment.
        receipt: LocalId,
        /// The decision that has to come before this order, or `not-required`. Without
        /// it nobody has said, and the author report warns about an order that a
        /// procedure can reach without an approval.
        #[serde(default)]
        approval: Option<Approval>,
        /// Non-empty, finite list of declared business refusal codes routed to `refused`.
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        refusals: Vec<String>,
        /// The accepted result means that the applicant has been told. This only
        /// silences a warning of the author report. It proves no delivery.
        #[serde(default)]
        tells_applicant: bool,
    },
}
registry_platform_yaml::tagged_union!(ServiceFunction);

/// Whether an office has to decide before an order.
#[derive(Debug)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub(super) enum Approval {
    /// A procedure may place this order without a decision before it.
    Unneeded(Unneeded),
    /// A procedure may place this order only after this decision.
    After(DecisionBefore),
}
registry_platform_yaml::shape_union!(Approval { scalar => Unneeded, mapping => After });

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) enum Unneeded {
    NotRequired,
}

/// The decision about the information that an order sends.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct DecisionBefore {
    /// Review offer in this service. The subject of the review comes from a role
    /// that this order takes too.
    decision: LocalId,
    /// Decision status (such as approved) that every way to this order needs.
    on_decision: LocalId,
}

/// The decision that has to come before an activity, and the role that both use.
pub(super) struct NeededDecision<'a> {
    pub decision: &'a LocalId,
    pub on_decision: &'a str,
    pub role: &'a LocalId,
}

fn refused(message: &'static str, action: &'static str, field: &str) -> CoordinatorError {
    CoordinatorError::new("pack.contract", message)
        .at("service.yaml", field)
        .suggest(action)
}

/// Bounded HTTP response schema for `service.invoke-function/v1` operations
/// generated from a `ServiceFunction` offer.
pub(super) fn response_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status", "body"],
        "properties": {
            "status": {
                "type": "integer",
                "minimum": 200,
                "maximum": 499
            },
            "body": {
                "type": "object"
            }
        }
    })
}

impl ServiceFunction {
    /// The disposition offer that authorizes the call.
    pub(super) fn after(&self) -> Option<&LocalId> {
        match self {
            Self::AfterDisposition { after, .. } => Some(after),
            Self::Order { .. } => None,
        }
    }

    /// Fields of an order and where each comes from.
    pub(super) fn request(&self) -> Option<&BTreeMap<FieldName, Source>> {
        match self {
            Self::AfterDisposition { .. } => None,
            Self::Order { request, .. } => Some(request),
        }
    }

    /// Role an accepted order supplies.
    pub(super) fn receipt(&self) -> Option<&LocalId> {
        match self {
            Self::AfterDisposition { .. } => None,
            Self::Order { receipt, .. } => Some(receipt),
        }
    }

    /// What the service says about a decision before an order.
    pub(super) fn approval(&self) -> Option<&Approval> {
        match self {
            Self::AfterDisposition { .. } => None,
            Self::Order { approval, .. } => approval.as_ref(),
        }
    }

    /// Whether an accepted result says that the applicant has been told.
    pub(super) fn tells_applicant(&self) -> bool {
        match self {
            Self::AfterDisposition {
                tells_applicant, ..
            }
            | Self::Order {
                tells_applicant, ..
            } => *tells_applicant,
        }
    }

    pub(super) fn refusals(&self) -> &[String] {
        match self {
            Self::AfterDisposition { refusals, .. } | Self::Order { refusals, .. } => refusals,
        }
    }

    /// Request fields that an author predicts and the function must return.
    pub(super) fn sent_fields(&self) -> Vec<&str> {
        match self.request() {
            Some(request) => request.keys().map(|key| key.0.as_str()).collect(),
            None => REFERENCE_FIELDS.to_vec(),
        }
    }

    /// Fields of an accepted receipt that the procedure keeps.
    pub(super) fn receipt_fields(&self) -> Vec<&str> {
        let mut fields = vec![RECEIPT_ID];
        if self.after().is_some() {
            fields.extend(REFERENCE_FIELDS);
        }
        fields
    }

    /// Closed typed receipt schema accepted on HTTP 200.
    pub(super) fn receipt_schema(&self) -> Value {
        let mut properties = json!({RECEIPT_ID: {"type": "string", "format": "uuid"}});
        if self.after().is_some() {
            properties["recordId"] = json!({"type": "string", "format": "uuid"});
            properties["revision"] = json!({"type": "string", "pattern": "^[1-9][0-9]*$"});
        }
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": self.receipt_fields(),
            "properties": properties,
        })
    }
}

impl CoordinatorService {
    /// A service function has two exits (`next` and `refused`). Only an order
    /// supplies a role, on `next`. A receipt proves only the function response.
    pub(super) fn function_exits(&self, offer: &Offer) -> Result<Vec<String>> {
        let Some((func, _)) = offer
            .function
            .as_ref()
            .zip(self.operations.get(&offer.operation))
            .filter(|(_, op)| {
                op.uses == Uses::InvokeServiceFunction
                    && op.service_function.is_some()
                    && op.action.is_none()
                    && op.path.is_none()
                    && op.response_schema.is_none()
                    && op.completions.is_empty()
                    && offer.kind == Work::Action
                    && offer.query.is_empty()
                    && offer.decision.is_none()
                    && offer.ask().is_none()
                    && offer.classification.is_none()
                    && offer.expose.is_none()
                    && offer.record.is_none()
                    && offer.disposition.is_none()
            })
        else {
            return Err(refused(
                "A service function activity needs kind action, a function block and an operation using service.invoke-function/v1 with serviceFunction.",
                "Declare uses: service.invoke-function/v1, connection and serviceFunction on the operation. Remove query, decision, question, review, classification, expose, record and disposition.",
                "/function",
            ));
        };
        match func {
            ServiceFunction::AfterDisposition { after, .. } => self.check_after(offer, after)?,
            ServiceFunction::Order {
                request,
                receipt,
                approval,
                ..
            } => {
                self.check_order(offer, request, receipt)?;
                if let Some(Approval::After(decided)) = approval {
                    self.check_approval(offer, decided)?;
                }
            }
        }
        let refusals = func.refusals();
        if refusals.is_empty() || refusals.len() > 32 {
            return Err(refused(
                "Declare between 1 and 32 business refusal codes in function.refusals.",
                "List each finite refusal code that routes this function to refused.",
                "/function/refusals",
            ));
        }
        let mut seen = BTreeSet::new();
        for code in refusals {
            if crate::protocol::DeclaredRefusal::new(code).is_none() || !seen.insert(code.as_str())
            {
                return Err(refused(
                    "Each entry in function.refusals must be a unique non-empty refusal code of at most 128 characters without control characters.",
                    "Remove duplicate, blank or control-character entries from function.refusals.",
                    "/function/refusals",
                ));
            }
        }
        Ok(vec![NEXT_EXIT.to_owned(), REFUSED_EXIT.to_owned()])
    }

    /// An order sends only declared input fields and supplies only its receipt.
    fn check_order(
        &self,
        offer: &Offer,
        request: &BTreeMap<FieldName, Source>,
        receipt: &LocalId,
    ) -> Result<()> {
        if request.is_empty() {
            return Err(refused(
                "An order must send at least one field.",
                "List each field to send in function.request.",
                "/function/request",
            ));
        }
        self.check_fields(offer, request)
            .map_err(|error| error.at("service.yaml", "/function/request"))?;
        if request.keys().any(|key| key.0 == RECEIPT_ID) {
            return Err(refused(
                "An order cannot send receiptId. The service returns its own receiptId.",
                "Use another name for this request field.",
                "/function/request",
            ));
        }
        // The disposition form sends only the posted reference. An order must
        // not become a second way to release the same reviewed record.
        let guarded = self.offers.values().any(|other| {
            other.disposition.as_ref().is_some_and(|disp| {
                let record = other.inputs.get(&disp.record);
                offer.inputs.values().any(|role| Some(role) == record)
            })
        });
        if guarded {
            return Err(refused(
                "This service records a reviewed disposition for an input of this order.",
                "Use type: after-disposition with that disposition, or order from a role that no disposition uses.",
                "/function/request",
            ));
        }
        let role = self
            .role(receipt)
            .and_then(|role| record(role, false).map(|()| role))
            .map_err(|error| error.at("service.yaml", "/function/receipt"))?;
        let id = &role["properties"][RECEIPT_ID];
        // A stricter rule than the checked receipt would reach later work unproven.
        let plain = id.as_object().is_some_and(|id| {
            id.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "type" | "format" | "title" | "description" | "examples" | "$comment"
                )
            })
        });
        if role["additionalProperties"] != false
            || role["required"] != json!([RECEIPT_ID])
            || role["properties"].as_object().map(|fields| fields.len()) != Some(1)
            || id["type"] != "string"
            || id["format"] != "uuid"
            || !plain
        {
            return Err(refused(
                "The receipt role of an order must be a closed record with only receiptId, a uuid.",
                "Require receiptId with type: string and format: uuid. Read the outcome of the work with a separate activity.",
                "/function/receipt",
            ));
        }
        Ok(())
    }

    /// The named decision is one of this service, about an input of the order.
    fn check_approval(&self, offer: &Offer, decided: &DecisionBefore) -> Result<()> {
        let review = self.offers.get(&decided.decision);
        let review = review.and_then(|review| Some((review, review.ask()?)));
        let Some((review, ask)) = review.filter(|(_, ask)| ask.purpose == Purpose::Approval) else {
            return Err(refused(
                "function.approval.decision must name a decision of this service. An answer to a question is not an approval.",
                "Set it to an ask-for-decision activity declared in this service, or write approval: not-required.",
                "/function/approval/decision",
            ));
        };
        if !ask
            .results()
            .any(|status| status == decided.on_decision.as_str())
        {
            return Err(refused(
                "function.approval.onDecision must name one of the review's declared decision statuses.",
                "Use a status declared in the review's decisions (such as approved).",
                "/function/approval/onDecision",
            ));
        }
        let subject = ask.subject_role(review);
        if subject.is_none_or(|role| offer.inputs.values().all(|input| input != role)) {
            return Err(refused(
                "The order takes no input that the named decision is about.",
                "Give the order the role that supplies the id, version and digest of the review's subject.",
                "/function/approval/decision",
            ));
        }
        Ok(())
    }

    fn check_after(&self, offer: &Offer, after: &LocalId) -> Result<()> {
        if offer.inputs.len() != 1 {
            return Err(refused(
                "A service function activity takes only the single reviewed record role.",
                "Declare exactly one input slot holding the same record role as the preceding disposition.",
                "/inputs",
            ));
        }
        let record_role = offer
            .inputs
            .values()
            .next()
            .expect("checked single input slot");
        let Some((after_offer, disp)) = self
            .offers
            .get(after)
            .and_then(|candidate| candidate.disposition.as_ref().map(|disp| (candidate, disp)))
        else {
            return Err(refused(
                "function.after must name a reviewed BReg disposition offer in this service.",
                "Set function.after to a disposition activity declared in this service.",
                "/function/after",
            ));
        };
        if after_offer.inputs.get(&disp.record) != Some(record_role) {
            return Err(refused(
                "The service function and its preceding disposition must take the exact same record role.",
                "Use the preceding disposition's record role as this activity's single input.",
                "/function/after",
            ));
        }
        Ok(())
    }
}

impl InstalledOffer<'_> {
    pub(super) fn service_function(&self) -> Option<&ServiceFunction> {
        self.work.function.as_ref()
    }

    /// The disposition that must directly precede this service function.
    pub(super) fn after(&self) -> Option<&LocalId> {
        self.service_function()?.after()
    }

    /// The decision that the service requires before this order.
    pub(super) fn needed_decision(&self) -> Option<NeededDecision<'_>> {
        let Approval::After(decided) = self.service_function()?.approval()? else {
            return None;
        };
        let review = self.service.offers.get(&decided.decision)?;
        Some(NeededDecision {
            decision: &decided.decision,
            on_decision: decided.on_decision.as_str(),
            role: review.ask()?.subject_role(review)?,
        })
    }

    pub(super) fn service_function_name(&self) -> Result<&str> {
        self.read()
            .service_function
            .as_ref()
            .map(LocalId::as_str)
            .ok_or_else(|| invalid("The service function operation needs a serviceFunction name."))
    }

    pub(super) fn after_disposition(
        &self,
        func: &ServiceFunction,
    ) -> Result<(&Offer, &Disposition)> {
        func.after()
            .and_then(|after| self.service.offers.get(after))
            .and_then(|offer| offer.disposition.as_ref().map(|disp| (offer, disp)))
            .ok_or_else(|| invalid("The service function names an unknown disposition offer."))
    }

    pub(super) fn after_result_key(&self, func: &ServiceFunction) -> Result<String> {
        let (after_offer, _) = self.after_disposition(func)?;
        let action = self
            .service
            .operations
            .get(&after_offer.operation)
            .and_then(|op| op.action.as_ref())
            .ok_or_else(|| invalid("The preceding disposition needs a pinned BReg Action."))?;
        Ok(self.service.resolve_action(action)?.result_key)
    }

    pub(super) fn describe_function(&self, func: &ServiceFunction) -> Result<Value> {
        let service_function = self.service_function_name()?;
        let Some(after) = func.after() else {
            let mut entry = json!({
                "serviceFunction": service_function,
                "request": self.request_rows(),
                "receipt": func.receipt(),
                "refusals": func.refusals(),
                "receiptProves": "order-accepted-only",
            });
            if let Some(Approval::Unneeded(word)) = func.approval() {
                entry["approval"] = json!(word);
            }
            if let Some(needed) = self.needed_decision() {
                entry["decision"] = json!(format!("{}.{}", self.alias, needed.decision));
                entry["onDecision"] = json!(needed.on_decision);
            }
            return Ok(entry);
        };
        let (_, disp) = self.after_disposition(func)?;
        Ok(json!({
            "serviceFunction": service_function,
            "after": format!("{}.{after}", self.alias),
            "decision": format!("{}.{}", self.alias, disp.decision),
            "onDecision": disp.on_decision,
            "refusals": func.refusals(),
            "receiptProves": "function-receipt-only",
        }))
    }

    /// Draft input mapping recording the exact three posted-disposition
    /// references passed to the service function, with zero reviewed record facts.
    pub(super) fn function_draft_input(
        &self,
        func: &ServiceFunction,
        disp_id: &str,
    ) -> Result<Value> {
        let result_key = self.after_result_key(func)?;
        Ok(json!({
            "type": "fields",
            "fields": {
                "recordId": {
                    "type": "step",
                    "step": disp_id,
                    "path": format!("/results/{result_key}/recordId"),
                },
                "revision": {
                    "type": "step",
                    "step": disp_id,
                    "path": format!("/results/{result_key}/revision"),
                },
                "applicationId": {
                    "type": "step",
                    "step": disp_id,
                    "path": "/applicationId",
                }
            }
        }))
    }
}

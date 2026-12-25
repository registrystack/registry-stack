// SPDX-License-Identifier: Apache-2.0

//! What an activation changes for work that is already open and that nothing
//! else in its plan names.
//!
//! An open case goes on when the register gets a hook that only informs, and
//! when a rule around an Action changes but the Action does not. The person
//! who activates the package decides whether that is right, so the plan names
//! both: each receiver with every field it newly gets, and each such Action.

use serde::Serialize;

use crate::action_continuation::{changed_rules_around_actions, WriteRules};
use crate::contract::{Classification, HookSource};
use crate::model::{CompiledEventDelivery, CompiledEventOwner, CompiledRegistry};
use crate::package::VerifiedPredecessorPackage;

/// The changes of one activation that reach open work without stopping it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationNotice {
    /// The Actions that stay the same while their grant or a rule around their
    /// write changes for a profile that may use them before and after.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed_rules_around_actions: Vec<String>,
    /// The hooks that send a receiver something it did not get before.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_hook_receivers: Vec<NewHookReceiver>,
    /// Whether the active package states its rules in a form this release
    /// does not read. No Action is named then, and every receiver is.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub active_rules_unreadable: bool,
}

/// One hook and what it newly sends to its destination.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewHookReceiver {
    pub destination_id: String,
    /// What the hook belongs to: a Record type, a Proposal Action or a
    /// statistical dataset.
    pub owner: CompiledEventOwner,
    pub hook: String,
    /// The Record fields this destination did not get from this hook before.
    /// A notice about a read, a Proposal or a statistical release holds none.
    pub fields: Vec<SentField>,
    /// The access profiles whose reads this destination did not hear of from
    /// this hook before. It gets who read which Record, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_by: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SentField {
    pub field: String,
    pub classification: Classification,
}

impl ActivationNotice {
    /// Compares `candidate` with the active package, which `None` says could
    /// not be verified.
    pub(crate) fn read(
        active: Option<&VerifiedPredecessorPackage>,
        candidate: &CompiledRegistry,
    ) -> Self {
        Self::between(active.and_then(WriteRules::archived).as_ref(), candidate)
    }

    fn between(active: Option<&WriteRules<'_>>, candidate: &CompiledRegistry) -> Self {
        Self {
            changed_rules_around_actions: active
                .map(|active| changed_rules_around_actions(active, candidate))
                .unwrap_or_default(),
            new_hook_receivers: candidate
                .event_deliveries()
                .deliveries
                .iter()
                .filter_map(|delivery| new_receiver(active, delivery, candidate))
                .collect(),
            active_rules_unreadable: active.is_none(),
        }
    }
}

/// What `delivery` sends that its destination did not get from the same hook
/// before. A hook with another trigger, or with another condition where it had
/// one, also sends at times it did not, so all its fields count.
fn new_receiver(
    active: Option<&WriteRules<'_>>,
    delivery: &CompiledEventDelivery,
    candidate: &CompiledRegistry,
) -> Option<NewHookReceiver> {
    let destination_id = delivery.destination_id.clone()?;
    let before = active.and_then(|active| {
        active.deliveries().iter().find(|before| {
            before.id == delivery.id
                && before.destination_id == delivery.destination_id
                && before.owner == delivery.owner
                && (before.when.is_none() || before.when == delivery.when)
        })
    });
    let heard_before = active
        .filter(|_| before.is_some())
        .and_then(|active| declared_hook(active, delivery));
    let read_by = declared_hook(&WriteRules::compiled(candidate), delivery)
        .into_iter()
        .flat_map(|hook| hook.profiles.iter())
        .filter(|profile| heard_before.is_none_or(|hook| !hook.profiles.contains(profile.as_str())))
        .cloned()
        .collect::<Vec<_>>();
    let declared = match &delivery.owner {
        CompiledEventOwner::RecordType { record_type, .. } => candidate
            .entities()
            .get(record_type)
            .map(|entity| &entity.fields),
        CompiledEventOwner::ProposalAction { .. }
        | CompiledEventOwner::StatisticalDataset { .. } => None,
    };
    let fields = delivery
        .projection_fields
        .iter()
        .filter(|field| before.is_none_or(|before| !before.projection_fields.contains(field)))
        .map(|field| SentField {
            field: field.clone(),
            // The compiler proves that the type has each field. The ceiling
            // of the hook is never below the classification of one.
            classification: declared
                .and_then(|fields| fields.get(field))
                .map_or(delivery.classification_ceiling, |field| {
                    field.classification
                }),
        })
        .collect::<Vec<_>>();
    (before.is_none() || !fields.is_empty() || !read_by.is_empty()).then(|| NewHookReceiver {
        destination_id,
        owner: delivery.owner.clone(),
        hook: delivery.event_id.clone(),
        fields,
        read_by,
    })
}

/// The declaration of a Record type's hook. The delivery does not say whose
/// reads it reports.
fn declared_hook<'a>(
    rules: &WriteRules<'a>,
    delivery: &CompiledEventDelivery,
) -> Option<&'a HookSource> {
    let CompiledEventOwner::RecordType { record_type, .. } = &delivery.owner else {
        return None;
    };
    rules
        .record_type(record_type)?
        .hooks
        .get(&delivery.event_id)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::action_continuation::tests::{compile, project, push, with_field};

    fn notice(before: &Value, after: &Value) -> Value {
        let before = compile(before);
        serde_json::to_value(ActivationNotice::between(
            Some(&WriteRules::compiled(&before)),
            &compile(after),
        ))
        .expect("the notice serializes")
    }

    fn hook(project: &mut Value) -> &mut Value {
        &mut project["recordTypes"]["site"]["hooks"][0]
    }

    fn receiver(destination: &str, trigger: &str, hook: &str, fields: Value) -> Value {
        json!({"newHookReceivers": [{
            "destinationId": destination,
            "owner": {"type": "record-type", "recordType": "site", "trigger": trigger},
            "hook": hook,
            "fields": fields
        }]})
    }

    #[test]
    fn a_new_hook_names_its_receiver_and_each_field() {
        let mut after = project();
        after["recordTypes"]["site"]["fields"][1]["classification"] = json!("restricted");
        let before = after.clone();
        push(
            &mut after["recordTypes"]["site"]["hooks"],
            json!({"id": "registered", "phase": "after", "trigger": "created",
                "projection": ["area", "name"],
                "handler": {"type": "url", "destinationId": "ministry"}}),
        );
        assert_eq!(
            notice(&before, &after),
            receiver(
                "ministry",
                "created",
                "registered",
                json!([{"field": "area", "classification": "restricted"},
                    {"field": "name", "classification": "internal"}])
            )
        );
    }

    /// The hook of the project sends the name of each new site to a partner.
    #[test]
    fn a_changed_hook_names_only_what_it_newly_sends() {
        let named = |field: &str| json!([{"field": field, "classification": "internal"}]);
        type Change = fn(&mut Value);
        let changes: [(&str, Change, Value); 7] = [
            ("nothing", |_| {}, json!({})),
            (
                "one field more",
                |project| hook(project)["projection"] = json!(["name", "area"]),
                receiver("partner", "created", "created", named("area")),
            ),
            (
                "another field only",
                |project| hook(project)["projection"] = json!(["area"]),
                receiver("partner", "created", "created", named("area")),
            ),
            (
                "another receiver",
                |project| hook(project)["handler"]["destinationId"] = json!("ministry"),
                receiver("ministry", "created", "created", named("name")),
            ),
            (
                "another trigger",
                |project| hook(project)["trigger"] = json!("patched"),
                receiver("partner", "patched", "created", named("name")),
            ),
            (
                "a condition where it had none",
                |project| {
                    hook(project)["when"] = json!({"after": {"field": "area", "equals": "north"}})
                },
                json!({}),
            ),
            (
                "no hook",
                |project| project["recordTypes"]["site"]["hooks"] = json!([]),
                json!({}),
            ),
        ];
        for (name, change, expected) in changes {
            let mut after = project();
            change(&mut after);
            assert_eq!(notice(&project(), &after), expected, "{name}");
        }
        // Without its condition, the hook sends what it left out before.
        let mut conditional = project();
        hook(&mut conditional)["when"] = json!({"after": {"field": "area", "equals": "north"}});
        assert_eq!(
            notice(&conditional, &project()),
            receiver("partner", "created", "created", named("name"))
        );
    }

    /// A hook on reads sends no Record value, but who read which Record.
    #[test]
    fn a_hook_on_reads_names_whose_reads_it_newly_reports() {
        let reported = |profiles: Value| {
            let mut project = project();
            let site = &mut project["recordTypes"]["site"];
            site["accessLog"] = json!({"subjectField": "name"});
            if profiles != json!([]) {
                push(
                    &mut site["hooks"],
                    json!({"id": "read", "phase": "after", "trigger": "read",
                        "profiles": profiles, "projection": [],
                        "handler": {"type": "url", "destinationId": "ministry"}}),
                );
            }
            project
        };
        let expected = |profiles: Value| {
            let mut notice = receiver("ministry", "read", "read", json!([]));
            notice["newHookReceivers"][0]["readBy"] = profiles;
            notice
        };
        for (before, after, newly) in [
            (json!([]), json!(["clerk"]), Some(json!(["clerk"]))),
            (
                json!(["clerk"]),
                json!(["auditor", "clerk"]),
                Some(json!(["auditor"])),
            ),
            (json!(["auditor", "clerk"]), json!(["clerk"]), None),
        ] {
            assert_eq!(
                notice(&reported(before.clone()), &reported(after.clone())),
                newly.map_or(json!({}), expected),
                "{before} to {after}"
            );
        }
    }

    #[test]
    fn a_harmless_field_needs_no_notice_and_a_rule_names_the_action() {
        assert_eq!(
            notice(&project(), &with_field(project(), "note")),
            json!({})
        );
        let mut ruled = project();
        ruled["project"]["timezone"] = json!("Asia/Colombo");
        assert_eq!(
            notice(&project(), &ruled),
            json!({"changedRulesAroundActions": ["register-site"]})
        );
    }

    /// Nothing can be compared, so nothing is left out.
    #[test]
    fn an_unreadable_active_package_names_every_receiver() {
        let mut expected = receiver(
            "partner",
            "created",
            "created",
            json!([{"field": "name", "classification": "internal"}]),
        );
        expected["activeRulesUnreadable"] = json!(true);
        assert_eq!(
            serde_json::to_value(ActivationNotice::read(None, &compile(&project())))
                .expect("the notice serializes"),
            expected
        );
    }
}

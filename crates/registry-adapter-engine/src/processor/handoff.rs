// SPDX-License-Identifier: Apache-2.0

//! A private comparison value that never comes from the follow-up request.

use registry_adapter_core::{ErrorClass, Expression, HandoffSlot, HandoffStep};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::component::http::uri::{encode_path_segment, percent_encode};
use crate::evidence::EvidenceLookup;
use crate::exchange::Exchange;
use crate::route::{Flow, RouteFailure, Run};

/// Kept outside the script exchange, never logged or serialized. A
/// credential refresh repeats the check against this same original fact.
pub(crate) struct Guard {
    slot: HandoffSlot,
    reference: String,
}

fn refused() -> RouteFailure {
    let mut error = RouteFailure::of(ErrorClass::DisclosureViolation);
    error.code = Some("adapter.source.handoff");
    error
}

pub(crate) fn run(run: &mut Run<'_, '_>, binding: &HandoffStep) -> Result<Flow, RouteFailure> {
    let Some(guard) = Guard::isolate(binding, &mut run.exchange)? else {
        return Ok(Flow::Stop);
    };
    let output = run.eval_required(&Expression::Rhai(binding.helper.clone()))?;
    guard.install(binding, &mut run.exchange, output)?;
    run.handoff = Some(guard);
    Ok(Flow::Continue)
}

impl Guard {
    fn isolate(
        binding: &HandoffStep,
        exchange: &mut Exchange,
    ) -> Result<Option<Self>, RouteFailure> {
        let lookup = EvidenceLookup::deserialize(&exchange.message.body).map_err(|_| refused())?;
        let EvidenceLookup::Matched { facts } = lookup else {
            return Ok(None);
        };
        let reference = facts
            .get(&binding.from)
            .and_then(Value::as_str)
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 256
                    && id.trim() == *id
                    && !id.chars().any(char::is_control)
            })
            .ok_or_else(refused)?
            .to_owned();
        // Even the pinned helper sees only this one fact and the two
        // declared names. Discard *all* user-visible state at both edges.
        exchange.replace_visible_state(json!({"facts":{(&binding.from):reference}}));
        exchange.set_property("transfer", json!({"from":binding.from,"to":binding.to}));
        Ok(Some(Self {
            slot: binding.slot.clone(),
            reference,
        }))
    }

    fn install(
        &self,
        binding: &HandoffStep,
        exchange: &mut Exchange,
        output: Value,
    ) -> Result<(), RouteFailure> {
        if output != json!({(&binding.to):self.reference}) {
            return Err(refused());
        }
        exchange.replace_visible_state(output);
        Ok(())
    }

    /// Check the actual encoded relative request, independently of the
    /// property or Rhai expression that built it. No auth or logging here.
    pub(crate) fn verify(
        &self,
        template: &str,
        link: &str,
        body: Option<&[u8]>,
    ) -> Result<(), RouteFailure> {
        let (path, query) = link.split_once('?').unwrap_or((link, ""));
        let matches = match &self.slot {
            HandoffSlot::Path(name) => {
                let segment = encode_path_segment(&self.reference).ok_or_else(refused)?;
                let placeholder = format!("{{{{{name}}}}}");
                // Replace once. Even an invalid repeated placeholder in an
                // unchecked template cannot justify a second disclosure.
                template.contains(&placeholder)
                    && path == template.replacen(&placeholder, &segment, 1)
            }
            HandoffSlot::Query(name) => {
                let key = percent_encode(name);
                let mut matches = query
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .filter(|(k, _)| *k == key);
                matches
                    .next()
                    .is_some_and(|(_, v)| v == percent_encode(&self.reference))
                    && matches.next().is_none()
            }
            HandoffSlot::Body(pointer) => {
                let object: Value =
                    serde_json::from_slice(body.ok_or_else(refused)?).map_err(|_| refused())?;
                object.pointer(pointer).and_then(Value::as_str) == Some(self.reference.as_str())
            }
        };
        matches.then_some(()).ok_or_else(refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn binding(slot: Value) -> HandoffStep {
        serde_json::from_value(json!({"from":"record_id", "to":"recordId", "slot":slot,
            "helper":{"file":"scripts/follow.rhai","entrypoint":"next_inputs"}}))
        .unwrap()
    }

    #[test]
    fn handoff_isolates_even_unexpected_first_stage_state_and_checks_helper_output() {
        let step = binding(json!({"path":"record"}));
        let mut exchange = Exchange::new("test".into());
        exchange
            .message
            .set_header("x-unexpected", json!("private"));
        exchange.set_property("original", json!("private"));
        exchange.message.body =
            json!({"lookup":"matched","facts":{"record_id":"HH-008","extra":"private"}});
        let guard = Guard::isolate(&step, &mut exchange).unwrap().unwrap();
        assert_eq!(
            exchange.as_script_value(),
            json!({
                "headers":{}, "properties":{"transfer":{"from":"record_id","to":"recordId"}},
                "body":{"facts":{"record_id":"HH-008"}}
            })
        );
        for invalid in [
            json!({"recordId":"HH-007"}),
            json!({"recordId":"HH-008","extra":true}),
            json!("HH-008"),
        ] {
            assert!(guard.install(&step, &mut exchange, invalid).is_err());
        }
        guard
            .install(&step, &mut exchange, json!({"recordId":"HH-008"}))
            .unwrap();
        assert_eq!(
            exchange.as_script_value(),
            json!({"body":{"recordId":"HH-008"},"headers":{},"properties":{}})
        );
        for invalid in [
            json!(null),
            json!(7),
            json!(["HH-008"]),
            json!(""),
            json!(" HH-008"),
            json!("a".repeat(257)),
        ] {
            exchange.message.body = json!({"lookup":"matched","facts":{"record_id":invalid}});
            assert!(Guard::isolate(&step, &mut exchange).is_err());
        }
        for lookup in ["no-match", "ambiguous", "unresolved"] {
            exchange.message.body = json!({"lookup":lookup});
            assert!(Guard::isolate(&step, &mut exchange).unwrap().is_none());
            assert_eq!(exchange.message.body, json!({"lookup":lookup}));
        }
    }

    #[test]
    fn handoff_compares_rendered_path_query_and_post_on_every_attempt() {
        for (slot, template, link, body) in [
            (
                json!({"path":"record"}),
                "/records/{{record}}/members",
                "/records/HH-008/members",
                "",
            ),
            (
                json!({"query":"id"}),
                "/records",
                "/records?fixed=1&id=HH-008",
                "",
            ),
            (
                json!({"body":"/query/clauses/0/trackingId/term"}),
                "/records",
                "/records",
                r#"{"query":{"clauses":[{"trackingId":{"term":"HH-008"}}]}}"#,
            ),
        ] {
            let guard = Guard {
                slot: binding(slot).slot,
                reference: "HH-008".into(),
            };
            for attempt in ["HH-008", "HH-007", "HH-008,HH-007", "HH-008&id=HH-008", ""] {
                let path = link.replace("HH-008", attempt);
                let bytes = body.replace("HH-008", attempt);
                let checked = guard.verify(
                    template,
                    &path,
                    (!bytes.is_empty()).then_some(bytes.as_bytes()),
                );
                assert_eq!(checked.is_ok(), attempt == "HH-008");
                if let Err(error) = checked {
                    assert!(!format!("{error:?}").contains("HH-00"));
                }
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The opt-in profile for one typed transfer between two Evidence reads.

use crate::{
    walk_steps, AdapterPack, ComponentKind, Expression, HandoffSlot, HandoffStep, HttpMethod,
    SendComponent, Step, ToParameters,
};

/// Check the same opt-in contract in the pack checker and the embedded
/// compiler. Existing routes without a handoff retain their full language.
pub fn check_handoff_steps(
    pack: &AdapterPack,
    steps: &[Step],
    evidence_entry: bool,
) -> Result<(), &'static str> {
    let Some((index, binding)) = steps.iter().enumerate().find_map(|(i, step)| match step {
        Step::Handoff(binding) => Some((i, binding)),
        _ => None,
    }) else {
        let mut result = Ok(());
        walk_steps(steps, &mut |step, _| {
            if matches!(step, Step::Handoff(_)) {
                result = Err("handoff cannot be nested");
            }
        });
        return result;
    };
    if !evidence_entry {
        return Err("handoff requires an Evidence source entry point");
    }
    if !field(&binding.from) || !field(&binding.to) {
        return Err("handoff requires two simple field names");
    }
    read(pack, &steps[..index])?;
    let (prepare, parameters) = read(pack, &steps[index + 1..])?;
    if !bound(binding, prepare, parameters) {
        return Err("the follow-up must bind the isolated input to one declared request slot");
    }
    Ok(())
}

fn field(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

// There is no branch around the checks, no catch, and no third read.
// Both selections must go through a pinned envelope and extractor.
fn read<'a>(
    pack: &AdapterPack,
    steps: &'a [Step],
) -> Result<(&'a [Step], &'a ToParameters), &'static str> {
    let count = steps
        .iter()
        .take_while(|s| matches!(s, Step::SetProperty(_) | Step::SetHeader(_)))
        .count();
    let [Step::To(send), rest @ ..] = &steps[count..] else {
        return Err("each handoff stage needs one fixed HTTP read");
    };
    let params = send
        .parameters
        .as_ref()
        .filter(|p| {
            send.uri.component == SendComponent::Http
                && p.http_uri.is_none()
                && p.query_parameters.is_empty()
                && p.resume_bindings.is_empty()
                && p.path.is_some()
                && matches!(p.http_method, Some(HttpMethod::Get | HttpMethod::Post))
        })
        .ok_or("handoff needs a named fixed HTTP operation")?;
    // A host protocol could replace the checked body after rendering.
    let endpoint = pack
        .endpoints
        .get(send.uri.id.as_str())
        .filter(|e| e.component == ComponentKind::Http && e.host_protocol.is_none())
        .ok_or("handoff needs a declared HTTP endpoint without a host protocol")?;
    let operation = params
        .operation
        .as_ref()
        .and_then(|id| {
            endpoint
                .operations
                .iter()
                .find(|operation| operation.id.as_str() == id.as_str())
        })
        .ok_or("handoff must name an operation declared on this endpoint")?;
    if params.http_method == Some(HttpMethod::Post) && !operation.safe_upstream {
        return Err("handoff POST must name a read-only operation declared safeUpstream");
    }
    if !params.throw_exception_on_failure
        || params.ok_status_code_range.as_deref().is_some_and(|range| {
            !range.split(',').all(|token| {
                crate::checks::status_bounds(token)
                    .is_ok_and(|codes| *codes.start() >= 200 && *codes.end() < 300)
            })
        })
    {
        return Err("handoff reads must reject HTTP failures and accept only 2xx responses");
    }
    if !matches!(
        rest,
        [Step::ValidateSchema(_), Step::SetBody(Expression::Rhai(_))]
            | [
                Step::SetBody(Expression::Rhai(_)),
                Step::ValidateSchema(_),
                Step::SetBody(Expression::Rhai(_))
            ]
    ) {
        return Err("each handoff reply needs a pinned schema and lookup script");
    }
    Ok((&steps[..count], params))
}

fn bound(binding: &HandoffStep, prepare: &[Step], params: &ToParameters) -> bool {
    let input = Expression::JsonPath(format!("$.{}", binding.to));
    // All business input after the boundary comes from the fresh body.
    if !prepare.iter().all(|step| match step {
        Step::SetProperty(property) => property.value == input,
        Step::SetHeader(header) => matches!(header.value, Expression::Constant(_)),
        _ => false,
    }) {
        return false;
    }
    let from_input = |value: &Expression| match value {
        Expression::ExchangeProperty(name) => prepare
            .iter()
            .any(|s| matches!(s, Step::SetProperty(p) if &p.name == name)),
        _ => value == &input,
    };
    if !params.query.iter().all(|(name, value)| {
        matches!(value, Expression::Constant(v) if v.is_string() || v.is_boolean() || v.is_number())
            || matches!(&binding.slot, HandoffSlot::Query(key) if key == name.as_str())
    }) {
        return false;
    }
    match &binding.slot {
        HandoffSlot::Path(name) => {
            let path = params.path.as_deref().unwrap_or_default();
            let placeholder = format!("{{{{{name}}}}}");
            params.http_method == Some(HttpMethod::Get)
                && params.body.is_none()
                && params.path_parameters.len() == 1
                && params.path_parameters.get(name).is_some_and(from_input)
                && path.matches(&placeholder).count() == 1
                && path.split('/').any(|segment| segment == placeholder)
        }
        HandoffSlot::Query(name) => {
            params.http_method == Some(HttpMethod::Get)
                && params.body.is_none()
                && params.path_parameters.is_empty()
                && params
                    .query
                    .iter()
                    .any(|(key, value)| key.as_str() == name && from_input(value))
        }
        HandoffSlot::Body(pointer) => {
            params.http_method == Some(HttpMethod::Post)
                && params.path_parameters.is_empty()
                && matches!(params.body, Some(Expression::Rhai(_)))
                && pointer.len() <= 512
                && pointer.starts_with('/')
                && pointer
                    .split('/')
                    .skip(1)
                    .all(|s| !s.is_empty() && !s.contains('~') && !s.chars().any(char::is_control))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Step;
    use serde_json::json;

    #[test]
    fn path_binding_allows_only_one_whole_segment() {
        let binding = serde_json::from_value(json!({
            "from":"person_id","to":"id","slot":{"path":"id"},
            "helper":{"file":"follow.rhai","entrypoint":"next_inputs"}
        }))
        .unwrap();
        for (path, valid) in [
            ("/records/{{id}}", true),
            ("/records/copy-{{id}}", false),
            ("/records/{{id}}/copy-{{id}}", false),
            ("/records/{{id}}/{{id}}", false),
        ] {
            let params = serde_json::from_value(json!({"path":path,"httpMethod":"GET",
                "pathParameters":{"id":{"jsonpath":"$.id"}}}))
            .unwrap();
            assert_eq!(super::bound(&binding, &[], &params), valid, "{path}");
        }
    }

    #[test]
    fn handoff_requires_a_direct_binding_between_two_checked_reads() {
        let lookup = json!({"setBody":{"rhai":{"file":"check.rhai","entrypoint":"lookup"}}});
        let schema = json!({"validateSchema":{"path":"response.json","digest":format!("sha256:{}", "0".repeat(64))}});
        let steps = json!([
            {"to":{"uri":"http:register","parameters":{"operation":"lookup","httpMethod":"GET","path":"/resolve"}}},
            schema,lookup,
            {"handoff":{"from":"record_id","to":"id","slot":{"query":"record"},
                "helper":{"file":"follow.rhai","entrypoint":"next_inputs"}}},
            {"setProperty":{"name":"selected","value":{"jsonpath":"$.id"}}},
            {"to":{"uri":"http:register","parameters":{"operation":"lookup","httpMethod":"GET","path":"/records",
                "query":{"record":{"exchangeProperty":"selected"},"scope":{"constant":"local"}}}}},
            schema,lookup
        ]);
        let pack = serde_json::from_value(json!({
            "id":"pack","version":"1","testedVersions":[],
            "endpoints":[{"id":"register","component":"http","authentication":{"type":"none"},
                "maximumResponseBytes":4096,"attemptTimeoutMilliseconds":1000,"testedVersions":[],
                "operations":[{"id":"lookup"}]}]
        }))
        .unwrap();
        let check = |wire, entry| {
            let steps: Vec<Step> = serde_json::from_value(wire).unwrap();
            super::check_handoff_steps(&pack, &steps, entry)
        };
        assert_eq!(check(steps.clone(), true), Ok(()));
        assert!(check(steps.clone(), false).is_err());
        let mut unsafe_post = steps.clone();
        unsafe_post[0]["to"]["parameters"]["httpMethod"] = json!("POST");
        assert!(check(unsafe_post, true).is_err());
        for clause in [
            json!({"errorHandler":{"noErrorHandler":{}}}),
            json!({"onException":{"exception":["upstream.http"]}}),
        ] {
            let mut guarded = steps.clone();
            guarded.as_array_mut().unwrap().insert(0, clause);
            assert!(check(guarded, true).is_err());
        }
        for read in [0, 5] {
            let mut narrowed = steps.clone();
            narrowed[read]["to"]["parameters"]["okStatusCodeRange"] = json!("200, 202-203");
            assert!(check(narrowed, true).is_ok());
            for (option, value) in [
                ("throwExceptionOnFailure", json!(false)),
                ("okStatusCodeRange", json!("200,404")),
                ("okStatusCodeRange", json!("200-500")),
                ("okStatusCodeRange", json!("100-201")),
                ("okStatusCodeRange", json!("203-201")),
                ("okStatusCodeRange", json!("200,invalid")),
                ("operation", json!("not-declared")),
                ("queryParameters", json!({"extra":{"constant":"invalid"}})),
                ("resumeBindings", json!([{"name":"record","path":"$.id"}])),
            ] {
                let mut bad = steps.clone();
                bad[read]["to"]["parameters"][option] = value;
                assert!(check(bad, true).is_err(), "read {read} {option}");
            }
        }
        for (pointer, change) in [
            (
                "/5/to/parameters/query/record",
                json!({"constant":"HH-007"}),
            ),
            ("/4/setProperty/value", json!({"constant":"HH-007"})),
            ("/4/setProperty/value", json!({"jsonpath":"$.old"})),
            (
                "/5/to/parameters/query/scope",
                json!({"exchangeProperty":"original"}),
            ),
            (
                "/5/to/parameters",
                json!({"httpMethod":"GET","operation":"lookup","path":"/records/HH-007"}),
            ),
            ("/5", steps[3].clone()),
            ("/1", lookup.clone()),
            ("/6", steps[0].clone()),
        ] {
            let mut bad = steps.clone();
            *bad.pointer_mut(pointer).unwrap() = change;
            let reason = check(bad, true).expect_err(pointer);
            if pointer == "/5/to/parameters" {
                assert!(reason.contains("isolated input"), "{reason}");
            }
        }
        let mut extra = steps.clone();
        extra.as_array_mut().unwrap().push(steps[0].clone());
        assert!(check(extra, true).is_err());
        assert!(check(
            json!([{"filter":{"jsonpath":"$.matched","steps":steps}}]),
            true
        )
        .is_err());
    }
}

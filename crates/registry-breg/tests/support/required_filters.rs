// SPDX-License-Identifier: Apache-2.0

//! Bounded fixture builder for exact-byte `400 query.filter-required` Problem tests.
//!
//! Computes wire lengths independently of production helpers so integration
//! tests pin the wire contract directly without requiring public setup APIs.

use serde_json::{json, Value};

/// The 8 KiB BReg client Problem body limit.
pub const MAXIMUM_PROBLEM_BYTES: usize = 8 * 1024;
/// The compiler leaves 64 bytes spare in the client budget.
pub const MAXIMUM_FILTER_REQUIRED_BYTES: usize = MAXIMUM_PROBLEM_BYTES - 64;

const MAX_TAIL_FIELDS: usize = 32;
const MAX_FIELD_NAME_LEN: usize = 64;
const FILLER_FIELD_LEN: usize = 60;

/// An authored project fixture and its expected projected `requiredFilters`
/// wire array sized to an exact `400 query.filter-required` Problem length.
pub struct ExactProblemSizeFixture {
    pub project: Value,
    pub required_filters: Value,
}

/// Independent wire length of a complete compact `400 query.filter-required`
/// Problem carrying `required_filters` and a 32-character lowercase hex trace ID.
pub fn expected_problem_len(required_filters: &Value) -> usize {
    let problem = expected_problem(required_filters, "00000000000000000000000000000000");
    serde_json::to_vec(&problem)
        .expect("test query.filter-required Problem serializes")
        .len()
}

pub fn expected_problem(required_filters: &Value, trace_id: &str) -> Value {
    json!({
        "type": "https://id.registrystack.org/problems/registry-breg/query/filter-required",
        "title": "Bad Request",
        "status": 400,
        "detail": "The list did not carry the search criteria its access profile requires.",
        "code": "query.filter-required",
        "traceId": trace_id,
        "requiredFilters": required_filters,
    })
}

/// Build a valid `BRegProject` whose `registrar` grant on `person` produces a
/// complete `400 query.filter-required` Problem of exactly `target_bytes`.
///
/// Always uses a bounded loop and returns `Err` for impossible byte targets
/// (too small for the base fixture or above its bounded capacity).
pub fn build_exact_problem_size_fixture(
    target_bytes: usize,
) -> Result<ExactProblemSizeFixture, String> {
    let mut field_defs = Vec::new();
    let mut all_field_ids = Vec::new();
    let mut base_alternatives: Vec<(Vec<String>, Option<u32>)> = Vec::new();

    for group in 0..3 {
        let mut group_fields = Vec::with_capacity(MAX_TAIL_FIELDS);
        for index in 0..MAX_TAIL_FIELDS {
            let prefix = format!("f{group}n{index:02}");
            let id = format!("{prefix}{}", "a".repeat(FILLER_FIELD_LEN - prefix.len()));
            field_defs.push(string_field(&id));
            all_field_ids.push(id.clone());
            group_fields.push(id);
        }
        group_fields.sort();
        let minimum_length = (group == 0).then_some(4);
        base_alternatives.push((group_fields, minimum_length));
    }

    let mut tail_fields: Vec<String> = Vec::new();
    let mut matched = false;

    for tail_index in 0..MAX_TAIL_FIELDS {
        let probe_prefix = format!("z{tail_index:02}");
        let probe = format!("{probe_prefix}a");
        let mut with_probe = tail_fields.clone();
        with_probe.push(probe.clone());
        let min_size =
            expected_problem_len(&render_required_filters(&base_alternatives, &with_probe));
        if target_bytes < min_size {
            return Err(format!(
                "target {target_bytes} bytes is smaller than the minimum constructible size {min_size}"
            ));
        }
        let slack = target_bytes - min_size;
        if slack <= MAX_FIELD_NAME_LEN - probe.len() {
            let exact_len = probe.len() + slack;
            let final_id = format!(
                "{probe_prefix}{}",
                "a".repeat(exact_len - probe_prefix.len())
            );
            field_defs.push(string_field(&final_id));
            all_field_ids.push(final_id.clone());
            tail_fields.push(final_id);
            matched = true;
            break;
        }
        let filler_prefix = format!("t{tail_index:02}");
        let filler_id = format!(
            "{filler_prefix}{}",
            "a".repeat(FILLER_FIELD_LEN - filler_prefix.len())
        );
        field_defs.push(string_field(&filler_id));
        all_field_ids.push(filler_id.clone());
        tail_fields.push(filler_id);
    }

    if !matched {
        let max_size =
            expected_problem_len(&render_required_filters(&base_alternatives, &tail_fields));
        return Err(format!(
            "target {target_bytes} bytes exceeds bounded fixture capacity ({max_size} bytes)"
        ));
    }

    let required_filters = render_required_filters(&base_alternatives, &tail_fields);
    let actual_bytes = expected_problem_len(&required_filters);
    if actual_bytes != target_bytes {
        return Err(format!(
            "constructed fixture serialized to {actual_bytes} bytes instead of {target_bytes}"
        ));
    }

    let project = json!({
        "datasets": {"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "required-filters-size",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://required-filters-size.example.test"
        },
        "recordTypes": {
            "person": {
                "primaryDataset": "test-dataset",
                "route": "people",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": field_defs
            }
        },
        "accessProfiles": {
            "registrar": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": "unrestricted",
                "permissions": {
                    "records": [{
                        "recordType": "person",
                        "operations": ["list"],
                        "rowBoundaries": "unrestricted",
                        "readableFields": all_field_ids,
                        "filterableFields": all_field_ids,
                        "requiredFilters": required_filters
                    }]
                }
            }
        }
    });

    Ok(ExactProblemSizeFixture {
        project,
        required_filters,
    })
}

fn string_field(id: &str) -> Value {
    json!({
        "id": id,
        "type": "string",
        "maximumLength": 64,
        "classification": "internal"
    })
}

fn render_required_filters(base: &[(Vec<String>, Option<u32>)], tail: &[String]) -> Value {
    let mut entries = Vec::with_capacity(base.len() + usize::from(!tail.is_empty()));
    for (fields, minimum_length) in base {
        let mut entry = json!({"fields": fields});
        if let Some(minimum) = minimum_length {
            entry["minimumLength"] = json!(minimum);
        }
        entries.push(entry);
    }
    if !tail.is_empty() {
        let mut sorted_tail = tail.to_vec();
        sorted_tail.sort();
        entries.push(json!({"fields": sorted_tail}));
    }
    Value::Array(entries)
}

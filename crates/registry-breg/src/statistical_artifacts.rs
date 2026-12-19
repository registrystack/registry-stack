// SPDX-License-Identifier: Apache-2.0
//! Shared statistical-dataset metadata and OpenAPI projections.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::model::{CompiledStatisticalDataset, CompiledStatisticalPeriod};
use crate::problem::ProblemCode;
use crate::statistics::{DisclosureMethod, STATISTICS_DOCUMENT_FORMAT_V2, UNKNOWN_CODE};

#[cfg(feature = "runtime")]
pub(crate) fn statistical_dataset_metadata_entry(
    dataset: &CompiledStatisticalDataset,
    profile: &str,
) -> Option<Value> {
    let operations = statistical_dataset_operations(dataset, profile);
    if operations.is_empty() {
        return None;
    }
    let mut entry = dataset_metadata(dataset, true);
    entry["operations"] = json!(operations);
    Some(entry)
}

fn dataset_metadata(dataset: &CompiledStatisticalDataset, include_display: bool) -> Value {
    let (period_kind, granularity, first_period) = period_metadata(&dataset.period);
    let measures = dataset
        .measures
        .iter()
        .map(|measure| {
            let mut descriptor = json!(measure);
            if include_display {
                if let Some(display) = dataset.measure_display.get(measure.id()) {
                    descriptor["display"] = json!(display);
                }
            }
            descriptor
        })
        .collect::<Vec<_>>();
    let disclosure = match &dataset.disclosure {
        DisclosureMethod::MinimumCountAndRounding { contributor, .. } => json!({
            "method": "minimum-count-and-rounding",
            "contributor": contributor,
        }),
        DisclosureMethod::ExactPublicValues => json!({
            "method": "exact-public-values",
        }),
    };
    let mut entry = json!({
        "id": dataset.id,
        "unitType": dataset.unit_entity_id,
        "periodKind": period_kind,
        "granularity": granularity,
        "firstPeriod": first_period,
        "dimensions": dataset.dimensions.iter().map(|dimension| {
            let mut codes = dimension.codes.clone();
            if dimension.include_unknown {
                codes.push(UNKNOWN_CODE.to_owned());
            }
            json!({
                "field": dimension.field,
                "vocabulary": dimension_vocabulary(dimension),
                "codes": codes,
            })
        }).collect::<Vec<_>>(),
        "measures": measures,
        "disclosure": disclosure,
        "definitionDigest": dataset.definition_digest,
    });
    if include_display && !dataset.display.is_empty() {
        entry["display"] = json!(dataset.display);
    }
    entry
}

pub(crate) fn all_statistical_dataset_metadata(
    datasets: &BTreeMap<String, CompiledStatisticalDataset>,
) -> Value {
    Value::Array(
        datasets
            .values()
            .map(|dataset| {
                let profiles: Map<String, Value> = dataset
                    .access_profiles
                    .keys()
                    .filter_map(|profile| {
                        let operations = statistical_dataset_operations(dataset, profile);
                        (!operations.is_empty()).then(|| (profile.clone(), json!(operations)))
                    })
                    .collect();
                // Reproduce the generated artifact of already-issued packages.
                let mut entry = dataset_metadata(dataset, !dataset.historical_statistics);
                entry["accessProfiles"] = json!(profiles);
                entry
            })
            .collect(),
    )
}

fn dimension_vocabulary(dimension: &crate::model::CompiledStatisticalDimension) -> &str {
    match &dimension.domain {
        crate::model::CompiledStatisticalDimensionDomain::Boolean => "boolean",
        crate::model::CompiledStatisticalDimensionDomain::Vocabulary { vocabulary } => vocabulary,
    }
}

pub(crate) fn statistical_dataset_operations(
    dataset: &CompiledStatisticalDataset,
    profile: &str,
) -> BTreeSet<&'static str> {
    let mut operations = BTreeSet::new();
    if dataset.live_profiles.contains(profile) {
        operations.insert("read-live");
    }
    if dataset
        .exact_reads
        .as_ref()
        .is_some_and(|exact| exact.readers.contains(profile))
    {
        operations.insert("read-exact");
    }
    if let Some(releases) = &dataset.releases {
        let can_read = dataset.live_profiles.contains(profile)
            || releases.publisher == profile
            || releases.readers.contains(profile);
        if can_read {
            operations.extend([
                "list-releases",
                "list-release-definitions",
                "read-released-series",
                "read-latest-release",
                "read-release-version",
            ]);
        }
        if releases.publisher == profile {
            operations.extend(["publish-release", "withdraw-release"]);
        }
    }
    operations
}

fn period_metadata(
    period: &CompiledStatisticalPeriod,
) -> (&'static str, crate::statistics::PeriodGranularity, &str) {
    match period {
        CompiledStatisticalPeriod::Flow {
            granularity,
            first_period,
            ..
        } => ("flow", *granularity, first_period),
        CompiledStatisticalPeriod::Stock {
            granularity,
            first_period,
            ..
        } => ("stock", *granularity, first_period),
    }
}

pub(crate) fn append_statistics_openapi(
    paths: &mut Map<String, Value>,
    component_schemas: &mut Map<String, Value>,
    datasets: &BTreeMap<String, CompiledStatisticalDataset>,
    admission_datasets: &BTreeMap<String, CompiledStatisticalDataset>,
    selected: bool,
) {
    if datasets.is_empty() {
        return;
    }
    component_schemas.insert("StatisticalDatasetDocument".to_owned(), document_schema());
    component_schemas.insert(
        "StatisticalReleaseHeader".to_owned(),
        release_header_schema(),
    );
    component_schemas.insert(
        "StatisticalReleasePage".to_owned(),
        json!({
            "type":"object","additionalProperties":false,
            "required":["items","pageInfo"],
            "properties":{
                "items":{"type":"array","items":{"$ref":"#/components/schemas/StatisticalReleaseHeader"}},
                "pageInfo":{
                    "type":"object","additionalProperties":false,
                    "required":["hasMore","nextCursor"],
                    "properties":{
                        "hasMore":{"type":"boolean"},
                        "nextCursor":{"type":["string","null"]}
                    }
                }
            }
        }),
    );
    component_schemas.insert(
        "StatisticalReleaseDefinition".to_owned(),
        json!({
            "type":"object","additionalProperties":false,
            "required":["definitionDigest","active","firstPeriod","lastPeriod","releases","withdrawn"],
            "properties":{
                "definitionDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
                "active":{"type":"boolean"},
                "firstPeriod":{"type":"string","maxLength":10},
                "lastPeriod":{"type":"string","maxLength":10},
                "releases":{"type":"integer","format":"int64","minimum":1},
                "withdrawn":{"type":"integer","format":"int64","minimum":0}
            }
        }),
    );
    component_schemas.insert(
        "StatisticalReleaseDefinitions".to_owned(),
        json!({
            "type":"object","additionalProperties":false,
            "required":["definitions"],
            "properties":{
                "definitions":{
                    "type":"array",
                    "maxItems":100,
                    "items":{"$ref":"#/components/schemas/StatisticalReleaseDefinition"}
                }
            }
        }),
    );
    component_schemas.insert(
        "StatisticalReleaseRequest".to_owned(),
        json!({
            "type":"object","additionalProperties":false,"required":["status"],
            "properties":{"status":{"type":"string","enum":["provisional","final"]}}
        }),
    );
    component_schemas.insert(
        "StatisticalReleaseDryRun".to_owned(),
        json!({
            "type":"object","additionalProperties":false,
            "required":["document","suppressions"],
            "properties":{
                "document":{"$ref":"#/components/schemas/StatisticalDatasetDocument"},
                "suppressions":{
                    "type":"array",
                    "items":{
                        "type":"object","additionalProperties":false,
                        "required":["table","cell","reason"],
                        "properties":{
                            "table":{"type":"string","minLength":1},
                            "cell":{"type":"integer","minimum":0},
                            "reason":{"type":"string","enum":["minimum-count","minimum-contributors","dominance","contains-suppressed-sum","contains-suppressed-count"]}
                        }
                    }
                }
            }
        }),
    );
    component_schemas.insert(
        "StatisticalWithdrawalRequest".to_owned(),
        json!({
            "type":"object","additionalProperties":false,"required":["reason"],
            "properties":{"reason":{"type":"string","enum":["computation-error","source-data-error","disclosure-risk"]}}
        }),
    );
    append_batch_read_openapi(paths, component_schemas, datasets);
    for dataset in datasets.values() {
        let admission_dataset = admission_datasets.get(&dataset.id).unwrap_or(dataset);
        let base = format!("/v1/statistics/{}", dataset.id);
        if !dataset.live_profiles.is_empty() {
            insert_operation(
                paths,
                &format!("{base}:live"),
                "get",
                operation(
                    dataset,
                    selected,
                    "read-live",
                    &dataset.live_profiles,
                    &admission_dataset.live_profiles,
                    with_selection(
                        read_parameters(RangeParameters::Optional, false, false, false, false),
                        dataset,
                    ),
                    computed_document_response(),
                    None,
                ),
            );
        }
        // A caller who does not hold read-exact sees no exact operation.
        if let Some(exact_reads) = dataset
            .exact_reads
            .as_ref()
            .filter(|exact_reads| !exact_reads.readers.is_empty())
        {
            let admission_readers = admission_dataset
                .exact_reads
                .as_ref()
                .map(|exact| exact.readers.clone())
                .unwrap_or_default();
            let mut responses = computed_document_response();
            // An exact read of a period that has not ended is refused.
            responses["422"] = problem_response();
            insert_operation(
                paths,
                &format!("{base}:exact"),
                "get",
                operation(
                    dataset,
                    selected,
                    "read-exact",
                    &exact_reads.readers,
                    &admission_readers,
                    with_selection(
                        read_parameters(RangeParameters::Required, false, false, false, false),
                        dataset,
                    ),
                    responses,
                    None,
                ),
            );
        }
        let Some(releases) = &dataset.releases else {
            continue;
        };
        let readers = release_read_profiles(dataset);
        let admission_readers = release_read_profiles(admission_dataset);
        if !readers.is_empty() {
            insert_operation(
                paths,
                &format!("{base}/releases"),
                "get",
                operation(
                    dataset,
                    selected,
                    "list-releases",
                    &readers,
                    &admission_readers,
                    release_list_parameters(),
                    json!({"200": json_response("StatisticalReleasePage", false), "400": ambiguous_or_invalid_response("The query or cursor is invalid, or accessProfile selection is ambiguous."), "401": bearer_refusal_response(), "403": forbidden_response(), "404": problem_response(), "503": problem_response(), "504":problem_response()}),
                    None,
                ),
            );
            let mut definitions_op = operation(
                dataset,
                selected,
                "list-release-definitions",
                &readers,
                &admission_readers,
                vec![access_profile_parameter(), trace_parameter()],
                json!({"200": json_response("StatisticalReleaseDefinitions", false), "400": ambiguous_or_invalid_response("The query is invalid or accessProfile selection is ambiguous."), "401": bearer_refusal_response(), "403": forbidden_response(), "404": problem_response(), "503": problem_response(), "504": problem_response()}),
                None,
            );
            definitions_op["description"] = json!("List up to 100 dataset definitions that have stored releases, active definition first when it has releases and then by most recent release created_at descending.");
            insert_operation(
                paths,
                &format!("{base}/releases:definitions"),
                "get",
                definitions_op,
            );
            insert_operation(
                paths,
                &format!("{base}/releases:series"),
                "get",
                operation(
                    dataset,
                    selected,
                    "read-released-series",
                    &readers,
                    &admission_readers,
                    with_selection(
                        read_parameters(RangeParameters::Required, true, false, false, true),
                        dataset,
                    ),
                    success_document_response(),
                    None,
                ),
            );
            insert_operation(
                paths,
                &format!("{base}/releases/{{period}}"),
                "get",
                operation(
                    dataset,
                    selected,
                    "read-latest-release",
                    &readers,
                    &admission_readers,
                    with_selection(
                        read_parameters(RangeParameters::None, true, true, false, true),
                        dataset,
                    ),
                    success_document_response(),
                    None,
                ),
            );
            insert_operation(
                paths,
                &format!("{base}/releases/{{period}}/versions/{{version}}"),
                "get",
                operation(
                    dataset,
                    selected,
                    "read-release-version",
                    &readers,
                    &admission_readers,
                    with_selection(
                        read_parameters(RangeParameters::None, false, true, true, true),
                        dataset,
                    ),
                    success_document_response(),
                    None,
                ),
            );
        }
        if !releases.publisher.is_empty() {
            let publisher = BTreeSet::from([releases.publisher.clone()]);
            let admission_publisher = admission_dataset
                .releases
                .as_ref()
                .filter(|releases| !releases.publisher.is_empty())
                .map(|releases| BTreeSet::from([releases.publisher.clone()]))
                .unwrap_or_default();
            insert_operation(
                paths,
                &format!("{base}/releases/{{period}}/versions"),
                "post",
                operation(
                    dataset,
                    selected,
                    "publish-release",
                    &publisher,
                    &admission_publisher,
                    publish_parameters(false),
                    json!({"201": json_response("StatisticalReleaseHeader", true), "400":problem_response(), "401":bearer_refusal_response(), "403":forbidden_response(), "404":problem_response(), "409":problem_response(), "410":problem_response(), "415":problem_response(), "422":problem_response(), "500":problem_response(), "503":computation_unavailable_response(), "504":problem_response()}),
                    Some("StatisticalReleaseRequest"),
                ),
            );
            insert_operation(
                paths,
                &format!("{base}/releases/{{period}}/versions:dry-run"),
                "post",
                operation(
                    dataset,
                    selected,
                    "dry-run-release",
                    &publisher,
                    &admission_publisher,
                    dry_run_parameters(),
                    json!({"200": json_response("StatisticalReleaseDryRun", true), "400":problem_response(), "401":bearer_refusal_response(), "403":forbidden_response(), "404":problem_response(), "409":problem_response(), "415":problem_response(), "422":problem_response(), "500":problem_response(), "503":computation_unavailable_response(), "504":problem_response()}),
                    Some("StatisticalReleaseRequest"),
                ),
            );
            insert_operation(
                paths,
                &format!("{base}/releases/{{period}}/versions/{{version}}/withdrawal"),
                "post",
                operation(
                    dataset,
                    selected,
                    "withdraw-release",
                    &publisher,
                    &admission_publisher,
                    publish_parameters(true),
                    json!({"200": json_response("StatisticalReleaseHeader", true), "400":problem_response(), "401":bearer_refusal_response(), "403":forbidden_response(), "404":problem_response(), "409":problem_response(), "410":problem_response(), "415":problem_response(), "422":problem_response(), "500":problem_response(), "503":problem_response(), "504":problem_response()}),
                    Some("StatisticalWithdrawalRequest"),
                ),
            );
        }
    }
}

/// `POST /v1/statistics:batch-read`: up to ten reads, each answered as the
/// GET it names, with that GET's admission, audit, and refusal.
fn append_batch_read_openapi(
    paths: &mut Map<String, Value>,
    component_schemas: &mut Map<String, Value>,
    datasets: &BTreeMap<String, CompiledStatisticalDataset>,
) {
    let list = json!({"type":"array","minItems":1,"maxItems":32,"items":{"type":"string","minLength":1,"pattern":"^[^,]+$"}});
    component_schemas.insert(
        "StatisticalBatchReadRequest".to_owned(),
        json!({
            "type":"object","additionalProperties":false,"required":["reads"],
            "properties":{"reads":{
                "type":"array","minItems":1,"maxItems":10,
                "items":{
                    "type":"object","additionalProperties":false,"required":["dataset","operation"],
                    "properties":{
                        "dataset":{"type":"string","enum":datasets.keys().collect::<Vec<_>>()},
                        "operation":{"type":"string","enum":["read-live","read-exact","read-released-series","read-latest-release","read-release-version"]},
                        "accessProfile":{"type":"string","maxLength":128},
                        "definitionDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
                        "from":{"type":"string","maxLength":10},
                        "to":{"type":"string","maxLength":10},
                        "status":{"type":"string","enum":["final"]},
                        "period":{"type":"string","maxLength":10},
                        "version":{"type":"integer","format":"int64","minimum":1},
                        "table":{"type":"string","minLength":1},
                        "measure":list.clone(),
                        "dimension":{"type":"object","additionalProperties":list}
                    }
                }
            }}
        }),
    );
    component_schemas.insert(
        "StatisticalBatchReadResponse".to_owned(),
        json!({
            "type":"object","additionalProperties":false,"required":["results"],
            "properties":{"results":{
                "type":"array","minItems":1,"maxItems":10,
                "items":{
                    "type":"object","additionalProperties":false,
                    "required":["index","dataset","operation","status"],
                    "properties":{
                        "index":{"type":"integer","minimum":0,"maximum":9},
                        "dataset":{"type":"string"},
                        "operation":{"type":"string"},
                        "status":{"type":"integer","description":"The HTTP status the read's own GET answers."},
                        "document":{"$ref":"#/components/schemas/StatisticalDatasetDocument"},
                        "problem":{"$ref":"#/components/schemas/Problem"},
                        "release":{
                            "type":"object","additionalProperties":false,
                            "required":["version","status","contentDigest"],
                            "properties":{
                                "version":{"type":"integer","format":"int64","minimum":1},
                                "status":{"type":"string","enum":["provisional","final"]},
                                "contentDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
                            }
                        }
                    }
                }
            }}
        }),
    );
    insert_operation(
        paths,
        "/v1/statistics:batch-read",
        "post",
        json!({
            "operationId":"statistics.batch-read",
            "description":"Run up to ten statistics reads in order. Each read is admitted, bounded, audited, and answered as the GET it names. A malformed batch, or one whose reads together predict more than 10,000 cells, is refused whole before any read runs.",
            "security":[{"bearerAuth":[]}],
            "parameters":[trace_parameter()],
            "requestBody":{
                "required":true,
                "content":{"application/json":{"schema":{"$ref":"#/components/schemas/StatisticalBatchReadRequest"}}}
            },
            "responses":{
                "200":json_response("StatisticalBatchReadResponse", true),
                "400":problem_response(),"401":bearer_refusal_response(),"415":problem_response(),
                "503":problem_response(),"504":problem_response()
            }
        }),
    );
}

fn release_read_profiles(dataset: &CompiledStatisticalDataset) -> BTreeSet<String> {
    let mut profiles = dataset.live_profiles.clone();
    if let Some(releases) = &dataset.releases {
        if !releases.publisher.is_empty() {
            profiles.insert(releases.publisher.clone());
        }
        profiles.extend(
            releases
                .readers
                .iter()
                .filter(|profile| !profile.is_empty())
                .cloned(),
        );
    }
    profiles
}

fn insert_operation(paths: &mut Map<String, Value>, path: &str, method: &str, operation: Value) {
    paths.entry(path.to_owned()).or_insert_with(|| json!({}))[method] = operation;
}

#[allow(clippy::too_many_arguments)] // Each route supplies its generated request and response contract.
fn operation(
    dataset: &CompiledStatisticalDataset,
    selected: bool,
    operation: &str,
    profiles: &BTreeSet<String>,
    admission_profiles: &BTreeSet<String>,
    mut parameters: Vec<Value>,
    responses: Value,
    request_schema: Option<&str>,
) -> Value {
    let default_profile = admission_profiles
        .iter()
        .find(|id| {
            dataset
                .access_profiles
                .get(*id)
                .is_some_and(|profile| profile.default)
        })
        .or_else(|| {
            (admission_profiles.len() == 1)
                .then(|| admission_profiles.first())
                .flatten()
        });
    let single_publisher = matches!(
        operation,
        "publish-release" | "dry-run-release" | "withdraw-release"
    );
    if let Some(parameter) = parameters
        .iter_mut()
        .find(|parameter| parameter["in"] == "query" && parameter["name"] == "accessProfile")
    {
        if let Some(default_profile) = default_profile {
            parameter["schema"]["default"] = json!(default_profile);
        }
        parameter["description"] = json!(match (selected, single_publisher) {
            (true, true) => {
                "Select this caller-visible publisher access profile, or omit it to use that sole admitting profile."
            }
            (true, false) => {
                "Select this caller-visible access profile, or omit it when it is the sole admitting profile or an admitting default. If several profiles admit without an admitting default, the route answers 400 access-profile.ambiguous."
            }
            (false, true) => {
                "Select the dataset publisher access profile, or omit it to use that sole admitting profile."
            }
            (false, false) => {
                "Select one compiled access profile. When omitted, BReg uses the sole admitting profile or an admitting default. If several profiles admit without an admitting default, the route answers 400 access-profile.ambiguous."
            }
        });
    }
    let mut value = json!({
        "operationId": format!("statistics.{}.{}", dataset.id, operation),
        "security":[{"bearerAuth":[]}],
        "parameters": parameters,
        "responses": responses,
        "x-registry-statisticalDataset": dataset.id,
        "x-registry-statisticalOperation": operation,
    });
    if selected {
        let profile = profiles
            .first()
            .expect("selected statistical operation has a profile");
        value["x-registry-accessProfile"] = json!(profile);
        if let Some(parameter) = value["parameters"].as_array_mut().and_then(|parameters| {
            parameters.iter_mut().find(|parameter| {
                parameter["in"] == "query" && parameter["name"] == "accessProfile"
            })
        }) {
            parameter["schema"]["const"] = json!(profile);
        }
    } else {
        value["x-registry-accessProfiles"] = json!(profiles);
        value["x-registry-defaultAccessProfile"] = json!(default_profile);
    }
    if let Some(schema) = request_schema {
        value["requestBody"] = json!({
            "required":true,
            "content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{schema}")}}}
        });
    }
    value
}

fn access_profile_parameter() -> Value {
    json!({"in":"query","name":"accessProfile","required":false,"schema":{"type":"string","maxLength":128}})
}

fn trace_parameter() -> Value {
    json!({"in":"header","name":"traceparent","required":false,"schema":{"type":"string","maxLength":55}})
}

fn period_parameter() -> Value {
    json!({"in":"path","name":"period","required":true,"schema":{"type":"string","maxLength":10}})
}

fn version_parameter() -> Value {
    json!({"in":"path","name":"version","required":true,"schema":{"type":"integer","format":"int64","minimum":1}})
}

#[derive(Clone, Copy)]
enum RangeParameters {
    None,
    Optional,
    Required,
}

fn read_parameters(
    range: RangeParameters,
    status: bool,
    period: bool,
    version: bool,
    definition_digest: bool,
) -> Vec<Value> {
    let mut parameters = vec![access_profile_parameter(), trace_parameter()];
    if period {
        parameters.push(period_parameter());
    }
    if version {
        parameters.push(version_parameter());
    }
    if !matches!(range, RangeParameters::None) {
        let required = matches!(range, RangeParameters::Required);
        parameters.extend([
            json!({"in":"query","name":"from","required":required,"schema":{"type":"string","maxLength":10}}),
            json!({"in":"query","name":"to","required":required,"schema":{"type":"string","maxLength":10}}),
        ]);
    }
    if status {
        parameters.push(json!({"in":"query","name":"status","required":false,"schema":{"type":"string","enum":["final"]}}));
    }
    if definition_digest {
        parameters.push(definition_digest_parameter());
    }
    parameters.push(json!({"in":"header","name":"Accept","required":false,"schema":{"type":"string","enum":["application/json","text/csv"]}}));
    parameters
}

fn definition_digest_parameter() -> Value {
    json!({
        "in":"query",
        "name":"definitionDigest",
        "required":false,
        "description":"Read stored releases under this dataset definition digest instead of the active definition.",
        "schema":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
    })
}

/// The cell selection a read takes: `table`, `measure`, and one
/// `dimension.{field}` per declared dimension, each a comma-separated list of
/// at most 32 ids or codes.
fn with_selection(mut parameters: Vec<Value>, dataset: &CompiledStatisticalDataset) -> Vec<Value> {
    let list = |values: Vec<String>| json!({"type":"string","description":format!("A comma-separated list of at most 32 of: {}.", values.join(", "))});
    let dim_ids: Vec<String> = dataset
        .dimensions
        .iter()
        .map(|dimension| dimension.field.clone())
        .collect();
    let table_ids: Vec<String> = crate::statistics::cube_table_specs(&dim_ids)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    parameters.push(json!({
        "in":"query","name":"table","required":false,
        "description":"Keep only this table. Required for text/csv and for any dimension.{field} selection.",
        "schema":{"type":"string","enum":table_ids},
    }));
    parameters.push(json!({
        "in":"query","name":"measure","required":false,
        "description":"Keep only the cells of these measures in every table returned.",
        "schema":list(dataset.measures.iter().map(|measure| measure.id().to_owned()).collect()),
    }));
    for domain in crate::statistics::dimension_domains(dataset) {
        parameters.push(json!({
            "in":"query","name":format!("dimension.{}", domain.field),"required":false,
            "description":"Keep only the cells with one of these codes on this dimension. Requires table and a dimension of that table.",
            "schema":list(domain.document().codes),
        }));
    }
    parameters
}

fn release_list_parameters() -> Vec<Value> {
    vec![
        access_profile_parameter(),
        trace_parameter(),
        json!({"in":"query","name":"limit","required":false,"schema":{"type":"integer","minimum":1,"maximum":100,"default":50}}),
        json!({"in":"query","name":"cursor","description":"Opaque continuation cursor for the next page.","required":false,"schema":{"type":"string"}}),
        definition_digest_parameter(),
    ]
}

fn publish_parameters(version: bool) -> Vec<Value> {
    let mut parameters = vec![
        access_profile_parameter(),
        trace_parameter(),
        period_parameter(),
    ];
    if version {
        parameters.push(version_parameter());
    }
    parameters.push(json!({
        "in":"header","name":"Idempotency-Key","required":true,
        "schema":{
            "type":"string","minLength":1,"maxLength":256,
            "pattern":"^[\\x21-\\x2B\\x2D-\\x3A\\x3C-\\x7E]+$"
        }
    }));
    parameters
}

/// A dry run stores nothing, so it takes no `Idempotency-Key`.
fn dry_run_parameters() -> Vec<Value> {
    vec![
        access_profile_parameter(),
        trace_parameter(),
        period_parameter(),
    ]
}

/// [`success_document_response`] for a document computed on request.
fn computed_document_response() -> Value {
    let mut responses = success_document_response();
    responses["503"] = computation_unavailable_response();
    responses
}

fn success_document_response() -> Value {
    json!({
        "200": {
            "description":"Statistical dataset document returned.",
            "headers": read_headers(true),
            "content":{
                "application/json":{"schema":{"$ref":"#/components/schemas/StatisticalDatasetDocument"}},
                "text/csv":{"schema":{"type":"string"}}
            }
        },
        "400":ambiguous_or_invalid_response("The query is invalid or accessProfile selection is ambiguous."),
        "401":bearer_refusal_response(), "403":forbidden_response(), "404":problem_response(),
        "410":problem_response(), "500":problem_response(), "503":problem_response(), "504":problem_response()
    })
}

fn profile_problem_response(code: ProblemCode, description: &str) -> Value {
    let mut example = json!({
        "type": code.type_uri(),
        "title": code.title(),
        "status": code.status(),
        "detail": code.description(),
        "code": code.code(),
        "traceId": "11111111111111111111111111111111",
    });
    if code == ProblemCode::AccessProfileAmbiguous {
        example["accessProfiles"] = json!(["profile-a", "profile-b"]);
    }
    let mut response = problem_response();
    response["description"] = json!(description);
    response["content"]["application/problem+json"]["examples"] = json!({
        code.code(): {"value": example}
    });
    response
}

fn forbidden_response() -> Value {
    profile_problem_response(
        ProblemCode::ProfileNotAuthorized,
        ProblemCode::ProfileNotAuthorized.description(),
    )
}

fn ambiguous_or_invalid_response(description: &str) -> Value {
    profile_problem_response(ProblemCode::AccessProfileAmbiguous, description)
}

fn json_response(schema: &str, digest: bool) -> Value {
    json!({
        "description":"Request completed.",
        "headers":read_headers(digest),
        "content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{schema}")}}}
    })
}

/// [`problem_response`] for a 401, with the challenge the route sends with
/// every refused credential.
fn bearer_refusal_response() -> Value {
    let mut response = problem_response();
    response["headers"]["WWW-Authenticate"] = crate::artifacts::bearer_challenge_header();
    response
}

/// [`problem_response`] for the 503 of an operation that computes: it carries
/// `Retry-After` when the engine already runs as many computations as it admits.
fn computation_unavailable_response() -> Value {
    let mut response = problem_response();
    response["headers"]["Retry-After"] = json!({
        "description":"Present when the engine is at its limit of concurrent statistics computations.",
        "schema":{"type":"integer","minimum":1}
    });
    response
}

fn problem_response() -> Value {
    json!({
        "description":"Problem response.",
        "headers":{"Cache-Control":{"schema":{"const":"no-store"}}},
        "content":{"application/problem+json":{"schema":{"$ref":"#/components/schemas/Problem"}}}
    })
}

fn read_headers(digest: bool) -> Value {
    let mut headers = Map::from_iter([
        (
            "Cache-Control".to_owned(),
            json!({"schema":{"const":"no-store"}}),
        ),
        ("Vary".to_owned(), json!({"schema":{"type":"string"}})),
        (
            "traceparent".to_owned(),
            json!({"schema":{"type":"string","maxLength":55}}),
        ),
    ]);
    if digest {
        headers.insert(
            "Repr-Digest".to_owned(),
            json!({"schema":{"type":"string","pattern":"^sha-256=:[A-Za-z0-9+/]+=*:$"}}),
        );
    }
    Value::Object(headers)
}

fn document_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["format","dataset","periods","dimensions","tables"],
        "properties":{
            "format":{"const":STATISTICS_DOCUMENT_FORMAT_V2},
            "dataset":{
                "type":"object","additionalProperties":false,
                "required":["id","unitType","measures","periodKind","granularity","population","definitionDigest"],
                "properties":{
                    "id":{"type":"string"},"unitType":{"type":"string"},
                    "measures":{
                        "type":"array","minItems":1,
                        "items":{"oneOf":[
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"count"}
                                }
                            },
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type","field","scale"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"sum"},
                                    "field":{"type":"string"},
                                    "scale":{"type":"integer","minimum":0,"maximum":38}
                                }
                            },
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type","field","scale"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"mean"},
                                    "field":{"type":"string"},
                                    "scale":{"type":"integer","minimum":0,"maximum":38}
                                }
                            },
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type","field"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"distinct-count"},
                                    "field":{"type":"string"}
                                }
                            },
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type","numerator","denominator","scale"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"ratio"},
                                    "numerator":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "denominator":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "scale":{"type":"integer","minimum":0,"maximum":38}
                                }
                            },
                            {
                                "type":"object","additionalProperties":false,
                                "required":["id","type","field","percentile","scale"],
                                "properties":{
                                    "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                                    "type":{"const":"percentile"},
                                    "field":{"type":"string"},
                                    "percentile":{"type":"integer","minimum":1,"maximum":99},
                                    "scale":{"type":"integer","minimum":0,"maximum":38}
                                }
                            }
                        ]}
                    },
                    "periodKind":{"type":"string","enum":["flow","stock"]},
                    "granularity":{"type":"string","enum":["day","month","quarter","year"]},
                    "population":{"type":"string"},
                    "definitionDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
                }
            },
            "periods":{
                "type":"array","items":{
                    "type":"object","additionalProperties":false,
                    "required":["code","start","end","referenceDate","ended"],
                    "properties":{
                        "code":{"type":"string"},"start":{"type":"string","format":"date"},
                        "end":{"type":"string","format":"date"},
                        "referenceDate":{"type":"string","format":"date"},"ended":{"type":"boolean"},
                        "version":{
                            "type":"object","additionalProperties":false,
                            "required":["version","status","contentDigest","snapshot"],
                            "properties":{
                                "version":{"type":"integer","format":"int64","minimum":1},
                                "status":{"type":"string","enum":["provisional","final"]},
                                "contentDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
                                "snapshot":{"type":["string","null"]}
                            }
                        }
                    }
                }
            },
            "dimensions":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["field","vocabulary","codes"],"properties":{"field":{"type":"string"},"vocabulary":{"type":"string"},"codes":{"type":"array","items":{"type":"string"}}}}},
            "tables":{
                "type":"array","minItems":1,
                "items":{
                    "type":"object","additionalProperties":false,
                    "required":["id","dimensions","cells"],
                    "properties":{
                        "id":{"type":"string","minLength":1},
                        "dimensions":{"type":"array","items":{"type":"string"}},
                        "cells":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["period","dimensions","measure","value","status"],"properties":{"period":{"type":"string"},"dimensions":{"type":"object","additionalProperties":{"type":"string"}},"measure":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},"value":{"oneOf":[{"type":"integer","minimum":0},{"type":"string","pattern":"^-?(0|[1-9][0-9]*)(\\.[0-9]+)?$"},{"type":"null"}]},"status":{"type":"string","enum":["exact","suppressed","rounded","not-applicable"]}}}}
                    }
                }
            },
            "release":{
                "type":"object","additionalProperties":false,
                "required":["period","version","status","snapshot","computedAt","packageDigest"],
                "properties":{
                    "period":{"type":"string"},"version":{"type":"integer","format":"int64","minimum":1},
                    "status":{"type":"string","enum":["provisional","final"]},"snapshot":{"type":["string","null"]},
                    "computedAt":{"type":"string","format":"date-time"},
                    "packageDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
                }
            },
            "live":{
                "type":"object","additionalProperties":false,"required":["evaluatedAt","accessProfile"],
                "properties":{"evaluatedAt":{"type":"string","format":"date"},"accessProfile":{"type":"string"}}
            },
            "exact":{
                "type":"object","additionalProperties":false,"required":["evaluatedAt","accessProfile"],
                "properties":{"evaluatedAt":{"type":"string","format":"date"},"accessProfile":{"type":"string"}}
            },
            "disclosure":{
                "oneOf":[
                    {
                        "type":"object","additionalProperties":false,
                        "required":["method","minimumCount","roundingBase","roundingRule","totals","contributor"],
                        "properties":{
                            "method":{"const":"minimum-count-and-rounding"},
                            "minimumCount":{"type":"integer","minimum":2},"roundingBase":{"type":"integer","minimum":2},
                            "roundingRule":{"const":"nearest-multiple-halves-up"},
                            "totals":{"const":"rounded-independently"},
                            "contributor":{"oneOf":[
                                {"type":"object","additionalProperties":false,"required":["type","field"],
                                 "properties":{"type":{"const":"field"},"field":{"type":"string"}}},
                                {"type":"object","additionalProperties":false,"required":["type"],
                                 "properties":{"type":{"const":"each-record"}}}
                            ]},
                            "dominanceRule":{"const":"p-percent"},
                            "sumTotals":{"const":"suppressed-when-containing-a-suppressed-sum"}
                        }
                    },
                    {
                        "type":"object","additionalProperties":false,
                        "required":["method"],
                        "properties":{"method":{"const":"exact-public-values"}}
                    }
                ]
            },
            "selection":{
                "description":"The selection the read applied, normalized to declaration order. Present only when the read names table, measure, or dimension.{field}.",
                "type":"object","additionalProperties":false,
                "properties":{
                    "table":{"type":"string","minLength":1},
                    "measure":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string"}},
                    "dimension":{
                        "type":"object",
                        "additionalProperties":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string"}}
                    }
                }
            }
        }
    })
}

fn release_header_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["dataset","period","version","status","definitionDigest","snapshot","computedAt","packageDigest"],
        "oneOf":[{"required":["contentDigest"]},{"required":["withdrawal"]}],
        "properties":{
            "dataset":{"type":"string"},"period":{"type":"string"},
            "version":{"type":"integer","format":"int64","minimum":1},
            "status":{"type":"string","enum":["provisional","final"]},
            "definitionDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "contentDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "snapshot":{"type":["string","null"]},"computedAt":{"type":"string","format":"date-time"},
            "packageDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "withdrawal":{
                "type":"object","additionalProperties":false,"required":["withdrawnAt","reason"],
                "properties":{
                    "withdrawnAt":{"type":"string","format":"date-time"},
                    "reason":{"type":"string","enum":["computation-error","source-data-error","disclosure-risk"]}
                }
            }
        }
    })
}

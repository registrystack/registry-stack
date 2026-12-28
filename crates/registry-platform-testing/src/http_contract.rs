// SPDX-License-Identifier: Apache-2.0
//! Holds the routes and problems a product serves to its OpenAPI document.
//!
//! The served routes are read from the router itself, so a route cannot be
//! added to the service and left out of the check. axum has no public listing;
//! its `Debug` output names every path and the methods each path answers. The
//! tests below hold that format, so an axum upgrade that changes it fails here
//! and not as an empty inventory.

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use serde_json::Value;

/// The methods an OpenAPI path item can publish.
const METHODS: [&str; 8] = [
    "delete", "get", "head", "options", "patch", "post", "put", "trace",
];

/// The method of a route that accepts every method, or that is a service.
const ANY: &str = "ANY";

/// Requires `router` and `document` to name the same operations. A path
/// parameter matches by position, because its name is not on the wire. HEAD is
/// left out, because axum answers it on every GET route.
///
/// A route that accepts any method publishes at least one method, and which
/// one cannot be told from the router.
///
/// # Panics
///
/// When a served operation is not published or a published one is not served.
#[track_caller]
pub fn assert_routes_match_openapi<S>(router: &Router<S>, document: &Value) {
    let findings = route_findings(&served_operations(router), &published_operations(document));
    assert!(
        findings.is_empty(),
        "the router and the OpenAPI document name different operations:\n{}\n\
         change the generator of the document, or the route, so that both name the operation",
        findings.join("\n")
    );
}

/// Requires the problems of `catalogue`, given as `(code, status)`, to be the
/// problems that the operations of `document` publish, each under its status.
/// `off_operation` names the codes no operation publishes, such as the answer
/// to an unknown path. A code named there that an operation publishes fails.
///
/// # Panics
///
/// When the two differ.
#[track_caller]
pub fn assert_problems_match_openapi<'a>(
    catalogue: impl IntoIterator<Item = (&'a str, u16)>,
    off_operation: &[&str],
    document: &Value,
) {
    let catalogue: BTreeSet<(String, u16)> = catalogue
        .into_iter()
        .map(|(code, status)| (code.to_owned(), status))
        .collect();
    assert!(!catalogue.is_empty(), "the problem catalogue is empty");
    let findings = problem_findings(&catalogue, off_operation, &published_problems(document));
    assert!(
        findings.is_empty(),
        "the problem catalogue and the OpenAPI document differ:\n{}",
        findings.join("\n")
    );
}

/// One operation: its method, and its path as written on its own side.
type Operations = BTreeMap<(String, String), String>;

/// The path with each parameter name removed.
fn shape(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with("{*") {
                "{*}"
            } else if segment.starts_with('{') && segment.ends_with('}') {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn served_operations<S>(router: &Router<S>) -> Operations {
    let text = format!("{router:?}");
    let table = text
        .split_once("path_router: PathRouter { routes: {")
        .and_then(|(_, rest)| rest.split_once(", fallback_router: "))
        .and_then(|(table, _)| table.split_once(", node: Node { paths: {"));
    let Some((routes, paths)) = table else {
        panic!("axum changed the Debug form of a router, so its routes cannot be read: {text}");
    };
    let mut methods = BTreeMap::new();
    for route in routes.split("RouteId(").skip(1) {
        let (id, endpoint) = route.split_once("): ").expect("a route has an identifier");
        let allowed = if endpoint.starts_with("Route(") || endpoint.contains("allow_header: Skip") {
            vec![ANY.to_owned()]
        } else {
            let (_, allowed) = endpoint
                .split_once("allow_header: Bytes(b\"")
                .unwrap_or_else(|| panic!("a route names no method: {endpoint}"));
            let (allowed, _) = allowed.split_once('"').expect("the methods are quoted");
            allowed.split(',').map(str::to_owned).collect()
        };
        methods.insert(id.to_owned(), allowed);
    }
    let mut served = Operations::new();
    for route in paths.split("RouteId(").skip(1) {
        let (id, path) = route.split_once("): \"").expect("a path has an identifier");
        let (path, _) = path.split_once('"').expect("the path is quoted");
        let allowed = methods.remove(id).expect("a path has an endpoint");
        for method in allowed.iter().filter(|method| *method != "HEAD") {
            served.insert((method.clone(), shape(path)), path.to_owned());
        }
    }
    assert!(methods.is_empty(), "a route has no path: {methods:?}");
    assert!(!served.is_empty(), "the router serves no route");
    served
}

fn published_operations(document: &Value) -> Operations {
    let mut published = Operations::new();
    for (path, _, method) in operations(document) {
        if method != "head" {
            published.insert((method.to_ascii_uppercase(), shape(path)), path.to_owned());
        }
    }
    assert!(
        !published.is_empty(),
        "the OpenAPI document publishes no operation"
    );
    published
}

/// Every operation of the document with its path and lowercase method.
fn operations(document: &Value) -> impl Iterator<Item = (&str, &Value, &str)> {
    document["paths"]
        .as_object()
        .expect("the OpenAPI document has paths")
        .iter()
        .flat_map(|(path, item)| {
            item.as_object()
                .into_iter()
                .flatten()
                .filter(|(method, _)| METHODS.contains(&method.as_str()))
                .map(move |(method, operation)| (path.as_str(), operation, method.as_str()))
        })
}

fn route_findings(served: &Operations, published: &Operations) -> Vec<String> {
    let has_path =
        |operations: &Operations, wanted: &str| operations.keys().any(|(_, path)| path == wanted);
    let mut findings = Vec::new();
    for ((method, shape), path) in served {
        let matched = if method == ANY {
            has_path(published, shape)
        } else {
            published.contains_key(&(method.clone(), shape.clone()))
        };
        if !matched {
            findings.push(format!("  served but not published: {method} {path}"));
        }
    }
    for ((method, shape), path) in published {
        if !served.contains_key(&(method.clone(), shape.clone()))
            && !served.contains_key(&(ANY.to_owned(), shape.clone()))
        {
            findings.push(format!("  published but not served: {method} {path}"));
        }
    }
    findings
}

/// Every `(code, status)` a refusal of some operation publishes.
fn published_problems(document: &Value) -> BTreeSet<(String, u16)> {
    let mut published = BTreeSet::new();
    for (path, operation, method) in operations(document) {
        let responses = operation["responses"]
            .as_object()
            .unwrap_or_else(|| panic!("{method} {path} publishes no responses"));
        for (status, response) in responses {
            let Ok(status) = status.parse::<u16>() else {
                continue;
            };
            let response = resolve(document, response);
            let schema = &response["content"]["application/problem+json"]["schema"];
            if schema.is_null() {
                continue;
            }
            let codes = problem_codes(document, schema, status)
                .unwrap_or_else(|| panic!("the {status} problem of {method} {path} names no code"));
            published.extend(codes.into_iter().map(|code| (code, status)));
        }
    }
    published
}

fn resolve<'a>(document: &'a Value, node: &'a Value) -> &'a Value {
    match node["$ref"].as_str() {
        Some(reference) => {
            let target = reference
                .strip_prefix('#')
                .and_then(|pointer| document.pointer(pointer))
                .unwrap_or_else(|| panic!("the reference {reference} does not resolve"));
            resolve(document, target)
        }
        None => node,
    }
}

/// The codes a problem schema admits under `status`, or `None` when it does
/// not limit them.
fn problem_codes(document: &Value, schema: &Value, status: u16) -> Option<BTreeSet<String>> {
    let schema = resolve(document, schema);
    let admits = |member: &Value| {
        let member = &resolve(document, member)["properties"]["status"];
        let constant = &member["const"];
        let listed = member["enum"].as_array();
        (constant.is_null() || *constant == status)
            && listed.is_none_or(|listed| listed.iter().any(|value| *value == status))
    };
    let mut limits: Vec<BTreeSet<String>> = Vec::new();
    let code = &schema["properties"]["code"];
    if let Some(constant) = code["const"].as_str() {
        limits.push(BTreeSet::from([constant.to_owned()]));
    }
    if let Some(listed) = code["enum"].as_array() {
        let listed = listed.iter().filter_map(Value::as_str);
        limits.push(listed.map(str::to_owned).collect());
    }
    for member in schema["allOf"].as_array().into_iter().flatten() {
        limits.extend(problem_codes(document, member, status));
    }
    for keyword in ["oneOf", "anyOf"] {
        if let Some(members) = schema[keyword].as_array() {
            let members = members.iter().filter(|member| admits(member));
            let codes: Option<Vec<_>> = members
                .map(|member| problem_codes(document, member, status))
                .collect();
            limits.extend(codes.map(|codes| codes.into_iter().flatten().collect()));
        }
    }
    limits
        .into_iter()
        .reduce(|left, right| left.intersection(&right).cloned().collect())
}

fn problem_findings(
    catalogue: &BTreeSet<(String, u16)>,
    off_operation: &[&str],
    published: &BTreeSet<(String, u16)>,
) -> Vec<String> {
    let off = |code: &String| off_operation.contains(&code.as_str());
    let mut findings = Vec::new();
    for (code, status) in catalogue.difference(published) {
        if !off(code) {
            findings.push(format!(
                "  no operation publishes this problem: {status} {code}"
            ));
        }
    }
    for (code, status) in published.difference(catalogue) {
        findings.push(format!(
            "  published but not in the catalogue: {status} {code}"
        ));
    }
    for (code, status) in published {
        if off(code) {
            findings.push(format!(
                "  named as published by no operation, but one does: {status} {code}"
            ));
        }
    }
    for code in off_operation {
        if !catalogue.iter().any(|(known, _)| known == code) {
            findings.push(format!(
                "  named as published by no operation, but not in the catalogue: {code}"
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use axum::routing::{any, get, post};
    use serde_json::json;

    use super::*;

    async fn answer() {}

    fn router() -> Router<u8> {
        Router::new()
            .route("/health", get(answer))
            .route("/things", get(answer).post(answer))
            .nest("/v1", Router::new().route("/any/{id}", any(answer)))
            .layer(axum::extract::DefaultBodyLimit::max(1))
            .merge(Router::new().route("/things/{thing_id}/cancel", post(answer)))
            .fallback(answer)
    }

    fn document() -> Value {
        json!({"paths": {
            "/health": {"get": {}},
            "/things": {"get": {}, "post": {}, "parameters": []},
            "/v1/any/{thingId}": {"put": {}},
            "/things/{thingId}/cancel": {"post": {}},
        }})
    }

    #[test]
    fn the_same_operations_match_with_and_without_state() {
        assert_routes_match_openapi(&router(), &document());
        assert_routes_match_openapi(&router().with_state::<()>(1), &document());
    }

    #[test]
    fn each_difference_is_named() {
        let mut changed = document();
        let paths = changed["paths"].as_object_mut().unwrap();
        paths.remove("/health");
        paths.remove("/v1/any/{thingId}");
        paths["/things"].as_object_mut().unwrap().remove("post");
        paths.insert("/gone/{id}".into(), json!({"delete": {}}));
        assert_eq!(
            route_findings(
                &served_operations(&router()),
                &published_operations(&changed)
            ),
            [
                "  served but not published: ANY /v1/any/{id}",
                "  served but not published: GET /health",
                "  served but not published: POST /things",
                "  published but not served: DELETE /gone/{id}",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "served but not published: GET /health")]
    fn a_difference_fails() {
        let mut changed = document();
        changed["paths"].as_object_mut().unwrap().remove("/health");
        assert_routes_match_openapi(&router(), &changed);
    }

    /// One document for each way a product states the codes of a response.
    fn problems() -> Value {
        let problem =
            |schema: Value| json!({"content": {"application/problem+json": {"schema": schema}}});
        json!({
            "paths": {"/things": {"get": {"responses": {
                "200": {},
                "400": problem(json!({"$ref": "#/components/schemas/Invalid"})),
                "404": {"$ref": "#/components/responses/NotFound"},
                "409": problem(json!({"allOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {"properties": {"code": {"enum": ["thing.held"]}}},
                ]})),
            }}}},
            "components": {
                "responses": {"NotFound": problem(json!({"oneOf": [
                    {"$ref": "#/components/schemas/Invalid"},
                    {"properties": {
                        "code": {"const": "thing.not-found"}, "status": {"const": 404},
                    }},
                ]}))},
                "schemas": {
                    "Problem": {"properties": {"code": {"enum": [
                        "request.invalid", "thing.held", "thing.not-found",
                    ]}}},
                    "Invalid": {"properties": {
                        "code": {"const": "request.invalid"}, "status": {"const": 400},
                    }},
                },
            },
        })
    }

    #[test]
    fn problems_match_by_code_and_status() {
        let catalogue = [
            ("request.invalid", 400),
            ("thing.not-found", 404),
            ("thing.held", 409),
            ("route.unknown", 404),
        ];
        assert_problems_match_openapi(catalogue, &["route.unknown"], &problems());
    }

    #[test]
    fn each_problem_difference_is_named() {
        let catalogue = [
            ("request.invalid", 422),
            ("thing.not-found", 404),
            ("thing.held", 409),
            ("thing.gone", 410),
        ]
        .map(|(code, status)| (code.to_owned(), status))
        .into();
        assert_eq!(
            problem_findings(
                &catalogue,
                &["thing.held", "route.unknown"],
                &published_problems(&problems())
            ),
            [
                "  no operation publishes this problem: 422 request.invalid",
                "  no operation publishes this problem: 410 thing.gone",
                "  published but not in the catalogue: 400 request.invalid",
                "  named as published by no operation, but one does: 409 thing.held",
                "  named as published by no operation, but not in the catalogue: route.unknown",
            ]
        );
    }
}

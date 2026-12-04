// SPDX-License-Identifier: Apache-2.0

//! The closed table of Casework calls the sender may send with a source pair.
//!
//! Casework owns the list: `products/casework/contracts/source-pair-routes.json`,
//! generated from its OpenAPI document, against which Casework tests its own
//! admission. The service keeps its own copy in code, so an operator cannot widen
//! it and the service gains no dependency on Casework. A test holds the copy equal
//! to the file, so a drift on either side fails the build, never the request.

/// One method and path template Casework admits a source pair on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    /// Casework's `operationId`, the name the sender logs instead of the path.
    pub(crate) operation: &'static str,
    /// The method, in upper case.
    pub(crate) method: &'static str,
    /// Casework's path template. A `{name}` segment holds one identifier.
    pub(crate) path: &'static str,
    /// The query parameter names Casework defines for the operation, sorted.
    pub(crate) query: &'static [&'static str],
    /// The request header names Casework defines, in lower case, sorted, beside
    /// the source pair's own two.
    pub(crate) headers: &'static [&'static str],
    /// Whether the operation takes a JSON request body.
    pub(crate) json_body: bool,
}

const fn shape(
    operation: &'static str,
    method: &'static str,
    path: &'static str,
    query: &'static [&'static str],
    headers: &'static [&'static str],
    json_body: bool,
) -> Shape {
    Shape {
        operation,
        method,
        path,
        query,
        headers,
        json_body,
    }
}

const TASK_LIST_QUERY: &[&str] = &[
    "accessProfile",
    "cursor",
    "limit",
    "marker",
    "ownership",
    "queue",
    "reference",
    "sort",
    "subjectDigest",
    "subjectId",
    "subjectSource",
    "subjectType",
    "subjectVersion",
];
const PROFILE_QUERY: &[&str] = &["accessProfile"];
const READ_HEADERS: &[&str] = &["traceparent"];
const NOTE_HEADERS: &[&str] = &["idempotency-key", "traceparent"];
const WRITE_HEADERS: &[&str] = &["idempotency-key", "if-match", "traceparent"];

/// Every shape, in the shape file's order (by path, then method).
#[rustfmt::skip]
pub(crate) const SHAPES: [Shape; 25] = [
    shape("applyReviewCaseload", "POST", "/v1/directory/caseload/apply", PROFILE_QUERY, READ_HEADERS, true),
    shape("previewReviewCaseload", "POST", "/v1/directory/caseload/preview", PROFILE_QUERY, READ_HEADERS, true),
    shape("applyReviewClockRecompute", "POST", "/v1/directory/clocks/recompute/apply", PROFILE_QUERY, READ_HEADERS, true),
    shape("previewReviewClockRecompute", "POST", "/v1/directory/clocks/recompute/preview", PROFILE_QUERY, READ_HEADERS, true),
    shape("getReviewClocks", "GET", "/v1/review-requests/{requestId}/clocks", PROFILE_QUERY, READ_HEADERS, false),
    shape("getReviewHistory", "GET", "/v1/review-requests/{requestId}/history", &["accessProfile", "cursor", "limit"], READ_HEADERS, false),
    shape("addReviewNote", "POST", "/v1/review-requests/{requestId}/notes", PROFILE_QUERY, NOTE_HEADERS, true),
    shape("listReviewTasks", "GET", "/v1/review-tasks", TASK_LIST_QUERY, READ_HEADERS, false),
    shape("getReviewTaskHoldings", "GET", "/v1/review-tasks/holdings", TASK_LIST_QUERY, READ_HEADERS, false),
    shape("getNextReviewTask", "GET", "/v1/review-tasks/next", TASK_LIST_QUERY, READ_HEADERS, false),
    shape("listOwnReviewDecisions", "GET", "/v1/review-tasks/own-decisions", &["accessProfile", "cursor", "limit", "queue"], READ_HEADERS, false),
    shape("listSupervisoryReviewTasks", "GET", "/v1/review-tasks/supervision", &["accessProfile", "cursor", "limit", "queue", "requestId"], READ_HEADERS, false),
    shape("getReviewTask", "GET", "/v1/review-tasks/{taskId}", PROFILE_QUERY, READ_HEADERS, false),
    shape("askApplicant", "POST", "/v1/review-tasks/{taskId}/asks", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("assignReviewTask", "POST", "/v1/review-tasks/{taskId}/assign", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("claimReviewTask", "POST", "/v1/review-tasks/{taskId}/claim", PROFILE_QUERY, WRITE_HEADERS, false),
    shape("getReviewTaskContext", "GET", "/v1/review-tasks/{taskId}/context", PROFILE_QUERY, READ_HEADERS, false),
    shape("decideReviewTask", "POST", "/v1/review-tasks/{taskId}/decisions", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("delegateReviewTask", "POST", "/v1/review-tasks/{taskId}/delegate", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("deleteReviewDecisionDraft", "DELETE", "/v1/review-tasks/{taskId}/draft", PROFILE_QUERY, WRITE_HEADERS, false),
    shape("getReviewDecisionDraft", "GET", "/v1/review-tasks/{taskId}/draft", PROFILE_QUERY, READ_HEADERS, false),
    shape("saveReviewDecisionDraft", "PUT", "/v1/review-tasks/{taskId}/draft", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("listReviewTaskGrants", "GET", "/v1/review-tasks/{taskId}/task-grants", PROFILE_QUERY, READ_HEADERS, false),
    shape("approveReviewTaskGrant", "POST", "/v1/review-tasks/{taskId}/task-grants", PROFILE_QUERY, WRITE_HEADERS, true),
    shape("previewReviewTaskTemplates", "GET", "/v1/review-tasks/{taskId}/task-templates", PROFILE_QUERY, READ_HEADERS, false),
];

/// Whether `segment` is an identifier as Casework writes it: a UUID in lower-case
/// hyphenated form. The sender matches no other spelling.
pub(crate) fn identifier_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The shape a call of `method` to `relative`, the path below the source-pair
/// module's prefix with no query, is, if any. The method is compared as
/// written, so `get` or `HEAD` matches no shape. Each fixed segment is
/// compared byte for byte and each identifier must be a lower-case
/// hyphenated UUID, so no other spelling of a shape's path matches.
pub(crate) fn matching(method: &str, relative: &str) -> Option<&'static Shape> {
    let written: Vec<&str> = relative.strip_prefix('/')?.split('/').collect();
    SHAPES.iter().find(|shape| {
        let template: Vec<&str> = shape.path[1..].split('/').collect();
        shape.method == method
            && template.len() == written.len()
            && template.iter().zip(&written).all(|(expected, segment)| {
                if expected.starts_with('{') {
                    identifier_segment(segment)
                } else {
                    expected == segment
                }
            })
    })
}

/// Whether the route prefix `relative`, written below the source-pair module's
/// prefix (it starts with `/`), holds the path of any shape for some identifier.
/// It follows the gateway's prefix rule: a prefix that ends with `/` holds the
/// paths that start with it; one without holds its own path and the paths below
/// it at a segment boundary. Such a prefix would take shape calls away from the
/// sender, so the configuration refuses it.
pub(crate) fn prefix_holds_a_shape(relative: &str) -> bool {
    let Some(rest) = relative.strip_prefix('/') else {
        return false;
    };
    let open = rest.is_empty() || rest.ends_with('/');
    let written: Vec<&str> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.trim_end_matches('/').split('/').collect()
    };
    SHAPES.iter().any(|shape| {
        let template: Vec<&str> = shape.path[1..].split('/').collect();
        let fits = if open {
            written.len() < template.len()
        } else {
            written.len() <= template.len()
        };
        fits && written.iter().zip(&template).all(|(segment, expected)| {
            if expected.starts_with('{') {
                identifier_segment(segment)
            } else {
                segment == expected
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The built-in table equals Casework's shape file, row for row.
    #[test]
    fn the_built_in_table_equals_the_casework_shape_file() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../products/casework/contracts/source-pair-routes.json"
        ))
        .expect("the shape file is JSON");
        let rows = file["shapes"].as_array().expect("the file lists shapes");
        let names = |value: &serde_json::Value| -> Vec<String> {
            value
                .as_array()
                .expect("a list of names")
                .iter()
                .map(|name| name.as_str().expect("a name").to_owned())
                .collect()
        };
        assert_eq!(rows.len(), SHAPES.len());
        for (row, shape) in rows.iter().zip(SHAPES) {
            assert_eq!(row["operationId"], shape.operation);
            assert_eq!(row["method"], shape.method, "{}", shape.operation);
            assert_eq!(row["path"], shape.path, "{}", shape.operation);
            assert_eq!(names(&row["query"]), shape.query, "{}", shape.operation);
            assert_eq!(names(&row["headers"]), shape.headers, "{}", shape.operation);
            assert_eq!(row["jsonBody"], shape.json_body, "{}", shape.operation);
        }
    }

    #[test]
    fn identifiers_are_lower_case_hyphenated_uuids_only() {
        assert!(identifier_segment("00000000-0000-4000-8000-00000000000a"));
        for refused in [
            "00000000-0000-4000-8000-00000000000A",
            "00000000000040008000000000000001",
            "{00000000-0000-4000-8000-000000000001}",
            "00000000-0000-4000-8000-0000000000011",
            "00000000_0000-4000-8000-000000000001",
            "",
        ] {
            assert!(!identifier_segment(refused), "{refused}");
        }
    }

    #[test]
    fn a_nested_prefix_holds_a_shape_only_where_the_gateway_would_route_one() {
        let id = "00000000-0000-4000-8000-000000000001";
        for holds in [
            "/".to_owned(),
            "/v1".to_owned(),
            "/v1/".to_owned(),
            "/v1/review-tasks".to_owned(),
            "/v1/review-tasks/".to_owned(),
            "/v1/review-tasks/next".to_owned(),
            format!("/v1/review-tasks/{id}"),
            format!("/v1/review-tasks/{id}/"),
            format!("/v1/review-tasks/{id}/draft"),
            "/v1/directory/caseload/".to_owned(),
            format!("/v1/review-requests/{id}/notes"),
        ] {
            assert!(prefix_holds_a_shape(&holds), "{holds}");
        }
        for clear in [
            "",
            "v1/",
            "/v2/",
            "/v1/review-policies/",
            "/v1/review-tasks/next/",
            "/v1/review-tasks/nex",
            "/v1/review-tasks/00000000-0000-4000-8000-00000000000A/",
            "/v1/directory/targets",
            "/v1/directory/caseload/apply/",
        ] {
            assert!(!prefix_holds_a_shape(clear), "{clear}");
        }
        let draft = format!("/v1/review-tasks/{id}/draft/");
        assert!(!prefix_holds_a_shape(&draft));
    }
}

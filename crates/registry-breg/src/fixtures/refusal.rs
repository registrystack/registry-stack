// SPDX-License-Identifier: Apache-2.0
//! What a journeys refusal tells the author: a class, the member to edit, the
//! cause and the fix.
//!
//! A refusal never repeats a scalar the author wrote. It names the members of
//! the journeys format, the identifiers and accepted values the project
//! declares, and the captures earlier steps declare (CFG-SEC-3).

use registry_platform_yaml::Report;

use super::FixtureError;

/// The most declared names one refusal lists.
const MAXIMUM_LISTED_NAMES: usize = 20;

/// One authored mistake in a journey step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepRefusal {
    /// The stable class, `breg.journeys.<condition>` (CFG-DIAG-3).
    pub code: &'static str,
    /// RFC 6901 pointer from the step to the member to edit.
    pub pointer: String,
    /// The problem is the member's name, not its value.
    pub at_key: bool,
    pub message: String,
    pub suggested_action: String,
}

pub(super) fn refuse(
    code: &'static str,
    pointer: impl Into<String>,
    message: impl Into<String>,
    suggested_action: impl Into<String>,
) -> FixtureError {
    step_refusal(
        code,
        pointer.into(),
        false,
        message.into(),
        suggested_action.into(),
    )
}

/// Refuse a member for its name: one the project does not declare, or one the
/// request does not take.
pub(super) fn refuse_key(
    code: &'static str,
    pointer: impl Into<String>,
    message: impl Into<String>,
    suggested_action: impl Into<String>,
) -> FixtureError {
    step_refusal(
        code,
        pointer.into(),
        true,
        message.into(),
        suggested_action.into(),
    )
}

fn step_refusal(
    code: &'static str,
    pointer: String,
    at_key: bool,
    message: String,
    suggested_action: String,
) -> FixtureError {
    FixtureError::StepRefused(Box::new(StepRefusal {
        code,
        pointer,
        at_key,
        message,
        suggested_action,
    }))
}

/// The pointer of the member `key` under `pointer`.
pub(super) fn member(pointer: &str, key: &str) -> String {
    format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"))
}

/// The names the project declares, for a sentence that ends in them.
pub(super) fn names<N: AsRef<str>>(declared: impl IntoIterator<Item = N>) -> String {
    let declared = declared.into_iter().collect::<Vec<_>>();
    if declared.is_empty() {
        return "none".to_owned();
    }
    let mut listed = declared
        .iter()
        .take(MAXIMUM_LISTED_NAMES)
        .map(|name| format!("`{}`", name.as_ref()))
        .collect::<Vec<_>>()
        .join(", ");
    if declared.len() > MAXIMUM_LISTED_NAMES {
        listed.push_str(&format!(
            " and {} more",
            declared.len() - MAXIMUM_LISTED_NAMES
        ));
    }
    listed
}

/// Explain an unknown member that the rstack dev journeys format accepts, or
/// that belongs to another request form of this one. The reader already names
/// the member and lists the accepted ones.
pub(super) fn explain_unknown_members(mut report: Report) -> Report {
    for diagnostic in report.diagnostics_mut() {
        if diagnostic.code != "config.unknown-key" {
            continue;
        }
        if let Some(hint) = unknown_member_hint(&diagnostic.path) {
            diagnostic.suggested_action.push(' ');
            diagnostic.suggested_action.push_str(hint);
        }
    }
    report
}

fn unknown_member_hint(path: &str) -> Option<&'static str> {
    let mut segments = path.split('/').skip(1);
    let (Some("journeys"), Some(_), Some("steps"), Some(_)) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    Some(match (segments.next()?, segments.next(), segments.next()) {
        ("as" | "client", None, _) => {
            "This is not the dev-journeys.yaml format of rstack dev: here `actor` names the development person, `accessProfile` the access profile and `claims.requesterClient` the client."
        }
        ("product" | "method" | "path" | "headers" | "body" | "raw" | "poll", None, _) => {
            "This is not the dev-journeys.yaml format of rstack dev: a step here writes no HTTP request. Name `recordType` or `action`, and describe the request in `request`, starting with its `type`."
        }
        ("idempotencyKey", None, _) => {
            "Write `idempotencyKey` inside `request`, and only for an `invoke` or `proposal` request. The test sends its own key for every other write."
        }
        ("data" | "input" | "values", None, _) => {
            "Write the body inside `request`: `data` for `create`, `values` for `lookup`, `input` for `invoke`, `target-conditions` and `proposal`."
        }
        ("request", Some("idempotencyKey"), None) => {
            "Only an `invoke` or `proposal` request takes `idempotencyKey`. The test sends its own key for every other write."
        }
        ("request", Some("op" | "operation" | "method"), None) => {
            "`request.type` names the operation, such as `create`, `get`, `patch` or `invoke`."
        }
        ("request", Some("data"), None) => {
            "Only a `create` request takes `data`. An `invoke`, `target-conditions` or `proposal` request takes `input`, a `patch` request takes `changes`, and a `lookup` request takes `values`."
        }
        ("request", Some("path" | "headers" | "body"), None) => {
            "This is not the dev-journeys.yaml format of rstack dev: BReg builds the HTTP request from `type` and the members beside it."
        }
        ("expect", Some("json" | "checks" | "code"), None) => {
            "This is not the dev-journeys.yaml format of rstack dev: here `expect.fields` holds the expected field values and `expect.problemCode` the expected problem code."
        }
        ("expect", Some("absentFields"), None) => {
            "The test already refuses a Record response that holds a field the access profile cannot read, so no member lists absent fields."
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_of_names_is_cut_and_counted() {
        assert_eq!(names(Vec::<&str>::new()), "none");
        assert_eq!(names(["a", "b"]), "`a`, `b`");
        let many = (0..23).map(|index| format!("n{index}")).collect::<Vec<_>>();
        assert!(names(&many).ends_with("`n19` and 3 more"));
    }

    #[test]
    fn a_member_pointer_escapes_its_key() {
        assert_eq!(member("/request/input", "a/b~c"), "/request/input/a~1b~0c");
    }
}

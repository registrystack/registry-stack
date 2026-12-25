// SPDX-License-Identifier: Apache-2.0
//! The one field of a start by which the operators of a workflow know a case.
//! The owner of the procedure names it. Without that, a case has no reference.

use registry_platform_yaml::DisplayText;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    definition::{authored, valid_pointer, Workflow},
    mapping_check::{text_at, TextAt},
    CoordinatorError,
};

/// The longest reference, and the longest name of its field.
pub(crate) const MAXIMUM_LENGTH: usize = 64;

/// The field of the start that names the case, and its name for operators.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CaseReferenceField {
    /// JSON Pointer to a text field of the Workflow input with a pattern and a maxLength of at most 64. Never name a field for a name, a birth date or a national ID.
    #[cfg_attr(
        feature = "schema",
        schemars(length(max = 256), regex(pattern = "^/([^~]|~[01])*$"))
    )]
    pub path: String,
    /// Name of the field for the operators of this workflow, of at most 64 characters.
    pub label: DisplayText,
}

/// A reference in its only form: 1 to 64 ASCII letters, digits and `. _ : / # -`.
/// Its debug form leaves the value out, so that no log can have it.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CaseReferenceValue(String);

impl CaseReferenceValue {
    /// `None` when the text does not have the form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let fits = (1..=MAXIMUM_LENGTH).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:/#-".contains(&byte));
        fits.then(|| Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for CaseReferenceValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CaseReferenceValue(..)")
    }
}

/// What the operators of a workflow see of the reference of a case.
#[derive(Clone, Debug, Serialize)]
pub struct CaseReference {
    pub label: String,
    /// `None` when the start had no value there, or one of another form.
    pub value: Option<CaseReferenceValue>,
}

impl CaseReferenceField {
    /// The reference that a start gives. A value that does not have the form is
    /// left out, because a start is never refused for its reference.
    pub(crate) fn read(&self, input: &Value) -> Option<CaseReferenceValue> {
        CaseReferenceValue::parse(input.pointer(&self.path)?.as_str()?)
    }

    /// The field as `check` and `explain` report it.
    pub(crate) fn describe(&self) -> Value {
        json!({"path": self.path, "label": self.label, "visibleTo": "workflow-operators"})
    }
}

/// The line that `check` and `explain` print for [`CaseReferenceField::describe`].
pub(crate) fn render(described: &Value) -> Option<String> {
    Some(format!(
        "Case reference: {}, shown as \"{}\" to the operators of this workflow in its run list and inspection. Requesters do not see it. Only a value of 1 to 64 letters, digits and . _ : / # - is kept. A case with another value, and one that the calendar starts, has no reference.\n",
        described["path"].as_str()?,
        described["label"].as_str()?
    ))
}

/// What an author must correct. A saved procedure is not checked again, so a
/// stricter rule never stops a case.
pub(crate) fn findings(workflow: &Workflow) -> Vec<CoordinatorError> {
    let Some(field) = &workflow.case_reference else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if field.label.trim().is_empty() || field.label.chars().count() > MAXIMUM_LENGTH {
        findings.push(authored(
            "definition.case-reference",
            "/workflow/caseReference/label",
            "The case reference needs a name of 1 to 64 characters.",
            "Write the name that operators know the field by, such as Application number.",
        ));
    }
    if let Some((message, action)) = misplaced(&workflow.input, &field.path) {
        findings.push(authored(
            "definition.case-reference",
            "/workflow/caseReference/path",
            message,
            action,
        ));
    }
    findings
}

/// Why the path does not name a field that can be a reference, and the fix.
fn misplaced(input: &Value, path: &str) -> Option<(&'static str, &'static str)> {
    const BOUND: &str = "Give the field itself, and not only its alternatives, a pattern that only the reference has and a maxLength of at most 64, or name another field.";
    if !valid_pointer(path) {
        return Some((
            "expected a JSON Pointer of at most 256 characters, such as /applicationNumber",
            "Start the path with / and name one text field of workflow.input.",
        ));
    }
    match text_at(input, path) {
        TextAt::Undeclared => Some((
            "The workflow input does not declare this field.",
            "Name a field that workflow.input declares, such as /applicationNumber.",
        )),
        TextAt::Other => Some((
            "This field of the workflow input is not always text.",
            "Name a field with type: string.",
        )),
        TextAt::Text { pattern: false, .. } => Some((
            "This text field has no pattern, so it could hold anything, such as a name.",
            BOUND,
        )),
        TextAt::Text { longest, .. }
            if longest.is_none_or(|longest| longest > MAXIMUM_LENGTH as u64) =>
        {
            Some(("This text field has no maxLength of at most 64.", BOUND))
        }
        TextAt::Text { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definition::Definition;

    const NUMBER: &str = "{type: string, pattern: '^[A-Z]{2}-[0-9]{1,8}$', maxLength: 11}";

    fn project(reference: &str, field: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("workflow.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: licence
  version: \"1\"
workflow:
  deadlineSeconds: 3600
{reference}  input:
    type: object
    additionalProperties: false
    properties:
      application:
        type: object
        additionalProperties: false
        properties:
          number: {field}
  start: complete
  outcomes:
    done:
      type: \"null\"
  steps:
    complete:
      type: finish
      outcome: done
"
            ),
        )
        .unwrap();
        dir
    }

    fn named(path: &str, label: &str) -> String {
        format!("  caseReference:\n    path: {path}\n    label: {label}\n")
    }

    fn load(reference: &str, field: &str) -> crate::Result<Definition> {
        Definition::load(project(reference, field).path())
    }

    #[test]
    fn only_a_short_plain_text_is_a_reference() {
        let longest = "9".repeat(64);
        for fits in ["AP-2026-00017", "a", "a._:/#-9", "#17", longest.as_str()] {
            assert_eq!(CaseReferenceValue::parse(fits).unwrap().as_str(), fits);
        }
        let too_long = "9".repeat(65);
        for other in [
            "",
            " ",
            "AP 17",
            "AP-17\n",
            "Zoé",
            "AP\u{1b}[31m",
            "AP\u{202e}17",
            "a@example.invalid",
            too_long.as_str(),
        ] {
            assert!(CaseReferenceValue::parse(other).is_none(), "{other:?}");
        }
        let value = CaseReferenceValue::parse("AP-17").unwrap();
        assert!(!format!("{value:?}").contains("AP-17"));
    }

    #[test]
    fn a_start_gives_a_reference_only_where_the_owner_named_a_fitting_one() {
        let field = CaseReferenceField {
            path: "/application/number".into(),
            label: DisplayText::new("Application number").unwrap(),
        };
        let read = |input: Value| field.read(&input).map(|value| value.as_str().to_owned());
        assert_eq!(
            read(json!({"application": {"number": "AP-17"}})).as_deref(),
            Some("AP-17")
        );
        for other in [
            json!({"application": {"number": "Ada Lovelace"}}),
            json!({"application": {"number": 17}}),
            json!({"application": {"number": null}}),
            json!({"application": {}}),
            json!({"number": "AP-17"}),
            json!({"scheduledAt": "2026-01-01T00:00:00Z"}),
            Value::Null,
        ] {
            assert_eq!(read(other), None);
        }
    }

    #[test]
    fn a_reference_names_one_bounded_text_field_of_the_start() {
        let reference = named("/application/number", "Application number");
        let definition = load(&reference, NUMBER).unwrap();
        let field = definition.workflow.case_reference.as_ref().unwrap();
        assert_eq!(field.path, "/application/number");
        assert_eq!(field.label.as_str(), "Application number");
        // The bounds can also be behind a reference or in a part that always holds.
        for field in [
            "{type: string, allOf: [{pattern: '^[0-9]+$'}, {maxLength: 64}]}",
            "{type: string, maxLength: 200, pattern: '^[0-9]+$', allOf: [{maxLength: 20}]}",
        ] {
            assert!(load(&reference, field).is_ok(), "{field}");
        }
    }

    #[test]
    fn check_names_the_place_and_the_fix_of_a_field_that_cannot_be_a_reference() {
        let path = "/workflow/caseReference/path";
        let label = "/workflow/caseReference/label";
        let number = |path: &str| named(path, "Application number");
        for (reference, field, place, says) in [
            (number("/application/id"), NUMBER, path, "does not declare"),
            (
                number("/application/number/0"),
                NUMBER,
                path,
                "does not declare",
            ),
            (number("application"), NUMBER, path, "JSON Pointer"),
            (number("/application"), NUMBER, path, "not always text"),
            (
                number("/application/number"),
                "{type: integer}",
                path,
                "not always text",
            ),
            (
                number("/application/number"),
                "{type: [string, 'null'], pattern: '^[0-9]+$', maxLength: 9}",
                path,
                "not always text",
            ),
            (
                number("/application/number"),
                "{type: string, maxLength: 9}",
                path,
                "no pattern",
            ),
            (
                number("/application/number"),
                "{type: string, pattern: '^[0-9]+$'}",
                path,
                "maxLength",
            ),
            (
                number("/application/number"),
                "{type: string, pattern: '^[0-9]+$', maxLength: 65}",
                path,
                "maxLength",
            ),
            // One alternative alone does not bound every value.
            (
                number("/application/number"),
                "{type: string, anyOf: [{pattern: '^[0-9]+$', maxLength: 9}, {}]}",
                path,
                "no pattern",
            ),
            // Both belong at the field itself, not only in its alternatives.
            (
                number("/application/number"),
                "{type: string, anyOf: [{pattern: '^A[0-9]+$', maxLength: 9}, {pattern: '^B[0-9]+$', maxLength: 9}]}",
                path,
                "no pattern",
            ),
            (
                named("/application/number", "' '"),
                NUMBER,
                label,
                "1 to 64",
            ),
            (
                named("/application/number", &"n".repeat(65)),
                NUMBER,
                label,
                "1 to 64",
            ),
        ] {
            let error = load(&reference, field).err().unwrap();
            let found = error.report().into_diagnostics();
            assert_eq!(found.len(), 1, "{reference}{field}");
            assert_eq!(found[0].code, "coordinator.definition.case-reference");
            assert_eq!(found[0].path, place, "{reference}{field}");
            assert!(found[0].message.contains(says), "{}", found[0].message);
            assert!(!found[0].suggested_action.is_empty());
        }
        let unknown = format!("{}    search: true\n", number("/application/number"));
        assert!(load(&unknown, NUMBER).is_err());
        let invisible = named("/application/number", "\"Number\\u202e\"");
        assert!(load(&invisible, NUMBER).is_err());
    }

    #[test]
    fn a_reference_is_in_the_revision_only_when_an_owner_names_one() {
        let without = load("", NUMBER).unwrap();
        let sealed: Value = serde_json::from_str(&without.snapshot().unwrap()).unwrap();
        assert!(sealed["workflow"].get("caseReference").is_none());
        let with = load(&named("/application/number", "Application number"), NUMBER).unwrap();
        assert_ne!(with.digest, without.digest);
        let renamed = load(&named("/application/number", "Number"), NUMBER).unwrap();
        assert_eq!(with.digest, renamed.digest, "a name is not in a revision");
        let restored = Definition::from_snapshot(&with.snapshot().unwrap()).unwrap();
        assert_eq!(
            restored.workflow.case_reference,
            with.workflow.case_reference
        );
        assert_eq!(restored.digest, with.digest);
    }

    #[test]
    fn check_and_explain_say_which_field_and_who_sees_it() {
        let with = load(&named("/application/number", "Application number"), NUMBER).unwrap();
        let line = render(&with.explain().unwrap()["caseReference"]).unwrap();
        for part in [
            "/application/number",
            "Application number",
            "operators of this workflow",
            "Requesters do not see it",
        ] {
            assert!(line.contains(part), "{line}");
        }
        // The pattern may allow more than a reference may hold.
        let spaced = "{type: string, pattern: '^AP [0-9/]+$', maxLength: 11}";
        let spaced = load(&named("/application/number", "Application number"), spaced).unwrap();
        let line = render(&spaced.explain().unwrap()["caseReference"]).unwrap();
        for part in ["1 to 64 letters, digits and . _ : / # -", "calendar"] {
            assert!(line.contains(part), "{line}");
        }
        let without = load("", NUMBER).unwrap().explain().unwrap();
        assert!(without.get("caseReference").is_none());
        assert_eq!(render(&without["caseReference"]), None);
    }
}

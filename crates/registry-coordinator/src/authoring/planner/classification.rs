// SPDX-License-Identifier: Apache-2.0
//! Translate a provider's codes, then apply the institution's complete table.

use super::{invalid, property, valid_line, JsonPointer, Offer};
use crate::{definition, CoordinatorError, Result};
use registry_platform_yaml::{lookalike_local_id_pairs, DisplayText, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Classification {
    /// Only this provider result supplies observations for the table.
    pub(super) on_result: LocalId,
    /// One to eight named observations from distinct response fields.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 8)))]
    pub(super) observations: BTreeMap<LocalId, Observation>,
    /// Distinct findings available to the procedure in place of the selected result.
    #[serde(deserialize_with = "findings")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueList<LocalId>", length(min = 2, max = 32))
    )]
    pub(super) findings: Vec<LocalId>,
    /// One row per combination of observation meanings, with no default.
    #[cfg_attr(feature = "schema", schemars(length(min = 2, max = 32)))]
    pub(super) rows: Vec<Row>,
}

fn findings<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<Vec<LocalId>, D::Error> {
    UniqueList::deserialize(reader).map(UniqueList::into_vec)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ClassificationObservation")
)]
pub(super) struct Observation {
    /// Human name shown when reviewing this observation.
    pub(super) label: DisplayText,
    /// Response field in the form /body/field, separate from the decision and selectors.
    #[serde(serialize_with = "serialize_path")]
    pub(super) path: JsonPointer,
    /// Every provider code for this field, each mapped to its own local meaning.
    #[cfg_attr(feature = "schema", schemars(schema_with = "codes_schema"))]
    pub(super) codes: BTreeMap<String, LocalId>,
}

fn serialize_path<S: serde::Serializer>(
    path: &JsonPointer,
    writer: S,
) -> std::result::Result<S::Ok, S::Error> {
    writer.serialize_str(&path.0)
}

#[cfg(feature = "schema")]
fn codes_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let external = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    let meaning = generator.subschema_for::<LocalId>();
    schemars::json_schema!({
        "type":"object", "minProperties":1, "maxProperties":32,
        "propertyNames":{"allOf":[external,{"pattern":"^[A-Za-z0-9_.-]{1,64}$"}]},
        "additionalProperties":meaning
    })
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct Row {
    /// One local meaning for each named observation.
    #[cfg_attr(feature = "schema", schemars(schema_with = "when_schema"))]
    pub(super) when: BTreeMap<LocalId, LocalId>,
    /// Finding returned for this exact combination.
    pub(super) finding: LocalId,
}

#[cfg(feature = "schema")]
fn when_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let id = generator.subschema_for::<LocalId>();
    schemars::json_schema!({
        "type":"object","minProperties":1,"maxProperties":8,
        "propertyNames":id,"additionalProperties":id
    })
}

fn body_field(pointer: &JsonPointer) -> Result<&str> {
    pointer
        .0
        .strip_prefix("/body/")
        .filter(|field| definition::valid_field_name(field))
        .ok_or_else(|| invalid("Select each classification field directly under /body."))
}

// The installation supplies the verified file and offer prefix. Keep raw
// provider codes out of paths as well as messages.
fn problem(field: &str, message: impl Into<String>, repair: impl Into<String>) -> CoordinatorError {
    let mut error = CoordinatorError::new("pack.contract", message).suggest(repair);
    error.field = Some(format!("/classification/{field}").into_boxed_str());
    error
}

impl Observation {
    fn validate(&self, id: &LocalId, response: &Value) -> Result<()> {
        if !valid_line(&self.label) {
            return Err(problem(
                &format!("observations/{id}/label"),
                "The observation label is blank, too long or contains a control character.",
                "Use a single-line label of at most 512 bytes.",
            ));
        }
        let codes = format!("observations/{id}/codes");
        if !(1..=32).contains(&self.codes.len())
            || self.codes.keys().any(|code| {
                !(1..=64).contains(&code.len())
                    || !code
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
            })
        {
            return Err(problem(
                &codes,
                "The provider codes exceed the allowed count or use an invalid spelling.",
                "Declare one to 32 codes of one to 64 ASCII letters, digits, dots, hyphens or underscores each.",
            ));
        }
        if self.codes.values().collect::<BTreeSet<_>>().len() != self.codes.len()
            || !lookalike_local_id_pairs(self.codes.values().map(LocalId::as_str)).is_empty()
        {
            return Err(problem(
                &codes,
                "Two provider codes have identical or easily confused meanings.",
                "Use distinct meanings that differ by more than a hyphen or underscore.",
            ));
        }
        let schema = property(response, &self.path, false).map_err(|_| {
            problem(
                &format!("observations/{id}/path"),
                "The selected field is unavailable in the response contract.",
                "Select a declared string field directly under /body.",
            )
        })?;
        let validator = definition::compile_schema(schema)?;
        if schema["type"] != "string"
            || !schema["enum"].as_array().is_some_and(|values| {
                values.len() == self.codes.len()
                    && values.iter().all(|v| validator.is_valid(v))
                    && self
                        .codes
                        .keys()
                        .all(|code| values.iter().any(|v| v == code))
            })
        {
            return Err(problem(
                &codes,
                "The provider codes do not match the allowed values of the response field.",
                "Map every valid string in the response field's enum exactly once and remove other codes.",
            ));
        }
        Ok(())
    }
}

impl Classification {
    pub(super) fn validate(
        &self,
        offer: &Offer,
        response: &Value,
        results: &[String],
    ) -> Result<()> {
        if offer.expose.is_some() || !results.iter().any(|r| r == self.on_result.as_str()) {
            return Err(problem(
                "onResult",
                "Classification needs a declared result and cannot expose response fields.",
                "Select a declared result for classification and omit expose.",
            ));
        }
        if !(1..=8).contains(&self.observations.len())
            || !lookalike_local_id_pairs(self.observations.keys().map(LocalId::as_str)).is_empty()
            || self
                .observations
                .keys()
                .any(|name| !definition::valid_field_name(name.as_str()))
        {
            return Err(problem(
                "observations",
                "The observation count or names are invalid.",
                "Declare one to eight distinctly named observations.",
            ));
        }
        let mut fields = offer
            .query
            .keys()
            .map(|key| key.0.as_str())
            .collect::<BTreeSet<_>>();
        if !fields.insert(body_field(
            offer
                .decision
                .as_ref()
                .ok_or_else(|| invalid("A findings table needs a decision field."))?,
        )?) {
            return Err(invalid(
                "Use a different field for the decision and request selectors.",
            ));
        }
        let mut combinations = 1;
        for (id, observation) in &self.observations {
            if !body_field(&observation.path).is_ok_and(|field| fields.insert(field)) {
                return Err(problem(
                    &format!("observations/{id}/path"),
                    "The observation needs a separate response field.",
                    "Choose a field directly under /body unused by the decision, request selectors or other observations.",
                ));
            }
            observation.validate(id, response)?;
            combinations *= observation.codes.len();
            if combinations > 32 {
                return Err(problem(
                    "observations",
                    "The observations yield more than 32 combinations.",
                    "Reduce the number of observation fields or meanings.",
                ));
            }
        }
        let mut seen = BTreeMap::new();
        for (index, row) in self.rows.iter().enumerate() {
            let when = format!("rows/{index}/when");
            if !row.when.keys().eq(self.observations.keys()) {
                return Err(problem(
                    &when,
                    "The row does not name exactly the declared observations.",
                    "Set one meaning for every observation and remove any other names.",
                ));
            }
            for (id, meaning) in &row.when {
                if !self.observations[id]
                    .codes
                    .values()
                    .any(|value| value == meaning)
                {
                    return Err(problem(
                        &format!("{when}/{id}"),
                        "The row uses an unknown observation meaning.",
                        "Choose a local meaning from this observation's codes.",
                    ));
                }
            }
            if let Some(first) = seen.insert(&row.when, index) {
                return Err(problem(
                    &when,
                    format!("This combination duplicates row {}.", first + 1),
                    "Keep one row per combination. Correct this row or remove the duplicate.",
                ));
            }
        }
        if seen.len() < combinations {
            // Enumerate only on error. At most 32 combinations are possible.
            let missing = (0..combinations)
                .map(|mut position| {
                    self.observations
                        .iter()
                        .map(|(id, observation)| {
                            let count = observation.codes.len();
                            let meaning = observation.codes.values().nth(position % count).unwrap();
                            position /= count;
                            (id.clone(), meaning.clone())
                        })
                        .collect::<BTreeMap<_, _>>()
                })
                .find(|row| !seen.contains_key(row))
                .expect("fewer distinct rows than combinations");
            let example = missing
                .iter()
                .map(|(id, meaning)| format!("{id}={meaning}"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(problem(
                "rows",
                format!(
                    "The table is missing {} of {combinations} combinations.",
                    combinations - seen.len()
                ),
                format!("Add a row for {example}. Give each combination exactly one finding."),
            ));
        }
        self.effective(None)?;
        Ok(())
    }

    pub(super) fn effective<'a>(&'a self, local: Option<&'a [Row]>) -> Result<&'a [Row]> {
        let rows = local.unwrap_or(&self.rows);
        if rows.len() != self.rows.len()
            || rows
                .iter()
                .zip(&self.rows)
                .any(|(row, original)| row.when != original.when)
        {
            return Err(invalid(
                "Keep every combination in the installed order and change only its finding.",
            ));
        }
        let used = rows.iter().map(|row| &row.finding).collect::<BTreeSet<_>>();
        if !(2..=32).contains(&self.findings.len())
            || !lookalike_local_id_pairs(self.findings.iter().map(LocalId::as_str)).is_empty()
            || self.findings.iter().collect::<BTreeSet<_>>() != used
        {
            return Err(invalid("Declare at least two distinct findings and use exactly those findings in the table."));
        }
        Ok(rows)
    }

    // The caller supplies the checked decision expression after correlation.
    // Only ordinal positions form variable names. All provider codes, field
    // names and local identifiers are validated ASCII string literals.
    pub(super) fn code(&self, local: Option<&[Row]>, decision: &str) -> Result<String> {
        let rows = self.effective(local)?;
        let mut code = format!(
            "    let finding = {decision};\n    if finding == \"{}\" {{\n",
            self.on_result
        );
        for (index, observation) in self.observations.values().enumerate() {
            let field = body_field(&observation.path)?;
            writeln!(
                code,
                "        let code{index} = args.response.body[{field:?}];"
            )
            .unwrap();
            writeln!(code, "        let meaning{index} = \"\";").unwrap();
            for (raw, meaning) in &observation.codes {
                writeln!(
                    code,
                    "        if code{index} == {raw:?} {{ meaning{index} = \"{meaning}\"; }}"
                )
                .unwrap();
            }
            writeln!(
                code,
                "        if meaning{index} == \"\" {{ throw \"invalid-observation\"; }}"
            )
            .unwrap();
        }
        for row in rows {
            let condition = row
                .when
                .values()
                .enumerate()
                .map(|(index, meaning)| format!("meaning{index} == \"{meaning}\""))
                .collect::<Vec<_>>()
                .join(" && ");
            writeln!(
                code,
                "        if {condition} {{ finding = \"{}\"; }}",
                row.finding
            )
            .unwrap();
        }
        writeln!(
            code,
            "        if finding == \"{}\" {{ throw \"missing-classification\"; }}",
            self.on_result
        )
        .unwrap();
        code.push_str("    }\n");
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        definition::FunctionDefinition,
        functions::{self, Transforms},
    };
    use serde_json::json;

    fn table() -> Value {
        json!({
            "onResult":"recorded",
            "observations":{"reading":{"label":"Reading","path":"/body/field",
                "codes":{"P":"passed","F":"failed"}}},
            "findings":["satisfactory","adverse"],
            "rows":[
                {"when":{"reading":"passed"},"finding":"satisfactory"},
                {"when":{"reading":"failed"},"finding":"adverse"}
            ]
        })
    }

    fn response() -> Value {
        json!({"type":"object","properties":{"body":{"type":"object","properties":{
            "status":{"type":"string","enum":["recorded","pending","withheld"]},
            "reference":{"type":"string"},
            "field":{"type":"string","enum":["F","P"]}
        }}}})
    }

    fn validate(value: Value, response: &Value) -> Result<Classification> {
        let offer = serde_json::from_value(json!({
            "label":"Check readings","kind":"action","operation":"read","decision":"/body/status",
            "inputs":{"request":"application"},"query":{"reference":{"slot":"request","field":"id"}}
        }))
        .unwrap();
        let table: Classification = serde_json::from_value(value).unwrap();
        table.validate(
            &offer,
            response,
            &["recorded".into(), "pending".into(), "withheld".into()],
        )?;
        Ok(table)
    }

    #[test]
    fn only_complete_unambiguous_tables_are_accepted() {
        let valid = table();
        assert_eq!(
            serde_json::to_value(validate(valid.clone(), &response()).unwrap()).unwrap(),
            valid
        );
        for (path, bad) in [
            ("/onResult", json!("unknown")),
            ("/observations", json!({})),
            ("/observations/reading/path", json!("/body/status")),
            ("/observations/reading/path", json!("/body/reference")),
            ("/observations/reading/path", json!("/body/field/extra")),
            (
                "/observations/reading/codes",
                json!({"P":"passed","F":"passed"}),
            ),
            (
                "/observations/reading/codes",
                json!({"P":"passed","F":"failed","U":"unknown"}),
            ),
            ("/findings", json!(["satisfactory", "adverse", "unused"])),
            ("/rows", json!([valid["rows"][0]])),
            ("/rows/0/when", json!({})),
            ("/rows/0/when", json!({"reading":"passed","other":"passed"})),
            ("/rows/0/when/reading", json!("failed")),
            ("/rows/0/when/reading", json!("unknown")),
            ("/rows/0/finding", json!("unknown")),
            ("/rows/0/finding", json!("adverse")),
        ] {
            let mut broken = valid.clone();
            *broken.pointer_mut(path).unwrap() = bad;
            assert_eq!(
                validate(broken, &response()).unwrap_err().code,
                "pack.contract",
                "{path}"
            );
        }
        for schema in [
            json!({"type":"string"}),
            json!({"type":"string","enum":["P","F"],"const":"P"}),
            json!({"type":"string","enum":["P","U"]}),
            json!({"type":"string","enum":["P","F","U"]}),
        ] {
            let mut contract = response();
            contract["properties"]["body"]["properties"]["field"] = schema;
            assert_eq!(
                validate(valid.clone(), &contract).unwrap_err().code,
                "pack.contract"
            );
        }
    }

    #[test]
    fn code_grammar_applies_even_when_the_response_enum_matches() {
        for bad in [
            "".to_owned(),
            "P".repeat(65),
            "P\"".into(),
            "P+".into(),
            "é".into(),
        ] {
            let mut contract = response();
            let mut value = table();
            value["observations"]["reading"]["codes"] =
                json!({(bad.clone()):"passed","F":"failed"});
            contract["properties"]["body"]["properties"]["field"]["enum"] = json!(["F", bad]);
            assert_eq!(
                validate(value, &contract).unwrap_err().code,
                "pack.contract"
            );
        }
    }

    #[test]
    fn bound_the_cartesian_product_not_just_the_supplied_rows() {
        let mut contract = response();
        let mut value = table();
        let mut body = json!({"status":"recorded","field":"P"});
        for n in 1..=5 {
            let field = format!("field{n}");
            contract["properties"]["body"]["properties"][&field] =
                json!({"type":"string","enum":["P","F"]});
            value["observations"][&field] = json!({"label":field,"path":format!("/body/{field}"),"codes":{"P":"passed","F":"failed"}});
            body[&field] = json!("F");
            if n == 5 {
                let error = validate(value.clone(), &contract).unwrap_err();
                assert!(error.message.contains("32"));
                break;
            }
            let rows = value["rows"].as_array_mut().unwrap();
            let mut failed = rows.clone();
            for row in rows.iter_mut() {
                row["when"][&field] = json!("passed");
            }
            for row in &mut failed {
                row["when"][&field] = json!("failed");
                row["finding"] = json!("adverse");
            }
            rows.extend(failed);
            if n == 4 {
                let table = validate(value.clone(), &contract).unwrap();
                assert_eq!(table.rows.len(), 32);
                assert_eq!(
                    run(&compile(&table, None), body.clone()).unwrap(),
                    "adverse"
                );
            }
        }
    }

    fn compile(table: &Classification, local: Option<&[Row]>) -> Transforms {
        let code = table.code(local, "args.response.body.status").unwrap();
        let source = format!("fn classify(args) {{\n{code}    finding\n}}\n");
        let mut function = FunctionDefinition {
            runtime: "rhai".into(),
            profile: functions::PURE_PROFILE.into(),
            capabilities: BTreeSet::new(),
            abi: functions::INTERPRETER_ABI.into(),
            source: "functions.rhai".into(),
            entrypoint: "classify".into(),
            inputs: BTreeMap::from([("response".into(), json!({"type":"object"}))]),
            output: json!({"type":"string"}),
            limits: Default::default(),
            revision: String::new(),
            label: None,
            description: None,
        };
        function.revision = functions::revision(&function, &source).unwrap();
        Transforms::compile(
            &BTreeMap::from([(function.source.clone(), source)]),
            &BTreeMap::from([("classify".into(), function)]),
        )
        .unwrap()
    }

    fn run(transforms: &Transforms, body: Value) -> Result<Value> {
        transforms.evaluate("classify", &json!({"response":{"body":body}}), true)
    }

    #[test]
    fn classify_only_the_named_decision_and_refuse_missing_or_invalid_codes() {
        let table = validate(table(), &response()).unwrap();
        let transforms = compile(&table, None);
        for (code, finding) in [("P", "satisfactory"), ("F", "adverse")] {
            assert_eq!(
                run(&transforms, json!({"status":"recorded","field":code})).unwrap(),
                finding
            );
        }
        for status in ["pending", "withheld"] {
            assert_eq!(run(&transforms, json!({"status":status})).unwrap(), status);
            assert_eq!(
                run(&transforms, json!({"status":status,"field":"P"})).unwrap(),
                status
            );
        }
        for body in [
            json!({"status":"recorded"}),
            json!({"status":"recorded","field":false}),
            json!({"status":"recorded","field":"passed"}),
            json!({"status":"recorded","field":"X"}),
        ] {
            assert_eq!(
                run(&transforms, body).unwrap_err().code,
                "transform.execution"
            );
        }
    }

    #[test]
    fn only_the_finding_assignment_can_change_locally() {
        let table = validate(table(), &response()).unwrap();
        let mut rows = table.rows.clone();
        rows.swap(0, 1);
        assert_eq!(
            table.effective(Some(&rows)).unwrap_err().code,
            "pack.contract"
        );
        rows[0].when = table.rows[0].when.clone();
        rows[1].when = table.rows[1].when.clone();
        assert_eq!(
            run(
                &compile(&table, Some(&rows)),
                json!({"status":"recorded","field":"P"})
            )
            .unwrap(),
            "adverse"
        );
        rows[0].finding = rows[1].finding.clone();
        assert_eq!(
            table.effective(Some(&rows)).unwrap_err().code,
            "pack.contract"
        );
        rows[0].finding = LocalId::new("unknown").unwrap();
        assert_eq!(
            table.effective(Some(&rows)).unwrap_err().code,
            "pack.contract"
        );
        assert_eq!(
            table.effective(Some(&rows[..1])).unwrap_err().code,
            "pack.contract"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Compile the saved bindings with the same observation rules for examples
//! and checked projects. The only generated code uses checked identifiers.
use super::super::question::{
    Ask, Own, Purpose, CLOSED_EXIT, COMPLETION, COULD_NOT_DO, DONE, REASON_FIELD, RESULT_FIELD,
};
use super::{refusal, InstalledOffer, PENDING_EXIT};
use crate::{
    authoring::activities::ANSWER_STATUSES, definition::valid_field_name, CoordinatorError, Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fmt::Write};

impl InstalledOffer<'_> {
    // A string in a different record is not a result for this request.
    // Require a copy of every selector, even for pending observations.
    pub(super) fn correlates(&self) -> bool {
        // The review contract itself ties a result to its exact request, the
        // host refuses a record or receipt other than the reviewed record, and
        // a service function checks its typed receipt against the posted request.
        if self.ask().is_some()
            || self.record().is_some()
            || self.disposition().is_some()
            || self.service_function().is_some()
        {
            return true;
        }
        let Some(response) = &self.read().response_schema else {
            return false;
        };
        let body = &response.0.as_value()["properties"]["body"];
        (self.observation().is_some() || self.work.query.len() <= 15)
            && self.work.query.keys().all(|key| {
                body["properties"][&key.0]["type"] == "string"
                    && body["required"]
                        .as_array()
                        .is_some_and(|fields| fields.iter().any(|field| field == &key.0))
                    && self.decision() != format!("/body/{}", key.0)
            })
            && self.decision().split('/').skip(1).all(valid_field_name)
    }

    pub(super) fn bind(
        &self,
        project: &mut Value,
        functions: &mut String,
        step: &str,
        label: &str,
        op: &str,
        local: Option<&[super::super::classification::Row]>,
    ) -> Result<()> {
        if !self.correlates() {
            return Err(refusal("The service needs to return every request field in the response body and use named fields for the decision."));
        }
        if let Some(ask) = self.ask() {
            return self.bind_ask(&ask, project, functions, step, label);
        }
        if let Some(func) = self.service_function() {
            return self.bind_order(func, project, functions, step, label, op);
        }
        let read = self.read();
        if self.record().is_some() {
            let mapping = project["workflow"]["bindings"][step]
                .get_mut("input")
                .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
                .take();
            project["operations"][op] = json!({"uses":read.uses,"connection":read.connection});
            project["workflow"]["bindings"][step] =
                json!({"type":"call","operation":op,"input":mapping});
            project["workflow"]["activities"][step] =
                json!({"kind":self.work.kind,"label":label,"elements":[step]});
            return Ok(());
        }
        let response = read
            .response_schema
            .as_ref()
            .expect("verified response")
            .0
            .as_value();
        let gateway = format!("result-{step}");
        let name = format!("check-{op}");
        let entrypoint = name.replace('-', "_");
        let mapping = project["workflow"]["bindings"][step]
            .get_mut("input")
            .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
            .take();
        let mut inputs = json!({"response":{"operationOutput":op}});
        let mut values = json!({"response":{"type":"step","step":step}});
        let mut code = format!("fn {entrypoint}(args) {{\n");
        for (n, field) in self.work.query.keys().enumerate() {
            let key = &field.0;
            let value = if self.observation().is_some() {
                format!(r#"args.command.query["{key}"]"#)
            } else {
                let arg = format!("field{n}");
                inputs[&arg] = json!({"type":"string"});
                values[&arg] = mapping["fields"]["query"]["fields"][key].clone();
                format!("args.{arg}")
            };
            writeln!(
                code,
                r#"    if args.response.body["{key}"] != {value} {{ throw "request-mismatch"; }}"#
            )
            .unwrap();
        }
        let mut decision = "args.response".to_string();
        for part in self.decision().split('/').skip(1) {
            write!(decision, r#"["{part}"]"#).unwrap();
        }
        if let Some(table) = &self.work.classification {
            code.push_str(&table.code(local, &decision)?);
            decision = "finding".into();
        }
        let mut operation =
            json!({"uses":read.uses,"connection":read.connection,"responseSchema":response});
        let mut activity = json!({"kind":self.work.kind,"label":label,"elements":[step,gateway]});
        if let Some(expose) = &self.work.expose {
            if let Some(output) = expose
                .path
                .0
                .strip_prefix("/body/")
                .and_then(|s| registry_platform_yaml::LocalId::new(s).ok())
            {
                activity["outputs"][output.as_str()] = json!({"onExit":expose.on_exit});
            }
        }
        if self.observation().is_some() {
            if let Some(subject) = subject(project, &mapping) {
                activity["subject"] = subject;
            }
        }
        let workflow = &mut project["workflow"];
        workflow["bindings"][step] = json!({"type":"call","operation":op,"input":mapping});
        let (choose, output) =
            if let Some((completion, observation)) = read.completions.first_key_value() {
                let wait = format!("wait-{step}");
                inputs["command"] = json!({"operationInput":op});
                operation["completions"][completion.as_str()] = json!({"type":"bounded-poll",
                "interpret":name,"intervalSeconds":observation.interval_seconds});
                workflow["bindings"][&wait] =
                    json!({"type":"wait-for","completion":{"step":step,"name":completion}});
                activity["elements"] = json!([step, wait, gateway]);
                if self.work.classification.is_none() {
                    writeln!(code, "    let finding = {decision};").unwrap();
                }
                writeln!(
                    code,
                    r#"    if finding == "{}" {{ return #{{state: "pending"}}; }}"#,
                    observation.pending_result.as_str()
                )
                .unwrap();
                code.push_str("    #{state: \"complete\", result: #{finding: finding}}\n");
                (
                    json!({"type":"step","step":wait,"path":"/result/finding"}),
                    observation_schema(&self.exits),
                )
            } else {
                writeln!(code, "    {decision}").unwrap();
                (
                    json!({"type":"transform","transform":name,"inputs":values}),
                    json!({"type":"string","enum":self.exits}),
                )
            };
        workflow["bindings"][&gateway] = json!({"type":"choose","choose":choose});
        workflow["activities"][step] = activity;
        if project["operations"].get(op).is_none() {
            project["operations"][op] = operation;
            project["transforms"][name] = json!({"runtime":"rhai","source":"functions.rhai",
                "entrypoint":entrypoint,"inputs":inputs,"output":output});
            functions.push_str(&code);
            functions.push_str("}\n");
        }
        Ok(())
    }

    /// Bind a reviewed BReg disposition with its pinned generated Action
    /// contract, `ifUnchanged` record guard, and required approval output.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind_disposition(
        &self,
        disp: &super::super::disposition::Disposition,
        project: &mut Value,
        contracts: &mut BTreeMap<String, Vec<u8>>,
        step: &str,
        label: &str,
        op: &str,
        read_id: &str,
        decision_id: &str,
    ) -> Result<()> {
        let mapping = project["workflow"]["bindings"][step]
            .get_mut("input")
            .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
            .take();
        let read = self.read();
        let action = read
            .action
            .as_ref()
            .ok_or_else(|| refusal("The disposition operation needs a pinned BReg Action."))?;
        let (contract_key, contract_path) = self.contract_asset()?;
        let bytes = self.contract_bytes()?;
        project["contracts"][&contract_key] = json!({
            "type": "breg",
            "source": &contract_path,
        });
        contracts.insert(contract_path, bytes.to_vec());
        project["operations"][op] = json!({
            "uses": read.uses,
            "connection": read.connection,
            "action": {"contract": contract_key, "id": action.id},
        });
        project["workflow"]["bindings"][step] = json!({
            "type": "call",
            "operation": op,
            "ifUnchanged": read_id,
            "input": mapping,
        });
        project["workflow"]["activities"][decision_id]["outputs"][disp.on_decision.as_str()] =
            json!({"onExit": disp.on_decision});
        project["workflow"]["activities"][step] = json!({
            "kind": self.work.kind,
            "label": label,
            "elements": [step],
            "requires": [{"activity": decision_id, "output": disp.on_decision}],
        });
        Ok(())
    }

    /// Declare the operation of a service function and the Transform that reads
    /// its reply. Placements of one offer share both.
    fn declare_function(
        &self,
        func: &super::super::service_function::ServiceFunction,
        project: &mut Value,
        functions: &mut String,
        op: &str,
    ) -> Result<()> {
        if project["operations"].get(op).is_some() {
            return Ok(());
        }
        let read = self.read();
        let service_function = self.service_function_name()?;
        let interp_name = format!("interpret-{op}");
        let interp_entry = interp_name.replace('-', "_");
        project["operations"][op] = json!({
            "uses": read.uses,
            "connection": read.connection,
            "serviceFunction": service_function,
            "responseSchema": super::super::service_function::response_schema(),
            "interpret": interp_name,
        });
        project["transforms"][&interp_name] = json!({
            "runtime": "rhai",
            "source": "functions.rhai",
            "entrypoint": interp_entry,
            "inputs": {
                "command": {"operationInput": op},
                "response": {"operationOutput": op},
            },
            "output": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["state", "result"],
                        "properties": {
                            "state": {"type": "string", "const": "accepted"},
                            "result": func.receipt_schema(),
                        }
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["state", "code"],
                        "properties": {
                            "state": {"type": "string", "const": "refused"},
                            "code": {"type": "string", "enum": func.refusals()},
                        }
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["state"],
                        "properties": {
                            "state": {"type": "string", "const": "uncertain"},
                        }
                    }
                ]
            }
        });
        let mut refusal_checks = Vec::with_capacity(func.refusals().len());
        for code in func.refusals() {
            let literal = serde_json::to_string(code)
                .map_err(|_| refusal("The service function refusal list could not be prepared."))?;
            refusal_checks.push(format!("body.code == {literal}"));
        }
        let refusal_condition = refusal_checks.join(" || ");
        // The body holds the receipt and an unchanged copy of the request.
        let sent = func.sent_fields();
        let size = sent.len() + 1;
        let mut matches = String::new();
        for field in &sent {
            writeln!(
                matches,
                r#"    accepted = accepted && "{field}" in body && "{field}" in args.command && body["{field}"] == args.command["{field}"];"#
            )
            .unwrap();
        }
        let result = func
            .receipt_fields()
            .iter()
            .map(|field| format!(r#""{field}": body["{field}"]"#))
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            functions,
            r#"fn {interp_entry}(args) {{
    let response = args.response;
    let body = response.body;
    let accepted = response.status == 200 && body.len() == {size} && "receiptId" in body;
{matches}    if accepted {{
        return #{{state: "accepted", result: #{{{result}}}}};
    }}
    if response.status >= 400 && response.status <= 499 && "outcomeUnknown" in body && body.outcomeUnknown == false && "code" in body && ({refusal_condition}) {{
        return #{{state: "refused", code: body.code}};
    }}
    #{{state: "uncertain"}}
}}
"#
        )
        .unwrap();
        Ok(())
    }

    /// Bind an order to the fields saved in its request. The interpretation
    /// Transform keeps the receipt only when the service returns that request.
    fn bind_order(
        &self,
        func: &super::super::service_function::ServiceFunction,
        project: &mut Value,
        functions: &mut String,
        step: &str,
        label: &str,
        op: &str,
    ) -> Result<()> {
        let mapping = project["workflow"]["bindings"][step]
            .get_mut("input")
            .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
            .take();
        self.declare_function(func, project, functions, op)?;
        project["workflow"]["bindings"][step] =
            json!({"type":"call","operation":op,"input":mapping});
        project["workflow"]["activities"][step] =
            json!({"kind":self.work.kind,"label":label,"elements":[step]});
        Ok(())
    }

    /// Bind a post-disposition service function with a pure request Transform
    /// forwarding only the three posted-disposition references and an
    /// interpretation Transform binding the typed receipt to that request.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind_service_function(
        &self,
        func: &super::super::service_function::ServiceFunction,
        project: &mut Value,
        functions: &mut String,
        step: &str,
        label: &str,
        op: &str,
        disp_id: &str,
        disp_op: &str,
        decision_id: &str,
    ) -> Result<()> {
        project["workflow"]["bindings"][step]
            .get_mut("input")
            .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
            .take();
        let (_, disp) = self.after_disposition(func)?;
        let result_key = self.after_result_key(func)?;
        let result_key_literal = serde_json::to_string(&result_key)
            .map_err(|_| refusal("The service function request could not be prepared."))?;
        let req_name = format!("request-{step}");
        let req_entry = req_name.replace('-', "_");
        self.declare_function(func, project, functions, op)?;
        project["transforms"][&req_name] = json!({
            "runtime": "rhai",
            "source": "functions.rhai",
            "entrypoint": req_entry,
            "inputs": {
                "disposition": {"operationOutput": disp_op},
            },
            "output": {"operationInput": op},
        });
        write!(
            functions,
            r#"fn {req_entry}(args) {{
    let receipt = args.disposition.results[{result_key_literal}];
    #{{recordId: receipt.recordId, revision: receipt.revision.to_string(), applicationId: args.disposition.applicationId}}
}}
"#
        )
        .unwrap();
        project["workflow"]["bindings"][step] = json!({
            "type": "call",
            "operation": op,
            "input": {
                "type": "transform",
                "transform": req_name,
                "inputs": {
                    "disposition": {"type": "step", "step": disp_id},
                },
            },
        });
        project["workflow"]["activities"][decision_id]["outputs"][disp.on_decision.as_str()] =
            json!({"onExit": disp.on_decision});
        project["workflow"]["activities"][step] = json!({
            "kind": self.work.kind,
            "label": label,
            "elements": [step],
            "requires": [{"activity": decision_id, "output": disp.on_decision}],
        });
        Ok(())
    }
}

impl InstalledOffer<'_> {
    // Both kinds submit a request, wait for its result and choose by it. Only
    // a result completed before the limit counts.
    fn bind_ask(
        &self,
        ask: &Ask,
        project: &mut Value,
        functions: &mut String,
        step: &str,
        label: &str,
    ) -> Result<()> {
        let mapping = project["workflow"]["bindings"][step]
            .get_mut("input")
            .ok_or_else(|| refusal("Choose a source for every input before you try a case."))?
            .take();
        let limit = project["workflow"]["bindings"][step].get("limit").cloned();
        let (wait, gateway) = (format!("wait-{step}"), format!("result-{step}"));
        let operation = self.read();
        project["operations"][step] =
            json!({"uses":operation.uses,"connection":operation.connection});
        if ask.own.is_some() {
            // The engine supplies the piece of work and the subject's digest.
            project["operations"][step]["ownWork"] = json!(true);
        }
        let (kind, result) = match ask.purpose {
            Purpose::Answer if ask.own.is_some() => {
                ("ask-for-answer", own_answer(ask, project, functions, step)?)
            }
            Purpose::Answer => (
                "ask-for-answer",
                self.answer(ask, &mapping, project, functions, step)?,
            ),
            Purpose::Approval => ("ask-for-decision", decision(ask, project, functions, step)?),
        };
        let workflow = &mut project["workflow"];
        workflow["bindings"][step] = json!({"type":"call","operation":step,"input":mapping});
        workflow["bindings"][&wait] = json!({"type":"wait-for","cutoff":"completedAt",
            "completion":{"step":step,"name":COMPLETION}});
        if let Some(limit) = limit {
            workflow["bindings"][&wait]["limit"] = limit;
        }
        workflow["bindings"][&gateway] = json!({"type":"choose","choose":result});
        let activity = &mut workflow["activities"][step];
        activity["kind"] = json!(kind);
        activity["label"] = json!(label);
        activity["elements"] = json!([step, wait, gateway]);
        Ok(())
    }

    // The review client ties the answer to the request, subject and policy.
    // This transform also requires the pinned policy, a declared answer and
    // the complete information before any later step can read it. Closure has
    // its own exit, taken for the two system statuses and never for an answer.
    fn answer(
        &self,
        ask: &Ask,
        mapping: &Value,
        project: &mut Value,
        functions: &mut String,
        step: &str,
    ) -> Result<Value> {
        let name = format!("answer-{step}");
        let entrypoint = name.replace('-', "_");
        let policy = &mapping["fields"]["policy"]["value"];
        let mut answer = json!({"type":"object","required":["status","policy"],"properties":{
            "status":{"type":"string","enum":ANSWER_STATUSES},
            "policy":{"type":"object","required":["id","version","digest"],"properties":{
                "id":{"const":policy["id"]},"version":{"const":policy["version"]},
                "digest":{"const":policy["digest"]}}},
            "outcome":{"type":"string","enum":ask.results().collect::<Vec<_>>()}},
            "allOf":[{"if":{"properties":{"status":{"const":"answered"}}},
                "then":{"required":["outcome"]}}]});
        if let Some(expose) = &self.work.expose {
            let supplied = json!({"if":{"required":["outcome"],
                    "properties":{"outcome":{"const":expose.on_exit}}},
                "then":{"required":["result"],
                    "properties":{"result":self.service.role(&expose.produces)?}}});
            answer["allOf"]
                .as_array_mut()
                .ok_or_else(|| refusal("The answer contract could not be prepared."))?
                .push(supplied);
            project["workflow"]["activities"][step]["outputs"][expose.produces.as_str()] =
                json!({"onExit":expose.on_exit});
        }
        let results = ask.results().chain([CLOSED_EXIT]).collect::<Vec<_>>();
        project["transforms"][&name] = json!({"runtime":"rhai","source":"functions.rhai",
            "entrypoint":entrypoint,"inputs":{"answer":answer},
            "output":{"type":"string","enum":results}});
        write!(
            functions,
            r#"fn {entrypoint}(args) {{
    if args.answer.status != "answered" {{ return "{CLOSED_EXIT}"; }}
    args.answer.outcome
}}
"#
        )
        .unwrap();
        Ok(json!({"type":"transform","transform":name,
            "inputs":{"answer":{"type":"step","step":format!("wait-{step}")}}}))
    }
}

// An office may move to a later version of its general policy while a request is
// open, so only the name of the policy is fixed. An outcome or an answer that the
// procedure does not know fails this check, and the case is held.
fn own_answer(ask: &Ask, project: &mut Value, functions: &mut String, step: &str) -> Result<Value> {
    let own = ask.own.ok_or_else(incomplete)?;
    let policies = ask.offices.values().map(|office| office.policy()[0]);
    let name = format!("answer-{step}");
    let entrypoint = name.replace('-', "_");
    let answers = own.answers().collect::<Vec<_>>();
    let answer = json!({"type":"object","required":["status","policy"],"properties":{
        "status":{"type":"string","enum":ANSWER_STATUSES},
        "policy":{"type":"object","required":["id"],"properties":{
            "id":{"type":"string","enum":policies.collect::<Vec<_>>()}}},
        "outcome":{"type":"string","enum":[DONE, COULD_NOT_DO]}},
        "allOf":[
            {"if":{"properties":{"status":{"const":"answered"}}},
                "then":{"required":["outcome"]}},
            {"if":{"required":["outcome"],"properties":{"outcome":{"const":DONE}}},
                "then":{"required":["result"],"properties":{"result":{"type":"object",
                    "required":[RESULT_FIELD],"properties":{
                        (RESULT_FIELD):{"type":"string","enum":answers}}}}}}]});
    for output in own.supplies() {
        project["workflow"]["activities"][step]["outputs"][output.produces.as_str()] =
            json!({"onExit":output.on_exits});
    }
    let results = ask.results().chain([CLOSED_EXIT]).collect::<Vec<_>>();
    project["transforms"][&name] = json!({"runtime":"rhai","source":"functions.rhai",
        "entrypoint":entrypoint,"inputs":{"answer":answer},
        "output":{"type":"string","enum":results}});
    write!(
        functions,
        r#"fn {entrypoint}(args) {{
    if args.answer.status != "answered" {{ return "{CLOSED_EXIT}"; }}
    if args.answer.outcome == "{COULD_NOT_DO}" {{ return "{COULD_NOT_DO}"; }}
    args.answer.result.{RESULT_FIELD}
}}
"#
    )
    .unwrap();
    Ok(json!({"type":"transform","transform":name,
        "inputs":{"answer":{"type":"step","step":format!("wait-{step}")}}}))
}

// Pass on the recorded status. Its closed list leaves out an answer, and any
// status the policies do not declare, so such a result cannot take a route.
fn decision(ask: &Ask, project: &mut Value, functions: &mut String, step: &str) -> Result<Value> {
    let name = format!("decision-{step}");
    let entrypoint = name.replace('-', "_");
    let closed = ask.closed().iter().copied();
    let status = json!({"type":"string","enum":ask.results().chain(closed).collect::<Vec<_>>()});
    project["transforms"][&name] = json!({"runtime":"rhai","source":"functions.rhai",
        "entrypoint":entrypoint,"inputs":{"status":status},"output":status});
    writeln!(functions, "fn {entrypoint}(args) {{\n    args.status\n}}").unwrap();
    Ok(json!({"type":"transform","transform":name,
        "inputs":{"status":{"type":"step","step":format!("wait-{step}"),"path":"/status"}}}))
}

/// Name of the literal members of a request in the function that completes it.
const FIXED: &str = "request";
/// Name of the owner's words for the answers of earlier questions.
const WORDS: &str = "words";

// A register leaves the values of a record open. The step that uses a record
// checks every declared fact against its role first, including facts it does
// not send, so nothing leaves on the strength of an unexpected value. Literal
// members, such as the pinned policy, stay readable in the workflow.
//
// A step that passes on an earlier answer needs the same function. It sends the
// owner's words in place of the identifier, and leaves out a public reason that
// the office did not give. An office that `decides` also reads the question, and
// that nobody answered it.
pub(super) fn check_facts(
    project: &mut Value,
    functions: &mut String,
    step: &str,
    records: &BTreeMap<&str, &InstalledOffer>,
    answers: &BTreeMap<&str, &Own>,
    distinct_from: &[(String, String)],
    decides: bool,
) -> Result<()> {
    let name = format!("request-{step}");
    let entrypoint = name.replace('-', "_");
    let mapping = project["workflow"]["bindings"][step]["input"].take();
    let mut inputs = json!({});
    let mut values = json!({});
    for (id, installed) in records {
        let read = installed.record().ok_or_else(incomplete)?;
        inputs[argument(id)] = read.schema(installed.service.role(&read.produces)?);
        values[argument(id)] = json!({"type":"step","step":id});
    }
    let mut code = String::new();
    let mut words = json!({});
    for (current, prior) in distinct_from {
        let prior_arg = format!("prior_{}", argument(prior));
        inputs[&prior_arg] = json!({"type":"string"});
        values[&prior_arg] = json!({"type":"step","step":prior,"path":"/data/recordId"});
        writeln!(
            code,
            r#"    if args.{}["data"]["recordId"] == args.{prior_arg} {{ throw "same-record"; }}"#,
            argument(current)
        )
        .unwrap();
    }
    let fixed = split(&mapping, "", &mut |place, member| {
        let input = member["type"] == "input";
        let source = if input {
            "input"
        } else {
            member["step"].as_str().ok_or_else(incomplete)?
        };
        let key = argument(source);
        if inputs.get(&key).is_none() {
            inputs[&key] = if input {
                project["workflow"]["input"].clone()
            } else if let Some(visit) = source.strip_prefix("wait-") {
                json!({"completionOutput":{"operation":visit,"name":COMPLETION}})
            } else {
                json!({"operationOutput":project["workflow"]["bindings"][source]["operation"]})
            };
            values[&key] = if input {
                json!({"type":"input"})
            } else {
                json!({"type":"step","step":source})
            };
        }
        let path = member["path"].as_str().ok_or_else(incomplete)?;
        if let Some((visit, own)) = source
            .strip_prefix("wait-")
            .and_then(|visit| answers.get_key_value(visit))
        {
            if path == Own::supplied_path(REASON_FIELD) {
                writeln!(
                    code,
                    r#"    if "{REASON_FIELD}" in args.{key} {{ {FIXED}{place} = args.{key}["{REASON_FIELD}"]; }}"#
                )
                .unwrap();
                return Ok(());
            }
            if decides {
                for result in own.answers().chain([COULD_NOT_DO, CLOSED_EXIT]) {
                    words[*visit][result] = json!(own.said(result));
                }
                writeln!(
                    code,
                    r#"    let said = "{CLOSED_EXIT}";
    if args.{key}.status == "answered" {{ said = args.{key}.outcome; }}
    if said == "{DONE}" {{ said = args.{key}["{RESULT_FIELD}"]["{RESULT_FIELD}"]; }}
    {FIXED}{place} = args.{WORDS}["{visit}"][said];"#
                )
                .unwrap();
                return Ok(());
            }
            for answer in own.answers() {
                words[*visit][answer] = json!(own.words(answer));
            }
            writeln!(
                code,
                r#"    {FIXED}{place} = args.{WORDS}["{visit}"][args.{key}["{RESULT_FIELD}"]["{RESULT_FIELD}"]];"#
            )
            .unwrap();
            return Ok(());
        }
        write!(code, "    {FIXED}{place} = args.{key}").unwrap();
        for part in path.split('/').skip(1) {
            if !valid_field_name(part) {
                return Err(incomplete());
            }
            write!(code, r#"["{part}"]"#).unwrap();
        }
        code.push_str(";\n");
        Ok(())
    })?;
    inputs[FIXED] = json!({"const":fixed});
    values[FIXED] = json!({"type":"literal","value":fixed});
    let quotes = words.as_object().is_some_and(|words| !words.is_empty());
    if quotes {
        inputs[WORDS] = json!({"const":words});
        values[WORDS] = json!({"type":"literal","value":words});
    }
    if inputs.as_object().is_none_or(|inputs| inputs.len() > 16) {
        return Err(refusal(if quotes {
            "An activity that passes on an earlier answer can take information from at most 14 sources."
        } else {
            "An activity that uses a record can take information from at most 15 sources."
        }));
    }
    let operation = &project["workflow"]["bindings"][step]["operation"];
    project["transforms"][&name] = json!({"runtime":"rhai","source":"functions.rhai",
        "entrypoint":entrypoint,"inputs":inputs,"output":{"operationInput":operation}});
    project["workflow"]["bindings"][step]["input"] =
        json!({"type":"transform","transform":name,"inputs":values});
    write!(
        functions,
        "fn {entrypoint}(args) {{\n    let {FIXED} = args.{FIXED};\n{code}    {FIXED}\n}}\n"
    )
    .unwrap();
    Ok(())
}

fn incomplete() -> CoordinatorError {
    refusal("The request that uses a record could not be prepared.")
}

fn argument(source: &str) -> String {
    source.replace('-', "_")
}

// Keep the literal members of a mapping and hand over every reference with
// the place of its value.
fn split(
    mapping: &Value,
    place: &str,
    reference: &mut dyn FnMut(&str, &Value) -> Result<()>,
) -> Result<Value> {
    let mut fixed = json!({});
    for (key, member) in mapping["fields"].as_object().ok_or_else(incomplete)? {
        let place = format!(r#"{place}["{key}"]"#);
        match member["type"].as_str() {
            Some("fields") => fixed[key] = split(member, &place, reference)?,
            Some("literal") => fixed[key] = member["value"].clone(),
            _ => reference(&place, member)?,
        }
    }
    Ok(fixed)
}

// Preserve the compiler's same-record proof for a closed result projected
// in full. The planner supports other projections too, such as requests from
// the start event, which are not subjects of an earlier observation.
fn subject(project: &Value, mapping: &Value) -> Option<Value> {
    let query = mapping.pointer("/fields/query/fields")?.as_object()?;
    let first = query.values().next()?;
    let source = first["step"].as_str()?;
    let output = first["path"]
        .as_str()?
        .strip_prefix("/body/")?
        .split_once('/')?
        .0;
    let workflow = &project["workflow"];
    workflow["activities"][source]["outputs"].get(output)?;
    let operation = workflow["bindings"][source]["operation"].as_str()?;
    let schema = &project["operations"][operation]["responseSchema"]["properties"]["body"]
        ["properties"][output];
    let required = schema["required"].as_array()?;
    if schema["additionalProperties"] != false
        || query.len() != required.len()
        || !query.iter().all(|(key, reference)| {
            required.iter().any(|s| s == key)
                && reference["step"] == source
                && reference["path"] == format!("/body/{output}/{key}")
        })
    {
        return None;
    }
    Some(json!({"step":source,"output":output}))
}

// The native polling contract distinguishes a terminal provider finding,
// including a withheld report, from refusal to perform the read.
fn observation_schema(exits: &[String]) -> Value {
    let results = exits
        .iter()
        .filter(|exit| exit.as_str() != PENDING_EXIT)
        .collect::<Vec<_>>();
    json!({"oneOf":[
        {"type":"object","additionalProperties":false,"required":["state"],"properties":{
            "state":{"type":"string","const":"pending"}}},
        {"type":"object","additionalProperties":false,"required":["state","result"],"properties":{
            "state":{"type":"string","const":"complete"},
            "result":{"type":"object","additionalProperties":false,"required":["finding"],
                "properties":{"finding":{"type":"string","enum":results}}}}},
        {"type":"object","additionalProperties":false,"required":["state","code"],"properties":{
            "state":{"type":"string","const":"refused"},"code":{"type":"string","enum":["refused"]}}}
    ]})
}

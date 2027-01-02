// SPDX-License-Identifier: Apache-2.0
//! A partner request whose contract requires an office decision runs only
//! after that decision, about the same case and the same values. No other
//! confirmed receipt can take its place.
use registry_flow_core::{load_sources, owner_review::proposal, Errors, Index, Project};
use serde_json::{json, Value};

const OFFICE: &str = r#"office="payments" policy="payment" version="1""#;

fn origin(group: &str, provider: &str, operation: &str, field: &str) -> Value {
    json!({"group":group,"provider":provider,"operation":operation,"field":field})
}

/// The case, the account and the amount that the register confirmed.
fn filed() -> Value {
    json!({"file":origin("case","register.cases","read","file"),
        "account":origin("case","register.cases","read","account"),
        "amount":origin("case","register.cases","read","amount")})
}

fn status(codes: Value) -> Value {
    json!({"type":"code","codes":codes,"basis":"confirmed"})
}

fn review(office: &str, policy: &str) -> Value {
    json!({"activity":"request-decision","recipient":"office","purpose":"decide",
        "settings":{"office":office,"policy":policy,"version":"1"},
        "inputs":{"file":{"type":"reference","basis":"confirmed"},
            "account":{"type":"string","maximumLength":48,"basis":"confirmed"},
            "amount":{"type":"integer","minimum":0,"maximum":9000,"basis":"confirmed"}},
        "origins":filed(),
        "outputs":{"status":status(json!(["approved","rejected"])),
            "receipt":{"type":"reference","basis":"confirmed","on":["approved"]}},
        "recovery":write()})
}

fn write() -> Value {
    json!({"method":"lookup","protection":"business-key","settlement":"by-key",
        "maximumAttempts":1,"retryDelaySeconds":1,"reconciliationIntervalSeconds":30,
        "windowSeconds":60,"evidenceSeconds":300})
}

fn contract(name: &str, requests: Value, operations: Value) -> (String, Vec<u8>) {
    let text = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":name,"version":"1",
        "requests":requests,"operations":operations});
    (
        format!("contracts/providers/{name}.json"),
        serde_json::to_vec(&text).unwrap(),
    )
}

fn register() -> (String, Vec<u8>) {
    let text = json!({"type":"string","maximumLength":48,"basis":"confirmed"});
    let started = json!({"ref":{"start":true,"group":"start","field":"ref"}});
    let amount = json!({"type":"integer","minimum":0,"maximum":9000,"basis":"confirmed"});
    let reference = json!({"type":"reference","basis":"confirmed"});
    contract(
        "register.cases",
        json!({"submit":{"version":"1","fields":{"ref":text,"account":text,"amount":amount,
            "receipt":reference}}}),
        json!({
            "read":[{"activity":"read-record","recipient":"register","purpose":"case",
                "inputs":{"ref":text},"origins":started,
                "outputs":{"status":status(json!(["found"])),"file":reference,"account":text,"amount":amount},
                "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                    "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300}}],
            "record":[{"activity":"run-registry-action","recipient":"register","purpose":"record",
                "decision":"none","settings":{"action":"record"},"inputs":{"ref":text},"origins":started,"exclusiveKey":"ref",
                "outputs":{"status":status(json!(["committed"])),"receipt":reference},"recovery":write()}]}),
    )
}

fn offices(name: &str) -> (String, Vec<u8>) {
    contract(
        name,
        json!({}),
        json!({"review":[review("payments","payment"), review("payments","site_visit"), review("branch","payment")]}),
    )
}

/// It stores a document under the name of the office operation.
fn archive() -> (String, Vec<u8>) {
    contract(
        "documents.archive",
        json!({}),
        json!({"review":[{"activity":"store-document","recipient":"archive","purpose":"keep",
            "decision":"none","settings":{"policy":"payment","custodian":"office"},
            "inputs":{"application":{"type":"reference","basis":"confirmed"},"content":{"type":"reference","basis":"confirmed"}},
            "origins":{"application":origin("case","register.cases","read","file"),"content":origin("case","register.cases","read","file")},
            "recovery":write()}]}),
    )
}

fn payments() -> Value {
    let mut approval = origin("approval", "casework.office", "review", "receipt");
    approval["settings"] = json!({"office":"payments","policy":"payment","version":"1"});
    approval["inputs"] = filed();
    let mut origins = filed();
    origins.as_object_mut().unwrap().remove("file");
    json!({"pay":[{"activity":"call-external","recipient":"bank","purpose":"payment","decision":"required","settings":{"version":"1"},
        "inputs":{"account":{"type":"string","maximumLength":48,"basis":"confirmed"},
            "amount":{"type":"integer","minimum":0,"maximum":9000,"basis":"confirmed"}},
        "origins":origins,"requires":[approval],
        "outputs":{"status":{"type":"code","codes":["paid","refused"],"basis":"proposed"}},
        "http":{"type":"direct","destination":"fixed","method":"POST","effect":"write",
            "path":"/payments","mediaType":"application/json",
            "body":{"json":{"/account":{"from":"account"},"/amount":{"from":"amount"},
                "/requestKey":{"from":"operationKey"}}},
            "responses":{"201":{"status":"paid"},
                "409":{"status":"refused","when":{"pointer":"/code","equals":"refused"}}}},
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
            "maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":90,"evidenceSeconds":300}}]})
}

fn input(name: &str, from: &str) -> String {
    format!(r#"<flow:input name="{name}" from="{from}"/>"#)
}

fn call(tag: &str, id: &str, operation: &str, settings: &str, body: &str) -> String {
    format!(
        r#"<{tag} id="{id}"><extensionElements><flow:call ref="{operation}" {settings}>{body}</flow:call></extensionElements></{tag}>"#
    )
}

fn read(id: &str) -> String {
    call(
        "serviceTask",
        id,
        "register.read",
        "",
        &input("ref", "start.ref"),
    )
}

fn ask(id: &str, office: &str, settings: &str, case: &str) -> String {
    let body = ["file", "account", "amount"].map(|name| input(name, &format!("{case}.{name}")));
    call(
        "userTask",
        id,
        &format!("{office}.review"),
        settings,
        &body.concat(),
    )
}

fn store() -> String {
    call(
        "serviceTask",
        "other",
        "archive.review",
        r#"policy="payment" custodian="office""#,
        &(input("application", "case.file") + &input("content", "case.file")),
    )
}

fn record() -> String {
    call(
        "serviceTask",
        "other",
        "register.record",
        r#"action="record""#,
        &input("ref", "start.ref"),
    )
}

/// The payment. `source` names the step whose receipt shall count.
fn pay(account: &str, amount: &str, source: &str) -> String {
    let named = match source {
        "" => String::new(),
        step => format!(r#"<flow:source role="approval" step="{step}"/>"#),
    };
    let body = named + &input("account", account) + &input("amount", amount);
    call(
        "serviceTask",
        "pay",
        "payments.pay",
        r#"version="1""#,
        &body,
    )
}

fn flow(id: &str, from: &str, to: &str) -> String {
    format!(r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"/>"#)
}

fn when(id: &str, from: &str, to: &str, condition: &str) -> String {
    format!(
        r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"><conditionExpression
        xsi:type="bpmn:tFormalExpression">{condition}</conditionExpression></sequenceFlow>"#
    )
}

/// Split after a step. The answer `other` ends the run.
fn split(id: &str, other: &str) -> String {
    format!(r#"<exclusiveGateway id="{id}_route"/><endEvent id="{id}_stop"/>"#)
        + &flow(&format!("{id}_answer"), id, &format!("{id}_route"))
        + &when(
            &format!("{id}_other"),
            &format!("{id}_route"),
            &format!("{id}_stop"),
            &format!(r#"{id}.status = "{other}""#),
        )
}

/// Run `steps` in order. After an office question only `status` goes on.
fn line(steps: &[String], status: &str) -> String {
    let other = if status == "approved" {
        "rejected"
    } else {
        "approved"
    };
    let mut body = steps.concat();
    let mut from = "start".to_owned();
    let mut answer = String::new();
    let end = r#"<endEvent id="done"/>"#.to_owned();
    for step in steps.iter().chain([&end]) {
        let id = step.split('"').nth(1).unwrap();
        let edge = format!("to_{id}");
        body += &if answer.is_empty() {
            flow(&edge, &from, id)
        } else {
            when(&edge, &from, id, &answer)
        };
        let results = if step.contains("payments.pay") {
            Some(("refused", "paid"))
        } else if step.contains("archive.review") {
            Some(("rejected", "ready"))
        } else {
            step.starts_with("<userTask").then_some((other, status))
        };
        from = id.to_owned();
        answer.clear();
        if let Some((stops, goes_on)) = results {
            body += &split(id, stops);
            from = format!("{id}_route");
            answer = format!(r#"{id}.status = "{goes_on}""#);
        }
    }
    body + &end
}

fn drawing(id: &str, start: &str, body: &str) -> Vec<u8> {
    format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1"
        targetNamespace="urn:test" expressionLanguage="urn:registry:flow:condition:1">
        <process id="{id}" isExecutable="true">{start}{body}</process></definitions>"#
    )
    .into_bytes()
}

const SUBMIT: &str = r#"<startEvent id="start"><extensionElements><flow:request ref="register.submit"/></extensionElements></startEvent>"#;

fn files(body: &str, callable: &str, used: &[&str]) -> Index<Vec<u8>> {
    let all = [
        ("register", "register.cases"),
        ("offices", "casework.office"),
        ("branch", "casework.branch"),
        ("archive", "documents.archive"),
        ("payments", "partner.payments"),
    ];
    let connections: Vec<_> = all
        .iter()
        .filter(|(alias, _)| used.contains(alias))
        .map(|(alias, name)| format!("{alias}: {name}"))
        .collect();
    let mut files = Index::from([
        (
            "flow.yaml".into(),
            format!(
                "apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\n\
                project: {{id: payments, version: \"1\"}}\nprocesses:\n  main:\n    file: processes/main.bpmn\n    \
                callers: {{machine: {{roles: [clerk]}}}}\n    \
                asService: {{role: worker, products: [{}]}}\n{callable}connections: {{{}}}\n",
                used.join(", "),
                connections.join(", ")
            )
            .into_bytes(),
        ),
        ("processes/main.bpmn".into(), drawing("main", SUBMIT, body)),
    ]);
    let contracts = [
        register(),
        offices("casework.office"),
        offices("casework.branch"),
        archive(),
        contract("partner.payments", json!({}), payments()),
    ];
    for ((alias, _), (path, bytes)) in all.iter().zip(contracts) {
        if used.contains(alias) {
            files.insert(path, bytes);
        }
    }
    files
}

fn project(steps: &[String], status: &str) -> Result<Project, Errors> {
    let body = line(steps, status);
    let used: Vec<_> = ["register", "offices", "branch", "archive", "payments"]
        .into_iter()
        .filter(|alias| *alias == "register" || body.contains(&format!("ref=\"{alias}.")))
        .collect();
    load_sources(files(&body, "", &used))
}

/// The checker refuses the payment itself, for its missing approval.
#[track_caller]
fn refused(result: Result<Project, Errors>, at: &str) {
    let text = match result {
        Ok(_) => panic!("the payment was accepted"),
        Err(error) => format!("{error:?}"),
    };
    assert!(text.contains("mapping.origin"), "{text}");
    assert!(text.contains(at), "{text}");
}

const APPROVAL: &str = "pay.approval";

fn paid(source: &str) -> String {
    pay("case.account", "case.amount", source)
}

#[test]
fn a_payment_runs_after_the_required_decision() {
    for source in ["", "review"] {
        let steps = [
            read("case"),
            ask("review", "offices", OFFICE, "case"),
            paid(source),
        ];
        let project = project(&steps, "approved").unwrap();
        let step = &project.plan.processes["main"].steps["pay"];
        assert_eq!(step.evidence_sources(), ["review.receipt"]);
        // The host selects the saved receipts by these sources.
        let sources = project.plan.processes["main"]
            .receipt_sources("pay")
            .unwrap();
        assert!(sources.contains_key("review"));
    }
}

#[test]
fn a_payment_without_the_decision_is_refused() {
    refused(project(&[read("case"), paid("")], "approved"), APPROVAL);
    // The office was asked and said no, so it gave no receipt.
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid(""),
    ];
    refused(project(&steps, "rejected"), APPROVAL);
    // Both answers lead to the payment.
    let body = line(&steps, "approved")
        .replace(r#"targetRef="review_stop""#, r#"targetRef="either""#)
        .replace(r#"<endEvent id="review_stop"/>"#, "")
        .replace(
            r#"sourceRef="review_route" targetRef="pay""#,
            r#"sourceRef="review_route" targetRef="either""#,
        )
        + r#"<exclusiveGateway id="either"/>"#
        + &flow("joined", "either", "pay");
    refused(
        load_sources(files(&body, "", &["register", "offices", "payments"])),
        APPROVAL,
    );
}

#[test]
fn an_unrelated_confirmed_receipt_is_no_decision() {
    let policy = r#"office="payments" policy="site_visit" version="1""#;
    let office = r#"office="branch" policy="payment" version="1""#;
    for (case, other) in [
        ("another policy", ask("other", "offices", policy, "case")),
        ("another office", ask("other", "offices", office, "case")),
        ("another provider", ask("other", "branch", OFFICE, "case")),
        ("a stored document", store()),
        ("a registration", record()),
    ] {
        // First the checker looks for a receipt. Then the author names this one.
        for source in ["", "other"] {
            println!("{case} {source}");
            refused(
                project(&[read("case"), other.clone(), paid(source)], "approved"),
                APPROVAL,
            );
        }
        // The right decision on the same route changes nothing for the wrong name.
        let both = |source: &str| {
            let steps = [
                read("case"),
                other.clone(),
                ask("review", "offices", OFFICE, "case"),
                paid(source),
            ];
            project(&steps, "approved")
        };
        refused(both("other"), APPROVAL);
        let accepted = both("").unwrap();
        let step = &accepted.plan.processes["main"].steps["pay"];
        assert_eq!(step.evidence_sources(), ["review.receipt"], "{case}");
    }
    // A reference that the caller sent has the name and type of the receipt.
    for source in ["", "start"] {
        refused(project(&[read("case"), paid(source)], "approved"), APPROVAL);
    }
}

#[test]
fn a_decision_about_another_application_is_refused() {
    for source in ["", "review"] {
        let steps = [
            read("case"),
            read("second"),
            ask("review", "offices", OFFICE, "second"),
            paid(source),
        ];
        refused(project(&steps, "approved"), APPROVAL);
    }
    // Two decisions, one for each application. Only its own counts.
    let steps = [
        read("case"),
        read("second"),
        ask("own", "offices", OFFICE, "case"),
        ask("review", "offices", OFFICE, "second"),
    ];
    let with = |source: &str| {
        let mut steps = steps.to_vec();
        steps.push(paid(source));
        project(&steps, "approved")
    };
    let accepted = with("").unwrap();
    let step = &accepted.plan.processes["main"].steps["pay"];
    assert_eq!(step.evidence_sources(), ["own.receipt"]);
    refused(with("review"), APPROVAL);
}

#[test]
fn a_payment_sends_the_values_that_the_office_saw() {
    for (account, amount, at) in [
        ("start.account", "case.amount", "pay.account"),
        ("case.account", "start.amount", "pay.amount"),
        ("second.account", "case.amount", "pay.amount"),
    ] {
        let steps = [
            read("case"),
            read("second"),
            ask("review", "offices", OFFICE, "case"),
            pay(account, amount, ""),
        ];
        refused(project(&steps, "approved"), at);
    }
    // Both values come from another application than the decision.
    let steps = [
        read("case"),
        read("second"),
        ask("review", "offices", OFFICE, "case"),
        pay("second.account", "second.amount", ""),
    ];
    refused(project(&steps, "approved"), APPROVAL);
}

/// The payment is in a called procedure. Every caller must hand it the
/// receipt of the decision, with the case that the decision was about.
#[test]
fn a_called_payment_takes_the_decision_of_its_caller_and_no_other_receipt() {
    const CALLABLE: &str = "  settle:
    file: processes/settle.bpmn
    callable:
      inputs:
        receipt: {type: reference, basis: confirmed}
        account: {type: string, maximumLength: 48, basis: confirmed}
        amount: {type: integer, minimum: 0, maximum: 9000, basis: confirmed}
      returns: {settled: {}, pay_stop: {}}
";
    let inside = pay("start.account", "start.amount", "")
        + r#"<endEvent id="settled"/>"#
        + &flow("in", "start", "pay")
        + &split("pay", "refused")
        + &when("out", "pay_route", "settled", r#"pay.status = "paid""#);
    let project = |steps: &[String], receipt: &str, case: &str| {
        let hand = format!(
            r#"<callActivity id="settle" calledElement="settle"><extensionElements>{}{}{}</extensionElements></callActivity>"#,
            input("receipt", receipt),
            input("account", &format!("{case}.account")),
            input("amount", &format!("{case}.amount")),
        );
        let mut steps = steps.to_vec();
        steps.push(hand);
        let body = line(&steps, "approved");
        let mut files = files(&body, CALLABLE, &["register", "offices", "payments"]);
        let start = r#"<startEvent id="start"/>"#;
        files.insert(
            "processes/settle.bpmn".into(),
            drawing("settle", start, &inside),
        );
        load_sources(files)
    };
    let review = ask("review", "offices", OFFICE, "case");
    project(&[read("case"), review.clone()], "review.receipt", "case").unwrap();
    let both = [read("case"), read("second"), review.clone(), record()];
    for (receipt, case) in [
        ("other.receipt", "case"),
        ("start.receipt", "case"),
        ("review.receipt", "second"),
    ] {
        refused(project(&both, receipt, case), "main/settle");
    }
}

/// The accepted project, with one contract changed.
fn with(name: &str, change: impl Fn(&mut Value)) -> Result<Project, Errors> {
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid(""),
    ];
    let mut files = files(
        &line(&steps, "approved"),
        "",
        &["register", "offices", "payments"],
    );
    let path = format!("contracts/providers/{name}.json");
    let mut text: Value = serde_json::from_slice(&files[&path]).unwrap();
    change(&mut text["operations"]);
    files.insert(path, serde_json::to_vec(&text).unwrap());
    load_sources(files)
}

#[track_caller]
fn stopped(result: Result<Project, Errors>, code: &str, names: &[&str]) {
    let text = match result {
        Ok(_) => panic!("the contract was accepted"),
        Err(error) => format!("{error:?}"),
    };
    for expected in names.iter().chain([&code]) {
        assert!(text.contains(expected), "no {expected} in {text}");
    }
}

fn omit(operation: &mut Value, key: &str) {
    operation.as_object_mut().unwrap().remove(key);
}

#[test]
fn every_action_says_whether_an_office_decides_first() {
    with("partner.payments", |_| ()).unwrap();
    let missing = with("partner.payments", |ops| {
        omit(&mut ops["pay"][0], "decision")
    });
    stopped(
        missing,
        "operation.decision",
        &["pay", "partner.payments", "required", "none"],
    );
    // An action that no step uses answers as well.
    let unused = with("register.cases", |ops| {
        omit(&mut ops["record"][0], "decision")
    });
    stopped(unused, "operation.decision", &["record", "register.cases"]);
}

#[test]
fn a_read_and_a_question_do_not_answer() {
    for (name, operation) in [("register.cases", "read"), ("casework.office", "review")] {
        for answer in ["required", "none"] {
            let result = with(name, |ops| ops[operation][0]["decision"] = json!(answer));
            stopped(result, "operation.decision", &[operation, name]);
        }
    }
}

#[test]
fn the_word_and_the_rule_agree() {
    // The word promises a decision that the contract does not demand.
    let silent = with("partner.payments", |ops| {
        omit(&mut ops["pay"][0], "requires")
    });
    stopped(silent, "operation.decision", &["pay", "partner.payments"]);
    // The contract demands a decision, and the word denies it.
    let denied = with("partner.payments", |ops| {
        ops["pay"][0]["decision"] = json!("none")
    });
    stopped(denied, "operation.decision", &["pay", "partner.payments"]);
}

#[test]
fn only_an_approval_counts_as_the_decision() {
    let status = |code: Option<&str>| {
        with("partner.payments", |ops| {
            let approval = &mut ops["pay"][0]["requires"][0];
            approval["field"] = json!("status");
            if let Some(code) = code {
                approval["code"] = json!(code);
            }
        })
    };
    // Without a code, a refusal would release the payment too.
    stopped(status(None), "operation.decision", &["pay"]);
    status(Some("approved")).unwrap();
    // This office gives the receipt with either answer.
    let either = with("casework.office", |ops| {
        ops["review"][0]["outputs"]["receipt"]["on"] = json!(["approved", "rejected"]);
    });
    stopped(either, "operation.decision", &["pay"]);
}

/// A payment whose contract names the decision, but not where its values come
/// from. So only the rule about shown values can refuse one.
fn loose(ops: &mut Value) {
    let pay = &mut ops["pay"][0];
    pay["origins"] = json!({});
    omit(&mut pay["requires"][0], "inputs");
}

fn sends(account: &str, amount: &str, change: impl Fn(&mut Value)) -> Result<Project, Errors> {
    let steps = [
        read("case"),
        read("second"),
        ask("review", "offices", OFFICE, "case"),
        pay(account, amount, ""),
    ];
    let mut files = files(
        &line(&steps, "approved"),
        "",
        &["register", "offices", "payments"],
    );
    let path = "contracts/providers/partner.payments.json";
    let mut text: Value = serde_json::from_slice(&files[path]).unwrap();
    loose(&mut text["operations"]);
    change(&mut text["operations"]["pay"][0]);
    files.insert(path.into(), serde_json::to_vec(&text).unwrap());
    load_sources(files)
}

#[test]
fn the_office_saw_every_value_that_is_sent() {
    sends("case.account", "case.amount", |_| ()).unwrap();
    for (account, amount, port) in [
        ("case.account", "second.amount", "amount"),
        ("case.account", "start.amount", "amount"),
        ("second.account", "case.amount", "account"),
    ] {
        let result = sends(account, amount, |_| ());
        let at = format!("pay.{port}");
        stopped(
            result,
            "decision.unseen",
            &[&at, "review", "notShown", "partner.payments"],
        );
    }
}

#[test]
fn the_contract_can_name_a_value_that_the_office_does_not_see() {
    let named = |names: Value| {
        sends("case.account", "start.amount", |pay| {
            pay["notShown"] = names.clone()
        })
    };
    named(json!(["amount"])).unwrap();
    // Another name does not help.
    stopped(
        named(json!(["account"])),
        "decision.unseen",
        &["pay.amount"],
    );
    // It names an input of this action.
    stopped(named(json!(["sum"])), "operation.decision", &["pay", "sum"]);
    // Without a decision nothing was shown.
    let none = with("register.cases", |ops| {
        ops["record"][0]["notShown"] = json!(["ref"]);
    });
    stopped(none, "operation.decision", &["record", "notShown"]);
}

#[test]
fn a_result_of_the_decision_and_a_fixed_value_need_no_showing() {
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid("").replace(
            r#"<flow:input name="account" from="case.account"/>"#,
            r#"<flow:input name="account" value="treasury"/><flow:input name="approval" from="review.receipt"/>"#,
        ),
    ];
    let mut files = files(
        &line(&steps, "approved"),
        "",
        &["register", "offices", "payments"],
    );
    let path = "contracts/providers/partner.payments.json";
    let mut text: Value = serde_json::from_slice(&files[path]).unwrap();
    loose(&mut text["operations"]);
    let pay = &mut text["operations"]["pay"][0];
    pay["inputs"]["account"]["constant"] = json!(true);
    pay["inputs"]["approval"] = json!({"type":"reference","basis":"confirmed"});
    pay["http"]["body"]["json"]["/approval"] = json!({"from":"approval"});
    files.insert(path.into(), serde_json::to_vec(&text).unwrap());
    load_sources(files).unwrap();
}

#[test]
fn a_called_procedure_sends_what_its_caller_showed() {
    const CALLABLE: &str = "  settle:
    file: processes/settle.bpmn
    callable:
      inputs:
        receipt: {type: reference, basis: confirmed}
        account: {type: string, maximumLength: 48, basis: confirmed}
        amount: {type: integer, minimum: 0, maximum: 9000, basis: confirmed}
      returns: {settled: {}, pay_stop: {}}
";
    let call = |account: &str, amount: &str| {
        let hand = format!(
            r#"<callActivity id="settle" calledElement="settle"><extensionElements>{}{}{}</extensionElements></callActivity>"#,
            input("receipt", "review.receipt"),
            input("account", account),
            input("amount", amount),
        );
        let steps = [
            read("case"),
            read("second"),
            ask("review", "offices", OFFICE, "case"),
            hand,
        ];
        let mut files = files(
            &line(&steps, "approved"),
            CALLABLE,
            &["register", "offices", "payments"],
        );
        let inside = pay("start.account", "start.amount", "")
            + r#"<endEvent id="settled"/>"#
            + &flow("in", "start", "pay")
            + &split("pay", "refused")
            + &when("out", "pay_route", "settled", r#"pay.status = "paid""#);
        files.insert(
            "processes/settle.bpmn".into(),
            drawing("settle", r#"<startEvent id="start"/>"#, &inside),
        );
        let path = "contracts/providers/partner.payments.json";
        let mut text: Value = serde_json::from_slice(&files[path]).unwrap();
        loose(&mut text["operations"]);
        files.insert(path.into(), serde_json::to_vec(&text).unwrap());
        load_sources(files)
    };
    call("case.account", "case.amount").unwrap();
    for (account, amount, at) in [
        ("case.account", "second.amount", "settle.amount"),
        ("second.account", "case.amount", "settle.account"),
    ] {
        stopped(call(account, amount), "decision.unseen", &[at, "review"]);
    }
}

#[test]
fn the_registry_owner_reads_which_actions_no_office_decides() {
    let seen = sends("case.account", "case.amount", |_| ()).unwrap();
    let hidden = sends("case.account", "case.amount", |pay| {
        pay["notShown"] = json!(["amount"])
    })
    .unwrap();
    let free = sends("case.account", "case.amount", |pay| {
        pay["decision"] = json!("none");
        omit(pay, "requires");
    })
    .unwrap();
    let none =
        "The contract of main.pay demands no office decision before it sends to bank for payment.";
    let unseen = "The contract of main.pay does not demand that the deciding office sees amount.";

    let text = proposal(&free, None).unwrap().text();
    assert!(text.contains(none), "{text}");
    let text = proposal(&hidden, None).unwrap().text();
    assert!(text.contains(unseen) && !text.contains(none), "{text}");
    let text = proposal(&seen, None).unwrap().text();
    assert!(
        !text.contains("does not demand") && !text.contains(none),
        "{text}"
    );

    let listed: Vec<_> = free
        .plan
        .undecided()
        .map(|a| (a.process, a.step, a.operation, a.recipient, a.purpose))
        .collect();
    assert_eq!(listed, [("main", "pay", "payments.pay", "bank", "payment")]);
    assert_eq!(seen.plan.undecided().count(), 0);

    // Both losses stand under the changes that need attention.
    let wider = |new: &Project, old: &Project| {
        json!(proposal(new, Some(old)).unwrap())["widenings"].to_string()
    };
    assert!(wider(&free, &seen).contains("no longer demands an office decision"));
    assert!(
        wider(&hidden, &seen).contains("no longer demands that the deciding office sees amount")
    );
    assert!(!wider(&seen, &hidden).contains("the deciding office"));
    assert!(!wider(&seen, &free).contains("an office decision"));

    // A contract with `none` demands nothing, also for the values hidden before.
    let all = |new: &Project, old: &Project| json!(proposal(new, Some(old)).unwrap()).to_string();
    assert!(!all(&free, &hidden).contains("the deciding office"));
    assert!(wider(&hidden, &free).contains("does not demand that the deciding office sees amount"));

    // A new or removed value never had this demand before or after.
    let note = |not_shown: Value| {
        sends("case.account", "case.amount", |pay| {
            pay["inputs"]["note"] =
                json!({"type":"string","maximumLength":48,"basis":"confirmed","optional":true});
            pay["http"]["body"]["json"]["/note"] = json!({"from":"note"});
            pay["notShown"] = not_shown.clone();
        })
        .unwrap()
    };
    let noted = note(json!(["note"]));
    let text = all(&noted, &seen);
    assert!(text.contains("does not demand that the deciding office sees note"));
    assert!(!text.contains("no longer demands"), "{text}");
    assert!(!all(&seen, &noted).contains("now demands"));
    let text = all(&note(json!(["amount", "note"])), &hidden);
    assert!(text.contains("the deciding office sees note."), "{text}");
}

const ALL: [&str; 3] = ["register", "offices", "payments"];
const ONE: &str = "  one:
    file: processes/one.bpmn
    callable:
      inputs:
        receipt: {type: reference, basis: confirmed}
        account: {type: string, maximumLength: 48, basis: confirmed}
        amount: {type: integer, minimum: 0, maximum: 9000, basis: confirmed}
      returns: {settled: {}, pay_stop: {}}
";

fn edit(files: &mut Index<Vec<u8>>, name: &str, change: impl Fn(&mut Value)) {
    let path = format!("contracts/providers/{name}.json");
    let mut text: Value = serde_json::from_slice(&files[&path]).unwrap();
    change(&mut text["operations"]);
    files.insert(path, serde_json::to_vec(&text).unwrap());
}

/// The office gives a time after both answers, and has two technical codes.
#[test]
fn a_field_given_after_two_answers_is_no_decision() {
    let demand = |on: Value, status: &str| {
        let steps = [
            read("case"),
            ask("review", "offices", OFFICE, "case"),
            paid(""),
        ];
        let mut files = files(&line(&steps, status), "", &ALL);
        edit(&mut files, "casework.office", |ops| {
            for op in ops["review"].as_array_mut().unwrap() {
                op["outputs"]["completedAt"] =
                    json!({"type":"instant","basis":"confirmed","on":on});
                if on.as_array().unwrap().len() > 1 {
                    op["outputs"]["status"]["codes"] =
                        json!(["approved", "rejected", "superseded", "cancelled"]);
                }
            }
        });
        edit(&mut files, "partner.payments", |ops| {
            ops["pay"][0]["requires"][0]["field"] = json!("completedAt");
        });
        load_sources(files)
    };
    demand(json!(["approved"]), "approved").unwrap();
    let both = json!(["approved", "rejected"]);
    for status in ["approved", "rejected"] {
        let result = demand(both.clone(), status);
        stopped(result, "operation.decision", &["pay", "names no answer"]);
    }
}

#[test]
fn a_notice_after_a_refusal_waits_for_its_own_answer() {
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid(""),
    ];
    let mut files = files(&line(&steps, "rejected"), "", &ALL);
    edit(&mut files, "partner.payments", |ops| {
        ops["pay"][0]["requires"][0]["field"] = json!("status");
        ops["pay"][0]["requires"][0]["code"] = json!("rejected");
    });
    load_sources(files).unwrap();
}

#[test]
fn either_of_two_policies_can_decide() {
    let with = |policy: &str, other: &str| {
        let office = OFFICE.replace(r#"policy="payment""#, &format!(r#"policy="{policy}""#));
        let steps = [
            read("case"),
            ask("review", "offices", &office, "case"),
            paid(""),
        ];
        let mut files = files(&line(&steps, "approved"), "", &ALL);
        edit(&mut files, "partner.payments", |ops| {
            ops["pay"][0]["requires"][0]["alternativeSettings"] =
                json!([{"office":"payments","policy":other,"version":"1"}]);
        });
        load_sources(files)
    };
    with("payment", "site_visit").unwrap();
    with("site_visit", "site_visit").unwrap();
    // One of both gives the demanded field after every answer.
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid(""),
    ];
    let mut files = files(&line(&steps, "approved"), "", &ALL);
    edit(&mut files, "casework.office", |ops| {
        ops["review"][1]["outputs"]["receipt"]["on"] = json!(["approved", "rejected"]);
    });
    edit(&mut files, "partner.payments", |ops| {
        ops["pay"][0]["requires"][0]["alternativeSettings"] =
            json!([{"office":"payments","policy":"site_visit","version":"1"}]);
    });
    stopped(load_sources(files), "operation.decision", &["pay"]);
}

#[test]
fn an_optional_receipt_demands_no_decision() {
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case"),
        paid(""),
    ];
    let mut files = files(&line(&steps, "approved"), "", &ALL);
    edit(&mut files, "partner.payments", |ops| {
        let pay = &mut ops["pay"][0];
        let receipt = pay["requires"][0].clone();
        omit(pay, "requires");
        pay["inputs"]["approval"] = json!({"type":"reference","basis":"confirmed","optional":true});
        pay["origins"]["approval"] = receipt;
        pay["http"]["body"]["json"]["/approval"] = json!({"from":"approval"});
    });
    stopped(
        load_sources(files),
        "operation.decision",
        &["pay", "names no answer"],
    );
}

/// The register books a list. The office and the register can each take fewer
/// columns than the case has.
fn booked(seen: &[&str], sent: &[&str], called: bool) -> Result<Project, Errors> {
    let reference = json!({"type":"reference","basis":"confirmed"});
    let list = |names: &[&str], owner: bool| {
        let mut columns = json!({"line":reference,"parts":{"type":"collection","basis":"confirmed",
            "maximumItems":4,"maximumBytes":2048,"items":{"part":reference}}});
        for name in names {
            let (place, name) = match name.strip_prefix("parts.") {
                Some(name) => (&mut columns["parts"]["items"], name),
                None => (&mut columns, *name),
            };
            place[name] = json!({"type":"integer","minimum":0,"maximum":9000,"basis":"confirmed"});
        }
        let mut list = json!({"type":"collection","basis":"confirmed","maximumItems":4,
            "maximumBytes":16384,"items":columns});
        if owner {
            list["identity"] = json!("line");
            list["items"]["parts"]["identity"] = json!("part");
        }
        list
    };
    let lines = input("lines", "case.lines");
    let action = |from: &str| {
        let sent = input("ref", "start.ref") + &input("lines", &format!("{from}.lines"));
        call(
            "serviceTask",
            "book",
            "register.book",
            r#"action="book""#,
            &sent,
        )
    };
    let mut callable = String::new();
    let mut hand = action("case");
    if called {
        callable = format!(
            "  booking:
    file: processes/booking.bpmn
    callable:
      inputs:
        receipt: {{type: reference, basis: confirmed}}
        ref: {{type: string, maximumLength: 48, basis: confirmed}}
        lines: {}
      returns: {{booked: {{}}}}
",
            list(&["amount", "parts.price"], true)
        );
        hand = format!(
            r#"<callActivity id="book" calledElement="booking"><extensionElements>{}{}{lines}</extensionElements></callActivity>"#,
            input("receipt", "review.receipt"),
            input("ref", "start.ref")
        );
    }
    let steps = [
        read("case"),
        ask("review", "offices", OFFICE, "case")
            .replace("</flow:call>", &format!("{lines}</flow:call>")),
        hand,
    ];
    let mut files = files(
        &line(&steps, "approved"),
        &callable,
        &["register", "offices"],
    );
    if called {
        let inside = action("start")
            + r#"<endEvent id="booked"/>"#
            + &flow("in", "start", "book")
            + &flow("out", "book", "booked");
        files.insert(
            "processes/booking.bpmn".into(),
            drawing("booking", r#"<startEvent id="start"/>"#, &inside),
        );
    }
    edit(&mut files, "register.cases", |ops| {
        ops["read"][0]["outputs"]["lines"] = list(&["amount", "parts.price"], true);
        let mut book = ops["record"][0].clone();
        let mut approval = origin("approval", "casework.office", "review", "receipt");
        approval["settings"] = json!({"office":"payments","policy":"payment","version":"1"});
        book["decision"] = json!("required");
        book["settings"] = json!({"action":"book"});
        book["requires"] = json!([approval]);
        book["inputs"]["lines"] = list(sent, false);
        book["notShown"] = json!(["ref"]);
        ops["book"] = json!([book]);
    });
    edit(&mut files, "casework.office", |ops| {
        for op in ops["review"].as_array_mut().unwrap() {
            op["inputs"]["lines"] = list(seen, false);
        }
    });
    load_sources(files)
}

#[test]
fn the_office_saw_every_column_of_a_list() {
    let all = ["amount", "parts.price"];
    for called in [false, true] {
        booked(&all, &all, called).unwrap();
        booked(&all, &["amount"], called).unwrap();
        for (seen, missing) in [("parts.price", "amount"), ("amount", "parts.price")] {
            let result = booked(&[seen], &all, called);
            stopped(
                result,
                "decision.unseen",
                &["book.lines", "review", missing],
            );
        }
    }
}

/// Each line of the list is paid, by the caller or by a procedure that gets
/// the whole list.
fn each_line(nested: bool, shown: bool, amounts: bool) -> Result<Project, Errors> {
    let lines = json!({"type":"collection","identity":"line","basis":"confirmed","maximumItems":4,
        "maximumBytes":2048,"items":{"line":{"type":"reference","basis":"confirmed"},
        "account":{"type":"string","maximumLength":48,"basis":"confirmed"},
        "amount":{"type":"integer","minimum":0,"maximum":9000,"basis":"confirmed"}}});
    let parts = json!({"type":"collection","basis":"confirmed","maximumItems":4,
        "maximumBytes":1024,"items":{"part":{"type":"reference","basis":"confirmed"}}});
    const BATCH: &str = "  batch:
    file: processes/batch.bpmn
    callable:
      inputs:
        receipt: {type: reference, basis: confirmed}
        lines: {type: collection, identity: line, basis: confirmed, maximumItems: 4, maximumBytes: 2048, items: {line: {type: reference, basis: confirmed}, account: {type: string, maximumLength: 48, basis: confirmed}, amount: {type: integer, minimum: 0, maximum: 9000, basis: confirmed}}}
      returns: {finished: {}}
";
    let each = |receipt: &str, list: &str| {
        format!(
            r#"<callActivity id="each" calledElement="one"><extensionElements><flow:items from="{list}" item="row" output="results" concurrency="1"/>{}{}{}</extensionElements><multiInstanceLoopCharacteristics isSequential="true"/></callActivity>"#,
            input("receipt", receipt),
            input("account", "row.account"),
            input("amount", "row.amount")
        )
    };
    let hand = if nested {
        format!(
            r#"<callActivity id="batch" calledElement="batch"><extensionElements>{}{}</extensionElements></callActivity>"#,
            input("receipt", "review.receipt"),
            input("lines", "case.lines")
        )
    } else {
        each("review.receipt", "case.lines")
    };
    let mut question = ask("review", "offices", OFFICE, "case");
    if shown {
        question = question.replace(
            "</flow:call>",
            &format!("{}</flow:call>", input("lines", "case.lines")),
        );
    }
    let callable = if nested {
        format!("{ONE}{BATCH}")
    } else {
        ONE.to_owned()
    };
    let mut files = files(
        &line(&[read("case"), question, hand], "approved"),
        &callable,
        &ALL,
    );
    edit(&mut files, "register.cases", |ops| {
        ops["read"][0]["outputs"]["lines"] = lines.clone();
        if !amounts {
            let rows = &mut ops["read"][0]["outputs"]["lines"]["items"];
            rows["parts"] = parts.clone();
            rows["parts"]["identity"] = json!("part");
        }
    });
    if shown {
        edit(&mut files, "casework.office", |ops| {
            for op in ops["review"].as_array_mut().unwrap() {
                op["inputs"]["lines"] = lines.clone();
                if !amounts {
                    // Only a list with an inner list can go on with fewer columns.
                    let rows = &mut op["inputs"]["lines"]["items"];
                    omit(rows, "amount");
                    rows["parts"] = parts.clone();
                }
            }
        });
    }
    edit(&mut files, "partner.payments", loose);
    let inside = pay("start.account", "start.amount", "")
        + r#"<endEvent id="settled"/>"#
        + &flow("in", "start", "pay")
        + &split("pay", "refused")
        + &when("out", "pay_route", "settled", r#"pay.status = "paid""#);
    let begin = r#"<startEvent id="start"/>"#;
    files.insert("processes/one.bpmn".into(), drawing("one", begin, &inside));
    if nested {
        let inside = each("start.receipt", "start.lines")
            + r#"<endEvent id="finished"/>"#
            + &flow("in", "start", "each")
            + &flow("out", "each", "finished");
        files.insert(
            "processes/batch.bpmn".into(),
            drawing("batch", begin, &inside),
        );
    }
    load_sources(files)
}

#[test]
fn a_payment_for_each_line_sends_what_the_office_saw() {
    each_line(false, true, true).unwrap();
    each_line(true, true, true).unwrap();
    for (nested, at) in [(false, "each."), (true, "batch.lines")] {
        stopped(
            each_line(nested, false, true),
            "decision.unseen",
            &[at, "review", "payments.pay"],
        );
    }
    stopped(
        each_line(false, true, false),
        "decision.unseen",
        &["each.", "review", "the column amount"],
    );
}

/// Both offices decide, so both saw the amount.
#[test]
fn every_demanded_office_saw_the_value() {
    let both = |hidden: bool| {
        let mut visit = ask(
            "visit",
            "offices",
            r#"office="payments" policy="site_visit" version="1""#,
            "case",
        );
        if hidden {
            visit = visit.replace(&input("amount", "case.amount"), "");
        }
        let steps = [
            read("case"),
            ask("review", "offices", OFFICE, "case"),
            visit,
            paid(""),
        ];
        let mut files = files(&line(&steps, "approved"), "", &ALL);
        edit(&mut files, "casework.office", |ops| {
            ops["review"][1]["inputs"]["amount"]["optional"] = json!(true);
        });
        edit(&mut files, "partner.payments", |ops| {
            loose(ops);
            let mut visit = origin("visit", "casework.office", "review", "receipt");
            visit["settings"] = json!({"office":"payments","policy":"site_visit","version":"1"});
            ops["pay"][0]["requires"]
                .as_array_mut()
                .unwrap()
                .push(visit);
        });
        load_sources(files)
    };
    both(false).unwrap();
    stopped(
        both(true),
        "decision.unseen",
        &["pay.amount", "the question visit does not"],
    );
}

/// One office sets the limit that is paid. The other office must see it too.
/// The receipts themselves need no showing.
#[test]
fn the_result_of_one_office_is_shown_to_the_other() {
    let paid_limit = |seen: bool, pinned: bool| {
        let visit = ask(
            "visit",
            "offices",
            r#"office="payments" policy="site_visit" version="1""#,
            "case",
        );
        let visit = if seen {
            visit.replace("case.amount", "review.limit")
        } else {
            visit
        };
        let pay = pay("case.account", "review.limit", "").replace(
            "</flow:call>",
            &format!("{}</flow:call>", input("approval", "review.receipt")),
        );
        let steps = [
            read("case"),
            ask("review", "offices", OFFICE, "case"),
            visit,
            pay,
        ];
        let mut files = files(&line(&steps, "approved"), "", &ALL);
        edit(&mut files, "casework.office", |ops| {
            for op in ops["review"].as_array_mut().unwrap() {
                op["origins"] = json!({});
                op["outputs"]["limit"] = json!({"type":"integer","minimum":0,"maximum":9000,
                    "basis":"confirmed","on":["approved"]});
            }
        });
        edit(&mut files, "partner.payments", |ops| {
            loose(ops);
            let pay = &mut ops["pay"][0];
            let mut visit = origin("visit", "casework.office", "review", "receipt");
            visit["settings"] = json!({"office":"payments","policy":"site_visit","version":"1"});
            pay["requires"].as_array_mut().unwrap().push(visit);
            if pinned {
                let mut limit = pay["requires"][0].clone();
                limit["field"] = json!("limit");
                pay["origins"]["amount"] = limit;
            }
            pay["inputs"]["approval"] = json!({"type":"reference","basis":"confirmed"});
            pay["http"]["body"]["json"]["/approval"] = json!({"from":"approval"});
        });
        load_sources(files)
    };
    for pinned in [false, true] {
        paid_limit(true, pinned).unwrap();
        stopped(
            paid_limit(false, pinned),
            "decision.unseen",
            &["pay.amount", "the question visit does not"],
        );
    }
}

#[test]
fn a_called_procedure_can_send_the_receipt_itself() {
    let hand = format!(
        r#"<callActivity id="one" calledElement="one"><extensionElements>{}{}{}</extensionElements></callActivity>"#,
        input("receipt", "review.receipt"),
        input("account", "case.account"),
        input("amount", "case.amount")
    );
    let steps = [read("case"), ask("review", "offices", OFFICE, "case"), hand];
    let mut files = files(&line(&steps, "approved"), ONE, &ALL);
    let inside = pay("start.account", "start.amount", "").replace(
        "</flow:call>",
        &format!("{}</flow:call>", input("approval", "start.receipt")),
    ) + r#"<endEvent id="settled"/>"#
        + &flow("in", "start", "pay")
        + &split("pay", "refused")
        + &when("out", "pay_route", "settled", r#"pay.status = "paid""#);
    files.insert(
        "processes/one.bpmn".into(),
        drawing("one", r#"<startEvent id="start"/>"#, &inside),
    );
    edit(&mut files, "partner.payments", |ops| {
        loose(ops);
        let pay = &mut ops["pay"][0];
        pay["inputs"]["approval"] = json!({"type":"reference","basis":"confirmed"});
        pay["http"]["body"]["json"]["/approval"] = json!({"from":"approval"});
    });
    load_sources(files).unwrap();
}

#[test]
fn the_owner_reads_that_a_post_calls_itself_a_read() {
    let mut files = files(
        &line(&[read("case"), paid("")], "approved"),
        "",
        &["register", "payments"],
    );
    edit(&mut files, "partner.payments", |ops| {
        let pay = &mut ops["pay"][0];
        omit(pay, "decision");
        omit(pay, "requires");
        pay["http"]["effect"] = json!("read");
        omit(&mut pay["http"]["body"]["json"], "/requestKey");
        pay["recovery"] = json!({"method":"read","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
    });
    let text = proposal(&load_sources(files.clone()).unwrap(), None)
        .unwrap()
        .text();
    let line = "The contract calls the POST request at main.pay a read. Confirm";
    assert!(text.contains(line), "{text}");
    edit(&mut files, "partner.payments", |ops| {
        let http = &mut ops["pay"][0]["http"];
        http["method"] = json!("GET");
        omit(http, "body");
        omit(http, "mediaType");
        http["query"] = json!([{"name":"account","value":{"from":"account"}},
            {"name":"amount","value":{"from":"amount"}}]);
    });
    let text = proposal(&load_sources(files).unwrap(), None)
        .unwrap()
        .text();
    assert!(!text.contains("request at main.pay a read"), "{text}");
}

/// The called procedure reads the case again after the decision of its caller.
#[test]
fn an_earlier_office_did_not_see_what_is_read_later() {
    let hand = format!(
        r#"<callActivity id="one" calledElement="one"><extensionElements>{}{}{}</extensionElements></callActivity>"#,
        input("receipt", "review.receipt"),
        input("account", "case.account"),
        input("ref", "start.ref")
    );
    let callable = ONE.replace(
        "amount: {type: integer, minimum: 0, maximum: 9000, basis: confirmed}",
        "ref: {type: string, maximumLength: 48, basis: confirmed}",
    );
    let steps = [read("case"), ask("review", "offices", OFFICE, "case"), hand];
    let mut files = files(&line(&steps, "approved"), &callable, &ALL);
    let inside = read("again")
        + &pay("start.account", "again.amount", "")
        + r#"<endEvent id="settled"/>"#
        + &flow("in", "start", "again")
        + &flow("on", "again", "pay")
        + &split("pay", "refused")
        + &when("out", "pay_route", "settled", r#"pay.status = "paid""#);
    files.insert(
        "processes/one.bpmn".into(),
        drawing("one", r#"<startEvent id="start"/>"#, &inside),
    );
    edit(&mut files, "partner.payments", loose);
    edit(&mut files, "register.cases", |ops| {
        ops["read"][0]["origins"] = json!({});
    });
    stopped(
        load_sources(files),
        "decision.unseen",
        &["pay.amount", "an office that the caller asked earlier"],
    );
}

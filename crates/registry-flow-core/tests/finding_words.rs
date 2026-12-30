// SPDX-License-Identifier: Apache-2.0
//! A finding names the step by its title, says what is wrong in one sentence
//! and says what to do. Each case breaks a shipped example the way an author
//! breaks a flow.
use registry_flow_core::{load, load_sources, Errors, Project};
use std::path::Path;

type Edit<'a> = (&'a str, &'a str, &'a str);

fn project(example: &str, edits: &[Edit<'_>]) -> Result<Project, Errors> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples");
    let mut files = load(root.join(example)).unwrap().sources().clone();
    for (file, before, after) in edits {
        let text = String::from_utf8(files.remove(*file).unwrap()).unwrap();
        assert!(text.contains(before), "{example}: {before}");
        files.insert((*file).into(), text.replacen(before, after, 1).into());
    }
    load_sources(files)
}

/// The code, the whole message and the beginning of the advice.
struct Said<'a>(&'a str, &'a str, &'a str);

fn says(example: &str, edits: &[Edit<'_>], Said(code, message, advice): Said<'_>) {
    let Err(errors) = project(example, edits) else {
        panic!("{example} passes with {edits:?}");
    };
    let found = &errors[0];
    assert_eq!(found.message, message, "{edits:?}");
    assert_eq!(found.code, code, "{message}");
    assert!(
        found.suggested_action.contains(advice),
        "{message}: {}",
        found.suggested_action
    );
}

const DOCUMENT: &str = "processes/approve_document.bpmn";
const QUOTE: &str = "processes/quote.bpmn";
const ACCEPT: &str = "processes/accept.bpmn";
const PERMIT: &str = "processes/issue.bpmn";
const FLOW: &str = "flow.yaml";

const NAME: &str = r#"<flow:input name="name" from="start.name"/>"#;
const LAST: &str = r#"<sequenceFlow id="s10" sourceRef="notice" targetRef="delivered"/>"#;
const READY: &str = r#"<endEvent id="delivered" name="Ready notice delivered"/>"#;
const REJECTED: &str = r#"<sequenceFlow id="s7" sourceRef="stored" targetRef="document_rejected">
      <conditionExpression xsi:type="bpmn:tFormalExpression">store.status = "rejected"</conditionExpression>
    </sequenceFlow>"#;
const STORED: &str = r#"<sequenceFlow id="s8" sourceRef="stored" targetRef="grant">
      <conditionExpression xsi:type="bpmn:tFormalExpression">store.status = "ready"</conditionExpression>
    </sequenceFlow>"#;
const PRODUCTS: &str = "products: [offices, renderer, store, notices]";

#[test]
fn a_wrong_input_says_which_value_is_missing_and_why() {
    let input = |from: &str| format!(r#"<flow:input name="name" from="{from}"/>"#);
    let review = |from: &str, why: &str| {
        let message =
            format!(r#"At "Review the certificate": The input "name" cannot be filled: {why}."#);
        says(
            "documents",
            &[(DOCUMENT, NAME, &input(from))],
            Said("flow.mapping.origin", &message, "start.name"),
        );
    };
    review(
        "start.nam",
        r#""Request received" gives no value "nam" here"#,
    );
    review("begin.name", r#"there is no step "begin" in this process"#);
    review(
        "notice.status",
        r#""Notify the recipient" does not run before this step on every path"#,
    );
    review(
        "start.application",
        r#"it needs a text, and "application" of "Request received" is a reference"#,
    );
    let contact = r#"name="contact" from="start.contact""#;
    says(
        "documents",
        &[(
            DOCUMENT,
            contact,
            r#"name="contact" from="review.publicReason""#,
        )],
        Said(
            "flow.mapping.origin",
            r#"At "Notify the recipient": The input "contact" cannot be filled: "publicReason" of "Review the certificate" is there only for the result "rejected"."#,
            "start.contact",
        ),
    );
    says(
        "documents",
        &[(
            DOCUMENT,
            contact,
            r#"name="contact" value="nobody@example.test""#,
        )],
        Said(
            "flow.mapping.invalid",
            r#"At "Notify the recipient": The input "contact" cannot be filled: it takes no fixed value."#,
            "start.contact",
        ),
    );
    says(
        "documents",
        &[(
            DOCUMENT,
            r#"<flow:input name="document" from="store.document"/>
        </flow:call>
      </extensionElements>
    </serviceTask>
    <serviceTask id="reason""#,
            r#"</flow:call>
      </extensionElements>
    </serviceTask>
    <serviceTask id="reason""#,
        )],
        Said(
            "flow.mapping.invalid",
            r#"At "Notify the recipient": The input "document" needs a value."#,
            "store.document",
        ),
    );
    let extra = format!(r#"{NAME}<flow:input name="colour" from="start.name"/>"#);
    says(
        "documents",
        &[(DOCUMENT, NAME, &extra)],
        Said(
            "flow.mapping.invalid",
            r#"At "Review the certificate": offices.review has no input "colour"."#,
            r#"Remove it, or use one of: "name", "subject"."#,
        ),
    );
}

#[test]
fn a_table_and_an_end_say_which_value_they_cannot_take() {
    let level = r#"<flow:input name="level" from="start.level"/>"#;
    let band = r#"from="fee.band""#;
    for (before, after, message, advice) in [
        (
            level,
            "",
            r#"At "Determine fee band": The input "level" of the table cannot be filled: it has no value."#,
            "Take it from an earlier step.",
        ),
        (
            level,
            r#"<flow:input name="level" from="start.levl"/>"#,
            r#"At "Determine fee band": The input "level" of the table cannot be filled: "Quote requested" gives no value "levl" here."#,
            "known on every path",
        ),
        (
            level,
            r#"<flow:input name="level" from="start.level"/><flow:input name="lvl" from="start.level"/>"#,
            r#"At "Determine fee band": The table fee_band has no input "lvl"."#,
            r#"Remove it, or use one of: "level"."#,
        ),
        (
            band,
            r#"from="fee.bnd""#,
            r#"At "Fee classified": The output "band" cannot be given: "Determine fee band" gives no value "bnd" here."#,
            "known on every path to this end",
        ),
        (
            band,
            r#"from="start.level""#,
            r#"At "Fee classified": The output "band" cannot be given: "level" of "Quote requested" is not released for the outside."#,
            "its owner publishes",
        ),
    ] {
        says(
            "quote",
            &[(QUOTE, before, after)],
            Said("flow.mapping.invalid", message, advice),
        );
    }
}

#[test]
fn a_call_that_is_not_offered_says_what_is_offered() {
    for (file, before, after, message, advice) in [
        (
            DOCUMENT,
            r#"ref="renderer.render""#,
            r#"ref="renderer.rendr""#,
            r#"At "Make the certificate": The connection "renderer" has no operation "rendr"."#,
            r#"Use one of: "render"."#,
        ),
        (
            DOCUMENT,
            r#"ref="renderer.render""#,
            r#"ref="render.render""#,
            r#"At "Make the certificate": There is no connection "render"."#,
            r#"Use one of the connections in flow.yaml: "intake", "notices", "offices", "renderer", "store"."#,
        ),
        (
            DOCUMENT,
            r#"template="certificate""#,
            r#"template="certificat""#,
            r#"At "Make the certificate": The operation renderer.render is not offered with documentType=certificate template=certificat version=2."#,
            "Use one of: documentType=certificate template=certificate version=2.",
        ),
        (
            FLOW,
            PRODUCTS,
            "products: [offices, renderer, store]",
            r#"At "Send the refusal": The service role of the process does not cover the connection "notices"."#,
            "Add notices to asService.products of approve_document in flow.yaml.",
        ),
        (
            FLOW,
            PRODUCTS,
            "products: [offices, renderer, store, notices, intake]",
            r#"At "approve_document": asService.products names "intake", and no step of this process uses it."#,
            "Remove intake from asService.products of approve_document in flow.yaml.",
        ),
        (
            FLOW,
            PRODUCTS,
            "products: [offices, renderer, store, notices, mail]",
            r#"At "approve_document": asService.products names "mail", and flow.yaml has no such connection."#,
            "Use a connection from flow.yaml:",
        ),
        (
            FLOW,
            "    asService:\n      role: certificate-worker\n      products: [offices, renderer, store, notices]\n",
            "",
            r#"At "Review the certificate": The process has no service role to use the connection "offices" with."#,
            "Add asService with a role and the products [offices] to approve_document in flow.yaml.",
        ),
        (
            FLOW,
            "    callers: {machine: {roles: [counter-intake]}}\n",
            "",
            r#"At "Request received": A request starts this flow, and flow.yaml does not say who may send it."#,
            "Name at least one role in callers.machine.roles of approve_document in flow.yaml.",
        ),
        (
            DOCUMENT,
            r#"ref="intake.submission""#,
            r#"ref="intake.submision""#,
            r#"At "Request received": The connection "intake" has no request "submision"."#,
            r#"Use one of: "submission"."#,
        ),
        (
            DOCUMENT,
            r#"ref="intake.submission""#,
            r#"ref="inbox.submission""#,
            r#"At "Request received": There is no connection "inbox"."#,
            "Use one of the connections in flow.yaml:",
        ),
    ] {
        says(
            "documents",
            &[(file, before, after)],
            Said("flow.operation.unavailable", message, advice),
        );
    }
    says(
        "documents",
        &[
            (
                DOCUMENT,
                r#"<userTask id="review""#,
                r#"<serviceTask id="review""#,
            ),
            (DOCUMENT, "</userTask>", "</serviceTask>"),
        ],
        Said(
            "flow.operation.unavailable",
            r#"At "Review the certificate": People answer offices.review, and this step is a service task."#,
            "Make it a user task.",
        ),
    );
    says(
        "documents",
        &[
            (
                DOCUMENT,
                r#"<serviceTask id="make""#,
                r#"<userTask id="make""#,
            ),
            (DOCUMENT, "</serviceTask>", "</userTask>"),
        ],
        Said(
            "flow.operation.unavailable",
            r#"At "Make the certificate": renderer.render runs by itself, and this step is a user task."#,
            "Make it a service task.",
        ),
    );
}

#[test]
fn a_wrong_path_says_where_the_flow_breaks() {
    let to_refused =
        format!(r#"{LAST}<sequenceFlow id="s11" sourceRef="notice" targetRef="refused"/>"#);
    let lost = format!(r#"<endEvent id="lost" name="Lost"/>{READY}"#);
    let cases: [(&[Edit<'_>], &str, &str); 11] = [
        (
            &[(DOCUMENT, LAST, "")],
            r#"At "Notify the recipient": No path leaves this step."#,
            "Draw a path from it to the next step or to an end.",
        ),
        // The step that lost its path is at fault, not the one behind it.
        (
            &[(
                DOCUMENT,
                r#"sourceRef="grant" targetRef="notice""#,
                r#"sourceRef="grant" targetRef="delivered""#,
            )],
            r#"At "Notify the recipient": No path leads to this step."#,
            "Draw a path from an earlier step to it, or remove it.",
        ),
        (
            &[(DOCUMENT, READY, &lost)],
            r#"At "Lost": No path leads to this step."#,
            "Draw a path from an earlier step to it, or remove it.",
        ),
        (
            &[(DOCUMENT, LAST, &to_refused)],
            r#"At "Notify the recipient": Several paths leave this step, and nothing chooses between them."#,
            "Put a gateway after it",
        ),
        (
            &[(
                DOCUMENT,
                r#"sourceRef="reason" targetRef="refused""#,
                r#"sourceRef="reason" targetRef="delivered""#,
            )],
            r#"At "Ready notice delivered": Several paths lead directly into this step."#,
            "Bring them together in a gateway before it",
        ),
        (
            &[
                (
                    DOCUMENT,
                    r#"sourceRef="notice" targetRef="delivered""#,
                    r#"sourceRef="notice" targetRef="grant""#,
                ),
                (DOCUMENT, READY, ""),
            ],
            r#"At "Grant access": A path from a later step leads back here, and a flow only runs forward."#,
            "Remove the path that leads back.",
        ),
        (
            &[(DOCUMENT, REJECTED, "")],
            r#"At "stored": No path is taken for the result "rejected" of "status" of "Store the certificate"."#,
            "Draw a path for each of these results",
        ),
        (
            &[
                (DOCUMENT, REJECTED, ""),
                (DOCUMENT, STORED, ""),
                (
                    DOCUMENT,
                    r#"<exclusiveGateway id="stored" gatewayDirection="Diverging"/>"#,
                    "",
                ),
                (
                    DOCUMENT,
                    r#"sourceRef="store" targetRef="stored""#,
                    r#"sourceRef="store" targetRef="grant""#,
                ),
            ],
            r#"At "Store the certificate": This step can end in several ways ("ready", "rejected"), and no gateway after it asks how it ended."#,
            "Put a gateway directly after it, with one path for each code of store.status.",
        ),
        (
            &[(
                DOCUMENT,
                r#"store.status = "rejected""#,
                r#"store.status = "refused""#,
            )],
            r#"At "stored": The path to "Document rejected" waits for "refused", and "status" of "Store the certificate" is never that."#,
            r#"Use one of its codes: "ready", "rejected"."#,
        ),
        (
            &[(
                DOCUMENT,
                r#"store.status = "rejected""#,
                r#"store.status = "ready""#,
            )],
            r#"At "stored": Two paths are taken for the same result "ready" of "status" of "Store the certificate"."#,
            "Keep one path for each result.",
        ),
        (
            &[(
                DOCUMENT,
                r#"<sequenceFlow id="s0" sourceRef="start" targetRef="review"/>"#,
                "",
            )],
            r#"At "Request received": No path leaves this step."#,
            "Draw a path from it to the next step or to an end.",
        ),
    ];
    for (edits, message, advice) in cases {
        says(
            "documents",
            edits,
            Said("flow.route.invalid", message, advice),
        );
    }
    says(
        "permit-timed",
        &[(
            PERMIT,
            r#"attachedToRef="review""#,
            r#"attachedToRef="read""#,
        )],
        Said(
            "flow.route.invalid",
            r#"At "Read submitted application": This step cannot have a deadline."#,
            "Attach the timer to a step that a person or an office answers, or remove it.",
        ),
    );
}

#[test]
fn a_drawing_that_flow_cannot_read_says_which_part() {
    let twice = format!("{NAME}{NAME}");
    let manual = format!(r#"<manualTask id="call" name="Call them"/>{READY}"#);
    for (before, after, message, advice) in [
        (
            r#"version="2" documentType"#,
            r#"version="2" colour="red" documentType"#,
            r#"At "Make the certificate": Flow knows no attribute "colour" of "call"."#,
            "Remove it, or use one of:",
        ),
        (
            r#"sourceRef="notice" targetRef="delivered""#,
            r#"sourceRef="notice" targetRef="deliverd""#,
            r#"At the path from "Notify the recipient" to "deliverd": There is no step "deliverd" for this path."#,
            "Lead the path to a step of this process, or remove it.",
        ),
        (
            r#"<endEvent id="refused""#,
            r#"<endEvent id="delivered""#,
            r#"At "Ready notice delivered": Another element of this file has the same ID."#,
            "Give this element an ID of its own.",
        ),
        (
            READY,
            manual.as_str(),
            r#"At "Call them": Flow does not support "manualTask" inside "process"."#,
            "Remove it, or use one of:",
        ),
        (
            NAME,
            r#"<flow:input name="name" from="name"/>"#,
            r#"At "Review the certificate": The attribute "from" names no value of a step."#,
            "for example start.name",
        ),
        (
            NAME,
            twice.as_str(),
            r#"At "Review the certificate": The step gives "name" two values."#,
            "Keep one of them.",
        ),
        (
            r#"<userTask id="review""#,
            r#"<startEvent id="again" name="Again"><extensionElements><flow:request ref="intake.submission"/></extensionElements></startEvent><userTask id="review""#,
            r#"At "Again": This flow already has a start, and it can have only one."#,
            "Remove one of the starts",
        ),
        (
            READY,
            r#"<serviceTask id="delivered" name="Call them"/>"#,
            r#"At "Call them": Nothing says what this step does."#,
            "Add flow:call inside its extensionElements.",
        ),
    ] {
        says(
            "documents",
            &[(DOCUMENT, before, after)],
            Said("flow.xml.unsupported", message, advice),
        );
    }
    says(
        "permit",
        &[(
            PERMIT,
            r#"<endEvent id="withdrawn""#,
            r#"<intermediateCatchEvent id="pause" name="Pause"/><endEvent id="withdrawn""#,
        )],
        Said(
            "flow.xml.unsupported",
            r#"At "Pause": A project of format v1alpha1 has no "intermediateCatchEvent"."#,
            "v1alpha2",
        ),
    );
    says(
        "documents",
        &[(DOCUMENT, "</process>", "")],
        Said(
            "flow.xml.invalid",
            "The XML is broken here.",
            "Correct the file at this place",
        ),
    );
}

#[test]
fn a_call_of_a_procedure_says_which_side_is_wrong() {
    let finding = r#"<flow:input name="finding" from="start.finding"/>"#;
    let extra = format!(r#"{finding}<flow:input name="colour" from="start.finding"/>"#);
    for (file, before, after, code, message, advice) in [
        (
            ACCEPT,
            finding,
            "",
            "flow.call.contract",
            r#"At "assess": The input "finding" needs a value."#,
            "Take it from an earlier step.",
        ),
        (
            ACCEPT,
            finding,
            extra.as_str(),
            "flow.call.contract",
            r#"At "assess": The procedure classify has no input "colour"."#,
            r#"Remove it, or use one of: "finding"."#,
        ),
        (
            ACCEPT,
            r#"calledElement="classify""#,
            r#"calledElement="clasify""#,
            "flow.call.graph",
            r#"At "assess": There is no procedure "clasify"."#,
            r#"Use one of: "classify"."#,
        ),
        (
            ACCEPT,
            r#"calledElement="classify""#,
            r#"calledElement="accept""#,
            "flow.call.graph",
            r#"At "assess": "accept" starts on its own, so no step can call it."#,
            "Call another procedure",
        ),
        (
            FLOW,
            "        refer: {}\n",
            "",
            "flow.call.contract",
            r#"At "refer": flow.yaml does not say what the procedure returns at this end."#,
            r#"Add "refer" to callable.returns of classify."#,
        ),
        (
            FLOW,
            "        refer: {}\n",
            "        refer: {}\n        maybe: {}\n",
            "flow.call.contract",
            r#"callable.returns of "classify" names "maybe", and the procedure has no such end."#,
            "Remove the entry, or draw the end.",
        ),
        (
            FLOW,
            "from: start.finding",
            "from: start.fnding",
            "flow.call.contract",
            r#"At "pass": The procedure cannot return "acceptedFinding" at this end: "begin" gives no value "fnding" here."#,
            "known on every path to this end",
        ),
        (
            ACCEPT,
            "<timeDuration>P14D</timeDuration>",
            "<timeDate>start.when</timeDate>",
            "flow.wait.instant",
            r#"At "objection_period": This wait has no time to end: "start" gives no value "when" here."#,
            "write a fixed time or duration",
        ),
    ] {
        says(
            "waiting-room",
            &[(file, before, after)],
            Said(code, message, advice),
        );
    }
}

#[test]
fn a_file_that_does_not_belong_says_which_names_differ() {
    says(
        "quote",
        &[(QUOTE, r#"<process id="quote""#, r#"<process id="quot""#)],
        Said(
            "flow.project.file",
            r#"The process in this file has the ID "quot", and flow.yaml calls it "quote"."#,
            "Use the same ID in both places.",
        ),
    );
    says(
        "quote",
        &[(
            "examples/quote-missing.json",
            r#""process": "quote""#,
            r#""process": "qote""#,
        )],
        Said(
            "flow.project.file",
            r#"This example is for the process "qote", and flow.yaml has no such process."#,
            r#"Use one of: "quote"."#,
        ),
    );
    says(
        "documents",
        &[(
            FLOW,
            "connections:\n",
            "connections:\n  extra: messaging.counter\n",
        )],
        Said(
            "flow.project.file",
            r#"The connection "notices" uses the contract messaging.counter, and another connection already does."#,
            "Keep one connection for each contract",
        ),
    );
}

#[test]
fn a_wrong_example_value_is_named_but_never_repeated() {
    let example = "examples/quote-ordinary.json";
    for (after, message, advice) in [
        (
            r#""level": "private""#,
            r#"The value of "level" does not fit."#,
            "Write a whole number from 0 to 99.",
        ),
        (
            r#""level": 3, "private": 1"#,
            "There is a field that does not belong here.",
            r#"Use only: "level"."#,
        ),
    ] {
        let project = project("quote", &[(example, r#""level": 3"#, after)]).unwrap();
        let found = &project.test().diagnostics[0];
        assert_eq!(found.code, "flow.value.invalid");
        assert_eq!(found.message, message);
        assert_eq!(found.suggested_action, advice);
    }
}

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
const PERMIT: &str = "processes/issue.bpmn";
const NAME: &str = r#"<flow:input name="name" from="start.name"/>"#;
const READY: &str = r#"<endEvent id="delivered" name="Ready notice delivered"/>"#;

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

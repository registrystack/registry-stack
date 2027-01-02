// SPDX-License-Identifier: Apache-2.0
use super::*;

fn review(id: &str) -> String {
    DRAWING[DRAWING.find("<userTask").unwrap()
        ..DRAWING.find("</userTask>").unwrap() + "</userTask>".len()]
        .replace(r#"id="review""#, &format!(r#"id="{id}""#))
        .replace(
            r#"<flow:input name="previousReason" from="again.previousReason"/>"#,
            "",
        )
}

fn preliminary(files: &mut Files, next: &str, rejected: &str) -> String {
    edit(files, OFFICE, |office| {
        let reviews = &mut office["operations"]["review"];
        let mut first = reviews[0].clone();
        first["settings"]["policy"] = json!("complete");
        first["outputs"]["status"]["codes"] = json!(["approved", "rejected"]);
        reviews.as_array_mut().unwrap().push(first);
    });
    format!(
        r#"{}
    <exclusiveGateway id="complete" default="incomplete"/>
    <sequenceFlow id="check_file" sourceRef="file" targetRef="complete"/>
    <sequenceFlow id="incomplete" sourceRef="complete" targetRef="{rejected}"/>
    <sequenceFlow id="ready" sourceRef="complete" targetRef="{next}">
      <conditionExpression xsi:type="bpmn:tFormalExpression">file.status = "approved"</conditionExpression>
    </sequenceFlow>"#,
        review("file").replace("assignment", "complete")
    )
}

fn fresh_read(files: &mut Files) {
    let read =
        &DRAWING[DRAWING.find("<serviceTask").unwrap()..DRAWING.find("<exclusiveGateway").unwrap()];
    replace(files, PROCESS, r#"id="read""#, r#"id="initial""#);
    replace(
        files,
        PROCESS,
        r#"targetRef="read""#,
        r#"targetRef="initial""#,
    );
    replace(
        files,
        PROCESS,
        r#"sourceRef="read" targetRef="review"/>"#,
        &format!(
            r#"sourceRef="initial" targetRef="again"/>{read}
        <sequenceFlow id="read_again" sourceRef="again" targetRef="read"/>
        <sequenceFlow id="review_again" sourceRef="read" targetRef="review"/>"#
        ),
    );
    replace(
        files,
        PROCESS,
        r#"sourceRef="review" targetRef="again"/>"#,
        r#"sourceRef="review" targetRef="write"/>"#,
    );
    replace(
        files,
        PROCESS,
        r#"<sequenceFlow id="ask" sourceRef="again" targetRef="write"/>"#,
        "",
    );
}

#[test]
fn preliminary_decision_before_a_round() {
    for back in ["conflict", "refused"] {
        let mut files = approved(back);
        fresh_read(&mut files);
        let first = preliminary(&mut files, "again", "stop").replace("read.", "initial.");
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="initial" targetRef="again"/>"#,
            &format!(r#"sourceRef="initial" targetRef="file"/>{first}<endEvent id="stop"/>"#),
        );
        load_sources(files.clone()).unwrap();
        without_receipt(&mut files);
        refuses(files);
    }
}

fn caller() -> Files {
    let mut files = approved("conflict");
    fresh_read(&mut files);
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let body = xml[xml.find("<exclusiveGateway").unwrap()..xml.find("</process>").unwrap()]
        .replace(
            r#"<sequenceFlow id="begin" sourceRef="start" targetRef="initial"/>"#,
            "",
        )
        .replace(r#"sourceRef="initial""#, r#"sourceRef="begin""#)
        .replace(r#"<endEvent id="booked"/>"#, "")
        .replace(r#"targetRef="booked""#, r#"targetRef="done""#);
    call_save(
        &mut files,
        "",
        &body,
        r#"<sequenceFlow id="ask" sourceRef="read" targetRef="review"/>"#,
        r#"<flow:input name="recordId" from="start.recordId"/>
        <flow:input name="revision" from="start.revision"/>"#,
    );
    replace(
        &mut files,
        "flow.yaml",
        "returns: {done: {}}",
        "returns: {done: {}, declined: {}, escalated: {}}",
    );
    let first = preliminary(&mut files, "save", "stop");
    replace(
        &mut files,
        PROCESS,
        &review("review"),
        &format!(r#"{first}<endEvent id="stop"/>"#),
    );
    replace(
        &mut files,
        PROCESS,
        r#"targetRef="review""#,
        r#"targetRef="file""#,
    );
    files
}

#[test]
fn preliminary_decision_in_the_caller() {
    let mut files = caller();
    load_sources(files.clone()).unwrap();
    remove_receipt(&mut files, "processes/save.bpmn");
    refuses(files);
}

const SAVE_INPUTS: &str = r#"<flow:input name="recordId" from="start.recordId"/>
        <flow:input name="revision" from="start.revision"/>"#;

fn call_result(call: &str, done: &str, open: &str) -> String {
    format!(
        r#"<sequenceFlow id="{call}_check" sourceRef="{call}" targetRef="{call}_result"/>
        <exclusiveGateway id="{call}_result" default="{call}_failed"/>
        <sequenceFlow id="{call}_saved" sourceRef="{call}_result" targetRef="{done}">
          <conditionExpression xsi:type="bpmn:tFormalExpression">{call}.outcome = "done"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="{call}_failed" sourceRef="{call}_result" targetRef="{open}"/>"#
    )
}

fn assignment_task() -> &'static str {
    &DRAWING[DRAWING.find(r#"<serviceTask id="write""#).unwrap()
        ..DRAWING.find(r#"<exclusiveGateway id="result""#).unwrap()]
}

fn called_assignment(files: &mut Files, before: &str, first: &str, after: &str) {
    let read =
        &DRAWING[DRAWING.find("<serviceTask").unwrap()..DRAWING.find("<exclusiveGateway").unwrap()];
    let write = assignment_task();
    call_save(
        files,
        "",
        &format!(
            r#"{read}{}{write}
        <sequenceFlow id="entry" sourceRef="begin" targetRef="read"/>
        <sequenceFlow id="ask" sourceRef="read" targetRef="review"/>
        <sequenceFlow id="assign" sourceRef="review" targetRef="write"/>
        <sequenceFlow id="check" sourceRef="write" targetRef="result"/>
        <exclusiveGateway id="result" default="failed"/>
        <sequenceFlow id="saved" sourceRef="result" targetRef="done">
          <conditionExpression xsi:type="bpmn:tFormalExpression">write.status = "committed"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="failed" sourceRef="result" targetRef="open"/><endEvent id="open"/>"#,
            review("review")
        ),
        &format!(
            r#"<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="last"/>
        <sequenceFlow id="enter" sourceRef="again" targetRef="{first}"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="limit"/><endEvent id="limit"/>"#
        ),
        SAVE_INPUTS,
    );
    replace(
        files,
        "flow.yaml",
        "returns: {done: {}}",
        "returns: {done: {}, open: {}}",
    );
    replace(files, PROCESS, &review("review"), before);
    replace(
        files,
        PROCESS,
        r#"<sequenceFlow id="saved" sourceRef="save" targetRef="finished"/>"#,
        after,
    );
}

#[test]
fn called_process_cannot_use_one_receipt_for_two_actions() {
    let mut files = approved("conflict");
    called_assignment(
        &mut files,
        r#"<sequenceFlow id="start_round" sourceRef="read" targetRef="again"/>"#,
        "save",
        &call_result("save", "finished", "again"),
    );
    let crew = crew_task(&mut files);
    replace(
        &mut files,
        "processes/save.bpmn",
        r#"sourceRef="review" targetRef="write"/>"#,
        &format!(
            r#"sourceRef="review" targetRef="crew"/>{crew}
        <sequenceFlow id="next" sourceRef="crew" targetRef="write"/>"#
        ),
    );
    refuses(files);
}

#[test]
fn called_process_asks_again_each_round_after_a_preliminary_decision() {
    let mut files = approved("conflict");
    let first = preliminary(&mut files, "again", "stop");
    called_assignment(
        &mut files,
        &format!(
            r#"{first}<sequenceFlow id="check_file_first" sourceRef="read" targetRef="file"/><endEvent id="stop"/>"#
        ),
        "save",
        &call_result("save", "finished", "again"),
    );
    load_sources(files).unwrap();
}

#[test]
fn each_call_after_completeness_has_its_own_approval() {
    let mut files = approved("conflict");
    let first = preliminary(&mut files, "save", "again");
    called_assignment(
        &mut files,
        &format!(
            r#"{first}<sequenceFlow id="start_round" sourceRef="read" targetRef="again"/><endEvent id="stop"/>"#
        ),
        "file",
        &format!(
            r#"{}<callActivity id="second" calledElement="save">
            <extensionElements>{SAVE_INPUTS}</extensionElements></callActivity>
            {}<endEvent id="pending"/>"#,
            call_result("save", "second", "stop"),
            call_result("second", "finished", "pending")
        ),
    );
    load_sources(files).unwrap();
}

#[test]
fn a_new_receipt_does_not_replace_a_second_required_decision() {
    let mut files = caller();
    replace(
        &mut files,
        "flow.yaml",
        "      inputs:",
        "      inputs:\n        receipt: {type: reference, basis: confirmed}",
    );
    replace(
        &mut files,
        PROCESS,
        "</extensionElements></callActivity>",
        r#"<flow:input name="receipt" from="file.receipt"/></extensionElements></callActivity>"#,
    );
    replace(
        &mut files,
        "processes/save.bpmn",
        r#"<flow:input name="approval""#,
        r#"<flow:input name="prior" from="start.receipt"/><flow:input name="approval""#,
    );
    edit(&mut files, REGISTER, |contract| {
        let action = &mut contract["operations"]["action"][0];
        action["inputs"]["prior"] = action["inputs"]["approval"].clone();
        action["origins"]["prior"] = action["origins"]["approval"].clone();
        let prior = &mut action["origins"]["prior"];
        prior["group"] = json!("initial");
        prior["settings"]["policy"] = json!("complete");
        prior.as_object_mut().unwrap().remove("inputs");
        // The first office decided before this procedure read the record.
        let sent: Vec<_> = action["inputs"].as_object().unwrap().keys().collect();
        action["notShown"] = json!(sent);
    });
    refuses(files);
}

fn completed_file(files: &mut Files, next: &str) {
    let first = preliminary(files, next, "again");
    replace(
        files,
        PROCESS,
        r#"sourceRef="read" targetRef="review"/>"#,
        r#"sourceRef="read" targetRef="again"/>"#,
    );
    replace(
        files,
        PROCESS,
        r#"<sequenceFlow id="enter" sourceRef="review" targetRef="again"/>"#,
        &first,
    );
    replace(
        files,
        PROCESS,
        &format!(r#"sourceRef="again" targetRef="{next}""#),
        r#"sourceRef="again" targetRef="file""#,
    );
    replace(
        files,
        PROCESS,
        r#"sourceRef="result" targetRef="again"/>"#,
        r#"sourceRef="result" targetRef="not_saved"/><endEvent id="not_saved"/>"#,
    );
}

fn crew_task(files: &mut Files) -> String {
    edit(files, REGISTER, |contract| {
        let actions = &mut contract["operations"]["action"];
        let mut second = actions[0].clone();
        second["settings"]["action"] = json!("assign_crew");
        second["outputs"]["status"]["codes"] = json!(["committed"]);
        actions.as_array_mut().unwrap().push(second);
    });
    assignment_task()
        .replace("assign_workshop", "assign_crew")
        .replace(r#"id="write""#, r#"id="crew""#)
}

fn two_assignments(after_exit: bool) {
    let mut files = approved("conflict");
    if after_exit {
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="again" targetRef="write""#,
            r#"sourceRef="again" targetRef="review"/><sequenceFlow id="assign_order" sourceRef="review" targetRef="write""#,
        );
        completed_file(&mut files, "review");
    } else {
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="read" targetRef="review""#,
            r#"sourceRef="read" targetRef="again""#,
        );
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="review" targetRef="again""#,
            r#"sourceRef="again" targetRef="review""#,
        );
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="again" targetRef="write""#,
            r#"sourceRef="review" targetRef="write""#,
        );
    }
    let crew = crew_task(&mut files);
    replace(
        &mut files,
        PROCESS,
        r#"targetRef="booked""#,
        r#"targetRef="second""#,
    );
    replace(
        &mut files,
        PROCESS,
        "</process>",
        &format!(
            r#"{}{}
        <sequenceFlow id="assign_crew" sourceRef="second" targetRef="crew"/>
        <sequenceFlow id="finish" sourceRef="crew" targetRef="booked"/></process>"#,
            review("second"),
            crew.replace("review.receipt", "second.receipt")
        ),
    );
    load_sources(files.clone()).unwrap();
    replace(&mut files, PROCESS, "second.receipt", "review.receipt");
    refuses(files);
}

#[test]
fn separate_approvals_in_one_round() {
    two_assignments(false);
}

#[test]
fn separate_approvals_after_completeness() {
    two_assignments(true);
}

#[test]
fn required_proof_after_opening_a_proposal() {
    let mut files = proposal("conflict", "apply");
    completed_file(&mut files, "fresh");
    replace(
        &mut files,
        PROCESS,
        r#"sourceRef="opened" targetRef="write""#,
        r#"sourceRef="opened" targetRef="review""#,
    );
    replace(
        &mut files,
        PROCESS,
        "</process>",
        r#"<sequenceFlow id="approved" sourceRef="review" targetRef="write"/></process>"#,
    );
    load_sources(files.clone()).unwrap();
    edit(&mut files, REGISTER, |contract| {
        let apply = &mut contract["operations"]["apply"][0];
        apply.as_object_mut().unwrap().remove("requires");
        apply["decision"] = json!("none");
        apply.as_object_mut().unwrap().remove("notShown");
    });
    refuses(files);
}

#[test]
fn mapped_decision_code_after_a_preliminary_decision() {
    let mut files = approved("conflict");
    fresh_read(&mut files);
    let first = preliminary(&mut files, "again", "stop").replace("read.", "initial.");
    replace(
        &mut files,
        PROCESS,
        r#"sourceRef="initial" targetRef="again"/>"#,
        &format!(r#"sourceRef="initial" targetRef="file"/>{first}<endEvent id="stop"/>"#),
    );
    edit(&mut files, REGISTER, |contract| {
        let action = &mut contract["operations"]["action"][0];
        action["inputs"]["approval"] =
            json!({"type":"code","basis":"confirmed","codes":["approved"]});
        action["origins"]["approval"]["field"] = json!("status");
        action["origins"]["approval"]["code"] = json!("approved");
    });
    replace(&mut files, PROCESS, "review.receipt", "review.status");
    load_sources(files).unwrap();
}

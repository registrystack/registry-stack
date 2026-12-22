// SPDX-License-Identifier: Apache-2.0
//! The `repeat-checks` project with both of its reviews taken back at their
//! time limit. A withdrawn question goes on to the officer's review. A
//! withdrawn review ends the case, because there is no decision to follow.

/// Changes to the files of the project: the file, its text and the new text.
pub const TAKE_BACK: &[(&str, &str, &str)] = &[
    (
        "workflow.yaml",
        "    connection: review\nworkflow:\n",
        "    connection: review\n  withdraw-review:\n    uses: casework.cancel-review-request/v1\n    connection: review\nworkflow:\n",
    ),
    (
        "workflow.yaml",
        "    approved: {type: finish, outcome: approved}\n",
        r#"    take-back-question:
      type: call
      operation: withdraw-review
      resultOf: await-answer
      input:
        type: fields
        fields:
          request: {type: step, step: ask-site}
          reason: {type: literal, value: No answer in time.}
    take-back-review:
      type: call
      operation: withdraw-review
      resultOf: await-review
      input:
        type: fields
        fields:
          request: {type: step, step: request-review}
          reason: {type: literal, value: No decision in time.}
    approved: {type: finish, outcome: approved}
"#,
    ),
    (
        "procedure.bpmn",
        r#"    <subProcess id="await-site">"#,
        r#"    <serviceTask id="take-back-question" name="Take the question back"><incoming>F30</incoming><outgoing>F33</outgoing></serviceTask>
    <serviceTask id="take-back-review" name="Take the review back"><incoming>F31</incoming><outgoing>F34</outgoing></serviceTask>
    <subProcess id="await-site">"#,
    ),
    (
        "procedure.bpmn",
        r#"<sequenceFlow id="F30" sourceRef="AnswerLimit" targetRef="unanswered"/>"#,
        r#"<sequenceFlow id="F30" sourceRef="AnswerLimit" targetRef="take-back-question"/>
    <sequenceFlow id="F33" sourceRef="take-back-question" targetRef="request-review"/>"#,
    ),
    (
        "procedure.bpmn",
        r#"<sequenceFlow id="F31" sourceRef="ReviewLimit" targetRef="unanswered"/>"#,
        r#"<sequenceFlow id="F31" sourceRef="ReviewLimit" targetRef="take-back-review"/>
    <sequenceFlow id="F34" sourceRef="take-back-review" targetRef="unanswered"/>"#,
    ),
    (
        "procedure.bpmn",
        "<incoming>F7</incoming><incoming>F11</incoming>",
        "<incoming>F7</incoming><incoming>F11</incoming><incoming>F33</incoming>",
    ),
    (
        "procedure.bpmn",
        "<incoming>F30</incoming><incoming>F31</incoming><incoming>F32</incoming>",
        "<incoming>F34</incoming><incoming>F32</incoming>",
    ),
];

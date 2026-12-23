// SPDX-License-Identifier: Apache-2.0
//! Initial layout for the first route into each step. Joins cross between rows. Missing destinations have no edge.
//! Every provider result is exclusive, including on an unfinished branch.
use super::{
    corrections::Correction, escaped, examples, joins::Join, refusal, Choices, Offers, Placement,
    CORRECTION_OVERDUE_EXIT, PENDING_EXIT,
};
use crate::{
    authoring::planner::{
        lines,
        question::{Purpose, CHANGES_REQUESTED_EXIT},
        service_function::REFUSED_EXIT,
        valid_line,
    },
    definition::TimeLimit,
    CoordinatorError, Result,
};
use registry_platform_yaml::{display_text_comparison_key, DisplayText};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

type Point = (usize, usize);

#[derive(Default)]
struct Diagram {
    body: String,
    shapes: String,
    edges: String,
    messages: String,
    errors: String,
    rs: bool,
}

fn duration(seconds: u32) -> String {
    for (unit, prefix, suffix) in [(86400, "P", "D"), (3600, "PT", "H"), (60, "PT", "M")] {
        if seconds.is_multiple_of(unit) {
            return format!("{prefix}{}{suffix}", seconds / unit);
        }
    }
    format!("PT{seconds}S")
}

impl Diagram {
    // A step that keeps waiting has no timer until the case has a limit.
    fn wait(
        &mut self,
        id: &str,
        completion: &str,
        label: &str,
        (x, y): Point,
        limit: Option<TimeLimit>,
    ) {
        let wait = format!("wait-{id}");
        writeln!(self.messages, r#"  <message id="{id}.{completion}"/>"#).unwrap();
        writeln!(self.body, r#"    <subProcess id="{wait}" name="{label}">
      <startEvent id="listen-{id}"/>
      <intermediateCatchEvent id="observe-{id}"><messageEventDefinition messageRef="{id}.{completion}"/></intermediateCatchEvent>
      <endEvent id="received-{id}"/>
      <sequenceFlow id="catch-{id}" sourceRef="listen-{id}" targetRef="observe-{id}"/>
      <sequenceFlow id="resume-{id}" sourceRef="observe-{id}" targetRef="received-{id}"/>
    </subProcess>"#).unwrap();
        self.shape(&wait, (x + 210, y - 40), (140, 80));
        if let Some(limit) = limit {
            let timer = match limit {
                TimeLimit::Seconds(seconds) => {
                    format!("<timeDuration>{}</timeDuration>", duration(seconds))
                }
                // The binding holds the length, so the drawing cannot show another.
                TimeLimit::Calendar(_) => "<timeDate>limit</timeDate>".to_owned(),
            };
            writeln!(
                self.body,
                r#"    <boundaryEvent id="limit-{id}" attachedToRef="{wait}" cancelActivity="true">
      <timerEventDefinition>{timer}</timerEventDefinition>
    </boundaryEvent>"#
            )
            .unwrap();
            self.shape(&format!("limit-{id}"), (x + 262, y + 22), (36, 36));
        }
        self.flow(id, &wait, None, (x + 160, y), (x + 210, y));
        self.flow(
            &wait,
            &format!("result-{id}"),
            None,
            (x + 350, y),
            (x + 400, y),
        );
    }

    // The engine ends every wait with a timer. The end of a step that keeps
    // waiting stands just below it and belongs to the limit of the case.
    fn late(&mut self, id: &str, label: &str, (x, y): Point) {
        let end = examples::late_ending(id);
        writeln!(self.body, r#"    <endEvent id="{end}" name="{label}"/>"#).unwrap();
        self.shape(&end, (x + 262, y + 76), (36, 36));
        self.flow(
            &format!("limit-{id}"),
            &end,
            None,
            (x + 280, y + 58),
            (x + 280, y + 76),
        );
    }

    // One extra row above this wait. The notice ends separately whether the
    // review has already settled or the office still needs a reminder.
    fn reminder(&mut self, id: &str, label: &str, (x, y): Point, seconds: u32) {
        let (timer, check) = (format!("remind-{id}"), format!("pending-{id}"));
        let (task, end) = (format!("notify-{id}"), format!("notified-{id}"));
        let time = duration(seconds);
        writeln!(
            self.body,
            r#"    <boundaryEvent id="{timer}" attachedToRef="wait-{id}" cancelActivity="false">
      <timerEventDefinition><timeDuration>{time}</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <exclusiveGateway id="{check}"/>
    <serviceTask id="{task}" name="{label}"/>
    <endEvent id="{end}"/>"#
        )
        .unwrap();
        self.shape(&timer, (x + 262, y - 58), (36, 36));
        let row = y - 160;
        self.shape(&check, (x + 255, row - 25), (50, 50));
        self.shape(&task, (x + 350, row - 40), (160, 80));
        self.shape(&end, (x + 560, row - 18), (36, 36));
        self.flow(&timer, &check, None, (x + 280, y - 58), (x + 280, row + 25));
        self.flow(
            &check,
            &task,
            Some("pending"),
            (x + 305, row),
            (x + 350, row),
        );
        self.flow(&task, &end, None, (x + 510, row), (x + 560, row));
        let bypass = format!("settled-{id}");
        self.edge(&bypass, &check, &end, Some("settled"));
        writeln!(self.edges,r#"      <bpmndi:BPMNEdge id="{bypass}_di" bpmnElement="{bypass}"><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/></bpmndi:BPMNEdge>"#,x+280,row-25,x+280,row-64,x+578,row-64,x+578,row-18).unwrap();
    }

    // One row below this decision and its record read. The changes-requested
    // branch waits for a newer submitted revision and returns to the read.
    // It runs back below the activities that the correction repeats.
    fn correction(
        &mut self,
        id: &str,
        (read, (back, ry)): (&str, Point),
        label: &str,
        (x, y): Point,
        rx: usize,
        seconds: u32,
    ) {
        self.rs = true;
        let rev = format!("revision-{id}");
        let limit = format!("correction-limit-{id}");
        let time = duration(seconds);
        writeln!(self.messages, r#"  <message id="{read}.revision"/>"#).unwrap();
        writeln!(
            self.body,
            r#"    <subProcess id="{rev}" name="{label}">
      <startEvent id="rev-listen-{id}"/>
      <intermediateCatchEvent id="rev-observe-{id}"><messageEventDefinition messageRef="{read}.revision"/></intermediateCatchEvent>
      <endEvent id="rev-received-{id}"/>
      <sequenceFlow id="rev-catch-{id}" sourceRef="rev-listen-{id}" targetRef="rev-observe-{id}"/>
      <sequenceFlow id="rev-resume-{id}" sourceRef="rev-observe-{id}" targetRef="rev-received-{id}"/>
    </subProcess>
    <boundaryEvent id="{limit}" attachedToRef="{rev}" cancelActivity="true">
      <timerEventDefinition><timeDuration>{time}</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <sequenceFlow id="to-{rev}" sourceRef="result-{id}" targetRef="{rev}" name="{CHANGES_REQUESTED_EXIT}" rs:correction="true"><conditionExpression>{CHANGES_REQUESTED_EXIT}</conditionExpression></sequenceFlow>
    <sequenceFlow id="return-{id}" sourceRef="{rev}" targetRef="{read}"/>"#
        )
        .unwrap();
        let row = y + 160;
        self.shape(&rev, (rx + 10, row - 40), (140, 80));
        self.shape(&limit, (rx + 132, row - 18), (36, 36));
        writeln!(
            self.edges,
            r#"      <bpmndi:BPMNEdge id="to-{rev}_di" bpmnElement="to-{rev}"><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{row}"/><di:waypoint x="{}" y="{row}"/></bpmndi:BPMNEdge>"#,
            x + 425,
            y + 25,
            x + 425,
            rx + 150
        )
        .unwrap();
        let leaves = if back == rx {
            format!(r#"<di:waypoint x="{}" y="{}"/>"#, rx + 80, row - 40)
        } else {
            format!(
                r#"<di:waypoint x="{}" y="{row}"/><di:waypoint x="{}" y="{row}"/>"#,
                rx + 10,
                back + 80
            )
        };
        writeln!(
            self.edges,
            r#"      <bpmndi:BPMNEdge id="return-{id}_di" bpmnElement="return-{id}">{leaves}<di:waypoint x="{}" y="{}"/></bpmndi:BPMNEdge>"#,
            back + 80,
            ry + 40
        )
        .unwrap();
    }

    fn shape(&mut self, id: &str, (x, y): Point, (width, height): Point) {
        writeln!(self.shapes,r#"      <bpmndi:BPMNShape id="{id}_di" bpmnElement="{id}"><dc:Bounds x="{x}" y="{y}" width="{width}" height="{height}"/></bpmndi:BPMNShape>"#).unwrap();
    }

    fn flow(
        &mut self,
        from: &str,
        to: &str,
        result: Option<&str>,
        (sx, sy): Point,
        (tx, ty): Point,
    ) {
        self.edge(&format!("to-{to}"), from, to, result);
        let id = format!("to-{to}");
        let bend = if sy == ty {
            String::new()
        } else {
            format!(r#"<di:waypoint x="{sx}" y="{ty}"/>"#)
        };
        writeln!(self.edges,r#"      <bpmndi:BPMNEdge id="{id}_di" bpmnElement="{id}"><di:waypoint x="{sx}" y="{sy}"/>{bend}<di:waypoint x="{tx}" y="{ty}"/></bpmndi:BPMNEdge>"#).unwrap();
    }

    fn edge(&mut self, id: &str, from: &str, to: &str, result: Option<&str>) {
        let condition = match result {
            Some(exit) => format!(
                r#" name="{exit}"><conditionExpression>{exit}</conditionExpression></sequenceFlow>"#
            ),
            None => "/>".to_string(),
        };
        writeln!(
            self.body,
            r#"    <sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"{condition}"#
        )
        .unwrap();
    }

    // An additional route leaves its own row before it runs across the page
    // and enters the shared step beside the route that placed it.
    fn join(
        &mut self,
        join: &Join,
        leaves: &Leaves,
        (px, py): Point,
        (x, y): Point,
        correction_x: Option<usize>,
    ) {
        let Join { from, exit, to } = join;
        let id = format!("to-{to}-from-{from}-{exit}");
        let side = x - 20;
        let points = if exit == PENDING_EXIT {
            self.edge(&id, &format!("limit-{from}"), to, None);
            let lane = py + 74;
            [
                (px + 280, py + 58),
                (px + 280, lane),
                (side, lane),
                (side, y),
                (x, y),
            ]
        } else if let Some(rx) = correction_x {
            self.edge(&id, &format!("correction-limit-{from}"), to, None);
            let sx = rx + 168;
            let sy = py + 160;
            let lane = py + 214;
            [(sx, sy), (sx, lane), (side, lane), (side, y), (x, y)]
        } else if matches!(leaves, Leaves::TaskWithRefusal) && exit == REFUSED_EXIT {
            self.edge(&id, &format!("refusal-{from}"), to, None);
            let lane = py + 74;
            [
                (px + 80, py + 58),
                (px + 80, lane),
                (side, lane),
                (side, y),
                (x, y),
            ]
        } else {
            self.edge(&id, &leaves.step(from), to, leaves.result(exit));
            let (middle, top) = match leaves {
                Leaves::Task | Leaves::TaskWithRefusal => (px + 80, py - 40),
                Leaves::Choice => (px + 235, py - 25),
                Leaves::TimedChoice => (px + 425, py - 25),
            };
            let lane = py - 60;
            [
                (middle, top),
                (middle, lane),
                (side, lane),
                (side, y),
                (x, y),
            ]
        };
        let points = points
            .map(|(x, y)| format!(r#"<di:waypoint x="{x}" y="{y}"/>"#))
            .concat();
        writeln!(
            self.edges,
            r#"      <bpmndi:BPMNEdge id="{id}_di" bpmnElement="{id}">{points}</bpmndi:BPMNEdge>"#
        )
        .unwrap();
    }
}

/// The part of an activity that its ordinary routes leave from.
#[derive(Clone, Copy)]
enum Leaves {
    /// A single way on, straight from the task.
    Task,
    /// A task with a single normal continuation and a declared-refusal error boundary.
    TaskWithRefusal,
    Choice,
    TimedChoice,
}

impl Leaves {
    fn of(placement: &Placement, offers: &Offers) -> Self {
        let installed = &offers[&placement.offer];
        if installed.service_function().is_some() {
            Self::TaskWithRefusal
        } else if !installed.chooses() {
            Self::Task
        } else if placement.waits() {
            Self::TimedChoice
        } else {
            Self::Choice
        }
    }

    fn step(self, id: &str) -> String {
        match self {
            Self::Task | Self::TaskWithRefusal => id.to_owned(),
            Self::Choice | Self::TimedChoice => format!("result-{id}"),
        }
    }

    /// The result named on a route. A single way on has no condition.
    fn result(self, exit: &str) -> Option<&str> {
        (!matches!(self, Self::Task | Self::TaskWithRefusal)).then_some(exit)
    }

    /// Distance from this activity to the next one in its row.
    fn width(self) -> usize {
        match self {
            Self::Task | Self::TaskWithRefusal => 210,
            Self::Choice => 360,
            Self::TimedChoice => 550,
        }
    }
}

// Parents come before their children. Count leaf rows from the bottom up
// so later branches can never overlap a deeper neighbouring subtree.
fn positions<'a>(choices: &'a Choices, offers: &Offers) -> BTreeMap<&'a str, Point> {
    let nodes = choices
        .placements
        .iter()
        .map(|p| {
            (
                p.id.as_str(),
                p.from.as_str(),
                Leaves::of(p, offers).width(),
                usize::from(p.reminder_after_seconds.is_some()),
                usize::from(p.correction_wait_seconds.is_some()),
            )
        })
        .chain(
            choices
                .endings
                .iter()
                .map(|e| (e.id.as_str(), e.from.as_str(), 0, 0, 0)),
        );
    let mut rows = BTreeMap::new();
    for (id, from, _, above, below) in nodes.clone().rev() {
        let count = *rows.entry(id).or_insert(1) + above + below;
        *rows.entry(from).or_insert(0) += count;
    }
    let mut next = BTreeMap::from([("start", (140, 90))]);
    let mut positions = BTreeMap::new();
    for (id, from, width, above, _) in nodes {
        let cursor = next.get_mut(from).expect("parent placement checked");
        let (x, first) = *cursor;
        let y = first + above * 160;
        *cursor = (x, y + rows[id] * 160);
        positions.insert(id, (x, y));
        next.insert(id, (x + width, y));
    }
    positions
}

fn unusable() -> CoordinatorError {
    refusal("Give each activity a nonblank name of at most 512 bytes that no other activity or ending uses.")
}

pub(super) fn check_names(choices: &Choices) -> Result<()> {
    let mut taken = choices
        .endings
        .iter()
        .map(|end| display_text_comparison_key(&end.label))
        .collect::<BTreeSet<_>>();
    for label in choices.placements.iter().filter_map(|p| p.label.as_ref()) {
        if !valid_line(label) || !taken.insert(display_text_comparison_key(label)) {
            return Err(unusable());
        }
    }
    Ok(())
}

/// Read the name of each placed activity from its task in a saved diagram.
pub(super) fn name(choices: &mut Choices, diagram: &str) -> Result<()> {
    let xml = super::exchange::parse(diagram).ok_or_else(unusable)?;
    let written = xml
        .descendants()
        .filter(|n| n.has_tag_name("serviceTask"))
        .filter_map(|n| Some((n.attribute("id")?, n.attribute("name")?)))
        .collect::<BTreeMap<_, _>>();
    for placement in &mut choices.placements {
        let text = *written.get(placement.id.as_str()).ok_or_else(unusable)?;
        placement.label = Some(DisplayText::new(text).map_err(|_| unusable())?);
    }
    check_names(choices)
}

/// Keep only the names an owner chose. A name is automatic when leaving it
/// out would name every activity in the same way.
pub(super) fn settle(choices: &mut Choices, offers: &Offers) {
    // The planner reports an unknown activity when it checks the route.
    if choices
        .placements
        .iter()
        .any(|p| !offers.contains_key(&p.offer))
    {
        return;
    }
    let wanted = labels(choices, offers);
    for index in 0..choices.placements.len() {
        // Only its owner can name a question.
        if choices.placements[index].ask.is_some() {
            continue;
        }
        let Some(label) = choices.placements[index].label.take() else {
            continue;
        };
        let automatic = labels(choices, offers);
        if choices
            .placements
            .iter()
            .any(|p| automatic[&p.id] != wanted[&p.id])
        {
            choices.placements[index].label = Some(label);
        }
    }
}

// Owners name endings and may name activities. Reserve those names first,
// including ones that look like a generated suffix. Number only repeated or
// conflicting automatic names. A named activity still counts as a use of its
// service's label, so naming it never renumbers the others.
pub(super) fn labels(choices: &Choices, offers: &Offers) -> BTreeMap<String, String> {
    let mut taken = choices
        .endings
        .iter()
        .map(|end| &end.label)
        .chain(choices.placements.iter().filter_map(|p| p.label.as_ref()))
        .map(|label| display_text_comparison_key(label))
        .collect::<BTreeSet<_>>();
    let mut labels = BTreeMap::new();
    let mut assign = |id: String, base: &str, chosen: Option<&DisplayText>| {
        let own = chosen.map(|label| display_text_comparison_key(label));
        let mut label = base.to_owned();
        let mut n = 1;
        loop {
            let key = display_text_comparison_key(&label);
            if own.as_ref() == Some(&key) || taken.insert(key) {
                break;
            }
            n += 1;
            let suffix = format!(" · {n}");
            let end = base.floor_char_boundary(512 - suffix.len());
            label = format!("{}{suffix}", base[..end].trim_end());
        }
        labels.insert(id, chosen.map_or(label, |name| name.to_string()));
    };
    for (index, placement) in choices.placements.iter().enumerate() {
        let offer = offers.get(&placement.offer);
        let unknown = format!("Activity {}", index + 1);
        let service = offer.map_or(unknown.as_str(), |offer| offer.work.label.as_str());
        assign(placement.id.clone(), service, placement.label.as_ref());
        if placement.waits() {
            let ask = offer.and_then(|offer| offer.ask());
            let label = match ask.map(|ask| ask.purpose) {
                Some(Purpose::Answer) => "Wait for the answer",
                Some(Purpose::Approval) => "Wait for the decision",
                None => "Wait for report",
            };
            assign(format!("wait-{}", placement.id), label, None);
            if placement.reminder_after_seconds.is_some() {
                let label = if placement.keeps_waiting() {
                    lines::TELL
                } else {
                    "Remind the office to check pending decisions"
                };
                assign(format!("notify-{}", placement.id), label, None);
            }
            if placement.keeps_waiting() {
                assign(
                    examples::late_ending(&placement.id),
                    lines::CASE_LIMIT,
                    None,
                );
            }
            if placement.correction_wait_seconds.is_some() {
                assign(
                    format!("revision-{}", placement.id),
                    "Wait for a newer submitted record",
                    None,
                );
            }
        }
    }
    let mut used = BTreeSet::new();
    for (index, end) in choices.endings.iter().enumerate() {
        let first = used.insert(display_text_comparison_key(&end.label));
        let valid = super::valid_line(&end.label);
        let unnamed = format!("Ending {}", index + 1);
        let base = if valid { end.label.as_str() } else { &unnamed };
        assign(end.id.clone(), base, (first && valid).then_some(&end.label));
    }
    labels
}

pub(super) fn draw(
    choices: &Choices,
    offers: &Offers,
    labels: &BTreeMap<String, String>,
    corrections: &BTreeMap<String, Correction>,
) -> String {
    let mut diagram = Diagram::default();
    diagram.shape("start", (40, 72), (36, 36));
    let positions = positions(choices, offers);
    let leaves = |id: &str| {
        let placement = choices.placements.iter().find(|p| p.id == id);
        placement.map_or(Leaves::Choice, |p| Leaves::of(p, offers))
    };
    for p in &choices.placements {
        let id = &p.id;
        let (x, y) = positions[id.as_str()];
        let label = escaped(&labels[id]);
        let gateway = format!("result-{id}");
        writeln!(
            diagram.body,
            r#"    <serviceTask id="{id}" name="{label}"/>"#
        )
        .unwrap();
        diagram.shape(id, (x, y - 40), (160, 80));
        if offers[&p.offer].service_function().is_some() {
            if diagram.errors.is_empty() {
                writeln!(
                    diagram.errors,
                    r#"  <error id="declared-refusal" errorCode="declared-refusal"/>"#
                )
                .unwrap();
            }
            let refusal = format!("refusal-{id}");
            writeln!(
                diagram.body,
                r#"    <boundaryEvent id="{refusal}" attachedToRef="{id}" cancelActivity="true">
      <errorEventDefinition errorRef="declared-refusal"/>
    </boundaryEvent>"#
            )
            .unwrap();
            diagram.shape(&refusal, (x + 62, y + 22), (36, 36));
            continue;
        }
        if !offers[&p.offer].chooses() {
            continue;
        }
        writeln!(diagram.body, r#"    <exclusiveGateway id="{gateway}"/>"#).unwrap();
        let offset = if let (true, Some(completion)) = (p.waits(), offers[&p.offer].completion()) {
            let timer = p.timer(choices.time_limit());
            diagram.wait(
                id,
                completion,
                &escaped(&labels[&format!("wait-{id}")]),
                (x, y),
                timer,
            );
            if p.keeps_waiting() && timer.is_some() {
                diagram.late(id, &escaped(&labels[&examples::late_ending(id)]), (x, y));
            }
            if let Some(after) = &p.reminder_after_seconds {
                diagram.reminder(
                    id,
                    &escaped(&labels[&format!("notify-{id}")]),
                    (x, y),
                    after.get(),
                );
            }
            if let (Some(corr), Some(found)) = (&p.correction_wait_seconds, corrections.get(id)) {
                let read = found.read.as_str();
                diagram.correction(
                    id,
                    (read, positions[read]),
                    &escaped(&labels[&format!("revision-{id}")]),
                    (x, y),
                    positions[p.from.as_str()].0,
                    corr.get(),
                );
            }
            400
        } else {
            diagram.flow(id, &gateway, None, (x + 160, y), (x + 210, y));
            210
        };
        diagram.shape(&gateway, (x + offset, y - 25), (50, 50));
    }
    for end in &choices.endings {
        let id = &end.id;
        let label = escaped(&end.label);
        let (x, y) = positions[id.as_str()];
        writeln!(diagram.body, r#"    <endEvent id="{id}" name="{label}"/>"#).unwrap();
        diagram.shape(id, (x, y - 18), (36, 36));
    }
    let routes = choices
        .placements
        .iter()
        .map(|p| (&p.from, &p.exit, &p.id))
        .chain(choices.endings.iter().map(|e| (&e.from, &e.exit, &e.id)));
    for (from, exit, id) in routes {
        let (x, y) = positions[id.as_str()];
        if from == "start" {
            diagram.flow("start", id, None, (76, 90), (x, y));
        } else if exit == PENDING_EXIT {
            let (px, py) = positions[from.as_str()];
            let source = format!("limit-{}", from);
            let edge = format!("to-{id}");
            writeln!(
                diagram.body,
                r#"    <sequenceFlow id="{edge}" sourceRef="{source}" targetRef="{id}"/>"#
            )
            .unwrap();
            writeln!(diagram.edges,r#"      <bpmndi:BPMNEdge id="{edge}_di" bpmnElement="{edge}"><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{y}"/><di:waypoint x="{x}" y="{y}"/></bpmndi:BPMNEdge>"#,px+280,py+58,px+280,py+74,x-42,py+74,x-42).unwrap();
        } else if exit == CORRECTION_OVERDUE_EXIT
            && choices
                .placements
                .iter()
                .any(|p| p.id == *from && p.correction_wait_seconds.is_some())
        {
            let (_, py) = positions[from.as_str()];
            let rx = choices
                .placements
                .iter()
                .find(|p| p.id == *from && p.correction_wait_seconds.is_some())
                .and_then(|p| positions.get(p.from.as_str()))
                .map_or(0, |(rx, _)| *rx);
            let source = format!("correction-limit-{from}");
            let edge = format!("to-{id}");
            writeln!(
                diagram.body,
                r#"    <sequenceFlow id="{edge}" sourceRef="{source}" targetRef="{id}"/>"#
            )
            .unwrap();
            let sx = rx + 168;
            let sy = py + 160;
            let mid = x.saturating_sub(42).max(sx + 20);
            writeln!(
                diagram.edges,
                r#"      <bpmndi:BPMNEdge id="{edge}_di" bpmnElement="{edge}"><di:waypoint x="{sx}" y="{sy}"/><di:waypoint x="{mid}" y="{sy}"/><di:waypoint x="{mid}" y="{y}"/><di:waypoint x="{x}" y="{y}"/></bpmndi:BPMNEdge>"#
            )
            .unwrap();
        } else {
            let (px, py) = positions[from.as_str()];
            let leaves = leaves(from);
            if matches!(leaves, Leaves::TaskWithRefusal) && exit == REFUSED_EXIT {
                let source = format!("refusal-{from}");
                let edge = format!("to-{id}");
                writeln!(
                    diagram.body,
                    r#"    <sequenceFlow id="{edge}" sourceRef="{source}" targetRef="{id}"/>"#
                )
                .unwrap();
                writeln!(
                    diagram.edges,
                    r#"      <bpmndi:BPMNEdge id="{edge}_di" bpmnElement="{edge}"><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{}"/><di:waypoint x="{}" y="{y}"/><di:waypoint x="{x}" y="{y}"/></bpmndi:BPMNEdge>"#,
                    px + 80,
                    py + 58,
                    px + 80,
                    py + 74,
                    x - 42,
                    py + 74,
                    x - 42
                )
                .unwrap();
            } else {
                let origin = match (leaves, py == y) {
                    (Leaves::Task | Leaves::TaskWithRefusal, true) => (px + 160, py),
                    (Leaves::Task | Leaves::TaskWithRefusal, false) => (px + 80, py + 40),
                    (Leaves::Choice, true) => (px + 260, py),
                    (Leaves::Choice, false) => (px + 235, py + 25),
                    (Leaves::TimedChoice, true) => (px + 450, py),
                    (Leaves::TimedChoice, false) => (px + 425, py + 25),
                };
                diagram.flow(&leaves.step(from), id, leaves.result(exit), origin, (x, y));
            }
        }
    }
    for join in &choices.joins {
        let correction_x = (join.exit == CORRECTION_OVERDUE_EXIT)
            .then(|| {
                choices
                    .placements
                    .iter()
                    .find(|p| p.id == join.from && p.correction_wait_seconds.is_some())
                    .and_then(|p| positions.get(p.from.as_str()))
                    .map(|(rx, _)| *rx)
            })
            .flatten();
        diagram.join(
            join,
            &leaves(&join.from),
            positions[join.from.as_str()],
            positions[join.to.as_str()],
            correction_x,
        );
    }
    let Diagram {
        body,
        shapes,
        edges,
        messages,
        errors,
        rs,
    } = diagram;
    let rs_ns = if rs {
        r#" xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1""#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI"{rs_ns} targetNamespace="https://id.registrystack.org/formats/coordinator/procedure/v1">
{messages}{errors}  <process id="procedure" isExecutable="false">
    <startEvent id="start"/>
{body}  </process>
  <bpmndi:BPMNDiagram id="diagram">
    <bpmndi:BPMNPlane id="plane" bpmnElement="procedure">
{shapes}{edges}    </bpmndi:BPMNPlane>
  </bpmndi:BPMNDiagram>
</definitions>
"#
    )
}

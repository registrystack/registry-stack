// SPDX-License-Identifier: Apache-2.0
//! Patch only checked native spans. Everything outside them, including BPMN
//! presentation data, stays in the caller's exact byte representation.
use super::{Draft, Place, BPMN, FLOW};
use crate::{xml, Index, Project, Route};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES;
use std::ops::Range;

#[derive(Clone)]
pub(super) struct Pending {
    file: String,
    sources: Index<String>,
    after: String,
}

fn fingerprints(project: &Project) -> Index<String> {
    project
        .sources()
        .iter()
        .map(|(k, v)| (k.clone(), sha256_uri(v)))
        .collect()
}

impl Draft {
    pub(super) fn bounded(&self) -> bool {
        serde_json::to_vec(self).is_ok_and(|json| json.len() <= MAXIMUM_DOCUMENT_BYTES)
    }

    fn stage(&mut self, place: &Place<'_>, mut changes: Vec<(Range<usize>, String)>) {
        let (Some(doc), Some(project)) = (&place.doc, place.project) else {
            return;
        };
        let text = doc.input_text();
        let mut result = String::new();
        let mut cursor = 0;
        changes.sort_by_key(|(span, _)| span.start);
        for (span, replacement) in changes {
            let Some(unchanged) = text.get(cursor..span.start) else {
                return;
            };
            result.push_str(unchanged);
            result.push_str(&replacement);
            cursor = span.end;
        }
        result.push_str(&text[cursor..]);
        if result == text {
            return;
        }
        if result.len() > MAXIMUM_DOCUMENT_BYTES || xml::parse(&result).is_err() {
            self.block(
                "source",
                "The proposed BPMN exceeds a native XML limit or cannot be parsed.",
                "Apply the fragments manually in a smaller valid process.",
            );
            return;
        }
        self.proposed
            .insert(place.file.to_owned(), result.as_bytes().to_vec());
        self.pending = Some(Pending {
            file: place.file.into(),
            sources: fingerprints(project),
            after: sha256_uri(result.as_bytes()),
        });
    }

    pub(super) fn replace_call(&mut self, place: &Place<'_>) {
        let Some(task) = place.step.and_then(|s| place.node(&s.id)) else {
            return;
        };
        let Some(call) = task.descendants().find(|n| n.has_tag_name((FLOW, "call"))) else {
            return;
        };
        let Some(reference) = call.attribute_node("ref") else {
            return;
        };
        // Edit only attributes. Preserve namespace declarations, authored
        // mappings, source roles, child order, documentation and comments.
        let mut changes = vec![(reference.range_value(), self.reference.clone())];
        for attr in call.attributes().filter(|a| a.name() != "ref") {
            if let Some(value) = self.settings.get(attr.name()) {
                changes.push((attr.range_value(), value.clone()));
            } else {
                changes.push((attr.range(), String::new()));
            }
        }
        let mut extra = String::new();
        for (key, value) in &self.settings {
            if !call.has_attribute(key.as_str()) {
                extra.push_str(&format!(" {key}=\"{value}\""));
            }
        }
        let pos = reference.range().end;
        changes.push((pos..pos, extra));
        self.stage(place, changes);
    }

    pub(super) fn insert(
        &mut self,
        place: &Place<'_>,
        edge: &Route,
        id: &str,
        task: &str,
        link: &str,
    ) {
        let (Some(doc), Some(flow), Some(next)) =
            (&place.doc, place.node(&edge.id), place.node(&edge.target))
        else {
            return;
        };
        if doc.descendants().any(|n| {
            n.tag_name().name() == "BPMNEdge" && n.attribute("bpmnElement") == Some(&edge.id)
        }) {
            self.questions.push("Update the drawing of this sequence flow in the modeler, retaining the existing layout and showing the new task and both links.".into());
            return;
        }
        let Some(target) = flow.attribute_node("targetRef") else {
            return;
        };
        let mut changes = vec![(target.range_value(), id.to_string())];
        let Some(outgoing) = self.routes.first().and_then(|r| r.sequence_flow.clone()) else {
            return;
        };
        for incoming in xml::children(next).filter(|n| n.has_tag_name((BPMN, "incoming"))) {
            if let Some(text) = incoming
                .children()
                .find(|n| n.is_text() && n.text().is_some_and(|s| s.trim() == edge.id))
            {
                changes.push((text.range(), outgoing.clone()));
            }
        }
        let Some(body) = flow.parent_element() else {
            return;
        };
        let mut task = task.to_string();
        let mut link = link.to_string();
        if body.default_namespace() != Some(BPMN) {
            task = task.replacen('>', &format!(" xmlns=\"{BPMN}\">"), 1);
            link = link.replacen("/>", &format!(" xmlns=\"{BPMN}\"/>"), 1);
        }
        if body.lookup_namespace_uri(Some("flow")) != Some(FLOW) {
            task = task.replacen('>', &format!(" xmlns:flow=\"{FLOW}\">"), 1);
        }
        let pos = flow.range().end;
        let src = doc.input_text();
        let newline = if src.contains("\r\n") { "\r\n" } else { "\n" };
        let pad = src[..flow.range().start]
            .rsplit('\n')
            .next()
            .filter(|s| s.len() <= 128 && s.trim().is_empty())
            .unwrap_or("    ");
        let sep = format!("{newline}{pad}");
        changes.push((
            pos..pos,
            format!("{sep}{}{sep}{link}", task.replace('\n', &sep)),
        ));
        self.stage(place, changes);
    }

    /// `check` receives a complete candidate, never the caller's map. The
    /// integration layer must load it and run the independent examples,
    /// returning true only when both checks pass for these exact bytes.
    pub fn verify_with(
        &mut self,
        project: &Project,
        check: impl FnOnce(Index<Vec<u8>>) -> bool,
    ) -> bool {
        self.complete = false;
        self.diff = None;
        let Some(pending) = &self.pending else {
            return false;
        };
        let file = &pending.file;
        if !self.questions.is_empty()
            || self.proposed.len() != 1
            || self
                .proposed
                .get(file)
                .is_none_or(|bytes| sha256_uri(bytes) != pending.after)
            || fingerprints(project) != pending.sources
        {
            self.block(
                "stale",
                "The project or proposed edit has changed.",
                "Request a fresh draft for this project.",
            );
            return false;
        }
        let mut files = project.sources().clone();
        files.extend(self.proposed.clone());
        if !check(files) {
            self.block(
                "verification",
                "The proposed change failed project or example verification.",
                "Resolve the project findings and review independent example expectations.",
            );
            return false;
        }
        let before = &project.sources()[file];
        let after = &self.proposed[file];
        self.diff = unified(file, before, after);
        if self.diff.is_none() || !self.bounded() {
            self.diff = None;
            self.block(
                "private",
                "A copyable patch would expose private context or exceed the report bound.",
                "Apply the structural fragments in your editor and check the project again.",
            );
            return false;
        }
        self.blocker = None;
        self.complete = true;
        true
    }
}

// A single narrow hunk with one context line on each side applies with
// ordinary git apply. If any line would require disclosure, withhold the
// patch instead of substituting redaction text that would not apply.
fn unified(file: &str, before: &[u8], after: &[u8]) -> Option<String> {
    use std::str::from_utf8;
    let (old, new) = (from_utf8(before).ok()?, from_utf8(after).ok()?);
    let left: Vec<_> = old.split_inclusive('\n').collect();
    let right: Vec<_> = new.split_inclusive('\n').collect();
    let first = left.iter().zip(&right).take_while(|(a, b)| a == b).count();
    let common = left[first..]
        .iter()
        .rev()
        .zip(right[first..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    if first == 0 || common == 0 {
        return None;
    }
    let a = left.len() - common;
    let b = right.len() - common;
    let begin = left[..first - 1].iter().map(|s| s.len()).sum::<usize>();
    let end = left[a + 1..].iter().map(|s| s.len()).sum::<usize>();
    if !left[a].ends_with('\n')
        || !public(old, begin..old.len() - end)
        || !public(new, begin..new.len() - end)
    {
        return None;
    }
    let mut patch = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{first},{} +{first},{} @@\n",
        a - first + 2,
        b - first + 2
    );
    for (prefix, lines) in [
        (' ', &left[first - 1..first]),
        ('-', &left[first..a]),
        ('+', &right[first..b]),
        (' ', &left[a..=a]),
    ] {
        for line in lines {
            patch.push(prefix);
            patch.push_str(line);
        }
    }
    Some(patch)
}

fn public(text: &str, span: Range<usize>) -> bool {
    if span.len() > 64 * 1024 || text[span.clone()].contains("xmlns") {
        return false;
    }
    let Ok(doc) = xml::parse(text) else {
        return false;
    };
    let touches = |part: Range<usize>| part.start < span.end && span.start < part.end;
    for n in doc.descendants().filter(|n| touches(n.range())) {
        if n.is_comment()
            || matches!(
                n.tag_name().name(),
                "documentation" | "textAnnotation" | "BPMNDiagram" | "source"
            )
        {
            return false;
        }
        if n.is_text()
            && n.text().is_some_and(|t| !t.trim().is_empty())
            && !n.parent_element().is_some_and(|parent| {
                matches!(
                    parent.tag_name().name(),
                    "incoming" | "outgoing" | "conditionExpression"
                )
            })
        {
            return false;
        }
        for attr in n.attributes().filter(|a| touches(a.range())) {
            match attr.name() {
                "id" | "sourceRef" | "targetRef" | "default" | "attachedToRef"
                    if super::local(attr.value()) =>
                {
                    ()
                }
                "name" if n.has_tag_name((FLOW, "input")) && super::field_name(attr.value()) => (),
                "ref" | "from" | "gatewayDirection" | "type" => (),
                key if crate::model::CALL_SETTINGS.contains(&key)
                    && super::selection(attr.value()) =>
                {
                    ()
                }
                _ => return false,
            }
        }
    }
    true
}

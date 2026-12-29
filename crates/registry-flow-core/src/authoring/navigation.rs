// SPDX-License-Identifier: Apache-2.0
//! A selected point for a host with an admitted snapshot. Keep example data,
//! private fields, free text and executable resources out of this projection.
use super::{analyze_sources, Authoring, Choice};
use crate::{xml, Index, Kind, Settings, Step};
use std::ops::Range;

/// A checked declaration, including the exact tuple for a provider operation.
/// A local decision has no provider. Version then names the source profile.
#[derive(Debug)]
pub struct Binding {
    pub reference: String,
    pub source: String,
    pub provider: Option<String>,
    pub version: String,
    pub digest: Option<String>,
    pub settings: Settings,
    /// Byte offsets in the selected BPMN file, excluding attribute quotes.
    pub range: Option<Range<usize>>,
}

/// Identifiers are process-local. Ranges are end-exclusive in the input bytes.
/// Missing ranges mean the mapping has no supported inline source location.
#[derive(Debug)]
pub struct Navigation {
    pub process: String,
    pub id: String,
    pub file: String,
    pub edge: bool,
    pub id_range: Option<Range<usize>>,
    pub binding: Option<Binding>,
    /// Incoming names on this route. Only eligible_inputs can fill a port.
    pub available: Vec<String>,
    pub eligible_inputs: Index<Vec<String>>,
    pub input_ranges: Index<Range<usize>>,
    pub complete: bool,
    pub blocker: Option<String>,
}

fn selected<'a>(authoring: &'a Authoring, step: &Step) -> Option<&'a Choice> {
    let mut choices = match step.kind {
        Kind::Event | Kind::Request => &authoring.starts,
        Kind::Decide | Kind::User | Kind::Service => &authoring.activities,
        _ => return None,
    }
    .iter()
    .filter(|choice| {
        choice.reference == step.reference
            && match step.kind {
                Kind::Event => choice.kind == "event",
                Kind::Request => choice.kind == "request",
                // The generic activity picker also has a "decide" entry.
                Kind::Decide => choice.kind == "decide" && choice.source.ends_with(".dmn"),
                _ => choice
                    .operation
                    .as_ref()
                    .is_some_and(|op| op.settings == step.settings),
            }
    });
    let first = choices.next()?;
    choices.next().is_none().then_some(first)
}

/// Use the same route and origin checks as inspect, without running examples,
/// evaluating scripts or reading paths. The host must bind the result to the
/// exact input revision. An invalid project or point returns owner codes only.
pub fn navigate(files: Index<Vec<u8>>, process: &str, id: &str) -> Result<Navigation, Vec<String>> {
    let analysis = analyze_sources(files, Some((process, id)), None);
    let codes = |errors: crate::Errors| {
        errors
            .into_iter()
            .map(|d| d.code.clone())
            .collect::<Vec<_>>()
    };
    let project = analysis.project.map_err(codes)?;
    let mut facts = analysis.authoring;
    let Some(at) = facts.at.take() else {
        return Err(codes(analysis.findings));
    };
    let step = project
        .plan
        .processes
        .get(&at.process)
        .and_then(|p| p.steps.get(&at.id));
    let binding = step.and_then(|step| {
        let choice = selected(&facts, step)?;
        Some(Binding {
            reference: choice.reference.clone(),
            source: choice.source.clone(),
            provider: choice.provider.clone(),
            version: choice.version.clone(),
            digest: choice.digest.clone(),
            settings: step.settings.clone(),
            range: None,
        })
    });

    let mut answer = Navigation {
        process: at.process,
        id: at.id,
        file: at.file,
        edge: at.edge,
        id_range: None,
        binding,
        available: at.references.into_keys().collect(),
        eligible_inputs: at.eligible_inputs,
        input_ranges: Index::new(),
        complete: at.complete && facts.complete,
        blocker: at.blocker.or(facts.blocker),
    };
    if let Some(bytes) = project.sources().get(&answer.file) {
        answer.locate(bytes, &at.current);
    }
    Ok(answer)
}

impl Navigation {
    // XML supplies token offsets only. The checked point supplies all meaning.
    fn locate(&mut self, bytes: &[u8], current: &Index<String>) {
        let Some(document) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| xml::parse(text).ok())
        else {
            return;
        };
        let Some(node) = document
            .descendants()
            .find(|node| node.attribute("id") == Some(&self.id))
        else {
            return;
        };
        self.id_range = node.attribute_node("id").map(|a| a.range_value());
        for element in node
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some("urn:registry:flow:1"))
        {
            if let (Some(target), Some(reference)) =
                (&mut self.binding, element.attribute_node("ref"))
            {
                if target.reference == reference.value() {
                    target.range = Some(reference.range_value());
                }
            }
            if element.tag_name().name() != "input" {
                continue;
            }
            let (Some(name), Some(from)) =
                (element.attribute("name"), element.attribute_node("from"))
            else {
                continue;
            };
            if current.get(name).is_some_and(|v| v == from.value()) {
                self.input_ranges
                    .insert(name.to_owned(), from.range_value());
            }
        }
    }
}

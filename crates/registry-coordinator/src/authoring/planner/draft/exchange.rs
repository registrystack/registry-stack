// SPDX-License-Identifier: Apache-2.0
//! Preserve a modeller's XML spelling when the checked diagram still
//! describes the same tree. Compare the whole bounded document, including
//! labels, shape references and internal edges. Geometry may change and
//! is validated by the native reader. This never substitutes for compiling
//! and running the returned file itself.
use super::refusal;
use crate::{
    authoring::procedure::{check_drawing, schema_default, seconds, DIAGRAM},
    Result,
};
use roxmltree::{Document, Node, ParsingOptions};
use std::ops::Range;

pub(super) fn parse(source: &str) -> Option<Document<'_>> {
    Document::parse_with_options(
        source,
        ParsingOptions {
            nodes_limit: 8192,
            ..Default::default()
        },
    )
    .ok()
}

pub(super) fn executable(source: &str, enable: bool) -> Result<String> {
    let invalid = || refusal("Use one procedure with an explicit executable setting.");
    let doc = parse(source).ok_or_else(invalid)?;
    let process = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("process"))
        .ok_or_else(invalid)?;
    let attribute = process.attribute_node("isExecutable").ok_or_else(invalid)?;
    let range = attribute.range_value();
    let (from, to) = if enable {
        ("false", "true")
    } else {
        ("true", "false")
    };
    if attribute.namespace().is_some() || source.get(range.clone()) != Some(from) {
        return Err(invalid());
    }
    let mut updated = source.to_owned();
    updated.replace_range(range, to);
    Ok(updated)
}

type Patch = (Range<usize>, String);

// Only the exact defaults understood by the native reader may be
// omitted or made explicit by a writer.
fn optional_default(node: Node<'_, '_>, name: &str, value: &str) -> bool {
    schema_default(node.tag_name().name(), name, value)
        || (node.has_tag_name("boundaryEvent") && name == "cancelActivity" && value == "true")
}

// The planner writes no message names, so any name belongs to the owner.
// It is only a caption. The message ID still has to match.
fn owner_caption(node: Node<'_, '_>, name: &str) -> bool {
    node.has_tag_name("message") && name == "name"
}

// A modeller may reorder shapes, reroute connectors and add diagrams
// for collapsed waits. Keep every primary shape and edge paired with its
// original model element. The native diagram reader checks the geometry,
// namespace and scope of every item, including any additional planes.
fn drawing<'a>(definitions: Node<'a, '_>) -> Option<Vec<(&'a str, &'a str, &'a str)>> {
    let mut items = Vec::new();
    for diagram in definitions
        .children()
        .filter(|n| n.has_tag_name((DIAGRAM, "BPMNDiagram")))
    {
        if diagram
            .descendants()
            .filter(significant)
            .any(|n| !n.is_element())
        {
            return None;
        }
        let plane = diagram.first_element_child()?;
        if plane.attribute("bpmnElement") == Some("procedure") {
            for item in plane.children().filter(Node::is_element) {
                items.push((
                    item.tag_name().name(),
                    item.attribute("id")?,
                    item.attribute("bpmnElement")?,
                ));
            }
        }
    }
    items.sort_unstable();
    Some(items)
}

fn significant(node: &Node<'_, '_>) -> bool {
    !node.is_text() || !node.text().unwrap_or_default().trim().is_empty()
}

// The right side comes from the planner, so recursion is bounded by the
// fixed depth of its BPMN profile, even for deeply nested input.
fn compare(actual: Node<'_, '_>, expected: Node<'_, '_>, edits: &mut Vec<Patch>) -> Option<()> {
    if actual.is_text() && expected.is_text() {
        if actual.text() != expected.text() {
            if !expected.parent_element()?.has_tag_name("timeDuration") {
                return None;
            }
            // Adjacent CDATA and text share a node. Its range may cover
            // only the first fragment, so replace the whole duration.
            let range = actual.parent_element()?.range();
            let raw = actual.document().input_text().get(range.clone())?;
            let body = range.start + raw.find('>')? + 1..range.start + raw.rfind('<')?;
            edits.push((body, expected.text()?.to_owned()));
        }
        return Some(());
    }
    if actual.node_type() != expected.node_type()
        || !(actual.is_element() || actual.is_root())
        || actual.tag_name() != expected.tag_name()
    {
        return None;
    }
    let mut count = 0;
    for attr in actual.attributes() {
        let wanted = match attr.namespace() {
            None => {
                if optional_default(actual, attr.name(), attr.value())
                    || owner_caption(actual, attr.name())
                {
                    continue;
                }
                expected.attribute(attr.name())?
            }
            Some(ns) if ns == crate::authoring::procedure::RS => {
                expected.attribute((ns, attr.name()))?
            }
            Some(_) => return None,
        };
        count += 1;
        if attr.value() != wanted {
            if attr.namespace().is_some()
                || attr.name() != "name"
                || !matches!(
                    expected.tag_name().name(),
                    "endEvent" | "serviceTask" | "subProcess"
                )
            {
                return None;
            }
            // The modeller may use either XML quote character.
            edits.push((
                attr.range_value(),
                super::escaped(wanted).replace('\'', "&apos;"),
            ));
        }
    }
    if count
        != expected
            .attributes()
            .filter(|a| {
                a.namespace()
                    .is_some_and(|ns| ns == crate::authoring::procedure::RS)
                    || (a.namespace().is_none()
                        && !optional_default(expected, a.name(), a.value())
                        && !owner_caption(expected, a.name()))
            })
            .count()
    {
        return None;
    }
    let definitions = expected.has_tag_name("definitions");
    if definitions && drawing(actual)? != drawing(expected)? {
        return None;
    }
    let model = |node: &Node<'_, '_>| {
        significant(node) && !(definitions && node.has_tag_name((DIAGRAM, "BPMNDiagram")))
    };
    let mut local = actual.children().filter(model);
    for child in expected.children().filter(model) {
        compare(local.next()?, child, edits)?;
    }
    local.next().is_none().then_some(())
}

pub(super) fn matches(actual: &str, expected: &str) -> bool {
    let (Some(actual), Some(expected)) = (parse(actual), parse(expected)) else {
        return false;
    };
    let mut edits = Vec::new();
    compare(actual.root(), expected.root(), &mut edits).is_some() && edits.is_empty()
}

// Reuse the original source for unchanged diagrams and local timer, task
// or ending name edits. A structural change needs a new drawing in the preview.
pub(super) fn revise(original: &str, generated: &str) -> Option<String> {
    let mut edits = Vec::new();
    compare(
        parse(original)?.root(),
        parse(generated)?.root(),
        &mut edits,
    )?;
    let mut output = original.to_owned();
    if edits.is_empty() {
        return Some(output);
    }
    for (range, value) in edits.into_iter().rev() {
        output.get(range.clone())?;
        output.replace_range(range, &value);
    }
    matches(&output, generated).then_some(output)
}

// Accept a saved draft that a modeller wrote again. `revised` is the same
// file after the planner put its own values back. Only another spelling of
// an equal duration may differ. An unfinished route cannot be compiled yet,
// so check its drawing here.
pub(super) fn returned(source: &str, revised: &str) -> Result<bool> {
    let (Some(actual), Some(expected)) = (parse(source), parse(revised)) else {
        return Ok(false);
    };
    let mut edits = Vec::new();
    let same = compare(actual.root(), expected.root(), &mut edits).is_some()
        && edits.iter().all(|(range, value)| {
            source[..range.start].ends_with('>')
                && seconds(&source[range.clone()])
                    .is_some_and(|given| seconds(value).is_some_and(|v| v.get() == given.get()))
        });
    if same {
        let model = actual.root_element();
        let diagrams: Vec<_> = model
            .children()
            .filter(|n| n.has_tag_name((DIAGRAM, "BPMNDiagram")))
            .collect();
        if let Some(process) = model.children().find(|n| n.has_tag_name("process")) {
            check_drawing(&diagrams, process).map_err(|mut error| {
                for finding in &mut error.diagnostics {
                    if let Some(source) = &mut finding.source {
                        source.file = "draft/procedure.bpmn".into();
                    }
                }
                error
            })?;
        }
    }
    Ok(same)
}

// Keep only the current captions, even when reusing a checked layout.
// Copy each attribute as written so that its quotes and escapes stay valid.
pub(super) fn captioned(original: &str, mut generated: String) -> String {
    let mut captions = Vec::new();
    if let (Some(old), Some(new)) = (parse(original), parse(&generated)) {
        let messages = |doc: &Document<'_>| {
            doc.root_element()
                .children()
                .filter(|n| n.has_tag_name("message"))
                .filter_map(|n| {
                    let id = n.attribute_node("id")?;
                    let name = n.attribute_node("name").map(|name| name.range());
                    Some((id.value().to_owned(), id.range().end, name))
                })
                .collect::<Vec<_>>()
        };
        let old = messages(&old);
        for (id, end, current) in messages(&new) {
            let name = old
                .iter()
                .find(|(previous, ..)| *previous == id)
                .and_then(|(_, _, name)| name.as_ref())
                .map(|range| &original[range.clone()]);
            match (current, name) {
                (Some(range), name) => captions.push((range, name.unwrap_or_default().to_owned())),
                (None, Some(name)) => captions.push((end..end, format!(" {name}"))),
                (None, None) => {}
            }
        }
    }
    for (range, caption) in captions.into_iter().rev() {
        generated.replace_range(range, &caption);
    }
    generated
}

#[cfg(test)]
mod tests {
    use super::captioned;

    #[test]
    fn restoring_a_layout_does_not_restore_a_removed_caption() {
        let saved = r#"<definitions><message id="kept" name="New"/></definitions>"#;
        let checked = r#"<definitions><message name="Old" id="kept"/><message id="again" name="Gone"/></definitions>"#;
        let restored = captioned(saved, checked.to_owned());
        let doc = super::parse(&restored).unwrap();
        let names = doc
            .root_element()
            .children()
            .filter(|n| n.is_element())
            .map(|n| n.attribute("name"))
            .collect::<Vec<_>>();
        assert_eq!(names, [Some("New"), None]);
    }

    #[test]
    fn a_new_drawing_matches_captions_by_message_identity_not_position() {
        let original = r#"<b:definitions xmlns:b="urn:b"><b:message name = 'L&apos;avis' id="b.report"/><b:message id="gone.report" name="Gone"/><b:message id="plain.report"/><b:message id="a.report" name="&quot;Été&#10;"/></b:definitions>"#;
        let generated = r#"<definitions><message id="a.report"/><message id="b.report"/><message id="new.report"/><message id="plain.report"/></definitions>"#;
        assert_eq!(
            captioned(original, generated.to_owned()),
            r#"<definitions><message id="a.report" name="&quot;Été&#10;"/><message id="b.report" name = 'L&apos;avis'/><message id="new.report"/><message id="plain.report"/></definitions>"#
        );
    }
}

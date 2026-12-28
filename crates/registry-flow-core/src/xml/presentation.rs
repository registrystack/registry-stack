// SPDX-License-Identifier: Apache-2.0
//! Presentation references are checked against the process and then discarded.
//! They cannot introduce a route, an assignment or a source of authority.
use super::{
    attr, children, content, one, reject, shape, Checked, DisplayText, Node, Process, Profile, BPMN,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn text(n: Node<'_, '_>, attrs: &[&str]) -> Checked<()> {
    shape(n, attrs, &["#text"])?;
    if n.children()
        .filter(Node::is_text)
        .any(|s| DisplayText::new(s.text().unwrap_or_default()).is_err())
    {
        return Err(reject(n));
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Metadata<'a> {
    pub(super) shapes: BTreeSet<&'a str>,
    pub(super) links: BTreeMap<&'a str, (&'a str, &'a str)>,
}

impl<'a> Metadata<'a> {
    pub(super) fn read(body: Node<'a, '_>, p: &Process, profile: Profile) -> Checked<Self> {
        let mut metadata = Self::default();
        if profile == Profile::Legacy {
            return Ok(metadata);
        }
        let mut notes = BTreeSet::new();
        for n in children(body) {
            if n.has_tag_name((BPMN, "laneSet")) {
                metadata.lanes(n, p, profile)?;
            } else if n.has_tag_name((BPMN, "textAnnotation")) {
                profile.shape(n, &["id", "textFormat"], &["text"])?;
                if children(n).any(|c| c.has_tag_name((BPMN, "text"))) {
                    text(one(n, "text")?, &[])?;
                }
                if let Some(id) = n.attribute("id") {
                    notes.insert(id);
                    metadata.shapes.insert(id);
                }
            }
        }
        for link in children(body).filter(|n| n.has_tag_name((BPMN, "association"))) {
            profile.shape(
                link,
                &["id", "sourceRef", "targetRef", "associationDirection"],
                &[],
            )?;
            let from = attr(link, "sourceRef")?;
            let to = attr(link, "targetRef")?;
            let node = |id: &str| p.steps.contains_key(id) || metadata.shapes.contains(id);
            if !(matches!(
                link.attribute("associationDirection"),
                None | Some("None" | "One" | "Both")
            ) && from != to
                && ((notes.contains(from) && node(to)) || (notes.contains(to) && node(from))))
            {
                return Err(reject(link));
            }
            if let Some(id) = link.attribute("id") {
                metadata.links.insert(id, (from, to));
            }
        }
        Ok(metadata)
    }

    fn lanes(&mut self, set: Node<'a, '_>, p: &Process, profile: Profile) -> Checked<()> {
        profile.shape(set, &["id", "name"], &["lane"])?;
        let mut members = BTreeSet::new();
        for lane in children(set).filter(|n| n.has_tag_name((BPMN, "lane"))) {
            profile.shape(lane, &["id", "name"], &["flowNodeRef", "childLaneSet"])?;
            if let Some(id) = lane.attribute("id") {
                self.shapes.insert(id);
            }
            for item in children(lane).filter(|n| n.has_tag_name((BPMN, "flowNodeRef"))) {
                shape(item, &[], &["#text"])?;
                let reference = content(item)?;
                if !p.steps.contains_key(reference) || !members.insert(reference) {
                    return Err(reject(item));
                }
            }
            if children(lane).any(|c| c.has_tag_name((BPMN, "childLaneSet"))) {
                self.lanes(one(lane, "childLaneSet")?, p, profile)?;
            }
        }
        Ok(())
    }
}

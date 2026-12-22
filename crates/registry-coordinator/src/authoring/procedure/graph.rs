// SPDX-License-Identifier: Apache-2.0
//! Resolve flows within a single process or subprocess. Incoming and outgoing
//! lists, when authored, must describe exactly those sequence flows.
use super::xml::*;
use crate::Result;
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Scope<'a, 'i> {
    pub nodes: BTreeMap<&'a str, Node<'a, 'i>>,
    pub outgoing: BTreeMap<&'a str, Vec<Node<'a, 'i>>>,
    pub incoming: BTreeMap<&'a str, Vec<Node<'a, 'i>>>,
}

impl<'a, 'i> Scope<'a, 'i> {
    pub fn read(parent: Node<'a, 'i>, inner: bool) -> Result<Self> {
        if inner {
            children(
                parent,
                &[
                    "documentation",
                    "incoming",
                    "outgoing",
                    "startEvent",
                    "endEvent",
                    "intermediateCatchEvent",
                    "sequenceFlow",
                ],
            )?;
        } else {
            children(
                parent,
                &[
                    "startEvent",
                    "endEvent",
                    "serviceTask",
                    "exclusiveGateway",
                    "subProcess",
                    "intermediateCatchEvent",
                    "sequenceFlow",
                    "boundaryEvent",
                ],
            )?;
        }
        let mut scope = Self {
            nodes: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        };
        let mut flows = Vec::new();
        for node in elements(parent) {
            match node.tag_name().name() {
                "documentation" | "incoming" | "outgoing" => continue,
                "sequenceFlow" => {
                    flows.push(node);
                    continue;
                }
                _ => {}
            }
            let id = required(node, "id")?;
            scope.nodes.insert(id, node);
            scope.incoming.insert(id, Vec::new());
            scope.outgoing.insert(id, Vec::new());
        }
        for flow in flows {
            required(flow, "id")?;
            let source = required(flow, "sourceRef")?;
            let target = required(flow, "targetRef")?;
            let Some(node) = scope.nodes.get(source) else {
                return Err(bad(flow, "Point sourceRef at a node in this scope."));
            };
            if node.has_tag_name((MODEL, "exclusiveGateway")) {
                attributes(flow, &["name", "sourceRef", "targetRef"], &["correction"])?;
                children(flow, &["conditionExpression"])?;
            } else {
                attributes(flow, &["name", "sourceRef", "targetRef"], &[])?;
                children(flow, &[])?;
            }
            scope.outgoing.get_mut(source).unwrap().push(flow);
            scope
                .incoming
                .get_mut(target)
                .ok_or_else(|| bad(flow, "Point targetRef at a node in this scope."))?
                .push(flow);
        }
        for (&id, &node) in &scope.nodes {
            let kind = node.tag_name().name();
            let incoming = &scope.incoming[id];
            let outgoing = &scope.outgoing[id];
            if matches!(kind, "startEvent" | "boundaryEvent") && !incoming.is_empty() {
                return Err(bad(
                    node,
                    "Start and boundary events cannot have incoming flows.",
                ));
            }
            match kind {
                "endEvent" if !outgoing.is_empty() => {
                    return Err(bad(node, "End events cannot have outgoing flows."))
                }
                "exclusiveGateway" if outgoing.len() < 2 => {
                    return Err(bad(
                        node,
                        "Provide at least two mutually exclusive outcome routes.",
                    ))
                }
                "endEvent" | "exclusiveGateway" => {}
                _ if outgoing.len() != 1 => {
                    return Err(bad(node, "Provide exactly one outgoing flow."))
                }
                _ => {}
            }
            if kind == "boundaryEvent" {
                let activity = required(node, "attachedToRef")?;
                if !scope
                    .nodes
                    .get(activity)
                    .is_some_and(|n| matches!(n.tag_name().name(), "serviceTask" | "subProcess"))
                {
                    return Err(bad(node,"Attach the boundary event to a service task or wait subprocess in this scope."));
                }
            }
            for (direction, flows) in [("incoming", incoming), ("outgoing", outgoing)] {
                let mut ids: BTreeSet<_> = flows.iter().filter_map(|f| f.attribute("id")).collect();
                let mut declared = false;
                for reference in elements(node).filter(|n| n.has_tag_name((MODEL, direction))) {
                    declared = true;
                    if !ids.remove(text(reference)?) {
                        return Err(bad(reference,"This flow reference is repeated, missing or points in the wrong direction."));
                    }
                }
                if declared && !ids.is_empty() {
                    return Err(bad(
                        node,
                        "Include all flows in each declared incoming or outgoing list.",
                    ));
                }
            }
        }
        Ok(scope)
    }

    /// Only used after checking the node has a single outgoing sequence flow.
    pub fn next(&self, node: Node<'a, 'i>) -> Result<&'a str> {
        let [flow] = self.outgoing[required(node, "id")?].as_slice() else {
            return Err(bad(
                node,
                "Provide a single continuation for this activity.",
            ));
        };
        required(*flow, "targetRef")
    }

    pub fn timeout_terminal(&self, node: Node<'a, 'i>) -> Result<bool> {
        if !node.has_attribute((RS, "terminal")) {
            return Ok(false);
        }
        attributes(node, &["name"], &["terminal"])?;
        children(node, &["incoming"])?;
        let incoming = &self.incoming[required(node, "id")?];
        if node.attribute((RS, "terminal")) != Some("timeout")
            || incoming.is_empty()
            || !incoming.iter().all(|flow| {
                let source = self.nodes[flow.attribute("sourceRef").unwrap()];
                source.has_tag_name((MODEL, "boundaryEvent"))
                    && source.attribute("cancelActivity") != Some("false")
                    && elements(source).any(|n| n.has_tag_name((MODEL, "timerEventDefinition")))
            })
        {
            return Err(bad(
                node,
                "Use a timeout terminal only for interrupting wait timers.",
            ));
        }
        Ok(true)
    }
}

pub(super) fn start<'a, 'i>(parent: Node<'a, 'i>) -> Result<Node<'a, 'i>> {
    let start = one(parent, "startEvent")?;
    attributes(start, &["name"], &[])?;
    children(start, &["outgoing"])?;
    Ok(start)
}

/// A completion's message ID contains a dot and local identifiers have no
/// capitals, so no completion or bound step can use this ID.
pub(super) const CANCEL: &str = "Cancel";

/// The message ID is the identity. Its name is only a caption for readers.
pub(super) fn message(node: Node<'_, '_>, declared: &BTreeSet<&str>, expected: &str) -> Result<()> {
    let event = one(node, "messageEventDefinition")?;
    attributes(event, &["messageRef"], &[])?;
    children(event, &[])?;
    if event.attribute("messageRef") != Some(expected) || !declared.contains(expected) {
        return Err(bad(
            event,
            &format!("Declare a message with the ID {expected} and point messageRef at it. The message name is only a caption."),
        ));
    }
    Ok(())
}

pub(super) fn wait(node: Node<'_, '_>, declared: &BTreeSet<&str>, expected: &str) -> Result<()> {
    let scope = Scope::read(node, true)?;
    let first = start(node)?;
    let catch = one(node, "intermediateCatchEvent")?;
    let end = one(node, "endEvent")?;
    attributes(catch, &["name"], &[])?;
    children(catch, &["incoming", "outgoing", "messageEventDefinition"])?;
    attributes(end, &["name"], &[])?;
    children(end, &["incoming"])?;
    if scope.next(first)? != required(catch, "id")? || scope.next(catch)? != required(end, "id")? {
        return Err(bad(
            node,
            "Connect the subprocess start to the message catch and the catch to its end.",
        ));
    }
    message(catch, declared, expected)
}

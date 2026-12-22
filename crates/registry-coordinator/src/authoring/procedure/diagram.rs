// SPDX-License-Identifier: Apache-2.0
//! Optional BPMN DI has no routing semantics. Check every link and refuse
//! execution elements disguised as diagram content.
use super::xml::{attributes, bad, elements, required, MODEL};
use crate::Result;
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::authoring) const DIAGRAM: &str = "http://www.omg.org/spec/BPMN/20100524/DI";
const DC: &str = "http://www.omg.org/spec/DD/20100524/DC";
const DI: &str = "http://www.omg.org/spec/DD/20100524/DI";

fn geometry(node: Node<'_, '_>, bounds: bool) -> Result<()> {
    let names: &[&str] = if bounds {
        &["x", "y", "width", "height"]
    } else {
        &["x", "y"]
    };
    attributes(node, names, &[])?;
    if elements(node).next().is_some()
        || !names.iter().all(|name| {
            node.attribute(*name)
                .and_then(|value| value.parse::<f64>().ok())
                .is_some_and(|n| {
                    n.is_finite() && (!matches!(*name, "width" | "height") || n >= 0.0)
                })
        })
    {
        return Err(bad(
            node,
            "Supply finite coordinates and nonnegative dimensions.",
        ));
    }
    Ok(())
}

pub(in crate::authoring) fn check(diagrams: &[Node<'_, '_>], process: Node<'_, '_>) -> Result<()> {
    if diagrams.is_empty() {
        return Ok(());
    }
    // Modelers may save a separate, initially empty diagram for each
    // collapsed wait. Each plane may depict only its own scope.
    let mut scopes = BTreeMap::from([(required(process, "id")?, process)]);
    for wait in elements(process).filter(|n| n.has_tag_name((MODEL, "subProcess"))) {
        scopes.insert(required(wait, "id")?, wait);
    }
    for &diagram in diagrams {
        let plane = diagram_plane(diagram)?;
        let scope = scopes
            .remove(required(plane, "bpmnElement")?)
            .ok_or_else(|| {
                bad(
                    plane,
                    "Point each plane at a distinct process or wait subprocess.",
                )
            })?;
        check_items(plane, scope)?;
    }
    Ok(())
}

fn diagram_plane<'a, 'i>(diagram: Node<'a, 'i>) -> Result<Node<'a, 'i>> {
    attributes(diagram, &["name", "documentation", "resolution"], &[])?;
    let Some(plane) = elements(diagram)
        .next()
        .filter(|n| n.has_tag_name((DIAGRAM, "BPMNPlane")) && n.next_sibling_element().is_none())
    else {
        return Err(bad(diagram, "Supply one BPMNPlane per diagram."));
    };
    attributes(plane, &["bpmnElement"], &[])?;
    Ok(plane)
}

fn check_items(plane: Node<'_, '_>, scope: Node<'_, '_>) -> Result<()> {
    let mut shapes = BTreeSet::new();
    let mut edges = BTreeSet::new();
    for node in elements(scope) {
        if node.tag_name().namespace() != Some(MODEL) {
            continue;
        }
        match node.tag_name().name() {
            "sequenceFlow" => {
                edges.insert(required(node, "id")?);
            }
            "startEvent"
            | "endEvent"
            | "intermediateCatchEvent"
            | "boundaryEvent"
            | "subProcess"
            | "exclusiveGateway"
            | "serviceTask" => {
                shapes.insert(required(node, "id")?);
            }
            _ => {}
        }
    }
    for item in elements(plane) {
        let shape = item.has_tag_name((DIAGRAM, "BPMNShape"));
        let targets = if shape {
            attributes(
                item,
                &[
                    "bpmnElement",
                    "isExpanded",
                    "isMarkerVisible",
                    "isHorizontal",
                ],
                &[],
            )?;
            &mut shapes
        } else if item.has_tag_name((DIAGRAM, "BPMNEdge")) {
            attributes(item, &["bpmnElement"], &[])?;
            &mut edges
        } else {
            return Err(bad(item, "Use BPMNShape or BPMNEdge in a BPMNPlane."));
        };
        if !targets.remove(required(item, "bpmnElement")?) {
            return Err(bad(
                item,
                "Refer once to a node or sequence flow in this plane's scope.",
            ));
        }
        let mut count = 0;
        let mut label = false;
        for child in elements(item) {
            if child.has_tag_name((DIAGRAM, "BPMNLabel")) && !label {
                label = true;
                attributes(child, &[], &[])?;
                for b in elements(child) {
                    if !b.has_tag_name((DC, "Bounds")) || b.next_sibling_element().is_some() {
                        return Err(bad(b, "A diagram label accepts only one Bounds element."));
                    }
                    geometry(b, true)?;
                }
            } else if (shape && child.has_tag_name((DC, "Bounds")))
                || (!shape && child.has_tag_name((DI, "waypoint")))
            {
                geometry(child, shape)?;
                count += 1;
            } else {
                return Err(bad(child, "Remove unsupported diagram content."));
            }
        }
        if (shape && count != 1) || (!shape && count < 2) {
            return Err(bad(
                item,
                "Supply one Bounds per shape and at least two waypoints per edge.",
            ));
        }
    }
    Ok(())
}

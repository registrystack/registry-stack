// SPDX-License-Identifier: Apache-2.0
//! Structural checks shared by the execution and diagram vocabularies.
use crate::{CoordinatorError, Result};
use registry_platform_yaml::{Diagnostic, DisplayText, LocalId, Source};
use roxmltree::{Node, TextPos};

pub(super) const MODEL: &str = "http://www.omg.org/spec/BPMN/20100524/MODEL";
pub(in crate::authoring) const RS: &str =
    "https://id.registrystack.org/formats/coordinator/procedure/v1";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

pub(super) fn finding(pos: TextPos, message: &str) -> CoordinatorError {
    let mut finding = Diagnostic::error(
        "coordinator.procedure.invalid",
        "",
        message,
        "Correct the indicated element in procedure.bpmn and rerun coordinatorctl check.",
    );
    finding.source = Some(Source {
        file: super::FILE.into(),
        line: Some(pos.row as usize),
        column: Some(pos.col as usize),
    });
    CoordinatorError::from_diagnostics(&[finding])
}

pub(super) fn bad(node: Node<'_, '_>, message: &str) -> CoordinatorError {
    finding(node.document().text_pos_at(node.range().start), message)
}

pub(super) fn required<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| bad(node, &format!("Provide a non-empty {name} attribute.")))
}

pub(super) fn local_id(node: Node<'_, '_>, id: &str) -> Result<LocalId> {
    LocalId::new(id).map_err(|_| {
        bad(
            node,
            "Use a Coordinator local identifier for each bound node and case.",
        )
    })
}

pub(super) fn display(node: Node<'_, '_>, value: &str) -> Result<String> {
    if value.trim().is_empty() || value.len() > 4096 || DisplayText::new(value).is_err() {
        return Err(bad(
            node,
            "Use non-empty single-line display text up to 4096 UTF-8 bytes.",
        ));
    }
    Ok(value.into())
}

// BPMN writers may spell out the XSD defaults. Accept only these exact
// element, attribute and value triples. Expressions still name outcomes and
// service tasks still require a local operation binding.
pub(in crate::authoring) fn schema_default(element: &str, attribute: &str, value: &str) -> bool {
    matches!(
        (element, attribute, value),
        (
            "definitions",
            "expressionLanguage",
            "http://www.w3.org/1999/XPath"
        ) | (
            "definitions",
            "typeLanguage",
            "http://www.w3.org/2001/XMLSchema"
        ) | ("process", "isClosed", "false")
            | ("process", "processType", "None")
            | ("documentation", "textFormat", "text/plain")
            | ("startEvent", "isInterrupting", "true")
            | (
                "startEvent" | "intermediateCatchEvent" | "boundaryEvent",
                "parallelMultiple",
                "false"
            )
            | (
                "serviceTask" | "subProcess",
                "startQuantity" | "completionQuantity",
                "1"
            )
            | ("serviceTask" | "subProcess", "isForCompensation", "false")
            | ("serviceTask", "implementation", "##WebService")
            | ("subProcess", "triggeredByEvent", "false")
            | ("exclusiveGateway", "gatewayDirection", "Unspecified")
    )
}

pub(super) fn attributes(node: Node<'_, '_>, names: &[&str], extensions: &[&str]) -> Result<()> {
    for attr in node.attributes() {
        match attr.namespace() {
            None if attr.name() == "id" || names.contains(&attr.name()) => {}
            None if node.tag_name().namespace() == Some(MODEL)
                && schema_default(node.tag_name().name(), attr.name(), attr.value()) => {}
            Some(RS) if extensions.contains(&attr.name()) => {}
            Some(XSI)
                if attr.name() == "type"
                    && matches!(
                        node.tag_name().name(),
                        "conditionExpression" | "timeDuration" | "timeDate"
                    ) =>
            {
                let (prefix, local) = attr
                    .value()
                    .split_once(':')
                    .map_or((None, attr.value()), |(p, v)| (Some(p), v));
                if local != "tFormalExpression" || node.lookup_namespace_uri(prefix) != Some(MODEL)
                {
                    return Err(bad(node, "Use BPMN tFormalExpression for this expression."));
                }
            }
            _ => {
                return Err(bad(
                    node,
                    "Remove the unsupported attribute from this procedure element.",
                ))
            }
        }
    }
    Ok(())
}

pub(super) fn elements<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

pub(super) fn children(node: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    for child in elements(node) {
        if child.tag_name().namespace() != Some(MODEL)
            || !allowed.contains(&child.tag_name().name())
        {
            return Err(bad(child, "Use only the BPMN elements supported at this position. Manual and draft activities cannot execute."));
        }
    }
    Ok(())
}

pub(super) fn optional<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Option<Node<'a, 'i>>> {
    let mut matching = elements(node).filter(|n| n.has_tag_name((MODEL, name)));
    let first = matching.next();
    if let Some(extra) = matching.next() {
        return Err(bad(extra, &format!("Keep at most one {name} here.")));
    }
    Ok(first)
}

pub(super) fn one<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Node<'a, 'i>> {
    optional(node, name)?.ok_or_else(|| bad(node, &format!("Add the required {name}.")))
}

/// Expressions are exact tokens. Never silently take only a prefix of a
/// split text node or evaluate a general expression language.
pub(super) fn text<'a>(node: Node<'a, '_>) -> Result<&'a str> {
    attributes(node, &[], &[])?;
    if let Some(child) = node
        .first_child()
        .filter(|c| c.is_text() && c.next_sibling().is_none())
    {
        if let Some(value) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(value);
        }
    }
    Err(bad(
        node,
        "Provide a single text value with no embedded markup.",
    ))
}

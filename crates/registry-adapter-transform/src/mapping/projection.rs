// SPDX-License-Identifier: Apache-2.0

//! Structural checks for a projection. No file or source data is needed.

use std::collections::BTreeSet;

use super::*;
use crate::{joins::JoinPlan, Cardinality};

impl AdapterMapping {
    /// The exact set of files accepted in named-dataset mode.
    #[must_use]
    pub fn dataset_names(&self) -> BTreeSet<&str> {
        self.joins
            .first()
            .map(|j| j.from.as_str())
            .into_iter()
            .chain(self.joins.iter().map(|j| j.with.as_str()))
            .collect()
    }

    /// A joined snapshot may also carry a selected parent record, for
    /// example a pupil whose ID is checked against every enrolment.
    #[must_use]
    pub fn root_fields(&self) -> BTreeSet<String> {
        let mut keys: BTreeSet<_> = self
            .dataset_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut select = |path: &str| {
            if let Some(first) = parse_selector(path).ok().and_then(|p| p.into_iter().next()) {
                keys.insert(first.name);
            }
        };
        for a in &self.assignments {
            if let Some(path) = &a.from {
                select(path);
            }
            if let Some(each) = &a.each {
                select(&each.from);
            }
        }
        visit(&self.assignments, "", &mut |a, _| {
            if let Some(test) = a.each.as_ref().and_then(|e| e.require_equal.as_ref()) {
                select(&test.root);
            }
        });
        keys
    }

    /// Collect literal table references, including nested projections.
    #[must_use]
    pub fn code_map_ids(&self) -> BTreeSet<&str> {
        let mut ids = BTreeSet::new();
        visit(&self.assignments, "", &mut |a, _| {
            if let Some(id) = &a.code_map {
                ids.insert(id.as_str());
            }
        });
        ids
    }

    /// Whether executing the generated script requires a checked plan.
    #[must_use]
    pub fn requires_binding(&self) -> bool {
        self.mapping.target == MappingTarget::Document
            || !self.joins.is_empty()
            || self
                .assignments
                .iter()
                .any(|a| a.each.is_some() || a.code_map.is_some())
    }

    #[must_use]
    pub fn experimental_capabilities(&self) -> Vec<&'static str> {
        let mut result = Vec::new();
        if self.mapping.target == MappingTarget::Document {
            result.push("document");
        }
        if !self.code_map_ids().is_empty() {
            result.push("codeMap");
        }
        if self.assignments.iter().any(|a| a.each.is_some()) {
            result.push("each");
        }
        if !self.joins.is_empty() {
            result.push("joins");
        }
        result
    }

    /// Only these reviewed paths and aliases may appear in a refusal.
    #[must_use]
    pub fn read_targets(&self) -> Vec<String> {
        // The original scalar generator throws the author's exact spelling.
        // Bound scripts use the canonical paths of their projected rows.
        if !self.requires_binding() {
            return self
                .assignments
                .iter()
                .filter(|a| a.from.is_some())
                .map(|a| a.target.clone())
                .collect();
        }
        let mut result = Vec::new();
        visit(&self.assignments, "", &mut |a, path| {
            if a.from.is_some() || a.each.is_some() {
                result.push(path);
            }
        });
        result.extend(self.joins.iter().map(|j| j.alias.clone()));
        result
    }

    pub(super) fn assignment_count(&self) -> usize {
        let mut count = 0;
        visit(&self.assignments, "", &mut |_, _| count += 1);
        count
    }
}

fn visit<'a>(
    assignments: &'a [Assignment],
    prefix: &str,
    f: &mut impl FnMut(&'a Assignment, String),
) {
    for assignment in assignments {
        let name =
            canonical_target_path(&assignment.target).unwrap_or_else(|| assignment.target.clone());
        let path = format!("{prefix}{name}");
        if let Some(each) = &assignment.each {
            visit(&each.assignments, &format!("{path}[]."), f);
        }
        f(assignment, path);
    }
}

pub(super) fn check(
    mapping: &AdapterMapping,
    schema: &Value,
    root_ok: bool,
    findings: &mut Findings,
) {
    if mapping.requires_binding() && mapping.mapping.target == MappingTarget::SourceRequest {
        findings.push(finding(
            MappingCode::AssignmentInvalid,
            "/mapping/target".into(),
            "source requests cannot use code tables, each or joins".into(),
            "Use an ordinary scalar source-request mapping.",
        ));
    }
    if let Some(first) = mapping.joins.first() {
        let mut roots = mapping.assignments.iter().filter_map(|a| a.each.as_ref());
        if JoinPlan::compile(&mapping.joins).is_err()
            || roots.next().is_none_or(|e| e.from != first.from)
            || roots.next().is_some()
        {
            findings.push(finding(
                MappingCode::AssignmentInvalid,
                "/joins".into(),
                "joins must form one bounded tree with unique aliases and one outer each over its root".into(),
                "Start at the selected array, join only earlier aliases, and supply distinct key paths.",
            ));
        }
    }
    check_assignments(
        mapping,
        &mapping.assignments,
        schema,
        root_ok,
        None,
        findings,
    );
}

pub(super) fn check_read(
    mapping: &AdapterMapping,
    a: &Assignment,
    index: usize,
    scope: Option<&str>,
    findings: &mut Findings,
) {
    if a.code_map.is_some() && (a.from.is_none() || a.convert.is_some() || a.constant.is_some()) {
        findings.push(finding(
            MappingCode::AssignmentInvalid,
            format!("/assignments/{index}/codeMap"),
            "codeMap requires a single from selector without conversion".into(),
            "Choose either an exact code table or a conversion for this field.",
        ));
    }
    if mapping.joins.is_empty() {
        return;
    }
    let Some(path) = a.from.as_deref().and_then(|s| parse_selector(s).ok()) else {
        return;
    };
    let mut scope = scope;
    for (position, segment) in path.iter().enumerate() {
        let Some(alias) = mapping.joins.iter().find(|j| j.alias == segment.name) else {
            break;
        };
        if scope != Some(alias.from.as_str())
            || alias.cardinality == Cardinality::OneToMany
            || segment.filter.is_some()
            || position + 1 == path.len()
        {
            findings.push(finding(
                MappingCode::SelectorInvalid,
                format!("/assignments/{index}/from"),
                "the selector cannot read this relationship as a scalar field".into(),
                "Read a declared to-one field in its parent row, or use each for a to-many relationship.",
            ));
            break;
        }
        scope = Some(&alias.alias);
    }
}

pub(super) fn array_items(node: &Value) -> Option<&Value> {
    let item = node.get("items")?;
    let max = node.get("maxItems")?.as_u64()?;
    let min = node.get("minItems").map_or(Some(0), Value::as_u64)?;
    (node.get("type")?.as_str()? == "array"
        && min <= max
        && !uses_unsupported_keyword(node)
        && node.get("prefixItems").is_none()
        && root_fault(item).is_none()
        && item["additionalProperties"] == false)
        .then_some(item)
}

pub(crate) fn target_node<'a>(schema: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut node = schema;
    for name in path {
        if uses_unsupported_keyword(node) || is_array_node(node) {
            return None;
        }
        node = properties_of(node)?.get(name)?;
    }
    (!uses_unsupported_keyword(node)).then_some(node)
}

/// Keep fully qualified refusal targets expressible in preview expectations.
/// Array markers count towards the character bound, not as property segments.
#[derive(Clone, Copy)]
pub(super) struct Parent<'a> {
    pub from: &'a str,
    segments: usize,
    characters: usize,
}

impl Parent<'_> {
    pub fn fits(&self, target: &[String]) -> bool {
        self.segments + target.len() <= MAXIMUM_MAPPING_PATH_SEGMENTS
            && self.characters + render_path(target).chars().count()
                <= MAXIMUM_MAPPING_PATH_CHARACTERS
    }
}

pub(super) fn check_each(
    mapping: &AdapterMapping,
    a: &Assignment,
    each: &Each,
    index: usize,
    schema: &Value,
    scope: Option<Parent<'_>>,
    findings: &mut Findings,
) -> Option<Vec<String>> {
    let pointer = format!("/assignments/{index}");
    let Ok(target) = parse_target_path(&a.target) else {
        findings.push(finding(
            MappingCode::TargetInvalid,
            format!("{pointer}/target"),
            "the array target is not a property path".into(),
            "Use a fixed dotted target path.",
        ));
        return None;
    };
    if a.from.is_some()
        || a.constant.is_some()
        || a.code_map.is_some()
        || a.convert.is_some()
        || a.when_missing != WhenMissing::Fail
        || each.assignments.is_empty()
    {
        findings.push_for(
            finding(
                MappingCode::AssignmentInvalid,
                pointer.clone(),
                "each must stand alone and project at least one field".into(),
                "Set only target and each, and declare the fields of each item.",
            ),
            &target,
        );
    }
    let valid = match scope.map(|p| p.from) {
        None => parse_target_path(&each.from).is_ok(),
        Some(parent) => mapping.joins.iter().any(|j| {
            j.from == parent && j.alias == each.from && j.cardinality == Cardinality::OneToMany
        }),
    };
    if !valid
        || each
            .unique_by
            .as_ref()
            .is_some_and(|k| parse_target_path(k).is_err())
        || each.require_equal.as_ref().is_some_and(|r| {
            parse_target_path(&r.item).is_err() || parse_target_path(&r.root).is_err()
        })
    {
        findings.push_for(
            finding(
                MappingCode::SelectorInvalid,
                format!("{pointer}/each"),
                "the list or its key is outside this row's scope".into(),
                "Use a root array or declared to-many alias and fixed key paths.",
            ),
            &target,
        );
    }
    if let Some(item) = target_node(schema, &target).and_then(array_items) {
        let mut inner = Findings::default();
        check_assignments(
            mapping,
            &each.assignments,
            item,
            true,
            Some(Parent {
                from: &each.from,
                segments: scope.map_or(0, |p| p.segments) + target.len(),
                characters: scope.map_or(0, |p| p.characters)
                    + render_path(&target).chars().count()
                    + "[].".len(),
            }),
            &mut inner,
        );
        for mut problem in inner.0 {
            if problem.diagnostic.path.starts_with("/assignments") {
                problem.diagnostic.path = format!("{pointer}/each{}", problem.diagnostic.path);
            }
            if let Some(child) = &mut problem.target {
                *child = format!("{}[].{child}", render_path(&target));
            }
            findings.0.push(problem);
        }
    } else {
        findings.push_for(
            finding(
                MappingCode::SchemaUnsupported,
                format!("{pointer}/target"),
                "each needs an array with finite maxItems and closed object items".into(),
                "Declare maxItems and items.properties with additionalProperties false, without references or composition.",
            ),
            &target,
        );
    }
    Some(target)
}

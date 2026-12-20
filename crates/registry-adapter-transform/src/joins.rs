// SPDX-License-Identifier: Apache-2.0

//! Indexed relationships between root arrays in one local input.

use serde::{Deserialize, Serialize};

use crate::{parse_target_path, Refusal};

#[cfg(any(test, feature = "runtime"))]
mod execution;
#[cfg(feature = "runtime")]
pub(crate) use execution::{Relations, Row};

/// An equijoin on a root dataset or on a preceding alias.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Join {
    /// Root dataset, or the alias of an earlier join.
    pub from: String,
    /// Another array in the same input object.
    pub with: String,
    /// Name of the matches in the left row's scope.
    #[serde(rename = "as")]
    pub alias: String,
    #[serde(rename = "type")]
    pub kind: JoinKind,
    /// Which original keys must be unique, including unmatched rows.
    pub cardinality: Cardinality,
    /// Ordered pairs of row-relative paths to nonempty strings.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
    pub on: Vec<JoinKey>,
    /// Require every original row on the named side to have a surviving match.
    #[serde(
        default,
        deserialize_with = "crate::mapping::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub require_all: Option<Coverage>,
}

/// One component of an ordered join key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JoinKey {
    pub left: String,
    pub right: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum JoinKind {
    Left,
    Inner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Cardinality {
    OneToOne,
    OneToMany,
    ManyToOne,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Coverage {
    Left,
    Right,
    Both,
}

#[cfg(test)]
mod tests;

type Paths = Vec<Vec<String>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct IndexSpec {
    dataset: String,
    paths: Paths,
}

#[cfg_attr(
    not(any(test, feature = "runtime")),
    allow(
        dead_code,
        reason = "Authoring validates the same plan that the runtime consumes."
    )
)]
#[derive(Clone, Debug)]
struct Edge {
    alias: String,
    parent: usize,
    depth: usize,
    kind: JoinKind,
    cardinality: Cardinality,
    coverage: Option<Coverage>,
    left: Paths,
    right: IndexSpec,
}

/// Node 0 is the root, node i + 1 is the right side of edge i.
/// Requiring a preceding parent gives us a topological order for both passes.
#[cfg_attr(
    not(any(test, feature = "runtime")),
    allow(
        dead_code,
        reason = "Authoring validates the same plan that the runtime consumes."
    )
)]
#[derive(Clone, Debug)]
pub(crate) struct JoinPlan {
    root: String,
    edges: Vec<Edge>,
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.len() <= crate::MAXIMUM_MAPPING_PATH_CHARACTERS && crate::mapping::is_plain_name(name)
}

fn invalid_join() -> Refusal {
    Refusal::new("mapping.invalid-join", "")
}

impl JoinPlan {
    pub(crate) fn compile(joins: &[Join]) -> Result<Self, Refusal> {
        if !(1..=8).contains(&joins.len()) {
            return Err(invalid_join());
        }
        let root = &joins[0].from;
        let mut edges: Vec<Edge> = Vec::new();
        for join in joins {
            if !valid_name(&join.from)
                || !valid_name(&join.with)
                || !(1..=16).contains(&join.on.len())
            {
                return Err(invalid_join());
            }
            if !valid_name(&join.alias)
                || join.alias == *root
                || joins.iter().any(|j| j.with == join.alias)
                || edges.iter().any(|edge| edge.alias == join.alias)
            {
                return Err(Refusal::new("mapping.alias", ""));
            }

            let parent = if join.from == *root {
                0
            } else {
                edges
                    .iter()
                    .position(|edge| edge.alias == join.from)
                    .ok_or_else(invalid_join)?
                    + 1
            };
            // A dataset may have independent aliases on separate branches.
            let mut ancestor = parent;
            let mut depth = 1;
            while ancestor != 0 {
                let edge = &edges[ancestor - 1];
                if join.with == edge.right.dataset {
                    return Err(invalid_join());
                }
                ancestor = edge.parent;
                depth += 1;
            }
            if join.with == *root {
                return Err(invalid_join());
            }
            let mut left = Vec::new();
            let mut right = Vec::new();
            for key in &join.on {
                left.push(parse_target_path(&key.left).map_err(|_| invalid_join())?);
                right.push(parse_target_path(&key.right).map_err(|_| invalid_join())?);
            }
            edges.push(Edge {
                alias: join.alias.clone(),
                parent,
                depth,
                kind: join.kind,
                cardinality: join.cardinality,
                coverage: join.require_all,
                left,
                right: IndexSpec {
                    dataset: join.with.clone(),
                    paths: right,
                },
            });
        }
        Ok(Self {
            root: root.clone(),
            edges,
        })
    }
}

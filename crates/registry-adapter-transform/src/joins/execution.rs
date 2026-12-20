// SPDX-License-Identifier: Apache-2.0

use std::collections::{hash_map::Entry, HashMap, HashSet};

use serde_json::Value;

use super::{Cardinality, Coverage, Edge, JoinKind, JoinPlan, Paths};
use crate::{Budget, Refusal};

#[derive(Default)]
struct Index<'a> {
    rows: HashMap<Vec<&'a str>, Vec<usize>>,
    #[cfg(test)]
    indexed_rows: usize,
    #[cfg(test)]
    probes: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub value: &'a Value,
    node: usize,
    position: usize,
}

struct Node<'a> {
    rows: &'a [Value],
    // For each original parent row, its matches in original right row order.
    incoming: Vec<Vec<usize>>,
    keep: Vec<bool>,
}

pub(crate) struct Relations<'a> {
    plan: &'a JoinPlan,
    nodes: Vec<Node<'a>>,
    #[cfg(test)]
    pub(super) indexes_built: usize,
    #[cfg(test)]
    pub(super) indexed_rows: usize,
    #[cfg(test)]
    pub(super) probes: usize,
}

impl<'a> Relations<'a> {
    pub(crate) fn roots(&self, filtered: bool) -> Vec<Row<'a>> {
        self.select(0, 0..self.nodes[0].rows.len(), filtered)
    }

    pub(crate) fn matches(&self, row: Row<'a>, alias: &str, filtered: bool) -> Vec<Row<'a>> {
        let Some(i) = self
            .plan
            .edges
            .iter()
            .position(|edge| edge.parent == row.node && edge.alias == alias)
        else {
            return Vec::new();
        };
        if filtered && !self.nodes[row.node].keep[row.position] {
            return Vec::new();
        }
        let indices = &self.nodes[i + 1].incoming[row.position];
        self.select(i + 1, indices.iter().copied(), filtered)
    }

    fn select(
        &self,
        node: usize,
        indices: impl Iterator<Item = usize>,
        filtered: bool,
    ) -> Vec<Row<'a>> {
        let list = &self.nodes[node];
        indices
            .filter(|&i| !filtered || list.keep[i])
            .map(|position| Row {
                value: &list.rows[position],
                node,
                position,
            })
            .collect()
    }
}

fn dataset<'a>(source: &'a Value, name: &str, alias: &str) -> Result<&'a [Value], Refusal> {
    let list = source
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(|| Refusal::new("mapping.missing", alias))?;
    if list.len() > 100 {
        return Err(Refusal::exhausted());
    }
    Ok(list)
}

fn tuple<'a>(
    row: &'a Value,
    paths: &Paths,
    alias: &str,
    budget: &mut Budget,
) -> Result<Vec<&'a str>, Refusal> {
    paths
        .iter()
        .map(|path| {
            budget.charge(path.len() as u64)?;
            let key = path
                .iter()
                .try_fold(row, |value, name| value.get(name))
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
                .ok_or_else(|| Refusal::new("mapping.invalid-key", alias))?;
            Ok(key)
        })
        .collect()
}

impl Edge {
    fn build_index<'a>(
        &self,
        rows: &'a [Value],
        budget: &mut Budget,
    ) -> Result<Index<'a>, Refusal> {
        let mut index = Index::default();
        for (i, row) in rows.iter().enumerate() {
            let key = tuple(row, &self.right.paths, &self.alias, budget)?;
            index.rows.entry(key).or_default().push(i);
            #[cfg(test)]
            {
                index.indexed_rows += 1;
            }
        }
        Ok(index)
    }

    fn probe(
        &self,
        rows: &[Value],
        index: &mut Index<'_>,
        budget: &mut Budget,
    ) -> Result<Vec<Vec<usize>>, Refusal> {
        let mut seen = HashSet::new();
        let mut pairs = Vec::with_capacity(rows.len());
        for row in rows {
            if row.get(&self.alias).is_some() {
                return Err(Refusal::new("mapping.alias", &self.alias));
            }
            let key = tuple(row, &self.left, &self.alias, budget)?;
            let matches = index.rows.get(&key);
            #[cfg(test)]
            {
                index.probes += 1;
            }
            if self.cardinality != Cardinality::ManyToOne && !seen.insert(key) {
                return Err(Refusal::new("mapping.duplicate", &self.alias));
            }
            pairs.push(matches.cloned().unwrap_or_default());
        }
        Ok(pairs)
    }
}

impl JoinPlan {
    pub(crate) fn evaluate<'a>(
        &'a self,
        source: &'a Value,
        budget: &mut Budget,
    ) -> Result<Relations<'a>, Refusal> {
        let roots = dataset(source, &self.root, &self.edges[0].alias)?;
        let mut nodes = vec![Node {
            rows: roots,
            keep: vec![true; roots.len()],
            incoming: Vec::new(),
        }];
        let mut indexes = HashMap::new();
        let mut paths = vec![vec![1; roots.len()]];
        let mut remaining = 1000;
        for edge in &self.edges {
            budget.charge(1)?;
            let right = dataset(source, &edge.right.dataset, &edge.alias)?;
            let index = match indexes.entry(&edge.right) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(edge.build_index(right, budget)?),
            };
            // The same index can serve declarations with different cardinalities.
            if edge.cardinality != Cardinality::OneToMany && index.rows.len() != right.len() {
                return Err(Refusal::new("mapping.duplicate", &edge.alias));
            }
            let parent = &nodes[edge.parent];
            let incoming = edge.probe(parent.rows, index, budget)?;
            let mut node = Node {
                rows: right,
                keep: vec![true; right.len()],
                incoming,
            };
            if !node.covered(parent, edge.coverage, false, budget)? {
                return Err(Refusal::new("mapping.relationship", &edge.alias));
            }
            paths.push(node.count_paths(&paths[edge.parent], &mut remaining, budget)?);
            nodes.push(node);
        }

        self.filter(&mut nodes, budget)?;
        Ok(Relations {
            plan: self,
            #[cfg(test)]
            indexes_built: indexes.len(),
            #[cfg(test)]
            indexed_rows: indexes.values().map(|index| index.indexed_rows).sum(),
            #[cfg(test)]
            probes: indexes.values().map(|index| index.probes).sum(),
            nodes,
        })
    }

    fn filter(&self, nodes: &mut [Node<'_>], budget: &mut Budget) -> Result<(), Refusal> {
        // Descendants first. Each inner sibling must independently retain a match.
        for (i, edge) in self.edges.iter().enumerate().rev() {
            if edge.kind == JoinKind::Inner {
                let (parents, children) = nodes.split_at_mut(i + 1);
                let parent = &mut parents[edge.parent];
                let child = &children[0];
                for (keep, links) in parent.keep.iter_mut().zip(&child.incoming) {
                    budget.charge(1 + links.len() as u64)?;
                    *keep &= links.iter().any(|&r| child.keep[r]);
                }
            }
        }

        // Propagate reachability from surviving roots. Keep the first failed
        // declaration at the greatest depth, even across separate branches.
        let mut failure: Option<&Edge> = None;
        for (i, edge) in self.edges.iter().enumerate() {
            let (parents, children) = nodes.split_at_mut(i + 1);
            if !children[0].covered(&parents[edge.parent], edge.coverage, true, budget)?
                && failure.is_none_or(|prior| edge.depth > prior.depth)
            {
                failure = Some(edge);
            }
        }
        if let Some(edge) = failure {
            return Err(Refusal::new("mapping.relationship", &edge.alias));
        }
        Ok(())
    }
}

impl Node<'_> {
    // The first pass sees every original row. The second pass also removes
    // right rows that are unreachable through the surviving ancestors.
    fn covered(
        &mut self,
        parent: &Self,
        coverage: Option<Coverage>,
        filter: bool,
        budget: &mut Budget,
    ) -> Result<bool, Refusal> {
        let mut reached = vec![false; self.rows.len()];
        let mut all_left = true;
        for (keep, links) in parent.keep.iter().zip(&self.incoming) {
            budget.charge(1 + links.len() as u64)?;
            let mut matched = false;
            for &r in links {
                if *keep && self.keep[r] {
                    reached[r] = true;
                    matched = true;
                }
            }
            all_left &= matched;
        }
        let all_right = reached.iter().all(|&r| r);
        if filter {
            self.keep = reached;
        }
        Ok(match coverage {
            None => true,
            Some(Coverage::Left) => all_left,
            Some(Coverage::Right) => all_right,
            Some(Coverage::Both) => all_left && all_right,
        })
    }

    // Count uses of shared rows without expanding any path or multiplying siblings.
    fn count_paths(
        &self,
        parent: &[usize],
        remaining: &mut usize,
        budget: &mut Budget,
    ) -> Result<Vec<usize>, Refusal> {
        let mut counts = vec![0; self.rows.len()];
        for (&uses, links) in parent.iter().zip(&self.incoming) {
            for &r in links {
                *remaining = remaining.checked_sub(uses).ok_or_else(Refusal::exhausted)?;
                budget.charge(uses as u64)?;
                counts[r] += uses;
            }
        }
        Ok(counts)
    }
}

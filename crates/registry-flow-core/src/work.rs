// SPDX-License-Identifier: Apache-2.0
//! Conservative per-run bounds. Charge the original and intermediate lists.
use crate::{
    limits::PathMerge,
    local::{Local, Transform},
    nested, problem, Checked, Field, Fields, Index, Kind, Plan, Process, Step, Type,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Work {
    pub rows: u64,
    pub predicates: u64,
    pub tables: u64,
    pub bytes: u64,
}

impl Work {
    // Limit what can be executed in a run, even offline.
    // Installations can set smaller ceilings for individual projects.
    pub const MAX: Self = Self {
        rows: 100_000,
        predicates: 1_000_000,
        tables: 100_000,
        bytes: 64 * 1_048_576,
    };

    pub fn within(self, limit: Self) -> bool {
        self.rows <= limit.rows
            && self.predicates <= limit.predicates
            && self.tables <= limit.tables
            && self.bytes <= limit.bytes
    }

    fn include(&mut self, other: &Self, path: PathMerge) -> Option<()> {
        let combine = |a: u64, b: u64| match path {
            PathMerge::Alternative => Some(a.max(b)),
            PathMerge::Parallel => a.checked_add(b),
            PathMerge::Sequence(count) => a.checked_add(b.checked_mul(count)?),
        };
        self.rows = combine(self.rows, other.rows)?;
        self.predicates = combine(self.predicates, other.predicates)?;
        self.tables = combine(self.tables, other.tables)?;
        self.bytes = combine(self.bytes, other.bytes)?;
        self.within(Self::MAX).then_some(())
    }

    pub(crate) fn charge(&mut self, step: &Step, state: &Fields, outputs: &Fields) -> Checked<()> {
        if step.kind == Kind::Decide {
            self.tables += 1;
        }
        if let Some(local) = &step.local {
            for mapping in step.inputs.values() {
                if let Some(field) = mapping.source().and_then(|k| state.get(k)) {
                    self.bytes += value_bound(field);
                    let Some(n) = field.maximum_items else {
                        continue;
                    };
                    let rows = u64::from(n.get());
                    self.rows += rows;
                    self.descendants(field, &step.id)?;
                    match local {
                        // The pinned Rhai engine enforces its own evaluation budget.
                        Local::Script(_) => {}
                        Local::Prepare(ops) => {
                            for (name, op) in ops {
                                if matches!(op.selection(), Some((_, Some(_)))) {
                                    self.predicates += rows;
                                } else if matches!(op, Transform::Flatten(_)) {
                                    self.rows +=
                                        u64::from(outputs[name].maximum_items.unwrap().get());
                                }
                            }
                        }
                        Local::Each {
                            columns,
                            calculations,
                            ..
                        } => {
                            if !step.reference.is_empty() {
                                self.tables += rows;
                            }
                            // The relationship bound applies to each parent.
                            // Charge all candidates, including filtered-out rows.
                            for op in calculations.values() {
                                if let Some((source, Some(_))) = op.selection() {
                                    let (_, name) = columns[source].split_once('.').unwrap();
                                    let children = &field.items.as_ref().unwrap()[name];
                                    self.predicates +=
                                        rows * u64::from(children.maximum_items.unwrap().get());
                                }
                            }
                        }
                    }
                }
            }
            self.bytes += object_bound(outputs);
            for f in outputs.values() {
                self.descendants(f, &step.id)?;
            }
        } else {
            for f in outputs.values().filter(|f| f.kind == Type::Collection) {
                self.bytes += value_bound(f);
                self.rows += u64::from(f.maximum_items.unwrap().get());
                self.descendants(f, &step.id)?;
            }
        }
        Ok(())
    }

    /// The enclosing collection itself was already charged at its own limit.
    fn descendants(&mut self, field: &Field, at: &str) -> Checked<()> {
        if field.is_nested() {
            let bounds = nested::recipient_shape(field, at)?;
            self.rows += bounds.items - u64::from(field.maximum_items.unwrap().get());
            self.bytes += bounds.bytes - value_bound(field);
        }
        Ok(())
    }
}

impl Plan {
    pub(crate) fn work_for(&self, p: &Process, costs: &Index<Work>) -> Checked<Work> {
        p.path_bound(
            |step, _, cost: &mut Work| {
                cost.include(&costs[&step.id], PathMerge::Sequence(1))?;
                if step.kind == Kind::Call {
                    if let Some(child) = &self.processes.get(&step.reference)?.work {
                        cost.include(child, PathMerge::Sequence(step.call_count()?))?;
                    }
                }
                Some(())
            },
            Work::include,
        )
        .map_err(|d| {
            problem(
                "work.limit",
                &d.object_id,
                "The declared route exceeds the per-run work limit.",
                "Reduce input bounds, projected bytes, predicate evaluations or table evaluations.",
            )
        })
    }
}

fn value_bound(f: &Field) -> u64 {
    match f.kind {
        Type::String => 2 + 6 * u64::from(f.maximum_length.unwrap().get()),
        Type::Reference => 1026,
        Type::Code => {
            2 + f
                .codes
                .iter()
                .map(|s| s.as_str().len() as u64)
                .max()
                .unwrap_or_default()
        }
        Type::Boolean => 5,
        Type::Integer => 22,
        Type::Decimal => 66,
        Type::Date => 12,
        // The scalar work allowance is part of the approved plan.
        Type::Instant => 1_048_576,
        Type::Collection => u64::from(f.maximum_bytes.unwrap().get()),
    }
}

pub(crate) fn object_bound(fields: &Index<Field>) -> u64 {
    object_bytes(fields, value_bound)
}

fn object_bytes(fields: &Fields, size: fn(&Field) -> u64) -> u64 {
    // Field names are closed ASCII identifiers. Reserve quotes and a
    // colon for each, and a comma between adjacent fields.
    2 + fields.len().saturating_sub(1) as u64
        + fields
            .iter()
            .map(|(key, f)| key.len() as u64 + 3 + size(f))
            .sum::<u64>()
}

fn row_value_bytes(field: &Field) -> u64 {
    match field.kind {
        Type::Instant => 2 + crate::fields::INSTANT_BYTES as u64,
        _ => value_bound(field),
    }
}

pub(crate) fn list_bound(fields: &Fields, n: u32) -> u64 {
    2 + u64::from(n.saturating_sub(1)) + u64::from(n) * object_bytes(fields, row_value_bytes)
}

/// Count the whole result, including each row's field names and punctuation.
pub(crate) fn result_bytes(
    fields: &Fields,
    count: u32,
    limit: u32,
    step: &str,
    code: &str,
) -> Checked<u32> {
    let bytes = list_bound(fields, count);
    if bytes > u64::from(limit) {
        let largest = fields
            .iter()
            .max_by_key(|(name, f)| name.len() as u64 + row_value_bytes(f))
            .map_or("", |(name, _)| name.as_str());
        return Err(problem(
            code, step,
            &format!("The result of {step} can take {bytes} bytes for {count} rows. The limit is {limit} bytes. The largest field in each row is {largest}."),
            "Return fewer fields or reduce the declared size of the rows or their number.",
        ));
    }
    Ok(bytes as u32)
}

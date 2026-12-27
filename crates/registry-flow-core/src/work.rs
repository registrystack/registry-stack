// SPDX-License-Identifier: Apache-2.0
//! Conservative bounds for single-token execution. A merge takes the larger
//! cost for each dimension. Charge the original and intermediate lists.
use crate::{
    local::{Local, Transform},
    problem, Checked, Field, Fields, Index, Kind, Step, Type,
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
    // Limit what can be executed in a single worker turn, even offline.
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

    pub(crate) fn merge(&mut self, other: Self) {
        self.rows = self.rows.max(other.rows);
        self.predicates = self.predicates.max(other.predicates);
        self.tables = self.tables.max(other.tables);
        self.bytes = self.bytes.max(other.bytes);
    }

    pub(crate) fn charge(&mut self, step: &Step, state: &Fields, outputs: &Fields) -> Checked<()> {
        if step.kind == Kind::Decide {
            self.tables += 1;
        }
        if let Some(local) = &step.local {
            for mapping in step.inputs.values() {
                if let Some(field) = mapping.source().and_then(|k| state.get(k)) {
                    self.bytes += value_bound(field);
                    if let Some(n) = field.maximum_items {
                        let rows = u64::from(n.get());
                        self.rows += rows;
                        match local {
                            Local::Prepare(ops) => {
                                let n = ops
                                    .values()
                                    .filter(|o| {
                                        matches!(
                                            o,
                                            Transform::Filter(..)
                                                | Transform::Any(..)
                                                | Transform::Count(_, Some(_))
                                        )
                                    })
                                    .count();
                                self.predicates += rows * n as u64;
                            }
                            Local::Each { .. } => {
                                if !step.reference.is_empty() {
                                    self.tables += rows;
                                }
                            }
                        }
                    }
                }
            }
            self.bytes += object_bound(outputs);
        } else {
            for f in outputs.values().filter(|f| f.kind == Type::Collection) {
                self.bytes += value_bound(f);
                self.rows += u64::from(f.maximum_items.unwrap().get());
            }
        }
        if !self.within(Self::MAX) {
            return Err(problem(
                "work.limit",
                &step.id,
                "The declared route exceeds the per-run work limit.",
                "Reduce input bounds, projected bytes, predicate evaluations or table evaluations.",
            ));
        }
        Ok(())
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
        Type::Instant => 1_048_576,
        Type::Collection => u64::from(f.maximum_bytes.unwrap().get()),
    }
}

pub(crate) fn object_bound(fields: &Index<Field>) -> u64 {
    // Field names are closed ASCII identifiers. Reserve quotes and a
    // colon for each, and a comma between adjacent fields.
    2 + fields.len().saturating_sub(1) as u64
        + fields
            .iter()
            .map(|(key, f)| key.len() as u64 + 3 + value_bound(f))
            .sum::<u64>()
}

pub(crate) fn list_bound(fields: &Fields, n: u32) -> u64 {
    2 + u64::from(n.saturating_sub(1)) + u64::from(n) * object_bound(fields)
}

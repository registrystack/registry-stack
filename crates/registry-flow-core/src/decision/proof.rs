// SPDX-License-Identifier: Apache-2.0
//! Finite partition proof. Integer predicates only change truth value at the
//! first member of an interval and the successor of its last member.
use super::*;
use registry_platform_yaml::BoundedU32;

const MAX_CELLS: usize = 16_384;
const MAX_COMPARISONS: usize = 1_000_000;

/// One column and a value for each case that its cells tell apart.
type Partition<'a> = (&'a String, Vec<Option<Value>>);

/// One input with the rows that match it.
type Match<'a> = (Index<Value>, Vec<&'a Rule>);

impl Table {
    // All uses of a table, even over distinct input domains, must agree on
    // the encoding of an entire column. Derive bounds from the row literals.
    pub(super) fn projection(&self, rules: &mut [Rule]) -> Checked<Fields> {
        let mut fields = Fields::new();
        for col in &self.outputs {
            let mut field = if col.kind == Type::Integer {
                self.integer_output(&col.name, rules)
            } else {
                Field {
                    kind: col.kind,
                    codes: UniqueList::new(col.codes.clone()).expect("checked codes"),
                    basis: Basis::Derived,
                    ..Default::default()
                }
            };
            field.publish = col.publish || self.scalar();
            fields.insert(col.name.clone(), field);
        }
        if self.policy != Policy::RuleOrder {
            return Ok(fields);
        }
        let count = rules.len() as u32;
        let bytes = crate::work::list_bound(&fields, count);
        let limit = || {
            problem(
                "decision.limit",
                "",
                "The RULE ORDER result exceeds the collection item or byte limit.",
                "Reduce the number of rules or the size of the projected fields.",
            )
        };
        let items = Field {
            kind: Type::Collection,
            items: Some(fields),
            maximum_items: Some(
                BoundedU32::new(count).map_err(|_rule_count_out_of_range| limit())?,
            ),
            maximum_bytes: Some(
                BoundedU32::new(u32::try_from(bytes).map_err(|_byte_count_overflow| limit())?)
                    .map_err(|_byte_limit_out_of_range| limit())?,
            ),
            basis: Basis::Derived,
            ..Default::default()
        };
        Ok(Index::from([
            ("items".into(), items),
            ("count".into(), integer_field(0, count.into())),
        ]))
    }

    fn integer_output(&self, key: &str, rules: &mut [Rule]) -> Field {
        let mut lo = i64::MAX;
        let mut hi = i64::MIN;
        let mut negative = 0i128;
        let mut positive = 0i128;
        for row in rules.iter() {
            let n = row.outputs[key].as_i64().expect("checked integer");
            lo = lo.min(n);
            hi = hi.max(n);
            negative += i128::from(n.min(0));
            positive += i128::from(n.max(0));
        }
        let literal = integer_field(lo, hi);
        if literal.minimum_text.is_some() {
            for row in rules.iter_mut() {
                let v = row.outputs.get_mut(key).unwrap();
                *v = Value::String(v.to_string());
            }
        }
        match self.policy {
            Policy::Count => integer_field(0, rules.len() as i64),
            // Enclose every possible subset. A larger theoretical range is
            // harmless when rows are mutually exclusive. The cell walk checks
            // every reachable intermediate sum with i64::checked_add.
            Policy::Sum => integer_field(
                negative.max(i64::MIN as i128) as i64,
                positive.min(i64::MAX as i128) as i64,
            ),
            _ => literal,
        }
    }
}

impl Decision {
    fn partition(&self, key: &str, f: &Field) -> Checked<Vec<Option<Value>>> {
        let error = || {
            self.failure(
                "decision.domain",
                "A column is incompatible with its input domain.",
                "Choose a bounded integer, boolean or declared code field.",
            )
        };
        if !self.takes(key, f.kind) || !f.well_formed() {
            return Err(error());
        }
        let known = matches!(f.kind, Type::Boolean | Type::Code | Type::Integer);
        let older = |rule: &Rule| !matches!(rule.cells[key].test, Test::Exact);
        if !known || !self.rules.iter().all(older) {
            return self.classes(key, f);
        }
        let mut values = Vec::new();
        if f.optional {
            values.push(None)
        }
        match f.kind {
            Type::Boolean => values.extend([Some(json!(false)), Some(json!(true))]),
            Type::Code => {
                for row in &self.rules {
                    if let Test::Code(c) = &row.cells[key].test {
                        if !f.codes.iter().any(|v| v.as_str() == c) {
                            return Err(error());
                        }
                    }
                }
                values.extend(f.codes.iter().map(|v| Some(json!(v))));
            }
            Type::Integer => {
                let domain = f.integer_domain().ok_or_else(error)?;
                let mut splits = BTreeSet::from([domain.first]);
                for rule in &self.rules {
                    if let Test::Interval(lo, hi) = rule.cells[key].test {
                        // A predicate may change between members. Only the
                        // first legal input after each cut is a witness.
                        splits.extend(domain.at_or_after(lo));
                        splits.extend(hi.checked_add(1).and_then(|n| domain.at_or_after(n)));
                    }
                }
                values.extend(splits.into_iter().map(|x| Some(encoded(x, f))));
            }
            _ => return Err(error()),
        }
        Ok(values)
    }

    /// One value for each class that the cells of a column tell apart.
    fn classes(&self, key: &str, f: &Field) -> Checked<Vec<Option<Value>>> {
        let refused = |error: feel::Error| {
            self.failure(
                "decision.domain",
                &format!("In column {key}: {}", error.message()),
                error.fix(),
            )
        };
        let domain = domain(f).ok_or_else(|| {
            self.failure(
                "decision.domain",
                &format!("Column {key} cannot compare a reference or a list."),
                "Choose a text, a number, a date, a yes or no, or a code field.",
            )
        })?;
        let cells: Vec<_> = self.rules.iter().map(|r| &r.cells[key].exact).collect();
        let kind = domain.kind.value_type();
        for cell in &cells {
            cell.check(
                |_| Some(kind),
                |_, code| f.codes.iter().any(|c| c.as_str() == code),
            )
            .map_err(refused)?;
        }
        // Older columns let a cell for any value take the missing one too.
        // The types that came later need a row that says it.
        let tested = cells.iter().any(|cell| !cell.values().is_empty());
        if f.optional
            && tested
            && matches!(f.kind, Type::String | Type::Decimal | Type::Date)
            && !self.names_missing(&cells).map_err(refused)?
        {
            return Err(self.failure(
                "decision.missing",
                &format!(
                    "The value of column {key} can be missing, and no row says what happens then."
                ),
                "Add a row with null in this column.",
            ));
        }
        let classes = feel::cell_classes(&cells, &domain)
            .map_err(refused)?
            .map_err(|_too_large| {
                self.failure(
                    "decision.limit",
                    &format!("Column {key} needs more than one million comparisons."),
                    "Use fewer rows or shorter lists in this column, or split the table.",
                )
            })?;
        Ok(classes
            .into_iter()
            .map(|value| value.map(|value| written(&value, f)))
            .collect())
    }

    fn names_missing(&self, cells: &[&feel::Condition]) -> Result<bool, feel::Error> {
        let mut budget = feel::Budget::default();
        for cell in cells {
            let answer = cell.answer(&BTreeMap::new(), &mut budget)?;
            if !cell.values().is_empty() && answer == feel::Answer::Yes {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn prove(&self, fields: &Fields) -> Checked<Field> {
        self.require_scalar()?;
        Ok(self
            .prove_outputs(fields)?
            .remove(&self.output)
            .expect("one code field"))
    }

    /// Check every cell of this invocation's finite input domain and return
    /// just the typed output fields, with no rule identity or authority.
    pub fn prove_outputs(&self, inputs: &Fields) -> Checked<Fields> {
        self.proof(inputs, None)
    }

    /// Authoring only. The witnesses come from the same finite proof and
    /// contain no runtime observations. Tests and labels stay in file order.
    pub fn review(&self, inputs: &Fields) -> Checked<Value> {
        let mut witnesses = Vec::new();
        let fields = self.proof(inputs, Some(&mut witnesses))?;
        Ok(
            json!({"id":self.id,"file":self.file,"label":self.label,"table":self.table,
            "rules":self.rules,"outputs":fields,"witnesses":witnesses}),
        )
    }

    fn proof(&self, fields: &Fields, mut witnesses: Option<&mut Vec<Value>>) -> Checked<Fields> {
        if self.inputs.keys().ne(fields.keys()) {
            return Err(self.failure(
                "decision.domain",
                "A table input is missing or unexpected.",
                "Map exactly one compatible field to every input column.",
            ));
        }
        let mut combinations = 1usize;
        let mut partitions = Vec::new();
        // Keep the original scalar UNIQUE proof budget. Richer results also
        // charge for every candidate tuple column or aggregate operand.
        let width = fields.len()
            + if self.table.scalar() {
                0
            } else {
                self.table.outputs.len()
            };
        for (k, f) in fields {
            let domain = self.partition(k, f)?;
            combinations = combinations.saturating_mul(domain.len());
            partitions.push((k, domain));
        }
        let lists: usize = self
            .rules
            .iter()
            .flat_map(|rule| rule.cells.values())
            .filter(|cell| matches!(cell.test, Test::Exact))
            .map(|cell| cell.exact.steps())
            .sum();
        let comparisons = combinations.saturating_mul(self.rules.len() * width + lists);
        let cells: Box<dyn Iterator<Item = Checked<Match<'_>>> + '_> =
            if combinations > MAX_CELLS || comparisons > MAX_COMPARISONS {
                Box::new(self.joined_cells(&partitions)?.into_iter().map(Ok))
            } else {
                Box::new((0..combinations).map(|mut index| {
                    let mut values = Index::new();
                    for (key, domain) in &partitions {
                        if let Some(value) = &domain[index % domain.len()] {
                            values.insert((*key).clone(), value.clone());
                        }
                        index /= domain.len();
                    }
                    let matching = self.matches(&values)?;
                    Ok((values, matching))
                }))
            };
        let first = self.table.policy == Policy::First;
        let mut winners = BTreeSet::new();
        let mut covered = Index::new();
        let mut seen = BTreeSet::new();
        for cell in cells {
            let (values, matching) = cell?;
            let ids = || matching.iter().map(|r| r.id.as_str()).collect::<Vec<_>>();
            let witness = || {
                let mut example = json!({"inputs":values,"rules":ids()});
                if first && !matching.is_empty() {
                    example["winner"] = json!(matching[0].id);
                }
                example
            };
            if let Err(mut d) = self.check_matches(&matching) {
                d.counterexample = Some(Box::new(witness()));
                return Err(d);
            }
            if first {
                winners.insert(matching[0].id.as_str());
                for row in &matching[1..] {
                    if !covered.contains_key(&row.id) {
                        covered.insert(row.id.clone(), witness());
                    }
                }
            }
            if let Some(list) = witnesses.as_deref_mut() {
                // One witness per distinct ordered set, including empty.
                if seen.insert(ids()) {
                    list.push(witness());
                }
            }
        }
        if first {
            if let Some(r) = self.rules.iter().find(|r| !winners.contains(r.id.as_str())) {
                let mut d = problem(
                    "decision.hidden",
                    &r.id,
                    "This FIRST rule never wins in the declared input domain.",
                    "Remove it, narrow earlier tests or reorder the rules to give this row a reachable input.",
                ).at(&self.file);
                d.counterexample = covered.remove(&r.id).map(Box::new);
                return Err(d);
            }
        }
        let mut result = self.projection.clone();
        // Proposed presence, absence and row selection influence the whole
        // tuple, including list cardinality and aggregate results.
        if fields.values().any(|f| f.basis == Basis::Proposed) {
            for (name, f) in &mut result {
                f.basis = Basis::Proposed;
                // Only the author can let a result go out that rests on a
                // value nobody confirmed. The default is for the others.
                f.publish = self
                    .table
                    .outputs
                    .iter()
                    .any(|c| c.publish && c.name == *name);
                if let Some(items) = &mut f.items {
                    for item in items.values_mut() {
                        item.basis = Basis::Proposed;
                    }
                }
            }
        }
        Ok(result)
    }

    fn too_large(&self, partitions: &[Partition<'_>]) -> crate::Diagnostic {
        let mut columns: Vec<_> = partitions.iter().map(|(k, d)| (d.len(), *k)).collect();
        columns.sort_by_key(|(cases, _)| std::cmp::Reverse(*cases));
        let columns: Vec<_> = columns
            .iter()
            .map(|(cases, name)| format!("{name} ({cases})"))
            .collect();
        self.failure(
            "decision.limit",
            &format!(
                "The proof exceeds 16,384 cells or one million comparisons. The columns tell apart this many cases: {}.",
                columns.join(", ")
            ),
            "Reduce the number of rules, columns or interval boundaries, first in the column with the most cases.",
        )
    }

    /// Every set of rows that can match together, with one input for it.
    /// This is the proof for a table with too many cells to visit. It takes
    /// one column after the other and keeps the rows that still match. Cases
    /// that leave the same rows go on as one, so nothing is left out.
    fn joined_cells(&self, partitions: &[Partition<'_>]) -> Checked<Vec<Match<'_>>> {
        let mut work = 0;
        let every_row = (0..self.rules.len()).collect::<Vec<_>>();
        let mut open = BTreeMap::from([(every_row, Index::new())]);
        for (key, cases) in partitions {
            let mut next = BTreeMap::new();
            for case in cases {
                let mut budget = feel::Budget::default();
                let takes = self
                    .rules
                    .iter()
                    .map(|rule| {
                        rule.cells[*key].matches(self.inputs[*key], case.as_ref(), &mut budget)
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_a_value_of_a_wrong_type| self.wrong_input())?;
                for (rows, input) in &open {
                    work += rows.len() + 1;
                    if work > MAX_COMPARISONS {
                        return Err(self.too_large(partitions));
                    }
                    let left = rows
                        .iter()
                        .copied()
                        .filter(|row| takes[*row])
                        .collect::<Vec<_>>();
                    next.entry(left).or_insert_with(|| {
                        let mut input = input.clone();
                        input.extend(case.clone().map(|value| ((*key).clone(), value)));
                        input
                    });
                }
            }
            open = next;
        }
        Ok(open
            .into_iter()
            .map(|(rows, input)| (input, rows.iter().map(|row| &self.rules[*row]).collect()))
            .collect())
    }
}

/// The class example as the field writes it.
fn written(value: &feel::Value, field: &Field) -> Value {
    match value {
        feel::Value::Text(text) => json!(text),
        feel::Value::YesNo(yes) => json!(yes),
        feel::Value::Date(date) => json!(date.to_string()),
        feel::Value::DateTime(instant) => json!(instant.to_string()),
        feel::Value::Number(number) => {
            let text = number.canonical_string();
            let Some(scale) = field.scale else {
                return integer(&text).map_or(json!(text), |n| encoded(n, field));
            };
            let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
            let scale = scale.get() as usize;
            if scale == 0 {
                json!(text)
            } else {
                json!(format!("{whole}.{fraction:0<scale$}"))
            }
        }
    }
}

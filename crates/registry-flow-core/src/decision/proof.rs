// SPDX-License-Identifier: Apache-2.0
//! Finite partition proof. Integer predicates only change truth value at the
//! first member of an interval and the successor of its last member.
use super::*;
use registry_platform_yaml::BoundedU32;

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
        if self.inputs.get(key) != Some(&f.kind) || !f.well_formed() {
            return Err(error());
        }
        let mut values = Vec::new();
        if f.optional {
            values.push(None)
        }
        match f.kind {
            Type::Boolean => values.extend([Some(json!(false)), Some(json!(true))]),
            Type::Code => {
                for row in &self.rules {
                    if let Test::Code(c) = &row.predicates[key] {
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
                    if let Test::Interval(lo, hi) = rule.predicates[key] {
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
            if combinations > 16_384 || combinations * self.rules.len() * width > 1_000_000 {
                return Err(self.failure(
                    "decision.limit",
                    "The proof exceeds 16,384 cells or one million comparisons.",
                    "Reduce the number of rules, columns or interval boundaries.",
                ));
            }
            partitions.push((k, domain));
        }
        let first = self.table.policy == Policy::First;
        let mut winners = BTreeSet::new();
        let mut covered = Index::new();
        let mut seen = BTreeSet::new();
        for i in 0..combinations {
            let mut index = i;
            let mut values = Index::new();
            for (key, domain) in &partitions {
                if let Some(value) = &domain[index % domain.len()] {
                    values.insert((*key).clone(), value.clone());
                }
                index /= domain.len();
            }
            let matching: Vec<_> = self.matches(&values).collect();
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
}

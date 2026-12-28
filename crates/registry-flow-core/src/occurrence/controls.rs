// SPDX-License-Identifier: Apache-2.0
//! Bounded children and branch arrivals are part of the same checkpoint as
//! the call, its private inputs and its pending owner requests.
use super::*;
use crate::{local::Paths, nested::KeyPath, Control, Mapping};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Returned {
    pub output: Value,
    pub proofs: Index<Vec<String>>,
    pub causes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub paths: Paths,
}

/// A checked row still uses its actual scalar key, including for a nested
/// list received by a child. A flatten hides the key columns and instead
/// addresses each occurrence by the full ordered relationship and key path.
fn item_key(step: &Step, scope: &[Frame], row: &Value, path: Option<&KeyPath>) -> Checked<String> {
    let error = || invalid(&step.id);
    if let Some(id) = step.item_identity() {
        let key = row.get(id).and_then(Value::as_str).ok_or_else(error)?;
        if let Some(path) = path {
            let (leaf, parents) = path.split_last().ok_or_else(error)?;
            let enclosing = scope.iter().rev().filter_map(|frame| match frame {
                Frame::Item { key, .. } => Some(key),
                _ => None,
            });
            if leaf.1 != key
                || !parents
                    .iter()
                    .rev()
                    .map(|(_, key)| key)
                    .eq(enclosing.take(parents.len()))
            {
                return Err(error());
            }
        }
        return Ok(key.to_owned());
    }
    let path = path.filter(|p| p.len() >= 2).ok_or_else(error)?;
    if path
        .iter()
        .enumerate()
        .any(|(i, (edge, key))| (i == 0) != edge.is_empty() || key.is_empty())
    {
        return Err(error());
    }
    digest(json!(["flow.item/2", path]))
}

/// Forward only the explicitly mapped collection, including its descendants.
pub(super) fn copy_paths(paths: &Paths, from: &str, into: &mut Paths, to: &str) {
    if !paths.contains_key(from) {
        return;
    }
    for (name, keys) in paths {
        if let Some(suffix) = name
            .strip_prefix(from)
            .filter(|s| s.is_empty() || s.starts_with('.'))
        {
            into.insert(format!("{to}{suffix}"), keys.clone());
        }
    }
}

fn nested_input(
    entered: &mut Scope,
    prefix: &KeyPath,
    member: &str,
    field: &str,
    shape: &crate::Field,
) -> Checked<()> {
    let at = format!("start.{field}");
    let Some(input) = crate::nested::project(shape, entered.values.get(&at), shape, &at)? else {
        return Ok(());
    };
    let mut attach = |name, mut paths: Vec<KeyPath>| {
        for path in &mut paths {
            // The child receives the same relationship even if its port is renamed.
            path[0].0 = member.into();
            path.splice(0..0, prefix.iter().cloned());
        }
        entered.paths.insert(name, paths);
    };
    for (name, paths) in input.descendants {
        attach(format!("{at}.{name}"), paths);
    }
    attach(at, input.paths);
    Ok(())
}

impl Execution {
    pub(super) fn fork(
        &mut self,
        p: &Process,
        scope: &mut Scope,
        step: &Step,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        self.complete(p, scope, None, json!({}), None, trace)?;
        // A fork freezes the common inputs. An arm cannot see another arm's
        // new fields, holders or control predicates.
        for edge in &step.outgoing {
            let mut arm = scope.clone();
            arm.path.push(Frame::Branch {
                site: step.id.clone(),
                edge: edge.clone(),
            });
            arm.at = p.routes[edge].target.clone();
            trace.push(format!(
                "{} starts {}.",
                scope.occurrence(&self.run).example_path(),
                arm.occurrence(&self.run).example_path()
            ));
            self.scopes.push(arm);
        }
        scope.at = step.reference.clone();
        scope.waiting = Some(Waiting::Branches(step.outgoing.iter().cloned().collect()));
        Ok(())
    }

    pub(super) fn arrive(&mut self, scope: &mut Scope, join: &Step) -> Checked<bool> {
        let Some((Frame::Branch { site, edge }, path)) = scope.path.split_last() else {
            return Ok(false);
        };
        // A completed inner join can itself be in an outer branch.
        if site != &join.reference {
            return Ok(false);
        }
        let error = || invalid(&join.id);
        let parent = self
            .scopes
            .iter_mut()
            .find(|p| p.path == path && p.process == scope.process && p.at == join.id)
            .ok_or_else(error)?;
        let Some(Waiting::Branches(open)) = &mut parent.waiting else {
            return Err(error());
        };
        if !open.remove(edge) {
            return Err(error());
        }
        // Common values are immutable. Checked names are unique in the
        // process. Refuse a disagreement instead of choosing a last writer.
        fn collect<T: PartialEq>(into: &mut Index<T>, from: Index<T>) -> bool {
            for (name, value) in from {
                if let Some(old) = into.get(&name) {
                    if old != &value {
                        return false;
                    }
                } else {
                    into.insert(name, value);
                }
            }
            true
        }
        if !collect(&mut parent.values, std::mem::take(&mut scope.values))
            || !collect(&mut parent.paths, std::mem::take(&mut scope.paths))
            || !collect(
                &mut parent.script_refs,
                std::mem::take(&mut scope.script_refs),
            )
            || !collect(&mut parent.origins, std::mem::take(&mut scope.origins))
            || !collect(&mut parent.private, std::mem::take(&mut scope.private))
        {
            return Err(error());
        }
        parent.control.append(&mut scope.control);
        if open.is_empty() {
            parent.waiting = None
        }
        Ok(true)
    }

    pub(super) fn enter_call(
        &mut self,
        plan: &Plan,
        p: &Process,
        scope: &mut Scope,
        step: &Step,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let child = &plan.processes[&step.reference];
        let error = || invalid(&step.id);
        let mut frames = scope.path.clone();
        let mut mapped = Index::new();
        let mut preceding = None;
        let mut membership = None;
        let mut item_path = None;
        let values = match &step.control {
            None => {
                scope.waiting = Some(Waiting::Child);
                &scope.values
            }
            Some(Control::Repeat { maximum, .. }) => {
                let pass = match scope.waiting.take() {
                    None => 1,
                    Some(Waiting::Pass {
                        pass,
                        due: Some(due),
                        prior,
                    }) if due <= self.logical_time => {
                        preceding = prior;
                        pass
                    }
                    _ => return Err(error()),
                };
                if pass > *maximum {
                    return Err(error());
                }
                frames.push(Frame::Pass {
                    site: step.id.clone(),
                    pass,
                });
                scope.waiting = Some(Waiting::Pass {
                    pass,
                    due: None,
                    prior: None,
                });
                &scope.values
            }
            Some(Control::Items {
                source,
                item,
                output,
                concurrency,
                maximum_bytes,
                ..
            }) => {
                let rows = scope.values.get(source).ok_or_else(error)?;
                if let Some(max) = maximum_bytes {
                    if canonicalize_json(rows)
                        .map_err(|_may_quote_item_inputs| error())?
                        .len()
                        > *max as usize
                    {
                        return Err(error());
                    }
                }
                let rows = rows.as_array().ok_or_else(error)?;
                let roots = scope.paths.get(source);
                if roots.map_or(step.item_identity().is_none(), |p| p.len() != rows.len()) {
                    return Err(error());
                }
                let key_at =
                    |i, row: &Value| item_key(step, &scope.path, row, roots.and_then(|r| r.get(i)));
                if scope.waiting.is_none() {
                    let maximum = step.local_outputs[output]
                        .maximum_items
                        .ok_or_else(error)?
                        .get();
                    if rows.len() > maximum as usize {
                        return Err(error());
                    }
                    let keys = rows
                        .iter()
                        .enumerate()
                        .map(|(i, row)| key_at(i, row))
                        .collect::<Checked<Vec<_>>>()?;
                    if keys.iter().collect::<BTreeSet<_>>().len() != rows.len() {
                        return Err(error());
                    }
                    if rows.is_empty() {
                        if roots.is_some() {
                            scope
                                .paths
                                .insert(format!("{}.{output}", step.id), Vec::new());
                        }
                        let result = json!({(output):[],"count":0});
                        let causes = scope.causes(step);
                        scope.assign(&result, &causes);
                        return self.complete(
                            p,
                            scope,
                            step.outgoing.first().cloned(),
                            result,
                            None,
                            trace,
                        );
                    }
                    scope.waiting = Some(Waiting::Items {
                        keys,
                        next: 0,
                        slots: *concurrency,
                        results: Index::new(),
                    });
                }
                let Some(Waiting::Items { keys, next, .. }) = &mut scope.waiting else {
                    return Err(error());
                };
                let row = rows.get(*next).ok_or_else(error)?;
                let key = key_at(*next, row)?;
                if keys.len() != rows.len() || keys.get(*next) != Some(&key) {
                    return Err(error());
                }
                item_path = Some(roots.map_or_else(
                    || vec![(String::new(), key.clone())],
                    |paths| paths[*next].clone(),
                ));
                frames.push(Frame::Item {
                    site: step.id.clone(),
                    key,
                });
                let row = row.as_object().ok_or_else(error)?;
                *next += 1;
                // Project just the requested fields from the frozen source.
                for mapping in step.inputs.values() {
                    if let Mapping::From(src) = mapping {
                        let (prefix, field) = src.split_once('.').ok_or_else(error)?;
                        if let Some(value) = if prefix == item {
                            row.get(field)
                        } else {
                            scope.values.get(src)
                        } {
                            mapped.insert(src.clone(), value.clone());
                        }
                    }
                }
                membership = Some((source, item));
                &mapped
            }
        };
        let args = json!(project(step, values, Some(&child.input))?);
        frames.push(Frame::Call {
            site: step.id.clone(),
            target: child.id.clone(),
            digest: plan.composition.as_ref().unwrap().definitions[&child.id].clone(),
        });
        let mut entered = Scope::new(child, frames, &args)?;
        trace.push(format!(
            "{} calls {}.",
            scope.occurrence(&self.run).example_path(),
            child.id
        ));
        entered.control = scope.control.clone();
        if let Some((source, _)) = membership {
            entered
                .control
                .extend(scope.origins.get(source).into_iter().flatten().cloned());
        }
        if let Some(prior) = preceding {
            entered.private.insert(
                "@previous".into(),
                Index::from([(String::new(), vec![prior])]),
            );
        }
        for (field, mapping) in &step.inputs {
            if let Some(origin) = plan.composition.as_ref().unwrap().start_inputs[&child.id]
                .get(field)
                .filter(|o| o.operation.is_some())
            {
                let input = mapping.source().ok_or_else(error)?;
                let (alias, member) = input.split_once('.').ok_or_else(error)?;
                let row = membership.filter(|(_, item)| alias == *item);
                let path = row.map_or(input, |(source, _)| source);
                let (producer, original) = p
                    .direct_source(path)
                    .and_then(|s| s.split_once('.'))
                    .ok_or_else(error)?;
                let port = if row.is_some() { member } else { original };
                let name = if producer == "start" { port } else { "" };
                let keys = scope
                    .private
                    .get(producer)
                    .and_then(|proofs| proofs.get(name))
                    .ok_or_else(error)?;
                if port != origin.field || keys.len() != 1 {
                    return Err(error());
                }
                entered
                    .private
                    .entry("start".into())
                    .or_default()
                    .insert(field.clone(), keys.clone());
            }
            if let Some(src) = mapping.source() {
                let (prefix, member) = src.split_once('.').ok_or_else(error)?;
                let row = membership.filter(|(_, item)| prefix == *item);
                let key = row.map_or(src, |(list, _)| list);
                let shape = &child.input[field];
                if shape.kind == crate::Type::Collection {
                    if row.is_some() {
                        if shape.identity.is_some() {
                            nested_input(
                                &mut entered,
                                item_path.as_ref().ok_or_else(error)?,
                                member,
                                field,
                                shape,
                            )?;
                        }
                    } else {
                        copy_paths(
                            &scope.paths,
                            src,
                            &mut entered.paths,
                            &format!("start.{field}"),
                        );
                    }
                }
                if let Some(keys) = scope.origins.get(key) {
                    entered
                        .origins
                        .insert(format!("start.{field}"), keys.clone());
                }
            }
        }
        self.scopes.push(entered);
        Ok(())
    }

    pub(super) fn finish_control(
        &mut self,
        parent: &mut Scope,
        call: &Step,
        frame: Option<&Frame>,
        returned: Returned,
        trace: &mut Vec<String>,
    ) -> Checked<Option<Returned>> {
        let error = || invalid(&call.id);
        match (&call.control, &mut parent.waiting, frame) {
            (None, Some(Waiting::Child), None) => Ok(Some(returned)),
            (
                Some(Control::Items { source, output, .. }),
                Some(Waiting::Items {
                    keys,
                    next,
                    results,
                    ..
                }),
                Some(Frame::Item { key, .. }),
            ) => {
                let i = keys
                    .get(..*next)
                    .and_then(|started| started.iter().position(|k| k == key))
                    .ok_or_else(error)?;
                let rows = parent
                    .values
                    .get(source)
                    .and_then(Value::as_array)
                    .ok_or_else(error)?;
                let roots = parent.paths.get(source);
                if keys.len() != rows.len()
                    || roots.is_some_and(|p| p.len() != rows.len())
                    || item_key(call, &parent.path, &rows[i], roots.and_then(|r| r.get(i)))? != *key
                    || results.insert(key.clone(), returned).is_some()
                {
                    return Err(error());
                }
                if results.len() < keys.len() {
                    return Ok(None);
                }
                let mut ordered = Vec::with_capacity(keys.len());
                let mut causes = BTreeSet::new();
                let mut proofs: Index<Vec<String>> = Index::new();
                let mut paths = Paths::new();
                for id in keys.iter() {
                    let result = results.remove(id).ok_or_else(error)?;
                    ordered.push(result.output);
                    causes.extend(result.causes);
                    for (field, child) in result.paths {
                        paths
                            .entry(format!("{output}.{field}"))
                            .or_default()
                            .extend(child);
                    }
                    for (role, refs) in result.proofs {
                        proofs.entry(role).or_default().extend(refs);
                    }
                }
                if let Some(roots) = roots {
                    paths.insert(output.clone(), roots.clone());
                } else if !paths.is_empty() {
                    paths.insert(
                        output.clone(),
                        keys.iter()
                            .map(|id| vec![(String::new(), id.clone())])
                            .collect(),
                    );
                }
                let values = json!({"count":ordered.len(),(output):ordered});
                let ceiling = call.local_outputs[output]
                    .maximum_bytes
                    .ok_or_else(error)?
                    .get();
                if canonicalize_json(&values[output])
                    .map_err(|_may_quote_item_outputs| error())?
                    .len()
                    > ceiling as usize
                {
                    return Err(error());
                }
                Ok(Some(Returned {
                    output: values,
                    causes,
                    proofs,
                    paths,
                }))
            }
            (
                Some(Control::Repeat {
                    while_outcome,
                    delay_days,
                    maximum,
                    exhausted,
                }),
                Some(Waiting::Pass { pass, due, prior }),
                Some(Frame::Pass { pass: finished, .. }),
            ) if pass == finished && due.is_none() => {
                let mut result = returned;
                if result.output["outcome"] == *while_outcome {
                    if *pass < *maximum {
                        *pass += 1;
                        self.steps += 1;
                        let delay = i64::from(*delay_days)
                            .checked_mul(86400000)
                            .ok_or_else(error)?;
                        *due = Some(self.logical_time.checked_add(delay).ok_or_else(error)?);
                        let mut refs = result.proofs.values().flatten();
                        *prior = refs.next().cloned();
                        if refs.next().is_some() {
                            return Err(error());
                        }
                        trace.push(format!(
                            "{} waits {delay_days} days before pass {pass}.",
                            call.id
                        ));
                        return Ok(None);
                    }
                    result.output = json!({"outcome":exhausted});
                    result.proofs.clear();
                    result.paths.clear();
                }
                result.output["passes"] = json!(*pass);
                Ok(Some(result))
            }
            _ => Err(error()),
        }
    }
}

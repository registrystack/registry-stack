// SPDX-License-Identifier: Apache-2.0
//! Resolve a caller from the admitted native declarations only. No package
//! loading, module discovery, planner, permission check or runtime is involved.

use super::{analyze, Analysis, Context, Kind};
use crate::contract::{
    parse_module_yaml, parse_project_yaml, ActionPlanSource, ActionSource, FieldGenerationSource,
    FieldSource, FieldTypeSource, FunctionCapabilitySource, FunctionSource, ModuleAssetSource,
    ModuleLockSource, Operation, RegistryModule, ACTION_PLAN_ABI_V1,
};
use std::collections::{BTreeMap, BTreeSet};

/// A declaration address in registry.yaml or the named module's module.yaml.
#[derive(Debug)]
pub struct Declaration {
    pub kind: Kind,
    pub key: String,
    pub container: String,
    pub module: Option<String>,
    pub pointer: String,
}

#[derive(Debug)]
pub struct Binding {
    pub action: String,
    pub plan: String,
    pub entrypoint: String,
    pub script: String,
    pub plan_module: Option<String>,
    pub declarations: Vec<Declaration>,
    timezone: Option<String>,
    evidence: bool,
    inputs: BTreeMap<String, FieldTypeSource>,
}

impl Binding {
    pub fn analyze(&self, source: &str) -> Analysis {
        let keys = |kind| {
            self.declarations
                .iter()
                .filter(|d| d.kind == kind)
                .map(|d| d.key.as_str())
                .collect::<Vec<_>>()
        };
        analyze(
            source,
            &Context {
                entrypoint: &self.entrypoint,
                effects: &keys(Kind::Effect),
                refusals: &keys(Kind::Refusal),
                timezone: self.timezone.as_deref(),
                evidence: self.evidence,
            },
        )
    }

    pub fn shares_input(&self, other: &Self, key: &str) -> bool {
        self.entrypoint == other.entrypoint
            && self
                .inputs
                .get(key)
                .is_some_and(|ty| other.inputs.get(key) == Some(ty))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingError {
    Unavailable,
    Ambiguous,
    Limit,
}

/// The module map contains admitted texts keyed by the module directory ID.
/// A missing dependency can hide a second declaration or caller. In that
/// case decline to pick even a seemingly unique target in the root.
pub fn bindings(
    root: &str,
    modules: &BTreeMap<String, String>,
) -> Result<Vec<Binding>, BindingError> {
    bindings_with_assets(root, modules, |_, _| None)
}

/// Check the same module closure as the compiler. Only a locked digest
/// needs the declared script and derived SQL bytes, supplied by the admitted inventory.
pub fn module_matches(
    module: &RegistryModule,
    lock: &ModuleLockSource,
    asset: impl Fn(&str, &str) -> Option<Vec<u8>>,
) -> bool {
    if module.id != lock.id || module.version != lock.version {
        return false;
    }
    let Some(digest) = &lock.digest else {
        return true;
    };
    module_assets(module, asset).is_some_and(|assets| {
        *digest == crate::compiler::module_digest_with_assets(module, &assets)
    })
}

/// Resolve only declared sources supplied by the host. A name-only asset
/// cannot prove a locked module or participate in a compiled comparison.
pub fn module_assets(
    module: &RegistryModule,
    asset: impl Fn(&str, &str) -> Option<Vec<u8>>,
) -> Option<Vec<ModuleAssetSource>> {
    let mut seen = BTreeSet::new();
    let mut assets = vec![];
    let derived = module
        .entities
        .iter()
        .flat_map(|entity| &entity.derived)
        .chain(
            module
                .extend_entities
                .iter()
                .flat_map(|extension| &extension.derived),
        );
    for field in derived {
        let path = &field.sql;
        if !crate::compiler::valid_relative_sql_path(path) || !seen.insert(path) {
            return None;
        }
        let bytes = asset(&module.id, path)?;
        if bytes.is_empty() || bytes.len() > crate::derived_sql::MAX_DERIVED_SQL_BYTES {
            return None;
        }
        assets.push(ModuleAssetSource {
            module: Some(module.id.clone()),
            path: path.clone(),
            bytes,
        });
    }
    for function in &module.functions {
        if !seen.insert(&function.source) {
            continue;
        }
        if !crate::plan::valid_function_path(&function.source) {
            return None;
        }
        assets.push(ModuleAssetSource {
            module: Some(module.id.clone()),
            path: function.source.clone(),
            bytes: asset(&module.id, &function.source)?,
        });
    }
    Some(assets)
}

/// Resolve callers with the exact bytes of any digest-pinned module plans.
pub fn bindings_with_assets(
    root: &str,
    modules: &BTreeMap<String, String>,
    asset: impl Fn(&str, &str) -> Option<Vec<u8>>,
) -> Result<Vec<Binding>, BindingError> {
    use BindingError::*;
    let root = parse_project_yaml(root.as_bytes()).map_err(|_may_quote_project| Unavailable)?;
    let mut declared = Vec::new();
    for lock in &root.modules {
        let text = modules.get(&lock.id).ok_or(Unavailable)?;
        let module = parse_module_yaml(text.as_bytes()).map_err(|_may_quote_module| Unavailable)?;
        if !module_matches(&module, lock, &asset) {
            return Err(Unavailable);
        }
        declared.push(module);
    }
    let mut records = BTreeSet::new();
    let mut fields = BTreeMap::new();
    let mut plans = BTreeMap::new();
    let mut actions = BTreeMap::new();
    let documents = std::iter::once((None, &root.entities, &root.functions, &root.actions)).chain(
        declared
            .iter()
            .map(|m| (Some(m.id.as_str()), &m.entities, &m.functions, &m.actions)),
    );
    for (module, entities, functions, callers) in documents {
        for record in entities {
            if !records.insert(record.id.as_str()) {
                return Err(Ambiguous);
            }
            collect_fields(
                &mut fields,
                module,
                "recordTypes",
                &record.id,
                &record.fields,
            )?;
        }
        for function in functions {
            if plans
                .insert(function.id.as_str(), (module, function))
                .is_some()
            {
                return Err(Ambiguous);
            }
        }
        for action in callers {
            if actions
                .insert(action.id.as_str(), (module, action))
                .is_some()
            {
                return Err(Ambiguous);
            }
        }
    }
    for module in &declared {
        for record in &module.extend_entities {
            if !records.contains(record.entity.as_str()) {
                return Err(Unavailable);
            }
            collect_fields(
                &mut fields,
                Some(&module.id),
                "extendRecordTypes",
                &record.entity,
                &record.fields,
            )?;
        }
    }
    // A sequence's scope is fixed when its identifier is allocated. An
    // extension can introduce the sequence on a record in another module.
    let mut immutable = BTreeSet::new();
    for ((record, _), (_, _, field)) in &fields {
        if let Some(FieldGenerationSource::Sequence { scope, .. }) = &field.generate {
            immutable.extend(scope.iter().map(|name| (*record, name.as_str())));
        }
    }
    let mut result = Vec::new();
    for (module, action) in actions.into_values() {
        let ActionPlanSource::Function { function, .. } = &action.plan else {
            continue;
        };
        let (plan_module, plan) = *plans.get(function.as_str()).ok_or(Unavailable)?;
        if result.len() >= 256 {
            return Err(Limit);
        }
        result.push(binding(
            module,
            action,
            plan_module,
            plan,
            root.project.timezone.as_deref(),
            &fields,
            &immutable,
        )?);
    }
    Ok(result)
}

type Fields<'a> = BTreeMap<(&'a str, &'a str), (Option<&'a str>, String, &'a FieldSource)>;

fn collect_fields<'a>(
    out: &mut Fields<'a>,
    module: Option<&'a str>,
    collection: &str,
    record: &'a str,
    fields: &'a [FieldSource],
) -> Result<(), BindingError> {
    for (index, field) in fields.iter().enumerate() {
        let pointer = format!("/{collection}/{record}/fields/{index}/id");
        if out
            .insert((record, field.id.as_str()), (module, pointer, field))
            .is_some()
        {
            return Err(BindingError::Ambiguous);
        }
    }
    Ok(())
}

fn binding(
    module: Option<&str>,
    action: &ActionSource,
    plan_module: Option<&str>,
    plan: &FunctionSource,
    timezone: Option<&str>,
    fields: &Fields<'_>,
    immutable: &BTreeSet<(&str, &str)>,
) -> Result<Binding, BindingError> {
    use BindingError::*;
    let ActionPlanSource::Function {
        inputs,
        writes,
        refusals,
        ..
    } = &action.plan
    else {
        return Err(Unavailable);
    };
    if plan.abi != ACTION_PLAN_ABI_V1
        || !crate::plan::valid_function_path(&plan.source)
        || plan.entrypoint.is_empty()
        || plan.entrypoint.len() > 64
        || !plan
            .entrypoint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !action.evidence.is_empty()
            && (action.is_proposal()
                || !plan
                    .capabilities
                    .contains(&FunctionCapabilitySource::Evidence))
    {
        return Err(Unavailable);
    }
    if writes.is_empty() {
        return Err(Unavailable);
    }
    if inputs.len() > super::super::MAXIMUM_MAP_ENTRIES
        || refusals.len() > super::super::MAXIMUM_MAP_ENTRIES
        || writes.len() > usize::from(crate::plan::MAX_PLAN_TARGETS)
        || writes.iter().map(|slot| slot.fields.len()).sum::<usize>()
            > usize::from(crate::plan::MAX_PLAN_FIELD_MUTATIONS)
    {
        return Err(Limit);
    }
    let mut bound = BTreeMap::new();
    let mut declarations = Vec::new();
    let mut names = BTreeSet::new();
    let local = |kind, key: &str, path: &str| Declaration {
        kind,
        key: key.to_owned(),
        module: module.map(str::to_owned),
        container: action.id.clone(),
        pointer: format!("/actions/{}/{path}", action.id),
    };
    for (index, input) in action.inputs.iter().enumerate() {
        if !names.insert(&input.id) {
            return Err(Ambiguous);
        }
        let path = format!("inputs/{index}/id");
        // refusal.field names an Action input. Only the narrower plan.inputs
        // list is passed to the entry point's inputs map.
        declarations.push(local(Kind::RefusalField, &input.id, &path));
        if inputs.contains(&input.id) {
            bound.insert(input.id.clone(), input.field_type.clone());
            declarations.push(local(Kind::Input, &input.id, &path));
        }
    }
    if bound.len() != inputs.len() {
        return Err(Unavailable);
    }
    names.clear();
    for (index, slot) in writes.iter().enumerate() {
        if !names.insert(&slot.id) {
            return Err(Ambiguous);
        }
        declarations.push(local(
            Kind::Effect,
            &slot.id,
            &format!("plan/writes/{index}/id"),
        ));
        let record = match (
            slot.operation,
            slot.target.entity.as_deref(),
            slot.target.from_field.as_deref(),
        ) {
            (Operation::Create, Some(id), None) => id,
            (Operation::Patch, None, Some(input)) => match bound.get(input) {
                Some(FieldTypeSource::Reference { target, .. })
                    if action.inputs.iter().any(|i| i.id == input && i.required) =>
                {
                    target.as_str()
                }
                _ => return Err(Unavailable),
            },
            _ => return Err(Unavailable),
        };
        let mut written = BTreeSet::new();
        for key in &slot.fields {
            if !written.insert(key) {
                return Err(Ambiguous);
            }
            let (owner, pointer, field) = fields.get(&(record, key.as_str())).ok_or(Unavailable)?;
            if field.generate.is_some()
                || (slot.operation == Operation::Patch
                    && immutable.contains(&(record, key.as_str())))
                || (action.is_proposal() && field.encrypted)
            {
                return Err(Unavailable);
            }
            let declaration = |kind| Declaration {
                kind,
                key: key.clone(),
                container: record.to_owned(),
                module: owner.map(str::to_owned),
                pointer: pointer.clone(),
            };
            declarations.push(declaration(Kind::Field(slot.id.clone())));
            if slot.operation == Operation::Patch && !field.required {
                declarations.push(declaration(Kind::Clear(slot.id.clone())));
            }
        }
    }
    names.clear();
    for (index, refusal) in refusals.iter().enumerate() {
        if !names.insert(&refusal.code) {
            return Err(Ambiguous);
        }
        if refusal.code.is_empty()
            || refusal.code.len() > 64
            || !refusal
                .code
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(Unavailable);
        }
        declarations.push(local(
            Kind::Refusal,
            &refusal.code,
            &format!("plan/refusals/{index}/code"),
        ));
    }
    Ok(Binding {
        action: action.id.clone(),
        plan: plan.id.clone(),
        entrypoint: plan.entrypoint.clone(),
        script: plan_module.map_or_else(
            || plan.source.clone(),
            |id| format!("modules/{id}/{}", plan.source),
        ),
        plan_module: plan_module.map(str::to_owned),
        declarations,
        timezone: timezone.map(str::to_owned),
        evidence: !action.evidence.is_empty(),
        inputs: bound,
    })
}

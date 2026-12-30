// SPDX-License-Identifier: Apache-2.0
//! The files a project or module declares beside its own YAML.
//!
//! Every reader of an authored project takes this list: the checker, the
//! package builder and the authoring tools. The compiler refuses a declaration
//! whose file was not supplied, and a module digest covers the declared files,
//! so a reader with a list of its own would refuse or misread a valid project.

use crate::contract::{
    EntityExtensionSource, EntitySource, HookSource, ModuleAssetSource, RegistryModule,
    RegistryProject,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeclaredAssetKind {
    DerivedSql,
    /// The Rhai source of an Action Plan or a hook.
    Script,
    EvidenceContract,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredAsset<'a> {
    pub kind: DeclaredAssetKind,
    /// Relative to the directory of the declaring YAML.
    pub path: &'a str,
    /// The member that names the file, for a diagnostic.
    pub declared_at: String,
}

impl DeclaredAsset<'_> {
    /// Whether the compiler can take these bytes from this path.
    fn admits(&self, bytes: &[u8]) -> bool {
        let (path, maximum) = match self.kind {
            DeclaredAssetKind::DerivedSql => (
                crate::compiler::valid_relative_sql_path(self.path),
                crate::derived_sql::MAX_DERIVED_SQL_BYTES,
            ),
            DeclaredAssetKind::Script => (
                crate::plan::valid_function_path(self.path),
                crate::plan::MAX_PLAN_SOURCE_BYTES,
            ),
            DeclaredAssetKind::EvidenceContract => (
                crate::action_evidence_contracts::valid_contract_path(self.path),
                crate::action_evidence_contracts::MAX_EVIDENCE_CONTRACT_BYTES,
            ),
        };
        path && !bytes.is_empty() && bytes.len() <= maximum
    }
}

/// The files `registry.yaml` declares, one entry for each declaration. Two
/// declarations can name one script. Derived SQL is absent, because only a
/// module can supply it.
pub fn project_assets(project: &RegistryProject) -> Vec<DeclaredAsset<'_>> {
    let mut assets = Vec::new();
    collect_scripts(
        "",
        &project.actions,
        &project.functions,
        &project.entities,
        &[],
        &mut assets,
    );
    assets.extend(
        project
            .evidence_providers
            .iter()
            .map(|provider| DeclaredAsset {
                kind: DeclaredAssetKind::EvidenceContract,
                path: &provider.contracts,
                declared_at: format!("evidenceProviders[{}].contracts", provider.id),
            }),
    );
    assets
}

/// The files `module.yaml` declares, one entry for each declaration.
pub fn module_assets(module: &RegistryModule) -> Vec<DeclaredAsset<'_>> {
    let prefix = format!("modules[{}].", module.id);
    let own = module
        .entities
        .iter()
        .map(|entity| ("recordTypes", &entity.id, &entity.derived));
    let extended = module
        .extend_entities
        .iter()
        .map(|extension| ("extendRecordTypes", &extension.entity, &extension.derived));
    let mut assets = Vec::new();
    for (section, record_type, derived) in own.chain(extended) {
        assets.extend(derived.iter().map(|derived| DeclaredAsset {
            kind: DeclaredAssetKind::DerivedSql,
            path: &derived.sql,
            declared_at: format!(
                "{prefix}{section}[{record_type}].derived[{}].sql",
                derived.id
            ),
        }));
    }
    collect_scripts(
        &prefix,
        &module.actions,
        &module.functions,
        &module.entities,
        &module.extend_entities,
        &mut assets,
    );
    assets
}

fn collect_scripts<'a>(
    prefix: &str,
    actions: &'a [crate::contract::ActionSource],
    functions: &'a [crate::contract::FunctionSource],
    entities: &'a [EntitySource],
    extensions: &'a [EntityExtensionSource],
    assets: &mut Vec<DeclaredAsset<'a>>,
) {
    let script = |path, declared_at| DeclaredAsset {
        kind: DeclaredAssetKind::Script,
        path,
        declared_at,
    };
    for (action, hook) in crate::proposal_hooks::source_hooks(actions) {
        if let Some(path) = crate::proposal_hooks::handler_source_path(&hook.handler) {
            assets.push(script(
                path,
                format!(
                    "{prefix}actions[{action}].execution.proposal.hooks[{}].handler.script",
                    hook.id
                ),
            ));
        }
    }
    assets.extend(functions.iter().map(|function| {
        script(
            &function.source,
            format!("{prefix}actionPlans[{}].source", function.id),
        )
    }));
    let own = entities
        .iter()
        .map(|entity| ("recordTypes", &entity.id, &entity.hooks));
    let extended = extensions
        .iter()
        .map(|extension| ("extendRecordTypes", &extension.entity, &extension.hooks));
    for (section, record_type, hooks) in own.chain(extended) {
        for hook in hooks {
            if let Some(path) = hook_script(hook) {
                assets.push(script(
                    path,
                    format!(
                        "{prefix}{section}[{record_type}].hooks[{}].handler.script",
                        hook.id
                    ),
                ));
            }
        }
    }
}

/// The script owned by a local hook. URL handlers own no program.
fn hook_script(hook: &HookSource) -> Option<&str> {
    crate::proposal_hooks::handler_source_path(hook.handler.as_ref()?)
}

/// Read each declared file once from the bytes a host supplied. One missing or
/// refused file leaves nothing: a partial set can neither prove a module digest
/// nor take part in a comparison. Two derived fields cannot share one SQL file.
pub fn read_declared_assets(
    module: Option<&str>,
    declared: &[DeclaredAsset<'_>],
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<Vec<ModuleAssetSource>> {
    let mut seen = BTreeSet::new();
    let mut assets = Vec::new();
    for asset in declared {
        if !seen.insert(asset.path) {
            if asset.kind == DeclaredAssetKind::DerivedSql {
                return None;
            }
            continue;
        }
        let bytes = read(asset.path).filter(|bytes| asset.admits(bytes))?;
        assets.push(ModuleAssetSource {
            module: module.map(str::to_owned),
            path: asset.path.to_owned(),
            bytes,
        });
    }
    Some(assets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{parse_module_yaml, parse_project_yaml, ModuleLockSource};
    use crate::rhai_planner::authoring::module_matches;
    use DeclaredAssetKind::{DerivedSql, EvidenceContract, Script};

    const MODULE: &str = "apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: offices
version: 0.1.0
recordTypes:
  office:
    primaryDataset: directory
    route: offices
    mutationMode: mutable
    fields:
      - {id: name, type: string, maximumLength: 80, classification: internal}
    derived:
      - id: size
        sql: sql/size.sql
        key: id
        fields: [{id: staff, type: int64, classification: internal}]
    hooks:
      - id: office-opened
        phase: after
        trigger: created
        projection: [name]
        handler: {type: rhai, script: hooks/opened.rhai, abi: registry.hook-handler/v1}
extendRecordTypes:
  entry:
    hooks:
      - id: entry-added
        phase: after
        trigger: created
        projection: [code]
        handler: {type: rhai, script: hooks/added.rhai, abi: registry.hook-handler/v1}
actionPlans:
  open:
    runtime: rhai
    source: plans/open.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
    capabilities: []
    limits: {maximumOperations: 10000, maximumOutputBytes: 8192}
";

    fn names(assets: &[DeclaredAsset<'_>]) -> Vec<(DeclaredAssetKind, String, String)> {
        assets
            .iter()
            .map(|a| (a.kind, a.path.to_owned(), a.declared_at.clone()))
            .collect()
    }

    fn named(kind: DeclaredAssetKind, path: &str, at: &str) -> (DeclaredAssetKind, String, String) {
        (kind, path.to_owned(), at.to_owned())
    }

    #[test]
    fn a_project_lists_hook_scripts_plans_and_evidence_contracts() {
        let source =
            include_str!("../../../products/breg/fixtures/authoring-display/registry.yaml");
        let source = source
            .replace(
                "              type: url\n              destinationId: proposal-events",
                "              type: rhai\n              script: hooks/submitted.rhai\n              abi: registry.hook-handler/v1",
            )
            .replace(
                "          type: url\n          destinationId: entry-events",
                "          type: rhai\n          script: hooks/created.rhai\n          abi: registry.hook-handler/v1",
            );
        let project = parse_project_yaml(source.as_bytes()).unwrap();
        assert_eq!(
            names(&project_assets(&project)),
            [
                named(
                    Script,
                    "hooks/submitted.rhai",
                    "actions[register-entry].execution.proposal.hooks[proposal-submitted].handler.script",
                ),
                named(
                    Script,
                    "hooks/created.rhai",
                    "recordTypes[entry].hooks[entry-created].handler.script",
                ),
            ]
        );

        let evidence = parse_project_yaml(include_bytes!(
            "../../../products/breg/acceptance/farmer-landholding-evidence/registry.yaml"
        ))
        .unwrap();
        let assets = names(&project_assets(&evidence));
        assert!(assets.contains(&named(
            EvidenceContract,
            "evidence/farmer-contracts.json",
            "evidenceProviders[farmer-registry].contracts",
        )));
        assert_eq!(
            assets.iter().filter(|(kind, ..)| *kind == Script).count(),
            2
        );
    }

    #[test]
    fn a_module_lists_derived_sql_plans_and_every_hook_script() {
        let module = parse_module_yaml(MODULE.as_bytes()).unwrap();
        assert_eq!(
            names(&module_assets(&module)),
            [
                named(
                    DerivedSql,
                    "sql/size.sql",
                    "modules[offices].recordTypes[office].derived[size].sql",
                ),
                named(
                    Script,
                    "plans/open.rhai",
                    "modules[offices].actionPlans[open].source",
                ),
                named(
                    Script,
                    "hooks/opened.rhai",
                    "modules[offices].recordTypes[office].hooks[office-opened].handler.script",
                ),
                named(
                    Script,
                    "hooks/added.rhai",
                    "modules[offices].extendRecordTypes[entry].hooks[entry-added].handler.script",
                ),
            ]
        );
    }

    #[test]
    fn a_locked_digest_matches_only_with_every_declared_file() {
        let module = parse_module_yaml(MODULE.as_bytes()).unwrap();
        let read = |path: &str| Some(path.as_bytes().to_vec());
        let assets = read_declared_assets(Some(&module.id), &module_assets(&module), read).unwrap();
        assert_eq!(assets.len(), 4);
        let lock = ModuleLockSource {
            id: module.id.clone(),
            version: module.version.clone(),
            digest: Some(crate::compiler::module_digest_with_assets(&module, &assets)),
        };
        assert!(module_matches(&module, &lock, |_, path| read(path)));
        for asset in &assets {
            assert!(
                !module_matches(&module, &lock, |_, path| read(path)
                    .filter(|_| path != asset.path)),
                "{}",
                asset.path
            );
        }
    }
}

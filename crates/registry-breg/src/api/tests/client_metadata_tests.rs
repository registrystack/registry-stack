// SPDX-License-Identifier: Apache-2.0
//! The maintained client reads the registry contract that every example,
//! fixture and acceptance project of the product serves. A feature gets this
//! check by being used in one of those projects.

use super::*;
use crate::compiler::compile_project_with_assets;
use crate::contract::{parse_module_yaml, ModuleAssetSource, RegistryModule};
use registry_breg_client::BRegMetadata;
use std::fs;
use std::path::{Path, PathBuf};

/// Every file below `directory`, without following symbolic links.
fn files_below(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files.extend(files_below(&entry.path()));
        } else if kind.is_file() {
            files.push(entry.path());
        }
    }
    files.sort();
    files
}

/// The SQL, Rhai and Evidence contract files of `directory` that `source`
/// names.
fn assets(directory: &Path, module: Option<&str>, source: &str) -> Vec<ModuleAssetSource> {
    files_below(directory)
        .into_iter()
        .filter_map(|file| {
            let path = file.strip_prefix(directory).unwrap().to_str()?.to_owned();
            let kind = file.extension()?.to_str()?;
            (["sql", "rhai", "json"].contains(&kind) && source.contains(&path)).then(|| {
                ModuleAssetSource {
                    module: module.map(str::to_owned),
                    bytes: fs::read(&file).unwrap(),
                    path,
                }
            })
        })
        .collect()
}

fn compile(project_file: &Path) -> CompiledRegistry {
    let directory = project_file.parent().unwrap();
    let source = fs::read_to_string(project_file).unwrap();
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let mut sources = assets(directory, None, &source);
    let mut modules: Vec<RegistryModule> = Vec::new();
    if directory.join("modules").is_dir() {
        for file in files_below(&directory.join("modules")) {
            if file.ends_with("module.yaml") {
                let source = fs::read_to_string(&file).unwrap();
                let module = parse_module_yaml(source.as_bytes()).unwrap();
                sources.extend(assets(file.parent().unwrap(), Some(&module.id), &source));
                modules.push(module);
            }
        }
    }
    compile_project_with_assets(&project, &modules, &sources, CompileProfile::Authoring)
        .unwrap_or_else(|failure| panic!("{}: {failure:?}", project_file.display()))
}

/// Visits every object of `value`.
fn visit(value: &Value, found: &mut impl FnMut(&serde_json::Map<String, Value>)) {
    match value {
        Value::Object(members) => {
            found(members);
            members.values().for_each(|member| visit(member, found));
        }
        Value::Array(items) => items.iter().for_each(|item| visit(item, found)),
        _ => {}
    }
}

/// A caller for each access profile of `registry` that needs no task grant,
/// holding what the profile asks for.
fn callers(registry: &CompiledRegistry) -> BTreeMap<String, VerifiedRequestClaims> {
    let compiled = serde_json::to_value(registry).unwrap();
    let mut direct = BTreeMap::new();
    visit(&compiled, &mut |object| {
        if let (Some(claim), Some(_)) = (object.get("claim"), object.get("operator")) {
            let value = VerifiedClaimValue::direct_string("example").unwrap();
            direct.insert(claim.as_str().unwrap().to_owned(), value);
        }
    });
    let mut callers = BTreeMap::new();
    visit(&compiled, &mut |object| {
        let text = |name: &str| object.get(name).and_then(Value::as_str);
        let list = |name: &str| object.get(name).and_then(Value::as_array).cloned();
        let first = |name: &str| Some(list(name)?.first()?.as_str()?.to_owned());
        let id = text("profileId").or(text("id"));
        let (Some(id), Some(principal)) = (id, text("principalClaim")) else {
            return;
        };
        if object.contains_key("taskGrant") {
            return;
        }
        let kind = text("actorKind").map(|kind| match kind {
            "human" => registry_platform_oidc::ActorKind::Human,
            "agent" => registry_platform_oidc::ActorKind::Agent,
            _ => registry_platform_oidc::ActorKind::Service,
        });
        let scopes = list("requiredScopes").unwrap_or_default();
        let caller = VerifiedRequestClaims::authenticated(
            principal,
            "example-caller",
            scopes
                .iter()
                .map(|scope| scope.as_str().unwrap().to_owned())
                .collect(),
            first("requiredPurposes"),
            direct.clone(),
        )
        .unwrap()
        .with_contextual_authority(
            kind,
            first("requesterClients"),
            (text("actorKind") == Some("agent")).then(|| "example-agent".to_owned()),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        callers.insert(id.to_owned(), caller);
    });
    callers
}

#[tokio::test]
async fn the_client_reads_the_contract_of_every_example_project() {
    let product = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg");
    let projects = ["examples", "fixtures", "acceptance"]
        .iter()
        .flat_map(|directory| files_below(&product.join(directory)))
        .filter(|file| file.ends_with("registry.yaml"));
    let mut findings = Vec::new();
    for file in projects {
        let registry = Arc::new(compile(&file));
        let service = Arc::new(service_for(registry.clone(), true));
        let mut read = 0;
        for (profile, caller) in callers(&registry) {
            let mut request = axum::http::Request::builder()
                .uri(format!("/v1/registry?accessProfile={profile}"))
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(caller);
            let app = super::super::super::router(service.clone());
            let response = app.oneshot(request).await.unwrap();
            if response.status() == StatusCode::NOT_FOUND {
                continue;
            }
            assert_eq!(response.status(), StatusCode::OK, "{}", file.display());
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            read += 1;
            if let Err(error) = BRegMetadata::from_slice(&body) {
                findings.push(format!("  {} as {profile}: {error}", file.display()));
            }
        }
        if read == 0 {
            findings.push(format!("  {}: no profile reads it", file.display()));
        }
    }
    assert!(
        findings.is_empty(),
        "registry-breg-client does not read what the engine serves:\n{}",
        findings.join("\n")
    );
}

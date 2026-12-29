// SPDX-License-Identifier: Apache-2.0
//! One-shot native authoring reads. Only the host supplies the selection and checker.
mod grants;
mod inventory;

use crate::yaml::YamlPointerResolver;
use inventory::{Input, Inventory};
use registry_platform_config::service_compiler::declaration_digest as digest;
use registry_platform_config::service_compiler::{access_report::compile_declaration, ProductKind};
use registry_platform_yaml::LocalId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::{self, Read},
    path::PathBuf,
};

const API: &str = "id.registrystack.org/formats/platform/native-authoring/v1alpha1";
const BUILD: &str = env!("CARGO_PKG_VERSION");
const CHECKERS: [&str; 2] = ["0.62.0", BUILD];
const MAX_REQUEST: u64 = 12 * 1024 * 1024;
struct Error(&'static str);
type Result<T> = std::result::Result<T, Error>;

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request {
    Capabilities {
        api_version: String,
    },
    FunctionAccess {
        api_version: String,
        function_id: LocalId,
        expected_revision: Option<String>,
        basis: Option<String>,
        files: Option<Vec<inventory::File>>,
    },
}

pub fn run(args: impl Iterator<Item = OsString>) -> (Value, i32) {
    let mut bytes = Vec::new();
    let result = io::stdin()
        .lock()
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error("invalid-request"))
        .and_then(|_| query(args.collect(), &bytes));
    match result {
        Ok(reply) => (reply, 0),
        Err(Error(code)) => (
            json!({"apiVersion":API,"build":BUILD,"coverage":"unavailable","error":{"code":code}}),
            1,
        ),
    }
}

fn query(args: Vec<OsString>, bytes: &[u8]) -> Result<Value> {
    if bytes.len() as u64 > MAX_REQUEST {
        return Err(Error("input-limit"));
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| Error("invalid-request"))?;
    let version = match &request {
        Request::Capabilities { api_version } | Request::FunctionAccess { api_version, .. } => {
            api_version
        }
    };
    if version != API {
        return Err(Error("unsupported-version"));
    }
    let Request::FunctionAccess {
        function_id,
        expected_revision,
        basis,
        files,
        ..
    } = request
    else {
        if !args.is_empty() {
            return Err(Error("invalid-selection"));
        }
        return Ok(
            json!({"apiVersion":API,"build":BUILD,"operations":["capabilities","functionAccess"],
            "inputModes":["disk","capture"],"formats":["RStackService","BRegProject"],
            "scope":"public-service-breg-list","checkerConfigured":checker().is_some(),
            "checkerVersions":CHECKERS, "languageRoles":["service-yaml","register-yaml","function-entry"]}),
        );
    };
    let (inventory, service, basis) = match args.as_slice() {
        [mode, root, flag, path]
            if mode == "--workspace-root"
                && flag == "--service"
                && files.is_none()
                && basis.is_none() =>
        {
            (Inventory::disk(PathBuf::from(root))?, path, "saved")
        }
        [mode, flag, path] if mode == "--capture" && flag == "--service" => {
            let view = basis
                .as_deref()
                .filter(|b| matches!(*b, "saved" | "editing" | "review"))
                .ok_or(Error("invalid-basis"))?;
            (
                Inventory::capture(files.ok_or(Error("missing-inventory"))?)?,
                path,
                view,
            )
        }
        _ => return Err(Error("invalid-selection")),
    };
    let service = service.to_str().ok_or(Error("invalid-service"))?;
    inventory::service_file(service)?;
    inspect(
        &inventory,
        service,
        &function_id,
        basis,
        expected_revision.as_deref(),
    )
}

fn checker() -> Option<PathBuf> {
    std::env::var_os("RSTACK_BREGCTL_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())
}

fn handler_state(input: &Input) -> &'static str {
    match input {
        Input::Missing => "missing",
        Input::Unavailable => "unavailable",
        Input::Bytes(bytes) => {
            let Ok(source) = std::str::from_utf8(bytes) else {
                return "unavailable";
            };
            let text = source.trim();
            if text.is_empty() {
                return "empty";
            }
            let body = text.strip_suffix(';').unwrap_or(text).trim_end();
            if body
                .strip_prefix("export")
                .map(str::trim)
                .and_then(|s| s.strip_prefix('{'))
                .and_then(|s| s.strip_suffix('}'))
                .is_some_and(|s| s.trim().is_empty())
            {
                "empty"
            } else {
                "unexamined"
            }
        }
    }
}

fn inspect(
    inventory: &Inventory,
    service: &str,
    selected: &LocalId,
    basis: &str,
    expected: Option<&str>,
) -> Result<Value> {
    let source = inventory.read(service);
    let bytes = source.bytes().ok_or(Error("service-unavailable"))?;
    let declaration = compile_declaration(service, bytes).map_err(|_| Error("service-invalid"))?;
    let function = declaration
        .functions
        .iter()
        .find(|f| &f.id == selected)
        .ok_or(Error("function-unavailable"))?;
    let authority = function
        .as_service
        .as_ref()
        .ok_or(Error("unsupported-binding"))?;
    let [reference] = authority.products.as_slice() else {
        return Err(Error("unsupported-binding"));
    };
    if !function.callers.public
        || reference.kind != ProductKind::Breg
        || !function.as_caller.is_empty()
    {
        return Err(Error("unsupported-binding"));
    }
    let product = declaration
        .products
        .iter()
        .find(|p| p.product == "breg" && Some(&p.id) == reference.project.as_ref())
        .ok_or(Error("unknown-product"))?;
    let service_id = declaration
        .service_id
        .as_ref()
        .ok_or(Error("unknown-service"))?;
    let profiles = declaration
        .roles
        .get(authority.role.as_str())
        .and_then(|r| r.access_profiles.get("breg"))
        .ok_or(Error("unknown-role"))?;
    if profiles.is_empty() || profiles.len() > 32 {
        return Err(Error("unsupported-binding"));
    }
    let entry = inventory::resolve(service, &function.entry)?;
    let register = inventory::resolve(service, &product.project.join("registry.yaml"))?;
    let handler = inventory.read(&entry);
    let registry = inventory.read(&register);
    let inputs = [
        (service, &source),
        (entry.as_str(), &handler),
        (register.as_str(), &registry),
    ];
    let fingerprints = inputs.map(|(path, input)| (path, input.fingerprint()));
    let revision = format!(
        "sha256:{}",
        digest(
            &serde_json::to_vec(&(API, service, selected, fingerprints))
                .map_err(|_| Error("invalid-input"))?
        )
    );
    if expected.is_some_and(|r| r != revision) {
        return Err(Error("stale-input"));
    }
    let state = handler_state(&handler);
    let mut gaps = Vec::new();
    match state {
        "missing" => gaps.push("handler-missing"),
        "unavailable" => gaps.push("handler-unavailable"),
        "unexamined" => gaps.push("handler-unexamined"),
        _ => {}
    }
    let owner = grants::inspect(
        grants::Selection {
            function,
            profiles,
            service_id,
            document: &declaration.document,
            path: &register,
        },
        &registry,
        inventory,
    );
    let (grants, provider, project, locations) = match owner {
        Ok(result) => (
            result.grants,
            result.provider,
            result.project,
            result.locations,
        ),
        Err(Error(code)) => {
            gaps.push(code);
            (Value::Null, Value::Null, Value::Null, Value::Null)
        }
    };
    let syntax = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| YamlPointerResolver::parse(s.to_owned()));
    let role_range = syntax
        .as_ref()
        .and_then(|s| s.range_at_pointer(&format!("/functions/{selected}/asService/role")));
    if role_range.is_none() {
        gaps.push("role-source-unavailable");
    }
    let mut handler_info = json!({"state":state});
    if let Some(content) = handler.bytes().filter(|_| state != "unavailable") {
        handler_info["path"] = json!(entry);
        handler_info["sha256"] = json!(digest(content));
    }
    if inputs
        .iter()
        .any(|(path, input)| inventory.read(path) != **input)
    {
        return Err(Error("stale-input"));
    }
    Ok(json!({
        "apiVersion":API,"build":BUILD,"basis":basis,"revision":revision,
        "service":service,"serviceId":service_id,"functionId":selected,
        "caller":"public","role":authority.role,"product":product.id,"profiles":profiles,
        "project":project,"grants":grants,"handler":handler_info,
        "provider":provider,"locations":{"role":role_range,"register":locations},
        "coverage":if gaps.is_empty() {"complete"}else{"partial"},"gaps":gaps,
        "scope":"public-service-breg-list","runtime":"not-evaluated"
    }))
}

// SPDX-License-Identifier: Apache-2.0

use super::{clock, issuer, plan, write_private, Issuer, Product, RunInput};
use anyhow::{ensure, Context, Result};
use registry_platform_config::service_compiler::{self as service, UiReference};
use registry_platform_yaml::{LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) const VERSION: &str = concat!("registry-preview ", env!("CARGO_PKG_VERSION"));
pub(super) const CONFIG_SCHEMA: &str = "registry-stack.local-service-preview/v1";
pub(super) const CONFIG_ENVIRONMENT: &str = "RSTACK_PREVIEW_CONFIG";
pub(super) const AUTHORIZATION_FILE: &str = "application-preview-authorization";
pub(super) const HEALTH: &str = "/_rstack/ready";

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    /// Synthetic development identity whose checked BReg grant is used on the server.
    pub actor: LocalId,
    /// Initial page on the loopback preview origin.
    pub page: String,
    /// BReg paths exposed to the page, grouped by method.
    pub breg: Routes,
    /// Declared functions to expose on the loopback preview origin.
    pub functions: UniqueList<LocalId>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Routes {
    #[serde(default)]
    get: UniqueList<String>,
    #[serde(default)]
    post: UniqueList<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BuildPlan {
    pub file: PathBuf,
    workspace_root: PathBuf,
    ui: UiReference,
    functions: BTreeMap<LocalId, PathBuf>,
    pub product: PreviewProduct,
    pub declaration_digest: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PreviewProduct {
    pub id: LocalId,
    member: String,
    pub project: PathBuf,
    audience: String,
    pub profile: String,
}

impl Preview {
    /// The synthetic identities the preview serves.
    pub(super) fn actor_names(&self) -> Vec<&str> {
        vec![self.actor.as_str()]
    }

    pub(super) fn build_plan(&self, root: &Path, native: &plan::Plan) -> Result<BuildPlan> {
        let refusal = || {
            plan::refuse(
            "/preview",
            "A browser preview requires one named BReg in service.yaml, a UI, declared functions, and issuer run.",
            "Declare the one BReg project under products in service.yaml, set its audience in dev.yaml, and remove any explicit application or external issuer from this preview.",
        )
        };
        if native.application.is_some()
            || native.issuer != "run"
            || native.products.len() != 1
            || native.products[0].product != Product::Breg
        {
            return refusal().map_err(Into::into);
        }
        let root = root.canonicalize()?;
        let service_file = root.join("service.yaml");
        if service_file.canonicalize()? != service_file {
            return refusal().map_err(Into::into);
        }
        let read_declaration = || {
            plan::read(
                &service_file,
                registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
            )
        };
        let declaration = read_declaration()?;
        let service = service::plan(
            &service_file,
            service::Options {
                workspace_root: Some(&root),
                ..Default::default()
            },
        )?;
        if service.session.is_some() {
            return plan::refuse(
                "/preview",
                "Checked Session routes are unsupported in local browser previews.",
                "Use a preview service without Session. Follow https://github.com/registrystack/registry-stack/issues/2870 for checked Session route generation.",
            )
            .map_err(Into::into);
        }
        let Some(ui) = service.ui else {
            return refusal().map_err(Into::into);
        };
        if service.file != service_file
            || service.functions.is_empty()
            || service.products.len() != 1
            || service.products[0].product != "breg"
        {
            return refusal().map_err(Into::into);
        }
        let ui_inputs = [ui.project.join("src/page.ts"), ui.project.join("public")];
        if ui.project == root
            || !ui_inputs[0].is_file()
            || !ui_inputs[1].is_dir()
            || ui_inputs.iter().any(|path| {
                path.canonicalize()
                    .as_ref()
                    .map_or(true, |canonical| canonical != path)
            })
            || ui.output.starts_with(ui.project.join("src"))
            || ui.output.starts_with(ui.project.join("public"))
        {
            return plan::refuse(
                "/preview",
                "The preview needs a UI subdirectory with src/page.ts, public/, and a separate output directory.",
                "Set ui.project and ui.output in service.yaml and add the preview page sources.",
            ).map_err(Into::into);
        }
        if service
            .functions
            .iter()
            .any(|(id, entry)| *entry != root.join("functions").join(id.as_str()).join("index.ts"))
        {
            return plan::refuse(
                "/preview/functions",
                "Preview functions require direct entry paths.",
                "Place each index.ts at its declared functions/<id> path.",
            )
            .map_err(Into::into);
        }
        let Some(grant) = native
            .people
            .get(self.actor.as_str())
            .and_then(|actor| actor.grants.get(&Product::Breg))
        else {
            return plan::refuse(
                "/preview/actor",
                "The preview actor needs a BReg grant.",
                "Select a declared synthetic development identity with a checked BReg grant.",
            )
            .map_err(Into::into);
        };
        if !valid_page(&self.page) {
            return plan::refuse(
                "/preview/page",
                "The page needs a local literal path.",
                "Use a path such as /check.html.",
            )
            .map_err(Into::into);
        }
        for (method, routes) in [("get", &self.breg.get), ("post", &self.breg.post)] {
            if routes.len() > 64
                || routes
                    .iter()
                    .any(|route| !route.starts_with("/v1/") || !valid_path(route, true))
            {
                return plan::refuse(
                    &format!("/preview/breg/{method}"),
                    "Preview routes need bounded literal BReg paths.",
                    "Use /v1/ paths with distinct Record ID and revision segments ({recordId}, {record_id}, {revision}), without query strings.",
                ).map_err(Into::into);
            }
        }
        let selected = &self.functions;
        if selected.is_empty()
            || selected.len() > 64
            || selected
                .iter()
                .any(|id| !service.functions.contains_key(id))
        {
            return plan::refuse(
                "/preview/functions",
                "Select one or more declared functions.",
                "Use names from functions in service.yaml.",
            )
            .map_err(Into::into);
        }
        let product = service
            .products
            .into_iter()
            .next()
            .context("missing preview product")?;
        ensure!(
            product.project
                == root
                    .join(&native.product(Product::Breg).project)
                    .canonicalize()?,
            "The service product changed while reading the development plan. Start again."
        );
        ensure!(
            declaration == read_declaration()?,
            "The service declaration changed while checking the preview. Start again."
        );
        Ok(BuildPlan {
            file: service.file,
            workspace_root: service.workspace_root,
            ui,
            functions: service.functions,
            product: PreviewProduct {
                id: product.id,
                member: product.member.context("missing preview client member")?,
                project: product.project,
                audience: native.product(Product::Breg).audience.clone(),
                profile: grant.profile.clone(),
            },
            declaration_digest: Sha256::digest(&declaration)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }
}

fn valid_page(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    let Some(stem) = path.strip_suffix(".html") else {
        return false;
    };
    valid_path(stem, false)
        && !stem.contains('.')
        && !["/_rstack/", "/api/", "/registry/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

pub(super) fn valid_path(path: &str, parameter: bool) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut record_id = false;
    let mut revision = false;
    path.len() <= 256
        && rest.split('/').all(|part| {
            if parameter {
                match part {
                    "{recordId}" | "{record_id}" => {
                        return !std::mem::replace(&mut record_id, true)
                    }
                    "{revision}" => return !std::mem::replace(&mut revision, true),
                    _ => {}
                }
            }
            part.len() <= 128
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

pub(super) fn authorization(
    root: &Path,
    input: &RunInput,
    signer: &Issuer,
    run_expires: u64,
) -> Result<PathBuf> {
    let preview = input.plan.preview.as_ref().context("missing preview")?;
    let person = input
        .plan
        .people
        .get(preview.actor.as_str())
        .context("missing preview actor")?;
    let expires = issuer::token_expiry(run_expires, clock()?);
    let bearer = signer.token(input, person, Product::Breg, expires)?;
    let path = root.join(AUTHORIZATION_FILE);
    write_private(
        &path,
        Zeroizing::new(format!("Authorization: Bearer {}\n", &*bearer)).as_bytes(),
    )?;
    Ok(path)
}

pub(super) fn helper(root: &Path) -> Result<PathBuf> {
    let package = root.join("node_modules/@registrystack/client");
    let missing = || {
        format!("Install @registrystack/client@{} and locked application dependencies in the service root (npm ci).", env!("CARGO_PKG_VERSION"))
    };
    let directory = package.canonicalize().with_context(missing)?;
    let manifest = super::products::application_file(&directory, Path::new("package.json"))?;
    let package: serde_json::Value = super::read_json(&manifest, 128 * 1024)?;
    ensure!(
        package["name"] == "@registrystack/client"
            && package["version"] == env!("CARGO_PKG_VERSION"),
        "{}",
        missing()
    );
    let bin = package["bin"]["registry-preview"]
        .as_str()
        .context("The installed client package does not provide registry-preview.")?;
    ensure!(
        !Path::new(bin).is_absolute(),
        "The registry-preview entry must be package-relative."
    );
    super::products::application_file(&directory, Path::new(bin))
}

#[derive(Deserialize, Serialize)]
pub(super) struct Build {
    pub helper: PathBuf,
    pub plan: BuildPlan,
}

pub(super) fn application_plan() -> plan::ApplicationPlan {
    plan::ApplicationPlan {
        casework_source_credential_roles: None,
        client: String::new(),
        callback_path: String::new(),
        health_path: HEALTH.into(),
        entry: "run.mjs".into(),
        prepare: "configure.mjs".into(),
        checker: "configure.mjs".into(),
        deployment: "service.yaml".into(),
        config_schema: CONFIG_SCHEMA.into(),
        config_environment: CONFIG_ENVIRONMENT.into(),
        prepare_version: VERSION.into(),
    }
}

pub(super) const NATIVE_SOURCE: &str = "breg-preview-source";

/// Capture the native inputs once, before the owning tool reads them for build,
/// rehearsal or packaging. Ignore VCS metadata and installed UI dependencies.
pub(super) fn capture_native_project(source: &Path, run: &Path) -> Result<PathBuf> {
    let source = source.canonicalize()?;
    ensure!(
        !run.canonicalize()?.starts_with(&source),
        "Keep preview run state outside the BReg project to capture its source."
    );
    let captured = run.join(NATIVE_SOURCE);
    copy_native_directory(&source, &captured)?;
    Ok(captured)
}

const NATIVE_CHANGED: &str =
    "BReg source changed after preview authority was checked. Start again with the current source.";

pub(super) type NativeDigest = [u8; 32];

pub(super) fn native_source_digest(source: &Path) -> Result<NativeDigest> {
    let mut digest = Sha256::new();
    hash_native_directory(source, &mut digest)?;
    Ok(digest.finalize().into())
}

pub(super) fn verify_native_source(source: &Path, expected: NativeDigest) -> Result<()> {
    ensure!(
        native_source_digest(source).context(NATIVE_CHANGED)? == expected,
        "{NATIVE_CHANGED}"
    );
    Ok(())
}

fn native_entries(source: &Path) -> Result<Vec<fs::DirEntry>> {
    let mut entries = fs::read_dir(source)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.retain(|entry| !matches!(entry.file_name().to_str(), Some(".git" | "node_modules")));
    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(entries)
}

fn open_native_file(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "The preview BReg source must contain only regular files and directories."
    );
    Ok(file)
}

fn hash_native_directory(source: &Path, digest: &mut Sha256) -> Result<()> {
    for entry in native_entries(source)? {
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        let directory = entry.file_type()?.is_dir();
        digest.update([if directory { b'D' } else { b'F' }]);
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name);
        if directory {
            hash_native_directory(&entry.path(), digest)?;
        } else {
            let mut file_digest = Sha256::new();
            let mut file = open_native_file(&entry.path())?;
            let mut buffer = [0; 16 * 1024];
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                file_digest.update(&buffer[..read]);
            }
            digest.update(file_digest.finalize());
        }
    }
    digest.update([b'E']);
    Ok(())
}

fn copy_native_directory(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir(destination)?;
    for entry in native_entries(source)? {
        let destination = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_native_directory(&entry.path(), &destination)?;
        } else {
            std::io::copy(
                &mut open_native_file(&entry.path())?,
                &mut fs::File::create_new(destination)?,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use std::fs;

    #[test]
    fn native_edit_after_capture_cannot_change_generation_or_activation() {
        let scratch = tempfile::tempdir().unwrap();
        let authored = scratch.path().join("authored");
        let run = scratch.path().join("run");
        fs::create_dir_all(authored.join("modules")).unwrap();
        fs::create_dir(&run).unwrap();
        let relative = "modules/facility.yaml";
        fs::write(authored.join(relative), "checked revision").unwrap();

        let checked = native_source_digest(&authored).unwrap();
        let captured = capture_native_project(&authored, &run).unwrap();
        fs::write(authored.join(relative), "edited revision").unwrap();
        verify_native_source(&captured, checked).unwrap();
        assert!(verify_native_source(&authored, checked)
            .unwrap_err()
            .to_string()
            .contains(NATIVE_CHANGED));
        assert_eq!(
            fs::read_to_string(captured.join(relative)).unwrap(),
            "checked revision"
        );
    }
}

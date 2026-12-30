// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SCHEMA: &str = "registry-stack.components.v1";
const RELEASE_SCHEMAS: [&str; 2] = [
    "registry-stack.release-candidate.v2",
    "registry-stack.release-candidate.v3",
];
const PLATFORMS: [&str; 3] = ["linux-amd64", "linux-arm64", "macos-arm64"];
// Binaries published as standalone release assets.
// Mirrors DISTRIBUTION_ONLY_BINARIES in release/scripts/rstack_components.py.
const DISTRIBUTION_ONLY_BINARIES: [&str; 1] = ["registry-language-server"];
const SESSION_COMPONENT_FIRST_RELEASE: (u64, u64, u64) = (0, 55, 0);

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentManifest {
    pub schema_version: String,
    pub release: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_release_to_update_from: Option<String>,
    pub launcher: BTreeMap<String, Asset>,
    pub components: BTreeMap<String, Component>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub entrypoint: String,
    pub dependencies: Vec<String>,
    pub platforms: BTreeMap<String, PlatformPayload>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPayload {
    pub assets: Vec<Asset>,
    pub capabilities: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
// Release candidates carry sealed workflow and distribution provenance that
// rstack does not interpret. Installation authority comes only from this
// projection's exact Stack identity, published payloads, and components.
pub struct ReleaseManifest {
    pub schema_version: String,
    pub repository: String,
    pub release: ReleaseIdentity,
    pub payloads: Vec<PublishedPayload>,
    pub components: ComponentManifest,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseIdentity {
    pub tag: String,
    pub version: String,
    pub source_sha: String,
    pub release_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedPayload {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub enum Selection {
    All,
    Names(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionPlan {
    pub components: Vec<String>,
    pub download_bytes: u64,
}

impl ComponentManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA {
            return Err(format!(
                "unsupported component schema {}",
                self.schema_version
            ));
        }
        if !self.release.starts_with('v') {
            return Err("release must use a v-prefixed tag".into());
        }
        let release = parse_release_version(&self.release)
            .map_err(|_| "release must use a canonical semantic version tag")?;
        if let Some(oldest) = &self.oldest_release_to_update_from {
            if parse_release_version(oldest)? > release {
                return Err("oldest_release_to_update_from is newer than the release".into());
            }
        }
        for (platform, asset) in &self.launcher {
            if !PLATFORMS.contains(&platform.as_str()) {
                return Err(format!("unsupported launcher platform {platform}"));
            }
            asset.validate()?;
            if asset.name != asset_name("rstack", &self.release, platform) {
                return Err(format!(
                    "launcher asset does not match release and platform: {}",
                    asset.name
                ));
            }
        }
        for (name, component) in &self.components {
            if !valid_component_name(name) {
                return Err(format!("invalid component name {name}"));
            }
            if !valid_component_name(&component.entrypoint) {
                return Err(format!("invalid entrypoint for {name}"));
            }
            if component.platforms.is_empty() {
                return Err(format!("component {name} has no published platform"));
            }
            for dependency in &component.dependencies {
                if !self.components.contains_key(dependency) || dependency == name {
                    return Err(format!(
                        "component {name} has invalid dependency {dependency}"
                    ));
                }
            }
            for (platform, payload) in &component.platforms {
                if !PLATFORMS.contains(&platform.as_str()) {
                    return Err(format!("unsupported platform {platform} for {name}"));
                }
                let mut names = BTreeSet::new();
                for asset in &payload.assets {
                    asset.validate()?;
                    if !names.insert(&asset.name) {
                        return Err(format!("duplicate asset {} for {name}", asset.name));
                    }
                }
                let entrypoint = asset_name(&component.entrypoint, &self.release, platform);
                if !names.contains(&entrypoint) {
                    return Err(format!("component {name} lacks entrypoint {entrypoint}"));
                }
                // The launcher dispatches both companions directly. Never select a
                // partial Flow installation, even when the checker is present.
                if name == "flow" {
                    if component.entrypoint != "flow" {
                        return Err("component flow requires the flow entrypoint".into());
                    }
                    for binary in ["flow-host", "flow-runtime"] {
                        let asset = asset_name(binary, &self.release, platform);
                        if !names.contains(&asset) {
                            return Err(format!("component flow lacks {asset}"));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn select(&self, platform: &str, selection: Selection) -> Result<SelectionPlan, String> {
        self.validate()?;
        let launcher = self
            .launcher
            .get(platform)
            .ok_or_else(|| format!("launcher unavailable on {platform}"))?;
        let requested: Vec<String> = match selection {
            Selection::All => self
                .components
                .iter()
                .filter(|(_, component)| component.platforms.contains_key(platform))
                .map(|(name, _)| name.clone())
                .collect(),
            Selection::Names(names) if names.is_empty() => {
                return Err("select component names or --all".into());
            }
            Selection::Names(names) => names,
        };
        let mut selected = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        for name in requested {
            self.visit_component(&name, platform, &mut selected, &mut visiting)?;
        }
        let mut asset_names = BTreeSet::new();
        let mut bytes = launcher.size;
        asset_names.insert(&launcher.name);
        for name in &selected {
            let payload = &self.components[name].platforms[platform];
            for asset in &payload.assets {
                if asset_names.insert(&asset.name) {
                    bytes = bytes
                        .checked_add(asset.size)
                        .ok_or("download size overflows u64")?;
                }
            }
        }
        Ok(SelectionPlan {
            components: selected.into_iter().collect(),
            download_bytes: bytes,
        })
    }

    fn visit_component(
        &self,
        name: &str,
        platform: &str,
        selected: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let component = self.components.get(name).ok_or_else(|| {
            if name == "flow" {
                format!(
                    "component flow is unavailable on {platform} in {}. Select a release that includes Flow.",
                    self.release
                )
            } else {
                format!("unknown component {name}")
            }
        })?;
        if !component.platforms.contains_key(platform) {
            return Err(format!("component {name} is unavailable on {platform}"));
        }
        if selected.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_owned()) {
            return Err(format!("component dependency cycle at {name}"));
        }
        for dependency in &component.dependencies {
            self.visit_component(dependency, platform, selected, visiting)?;
        }
        visiting.remove(name);
        selected.insert(name.to_owned());
        Ok(())
    }
}

impl ReleaseManifest {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let value = registry_platform_canonical_json::parse_json_strict(raw)
            .map_err(|error| format!("cannot parse release manifest: {error}"))?;
        let manifest: Self = serde_json::from_value(value)
            .map_err(|error| format!("cannot parse release manifest: {error}"))?;
        if !RELEASE_SCHEMAS.contains(&manifest.schema_version.as_str()) {
            return Err("unsupported release-manifest schema".into());
        }
        if manifest.repository != "registrystack/registry-stack" {
            return Err("release manifest names another repository".into());
        }
        if manifest.release.tag != format!("v{}", manifest.release.version)
            || manifest.release.tag != manifest.components.release
        {
            return Err("component release identity differs from public release".into());
        }
        if manifest.release.source_sha.len() != 40
            || !manifest
                .release
                .source_sha
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || manifest.release.release_id.is_empty()
        {
            return Err("release identity is invalid".into());
        }
        manifest.components.validate()?;
        let mut published = BTreeMap::new();
        for payload in &manifest.payloads {
            if published.insert(&payload.name, payload).is_some() {
                return Err(format!("duplicate published payload {}", payload.name));
            }
        }
        let mut covered = BTreeSet::new();
        for asset in manifest.components.launcher.values().chain(
            manifest
                .components
                .components
                .values()
                .flat_map(|component| {
                    component
                        .platforms
                        .values()
                        .flat_map(|platform| &platform.assets)
                }),
        ) {
            let payload = published
                .get(&asset.name)
                .ok_or_else(|| format!("component asset {} is absent from payloads", asset.name))?;
            if payload.kind != "binary"
                || payload.size != asset.size
                || payload.sha256 != asset.sha256
            {
                return Err(format!(
                    "component asset {} disagrees with published payload",
                    asset.name
                ));
            }
            if !covered.insert(&asset.name) {
                return Err(format!(
                    "binary payload {} belongs to multiple components",
                    asset.name
                ));
            }
        }
        let standalone_session =
            parse_release_version(&manifest.release.tag)? < SESSION_COMPONENT_FIRST_RELEASE;
        for payload in &manifest.payloads {
            if payload.kind == "binary"
                && !covered.contains(&payload.name)
                && !distribution_only_binary(
                    &payload.name,
                    &manifest.release.tag,
                    standalone_session,
                )
            {
                return Err(format!(
                    "binary payload {} is not classified by components",
                    payload.name
                ));
            }
        }
        Ok(manifest)
    }
}

impl Asset {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name == "."
            || self.name == ".."
            || self.name.contains('/')
            || self.name.contains('\\')
            || self.name.contains('\0')
        {
            return Err("asset name must be a safe basename".into());
        }
        if self.size == 0 {
            return Err(format!("asset {} has zero size", self.name));
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(format!("asset {} has an invalid SHA-256 digest", self.name));
        }
        Ok(())
    }
}

fn valid_component_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn asset_name(binary: &str, release: &str, platform: &str) -> String {
    let suffix = if platform == "macos-arm64" && binary != "registry-manifest" {
        ".tar.gz"
    } else {
        ""
    };
    format!("{binary}-{release}-{platform}{suffix}")
}

fn distribution_only_binary(name: &str, release: &str, standalone_session: bool) -> bool {
    DISTRIBUTION_ONLY_BINARIES
        .into_iter()
        .chain(standalone_session.then_some("registry-session"))
        .any(|binary| {
            PLATFORMS
                .iter()
                .any(|platform| name == asset_name(binary, release, platform))
        })
}

pub(crate) fn parse_release_version(release: &str) -> Result<(u64, u64, u64), String> {
    let version = release
        .strip_prefix('v')
        .ok_or("release must start with v")?;
    let mut parts = version.split('.');
    let major = parse_version_part(parts.next(), release)?;
    let minor = parse_version_part(parts.next(), release)?;
    let patch = parse_version_part(parts.next(), release)?;
    if parts.next().is_some() {
        return Err(format!(
            "release {release} must be an exact canonical vX.Y.Z tag"
        ));
    }
    Ok((major, minor, patch))
}

fn parse_version_part(part: Option<&str>, release: &str) -> Result<u64, String> {
    let part =
        part.ok_or_else(|| format!("release {release} must be an exact canonical vX.Y.Z tag"))?;
    if part.is_empty()
        || (part.len() > 1 && part.starts_with('0'))
        || !part.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "release {release} must be an exact canonical vX.Y.Z tag"
        ));
    }
    part.parse()
        .map_err(|_| format!("release {release} must be an exact canonical vX.Y.Z tag"))
}

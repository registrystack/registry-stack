// SPDX-License-Identifier: Apache-2.0
//! Only the selected local aliases participate. A digest identifies reviewed
//! bytes. It does not establish a publisher's identity or grant any authority.
mod lock;
mod offices;
mod policies;
use super::{valid_version, BTreeMap, CoordinatorError, Digest, LocalId, Path, Release, Result};
use crate::authoring::planner::{CoordinatorService, SERVICE_VERSION};
pub(crate) use lock::lock;
use offices::OfficeFact;
pub(in crate::authoring) use offices::{
    Part, QuestionOutcome, Questions, ResultOf, INSTRUCTIONS, MAXIMUM_INSTRUCTIONS,
};
pub(in crate::authoring) use policies::{describe as describe_policies, DecisionRequest};
use registry_platform_yaml::{
    local_id_collision_diagnostics, AuthoredId, Decoded, Document, ExternalId, Report, Severity,
};
use serde::Deserialize;

const DEPENDENCIES_VERSION: &str = "id.registrystack.org/formats/coordinator/dependencies/v1";
const DEPENDENCIES_KIND: &str = "CoordinatorDependencies";
const PACK_VERSION: &str = "id.registrystack.org/formats/coordinator/pack/v1";
const PACK_KIND: &str = "CoordinatorPack";
const MAX_RELEASES: usize = 64;
const MAX_OFFICES: usize = 64;
const MAX_MEMBERS: usize = 64;
const MAX_ACTIVITY_BYTES: usize = 8 * 1024 * 1024;
const ACTIVITY_ENTRY: &str = "workflow.yaml";
// In the same lexical order as the manifest's BTreeMap.
const ACTIVITY_MEMBERS: [&str; 3] = ["examples.yaml", "procedure.bpmn", ACTIVITY_ENTRY];

/// Reviewed releases available to the local procedure author.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct CoordinatorDependencies {
    /// Each local alias selects the release installed under `packs/<alias>`.
    #[cfg_attr(feature = "schema", schemars(schema_with = "releases_schema"))]
    releases: BTreeMap<LocalId, ReleasePin>,
    /// Local offices available to the author. Duties are chosen in the procedure.
    #[serde(default, rename = "workLists")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "work_lists_schema"))]
    work_lists: BTreeMap<LocalId, Office>,
    /// IANA time zone of the institution, such as Africa/Dakar. A limit in
    /// calendar days, months or years ends at midnight there.
    #[serde(default)]
    timezone: Option<String>,
}

/// A prepared office name confers no permission or resolution policy.
#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct Office {
    pub label: super::DisplayText,
    /// Logical Casework connection that reaches this office with an owner's question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<LocalId>,
    /// Everything that an owner's question may show this office, in this order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<OfficeFact>,
    /// Lets an owner ask this office questions of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub questions: Option<Questions>,
    /// Optional local address and approved template for pending decisions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminder: Option<OfficeReminder>,
}

/// Static office notice. The author can choose its time but cannot add
/// applicant data, change its recipient or turn it into a scheduled send.
#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct OfficeReminder {
    pub connection: LocalId,
    pub sender_profile: LocalId,
    pub to: registry_messaging_core::Recipient,
    pub template: ReminderTemplate,
    pub locale: String,
}

/// The approved Messaging template of an office notice.
#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct ReminderTemplate {
    /// The exact template ID in the Messaging project.
    pub id: LocalId,
    /// The exact template version label, quoted when numeric.
    pub version: String,
}

#[derive(Default)]
pub(in crate::authoring) struct Installation {
    pub services: BTreeMap<String, CoordinatorService>,
    pub activities: BTreeMap<String, InstalledActivity>,
    pub digest: String,
    pub work_lists: BTreeMap<LocalId, Office>,
    /// The time zone of the institution, once IT has set one.
    pub timezone: Option<String>,
}

pub(in crate::authoring) struct InstalledActivity {
    pub pin: ReleasePin,
    pub files: BTreeMap<String, String>,
}

impl Installation {
    pub fn offices(&self) -> Vec<serde_json::Value> {
        self.work_lists
            .iter()
            .map(|(id, office)| {
                let mut entry = serde_json::json!({"id":id,"label":office.label});
                if office.reminder.is_some() {
                    entry["reminderAvailable"] = true.into();
                }
                if !office.facts.is_empty() {
                    entry["facts"] = serde_json::json!(office.facts);
                }
                if let Some(questions) = &office.questions {
                    entry["questions"] = serde_json::json!(questions);
                }
                entry
            })
            .collect()
    }
}

#[derive(Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct ReleasePin {
    /// Publisher ID to confirm separately before accepting the release.
    publisher: LocalId,
    /// Pack ID assigned by the publisher.
    id: LocalId,
    /// Exact version of the reviewed release.
    #[cfg_attr(feature = "schema", schemars(schema_with = "version_schema"))]
    version: String,
    /// SHA-256 digest of the exact bytes of pack.yaml.
    pub(in crate::authoring) digest: Digest,
}

impl ReleasePin {
    pub(in crate::authoring) fn different_version_of(&self, other: &Self) -> bool {
        self.publisher == other.publisher
            && self.id == other.id
            && self.version != other.version
            && self.digest != other.digest
    }
}

/// A local release and the files covered by its manifest.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct CoordinatorPack {
    /// The contract supplied by the entry document.
    release_kind: String,
    /// Publisher ID of this release.
    publisher: LocalId,
    /// Pack ID assigned by the publisher.
    id: LocalId,
    /// Exact version of this release.
    #[cfg_attr(feature = "schema", schemars(schema_with = "version_schema"))]
    version: String,
    /// The service document or, for an activity, workflow.yaml.
    #[cfg_attr(feature = "schema", schemars(schema_with = "file_name_schema"))]
    entry: ExternalId,
    /// SHA-256 digest of each file beside pack.yaml, keyed by file name.
    #[cfg_attr(feature = "schema", schemars(schema_with = "members_schema"))]
    members: BTreeMap<ExternalId, Digest>,
}

/// Read the selection of local releases, if the project has one.
fn dependencies(
    project: &Release,
    root: &Path,
) -> Result<Option<(Vec<u8>, Decoded<CoordinatorDependencies>)>> {
    let Some(bytes) = project
        .read_optional("dependencies.yaml")
        .map_err(|e| e.at(root.join("dependencies.yaml"), ""))?
    else {
        return Ok(None);
    };
    let decoded = project.document::<CoordinatorDependencies>(
        "dependencies.yaml",
        &bytes,
        DEPENDENCIES_KIND,
        DEPENDENCIES_VERSION,
    )?;
    let document = &decoded.document;
    let releases = &decoded.value.releases;
    if releases.len() > MAX_RELEASES {
        return Err(refusal(
            document,
            "/releases",
            "coordinator.pack.size",
            "Too many local releases.",
            "Select at most 64 releases.",
        ));
    }
    let paths: Vec<_> = releases
        .keys()
        .map(|id| format!("/releases/{id}"))
        .collect();
    let ids: Vec<_> = releases
        .keys()
        .zip(&paths)
        .map(|(id, path)| AuthoredId::at_key(id, path))
        .collect();
    let collisions = local_id_collision_diagnostics(
        document,
        "coordinator.dependencies.release-id-collision",
        &ids,
    );
    if !collisions.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&collisions));
    }
    for (alias, pin) in releases {
        if !valid_version(&pin.version) {
            return Err(refusal(
                document,
                &format!("/releases/{alias}/version"),
                "coordinator.pack.pin",
                "The selection does not name an exact version.",
                "Use the reviewed release version, such as 1.0.0.",
            ));
        }
    }
    Ok(Some((bytes, decoded)))
}

pub(in crate::authoring) fn installed_services(
    root: &Path,
    diagnostics: &mut Report,
) -> Result<Installation> {
    let project = Release::project(root)?;
    let Some((bytes, decoded)) = dependencies(&project, root)? else {
        return Ok(Installation::default());
    };
    diagnostics.extend(decoded.document.warnings());
    let digest = format!(
        "sha256:{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes))
    );
    let document = &decoded.document;
    let CoordinatorDependencies {
        releases,
        work_lists,
        timezone,
    } = decoded.value;
    if timezone
        .as_deref()
        .is_some_and(|name| !crate::definition::is_timezone(name))
    {
        return Err(refusal(
            document,
            "/timezone",
            "coordinator.dependencies.timezone",
            "The time zone is not an IANA time zone name.",
            "Write a name such as Africa/Dakar, Asia/Colombo or UTC.",
        ));
    }
    if work_lists.len() > MAX_OFFICES {
        return Err(refusal(
            document,
            "/workLists",
            "coordinator.dependencies.offices",
            "Too many local offices.",
            "Select at most 64 offices.",
        ));
    }
    let office_ids = crate::authoring::map_ids("/workLists", &work_lists);
    let collisions = crate::authoring::collisions(
        document,
        "coordinator.dependencies.office-id-collision",
        &office_ids,
    );
    if !collisions.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&collisions));
    }
    for (id, office) in &work_lists {
        if office.reminder.as_ref().is_some_and(|notice| {
            !notice.to.is_well_formed()
                || !registry_messaging_core::valid_template_version(&notice.template.version)
                || !registry_messaging_core::valid_locale(&notice.locale)
        }) {
            return Err(refusal(
                document,
                &format!("/workLists/{id}/reminder"),
                "coordinator.dependencies.reminder",
                "The office reminder has an invalid recipient, template or locale.",
                "Use the office address and a version and locale of its approved Messaging template.",
            ));
        }
        if !crate::authoring::planner::valid_line(&office.label) {
            return Err(refusal(
                document,
                &format!("/workLists/{id}/label"),
                "coordinator.dependencies.office",
                "The office name is missing or too long.",
                "Give each office a nonblank single-line label of at most 512 bytes.",
            ));
        }
    }
    offices::check(document, &work_lists)?;
    let mut installation = Installation {
        services: BTreeMap::new(),
        activities: BTreeMap::new(),
        digest,
        work_lists,
        timezone,
    };
    if releases.is_empty() {
        return Ok(installation);
    }
    let packs = project
        .child("packs")
        .map_err(|e| e.at(root.join("packs"), ""))?;
    let mut remaining = MAX_ACTIVITY_BYTES;
    for (alias, pin) in releases {
        packs
            .child(&alias)
            .and_then(|release| {
                release.install(&alias, pin, &mut installation, &mut remaining, diagnostics)
            })
            .map_err(|error| in_release(error, &packs, &alias))?;
    }
    Ok(installation)
}

/// The manifest must describe the selected release and name safe files.
fn check_pack(document: &Document, pack: &CoordinatorPack, pin: &ReleasePin) -> Result<()> {
    for (path, matches) in [
        ("/publisher", pack.publisher == pin.publisher),
        ("/id", pack.id == pin.id),
        ("/version", pack.version == pin.version),
    ] {
        if !matches {
            return Err(refusal(
                document,
                path,
                "coordinator.pack.pin",
                "The release identity differs from dependencies.yaml.",
                "Install the pinned release or review and select a new one.",
            ));
        }
    }
    if !matches!(pack.release_kind.as_str(), "service" | "activity") {
        return Err(refusal(
            document,
            "/releaseKind",
            "coordinator.pack.contract",
            "The selected release has an unknown kind.",
            "Select a release with releaseKind set to service or activity.",
        ));
    }
    if !pack.members.contains_key(&pack.entry) {
        return Err(refusal(
            document,
            "/entry",
            "coordinator.pack.contract",
            "The entry is absent from members.",
            "Name the entry document listed in members.",
        ));
    }
    if pack.members.len() > MAX_MEMBERS {
        return Err(refusal(
            document,
            "/members",
            "coordinator.pack.size",
            "Too many files in this release.",
            "List at most 64 members.",
        ));
    }
    for name in pack.members.keys() {
        if name.ends_with(['.', ' '])
            || name.contains(['/', '\\', ':'])
            || name.eq_ignore_ascii_case("pack.yaml")
        {
            let path = format!(
                "/members/{}",
                registry_platform_yaml::escape_pointer_segment(name)
            );
            return Err(CoordinatorError::from_diagnostics(&[document
                .diagnostic_at_key(
                    Severity::Error,
                    "coordinator.pack.contract",
                    &path,
                    "Unsafe release member name.",
                    "Use a single file name beside pack.yaml. Omit pack.yaml from members.",
                )]));
        }
    }
    Ok(())
}

/// Place an error without a file at the release it concerns.
fn in_release(error: CoordinatorError, packs: &Release, alias: &str) -> CoordinatorError {
    if error.file.is_none() {
        error.at(packs.path.join(alias), "")
    } else {
        error
    }
}

fn refusal(
    document: &Document,
    path: &str,
    code: &str,
    reason: &str,
    action: &str,
) -> CoordinatorError {
    CoordinatorError::from_diagnostics(&[document.diagnostic_at_value(
        Severity::Error,
        code,
        path,
        reason,
        action,
    )])
}

impl Release {
    fn pinned_document<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        digest: &Digest,
        kind: &str,
        version: &str,
    ) -> Result<Decoded<T>> {
        let bytes = self.read_optional(name)?.ok_or_else(super::unreadable)?;
        // The reader rejects oversized documents before parsing. Never
        // compare a partial read with a digest for a complete file.
        if bytes.len() <= super::LIMIT {
            self.verify_digest(name, &bytes, digest)?;
        }
        self.document(name, &bytes, kind, version)
    }

    fn install(
        &self,
        alias: &str,
        pin: ReleasePin,
        installation: &mut Installation,
        remaining: &mut usize,
        diagnostics: &mut Report,
    ) -> Result<()> {
        let decoded = self.pinned_document::<CoordinatorPack>(
            "pack.yaml",
            &pin.digest,
            PACK_KIND,
            PACK_VERSION,
        )?;
        diagnostics.extend(decoded.document.warnings());
        let pack = decoded.value;
        let document = &decoded.document;
        check_pack(document, &pack, &pin)?;
        if pack.release_kind == "activity" {
            let files = self.activity(pack, document, remaining)?;
            installation
                .activities
                .insert(alias.to_owned(), InstalledActivity { pin, files });
        } else {
            let mut service = self.service(pack, document, diagnostics)?;
            service.release = Some(pin);
            installation.services.insert(alias.to_owned(), service);
        }
        Ok(())
    }

    fn activity(
        &self,
        pack: CoordinatorPack,
        document: &Document,
        remaining: &mut usize,
    ) -> Result<BTreeMap<String, String>> {
        if pack.entry.as_str() != ACTIVITY_ENTRY {
            return Err(refusal(
                document,
                "/entry",
                "coordinator.pack.contract",
                "The activity entry must be workflow.yaml.",
                "Set entry to workflow.yaml and review the release again.",
            ));
        }
        if !pack
            .members
            .keys()
            .map(ExternalId::as_str)
            .eq(ACTIVITY_MEMBERS)
        {
            return Err(refusal(
                document,
                "/members",
                "coordinator.pack.contract",
                "The activity file list is incorrect.",
                "List exactly workflow.yaml, procedure.bpmn and examples.yaml.",
            ));
        }
        self.inventory(ACTIVITY_MEMBERS)?;
        let mut files = BTreeMap::new();
        for (name, digest) in pack.members {
            let bytes = if name.ends_with(".yaml") {
                let bytes = self.read_optional(&name)?.ok_or_else(super::unreadable)?;
                if bytes.len() <= super::LIMIT {
                    self.verify_digest(&name, &bytes, &digest)?;
                }
                // Preserve the shared reader's size and encoding diagnostics
                // even before the planner can inspect the release as text.
                if bytes.len() > super::LIMIT || std::str::from_utf8(&bytes).is_err() {
                    registry_platform_yaml::Reader::new(
                        self.path.join(name.as_str()).to_string_lossy(),
                    )
                    .scan(&bytes)
                    .map_err(CoordinatorError::from_report)?;
                    return Err(super::unreadable());
                }
                bytes
            } else {
                self.read(&name, &digest)?
            };
            *remaining = remaining.checked_sub(bytes.len()).ok_or_else(|| {
                CoordinatorError::new(
                    "pack.size",
                    "The selected activity files exceed 8 MiB in total.",
                )
                .at(self.path.join(name.as_str()), "")
                .suggest("Select fewer activities or reduce the size of their reviewed files.")
            })?;
            let source = String::from_utf8(bytes).map_err(|_| {
                CoordinatorError::new("pack.contract", "An activity file is not UTF-8 text.")
                    .at(self.path.join(name.as_str()), "")
                    .suggest("Save the file as UTF-8 and review the release again.")
            })?;
            files.insert(name.into_string(), source);
        }
        Ok(files)
    }

    fn service(
        &self,
        pack: CoordinatorPack,
        document: &Document,
        diagnostics: &mut Report,
    ) -> Result<CoordinatorService> {
        self.inventory(pack.members.keys().map(ExternalId::as_str))?;
        let mut members = BTreeMap::new();
        let mut member_bytes = 0usize;
        for (name, digest) in &pack.members {
            if name != &pack.entry {
                let bytes = self.read(name, digest)?;
                member_bytes = member_bytes.checked_add(bytes.len()).ok_or_else(|| {
                    CoordinatorError::new(
                        "pack.size",
                        "The service release files exceed 8 MiB in total.",
                    )
                    .at(self.path.join(name.as_str()), "")
                    .suggest("Reduce the size of the reviewed release members.")
                })?;
                if member_bytes > MAX_ACTIVITY_BYTES {
                    return Err(CoordinatorError::new(
                        "pack.size",
                        "The service release files exceed 8 MiB in total.",
                    )
                    .at(self.path.join(name.as_str()), "")
                    .suggest("Reduce the size of the reviewed release members."));
                }
                members.insert(name.as_str().to_owned(), bytes);
            }
        }
        let entry: Decoded<CoordinatorService> = self
            .pinned_document(
                &pack.entry,
                &pack.members[&pack.entry],
                "CoordinatorService",
                SERVICE_VERSION,
            )
            .map_err(|error| {
                if error.code == "pack.read" {
                    refusal(
                        document,
                        "/entry",
                        "coordinator.pack.read",
                        "The service entry is unreadable or linked.",
                        "Install a regular service file beside pack.yaml without links.",
                    )
                } else {
                    error
                }
            })?;
        diagnostics.extend(entry.document.warnings());
        entry.value.validate_ids(&entry.document)?;
        let mut service = entry.value;
        service.entry_file = pack.entry.into_string();
        service.members = members;
        Ok(service)
    }
}

#[cfg(feature = "schema")]
fn version_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "maxLength": 64,
        "pattern": "^[0-9]([a-z0-9.+-]*[a-z0-9])?$",
        "not": {"pattern": "[.][.]"},
    })
}

#[cfg(feature = "schema")]
fn file_name_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "allOf": [generator.subschema_for::<ExternalId>()],
        "pattern": r"^[^/\\:]*[^/\\:. ]$",
        "not": {"pattern": "^[pP][aA][cC][kK][.][yY][aA][mM][lL]$"},
    })
}

#[cfg(feature = "schema")]
fn members_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": file_name_schema(generator),
        "minProperties": 1,
        "maxProperties": MAX_MEMBERS,
        "additionalProperties": generator.subschema_for::<Digest>(),
    })
}

#[cfg(feature = "schema")]
fn work_lists_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "maxProperties": MAX_OFFICES,
        "additionalProperties": generator.subschema_for::<Office>(),
    })
}

#[cfg(feature = "schema")]
fn releases_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "maxProperties": MAX_RELEASES,
        "additionalProperties": generator.subschema_for::<ReleasePin>(),
    })
}

#[cfg(feature = "schema")]
pub fn dependencies_schema() -> std::result::Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(CoordinatorDependencies))?;
    crate::schema::finish(
        &mut schema,
        DEPENDENCIES_VERSION,
        DEPENDENCIES_KIND,
        "https://id.registrystack.org/schemas/coordinator/dependencies/dependencies.v1.schema.json",
    );
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

#[cfg(feature = "schema")]
pub fn pack_schema() -> std::result::Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(CoordinatorPack))?;
    crate::schema::finish(
        &mut schema,
        PACK_VERSION,
        PACK_KIND,
        "https://id.registrystack.org/schemas/coordinator/pack/pack.v1.schema.json",
    );
    schema["properties"]["releaseKind"]["enum"] = serde_json::json!(["service", "activity"]);
    schema["if"] = serde_json::json!({"properties": {"releaseKind": {"const": "activity"}}});
    schema["then"] = serde_json::json!({"properties": {
        "entry": {"const": ACTIVITY_ENTRY},
        "members": {"required": ACTIVITY_MEMBERS, "maxProperties": ACTIVITY_MEMBERS.len()}
    }});
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

#[cfg(test)]
mod tests {
    use super::super::tests::digest;
    use registry_platform_yaml::Report;
    use std::fs;
    use tempfile::{tempdir, TempDir};

    fn installed_services(
        root: &std::path::Path,
    ) -> crate::Result<super::BTreeMap<String, super::CoordinatorService>> {
        super::installed_services(root, &mut Report::default())
            .map(|installation| installation.services)
    }

    const SERVICE: &str = "apiVersion: id.registrystack.org/formats/coordinator/service/v1
kind: CoordinatorService
types: {amount: {type: integer}}
";
    const PACK: &str = "apiVersion: id.registrystack.org/formats/coordinator/pack/v1
kind: CoordinatorPack
releaseKind: service
publisher: district
id: services
version: 1.0.0
entry: charges.v1.yaml
members:
  charges.v1.yaml: ENTRY
  guide.txt: GUIDE
";
    const DEPENDENCIES: &str =
        "apiVersion: id.registrystack.org/formats/coordinator/dependencies/v1
kind: CoordinatorDependencies
releases:
  fees: {publisher: district, id: services, version: 1.0.0, digest: PACK}
";

    fn install(service: &str, manifest: &str, dependencies: &str) -> TempDir {
        let root = tempdir().unwrap();
        let path = root.path().join("packs/fees");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("charges.v1.yaml"), service).unwrap();
        fs::write(path.join("guide.txt"), "notes").unwrap();
        let manifest = manifest
            .replace("ENTRY", &digest(service))
            .replace("GUIDE", &digest("notes"));
        fs::write(path.join("pack.yaml"), &manifest).unwrap();
        fs::write(
            root.path().join("dependencies.yaml"),
            dependencies.replace("PACK", &digest(&manifest)),
        )
        .unwrap();
        root
    }

    const ACTIVITY: &str = "apiVersion: id.registrystack.org/formats/coordinator/pack/v1
kind: CoordinatorPack
releaseKind: activity
publisher: district
id: review
version: 1.0.0
entry: workflow.yaml
members:
  workflow.yaml: WORKFLOW
  procedure.bpmn: MODEL
  examples.yaml: EXAMPLES
";
    const WORKFLOW: &str = "title: Examen médical\r\n";
    const MODEL: &str = "<definitions/>\n";
    const EXAMPLES: &str = "examples: []\n";

    fn add_activity(root: &std::path::Path, alias: &str, manifest: &str, workflow: &[u8]) {
        use sha2::{Digest, Sha256};
        let path = root.join("packs").join(alias);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("workflow.yaml"), workflow).unwrap();
        fs::write(path.join("procedure.bpmn"), MODEL).unwrap();
        fs::write(path.join("examples.yaml"), EXAMPLES).unwrap();
        let manifest = manifest
            .replace(
                "WORKFLOW",
                &format!("sha256:{}", hex::encode(Sha256::digest(workflow))),
            )
            .replace("MODEL", &digest(MODEL))
            .replace("EXAMPLES", &digest(EXAMPLES));
        fs::write(path.join("pack.yaml"), &manifest).unwrap();
        let dependencies = root.join("dependencies.yaml");
        let mut selections = fs::read_to_string(&dependencies).unwrap();
        selections.push_str(&format!(
            "  {alias}: {{publisher: district, id: review, version: 1.0.0, digest: {}}}\n",
            digest(&manifest)
        ));
        fs::write(dependencies, selections).unwrap();
    }

    #[test]
    fn reads_an_activity_alongside_a_service() {
        let root = install(SERVICE, PACK, DEPENDENCIES);
        add_activity(root.path(), "local-review", ACTIVITY, WORKFLOW.as_bytes());
        let installation = super::installed_services(root.path(), &mut Report::default()).unwrap();
        assert_eq!(installation.services.len(), 1);
        assert!(installation.services.contains_key("fees"));
        assert_eq!(installation.activities.len(), 1);
        let files = &installation.activities["local-review"].files;
        assert_eq!(files.len(), 3);
        assert_eq!(files["workflow.yaml"], WORKFLOW);
        assert_eq!(files["procedure.bpmn"], MODEL);
        assert_eq!(files["examples.yaml"], EXAMPLES);
    }

    #[test]
    fn verifies_an_activity_manifest_and_every_member_before_use() {
        for name in [
            "pack.yaml",
            "workflow.yaml",
            "procedure.bpmn",
            "examples.yaml",
        ] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            add_activity(root.path(), "review", ACTIVITY, WORKFLOW.as_bytes());
            let path = root.path().join("packs/review").join(name);
            fs::write(&path, "changed").unwrap();
            let error = installed_services(root.path()).unwrap_err();
            assert_eq!(error.code, "pack.digest", "{name}");
            assert_eq!(error.file.as_deref(), Some(&path));
        }
    }

    #[test]
    fn requires_exact_activity_identity_entry_and_members() {
        for (from, to, code) in [
            ("district", "province", "coordinator.pack.pin"),
            ("activity", "unknown", "coordinator.pack.contract"),
            (
                "entry: workflow.yaml",
                "entry: examples.yaml",
                "coordinator.pack.contract",
            ),
            ("procedure.bpmn", "other.bpmn", "coordinator.pack.contract"),
            ("  examples.yaml: EXAMPLES", "", "coordinator.pack.contract"),
            (
                "EXAMPLES",
                "EXAMPLES\n  extra: MODEL",
                "coordinator.pack.contract",
            ),
        ] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            add_activity(
                root.path(),
                "review",
                &ACTIVITY.replace(from, to),
                WORKFLOW.as_bytes(),
            );
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                code,
                "{from}"
            );
        }
        let root = install(SERVICE, PACK, DEPENDENCIES);
        add_activity(root.path(), "review", ACTIVITY, WORKFLOW.as_bytes());
        fs::write(root.path().join("packs/review/extra"), "notes").unwrap();
        assert_eq!(
            installed_services(root.path()).unwrap_err().code,
            "pack.inventory"
        );
    }

    #[test]
    fn activities_require_bounded_utf8_sources() {
        for (workflow, code) in [
            (vec![0xff], "yaml.not-utf8"),
            (vec![b' '; super::super::LIMIT + 1], "yaml.too-large"),
        ] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            add_activity(root.path(), "review", ACTIVITY, &workflow);
            assert_eq!(installed_services(root.path()).unwrap_err().code, code);
        }
        let root = install(SERVICE, PACK, DEPENDENCIES);
        let large = vec![b' '; super::super::LIMIT];
        for i in 0..8 {
            add_activity(root.path(), &format!("review-{i}"), ACTIVITY, &large);
        }
        // The model and examples also count towards the combined 8 MiB.
        assert_eq!(
            installed_services(root.path()).unwrap_err().code,
            "pack.size"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_links_even_to_reviewed_activity_members() {
        let root = install(SERVICE, PACK, DEPENDENCIES);
        add_activity(root.path(), "review", ACTIVITY, WORKFLOW.as_bytes());
        let file = root.path().join("packs/review/examples.yaml");
        let original = root.path().join("original");
        fs::rename(&file, &original).unwrap();
        std::os::unix::fs::symlink(original, file).unwrap();
        assert_eq!(
            installed_services(root.path()).unwrap_err().code,
            "pack.read"
        );
    }

    #[test]
    fn absent_dependencies_and_no_selected_releases_need_no_pack_directory() {
        let root = tempdir().unwrap();
        assert!(installed_services(root.path()).unwrap().is_empty());
        let header = DEPENDENCIES.split_once("releases:").unwrap().0;
        fs::write(
            root.path().join("dependencies.yaml"),
            format!("{header}releases: {{}}\n"),
        )
        .unwrap();
        assert!(installed_services(root.path()).unwrap().is_empty());
    }

    #[test]
    fn rejects_duplicate_and_lookalike_aliases_before_opening_a_pack() {
        let pin = DEPENDENCIES.lines().last().unwrap();
        for (first, second, code) in [
            ("fees", "fees", "yaml.duplicate-key"),
            (
                "local-fees",
                "local_fees",
                "coordinator.dependencies.release-id-collision",
            ),
        ] {
            let deps = format!(
                "{}{}\n",
                DEPENDENCIES.replace("fees", first),
                pin.replace("fees", second)
            );
            let root = install(SERVICE, PACK, &deps);
            assert_eq!(installed_services(root.path()).unwrap_err().code, code);
        }
    }

    #[test]
    fn reads_the_reviewed_entry_by_alias() {
        let root = install(SERVICE, PACK, DEPENDENCIES);
        let mut diagnostics = Report::default();
        let services = super::installed_services(root.path(), &mut diagnostics)
            .unwrap()
            .services;
        assert_eq!(diagnostics.files_checked(), Some(3));
        assert_eq!(services.len(), 1);
        assert_eq!(services["fees"].types.len(), 1);
        assert_eq!(
            services["fees"].types.keys().next().unwrap().as_str(),
            "amount"
        );
    }

    #[test]
    fn verifies_raw_bytes_of_manifest_entry_and_every_other_member() {
        for name in ["pack.yaml", "charges.v1.yaml", "guide.txt"] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            let file = root.path().join("packs/fees").join(name);
            let original = fs::read_to_string(&file).unwrap();
            fs::write(&file, original + "\n").unwrap();
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                "pack.digest",
                "{name}"
            );
        }
    }

    #[test]
    fn rejects_repinned_identity_entry_and_membership_errors() {
        for (from, to, code) in [
            ("district", "province", "coordinator.pack.pin"),
            ("id: services", "id: other", "coordinator.pack.pin"),
            ("1.0.0", "1.0.1", "coordinator.pack.pin"),
            (
                "releaseKind: service",
                "releaseKind: activity",
                "coordinator.pack.contract",
            ),
            (
                "entry: charges.v1.yaml",
                "entry: missing",
                "coordinator.pack.contract",
            ),
            ("guide.txt", "../guide.txt", "coordinator.pack.contract"),
            ("guide.txt", "pack.yaml", "coordinator.pack.contract"),
            ("guide.txt", "charges.v1.yaml", "yaml.duplicate-key"),
            ("  guide.txt: GUIDE", "", "pack.inventory"),
            (
                "  guide.txt: GUIDE",
                "  guide.txt: GUIDE\n  absent: GUIDE",
                "pack.inventory",
            ),
        ] {
            let root = install(SERVICE, &PACK.replace(from, to), DEPENDENCIES);
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                code,
                "{to}"
            );
        }
    }

    #[test]
    fn checks_the_service_envelope_and_duplicate_keys() {
        for (service, code) in [
            (
                SERVICE.replace("CoordinatorService", "CoordinatorPack"),
                "config.wrong-kind",
            ),
            (format!("{SERVICE}types: {{}}\n"), "yaml.duplicate-key"),
            (
                format!("{SERVICE}unexpected: value\n"),
                "config.unknown-key",
            ),
        ] {
            let root = install(&service, PACK, DEPENDENCIES);
            assert_eq!(installed_services(root.path()).unwrap_err().code, code);
        }
    }

    #[test]
    fn limits_the_number_of_releases_and_members() {
        let pin = DEPENDENCIES.lines().last().unwrap();
        let mut deps = DEPENDENCIES.to_string();
        let mut manifest = PACK.to_string();
        for i in 0..64 {
            deps.push_str(&pin.replace("fees", &format!("additional-{i}")));
            deps.push('\n');
            manifest.push_str(&format!("  extra-{i}: GUIDE\n"));
        }
        for (pack, selections) in [(PACK, deps.as_str()), (manifest.as_str(), DEPENDENCIES)] {
            let root = install(SERVICE, pack, selections);
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                "coordinator.pack.size"
            );
        }
    }

    #[cfg(feature = "schema")]
    #[test]
    fn schemas_accept_the_reviewed_files_and_reject_unsafe_paths_and_unknown_members() {
        let root = install(SERVICE, PACK, DEPENDENCIES);
        add_activity(root.path(), "review", ACTIVITY, WORKFLOW.as_bytes());
        for (path, schema, pointer) in [
            (
                "dependencies.yaml",
                super::dependencies_schema().unwrap(),
                "/releases/fees/version",
            ),
            (
                "packs/fees/pack.yaml",
                super::pack_schema().unwrap(),
                "/entry",
            ),
            (
                "packs/review/pack.yaml",
                super::pack_schema().unwrap(),
                "/entry",
            ),
        ] {
            let schema = serde_json::from_str(&schema).unwrap();
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .unwrap();
            let bytes = fs::read(root.path().join(path)).unwrap();
            let mut doc = registry_platform_yaml::Reader::new(path)
                .scan(&bytes)
                .unwrap()
                .unwrap()
                .to_json_value();
            assert!(validator.is_valid(&doc), "{path}");
            if path == "dependencies.yaml" {
                let mut local = doc.clone();
                local["workLists"]["desk"] = serde_json::json!({
                    "label":"Applications desk",
                    "reminder":{"connection":"notices","senderProfile":"transactional",
                        "to":{"email":"desk@example.invalid"},"locale":"en",
                        "template":{"id":"check-current-reviews","version":"1"}}
                });
                assert!(validator.is_valid(&local));
                local["workLists"]["desk"]["reminder"]["data"] =
                    serde_json::json!({"applicant":"A"});
                assert!(!validator.is_valid(&local));
            }
            if doc.get("releaseKind").and_then(|kind| kind.as_str()) == Some("activity") {
                for (pointer, value) in [
                    ("/entry", "examples.yaml".into()),
                    ("/releaseKind", "unknown".into()),
                    (
                        "/members",
                        serde_json::json!({"workflow.yaml":digest(WORKFLOW)}),
                    ),
                ] {
                    let mut changed = doc.clone();
                    *changed.pointer_mut(pointer).unwrap() = value;
                    assert!(!validator.is_valid(&changed), "{pointer}");
                }
                let mut changed = doc.clone();
                changed["members"]["extra"] = digest("extra").into();
                assert!(!validator.is_valid(&changed));
            }
            let mut extra = doc.clone();
            extra["extra"] = true.into();
            assert!(!validator.is_valid(&extra), "{path}");
            *doc.pointer_mut(pointer).unwrap() = "../outside".into();
            assert!(!validator.is_valid(&doc), "{path}");
        }
    }

    #[test]
    fn limits_each_input_before_decoding() {
        for (name, code) in [
            ("dependencies.yaml", "yaml.too-large"),
            ("packs/fees/pack.yaml", "yaml.too-large"),
            ("packs/fees/charges.v1.yaml", "yaml.too-large"),
            ("packs/fees/guide.txt", "pack.size"),
        ] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            fs::File::create(root.path().join(name))
                .unwrap()
                .set_len(1024 * 1024 + 1)
                .unwrap();
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                code,
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn places_the_link_refusal_on_the_entry_reference() {
        let root = install(SERVICE, PACK, DEPENDENCIES);
        let entry = root.path().join("packs/fees/charges.v1.yaml");
        let other = root.path().join("outside");
        fs::rename(&entry, &other).unwrap();
        std::os::unix::fs::symlink(&other, &entry).unwrap();
        let error = installed_services(root.path()).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("/entry"));
        assert_eq!(error.exit_code, 1);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_links_even_to_matching_bytes() {
        use std::os::unix::fs::symlink;
        for name in [
            "dependencies.yaml",
            "packs",
            "packs/fees",
            "packs/fees/pack.yaml",
            "packs/fees/guide.txt",
        ] {
            let root = install(SERVICE, PACK, DEPENDENCIES);
            let path = root.path().join(name);
            let original = root.path().join("original");
            fs::rename(&path, &original).unwrap();
            symlink(original, path).unwrap();
            assert_eq!(
                installed_services(root.path()).unwrap_err().code,
                "pack.read",
                "{name}"
            );
        }
    }
}

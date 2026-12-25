// SPDX-License-Identifier: Apache-2.0
//! Verify local releases against reviewed pins with no network access.
mod installed;
#[cfg(unix)]
use crate::authoring::output;
use crate::{CoordinatorError, Result};
pub(crate) use installed::lock;
#[cfg(feature = "schema")]
pub use installed::{dependencies_schema, pack_schema};
pub(in crate::authoring) use installed::{
    describe_policies, installed_services, DecisionRequest, Installation, Office, Part,
    QuestionOutcome, Questions, ReleasePin, ResultOf, INSTRUCTIONS, MAXIMUM_INSTRUCTIONS,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PackPin {
    /// Publisher ID on the reviewed local release. Confirm the publisher separately.
    pub publisher: LocalId,
    /// Pack ID in the publisher's local directory.
    pub id: LocalId,
    /// Exact release version, such as 1.0.0.
    pub version: String,
    /// SHA-256 digest of the reviewed pack.yaml, which pins the model and example files.
    pub digest: Digest,
    /// ID of the activity to use from this release.
    pub activity: LocalId,
}

#[derive(Debug)]
pub(in crate::authoring) struct ReportContract {
    pub files: [String; 3],
    pub report: LocalId,
    pub sends_at_most: BTreeSet<String>,
    pub outputs: BTreeMap<String, String>,
    pub exits: BTreeSet<String>,
}

use registry_platform_config::AuthoredExpressions;
use registry_platform_yaml::{
    ApiVersion, Digest, DisplayText, EnvelopeRule, Expect, FormatSpec, LocalId, Reader,
};
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use std::{fs::File, io::Read, path::PathBuf};

const LIMIT: usize = registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES;

fn unreadable() -> CoordinatorError {
    CoordinatorError::new("pack.read", "The selected release is missing or has an unsafe file or directory.")
        .suggest("Install the reviewed files in the selected project directory as regular files without links.")
        .with_exit(3)
}

pub(in crate::authoring) struct Release {
    path: PathBuf,
    #[cfg(unix)]
    directory: rustix::fd::OwnedFd,
}

impl Release {
    fn open(root: &Path, publisher: &str, id: &str, version: &str) -> Result<Self> {
        Self::project(root)?
            .child("packs")?
            .child(publisher)?
            .child(id)?
            .child(version)
    }

    pub(in crate::authoring) fn project(root: &Path) -> Result<Self> {
        #[cfg(unix)]
        let directory = {
            use rustix::fs::{open, Mode, OFlags};
            open(
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unreadable())?
        };
        #[cfg(not(unix))]
        if !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(unreadable());
        }
        Ok(Self {
            path: root.to_path_buf(),
            #[cfg(unix)]
            directory,
        })
    }

    // Callers supply only fixed names and validated single path components.
    pub(in crate::authoring) fn child(&self, part: &str) -> Result<Self> {
        let path = self.path.join(part);
        #[cfg(unix)]
        let directory = {
            use rustix::fs::{openat, Mode, OFlags};
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            openat(&self.directory, part, flags, Mode::empty()).map_err(|_| unreadable())?
        };
        #[cfg(not(unix))]
        if !path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(unreadable());
        }
        Ok(Self {
            path,
            #[cfg(unix)]
            directory,
        })
    }

    fn inventory<'a>(&self, members: impl IntoIterator<Item = &'a str>) -> Result<()> {
        self.exact_files(std::iter::once("pack.yaml").chain(members))
    }

    pub(in crate::authoring) fn exact_files<'a>(
        &self,
        members: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        let mut expected: BTreeSet<_> = members.into_iter().collect();
        let invalid = || {
            CoordinatorError::new(
                "pack.inventory",
                "The release directory differs from its manifest.",
            )
            .at(self.path.join("pack.yaml"), "")
            .suggest("Keep pack.yaml and exactly the files it lists in this directory.")
        };
        #[cfg(unix)]
        for entry in rustix::fs::Dir::read_from(&self.directory).map_err(|_| unreadable())? {
            let entry = entry.map_err(|_| unreadable())?;
            let name = entry.file_name().to_str().map_err(|_| invalid())?;
            if !matches!(name, "." | "..") && !expected.remove(name) {
                output::check_interrupted(&self.path, &self.directory)?;
                return Err(invalid());
            }
        }
        #[cfg(not(unix))]
        for entry in self.path.read_dir().map_err(|_| unreadable())? {
            let name = entry.map_err(|_| unreadable())?.file_name();
            if !expected.remove(name.to_str().ok_or_else(invalid)?) {
                return Err(invalid());
            }
        }
        if !expected.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(in crate::authoring) fn read_bytes(&self, name: &str) -> Result<Vec<u8>> {
        let bytes = self.read_optional(name)?.ok_or_else(unreadable)?;
        if bytes.len() > LIMIT {
            return Err(
                CoordinatorError::new("pack.size", "A release file exceeds 1 MiB.")
                    .at(self.path.join(name), "")
                    .suggest("Reduce the file size before reviewing and pinning the release."),
            );
        }
        Ok(bytes)
    }

    // Include one byte past the limit so the shared YAML reader can issue
    // its file-level size diagnostic. Other members use read_bytes above.
    pub(in crate::authoring) fn read_optional(&self, name: &str) -> Result<Option<Vec<u8>>> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{openat, Mode, OFlags};
            let flags = OFlags::RDONLY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC
                | OFlags::NOCTTY;
            match openat(&self.directory, name, flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(_) => return Err(unreadable()),
            }
        };
        #[cfg(not(unix))]
        let file = {
            let path = self.path.join(name);
            match path.symlink_metadata() {
                Ok(metadata) if metadata.is_file() => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                _ => return Err(unreadable()),
            }
            File::open(path).map_err(|_| unreadable())?
        };
        let metadata = file.metadata().map_err(|_| unreadable())?;
        if !metadata.is_file() {
            return Err(unreadable());
        }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
            output::check_interrupted(&self.path, &self.directory)?;
            return Err(unreadable());
        }
        let mut bytes = Vec::new();
        file.take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unreadable())?;
        Ok(Some(bytes))
    }

    fn read(&self, name: &str, digest: &str) -> Result<Vec<u8>> {
        let bytes = self.read_bytes(name)?;
        self.verify_digest(name, &bytes, digest)?;
        Ok(bytes)
    }

    fn verify_digest(&self, name: &str, bytes: &[u8], digest: &str) -> Result<()> {
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        if actual != digest {
            return Err(CoordinatorError::new(
                "pack.digest",
                format!("This release file does not match its reviewed digest. Its digest is {actual}."),
            )
            .at(self.path.join(name), "")
            .suggest("Restore the reviewed file or select a new release. If you made and reviewed this change yourself, run coordinatorctl project lock to record it."));
        }
        Ok(())
    }

    fn manifest(&self, bytes: &[u8]) -> Result<Manifest> {
        self.decode(
            "pack.yaml",
            bytes,
            "CoordinatorActivityPack",
            "id.registrystack.org/formats/coordinator/activity-pack/v1alpha1",
        )
    }

    fn decode<T: DeserializeOwned>(
        &self,
        name: &str,
        bytes: &[u8],
        kind: &str,
        version: &str,
    ) -> Result<T> {
        Ok(self.document(name, bytes, kind, version)?.value)
    }

    fn document<T: DeserializeOwned>(
        &self,
        name: &str,
        bytes: &[u8],
        kind: &str,
        version: &str,
    ) -> Result<registry_platform_yaml::Decoded<T>> {
        let format = FormatSpec {
            kind,
            envelope: EnvelopeRule::ApiVersionKind {
                api_versions: &[ApiVersion::current(version)],
                retired_api_versions: &[],
            },
            removed_keys: &[],
        };
        Reader::new(self.path.join(name).to_string_lossy())
            .with_hook(&mut AuthoredExpressions)
            .decode(bytes, &Expect::one(&format))
            .map_err(CoordinatorError::from_report)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    #[serde(rename = "apiVersion")]
    _version: String,
    #[serde(rename = "kind")]
    _kind: String,
    id: LocalId,
    version: String,
    publisher: LocalId,
    activities: Vec<Activity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activity {
    id: LocalId,
    title: DisplayText,
    model: Member,
    examples: Member,
    #[serde(rename = "subject")]
    _subject: LocalId,
    needs: Vec<Need>,
    decisions: Vec<Decision>,
    exits: Vec<LocalId>,
    outputs: Vec<Output>,
    parameters: Vec<Parameter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    digest: Digest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Need {
    #[serde(rename = "id")]
    _id: LocalId,
    task: LocalId,
    uses: String,
    completion: String,
    observation: LocalId,
    report: LocalId,
    assignment_evidence: String,
    final_read: String,
    sends_at_most: Vec<LocalId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    element: LocalId,
    observation: LocalId,
    field: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Output {
    id: LocalId,
    #[serde(rename = "type")]
    _evidence_type: LocalId,
    on_exit: LocalId,
    bound_to: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameter {
    #[serde(rename = "id")]
    _id: LocalId,
    element: LocalId,
    property: String,
}

fn invalid_contract() -> CoordinatorError {
    CoordinatorError::new("pack.contract", "The manifest does not describe the selected report activity.")
        .suggest("Use one bounded read, its assigned subject, release and finding decisions, four exits, a subject-bound success output and one adjustable wait duration.")
}

fn member(path: &str, suffix: &str) -> bool {
    path.strip_suffix(suffix)
        .is_some_and(|stem| LocalId::new(stem).is_ok())
}

impl Activity {
    fn contract(&self) -> Result<ReportContract> {
        let ([need], [first, second], [output], [parameter]) = (
            self.needs.as_slice(),
            self.decisions.as_slice(),
            self.outputs.as_slice(),
            self.parameters.as_slice(),
        ) else {
            return Err(invalid_contract());
        };
        let exits: BTreeSet<_> = self.exits.iter().map(ToString::to_string).collect();
        let sends_at_most: BTreeSet<_> =
            need.sends_at_most.iter().map(ToString::to_string).collect();
        if self.title.trim().is_empty()
            || self.title.len() > 4096
            || !member(&self.model.path, ".bpmn")
            || !member(&self.examples.path, ".yaml")
            || self.examples.path == "pack.yaml"
            || need.uses != "external.get/v1"
            || need.completion != "bounded-poll"
            || need.assignment_evidence != "required"
            || need.final_read != "require-pending-for-expiry"
            || sends_at_most.len() != 4
            || !["application", "revision", "report"]
                .iter()
                .all(|key| sends_at_most.contains(*key))
            || ["assignment", "visit", "state"]
                .iter()
                .any(|key| sends_at_most.contains(*key))
            || sends_at_most.len() != need.sends_at_most.len()
            || first.observation != need.observation
            || second.observation != need.observation
            || first.element == second.element
            || BTreeSet::from([first.field.as_str(), second.field.as_str()])
                != BTreeSet::from(["state", "result.finding"])
            || self.exits.len() != 4
            || !["satisfactory", "adverse", "withheld", "expired"]
                .iter()
                .all(|exit| exits.contains(*exit))
            || output.on_exit.as_str() != "satisfactory"
            || output.bound_to != "subject"
            || parameter.property != "timeDuration"
        {
            return Err(invalid_contract());
        }
        Ok(ReportContract {
            files: [
                "pack.yaml".into(),
                self.model.path.clone(),
                self.examples.path.clone(),
            ],
            report: need.report.clone(),
            sends_at_most,
            outputs: BTreeMap::from([(output.id.to_string(), output.on_exit.to_string())]),
            exits,
        })
    }
}

pub(in crate::authoring) fn verify(root: &Path, pin: &PackPin) -> Result<ReportContract> {
    if !valid_version(&pin.version) {
        return Err(CoordinatorError::new("pack.pin", "The activity selection is not an exact release pin.")
            .suggest("Supply local publisher, pack and activity IDs, a numeric release version and the reviewed SHA-256 digest."));
    }
    let release = Release::open(root, &pin.publisher, &pin.id, &pin.version)?;
    // Its publisher supplies this digest, so no command renews it.
    let reviewed = |error: CoordinatorError| {
        match &*error.code {
        "pack.digest" => error.suggest("Restore the reviewed file, or review a new release and record the digest that its publisher gives you."),
        _ => error,
    }
    };
    let bytes = release.read("pack.yaml", &pin.digest).map_err(reviewed)?;
    let manifest = release.manifest(&bytes)?;
    if manifest.publisher != pin.publisher
        || manifest.id != pin.id
        || manifest.version != pin.version
        || !matches!(manifest.activities.as_slice(), [a] if a.id == pin.activity)
    {
        return Err(invalid_contract().at(release.path.join("pack.yaml"), ""));
    }
    check_members(&release, &manifest).map_err(reviewed)
}

pub(in crate::authoring) fn valid_version(version: &str) -> bool {
    version.len() <= 64
        && version.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && version
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !version.contains("..")
        && version.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+')
        })
}

// A previous version can stay beside the active one for offline upgrades.
// Inspect the inventory and its consistency only. It supplies no executable
// binding, authority, revision input or proof of publisher identity.
pub(crate) fn retained_release(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root.join("packs")) else {
        return false;
    };
    let parts: Vec<_> = relative.iter().map(|p| p.to_str()).collect();
    let [Some(publisher), Some(id), Some(version)] = parts.as_slice() else {
        return false;
    };
    if LocalId::new(*publisher).is_err() || LocalId::new(*id).is_err() || !valid_version(version) {
        return false;
    }
    let Ok(release) = Release::open(root, publisher, id, version) else {
        return false;
    };
    let Ok(manifest) = release
        .read_bytes("pack.yaml")
        .and_then(|bytes| release.manifest(&bytes))
    else {
        return false;
    };
    manifest.publisher.as_str() == *publisher
        && manifest.id.as_str() == *id
        && manifest.version == *version
        && check_members(&release, &manifest).is_ok()
}

fn check_members(release: &Release, manifest: &Manifest) -> Result<ReportContract> {
    let [activity] = manifest.activities.as_slice() else {
        return Err(invalid_contract());
    };
    let contract = activity
        .contract()
        .map_err(|e| e.at(release.path.join("pack.yaml"), "/activities/0"))?;
    let model = &activity.model;
    let examples = &activity.examples;
    release.inventory([model.path.as_str(), examples.path.as_str()])?;
    let source = release.read(&model.path, &model.digest)?;
    let cases: Examples = release.decode(
        &examples.path,
        &release.read(&examples.path, &examples.digest)?,
        "CoordinatorActivityExamples",
        "id.registrystack.org/formats/coordinator/activity-examples/v1alpha1",
    )?;
    check_model(&source, activity).map_err(|e| e.at(release.path.join(&model.path), ""))?;
    cases
        .check(activity, &contract)
        .map_err(|e| e.at(release.path.join(&examples.path), "/cases"))?;
    Ok(contract)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Examples {
    #[serde(rename = "apiVersion")]
    _version: String,
    #[serde(rename = "kind")]
    _kind: String,
    activity: LocalId,
    subject: Subject,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Subject {
    assignment: LocalId,
    visit: registry_platform_yaml::BoundedU32<1, 65535>,
    // This map must contain exactly the four query fields named in the manifest.
    #[serde(flatten)]
    fields: BTreeMap<String, LocalId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Case {
    id: LocalId,
    observation: BTreeMap<String, LocalId>,
    at: Option<String>,
    from_visit: Option<registry_platform_yaml::BoundedU32<1, 65535>>,
    expect: Outcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    exit: Option<LocalId>,
    issue: Option<LocalId>,
    available: Option<Vec<LocalId>>,
}

fn invalid_cases() -> CoordinatorError {
    CoordinatorError::new("pack.cases", "The synthetic observations and declared report outcomes disagree.")
        .suggest("Supply distinct examples for every exit, match the subject and assignment, and expose the output only for a complete passing report.")
}

impl Examples {
    fn check(&self, activity: &Activity, contract: &ReportContract) -> Result<()> {
        if self.activity != activity.id
            || self.subject.fields.get("report") != Some(&contract.report)
            || self.cases.len() > 256
            || !self.subject.fields.keys().eq(&contract.sends_at_most)
        {
            return Err(invalid_cases());
        }
        let selector = contract
            .sends_at_most
            .iter()
            .find(|key| !matches!(key.as_str(), "application" | "revision" | "report"))
            .ok_or_else(invalid_cases)?;
        let mut ids = BTreeSet::new();
        let mut exits = BTreeSet::new();
        let mut results = BTreeSet::new();
        for case in &self.cases {
            if !ids.insert(&case.id) {
                return Err(invalid_cases());
            }
            let outcome = case.evaluate(&self.subject, selector, &mut results)?;
            let expected = &case.expect;
            let (exit, issue) = if contract.exits.contains(outcome) {
                exits.insert(outcome);
                (Some(outcome), None)
            } else {
                (None, Some(outcome))
            };
            let available = match expected.available.as_deref() {
                None => None,
                Some([id]) => Some(id),
                _ => return Err(invalid_cases()),
            };
            if expected.exit.as_deref() != exit
                || expected.issue.as_deref() != issue
                || available
                    != exit
                        .filter(|name| *name == "satisfactory")
                        .map(|_| &activity.outputs[0].id)
            {
                return Err(invalid_cases());
            }
        }
        if exits.len() != contract.exits.len() || results.len() != 2 {
            return Err(invalid_cases());
        }
        Ok(())
    }
}

impl Case {
    // Field names for the two independent checks belong to the publisher.
    // The release examples prove consistency only, never a live source's interpretation.
    fn evaluate<'a>(
        &'a self,
        subject: &Subject,
        selector: &str,
        results: &mut BTreeSet<&'a str>,
    ) -> Result<&'static str> {
        let obs = &self.observation;
        let at_limit = match self.at.as_deref() {
            None => false,
            Some("final-read") => true,
            _ => return Err(invalid_cases()),
        };
        let state = obs.get("state").ok_or_else(invalid_cases)?.as_str();
        if !matches!(state, "recorded" | "refused" | "pending" | "unavailable") {
            return Err(invalid_cases());
        }
        let mut count = 0;
        let mut failed = false;
        for (field, value) in obs {
            if matches!(field.as_str(), "state" | "assignment")
                || subject.fields.contains_key(field)
            {
                continue;
            }
            if state != "recorded"
                || LocalId::new(field).is_err()
                || !matches!(value.as_str(), "passed" | "failed")
            {
                return Err(invalid_cases());
            }
            results.insert(field);
            count += 1;
            failed |= value.as_str() == "failed";
        }
        if let Some(visit) = self.from_visit {
            if visit.get() > subject.visit.get() {
                return Err(invalid_cases());
            }
            if visit.get() != subject.visit.get() {
                return Ok("different-visit");
            }
        }
        if state == "unavailable" && obs.len() == 1 {
            return Ok("needs-recovery");
        }
        if !obs.contains_key(selector) {
            return Err(invalid_cases());
        }
        for (field, value) in &subject.fields {
            if obs.get(field).is_some_and(|v| v != value) {
                return Ok("different-subject");
            }
        }
        if obs
            .get("assignment")
            .is_some_and(|v| v != &subject.assignment)
        {
            return Ok("different-assignment");
        }
        match state {
            "refused" => Ok("withheld"),
            "pending" if at_limit => Ok("expired"),
            "recorded" if !obs.contains_key("assignment") => Err(invalid_cases()),
            "recorded" if count < 2 => Ok("missing-result"),
            "recorded" if failed => Ok("adverse"),
            "recorded" => Ok("satisfactory"),
            _ => Err(invalid_cases()),
        }
    }
}

// An activity is a non-executable fragment. It has no workflow bindings, extensions,
// or arbitrary operations. Its only adjustable value is the boundary duration.
use super::{diagram, graph, xml};
use roxmltree::Node;
use xml::{
    attributes, children, display, elements, local_id, one, optional, required, text, MODEL,
};

fn invalid_model() -> CoordinatorError {
    CoordinatorError::new("pack.model", "The BPMN fragment does not implement the declared report.")
        .suggest("Connect one read to a bounded message wait, then route release and finding to their declared exits.")
}

fn check_model(bytes: &[u8], activity: &Activity) -> Result<()> {
    let source = std::str::from_utf8(bytes).map_err(|_| invalid_model())?;
    let doc = roxmltree::Document::parse_with_options(
        source,
        roxmltree::ParsingOptions {
            nodes_limit: 32768,
            ..Default::default()
        },
    )
    .map_err(|_| invalid_model())?;
    super::validate_document(&doc).map_err(|_| invalid_model())?;
    let root = doc.root_element();
    if !root.has_tag_name((MODEL, "definitions")) || source.contains("<!DOCTYPE") {
        return Err(invalid_model());
    }
    fragment(root, activity).map_err(|_| invalid_model())
}

fn fragment(root: Node<'_, '_>, activity: &Activity) -> Result<()> {
    attributes(
        root,
        &["targetNamespace", "name", "exporter", "exporterVersion"],
        &[],
    )?;
    required(root, "targetNamespace")?;
    let process = one(root, "process")?;
    let message = one(root, "message")?;
    let mut diagrams = Vec::new();
    for child in elements(root) {
        if child.has_tag_name((diagram::DIAGRAM, "BPMNDiagram")) {
            diagrams.push(child);
        } else if child != message && child != process {
            return Err(invalid_model());
        }
    }
    let need = &activity.needs[0];
    attributes(message, &["name"], &[])?;
    children(message, &[])?;
    attributes(process, &["name", "isExecutable"], &[])?;
    if required(message, "id")? != need.observation.as_str()
        || required(process, "id")? != activity.id.as_str()
        || required(process, "isExecutable")? != "false"
    {
        return Err(invalid_model());
    }
    let read = one(process, "serviceTask")?;
    let wait = one(process, "subProcess")?;
    let expiry = one(process, "boundaryEvent")?;
    let start = one(process, "startEvent")?;
    let wait_id = required(wait, "id")?;
    if required(read, "id")? != need.task.as_str()
        || required(expiry, "id")? != activity.parameters[0].element.as_str()
        || required(expiry, "attachedToRef")? != wait_id
        || expiry.attribute("cancelActivity").unwrap_or("true") != "true"
        || super::seconds(super::timer(expiry, "timeDuration")?).is_none()
    {
        return Err(invalid_model());
    }
    let observation = need.observation.as_str();
    graph::wait(wait, &BTreeSet::from([observation]), observation)?;
    if let Some(doc) = optional(wait, "documentation")? {
        display(doc, text(doc)?)?;
    }
    let [first, second] = activity.decisions.as_slice() else {
        return Err(invalid_model());
    };
    let (release, finding) = if first.field == "state" {
        (&first.element, &second.element)
    } else {
        (&second.element, &first.element)
    };
    let begin = required(start, "id")?;
    let read_id = need.task.as_str();
    let timer_id = activity.parameters[0].element.as_str();
    check_scope(
        process,
        &[
            (begin, "startEvent"),
            (read_id, "serviceTask"),
            (wait_id, "subProcess"),
            (timer_id, "boundaryEvent"),
            (release, "exclusiveGateway"),
            (finding, "exclusiveGateway"),
            ("satisfactory", "endEvent"),
            ("adverse", "endEvent"),
            ("expired", "endEvent"),
            ("withheld", "endEvent"),
        ],
        &[
            (begin, read_id, None),
            (read_id, wait_id, None),
            (wait_id, release, None),
            (timer_id, "expired", None),
            (release, finding, Some("complete")),
            (release, "withheld", Some("refused")),
            (finding, "satisfactory", Some("satisfactory")),
            (finding, "adverse", Some("adverse")),
        ],
    )?;
    diagram::check(&diagrams, process)
}

fn check_scope(
    parent: Node<'_, '_>,
    expected: &[(&str, &str)],
    routes: &[(&str, &str, Option<&str>)],
) -> Result<()> {
    let mut nodes = BTreeMap::new();
    let mut flows = BTreeMap::new();
    let mut remaining = routes.iter().copied().collect::<BTreeSet<_>>();
    if let Some(doc) = optional(parent, "documentation")? {
        display(doc, text(doc)?)?;
    }
    for node in elements(parent) {
        let kind = node.tag_name().name();
        if node.tag_name().namespace() != Some(MODEL) {
            return Err(invalid_model());
        }
        if kind == "documentation" {
            continue;
        }
        let id = required(node, "id")?;
        if let Some(label) = node.attribute("name") {
            display(node, label)?;
        }
        if kind == "sequenceFlow" {
            attributes(node, &["sourceRef", "targetRef", "name"], &[])?;
            children(node, &["conditionExpression"])?;
            let from = required(node, "sourceRef")?;
            let to = required(node, "targetRef")?;
            let condition = optional(node, "conditionExpression")?
                .map(text)
                .transpose()?;
            if !remaining.remove(&(from, to, condition)) {
                return Err(invalid_model());
            }
            flows.insert(id, (from, to));
            continue;
        }
        local_id(node, id)?;
        if !expected.contains(&(id, kind)) {
            return Err(invalid_model());
        }
        if kind == "boundaryEvent" {
            attributes(node, &["name", "attachedToRef", "cancelActivity"], &[])?;
        } else {
            attributes(node, &["name"], &[])?;
        }
        match kind {
            "subProcess" => {}
            "boundaryEvent" => children(node, &["outgoing", "timerEventDefinition"])?,
            _ => {
                children(node, &["incoming", "outgoing", "documentation"])?;
                if let Some(doc) = optional(node, "documentation")? {
                    display(doc, text(doc)?)?;
                }
            }
        }
        nodes.insert(id, node);
    }
    if !remaining.is_empty() || nodes.len() != expected.len() {
        return Err(invalid_model());
    }
    for (id, node) in nodes {
        for direction in ["incoming", "outgoing"] {
            let mut expected = flows
                .iter()
                .filter_map(|(&key, &(from, to))| {
                    (id == if direction == "incoming" { to } else { from }).then_some(key)
                })
                .collect::<BTreeSet<_>>();
            let mut declared = false;
            for reference in elements(node).filter(|n| n.has_tag_name((MODEL, direction))) {
                declared = true;
                if !expected.remove(text(reference)?) {
                    return Err(invalid_model());
                }
            }
            if declared && !expected.is_empty() {
                return Err(invalid_model());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn pin() -> PackPin {
        PackPin {
            publisher: LocalId::new("example-seed-network").unwrap(),
            id: LocalId::new("seed-lab").unwrap(),
            version: "1.0.0".into(),
            digest: Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            activity: LocalId::new("check-laboratory").unwrap(),
        }
    }

    const RELEASE: &str = "packs/example-seed-network/seed-lab/1.0.0";

    #[test]
    fn rejects_invalid_pins_before_opening_any_files() {
        let root = tempdir().unwrap();
        for (field, value) in [
            ("publisher", "../outside".to_owned()),
            ("id", "/absolute".to_owned()),
            ("activity", "a/b".to_owned()),
            ("digest", format!("sha256:{}", "A".repeat(64))),
        ] {
            let mut invalid = serde_json::to_value(pin()).unwrap();
            invalid[field] = value.into();
            assert!(
                serde_json::from_value::<PackPin>(invalid).is_err(),
                "{field}"
            );
        }
        let invalid = PackPin {
            version: "..".into(),
            ..pin()
        };
        assert_eq!(verify(root.path(), &invalid).unwrap_err().code, "pack.pin");
    }

    #[test]
    fn authenticates_raw_manifest_before_reading_yaml() {
        let root = tempdir().unwrap();
        let path = root.path().join(RELEASE);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("pack.yaml"), "invalid: [").unwrap();
        assert_eq!(verify(root.path(), &pin()).unwrap_err().code, "pack.digest");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_linked_directory_or_member() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("pack.yaml"), "untrusted").unwrap();
        let release = root.path().join(RELEASE);
        fs::create_dir_all(release.parent().unwrap()).unwrap();
        symlink(outside.path(), &release).unwrap();
        assert_eq!(verify(root.path(), &pin()).unwrap_err().code, "pack.read");

        let second = tempdir().unwrap();
        let release = second.path().join(RELEASE);
        fs::create_dir_all(&release).unwrap();
        symlink(outside.path().join("pack.yaml"), release.join("pack.yaml")).unwrap();
        assert_eq!(verify(second.path(), &pin()).unwrap_err().code, "pack.read");
    }

    pub(super) fn digest(text: &str) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(text)))
    }

    // Refresh both pins so mutations exercise the profile checks independently.
    fn install(root: &Path, member: &str, old: &str, new: &str) -> PackPin {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/seed-certification")
            .join(RELEASE);
        let path = root.join(RELEASE);
        fs::create_dir_all(&path).unwrap();
        let mut manifest = fs::read_to_string(source.join("pack.yaml")).unwrap();
        for name in ["laboratory.bpmn", "cases.yaml"] {
            let mut text = fs::read_to_string(source.join(name)).unwrap();
            if name == member {
                let previous = digest(&text);
                assert!(text.contains(old));
                text = text.replacen(old, new, 1);
                manifest = manifest.replace(&previous, &digest(&text));
            }
            fs::write(path.join(name), text).unwrap();
        }
        if member == "pack.yaml" {
            assert!(manifest.contains(old));
            manifest = manifest.replacen(old, new, 1);
        }
        fs::write(path.join("pack.yaml"), &manifest).unwrap();
        PackPin {
            digest: Digest::new(digest(&manifest)).unwrap(),
            ..pin()
        }
    }

    #[test]
    fn verifies_one_closed_release_and_allows_a_different_wait_limit() {
        let root = tempdir().unwrap();
        let pin = install(root.path(), "laboratory.bpmn", "P3D", "P2D");
        let contract = verify(root.path(), &pin).unwrap();
        assert_eq!(contract.outputs["passed-tests"], "satisfactory");
        assert_eq!(
            contract.files,
            ["pack.yaml", "laboratory.bpmn", "cases.yaml"]
        );
        assert_eq!(contract.exits.len(), 4);
        assert_eq!(contract.sends_at_most.len(), 4);
        fs::write(root.path().join(RELEASE).join("hook"), "ignored?").unwrap();
        assert_eq!(
            verify(root.path(), &pin).unwrap_err().code,
            "pack.inventory"
        );
    }

    #[test]
    fn rejects_changed_or_oversize_members_before_parsing() {
        let root = tempdir().unwrap();
        let pin = install(root.path(), "", "", "");
        let cases = root.path().join(RELEASE).join("cases.yaml");
        fs::write(&cases, "unreviewed").unwrap();
        assert_eq!(verify(root.path(), &pin).unwrap_err().code, "pack.digest");
        fs::File::create(cases)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        assert_eq!(verify(root.path(), &pin).unwrap_err().code, "pack.size");
    }

    #[test]
    fn the_release_and_its_examples_must_describe_the_same_report() {
        let root = tempdir().unwrap();
        let pin = install(
            root.path(),
            "pack.yaml",
            "report: laboratory",
            "report: inspection",
        );
        assert_eq!(verify(root.path(), &pin).unwrap_err().code, "pack.cases");
    }

    #[test]
    fn selector_name_belongs_to_the_pack_and_must_match_the_examples() {
        let root = tempdir().unwrap();
        let mut pin = install(root.path(), "pack.yaml", "lot, report", "parcel, report");
        assert_eq!(verify(root.path(), &pin).unwrap_err().code, "pack.cases");
        let path = root.path().join(RELEASE);
        let cases = fs::read_to_string(path.join("cases.yaml")).unwrap();
        let renamed = cases.replace("lot:", "parcel:");
        let manifest = fs::read_to_string(path.join("pack.yaml"))
            .unwrap()
            .replace(&digest(&cases), &digest(&renamed));
        fs::write(path.join("cases.yaml"), renamed).unwrap();
        fs::write(path.join("pack.yaml"), &manifest).unwrap();
        pin.digest = Digest::new(digest(&manifest)).unwrap();
        assert!(verify(root.path(), &pin)
            .unwrap()
            .sends_at_most
            .contains("parcel"));
    }

    #[test]
    fn rejects_repinned_changes_to_ports_and_evidence() {
        for (old, new) in [
            ("laboratory.bpmn", "../laboratory.bpmn"),
            ("external.get/v1", "external.post/v1"),
            (
                "assignmentEvidence: required",
                "assignmentEvidence: optional",
            ),
            ("result.finding", "result"),
            ("onExit: satisfactory", "onExit: adverse"),
            ("property: timeDuration", "property: targetRef"),
            ("lot, report", "lot, lot"),
            ("lot, report", "lot, report, assignment"),
        ] {
            let root = tempdir().unwrap();
            let pin = install(root.path(), "pack.yaml", old, new);
            assert_eq!(
                verify(root.path(), &pin).unwrap_err().code,
                "pack.contract",
                "{old}"
            );
        }
    }

    #[test]
    fn rejects_repinned_route_changes_and_unsupported_bpmn() {
        for (old, new) in [
            ("P3D", "P0D"),
            ("messageRef=\"observed\"", "messageRef=\"undeclared\""),
            ("targetRef=\"adverse\"", "targetRef=\"satisfactory\""),
            (">complete<", ">refused<"),
            ("<bpmn:process ", "<bpmn:scriptTask/><bpmn:process "),
            ("</bpmn:serviceTask>", "<bpmn:script/></bpmn:serviceTask>"),
            ("cancelActivity=\"true\"", "cancelActivity=\"false\""),
        ] {
            let root = tempdir().unwrap();
            let pin = install(root.path(), "laboratory.bpmn", old, new);
            assert_eq!(
                verify(root.path(), &pin).unwrap_err().code,
                "pack.model",
                "{old}"
            );
        }
    }

    #[test]
    fn rejects_contradictory_examples_and_duplicate_keys() {
        for (old, new, code) in [
            (
                "exit: adverse",
                "exit: adverse, available: [passed-tests]",
                "pack.cases",
            ),
            (
                "issue: different-visit",
                "exit: satisfactory, available: [passed-tests]",
                "pack.cases",
            ),
            ("exit: expired", "exit: withheld", "pack.cases"),
            ("id: still-waiting", "id: both-passed", "pack.cases"),
            (
                "state: pending",
                "state: recorded, state: pending",
                "yaml.duplicate-key",
            ),
        ] {
            let root = tempdir().unwrap();
            let pin = install(root.path(), "cases.yaml", old, new);
            assert_eq!(verify(root.path(), &pin).unwrap_err().code, code, "{old}");
        }
    }
}

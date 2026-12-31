// SPDX-License-Identifier: Apache-2.0
//! Copy one changed review context from an authored BReg project into an
//! existing Casework project.
//!
//! The command writes the context pins, the vendored display schema and the
//! retained provider export. Stages, outcomes, queues, producers, people and
//! every other byte of `casework.yaml` stay as the author left them, and the
//! BReg project is only read.

use crate::provider_add::{bregctl_version, explain, generate_schemas, generated_export};
use crate::provider_pair::{encode_export, PairingFailure};
use anyhow::{bail, Context, Result};
use registry_casework_breg::BregContextExport;
use registry_casework_core::{
    CaseworkProject, PolicyBinding, PolicySelection, ReviewContextContract, ReviewContextPolicy,
};
use registry_platform_yaml::{
    escape_pointer_segment, Decoded, Diagnostic, NodeValue, Position, Severity, Span,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ProviderRefreshState {
    InAgreement,
    RefreshNeeded,
    Refreshed,
}

/// What one review policy shows its reviewers after the refresh.
#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RefreshedPolicy {
    /// The policy binding that the refreshed files compile to.
    pub policy: PolicyBinding,
    /// Fields reviewers start to see. A nested field is written as a dotted
    /// path, and `[]` marks a list.
    pub fields_gained: Vec<String>,
    /// Fields reviewers no longer see.
    pub fields_lost: Vec<String>,
    /// Fields that stay but whose definition differs.
    pub fields_changed: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProviderRefreshData {
    pub project: PathBuf,
    pub provider_id: String,
    pub action_id: String,
    pub outcome: ProviderRefreshState,
    pub contract: ReviewContextContract,
    pub policies: Vec<RefreshedPolicy>,
    /// Project files that differ, or that this run wrote.
    pub files: Vec<String>,
    /// The BReg project is never written.
    pub source_writes: bool,
    pub next: String,
}

/// Closed causes that only a refresh can meet.
#[derive(Debug)]
pub(crate) enum ProviderRefreshFailure {
    ActionNotReviewed,
    ActionDiffers {
        path: String,
    },
    SourceDiffers {
        path: String,
    },
    InlineDisplaySchema {
        path: String,
    },
    SharedExport {
        path: String,
    },
    SharedSchema {
        path: String,
        refreshed: String,
        other: String,
        file: String,
    },
}

impl ProviderRefreshFailure {
    pub(crate) fn diagnostic(&self) -> (&'static str, &str, Cow<'static, str>, &'static str) {
        let (code, path, message, action): (_, &str, &'static str, _) = match self {
            Self::SharedSchema { path, refreshed, other, file } => return (
                "casework.provider-refresh.shared-schema", path,
                format!("policies {refreshed} and {other} both show the schema file {file}, and the refresh covers only {refreshed}").into(),
                "Copy the schema to a file of its own for the policy that keeps it, name that file in its displaySchema, then run provider refresh again.",
            ),
            Self::ActionNotReviewed => (
                "casework.provider-refresh.action-not-reviewed", "--action-id",
                "the BReg project has no Proposal-mode Action with this ID that shows reviewers a context",
                "Select an Action that declares a reviewContext, then run provider refresh again.",
            ),
            Self::ActionDiffers { path } => (
                "casework.provider-refresh.action-differs", path,
                "this provider shows the review context of another BReg Action",
                "Pass the Action that this provider already serves with --action-id. A review of another Action needs its own provider and policy.",
            ),
            Self::SourceDiffers { path } => (
                "casework.provider-refresh.source-differs", path,
                "the BReg project publishes this Action under another source namespace",
                "Select the BReg project that this provider reads, then run provider refresh again.",
            ),
            Self::InlineDisplaySchema { path } => (
                "casework.provider-refresh.inline-display-schema", path,
                "the policy writes its display schema inside casework.yaml, which provider refresh does not rewrite",
                "Move the schema to its own file, name it with displaySchema: {$ref: schemas/FILE.json}, then run provider refresh again.",
            ),
            Self::SharedExport { path } => (
                "casework.provider-refresh.shared-export", path,
                "another provider retains the same export file and its policies pin a different contract",
                "Give each provider its own description file, then run provider refresh again.",
            ),
        };
        (code, path, message.into(), action)
    }
}

impl std::fmt::Display for ProviderRefreshFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.diagnostic().2)
    }
}

impl std::error::Error for ProviderRefreshFailure {}

pub(super) fn refresh(
    project: &Path,
    provider_id: &str,
    breg_project: &Path,
    action_id: &str,
    bregctl: &Path,
    apply: bool,
) -> Result<Value> {
    let policy_path = project.join(registry_casework::POLICY_FILE);
    let policy_name = policy_path.display().to_string();
    let original = crate::project::read_package_input(&policy_path)?;
    let decoded = CaseworkProject::read(&policy_name, &original)?;
    let provider = decoded
        .value
        .context_providers
        .iter()
        .find(|provider| provider.id == provider_id)
        .ok_or(PairingFailure::ProviderNotDeclared)?;
    let provider_at = format!("/contextProviders/{}", escape_pointer_segment(provider_id));

    bregctl_version(bregctl)?;
    let actions = explain(bregctl, breg_project, "actions")?;
    let action = actions["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|action| action["id"] == action_id)
        .map(|action| &action["execution"]["proposal"])
        .filter(|proposal| proposal["reviewContext"].is_object())
        .ok_or(ProviderRefreshFailure::ActionNotReviewed)?;
    let source = action["review"]["source"]
        .as_str()
        .or_else(|| actions["registryId"].as_str());
    if source != Some(provider.source_namespace.as_str()) {
        return Err(ProviderRefreshFailure::SourceDiffers {
            path: format!("{provider_at}/sourceNamespace"),
        }
        .into());
    }
    let generated = tempfile::tempdir()?;
    let schemas = generated.path().join("schemas");
    generate_schemas(bregctl, breg_project, &schemas)?;
    let (export, _) = generated_export(&schemas, action_id, &provider.source_namespace)?;

    // Everything below is planned in memory. Nothing is written until the
    // whole candidate project has compiled.
    let bound = decoded
        .value
        .review_policies
        .iter()
        .filter(|review| {
            matches!(&review.context, ReviewContextPolicy::CurrentSource { provider, .. } if provider == provider_id)
        })
        .collect::<Vec<_>>();
    let mut expected = decoded.document.to_json_value();
    let mut pins = Vec::new();
    // By resolved file: two references can name one file, such as through a link.
    let schema_file = |reference: &str| crate::project::project_input_path(project, reference);
    let mut stale_schemas = BTreeMap::new();
    for review in &bound {
        let review_at = format!("/reviewPolicies/{}", escape_pointer_segment(&review.id));
        if review.display_schema["x-registry-review-context"]["actionId"]
            .as_str()
            .is_some_and(|current| current != action_id)
        {
            return Err(ProviderRefreshFailure::ActionDiffers {
                path: format!("{review_at}/displaySchema"),
            }
            .into());
        }
        if review.context == refreshed_context(provider_id, &export) {
            // The contract pins the exact schema bytes, so an equal contract
            // means an equal display schema.
            continue;
        }
        for (member, value) in [
            ("id", export.contract.id.as_str()),
            ("revision", export.contract.revision.as_str()),
            ("schemaDigest", export.contract.schema_digest.as_str()),
        ] {
            let pointer = format!("{review_at}/context/contract/{member}");
            let pin = expected
                .pointer_mut(&pointer)
                .context("a compiled review pin has no authored value")?;
            if pin.as_str() != Some(value) {
                *pin = json!(value);
                pins.push((pointer, value.to_owned()));
            }
        }
        let reference = expected
            .pointer(&format!("{review_at}/displaySchema/$ref"))
            .and_then(Value::as_str)
            .ok_or_else(|| ProviderRefreshFailure::InlineDisplaySchema {
                path: format!("{review_at}/displaySchema"),
            })?;
        stale_schemas.insert(schema_file(reference)?, (reference.to_owned(), &review.id));
    }
    // A policy outside this refresh keeps what it shows. Its own pins would
    // refuse another schema, but a policy with submitted context has none.
    for review in &decoded.value.review_policies {
        if bound.iter().any(|refreshed| refreshed.id == review.id) {
            continue;
        }
        let shown_at = format!(
            "/reviewPolicies/{}/displaySchema",
            escape_pointer_segment(&review.id)
        );
        let Some(reference) = expected
            .pointer(&format!("{shown_at}/$ref"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if let Some((file, refreshed)) = stale_schemas.get(&schema_file(reference)?) {
            return Err(ProviderRefreshFailure::SharedSchema {
                path: shown_at,
                refreshed: (*refreshed).clone(),
                other: review.id.clone(),
                file: file.clone(),
            }
            .into());
        }
    }

    let mut replacements = BTreeMap::new();
    let mut policy_bytes = original.clone();
    if !pins.is_empty() {
        policy_bytes =
            replace_scalars(std::str::from_utf8(&original)?, &decoded, &pins)?.into_bytes();
        replacements.insert(
            registry_casework::POLICY_FILE.to_owned(),
            policy_bytes.clone(),
        );
    }
    let mut schemas = BTreeMap::new();
    for reference in CaseworkProject::schema_references(&policy_name, &original)? {
        let file = schema_file(&reference)?;
        let bytes = if stale_schemas.contains_key(&file) {
            let bytes = export.schema_bytes.clone().into_bytes();
            replacements.insert(reference.clone(), bytes.clone());
            bytes
        } else {
            crate::project::read_package_input(&file)?
        };
        schemas.insert(reference, bytes);
    }
    let candidate = CaseworkProject::read_with_schemas(&policy_name, &policy_bytes, &schemas)?;
    if candidate.document.to_json_value() != expected {
        bail!("the edited casework.yaml differs from the original beyond the context pins");
    }

    if let Some(description) = provider.description.as_deref() {
        if let Some(bytes) = refreshed_export(project, description, action_id, &export)? {
            let shared = candidate.value.context_providers.iter().any(|other| {
                other.id != provider.id
                    && other.description.as_deref() == Some(description)
                    && crate::project::check_provider_export(&candidate.value, other, &export)
                        .is_err()
            });
            if shared {
                return Err(ProviderRefreshFailure::SharedExport {
                    path: format!("{provider_at}/description"),
                }
                .into());
            }
            replacements.insert(description.to_owned(), bytes);
        }
    }

    let mut diagnostics = Vec::new();
    let mut policies = Vec::new();
    for review in &bound {
        let compiled = candidate
            .value
            .review_policies
            .iter()
            .find(|policy| policy.id == review.id)
            .context("the refreshed project lost a review policy")?;
        let binding = compiled.compile(&candidate.value)?.binding();
        let difference = field_difference(&review.display_schema, &export.schema);
        if review.context != compiled.context {
            diagnostics.push(version_warning(&decoded, &review.id, &review.version));
            if difference.is_empty() {
                diagnostics.push(unlisted_difference_warning(&decoded, &review.id));
            }
        }
        if let Some(warning) = selection_warning(action, action_id, &binding) {
            diagnostics.push(warning);
        }
        policies.push(RefreshedPolicy {
            policy: binding,
            fields_gained: difference.gained,
            fields_lost: difference.lost,
            fields_changed: difference.changed,
        });
    }
    diagnostics.extend(unreadable_fields_warning(action, action_id, &export.schema));

    let files = replacements.keys().cloned().collect::<Vec<_>>();
    let outcome = if replacements.is_empty() {
        ProviderRefreshState::InAgreement
    } else if apply {
        replace_staged(
            replacements
                .iter()
                .map(|(relative, bytes)| {
                    Staged::beside(
                        &crate::project::project_input_path(project, relative)?,
                        bytes,
                    )
                })
                .collect::<Result<_>>()?,
        )?;
        ProviderRefreshState::Refreshed
    } else {
        ProviderRefreshState::RefreshNeeded
    };
    let next = match outcome {
        ProviderRefreshState::InAgreement => {
            "The project already shows the review context of the BReg project."
        }
        ProviderRefreshState::RefreshNeeded => {
            "Nothing was written. Decide whether reviewers should see these fields. Activating this package blocks the open reviews of these policies: let them finish or cancel them first. Then run the same command with --apply."
        }
        ProviderRefreshState::Refreshed => {
            "Review the changed files, then run caseworkctl check and test, and package the project. Activating this package blocks the open reviews of these policies: let them finish or cancel them first."
        }
    };
    let next = if provider.description.is_none() {
        format!("{next} This provider retains no export yet: run caseworkctl provider pair with the BReg package.")
    } else {
        next.to_owned()
    };
    let mut report = serde_json::to_value(ProviderRefreshData {
        project: project.into(),
        provider_id: provider_id.into(),
        action_id: action_id.into(),
        outcome,
        contract: export.contract,
        policies,
        files,
        source_writes: false,
        next,
    })?;
    report["ok"] = json!(true);
    report["diagnostics"] = serde_json::to_value(diagnostics)?;
    Ok(report)
}

fn refreshed_context(provider: &str, export: &BregContextExport) -> ReviewContextPolicy {
    ReviewContextPolicy::CurrentSource {
        provider: provider.to_owned(),
        contract: export.contract.clone(),
    }
}

/// The export bytes to retain, or `None` when the retained export already says
/// the same. An export that no longer reads is replaced as well, because
/// pairing would refuse the changed contract before it could regenerate it.
fn refreshed_export(
    project: &Path,
    description: &str,
    action_id: &str,
    export: &BregContextExport,
) -> Result<Option<Vec<u8>>> {
    let bytes = encode_export(export)?;
    if bytes.len() as u64 > registry_casework::package_limits().max_file_bytes {
        return Err(crate::project::ProjectRefusal::PackageInputInvalid.into());
    }
    let retained = crate::project::read_package_input(&crate::project::project_input_path(
        project,
        description,
    )?)?;
    if let Ok(retained) = crate::project::decode_context_export(description, &retained) {
        if retained.action_id != action_id {
            return Err(ProviderRefreshFailure::ActionDiffers {
                path: description.into(),
            }
            .into());
        }
        if serde_json::to_value(&retained)? == serde_json::to_value(export)? {
            return Ok(None);
        }
    }
    Ok(Some(bytes))
}

/// Replace string values in place and keep every other byte, each value's
/// quotes included.
fn replace_scalars(
    text: &str,
    decoded: &Decoded<CaseworkProject>,
    values: &[(String, String)],
) -> Result<String> {
    let mut edits = values
        .iter()
        .map(|(pointer, value)| {
            let node = decoded
                .document
                .root()
                .pointer(pointer)
                .filter(|node| matches!(node.value, NodeValue::String(_)))
                .context("a compiled review pin has no authored text")?;
            let Span { start, end } = node.span;
            Ok((byte_offset(text, start)?..byte_offset(text, end)?, value))
        })
        .collect::<Result<Vec<_>>>()?;
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut edited = text.to_owned();
    for (range, value) in edits {
        let written = &text[range.clone()];
        let quoted = if written.starts_with('\'') {
            format!("'{}'", value.replace('\'', "''"))
        } else if written.starts_with('"') || !plain_scalar(value) {
            serde_json::to_string(value)?
        } else {
            value.clone()
        };
        edited.replace_range(range, &quoted);
    }
    Ok(edited)
}

/// Whether a value reads back as the same text without quotes, in block and
/// flow style alike.
fn plain_scalar(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_alphabetic())
        && !value.ends_with(':')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._/:".contains(character))
}

fn byte_offset(text: &str, position: Position) -> Result<usize> {
    let line_start = text
        .split_inclusive('\n')
        .take(position.line - 1)
        .map(str::len)
        .sum::<usize>();
    let line = &text[line_start..];
    line.char_indices()
        .map(|(offset, _)| offset)
        .chain([line.len()])
        .nth(position.column - 1)
        .map(|offset| line_start + offset)
        .context("an authored value lies outside its file")
}

struct FieldDifference {
    gained: Vec<String>,
    lost: Vec<String>,
    changed: Vec<String>,
}

impl FieldDifference {
    fn is_empty(&self) -> bool {
        self.gained.is_empty() && self.lost.is_empty() && self.changed.is_empty()
    }
}

fn field_difference(before: &Value, after: &Value) -> FieldDifference {
    let (mut old, mut new) = (BTreeMap::new(), BTreeMap::new());
    displayed_fields(before, "", &mut old);
    displayed_fields(after, "", &mut new);
    let only_in = |left: &BTreeMap<String, &Value>, right: &BTreeMap<String, &Value>| {
        left.keys()
            .filter(|name| !right.contains_key(*name))
            .cloned()
            .collect::<Vec<_>>()
    };
    let gained = only_in(&new, &old);
    let lost = only_in(&old, &new);
    let mut changed = new
        .iter()
        .filter(|(name, definition)| old.get(*name).is_some_and(|other| other != *definition))
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();
    // Whether a field must be there is written beside it, not in its definition.
    let (mut old_required, mut new_required) = (BTreeSet::new(), BTreeSet::new());
    required_fields(before, "", &mut old_required);
    required_fields(after, "", &mut new_required);
    changed.extend(
        old_required
            .symmetric_difference(&new_required)
            .filter(|name| !gained.iter().chain(&lost).any(|field| within(name, field)))
            .cloned(),
    );
    for (name, definition) in before["properties"].as_object().into_iter().flatten() {
        let Some(other) = after["properties"].get(name) else {
            continue;
        };
        // An equal shape can show another field, record type or class of data.
        if field_meaning(before, name) != field_meaning(after, name) {
            changed.insert(name.clone());
        }
        // A list or group can change its own bounds while its fields stay equal.
        if other != definition
            && !gained
                .iter()
                .chain(&lost)
                .chain(&changed)
                .any(|field| within(name, field))
        {
            changed.insert(name.clone());
        }
    }
    FieldDifference {
        gained,
        lost,
        changed: changed.into_iter().collect(),
    }
}

/// What BReg reads into a field of the context, and how sensitive it is. The
/// JSON shape does not say either.
fn field_meaning<'a>(schema: &'a Value, name: &str) -> [&'a Value; 3] {
    ["projection", "bindings", "classifications"]
        .map(|member| &schema["x-registry-review-context"][member][name])
}

/// Whether `field` is `name` or lies inside it.
fn within(name: &str, field: &str) -> bool {
    field
        .strip_prefix(name)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
}

/// The fields a display schema requires, written as `displayed_fields` does.
fn required_fields(schema: &Value, at: &str, fields: &mut BTreeSet<String>) {
    let path = |name: &str| {
        if at.is_empty() {
            name.to_owned()
        } else {
            format!("{at}.{name}")
        }
    };
    let required = schema["required"].as_array().into_iter().flatten();
    fields.extend(required.filter_map(Value::as_str).map(path));
    for (name, definition) in schema["properties"].as_object().into_iter().flatten() {
        required_fields(definition, &path(name), fields);
    }
    if schema["items"].is_object() {
        required_fields(&schema["items"], &format!("{at}[]"), fields);
    }
    for alternative in ["anyOf", "oneOf", "allOf"] {
        for schema in schema[alternative].as_array().into_iter().flatten() {
            required_fields(schema, at, fields);
        }
    }
}

/// The fields a display schema shows, down to the members of groups and lists.
fn displayed_fields<'a>(schema: &'a Value, at: &str, fields: &mut BTreeMap<String, &'a Value>) {
    for (name, definition) in schema["properties"].as_object().into_iter().flatten() {
        let path = if at.is_empty() {
            name.clone()
        } else {
            format!("{at}.{name}")
        };
        let before = fields.len();
        displayed_fields(definition, &path, fields);
        if fields.len() == before {
            fields.insert(path, definition);
        }
    }
    if schema["items"].is_object() {
        displayed_fields(&schema["items"], &format!("{at}[]"), fields);
    }
    for alternative in ["anyOf", "oneOf", "allOf"] {
        for schema in schema[alternative].as_array().into_iter().flatten() {
            displayed_fields(schema, at, fields);
        }
    }
}

fn version_warning(decoded: &Decoded<CaseworkProject>, policy: &str, version: &str) -> Diagnostic {
    let suggestion = match version.parse::<u64>().ok().and_then(|n| n.checked_add(1)) {
        Some(next) => format!("such as \"{next}\""),
        None => "one that no earlier package used".to_owned(),
    };
    decoded.document.diagnostic_at_value(
        Severity::Warning,
        "casework.provider-refresh.version-unchanged",
        &format!("/reviewPolicies/{}/version", escape_pointer_segment(policy)),
        "the refresh changes what this policy shows reviewers and keeps its version",
        &format!("If a package with this version was already activated, write a new version, {suggestion}, so that people can tell the two apart. Provider refresh leaves that choice to you."),
    )
}

/// The contract can change outside the fields, for example with the register
/// that publishes it. Three empty lists must not read as no change.
fn unlisted_difference_warning(decoded: &Decoded<CaseworkProject>, policy: &str) -> Diagnostic {
    decoded.document.diagnostic_at_value(
        Severity::Warning,
        "casework.provider-refresh.unlisted-difference",
        &format!(
            "/reviewPolicies/{}/context/contract",
            escape_pointer_segment(policy)
        ),
        "the review context of this policy changes, and the change is not in a field that reviewers see",
        "Compare the display schema of this policy with the review context schema of the BReg project before you use --apply. Check first that --breg-project names the register that this provider reads.",
    )
}

/// BReg can select the reviewing policy by its exact version and digest. A
/// refresh changes the digest, so that selection no longer matches.
fn selection_warning(
    action: &Value,
    action_id: &str,
    binding: &PolicyBinding,
) -> Option<Diagnostic> {
    let selection =
        serde_json::from_value::<PolicySelection>(action["review"]["policy"].clone()).ok()?;
    (selection.id == binding.id && !selection.matches(binding)).then(|| {
        Diagnostic::warning(
            "casework.provider-refresh.register-selection",
            format!("actions/{action_id}/execution/proposal/review/policy"),
            "the BReg project selects this policy by an exact version and digest that the refreshed policy does not have",
            format!(
                "Change the BReg project as well: write version {:?} and digest {} in this Action's review policy. First settle the version of the Casework policy, because a new version changes the digest again.",
                binding.version,
                binding.digest.as_str()
            ),
        )
    })
}

/// A reviewer can open the context only when one human profile reads every
/// required field.
fn unreadable_fields_warning(
    action: &Value,
    action_id: &str,
    schema: &Value,
) -> Option<Diagnostic> {
    let required = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    let missing = action["permissions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|permission| {
            matches!(permission["actorKind"].as_str(), None | Some("human"))
                && permission["operations"]
                    .as_array()
                    .is_some_and(|operations| {
                        operations.iter().any(|op| op == "get-review-context")
                    })
        })
        .map(|permission| {
            let readable = permission["readableContextFields"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<BTreeSet<_>>();
            required.difference(&readable).copied().collect::<Vec<_>>()
        })
        .min_by_key(Vec::len)
        .filter(|missing| !missing.is_empty())?;
    Some(Diagnostic::warning(
        "casework.provider-refresh.required-context-fields-unreadable",
        format!("actions/{action_id}/execution/proposal/permissions"),
        format!(
            "no reviewer profile of the BReg project can read every required field of this review context: {}",
            missing.join(", ")
        ),
        "Grant the fields approved for the reviewer under readableContextFields in the BReg project, or change its review context.",
    ))
}

/// A file's new contents and a copy of its old ones, both on disk beside it.
struct Staged {
    path: PathBuf,
    new: tempfile::NamedTempFile,
    old: tempfile::NamedTempFile,
}

impl Staged {
    fn beside(path: &Path, bytes: &[u8]) -> Result<Self> {
        let parent = path.parent().context("a project file has no parent")?;
        let permissions = fs::metadata(path)?.permissions();
        let stage = |bytes: &[u8]| -> Result<_> {
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(bytes)?;
            file.as_file().set_permissions(permissions.clone())?;
            Ok(file)
        };
        Ok(Self {
            path: path.to_owned(),
            new: stage(bytes)?,
            old: stage(&fs::read(path)?)?,
        })
    }
}

/// Replace every file or none. The old contents are already staged, so undoing
/// a failed rename needs no further space.
fn replace_staged(files: Vec<Staged>) -> Result<()> {
    let mut replaced = Vec::new();
    for Staged { path, new, old } in files {
        let Err(error) = new.persist(&path) else {
            replaced.push((path, old));
            continue;
        };
        let mut kept = Vec::new();
        for (path, old) in replaced {
            if old.persist(&path).is_err() {
                kept.push(path.display().to_string());
            }
        }
        return Err(
            anyhow::Error::from(error.error).context(if kept.is_empty() {
                "replacing a project file failed and the earlier files were restored".to_owned()
            } else {
                format!(
                    "replacing a project file failed and these files keep their new contents: {}",
                    kept.join(", ")
                )
            }),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_replacement_restores_the_files_before_it() {
        let temporary = crate::canonical_tempdir();
        let first = temporary.path().join("first.yaml");
        let second = temporary.path().join("second.json");
        fs::write(&first, "authored").unwrap();
        fs::write(&second, "retained").unwrap();
        // The second destination turns into a directory after staging, so its
        // rename fails when the first file already has its new contents.
        let error = replace_staged(
            [(&first, "changed"), (&second, "changed")]
                .into_iter()
                .map(|(path, bytes)| Staged::beside(path, bytes.as_bytes()).unwrap())
                .inspect(|staged| {
                    if staged.path == second {
                        fs::remove_file(&second).unwrap();
                        fs::create_dir(&second).unwrap();
                    }
                })
                .collect(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("were restored"), "{error:#}");
        assert_eq!(fs::read_to_string(&first).unwrap(), "authored");
        assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 2);
    }

    #[test]
    fn nested_lists_and_alternatives_are_compared_by_their_fields() {
        let row = |fields: Value| {
            json!({"properties":{"changes":{"type":"array","maxItems":4,"items":{"properties":{
                "before":{"anyOf":[{"properties":fields},{"type":"null"}]}}}}}})
        };
        let one = row(json!({"unit":{"type":"string"}}));
        let two = row(json!({"unit":{"type":"string"},"floor":{"type":"integer"}}));
        let difference = field_difference(&one, &two);
        assert_eq!(difference.gained, ["changes[].before.floor"]);
        assert!(difference.lost.is_empty() && difference.changed.is_empty());
        let mut longer = one.clone();
        longer["properties"]["changes"]["maxItems"] = json!(8);
        let difference = field_difference(&one, &longer);
        assert_eq!(difference.changed, ["changes"]);
        assert!(difference.gained.is_empty() && difference.lost.is_empty());
    }
}

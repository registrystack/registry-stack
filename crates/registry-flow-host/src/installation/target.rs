// SPDX-License-Identifier: Apache-2.0
//! Service-specific authoring projection. The independently approved provider
//! bytes and the operator's role assignments are checked before any disclosure.
use super::{Installation, Provider};
use registry_flow::{Error, Result};
use registry_flow_core::{
    target::{self, Handler, Status, Target},
    Activity, FlowProvider, Method, Operation, Plan,
};
use registry_platform_config::{
    self as cfg,
    identity_facts::ActorKind,
    service_roles::{assign_roles, ServiceRoles},
};
use registry_platform_yaml::Diagnostic;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

#[derive(Debug)]
pub struct ExportError {
    pub error: Error,
    pub diagnostic: Box<Diagnostic>,
}

type Export<T> = std::result::Result<T, ExportError>;

fn failure(error: Error, path: &str) -> ExportError {
    let (code, message, fix) = match error {
        Error::Unavailable => (
            "unavailable",
            "The installed export is unavailable.",
            "Check the operator's file and document provider.",
        ),
        Error::Denied => (
            "denied",
            "The service does not have the required grant.",
            "Check the service role and its approved product profile.",
        ),
        Error::Incompatible => (
            "unsupported",
            "This selection has no compatible installed handler.",
            "Check the approved provider revision, operation and installed variant.",
        ),
        Error::Conflict => (
            "exists",
            "The target file already exists.",
            "Choose a new output path.",
        ),
        _ => (
            "invalid",
            "The installation cannot be projected.",
            "Check the indicated operator setting and export again.",
        ),
    };
    let mut diagnostic = Diagnostic::error(format!("flow.target.{code}"), path, message, fix);
    diagnostic.artifact = Some(super::ENVELOPE.kind.into());
    ExportError {
        error,
        diagnostic: Box::new(diagnostic),
    }
}

/// `revision` comes from RuntimeConfigLoader's effective digest. The resolver
/// is for the original public documents only. Do not resolve credentials here.
pub fn snapshot(
    site: &Installation,
    roles: &ServiceRoles,
    revision: &str,
    resolve: impl Fn(&Provider) -> Result<Vec<u8>>,
) -> Export<Target> {
    let mut exports = BTreeMap::new();
    for (alias, provider) in &site.providers {
        let path = format!("/providers/{alias}");
        let bytes = resolve(provider).map_err(|e| failure(e, &format!("{path}/contractRef")))?;
        if cfg::sha256_uri(&bytes) != provider.expected_digest.as_str() {
            return Err(failure(
                Error::Incompatible,
                &format!("{path}/expectedDigest"),
            ));
        }
        let export = registry_flow_core::verify_provider(
            &bytes,
            provider.provider.as_str(),
            provider.expected_digest.as_str(),
        )
        .map_err(|_| failure(Error::Incompatible, &format!("{path}/provider")))?;
        exports.insert(alias.to_string(), export);
    }
    project(site, roles, revision, &exports)
}

// approved_providers remains authoritative. On a denial identify the
// affected operator key without including the denied profile or role.
fn denied_field(site: &Installation, roles: &ServiceRoles) -> String {
    for (alias, provider) in &site.providers {
        let product = provider
            .provider
            .split_once('.')
            .map(|p| p.0)
            .unwrap_or_default();
        for (name, grant) in &provider.operations {
            let path = format!("/providers/{alias}/operations/{name}");
            let Ok(assignment) = assign_roles(roles, &[grant.role.to_string()]) else {
                return format!("{path}/role");
            };
            if assignment.actor_kind != ActorKind::Service {
                return format!("{path}/role");
            }
            if !assignment
                .profiles
                .get(product)
                .or_else(|| assignment.profiles.get(alias.as_str()))
                .is_some_and(|profiles| profiles.contains(grant.profile.as_str()))
            {
                return format!("{path}/profile");
            }
        }
    }
    "/providers".into()
}

fn project(
    site: &Installation,
    roles: &ServiceRoles,
    revision: &str,
    exports: &BTreeMap<String, FlowProvider>,
) -> Export<Target> {
    site.approved_providers(roles).map_err(|error| {
        let path = if error == Error::Denied {
            denied_field(site, roles)
        } else {
            "/providers".into()
        };
        failure(error, &path)
    })?;
    if site.work_limits.is_some() && site.capability_version.is_none() {
        return Err(failure(Error::Incompatible, "/workLimits"));
    }
    let mut providers = json!({});
    let mut hooks = json!({});
    let mut unresolved = Vec::new();
    let callers = roles
        .keys()
        .filter(|role| {
            assign_roles(roles, std::slice::from_ref(*role)).is_ok_and(|a| {
                a.actor_kind == ActorKind::Service && a.profiles.contains_key("flow")
            })
        })
        .collect::<Vec<_>>();
    for (alias, p) in &site.providers {
        let path = format!("/providers/{alias}");
        let export = exports
            .get(alias.as_str())
            .ok_or_else(|| failure(Error::Incompatible, &path))?;
        site.version(export)
            .map_err(|e| failure(e, "/capabilityVersion"))?;
        let mut grants = json!({});
        for (name, grant) in &p.operations {
            let field = format!("{path}/operations/{name}");
            p.binding(name.as_str(), export)
                .map_err(|e| failure(e, &field))?;
            let mut variants = Vec::new();
            let mut unknown = false;
            for op in &export.operations[name.as_str()] {
                let handler = if let Some(choices) = &grant.variants {
                    if !choices.iter().any(|v| v.settings == op.settings) {
                        continue;
                    }
                    let selected = grant.selection(op).map_err(|e| failure(e, &field))?;
                    component(site, p, op, selected)
                        .map_err(|_| failure(Error::Incompatible, &format!("{field}/variants")))?
                } else {
                    legacy(site, &format!("{alias}.{name}"), grant, op)
                };
                if handler == Handler::Unresolved {
                    unknown = true;
                }
                variants.push(target::variant(op, handler));
            }
            if unknown {
                unresolved.push(json!({"requirement":"owner-profile", "scope":"operation","provider":alias,"operation":name}));
            }
            if p.endpoint.is_none() {
                unresolved.push(json!({"requirement":"handler","scope":"operation","provider":alias,"operation":name}));
            }
            grants[name.as_str()] = json!({"role":grant.role,"attemptTimeoutMilliseconds":grant.attempt_timeout_milliseconds,"variants":variants});
        }
        providers[alias.as_str()] = json!({"provider":export.provider,"expectedDigest":p.expected_digest,"operations":grants});
    }
    for (id, hook) in &site.hooks {
        let path = format!("/hooks/{id}");
        let provider = exports
            .get(hook.provider.as_str())
            .ok_or_else(|| failure(Error::Incompatible, &format!("{path}/provider")))?;
        let event = hook
            .event()
            .map_err(|e| failure(e, &format!("{path}/eventType")))?;
        let trigger = provider
            .events
            .get(event)
            .ok_or_else(|| failure(Error::Incompatible, &format!("{path}/eventType")))?;
        if !hook
            .projection
            .keys()
            .map(|k| k.as_str())
            .eq(trigger.fields.keys().map(String::as_str))
        {
            return Err(failure(Error::Incompatible, &format!("{path}/projection")));
        }
        hooks[id.as_str()] = json!({"provider":hook.provider,"eventType":event,"version":trigger.version,
            "fields":hook.projection.keys().collect::<Vec<_>>()});
    }
    // This build's installed provider reader only accepts v1alpha1. A
    // composed project without external providers can also use v1alpha2.
    let versions = if site.capability_version.is_some() && site.providers.is_empty() {
        vec!["v1alpha1", "v1alpha2"]
    } else {
        vec!["v1alpha1"]
    };
    let projected = json!({
        "apiVersion":target::API_VERSION,"kind":target::KIND,"build":env!("CARGO_PKG_VERSION"),
        "installationRevision":revision,"projectVersions":versions,
        "capabilities":target::capabilities(site.capability_version,site.work_limits.as_ref().map(|v|v.budget())),
        "providers":providers,"hooks":hooks,"callerRoles":callers,"unresolved":unresolved
    });
    let bytes =
        serde_json::to_vec(&projected).map_err(|_| failure(Error::Invalid, "/providers"))?;
    target::read(&bytes)
        .map_err(|e| failure(Error::Invalid, e.first().map_or("", |d| d.path.as_str())))
}

// Only called after validate_plan checked exact identities, digests, roles,
// bindings and all configured hooks. Unknowns are still checked by the live
// installer. An offline target can never be presented here as authority.
pub(super) fn validate(site: &Installation, plan: &Plan, roles: &ServiceRoles) -> Result<()> {
    // This ephemeral comparison has no effective runtime file. Its local
    // revision covers only the validated exports and is never disclosed.
    let pins = cfg::sha256_uri(&serde_json::to_vec(&plan.provider_digests)?);
    let target = project(site, roles, &pins, &plan.contracts).map_err(|e| e.error)?;
    let report = target::compare(Some(plan), Some(&target), true);
    if let Some(f) = report
        .findings
        .iter()
        .find(|f| f.status == Status::Mismatch)
    {
        return Err(match f.requirement {
            target::Requirement::CallerRole
            | target::Requirement::ServiceRole
            | target::Requirement::Operation => Error::Denied,
            _ => Error::Incompatible,
        });
    }
    Ok(())
}

// Installation::binding and Grant::selection have already established one
// handler for the exact tuple and verified any native export pin. Reuse the
// corresponding owner validators without building clients or fetching keys.
fn component(
    site: &Installation,
    provider: &Provider,
    op: &Operation,
    choice: &crate::components::Variant,
) -> Result<Handler> {
    if let Some(register) = &choice.register {
        if op.enforces_expiry
            || [
                register.read.is_some(),
                register.action.is_some(),
                register.collection.is_some(),
                register.proposal.is_some(),
            ]
            .into_iter()
            .filter(|v| *v)
            .count()
                != 1
        {
            return Err(Error::Incompatible);
        }
        match (op.activity, op.recovery.method) {
            (Activity::ReadRecord, Method::Read) => {
                let source = provider.provider.as_str();
                if let Some(read) = &register.read {
                    read.check(op)?;
                    crate::register::check_resource(
                        &op.inputs[read.record_id.as_str()],
                        source,
                        read.record_type.as_str(),
                    )?;
                    if let Some(identity) = &read.identity {
                        crate::register::check_resource(
                            &op.outputs[identity.as_str()],
                            source,
                            read.record_type.as_str(),
                        )?;
                    }
                } else if let Some(collection) = &register.collection {
                    collection.check(op, source)?;
                } else if let Some(proposal) = &register.proposal {
                    proposal.check(op, source)?;
                } else {
                    return Err(Error::Incompatible);
                }
            }
            (Activity::RunRegistryAction, Method::Lookup) => {
                let action = register.action.as_ref().ok_or(Error::Incompatible)?;
                action.check(op)?;
                for effect in action.effects.values() {
                    if let Some(id) = &effect.record_id {
                        crate::register::check_resource(
                            &op.outputs[id.as_str()],
                            provider.provider.as_str(),
                            effect.record_type.as_str(),
                        )?;
                    }
                }
                if let Some(guard) = &action.approval {
                    let origin = op
                        .origins
                        .get(guard.receipt.as_str())
                        .ok_or(Error::Incompatible)?;
                    let mut candidates = site
                        .providers
                        .values()
                        .filter(|p| Some(p.provider.as_str()) == origin.provider.as_deref())
                        .filter_map(|p| p.operations.get(origin.operation.as_ref()?))
                        .flat_map(|g| g.variants.iter().flatten())
                        .filter(|v| {
                            v.settings == origin.settings
                                || origin
                                    .alternative_settings
                                    .as_ref()
                                    .is_some_and(|s| s.contains(&v.settings))
                        })
                        .filter_map(|v| v.human.as_ref());
                    let Some(office) = candidates.next() else {
                        return Ok(Handler::Unresolved);
                    };
                    if candidates.next().is_some() {
                        return Ok(Handler::Unresolved);
                    }
                    if office.producer_id != guard.producer
                        || office.source != register.source
                        || office.policy.id != guard.policy.id
                        || office.policy.version != guard.policy.version
                        || office.policy.digest != guard.policy.digest
                        || office.receipt.as_deref() != Some(origin.field.as_str())
                        || !office.answers.keys().eq(guard.answers.keys())
                        || office.approval_form
                            != (!guard.result_fields.is_empty() || !guard.result_files.is_empty())
                        || office.display.len()
                            != guard.context_fields.len() + guard.context_inputs.len()
                        || !guard
                            .context_fields
                            .iter()
                            .chain(guard.context_inputs.iter())
                            .all(|n| office.display.contains_key(n))
                    {
                        return Err(Error::Incompatible);
                    }
                    if !guard.context_files.is_empty() || !office.shown_files.is_empty() {
                        return Ok(Handler::Unresolved);
                    }
                }
            }
            _ => return Err(Error::Incompatible),
        }
        return Ok(Handler::Independent);
    }
    if let Some(office) = &choice.human {
        office.check_operation(op)?;
        let subject = op
            .origins
            .get(office.subject.as_str())
            .ok_or(Error::Incompatible)?;
        if op
            .initiator
            .as_ref()
            .is_none_or(|o| o.group != subject.group)
            || office
                .answers
                .values()
                .any(|group| !op.requires.iter().any(|o| o.group == *group))
        {
            return Err(Error::Incompatible);
        }
        return Ok(if office.shown_files.is_empty() {
            Handler::Independent
        } else {
            Handler::Unresolved
        });
    }
    if choice.notification.is_some() {
        return Ok(Handler::Notification);
    }
    // Delivery pins also depend on a protected directory and handoff store.
    Ok(Handler::Unresolved)
}

fn legacy(site: &Installation, name: &str, grant: &super::Grant, op: &Operation) -> Handler {
    use crate::permit::{ACTION, ASK, ATTENDANCE, CURRENT, ISSUE, READ, REVIEW};
    if op.activity == Activity::NotifyASystem {
        return Handler::Notification;
    }
    if site.documents.is_some() || site.publication.is_some() {
        return Handler::Unresolved;
    }
    let Some(owner) = &site.permit else {
        return Handler::SimulationOnly;
    };
    let selection = |key: &str| op.settings.get(key).map(String::as_str);
    let installed = match (name, op.activity) {
        (READ, Activity::ReadRecord) => {
            selection("projection") == Some(grant.profile.as_str())
                || grant.profile.as_str() == ATTENDANCE && selection("projection") == Some(CURRENT)
        }
        (REVIEW, Activity::RequestDecision) => {
            selection("policy") == Some(owner.policy.id.as_str())
                && selection("version").unwrap_or("1") == owner.policy.version.as_str()
        }
        (ISSUE, Activity::RunRegistryAction) => {
            selection("action") == Some(ACTION) && op.exclusive_key.is_some()
        }
        (ASK, Activity::AskAnOffice) => owner.answers.as_ref().is_some_and(|answers| {
            answers.iter().any(|(name, pin)| {
                Some(name.as_str()) == selection("office")
                    && selection("policy") == Some(pin.id.as_str())
                    && selection("version").unwrap_or("1") == pin.version.as_str()
            })
        }),
        _ => false,
    };
    if !installed {
        Handler::SimulationOnly
    } else if owner.policy.version.as_str() != "1" {
        Handler::Unresolved
    } else {
        Handler::Reviewed
    }
}

/// Publish a completed, private file with an atomic no-replace link in the
/// destination directory. The staging file is removed on every return path.
pub fn write_new(destination: &Path, target: &Target) -> Export<()> {
    struct Staged(std::path::PathBuf);
    impl Drop for Staged {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let io_error = |_: std::io::Error| failure(Error::Unavailable, "/output");
    let bytes = serde_json::to_vec(target).map_err(|_| failure(Error::Invalid, "/output"))?;
    target::read(&bytes).map_err(|_| failure(Error::Invalid, "/output"))?;
    let directory = destination
        .parent()
        .ok_or_else(|| failure(Error::Invalid, "/output"))?;
    let temporary = directory.join(format!(".flow-{}.tmp", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(&temporary).map_err(io_error)?;
    let staged = Staged(temporary);
    out.write_all(&bytes).map_err(io_error)?;
    out.sync_all().map_err(io_error)?;
    drop(out);
    fs::hard_link(&staged.0, destination).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            failure(Error::Conflict, "/output")
        } else {
            io_error(e)
        }
    })
}

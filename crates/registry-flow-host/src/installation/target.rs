// SPDX-License-Identifier: Apache-2.0
//! Service-specific authoring projection. The independently approved provider
//! bytes and the operator's role assignments are checked before any disclosure.
use super::{Hook, Installation, Provider};
use registry_flow::{Error, Result};
use registry_flow_core::{
    target::{self, Handler, Status, Target},
    Activity, FlowProvider, Operation, Origin, Plan,
};
use registry_platform_config::{
    self as cfg,
    identity_facts::ActorKind,
    service_roles::{assign_roles, ServiceRoles},
};
use registry_platform_yaml::Diagnostic;
use serde_json::json;
use std::{collections::BTreeMap, fs, io::Write, path::Path};

#[derive(Debug)]
pub struct ExportError {
    pub error: Error,
    pub diagnostic: Box<Diagnostic>,
}

type Export<T> = std::result::Result<T, ExportError>;

pub(crate) fn failure(error: Error, path: &str) -> ExportError {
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
        Error::Incompatible if path.ends_with("/expectedDigest") => (
            "digest",
            "The approved digest does not match the installed provider document.",
            "Restore the approved bytes or obtain independent approval for the new digest.",
        ),
        Error::Invalid if path.ends_with("/expectedDigest") => (
            "invalid",
            "The provider digest is malformed.",
            "Use the approved SHA-256 digest of the original public export.",
        ),
        Error::Invalid if path.ends_with("/profile") => (
            "invalid",
            "The selected service profile is invalid.",
            "Name one installed profile using its exact local identifier.",
        ),
        Error::Invalid if path.contains("/projection") => (
            "invalid",
            "The signed event projection is invalid.",
            "Use id, reference, revision or one explicit field under data or data.values.",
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

impl Hook {
    pub(crate) fn check_projection(&self, process: &str) -> Export<()> {
        for (field, source) in &self.projection {
            Self::selection(source.as_str()).map_err(|error| {
                let name = field.as_str();
                let mut path = format!("/hooks/{process}/projection");
                if name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    path.push('/');
                    path.push_str(name);
                }
                failure(error, &path)
            })?;
        }
        Ok(())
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
    site.approved_providers(roles)
        .map_err(|(error, path)| failure(error, &path))?;
    let mut exports = BTreeMap::new();
    for (alias, provider) in &site.providers {
        let path = format!("/providers/{alias}");
        let bytes = resolve(provider).map_err(|e| failure(e, &format!("{path}/contractRef")))?;
        let export = super::decode_export(
            &bytes,
            provider.provider.as_str(),
            provider.expected_digest.as_str(),
        )
        .map_err(|error| {
            let field = if error == Error::Incompatible {
                "expectedDigest"
            } else {
                "provider"
            };
            failure(error, &format!("{path}/{field}"))
        })?;
        exports.insert(alias.to_string(), export);
    }
    project(site, roles, revision, &exports, false)
}

// These are the fixed legacy handler's own constraints. An absent grant
// still produces a useful incomplete offer. A contradictory pin never does.
fn check_legacy(site: &Installation) -> Export<()> {
    let Some(owner) = &site.permit else {
        return Ok(());
    };
    let unsupported = |field: &str| failure(Error::Incompatible, field);
    if site.documents.is_some() {
        return Err(unsupported("/documents"));
    }
    let Some(register) = site
        .providers
        .iter()
        .find_map(|(id, p)| (id.as_str() == "register").then_some(p))
    else {
        return Ok(());
    };
    if register.provider.as_str() != format!("breg.{}", owner.source) {
        return Err(unsupported("/permit/source"));
    }
    let profile = |operation: &str| {
        register
            .operations
            .iter()
            .find_map(|(id, grant)| (id.as_str() == operation).then_some(grant.profile.as_str()))
    };
    if let Some(read) = profile("read") {
        if !crate::permit::profile_supports(read, owner.policy.version.as_str()) {
            return Err(unsupported("/permit/policy/version"));
        }
        if profile("action") == Some(read) {
            return Err(unsupported("/providers/register/operations/action/profile"));
        }
    }
    Ok(())
}

fn project(
    site: &Installation,
    roles: &ServiceRoles,
    revision: &str,
    exports: &BTreeMap<String, FlowProvider>,
    prior: bool,
) -> Export<Target> {
    if site.capability_version.is_none()
        && (!site.schedules.is_empty() || site.allow_local_scripts.is_some())
    {
        return Err(failure(Error::Incompatible, "/capabilityVersion"));
    }
    if site.work_limits.is_some() && site.capability_version.is_none() {
        return Err(failure(Error::Incompatible, "/workLimits"));
    }
    check_legacy(site)?;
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
                    component(site, p, op, selected, prior).map_err(|_incompatible_handler| {
                        failure(Error::Incompatible, &format!("{field}/variants"))
                    })?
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
            if p.endpoint.is_none() && !grant.direct() {
                unresolved.push(json!({"requirement":"handler","scope":"operation","provider":alias,"operation":name}));
            }
            grants[name.as_str()] = json!({"role":grant.role,"attemptTimeoutMilliseconds":grant.attempt_timeout_milliseconds,"variants":variants});
            if let Some(limit) = grant.maximum_concurrent {
                grants[name.as_str()]["maximumConcurrent"] = json!(limit);
            }
        }
        providers[alias.as_str()] = json!({"provider":export.provider,"expectedDigest":p.expected_digest,"operations":grants});
    }
    for (id, hook) in &site.hooks {
        let path = format!("/hooks/{id}");
        hook.check_projection(id)?;
        if hook.predecessor_field.is_some()
            && (site.capability_version.is_none() || hook.action_id.is_some())
        {
            return Err(failure(
                Error::Incompatible,
                &format!("{path}/predecessorField"),
            ));
        }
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
    // Both provider envelopes use the installed reader. Composed projects
    // require the extended execution profile even when no calls are made.
    let versions = if site.capability_version.is_some() {
        vec!["v1alpha1", "v1alpha2"]
    } else {
        vec!["v1alpha1"]
    };
    let projected = json!({
        "apiVersion":target::API_VERSION,"kind":target::KIND,"build":env!("CARGO_PKG_VERSION"),
        "installationRevision":revision,"projectVersions":versions,
        "capabilities":target::capabilities(site.capability_version,site.work_limits.as_ref().map(|v|v.budget()),site.allow_local_scripts.unwrap_or(true)),
        "schedules":site.schedules.iter().map(|(id,g)|(id.as_str(),g.state)).collect::<BTreeMap<_,_>>(),
        "providers":providers,"hooks":hooks,"callerRoles":callers,"unresolved":unresolved
    });
    let bytes = serde_json::to_vec(&projected)
        .map_err(|_invalid_provider_projection| failure(Error::Invalid, "/providers"))?;
    target::read(&bytes)
        .map_err(|e| failure(Error::Invalid, e.first().map_or("", |d| d.path.as_str())))
}

// Only called after validate_plan checked exact identities, digests, roles,
// bindings and all configured hooks. Unknowns are still checked by the live
// installer. An offline target can never be presented here as authority.
pub(super) fn validate(
    site: &Installation,
    plan: &Plan,
    roles: &ServiceRoles,
    prior: bool,
) -> Result<()> {
    // This ephemeral comparison has no effective runtime file. Its local
    // revision covers only the validated exports and is never disclosed.
    let pins = cfg::sha256_uri(&serde_json::to_vec(&plan.provider_digests)?);
    let target = project(site, roles, &pins, &plan.contracts, prior).map_err(|e| e.error)?;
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

/// The configured offices that can produce this origin.
fn offices<'a>(
    site: &'a Installation,
    origin: &'a Origin,
) -> impl Iterator<Item = &'a crate::human::Config> {
    site.providers
        .values()
        .filter(move |p| Some(p.provider.as_str()) == origin.provider.as_deref())
        .filter_map(move |p| p.operations.get(origin.operation.as_ref()?))
        .flat_map(|g| g.variants.iter().flatten())
        .filter(move |v| {
            v.settings == origin.settings
                || origin
                    .alternative_settings
                    .as_ref()
                    .is_some_and(|s| s.contains(&v.settings))
        })
        .filter_map(|v| v.human.as_ref())
}

// Installation::binding and Grant::selection have already established one
// handler for the exact tuple and verified any native export pin. Reuse the
// corresponding owner validators without building clients or fetching keys.
fn component(
    site: &Installation,
    provider: &Provider,
    op: &Operation,
    choice: &crate::components::Variant,
    prior: bool,
) -> Result<Handler> {
    if let Some(pin) = &choice.function {
        return if crate::function::accepts(pin, op) {
            Ok(Handler::Independent)
        } else {
            Err(Error::Incompatible)
        };
    }
    if let Some(evidence) = &choice.evidence {
        return crate::evidence::target(evidence, op, provider.provider.as_str(), prior);
    }
    if let Some(commands) = &choice.commands {
        crate::register::commands::check_contract(commands, op, provider.provider.as_str())?;
        return Ok(Handler::Independent);
    }
    if let Some(adapter) = &choice.adapter {
        return crate::adapter::target(adapter, op);
    }
    if let Some(config) = &choice.direct_http {
        if op.activity == Activity::HttpRequest && op.http.is_none() {
            // The target snapshot cannot vouch for a project-specific request.
            return Ok(Handler::Unresolved);
        }
        let origin = provider.endpoint.as_ref().map(|url| url.to_url());
        crate::external::direct::check_contract(config, op, origin.as_ref())?;
        return Ok(Handler::Independent);
    }
    if choice.external.is_some() {
        return if op.activity == Activity::CallExternal
            && op.recovery.method == registry_flow_core::Method::Read
            && op.fixed_read().is_some()
        {
            Ok(Handler::Independent)
        } else {
            Err(Error::Incompatible)
        };
    }
    if let Some(register) = &choice.register {
        crate::register::check_contract(register, op, provider.provider.as_str())?;
        if let Some(action) = &register.action {
            if let Some(guard) = &action.approval {
                let origin = op
                    .origins
                    .get(guard.receipt.as_str())
                    .ok_or(Error::Incompatible)?;
                let mut candidates = offices(site, origin);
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
                    // The register compares the decision with the filed record.
                    || office.subject.is_none()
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
        return Ok(Handler::Independent);
    }
    if let Some(office) = &choice.human {
        office.check_operation(op)?;
        office.check_case(op)?;
        // An earlier answer counts only when it is about a filed record too.
        if op
            .requires
            .iter()
            .filter(|o| office.answers.values().any(|group| o.group == *group))
            .any(|o| offices(site, o).any(|question| question.subject.is_none()))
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
    if op.activity == Activity::RenderDocument
        || registry_flow_core::recovery::delivers(op) && op.recovery.settlement.is_some()
    {
        let config = choice.delivery.as_ref().ok_or(Error::Incompatible)?;
        crate::delivery::check_operation(config, op)?;
        return Ok(Handler::Independent);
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
    let bytes = serde_json::to_vec(target)
        .map_err(|_invalid_target_encoding| failure(Error::Invalid, "/output"))?;
    target::read(&bytes).map_err(|_invalid_target_snapshot| failure(Error::Invalid, "/output"))?;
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

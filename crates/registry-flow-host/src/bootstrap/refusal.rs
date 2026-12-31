// SPDX-License-Identifier: Apache-2.0
//! Say on the operator's command line which step does not fit, why, and what
//! to do. Only checked names and the shared rules speak here, never an
//! address, a token, a digest or a value.
use super::Site;
use crate::installation::Provider;
use registry_flow::Error;
use registry_flow_core::{recovery, FlowProvider, Kind, Plan, Process, Settings, Step};
use registry_platform_httputil::client::TokenError;
use registry_platform_yaml::Diagnostic;
use std::collections::BTreeSet;

/// A flow needs the person who applied and no service could name one. The
/// setting is in the runtime file, not in the installation.
pub(super) fn unnamed_person(error: &Error) -> Option<Diagnostic> {
    (*error == Error::PersonNotAllowed).then(|| {
        let mut problem = Diagnostic::error(
            error.to_string(),
            "/clients",
            "A flow gives something to the person who applied, and no service that starts it may name a person.",
            "Set pageCalls for the client of Session when the flow has callers.page, or mayNamePerson for the service that starts it. Add authentication.callContext.",
        );
        problem.artifact = Some(registry_flow::runtime::ENVELOPE.kind.to_owned());
        problem
    })
}

/// Why the open requests of an operation cannot go from a token to a client, or
/// back.
#[derive(Clone, Copy)]
pub(super) enum SwitchProblem {
    EarlierWithoutToken,
    NamesNobody,
    WithoutToken,
    OtherAccount,
    OtherChange,
}

fn step_path(step: &Step) -> String {
    match step.reference.split_once('.') {
        Some((alias, name)) => format!("/providers/{alias}/operations/{name}"),
        None => "/providers".into(),
    }
}

impl Site {
    /// Keep the first reason. What fails after it only follows from it.
    fn refuse(&self, error: Error, path: String, message: &str, fix: &str) -> Error {
        if error == Error::Unavailable {
            // Something could not be reached, so nothing is known to be wrong.
            return error;
        }
        let mut problem = Diagnostic::error(error.to_string(), path, message, fix);
        problem.artifact = Some(crate::installation::ENVELOPE.kind.to_owned());
        // A later refusal of the same command finds the first one here.
        let _first_reason_stays = self.refusal.set(problem);
        error
    }

    pub(super) fn refuse_contract(
        &self,
        alias: &str,
        provider: &Provider,
        bytes: &[u8],
        error: Error,
    ) -> Error {
        let path = format!("/providers/{alias}");
        if registry_platform_config::sha256_uri(bytes) != provider.expected_digest.as_str() {
            return self.refuse(
                error,
                format!("{path}/expectedDigest"),
                &format!("The contract of {alias} is not the file that was approved."),
                "Review the file, then write its digest into expectedDigest.",
            );
        }
        let found = registry_flow_core::verify_provider(
            bytes,
            provider.provider.as_str(),
            provider.expected_digest.as_str(),
        )
        .err()
        .into_iter()
        .flatten()
        .find(|d| d.finding.code.starts_with("flow.operation."));
        match found {
            Some(d) => self.refuse(error, path, &d.finding.message, &d.finding.suggested_action),
            None => self.refuse(
                error,
                path,
                &format!("The contract of {alias} cannot be used."),
                "Run flow check on the project it belongs to, then export the package again.",
            ),
        }
    }

    pub(super) fn refuse_format(&self, alias: &str, error: Error) -> Error {
        self.refuse(
            error,
            "/capabilityVersion".into(),
            &format!("The contract of {alias} has another format than this installation."),
            "Use capabilityVersion 2 with v1alpha2 contracts, and one format for all of them.",
        )
    }

    pub(super) fn refuse_operation(
        &self,
        alias: &str,
        name: &str,
        provider: &Provider,
        export: &FlowProvider,
        error: Error,
    ) -> Error {
        let path = format!("/providers/{alias}/operations/{name}");
        let grant = provider
            .operations
            .iter()
            .find(|(id, _)| id.as_str() == name);
        let variants = grant.and_then(|(_, grant)| grant.variants.as_deref());
        let Some(contract) = export.operations.get(name) else {
            return self.refuse(
                error,
                path,
                &format!("The contract of {alias} has no operation {name}."),
                "Remove the operation from the installation, or approve a contract that has it.",
            );
        };
        for op in contract {
            if let Some(found) = recovery::delivery_issue(op, name) {
                return self.refuse(error, path, &found.message, &found.fix);
            }
            if variants.is_some_and(|v| !v.iter().any(|v| v.settings == op.settings)) {
                return self.refuse(
                    error,
                    format!("{path}/variants"),
                    &format!("No variant has the settings of \"{name}\"."),
                    "Copy the settings of the contract into the variant, evidence included.",
                );
            }
        }
        self.refuse(
            error,
            path,
            &format!("The installation of \"{name}\" does not fit its contract."),
            "Compare its variants, token and time limit with the recovery and the results in the contract.",
        )
    }

    /// The steps of a package whose installation fits it as a whole. The
    /// installation itself names a difference in its connections and limits.
    pub(super) fn refuse_deployment(&self, plan: &Plan, error: Error) -> Error {
        for process in plan.processes.values() {
            for step in process
                .steps
                .values()
                .filter(|s| matches!(s.kind, Kind::User | Kind::Service))
            {
                let installed = plan.operation(step).is_some_and(|op| {
                    self.grant(&step.reference)
                        .is_ok_and(|grant| grant.variants.is_none() || grant.selection(op).is_ok())
                });
                if !installed {
                    return self.refuse(
                        error,
                        step_path(step),
                        &format!(
                            "No operation is installed for the step \"{}\".",
                            recovery::called(step)
                        ),
                        "Add the operation with a variant that has the settings of the step.",
                    );
                }
            }
        }
        self.refuse(
            error,
            String::new(),
            "The installation does not fit the package.",
            "Write a snapshot with flow-host catalogue --for-check and run flow check with --target. That names each difference.",
        )
    }

    /// Open requests are asked for with the credential that sent them.
    pub(super) fn refuse_credential(&self, alias: &str, name: &str) -> Error {
        let field = match self.account(&format!("{alias}.{name}")) {
            Some(_) => "privateKeyJwt",
            None => "tokenRef",
        };
        self.refuse(
            Error::Denied,
            format!("/providers/{alias}/operations/{name}/{field}"),
            &format!("{alias}.{name} signs in with another tokenRef or client than the earlier installation."),
            "For a new token or secret of the same account, keep the reference and put the new value behind it. For another account, let the open requests finish first and then change it. If the account changes earlier, those runs wait with account-changed until the earlier account is back.",
        )
    }

    pub(super) fn refuse_switch(&self, operation: &str, problem: SwitchProblem) -> Error {
        const KEEP: &str =
            "Keep the earlier credential until the open requests have finished. flow-host plan with the earlier installation lists them under inventory.open.";
        let (earlier, present) = match self.account(operation) {
            Some(_) => ("tokenRef", "privateKeyJwt"),
            None => ("privateKeyJwt", "tokenRef"),
        };
        let (error, message, fix) = match problem {
            SwitchProblem::EarlierWithoutToken => (
                Error::Denied,
                format!("The earlier {earlier} of {operation} gives no token, so its account cannot be compared with {present}."),
                "Put the earlier token or client back until the upgrade is applied. An earlier token may have ended.",
            ),
            SwitchProblem::NamesNobody => (
                Error::Denied,
                format!("The token of the earlier {earlier} of {operation} does not name its account, so it cannot be compared with {present}."),
                KEEP,
            ),
            SwitchProblem::WithoutToken => (
                Error::NoToken,
                format!("The {present} of {operation} gives no token, so its account cannot be compared with the earlier {earlier}."),
                "Check the token file, or the sign-in service, the client and its key. Then run the command again.",
            ),
            SwitchProblem::OtherAccount => (
                Error::Denied,
                format!("The {present} of {operation} is another account than the earlier {earlier}."),
                KEEP,
            ),
            SwitchProblem::OtherChange => (
                Error::Denied,
                format!("{operation} goes from {earlier} to {present} and changes something else too."),
                "While requests are open, change only the credential of the operation. Leave its other members and those of its provider as they are, and change them in another upgrade. Also keep how they are written, for example an expression such as ${NAME}.",
            ),
        };
        let (alias, name) = operation.split_once('.').unwrap_or((operation, ""));
        let path = format!("/providers/{alias}/operations/{name}/{present}");
        self.refuse(error, path, &message, fix)
    }

    /// A step whose owner cannot be used now. `missing` is why it has no token.
    pub(super) fn unusable(
        &self,
        operation: &str,
        error: &Error,
        missing: Option<TokenError>,
    ) -> Diagnostic {
        let client = self.account(operation).is_some();
        let (message, fix) = match (missing, error) {
            (Some(_), _) if !client => (
                format!("The token of {operation} cannot be read."),
                "Put a token behind its tokenRef, then run the command again.",
            ),
            (Some(cause), _) if crate::no_token(cause) == Error::Unavailable => (
                format!("{operation} gets no token, because the sign-in service gives no usable answer."),
                "Check the sign-in service and the way to it, then run the command again.",
            ),
            (Some(cause), _) => (
                format!("{operation} gets no token: {cause}."),
                "Check the client, its key and its scopes at the sign-in service, then run the command again.",
            ),
            (None, Error::Denied) if client => (
                format!("The owner of {operation} does not allow the client what the step needs."),
                "Check the access profile and the grants of the client at the owner.",
            ),
            (None, Error::Denied) => (
                format!("The owner of {operation} does not allow the token behind its tokenRef what the step needs."),
                "If the token has ended, put a fresh one there. Otherwise check the access profile and the grants of its account at the owner.",
            ),
            (None, Error::Unavailable) => (
                format!("The owner of {operation} gives no usable answer."),
                "Check that the owner runs and can be reached, then run the command again.",
            ),
            (None, _) => (
                format!("{operation} does not fit what its owner offers now."),
                "Compare the approved contract and the access profile with the definitions at the owner.",
            ),
        };
        let (alias, name) = operation.split_once('.').unwrap_or((operation, ""));
        let path = format!("/providers/{alias}/operations/{name}");
        let mut problem = Diagnostic::error(error.to_string(), path, message, fix);
        problem.artifact = Some(crate::installation::ENVELOPE.kind.to_owned());
        problem
    }

    /// A step whose list of people or addresses cannot be used.
    pub(super) fn unusable_file(&self, operation: &str, error: &Error) -> Diagnostic {
        let (alias, name) = operation.split_once('.').unwrap_or((operation, ""));
        let message = match error {
            Error::Unavailable => format!("The directory of {operation} cannot be read."),
            _ => format!("The directory of {operation} does not fit its step."),
        };
        Diagnostic::error(
            error.to_string(),
            format!("/providers/{alias}/operations/{name}"),
            message,
            "Check the file behind entriesRef, its digest in entriesDigest, the entry that the step selects and its address. Then start again.",
        )
    }

    /// A variant that no step selects would be a grant without a use.
    pub(super) fn refuse_unused(&self, used: &BTreeSet<(&String, &Settings)>) -> Error {
        for (alias, provider) in &self.config.providers {
            for (name, grant) in &provider.operations {
                let reference = format!("{alias}.{name}");
                let unused = grant
                    .variants
                    .iter()
                    .flatten()
                    .any(|v| !used.contains(&(&reference, &v.settings)));
                if unused {
                    return self.refuse(
                        Error::Incompatible,
                        format!("/providers/{alias}/operations/{name}/variants"),
                        &format!("A variant of {reference} has settings that no step uses."),
                        "Remove the variant, or give it the settings of a step.",
                    );
                }
            }
        }
        Error::Incompatible
    }

    pub(super) fn refuse_step(
        &self,
        plan: &Plan,
        process: &Process,
        step: &Step,
        error: Error,
    ) -> Error {
        let path = step_path(step);
        let found = recovery::step_issue(plan, process, step).or_else(|| {
            plan.operation(step)
                .and_then(|op| recovery::delivery_issue(op, recovery::called(step)))
        });
        let config = plan.operation(step).and_then(|op| {
            let variant = self.grant(&step.reference).ok()?.selection(op).ok()?;
            Some((op, variant.delivery.as_ref()))
        });
        let label = recovery::called(step);
        match (found, config) {
            (Some(found), _) => self.refuse(error, path, &found.message, &found.fix),
            (None, Some((op, None))) if recovery::delivers(op) => {
                self.refuse(
                    error,
                    path,
                    &format!("\"{label}\" makes, stores or opens a document or sends a message, and its variant does not say how."),
                    "Add delivery to the variant.",
                )
            }
            (None, Some((op, Some(delivery)))) if delivery.lacks_reports(op) => self.refuse(
                error,
                path,
                &format!("\"{label}\" waits for a delivery report, and this transport gives none."),
                "Use the transport sms-reports, or evidence accepted in the step.",
            ),
            (None, Some((op, Some(delivery))))
                if plan.composition.is_some() && delivery.reader_problem(op).is_some() =>
            {
                let (message, fix) = delivery.reader_problem(op).unwrap_or_default();
                self.refuse(error, path, &format!("\"{label}\" {message}"), fix)
            }
            (None, Some((op, Some(delivery)))) if delivery.misses_the_address(op, step) => self.refuse(
                error,
                path,
                &format!("\"{label}\" writes an address that this transport does not reach."),
                "Write an email address for smtp or email, or a number like +15555550100 for sms or sms-reports.",
            ),
            (None, Some((op, Some(delivery)))) if !delivery.fills_every_value(op) => self.refuse(
                error,
                path,
                &format!("The template of \"{label}\" does not get the values of the step."),
                &format!(
                    "Leave out data if the names are the same. Otherwise map each of: {}.",
                    recovery::same_names(op).cloned().collect::<Vec<_>>().join(", ")
                ),
            ),
            _ => self.refuse(
                error,
                path,
                &format!("The installation does not fit the step \"{}\".", recovery::called(step)),
                "Compare its variant with the step: settings, mapped fields, roles and approved package.",
            ),
        }
    }
}

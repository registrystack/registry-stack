// SPDX-License-Identifier: Apache-2.0
//! Check the profile's Action grant against the pinned display contract.
use super::{captured_native_file, BregctlLaunch, PairingFailure};
use anyhow::{Context, Result};
use registry_casework_breg::BregContextExport;
use registry_casework_core::{CaseworkProject, ReviewContextPolicy, ReviewContextProviderPolicy};
use registry_platform_config::VerifiedPackage;
use registry_platform_yaml::{Decoded, NodeValue, Reader, Related, Report, Severity, Source};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeSet, path::Path, process::Command};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Permission {
    profile_id: String,
    actor_kind: Option<String>,
    operations: Vec<String>,
    readable_context_fields: BTreeSet<String>,
}

pub(super) struct Access<'a> {
    package: &'a Path,
    verified: &'a VerifiedPackage,
    actions: Vec<Value>,
}

impl<'a> Access<'a> {
    pub(super) fn explain(
        package: &'a Path,
        verified: &'a VerifiedPackage,
        bregctl: &Path,
    ) -> Result<Self> {
        let output = Command::new(bregctl)
            .args(["--format", "json", "explain", "access", "--package"])
            .arg(package)
            .output()
            .with_context(|| BregctlLaunch {
                path: bregctl.to_owned(),
                operation: "explaining the native BReg package",
            })?;
        if !output.status.success() {
            return Err(crate::child_report_failure(
                output.status,
                PairingFailure::AccessRefused,
            ));
        }
        let mut report: Value =
            serde_json::from_slice(&output.stdout).map_err(|_| PairingFailure::AccessRefused)?;
        if report["ok"] != true
            || report["command"] != "explain"
            || report["explanation"]["kind"] != "BRegAccessExplanation"
            || report["explanation"]["apiVersion"]
                != "id.registrystack.org/formats/breg/access-explanation/v2"
        {
            return Err(PairingFailure::AccessRefused.into());
        }
        if report["packageDigest"].as_str() != Some(verified.digest()) {
            return Err(PairingFailure::PackageChanged.into());
        }
        let Some(Value::Array(actions)) = report
            .pointer_mut("/explanation/actions/actions")
            .map(Value::take)
        else {
            return Err(PairingFailure::AccessRefused.into());
        };
        Ok(Self {
            package,
            verified,
            actions,
        })
    }

    pub(super) fn check(
        &self,
        project: &Decoded<CaseworkProject>,
        provider: &ReviewContextProviderPolicy,
        export: &BregContextExport,
        session: Option<&str>,
        findings: &mut Report,
    ) -> Result<()> {
        let action = export.action_id.as_str();
        let selected = self
            .actions
            .iter()
            .find(|a| a["id"] == action)
            .ok_or(PairingFailure::AccessRefused)?;
        let permissions = selected
            .pointer("/execution/proposal/permissions")
            .and_then(Value::as_array)
            .ok_or(PairingFailure::AccessRefused)?;
        let permissions = permissions
            .iter()
            .map(Permission::deserialize)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PairingFailure::AccessRefused)?;
        let mut grants = permissions.into_iter().filter(|p| {
            matches!(p.actor_kind.as_deref(), None | Some("human"))
                && p.operations.iter().any(|op| op == "get-review-context")
                && session.is_none_or(|id| id == p.profile_id)
        });
        let Some(grant) = grants.next() else {
            return Ok(());
        };
        if grants.next().is_some() {
            return Ok(());
        }
        for review in &project.value.review_policies {
            if !matches!(&review.context, ReviewContextPolicy::CurrentSource { provider: id, .. } if id == &provider.id)
            {
                continue;
            }
            let missing = review.display_schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|name| !grant.readable_context_fields.contains(*name))
                .collect::<BTreeSet<_>>();
            if missing.is_empty() {
                continue;
            }
            let profile = &grant.profile_id;
            let names = missing.into_iter().collect::<Vec<_>>().join(", ");
            let schema = format!("/reviewPolicies/{}/displaySchema", review.id);
            let doc = &project.document;
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error, "casework.provider-pair.required-context-fields-unreadable",
                &format!("{schema}/required"),
                &format!("BReg profile {profile} cannot read required display fields for Action {action}: {names}"),
                "Grant the fields approved for this reviewer to the profile, or change the BReg review context, rebuild the BReg package and pair again.",
            );
            if let Some(reference) = doc.root().pointer(&format!("{schema}/$ref")) {
                let reference = reference.to_json_value();
                let file = Path::new(doc.file()).with_file_name(
                    reference
                        .as_str()
                        .context("expected a local schema reference")?,
                );
                // The policy and export pin identical bytes. Locate the JSON
                // member without reopening a mutable project file.
                let file = file.display().to_string();
                let schema = Reader::new(&file)
                    .scan(export.schema_bytes.as_bytes())?
                    .context("expected a display schema")?;
                let at = schema
                    .pointer("/required")
                    .context("expected required display fields")?
                    .span
                    .start;
                diagnostic.artifact = None;
                diagnostic.path = "/required".into();
                diagnostic.source = Some(Source {
                    file,
                    line: Some(at.line),
                    column: Some(at.column),
                });
            }
            diagnostic
                .related
                .push(self.grant_location(profile, action)?);
            findings.push(diagnostic);
        }
        Ok(())
    }

    // Locate the authored list entry by Action, since the compiled permission
    // inventory is ordered independently. Only the explanation supplies grants.
    fn grant_location(&self, profile: &str, action: &str) -> Result<Related> {
        let relative = "source/registry.yaml";
        let file = self.package.join(relative).display().to_string();
        let bytes = captured_native_file(self.package, self.verified, relative)?;
        let root = Reader::new(&file)
            .scan(&bytes)?
            .ok_or(PairingFailure::AccessRefused)?;
        let path = format!("/accessProfiles/{profile}/permissions/proposals");
        let Some(NodeValue::Sequence(entries)) = root.pointer(&path).map(|n| &n.value) else {
            return Err(PairingFailure::AccessRefused.into());
        };
        let (index, entry) = entries
            .iter()
            .enumerate()
            .find(|(_, entry)| {
                let permission = entry.to_json_value();
                permission["action"] == action
                    && permission["operations"]
                        .as_array()
                        .is_some_and(|ops| ops.iter().any(|op| op == "get-review-context"))
            })
            .ok_or(PairingFailure::AccessRefused)?;
        let at = entry
            .get("readableContextFields")
            .map_or(entry.span, |e| e.value.span)
            .start;
        Ok(Related {
            file,
            line: Some(at.line),
            column: Some(at.column),
            path: format!("{path}/{index}/readableContextFields"),
            message: "The Action's review permission selects the fields the profile can read."
                .into(),
        })
    }
}

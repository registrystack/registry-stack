// SPDX-License-Identifier: Apache-2.0
//! The BReg facts the development runner reads from `bregctl explain`, the
//! owning tool's published description of a project. The runner never compiles
//! a BReg project itself.

use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::atomic::AtomicBool,
};

use super::refusal_steps::BregRules;

type ReviewStatusScopes = BTreeMap<(String, String, String), BTreeSet<String>>;

/// What `bregctl explain access` and `bregctl explain model` report about one
/// project, limited to the members the runner needs.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct BregFacts {
    /// The principal claims the access profiles select.
    pub principal_claims: BTreeSet<String>,
    pub purpose_required: bool,
    /// Every client the project names: requesters and consent recipients.
    pub named_clients: BTreeSet<String>,
    pub requires_postgis: bool,
    /// Whether any record type declares an encrypted field.
    pub encrypts_fields: bool,
    pub access_profiles: BTreeSet<String>,
    /// Profiles whose only permissions are exact Record lookups.
    pub evidence_lookup_profiles: BTreeSet<String>,
    pub actions: BTreeSet<String>,
    pub review_authorities: BTreeSet<String>,
    /// Required scopes for compiled status grants, keyed by Action, review authority, and profile.
    pub review_status_scopes: ReviewStatusScopes,
    /// The clients each status profile names. A profile that names none
    /// admits every client.
    pub review_status_clients: BTreeMap<String, BTreeSet<String>>,
    /// Profiles granting current review context, keyed by Action.
    pub review_context_profiles: ReviewContextProfiles,
    /// Published readable context fields, keyed by Action and human-eligible profile.
    pub review_context_fields: ReviewContextFields,
    /// The profiles holding each read grant, keyed by statistical dataset.
    pub statistical_datasets: BTreeMap<String, StatisticalReaders>,
    /// The declared rules a journey step can show being refused.
    pub rules: BregRules,
}

/// The access profiles that hold each read grant on one statistical dataset.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct StatisticalReaders {
    pub read_live: BTreeSet<String>,
    pub read_exact: BTreeSet<String>,
    pub read_releases: BTreeSet<String>,
}

/// The owning tool refused the project. `findings` carries its own diagnostics
/// and `actions` its suggested actions.
#[derive(Debug, thiserror::Error)]
#[error("{findings}")]
pub(super) struct InvalidBregProject {
    pub findings: String,
    pub actions: String,
}

/// Reads the owning explanations, reusing the access report if role resolution read it.
pub(super) fn breg_facts(
    bregctl: &Path,
    project: &Path,
    access: Option<&Value>,
    terminate: &AtomicBool,
) -> Result<BregFacts> {
    let own_access;
    let access = match access {
        Some(access) => access,
        None => {
            own_access = explain(bregctl, "access", project, terminate)?;
            &own_access
        }
    };
    let model = explain(bregctl, "model", project, terminate)?;
    facts_from_reports(access, &model)
}

fn explain(bregctl: &Path, view: &str, project: &Path, terminate: &AtomicBool) -> Result<Value> {
    let (status, report) = super::products::tool_report(
        bregctl,
        "bregctl",
        "explain",
        &[view.as_ref(), project.as_os_str()],
        terminate,
    )?;
    if status.success() && report["ok"] == true {
        return Ok(report);
    }
    Err(InvalidBregProject {
        findings: findings(&report),
        actions: suggested_actions(&report),
    }
    .into())
}

fn diagnostics(report: &Value) -> impl Iterator<Item = &Value> {
    report["diagnostics"].as_array().into_iter().flatten()
}

/// The diagnostics the tool printed, each at its source location when it has
/// one and at its project path when it does not.
fn findings(report: &Value) -> String {
    diagnostics(report)
        .map(|diagnostic| {
            let location = match (
                diagnostic["source"]["file"].as_str(),
                diagnostic["source"]["line"].as_u64(),
                diagnostic["source"]["column"].as_u64(),
            ) {
                (Some(file), Some(line), Some(column)) => format!("{file}:{line}:{column}"),
                (Some(file), Some(line), None) => format!("{file}:{line}"),
                (Some(file), None, _) => file.to_owned(),
                (None, ..) => format!(
                    "registry.yaml {}",
                    diagnostic["path"].as_str().unwrap_or_default()
                ),
            };
            format!(
                "{location}: {}",
                diagnostic["message"]
                    .as_str()
                    .unwrap_or_default()
                    .trim_end_matches('.')
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn suggested_actions(report: &Value) -> String {
    diagnostics(report)
        .filter_map(|diagnostic| diagnostic["suggestedAction"].as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn facts_from_reports(access: &Value, model: &Value) -> Result<BregFacts> {
    let access = &access["explanation"];
    let model = &model["explanation"];
    let contract = &access["claimContract"];
    let mut named_clients = strings(&contract["requesterClients"])
        .context("bregctl explain access did not report claimContract.requesterClients")?;
    // `consent` is null when the project declares no consent.
    for client in access["consent"]["clients"]
        .as_array()
        .into_iter()
        .flatten()
    {
        named_clients.insert(
            client["client"]
                .as_str()
                .context("a bregctl explain access consent client has no client")?
                .to_owned(),
        );
    }
    let encrypts_fields = model["recordTypes"]
        .as_array()
        .context("bregctl explain model did not report recordTypes")?
        .iter()
        .try_fold(false, |found, record| {
            Ok::<_, anyhow::Error>(
                found
                    || record["fields"]
                        .as_array()
                        .context("a bregctl explain model record type has no fields")?
                        .iter()
                        .any(|field| field["encrypted"] == true),
            )
        })?;
    let ReviewPermissions {
        status_scopes: review_status_scopes,
        status_clients: review_status_clients,
        context_profiles: review_context_profiles,
        context_fields: review_context_fields,
    } = review_permissions(access)?;
    Ok(BregFacts {
        principal_claims: strings(&contract["principalClaims"])
            .context("bregctl explain access did not report claimContract.principalClaims")?,
        purpose_required: contract["purposeRequired"]
            .as_bool()
            .context("bregctl explain access did not report claimContract.purposeRequired")?,
        named_clients,
        requires_postgis: model["requiresPostgis"]
            .as_bool()
            .context("bregctl explain model did not report requiresPostgis")?,
        encrypts_fields,
        access_profiles: ids(model, "accessProfiles")?,
        evidence_lookup_profiles: evidence_lookup_profiles(access),
        actions: ids(model, "actions")?,
        review_authorities: ids(model, "reviewAuthorities")?,
        review_status_scopes,
        review_status_clients,
        review_context_profiles,
        review_context_fields,
        statistical_datasets: statistical_readers(access)?,
        rules: BregRules::from_reports(access, model)?,
    })
}

/// The read grants of each published dataset. A project without datasets
/// publishes none, so a statistics route names no dataset it can read.
fn statistical_readers(access: &Value) -> Result<BTreeMap<String, StatisticalReaders>> {
    let mut datasets = BTreeMap::new();
    for dataset in access["statisticalDatasets"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let id = dataset["dataset"]
            .as_str()
            .context("an explained BReg statistical dataset has no dataset ID")?;
        let readers = |member: &str| {
            strings(&dataset[member]).with_context(|| {
                format!("the explained BReg statistical dataset {id} has no {member} list")
            })
        };
        let readers = StatisticalReaders {
            read_live: readers("readLive")?,
            read_exact: readers("readExact")?,
            read_releases: readers("readReleases")?,
        };
        ensure!(
            datasets.insert(id.to_owned(), readers).is_none(),
            "bregctl explain access repeated the statistical dataset {id}"
        );
    }
    Ok(datasets)
}

fn evidence_lookup_profiles(access: &Value) -> BTreeSet<String> {
    fn entries(value: &Value) -> impl Iterator<Item = &Value> {
        value.as_array().into_iter().flatten()
    }

    let mut lookup = BTreeSet::new();
    let mut other = BTreeSet::new();
    for profile in entries(&access["recordTypes"]).flat_map(|record| entries(&record["profiles"])) {
        let Some(id) = profile["id"].as_str() else {
            continue;
        };
        if profile["operations"] == serde_json::json!(["lookup"])
            && profile["lookups"].as_array().is_some_and(|lookups| {
                !lookups.is_empty()
                    && lookups
                        .iter()
                        .all(|lookup| lookup["valueOrigin"] == "request")
            })
            && entries(&profile["readPaths"]).next().is_none()
        {
            lookup.insert(id.to_owned());
        } else {
            other.insert(id);
        }
    }
    let datasets = entries(&access["statisticalDatasets"])
        .flat_map(|dataset| entries(&dataset["accessProfiles"]));
    let actions = entries(&access["actions"]["actions"]).flat_map(|action| {
        entries(&action["permissions"])
            .chain(entries(&action["execution"]["proposal"]["permissions"]))
    });
    other.extend(datasets.filter_map(|profile| profile["id"].as_str()));
    other.extend(actions.filter_map(|profile| profile["profileId"].as_str()));
    lookup.retain(|id| !other.contains(id.as_str()));
    lookup
}

type ReviewContextProfiles = BTreeMap<String, BTreeSet<String>>;
type ReviewContextFields = BTreeMap<(String, String), BTreeSet<String>>;

#[derive(Default)]
struct ReviewPermissions {
    status_scopes: ReviewStatusScopes,
    status_clients: BTreeMap<String, BTreeSet<String>>,
    context_profiles: ReviewContextProfiles,
    context_fields: ReviewContextFields,
}

fn review_permissions(access: &Value) -> Result<ReviewPermissions> {
    let mut found = ReviewPermissions::default();
    for action in access["actions"]["actions"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for permission in action["execution"]["proposal"]["permissions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let permits = |operation: &str| {
                permission["operations"]
                    .as_array()
                    .is_some_and(|operations| operations.iter().any(|op| op == operation))
            };
            let status_authority = permission["reviewAuthority"]
                .as_str()
                .filter(|_| permits("get-review-status"));
            let reads_context = permits("get-review-context");
            if status_authority.is_none() && !reads_context {
                continue;
            }
            let action = action["id"]
                .as_str()
                .context("an explained BReg Action has no ID")?;
            let profile = permission["profileId"]
                .as_str()
                .context("an explained BReg review permission has no profile")?;
            let human_context = reads_context
                && permission["actorKind"]
                    .as_str()
                    .is_none_or(|kind| kind == "human");
            if reads_context {
                found
                    .context_profiles
                    .entry(action.to_owned())
                    .or_default()
                    .insert(profile.to_owned());
            }
            if human_context {
                let fields = strings(&permission["readableContextFields"]).context(
                    "an explained BReg review permission has no readableContextFields list",
                )?;
                ensure!(
                    found
                        .context_fields
                        .insert((action.to_owned(), profile.to_owned()), fields)
                        .is_none(),
                    "bregctl explain access returned duplicate human review permissions"
                );
            }
            if let Some(authority) = status_authority {
                let scopes = strings(&permission["requiredScopes"])
                    .context("an explained BReg status grant has no required scope list")?;
                let clients = strings(&permission["requesterClients"])
                    .context("an explained BReg status grant has no requester client list")?;
                found.status_scopes.insert(
                    (action.to_owned(), authority.to_owned(), profile.to_owned()),
                    scopes,
                );
                found.status_clients.insert(profile.to_owned(), clients);
            }
        }
    }
    Ok(found)
}

fn strings(value: &Value) -> Option<BTreeSet<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn ids(model: &Value, member: &str) -> Result<BTreeSet<String>> {
    model[member]
        .as_array()
        .with_context(|| format!("bregctl explain model did not report {member}"))?
        .iter()
        .map(|entry| {
            entry["id"]
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("a bregctl explain model {member} entry has no ID"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    /// The members of `bregctl explain access` and `explain model` the runner
    /// reads, as the tool prints them for the reviewed-evidence acceptance
    /// project (other members elided).
    fn reports() -> (Value, Value) {
        let access = json!({
            "ok": true, "command": "explain", "status": "complete",
            "explanation": {
                "claimContract": {
                    "directClaims": {}, "principalClaims": ["registry_principal"],
                    "purposeRequired": true,
                    "requesterClients": ["applier", "context-status", "staff"]
                },
                "consent": {"clients": [{"client": "recipient", "other": 1}]},
                "actions": {"actions": [{
                    "id": "correct-status",
                    "execution": {"mode": "proposal", "proposal": {"permissions": [
                        {"profileId": "operator", "operations": ["get"]},
                        {"profileId": "reviewer", "operations": ["get-review-status", "get-review-context"],
                         "readableContextFields": ["summary", "supportingDocument"]},
                        {"profileId": "service-reader", "actorKind": "service",
                         "operations": ["get-review-context"], "readableContextFields": ["summary"]},
                        {"profileId": "status-reader", "reviewAuthority": "casework",
                         "operations": ["get-review-status"], "requiredScopes": ["read-status"],
                         "requesterClients": ["context-status"]}
                    ]}}
                }]}
            }
        });
        let model = json!({
            "ok": true, "command": "explain", "status": "complete",
            "explanation": {
                "requiresPostgis": true,
                "accessProfiles": [{"id": "operator"}, {"id": "reviewer"}],
                "actions": [{"id": "correct-status"}],
                "reviewAuthorities": [{"id": "casework"}],
                "recordTypes": [
                    {"id": "plain", "fields": [{"id": "code", "encrypted": false}]},
                    {"id": "secret", "fields": [
                        {"id": "a", "encrypted": false}, {"id": "b", "encrypted": true}
                    ]}
                ]
            }
        });
        (access, model)
    }

    #[test]
    fn facts_come_from_the_published_explain_members() {
        let (access, model) = reports();
        assert_eq!(
            facts_from_reports(&access, &model).unwrap(),
            BregFacts {
                principal_claims: set(&["registry_principal"]),
                purpose_required: true,
                named_clients: set(&["applier", "context-status", "recipient", "staff"]),
                requires_postgis: true,
                encrypts_fields: true,
                access_profiles: set(&["operator", "reviewer"]),
                evidence_lookup_profiles: BTreeSet::new(),
                actions: set(&["correct-status"]),
                review_authorities: set(&["casework"]),
                review_context_profiles: BTreeMap::from([(
                    "correct-status".to_owned(),
                    set(&["reviewer", "service-reader"])
                )]),
                review_context_fields: BTreeMap::from([(
                    ("correct-status".to_owned(), "reviewer".to_owned()),
                    set(&["summary", "supportingDocument"])
                )]),
                review_status_clients: BTreeMap::from([(
                    "status-reader".to_owned(),
                    set(&["context-status"])
                )]),
                review_status_scopes: BTreeMap::from([(
                    (
                        "correct-status".to_owned(),
                        "casework".to_owned(),
                        "status-reader".to_owned()
                    ),
                    set(&["read-status"]),
                )]),
                rules: BregRules::from_reports(&access["explanation"], &model["explanation"])
                    .unwrap(),
                statistical_datasets: BTreeMap::new(),
            }
        );
    }

    #[test]
    fn statistical_readers_come_from_each_published_dataset() {
        let (mut access, model) = reports();
        access["explanation"]["statisticalDatasets"] = json!([{
            "dataset": "births", "accessProfiles": [{"id": "analyst"}],
            "readLive": ["analyst"], "readExact": [], "publish": ["publisher"],
            "readReleases": ["analyst", "publisher", "reader"]
        }]);
        let facts = facts_from_reports(&access, &model).unwrap();
        assert_eq!(
            facts.statistical_datasets,
            BTreeMap::from([(
                "births".to_owned(),
                StatisticalReaders {
                    read_live: set(&["analyst"]),
                    read_exact: BTreeSet::new(),
                    read_releases: set(&["analyst", "publisher", "reader"]),
                }
            )])
        );
        access["explanation"]["statisticalDatasets"][0]
            .as_object_mut()
            .unwrap()
            .remove("readExact");
        let error = facts_from_reports(&access, &model).unwrap_err().to_string();
        assert!(error.contains("births has no readExact list"), "{error}");
    }

    #[test]
    fn evidence_source_profile_has_only_request_selected_lookups() {
        let lookup = serde_json::json!({"id": "source", "operations": ["lookup"],
            "lookups": [{"selector": "by-code", "valueOrigin": "request"}]});
        let mut access = serde_json::json!({"recordTypes": [{"profiles": [lookup]}]});
        assert_eq!(evidence_lookup_profiles(&access), set(&["source"]));
        access["actions"] =
            serde_json::json!({"actions": [{"permissions": [{"profileId": "source"}]}]});
        assert!(evidence_lookup_profiles(&access).is_empty());
        access["actions"] = Value::Null;
        access["statisticalDatasets"] = serde_json::json!([{"accessProfiles": [{"id": "source"}]}]);
        assert!(evidence_lookup_profiles(&access).is_empty());
        access["statisticalDatasets"] = Value::Null;
        access["recordTypes"][0]["profiles"][0]["operations"] =
            serde_json::json!(["lookup", "patch"]);
        assert!(evidence_lookup_profiles(&access).is_empty());
        access["recordTypes"][0]["profiles"][0]["operations"] = serde_json::json!(["lookup"]);
        access["recordTypes"][0]["profiles"][0]["lookups"][0]["valueOrigin"] =
            serde_json::json!("verified-claim");
        assert!(evidence_lookup_profiles(&access).is_empty());
    }

    #[test]
    fn absent_consent_and_plain_fields_report_no_extra_clients_or_encryption() {
        let (mut access, mut model) = reports();
        access["explanation"]["consent"] = Value::Null;
        model["explanation"]["recordTypes"] = json!([{"fields": [{"encrypted": false}]}]);
        let facts = facts_from_reports(&access, &model).unwrap();
        assert_eq!(
            facts.named_clients,
            set(&["applier", "context-status", "staff"])
        );
        assert!(!facts.encrypts_fields);
    }

    #[test]
    fn a_missing_member_is_an_error_naming_it() {
        let (access, mut model) = reports();
        model["explanation"]
            .as_object_mut()
            .unwrap()
            .remove("requiresPostgis");
        let error = facts_from_reports(&access, &model).unwrap_err().to_string();
        assert!(error.contains("requiresPostgis"), "{error}");
    }

    #[test]
    fn findings_use_the_tools_own_locations_and_messages() {
        let report = json!({"ok": false, "diagnostics": [
            {"message": "no closing bracket.", "path": "/a", "suggestedAction": "Fix it.",
             "source": {"file": "/p/registry.yaml", "line": 3, "column": 1}},
            {"message": "bad path", "path": "/b", "suggestedAction": "Fix it."}
        ]});
        assert_eq!(
            findings(&report),
            "/p/registry.yaml:3:1: no closing bracket; registry.yaml /b: bad path"
        );
        assert_eq!(suggested_actions(&report), "Fix it.");
    }
}

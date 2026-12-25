// SPDX-License-Identifier: Apache-2.0
//! Compare the BReg Action contracts that open runs, the active packages and
//! the packages of the runtime file hold with the ones that BReg offers now, or
//! that a new BReg project generates.
//! Coordinator counts its own runs. It learns nothing about them from BReg and
//! tells BReg nothing.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use registry_breg_client::{BRegActionMode, BRegMetadata};
use registry_platform_config::PackageConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    adapters::HttpAdapters,
    breg_action::{current_action, ActionContract, ContractMismatch},
    definition::Workflow,
    deployment::{load_package, LoadedPackage, Workflows},
    protocol::CallOutcome,
    runtime::{Product, RuntimeConfig},
    store::Store,
    CoordinatorError, Result,
};

/// The largest `action-contracts.json` that is read.
const MAXIMUM_EXPORT_BYTES: u64 = 16 * 1024 * 1024;

/// What the report cannot see. It is part of every report.
const NOT_CHECKED: [&str; 7] = [
    "Whether runs would go on over a difference from a contracts file. Only the running register says from which earlier revisions an Action continues.",
    "A command that a run prepared under a register from which the current one does not continue. The run stops with prepared-command-mismatch, also if the Action is equal.",
    "A field added to a record type. A run that reads a record under an imported contract stops with invalid-response once the field has a value.",
    "Changes outside Actions, such as a removed field, another record type or a stricter permission.",
    "An Action with the same revision whose data condition now refuses.",
    "Open Proposals. bregctl plan counts those.",
    "A late decision that is recorded after its run has ended.",
];

/// One call of an Action, with the contract that is saved for it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ActionUse {
    workflow: String,
    connection: String,
    action: String,
    revision: String,
    proposal: bool,
    step: String,
}

/// The packages that hold one call, and the open runs that could still reach it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct OpenRuns {
    pub active: bool,
    pub runtime_file: bool,
    pub runs: u64,
    pub at_step: u64,
    pub oldest: Option<DateTime<Utc>>,
    /// Runs at this call that stopped because the register differed.
    pub stopped: u64,
    pub oldest_stop: Option<DateTime<Utc>>,
}

/// Where one open run stands.
pub(crate) struct OpenRun<'a> {
    pub step: &'a str,
    pub admitted: DateTime<Utc>,
    /// Whether it stopped because the register differed, and since when.
    pub stopped: bool,
    pub stopped_since: Option<DateTime<Utc>>,
}

fn earlier(known: Option<DateTime<Utc>>, other: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    known.into_iter().chain(other).min()
}

/// The open runs by the calls that they could still reach.
#[derive(Debug, Default)]
pub(crate) struct ActionRuns {
    pub uses: BTreeMap<ActionUse, OpenRuns>,
    /// Open runs whose definition this version cannot read.
    pub unreadable: u64,
}

impl ActionRuns {
    /// Count one run at every call that it could still reach from its step.
    pub(crate) fn add(&mut self, workflow: &Workflow, run: &OpenRun<'_>) {
        for used in uses(workflow, Some(run.step)) {
            let at_step = used.step == run.step;
            let open = self.uses.entry(used).or_default();
            open.runs += 1;
            open.at_step += u64::from(at_step);
            open.oldest = earlier(open.oldest, Some(run.admitted));
            if at_step && run.stopped {
                open.stopped += 1;
                open.oldest_stop = earlier(open.oldest_stop, run.stopped_since);
            }
        }
    }
}

/// The calls that a run at `step` could still reach, or all calls.
fn uses(workflow: &Workflow, step: Option<&str>) -> BTreeSet<ActionUse> {
    workflow
        .action_calls(step)
        .into_iter()
        .map(|(step, connection, contract)| ActionUse {
            workflow: workflow.id.clone(),
            connection: connection.to_owned(),
            action: contract.action_id.clone(),
            revision: contract.action_revision.clone(),
            proposal: contract.mode == BRegActionMode::Proposal,
            step: step.to_owned(),
        })
        .collect()
}

/// The active packages and those of the runtime file. An operator can prepare
/// a runtime file whose packages are not active yet, and the next case still
/// starts on the active one.
pub(crate) struct Packages {
    active: BTreeMap<String, String>,
    runtime_file: BTreeMap<String, Arc<LoadedPackage>>,
    /// Active packages that the runtime file does not name.
    given: BTreeMap<String, LoadedPackage>,
}

impl Packages {
    pub(crate) fn read(
        active: BTreeMap<String, String>,
        runtime_file: &Workflows,
        directories: &[PathBuf],
    ) -> Result<Self> {
        let mut given = BTreeMap::new();
        for root in directories {
            let package = load_package(&PackageConfig {
                root: root.clone(),
                expected_digest: None,
            })?;
            let workflow = package.definition.workflow.id.clone();
            if active.get(&workflow) != Some(&package.digest) {
                return Err(CoordinatorError::new(
                    "action-active-package",
                    format!("the given package of workflow {workflow} is not the active one"),
                )
                .suggest("Run check-actions without --active-package. Its report has the activePackageDigest of each workflow. Name the directory of the package with that digest."));
            }
            given.insert(workflow, package);
        }
        Ok(Self {
            active,
            runtime_file: runtime_file
                .iter()
                .map(|(workflow, package)| (workflow.clone(), package.clone()))
                .collect(),
            given,
        })
    }

    /// Whether the runtime file or an option gives the active package.
    fn active_is_read(&self, workflow: &str) -> bool {
        let digest = self.active.get(workflow);
        self.given.contains_key(workflow)
            || self.runtime_file.get(workflow).map(|p| &p.digest) == digest
    }

    fn add_to(&self, open: &mut ActionRuns) {
        for (workflow, package) in &self.runtime_file {
            let active = self.active.get(workflow) == Some(&package.digest);
            for used in uses(&package.definition.workflow, None) {
                let line = open.uses.entry(used).or_default();
                line.runtime_file = true;
                line.active |= active;
            }
        }
        for package in self.given.values() {
            for used in uses(&package.definition.workflow, None) {
                open.uses.entry(used).or_default().active = true;
            }
        }
    }

    /// One line for each workflow, and whether every active package was read.
    fn lines(&self) -> (Vec<Value>, bool) {
        let workflows: BTreeSet<_> = self.active.keys().chain(self.runtime_file.keys()).collect();
        let mut all = true;
        let lines = workflows
            .into_iter()
            .map(|workflow| {
                let mut line = json!({"workflow": workflow});
                if let Some(digest) = self.active.get(workflow) {
                    let read = self.active_is_read(workflow);
                    all &= read;
                    line["activePackageDigest"] = json!(digest);
                    line["activePackageCompared"] = json!(read);
                }
                if let Some(package) = self.runtime_file.get(workflow) {
                    line["runtimeFilePackageDigest"] = json!(package.digest);
                }
                line
            })
            .collect();
        (lines, all)
    }
}

/// `CONNECTION=FILE` of the option `--action-contracts`.
#[derive(Clone, Debug)]
pub struct ContractsFile {
    connection: String,
    file: PathBuf,
}

impl std::str::FromStr for ContractsFile {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, String> {
        match value.split_once('=') {
            Some((connection, file)) if !connection.is_empty() && !file.is_empty() => Ok(Self {
                connection: connection.to_owned(),
                file: file.into(),
            }),
            _ => Err("write CONNECTION=FILE, for example source=action-contracts.json".into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Export {
    api_version: String,
    kind: String,
    actions: Vec<ExportedAction>,
}

#[derive(Deserialize)]
struct ExportedAction {
    id: String,
    revision: String,
    mode: BRegActionMode,
}

/// The current contracts of one connection.
enum Offer {
    Running {
        metadata: Box<BRegMetadata>,
        profile: String,
    },
    File(Vec<ExportedAction>),
    /// The code of the read that failed.
    Unread(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Comparison {
    Equal,
    /// Another revision, and the running register continues from the saved one.
    Continues,
    Different,
    NotOffered,
    NotReachable,
}

impl Offer {
    fn compare(&self, expected: &ActionContract) -> Comparison {
        let mismatch = match self {
            Self::Unread(_) => return Comparison::NotReachable,
            Self::Running { metadata, profile } => {
                match current_action(metadata, profile, expected) {
                    Ok(action)
                        if expected.is_current(action.definition_revision(), action.mode()) =>
                    {
                        None
                    }
                    Ok(_) => return Comparison::Continues,
                    Err(mismatch) => Some(mismatch),
                }
            }
            Self::File(actions) => match actions.iter().find(|a| a.id == expected.action_id) {
                None => Some(ContractMismatch::NotOffered),
                Some(action) => (!expected.is_current(&action.revision, action.mode))
                    .then_some(ContractMismatch::Changed),
            },
        };
        match mismatch {
            None => Comparison::Equal,
            Some(ContractMismatch::Changed) => Comparison::Different,
            Some(ContractMismatch::NotOffered) => Comparison::NotOffered,
        }
    }
}

/// Compare and count. It reads the database once and the metadata of each
/// connection once, and changes nothing. A difference and a register that could
/// not be read are failures that carry the whole report.
pub(crate) async fn check(
    store: &Store,
    runtime: &RuntimeConfig,
    packages: Packages,
    files: &[ContractsFile],
) -> Result<Value> {
    let mut offers = BTreeMap::new();
    for given in files {
        let export = read_export(runtime, given)?;
        if offers.insert(given.connection.clone(), export).is_some() {
            return Err(refused_file(format!(
                "connection {} has more than one contracts file",
                given.connection
            )));
        }
    }
    let mut open = store.open_action_runs().await?;
    packages.add_to(&mut open);
    let unread: BTreeSet<_> = open
        .uses
        .keys()
        .map(|used| used.connection.clone())
        .filter(|connection| !offers.contains_key(connection))
        .collect();
    if !unread.is_empty() {
        let adapters = HttpAdapters::new(runtime)?;
        for connection in unread {
            let offer = match adapters.breg_contracts(&connection).await {
                Ok((metadata, profile)) => Offer::Running {
                    metadata: Box::new(metadata),
                    profile,
                },
                Err(CallOutcome::Refused { code } | CallOutcome::Retryable { code, .. }) => {
                    Offer::Unread(code)
                }
                Err(_) => Offer::Unread("transport-unavailable".into()),
            };
            offers.insert(connection, offer);
        }
    }
    report(open, &offers, packages.lines())
}

fn report(
    open: ActionRuns,
    offers: &BTreeMap<String, Offer>,
    (workflows, active_read): (Vec<Value>, bool),
) -> Result<Value> {
    let (mut different, mut unread) = (false, false);
    let mut actions = Vec::new();
    for (used, runs) in open.uses {
        let expected = ActionContract {
            action_id: used.action,
            action_revision: used.revision,
            mode: if used.proposal {
                BRegActionMode::Proposal
            } else {
                BRegActionMode::Immediate
            },
        };
        let offer = &offers[&used.connection];
        let comparison = offer.compare(&expected);
        different |= matches!(comparison, Comparison::Different | Comparison::NotOffered);
        unread |= comparison == Comparison::NotReachable;
        let mut line = json!({
            "workflow": used.workflow,
            "connection": used.connection,
            "action": expected.action_id,
            "savedRevision": expected.action_revision,
            "mode": expected.mode,
            "step": used.step,
            "comparison": comparison,
            "comparedWith": if matches!(offer, Offer::File(_)) { "file" } else { "running-register" },
            "inActivePackage": runs.active,
            "inRuntimeFilePackage": runs.runtime_file,
            "openRuns": runs.runs,
            "openRunsAtStep": runs.at_step,
            "stoppedRuns": runs.stopped,
        });
        if let Some(oldest) = runs.oldest {
            line["oldestAdmittedAt"] = json!(oldest);
        }
        if let Some(oldest) = runs.oldest_stop {
            line["oldestStoppedAt"] = json!(oldest);
        }
        if let Offer::Unread(code) = offer {
            line["reason"] = json!(code);
        }
        actions.push(line);
    }
    let members = json!({
        "actions": actions,
        "workflows": workflows,
        "unreadableRuns": open.unreadable,
        "notChecked": NOT_CHECKED,
    });
    let failure = if different {
        CoordinatorError::new(
            "action-contracts-differ",
            "at least one saved Action contract is not the current one, so a BReg call of that Action holds its run until a person acts",
        )
        .suggest("Before the register changes, finish the open runs that are listed or keep the Action as it is. For a new package, renew the contract with bregctl generate actions. Before you use retry-same on a held run, look for a newer case of the same matter and cancel one of the two, but never a run that inspect shows with uncertain: true.")
    } else if unread {
        CoordinatorError::new(
            "action-contracts-not-compared",
            "at least one register could not be read, so nothing is known about its Actions",
        )
        .suggest("Restore the connection that is listed, or give its contracts with --action-contracts CONNECTION=FILE.")
    } else if !active_read {
        CoordinatorError::new(
            "action-active-packages-not-compared",
            "the runtime file names another package than the active one, and new cases still start on the active one",
        )
        .suggest("Run the command with the runtime file of the last apply, or name the active package directory with --active-package DIR.")
    } else if open.unreadable > 0 {
        CoordinatorError::new(
            "action-runs-not-counted",
            "at least one open run has a definition that this version cannot read, so its Actions are not known",
        )
        .suggest("Find those runs with coordinatorctl doctor and see https://docs.registrystack.org/operate/coordinator/#held-runs.")
    } else {
        let mut value = members;
        value["status"] = json!("equal");
        return Ok(value);
    };
    Err(failure.with_members(members))
}

fn refused_file(message: String) -> CoordinatorError {
    CoordinatorError::new("action-contracts-file", message).suggest(
        "Name a BReg connection of the runtime file and the generated/action-contracts.json that bregctl generate actions PROJECT --output DIR wrote.",
    )
}

fn read_export(runtime: &RuntimeConfig, given: &ContractsFile) -> Result<Offer> {
    let connection = &given.connection;
    if runtime
        .connections
        .get(connection)
        .and_then(|binding| binding.product_binding())
        .is_none_or(|binding| binding.product != Product::Breg)
    {
        return Err(refused_file(format!(
            "the runtime file has no BReg connection {connection}"
        )));
    }
    parse_export(&given.file).ok_or_else(|| {
        refused_file(format!(
            "the contracts file of connection {connection} cannot be read as BRegActionContracts"
        ))
    })
}

fn parse_export(file: &Path) -> Option<Offer> {
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .ok()?
        .take(MAXIMUM_EXPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAXIMUM_EXPORT_BYTES {
        return None;
    }
    let export: Export = serde_json::from_slice(&bytes).ok()?;
    (export.api_version == crate::contracts::BREG_ACTION_CONTRACTS_API
        && export.kind == crate::contracts::BREG_ACTION_CONTRACTS_KIND)
        .then_some(Offer::File(export.actions))
}

/// The report for a person, one block for each call.
pub(crate) fn render(report: &Value) -> String {
    let word = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let mut out = String::new();
    for line in report["actions"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{}: Action {} of connection {}, workflow {}, step {}\n",
            word(&line["comparison"]),
            word(&line["action"]),
            word(&line["connection"]),
            word(&line["workflow"]),
            word(&line["step"]),
        ));
        out.push_str(&format!(
            "  saved revision {}\n  {} open runs could still reach it, {} stand there now",
            word(&line["savedRevision"]),
            line["openRuns"],
            line["openRunsAtStep"],
        ));
        if let Some(oldest) = line["oldestAdmittedAt"].as_str() {
            out.push_str(&format!(", the oldest was admitted at {oldest}"));
        }
        out.push('\n');
        if line["stoppedRuns"].as_u64().is_some_and(|runs| runs > 0) {
            out.push_str(&format!(
                "  {} of them stopped because the register differed",
                line["stoppedRuns"]
            ));
            if let Some(oldest) = line["oldestStoppedAt"].as_str() {
                out.push_str(&format!(", the oldest at {oldest}"));
            }
            out.push('\n');
        }
        if let Some(reason) = line["reason"].as_str() {
            out.push_str(&format!("  the register was not read: {reason}\n"));
        }
    }
    if out.is_empty() {
        out.push_str("No open run and no compared package calls an Action.\n");
    }
    for line in report["workflows"].as_array().into_iter().flatten() {
        let (workflow, active) = (word(&line["workflow"]), &line["activePackageDigest"]);
        if active.is_null() {
            out.push_str(&format!(
                "Workflow {workflow} is not active yet. Only the package of the runtime file was compared.\n"
            ));
        } else if *active != line["runtimeFilePackageDigest"] {
            let compared = if line["activePackageCompared"] == true {
                "was compared too"
            } else {
                "was not compared"
            };
            out.push_str(&format!(
                "Workflow {workflow}: the active package {} is not the one of the runtime file, and it {compared}.\n",
                word(active)
            ));
        }
    }
    out.push_str(&format!(
        "{} open runs could not be counted.\nNot checked:\n",
        report["unreadableRuns"]
    ));
    for item in report["notChecked"].as_array().into_iter().flatten() {
        out.push_str(&format!("  {}\n", word(item)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn used(step: &str, revision: &str) -> ActionUse {
        ActionUse {
            workflow: "permit".into(),
            connection: "register".into(),
            action: "approve".into(),
            revision: revision.into(),
            proposal: false,
            step: step.into(),
        }
    }

    fn offers(offer: Offer) -> BTreeMap<String, Offer> {
        BTreeMap::from([("register".into(), offer)])
    }

    fn exported(revision: &str, mode: BRegActionMode) -> Offer {
        Offer::File(vec![ExportedAction {
            id: "approve".into(),
            revision: revision.into(),
            mode,
        }])
    }

    fn open(unreadable: u64) -> ActionRuns {
        ActionRuns {
            uses: BTreeMap::from([(
                used("apply", "sha256:saved"),
                OpenRuns {
                    active: true,
                    runtime_file: true,
                    runs: 3,
                    at_step: 2,
                    oldest: DateTime::from_timestamp(1_800_000_000, 0),
                    stopped: 1,
                    oldest_stop: DateTime::from_timestamp(1_800_000_600, 0),
                },
            )]),
            unreadable,
        }
    }

    /// The line and the code of the failure, with the counts in both cases.
    fn outcome(open: ActionRuns, offer: Offer) -> (String, Value) {
        match report(open, &offers(offer), (vec![], true)) {
            Ok(value) => ("equal".into(), value),
            Err(error) => (error.code.clone(), error.members().unwrap().clone()),
        }
    }

    #[test]
    fn each_difference_has_its_own_word_and_keeps_the_counts() {
        use BRegActionMode::{Immediate, Proposal};
        for (offer, code, word) in [
            (exported("sha256:saved", Immediate), "equal", "equal"),
            (
                exported("sha256:other", Immediate),
                "action-contracts-differ",
                "different",
            ),
            (
                exported("sha256:saved", Proposal),
                "action-contracts-differ",
                "different",
            ),
            (
                Offer::File(vec![]),
                "action-contracts-differ",
                "not-offered",
            ),
            (
                Offer::Unread("transport-unavailable".into()),
                "action-contracts-not-compared",
                "not-reachable",
            ),
        ] {
            let (found, value) = outcome(open(0), offer);
            assert_eq!(found, code);
            let line = &value["actions"][0];
            assert_eq!(line["comparison"], word);
            assert_eq!(
                (&line["openRuns"], &line["openRunsAtStep"]),
                (&json!(3), &json!(2))
            );
            assert_eq!(line["stoppedRuns"], 1);
            let text = render(&value);
            assert!(text.contains("3 open runs could still reach it, 2 stand there now"));
            assert!(text.contains(
                "1 of them stopped because the register differed, the oldest at 2027-01-15T08:10:00Z"
            ));
            assert_eq!(
                value["notChecked"].as_array().unwrap().len(),
                NOT_CHECKED.len()
            );
        }
    }

    /// Only the same command can settle an unknown result, and a cancel ends it.
    #[test]
    fn the_advice_never_cancels_a_run_with_an_unknown_result() {
        let changed = exported("sha256:other", BRegActionMode::Immediate);
        let error = report(open(0), &offers(changed), (vec![], true)).unwrap_err();
        let advice = error.suggested_action.as_deref().unwrap();
        assert!(
            advice.contains("cancel one of the two, but never a run")
                && advice.contains("uncertain: true"),
            "{advice}"
        );
    }

    /// Only the running register can say that runs go on over a difference.
    #[tokio::test]
    async fn a_listed_contract_continues_and_is_no_failure() {
        use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig, StaticToken};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .insert_header("cache-control", "no-store")
                    .insert_header("vary", "authorization, accept")
                    .set_body_json(json!({
                        "id": "permits", "version": "1", "revision": revision("2"),
                        "metadataVersion": "2", "recordTypes": [], "operations": [],
                        "actions": [{
                            "id": "approve", "apiName": "approve", "revision": revision("b"),
                            "continuesFrom": [
                                {"registryRevision": revision("1"), "revision": revision("a")}
                            ],
                            "display": {}, "execution": {"mode": "immediate"}, "inputMode": "fixed",
                            "route": "/v1/actions/approve", "inputs": [], "referenceInputs": [],
                            "requiredConditionKeys": [], "resultEffects": [],
                            "access": {"selectedProfile": "writer"},
                            "routes": {"invoke": {
                                "method": "POST", "path": "/v1/actions/approve",
                                "operationId": "actions.approve.invoke",
                                "requiresIdempotencyKey": true,
                                "inputSchema": "action-approve-invoke-input",
                                "responseSchema": "action-approve-invoke-response"
                            }},
                            "bounds": {"maximumTargets": 4, "maximumFieldMutations": 8,
                                "maximumSnapshotBytes": 1024}
                        }]
                    })),
            )
            .mount(&server)
            .await;
        let client = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(server.uri().parse().unwrap())
                .with_token_provider(Arc::new(StaticToken::new("synthetic-token").unwrap())),
        )
        .unwrap();
        for (saved, code, word) in [
            ("a", "equal", "continues"),
            ("b", "equal", "equal"),
            ("c", "action-contracts-differ", "different"),
        ] {
            let mut runs = open(0);
            let (mut action, count) = runs.uses.pop_first().unwrap();
            action.revision = revision(saved);
            runs.uses.insert(action, count);
            let offer = Offer::Running {
                metadata: Box::new(
                    client
                        .registry_contract(Some("writer"))
                        .await
                        .unwrap()
                        .value,
                ),
                profile: "writer".into(),
            };
            let (found, value) = outcome(runs, offer);
            assert_eq!(found, code, "{saved}");
            assert_eq!(value["actions"][0]["comparison"], word);
            assert!(render(&value).starts_with(&format!("{word}: Action approve")));
        }
    }

    #[test]
    fn runs_that_cannot_be_counted_are_never_equal() {
        let equal = exported("sha256:saved", BRegActionMode::Immediate);
        let (code, value) = outcome(open(2), equal);
        assert_eq!(code, "action-runs-not-counted");
        assert_eq!(value["unreadableRuns"], 2);
    }

    /// The runtime file can hold the next version. A case still starts on the
    /// active one, so that one decides too.
    #[test]
    fn an_active_package_that_was_not_read_is_never_equal() {
        let package = |digest: &str| {
            let project = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/governed-action-follow-up");
            LoadedPackage {
                definition: Arc::new(crate::definition::Definition::load(&project).unwrap()),
                digest: digest.into(),
            }
        };
        let workflow = package("").definition.workflow.id.clone();
        let read = |active: Option<&str>, given: bool| {
            let packages = Packages {
                active: active
                    .map(|digest| (workflow.clone(), digest.to_owned()))
                    .into_iter()
                    .collect(),
                runtime_file: BTreeMap::from([(workflow.clone(), Arc::new(package("next")))]),
                given: given
                    .then(|| (workflow.clone(), package("now")))
                    .into_iter()
                    .collect(),
            };
            let mut open = ActionRuns::default();
            packages.add_to(&mut open);
            let line = open.uses.into_values().next().unwrap();
            assert!(line.runtime_file);
            (line.active, packages.lines())
        };
        for (active, given, in_active, all) in [
            (None, false, false, true),
            (Some("next"), false, true, true),
            (Some("now"), false, false, false),
            (Some("now"), true, true, true),
        ] {
            let (held, lines) = read(active, given);
            assert_eq!((held, lines.1), (in_active, all), "{active:?} {given}");
            let equal = exported("sha256:saved", BRegActionMode::Immediate);
            let report = report(open(0), &offers(equal), lines);
            match report {
                Ok(value) => {
                    assert!(all);
                    let text = render(&value);
                    assert_eq!(text.contains("is not active yet"), active.is_none());
                    assert_eq!(text.contains("and it was compared too"), given);
                }
                Err(error) => {
                    assert!(!all);
                    assert_eq!(error.code, "action-active-packages-not-compared");
                    let text = render(error.members().unwrap());
                    assert!(text.contains("the active package now is not the one"));
                }
            }
        }
    }
}

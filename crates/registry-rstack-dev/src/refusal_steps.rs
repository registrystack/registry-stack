// SPDX-License-Identifier: Apache-2.0
//! The declared rules that no journey step expects to be refused.
//!
//! The rules come from the explanations the owning tools already published to
//! the same check. The steps come from the BReg project's `tests/journeys.yaml`
//! and the plan's journey file. The report lists absence only: a step that
//! expects a refusal does not prove which rule refused, so a step that could
//! have met a rule takes the rule off the list and nothing calls it tested.

use anyhow::{Context, Result};
use registry_platform_yaml::LocalId;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use super::plan::{self, Journey, Method, Plan, Product, ProductPlan, Step};

/// The most rules and names the human report prints. The JSON report has all.
const PRINTED_RULES: usize = 8;
const PRINTED_NAMES: usize = 12;

/// The rules of every inspected product project.
#[derive(Default)]
pub(super) struct Rules {
    pub breg: Vec<BregProject>,
    pub casework: CaseworkRules,
}

pub(super) struct BregProject {
    pub id: Option<LocalId>,
    pub root: PathBuf,
    pub rules: BregRules,
}

/// What one BReg project refuses, from its published explanations.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct BregRules {
    /// Every declared profile, with whether it does more than report a review
    /// status to the review service.
    profiles: BTreeMap<String, bool>,
    /// Record type IDs by route.
    routes: BTreeMap<String, String>,
    actions: BTreeMap<String, ActionRule>,
    unique: Vec<UniqueRule>,
}

#[derive(Debug, Default, Eq, PartialEq)]
struct ActionRule {
    guards: Vec<String>,
    bounded: BTreeSet<String>,
    review: Option<String>,
    proposal: bool,
    /// Profiles granted this Action or its Proposals.
    profiles: BTreeSet<String>,
    /// Record types the Action creates or changes.
    writes: BTreeSet<String>,
}

#[derive(Debug, Eq, PartialEq)]
struct UniqueRule {
    record_type: String,
    fields: Vec<String>,
}

/// What one Casework project refuses, from its published explanation.
#[derive(Default)]
pub(super) struct CaseworkRules {
    profiles: BTreeSet<String>,
    stages: Vec<StageRule>,
}

struct StageRule {
    policy: String,
    stage: String,
    excludes: Vec<Excluded>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Excluded {
    Initiator,
    PreviousStageReviewers,
}

/// One rule for which no step expects a refusal.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub(super) struct UnrefusedRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<LocalId>,
    #[serde(flatten)]
    rule: Rule,
    /// Whether a function's service role can meet the rule. The function's own
    /// tests are not read.
    #[serde(rename = "reachedByFunction")]
    reached_by_function: bool,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum Rule {
    ReviewStage {
        policy: String,
        stage: String,
        excludes: Vec<Excluded>,
    },
    Action {
        action: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        guards: Vec<String>,
        #[serde(skip_serializing_if = "BTreeSet::is_empty")]
        bounded_record_types: BTreeSet<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        review_authority: Option<String>,
        /// Whether any step calls the Action at all.
        called: bool,
    },
    UniqueConstraint {
        record_type: String,
        fields: Vec<String>,
    },
    AccessProfile {
        profile: String,
    },
}

fn entries(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn texts(value: &Value) -> impl Iterator<Item = String> + '_ {
    entries(value).filter_map(Value::as_str).map(str::to_owned)
}

fn text(value: &Value, member: &str, subject: &str) -> Result<String> {
    value[member]
        .as_str()
        .map(str::to_owned)
        .with_context(|| format!("an explained {subject} has no {member}"))
}

impl BregRules {
    /// Reads `bregctl explain access` and `bregctl explain model`, each
    /// without its report envelope.
    pub(super) fn from_reports(access: &Value, model: &Value) -> Result<Self> {
        let mut rules = Self::default();
        let mut only_review_status = BTreeSet::new();
        let mut other_authority = BTreeSet::new();
        for record in entries(&access["recordTypes"]) {
            other_authority.extend(texts_of(&record["profiles"], "id"));
        }
        for dataset in entries(&access["statisticalDatasets"]) {
            other_authority.extend(texts_of(&dataset["accessProfiles"], "id"));
        }
        for action in entries(&model["actions"]) {
            let proposal = &action["execution"]["proposal"];
            let mut rule = ActionRule {
                guards: entries(&action["commitGuards"]).flat_map(guard).collect(),
                review: (proposal["review"]["type"] == "required")
                    .then(|| text(&proposal["review"], "authority", "required review"))
                    .transpose()?,
                proposal: action["execution"]["mode"] == "proposal",
                ..ActionRule::default()
            };
            rule.guards.sort();
            rule.guards.dedup();
            for permission in entries(&action["permissions"]) {
                let profile = text(permission, "profileId", "Action permission")?;
                for target in entries(&permission["targets"]) {
                    let record_type = text(target, "recordType", "Action target")?;
                    if entries(&target["rowBoundaries"]).next().is_some() {
                        rule.bounded.insert(record_type.clone());
                    }
                    if target["operation"] != "get" {
                        rule.writes.insert(record_type);
                    }
                }
                other_authority.insert(profile.clone());
                rule.profiles.insert(profile);
            }
            for permission in entries(&proposal["permissions"]) {
                let profile = text(permission, "profileId", "Proposal permission")?;
                if permission["operations"] == serde_json::json!(["get-review-status"]) {
                    only_review_status.insert(profile.clone());
                } else {
                    other_authority.insert(profile.clone());
                }
                rule.profiles.insert(profile);
            }
            rules.actions.insert(text(action, "id", "Action")?, rule);
        }
        for profile in entries(&model["accessProfiles"]) {
            let id = text(profile, "id", "access profile")?;
            let reports_status = only_review_status.contains(&id) && !other_authority.contains(&id);
            rules.profiles.insert(id, !reports_status);
        }
        for record in entries(&model["recordTypes"]) {
            let Some(id) = record["id"].as_str() else {
                continue;
            };
            if let Some(route) = record["route"].as_str() {
                rules.routes.insert(route.to_owned(), id.to_owned());
            }
            for constraint in record["constraints"]
                .as_object()
                .into_iter()
                .flat_map(serde_json::Map::values)
                .filter(|constraint| constraint["type"] == "unique")
            {
                rules.unique.push(UniqueRule {
                    record_type: id.to_owned(),
                    fields: texts(&constraint["fields"]).collect(),
                });
            }
        }
        Ok(rules)
    }
}

fn texts_of<'a>(value: &'a Value, member: &'a str) -> impl Iterator<Item = String> + 'a {
    entries(value)
        .filter_map(move |entry| entry[member].as_str())
        .map(str::to_owned)
}

/// Names each field a commit guard compares and never a value it compares with.
fn guard(guard: &Value) -> Vec<String> {
    let record_type = guard["recordType"].as_str().unwrap_or_default();
    match guard["fieldTypes"].as_object() {
        Some(fields) if !fields.is_empty() => fields
            .keys()
            .map(|field| format!("{record_type}.{field}"))
            .collect(),
        _ => vec![format!("{record_type} revision")],
    }
}

impl CaseworkRules {
    /// Reads `caseworkctl explain`.
    pub(super) fn from_report(report: &Value) -> Result<Self> {
        let mut rules = Self {
            profiles: texts_of(&report["accessProfiles"], "id").collect(),
            stages: Vec::new(),
        };
        for policy in entries(&report["reviewPolicies"]) {
            for stage in entries(&policy["stages"]) {
                let excludes: Vec<_> = [
                    ("excludeInitiator", Excluded::Initiator),
                    (
                        "excludePreviousStageReviewers",
                        Excluded::PreviousStageReviewers,
                    ),
                ]
                .into_iter()
                .filter(|(member, _)| stage[member] == true)
                .map(|(_, excluded)| excluded)
                .collect();
                if !excludes.is_empty() {
                    rules.stages.push(StageRule {
                        policy: text(&policy["binding"], "id", "review policy")?,
                        stage: text(stage, "id", "review stage")?,
                        excludes,
                    });
                }
            }
        }
        Ok(rules)
    }
}

/// What a step calls, as far as its request names it.
#[derive(Debug, Eq, PartialEq)]
enum Target {
    Record {
        record_type: String,
        write: bool,
    },
    Action(String),
    /// A Proposal whose Action the journey file does not name.
    AnyProposal,
    /// A captured value chooses the route.
    Unknown,
    Other,
}

struct Call {
    /// The profiles the request can act under or asks for.
    profiles: BTreeSet<String>,
    /// Whether the caller holds them. A step may ask for a profile its person
    /// does not hold, to show that the registry refuses it.
    held: bool,
    target: Target,
    expected: Expected,
}

/// The statuses and the problem code a step accepts.
struct Expected {
    statuses: Vec<u16>,
    code: Option<String>,
}

impl Expected {
    /// Every accepted answer is a refusal, and not only of the token itself.
    fn refusal(&self) -> bool {
        self.statuses
            .iter()
            .all(|status| (400..500).contains(status))
            && self.statuses.iter().any(|status| *status != 401)
    }

    /// Whether the step accepts one of these statuses under a code for which
    /// `admits` holds. A step that names no code could mean any of them.
    fn accepts(&self, statuses: &[u16], admits: impl Fn(&str) -> bool) -> bool {
        self.refusal()
            && self.statuses.iter().any(|status| statuses.contains(status))
            && self
                .code
                .as_deref()
                .is_none_or(|code| code.contains("{{") || admits(code))
    }
}

impl Call {
    fn reaches(&self, action: &str, rule: &ActionRule) -> bool {
        match &self.target {
            Target::Action(called) => called == action,
            Target::AnyProposal => rule.proposal,
            Target::Unknown => true,
            Target::Record { .. } | Target::Other => false,
        }
    }

    /// Whether the expected refusal could come from the Action's own rules. A
    /// failed commit guard always answers 412. A caller without the Action's
    /// grant is turned away before any of its rules apply.
    fn may_refuse(&self, rule: &ActionRule) -> bool {
        if !rule.guards.is_empty() {
            return self.expected.accepts(&[412], |code| {
                matches!(code, "action.guard-failed" | "precondition.failed")
            });
        }
        let granted = self.held && !self.profiles.is_disjoint(&rule.profiles);
        granted
            && self.expected.accepts(&[403, 404, 409, 412, 422], |code| {
                !matches!(
                    code,
                    "profile.not-authorized" | "mutation.conflict" | "field.rule-failed"
                ) && !code.starts_with("idempotency.")
            })
    }
}

/// The rules of `rules` for which no step expects a refusal.
pub(super) fn unrefused(
    plan: &Plan,
    journeys: &[Journey],
    rules: &Rules,
) -> Result<Vec<UnrefusedRule>> {
    let mut found = Vec::new();
    unrefused_stages(journeys, &rules.casework, &mut found);
    for project in &rules.breg {
        let Some(entry) = plan
            .products
            .iter()
            .find(|entry| entry.product == Product::Breg && entry.id == project.id)
        else {
            continue;
        };
        let mut calls = native_calls(&project.root)?;
        // A plan journey step cannot select a named project.
        if project.id.is_none() {
            calls.extend(plan_calls(plan, journeys, &project.rules));
        }
        unrefused_breg(plan, entry, &project.rules, &calls, &mut found);
    }
    found.sort_by_key(|found| match &found.rule {
        Rule::ReviewStage { .. } => 0,
        Rule::Action { .. } => 1,
        Rule::UniqueConstraint { .. } => 2,
        Rule::AccessProfile { .. } => 3,
    });
    Ok(found)
}

fn unrefused_stages(journeys: &[Journey], rules: &CaseworkRules, found: &mut Vec<UnrefusedRule>) {
    let refused = |own_code: &str| {
        journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .filter(|step| {
                step.product == Product::Casework && step.path.starts_with("/v1/review-tasks/")
            })
            .any(|step| expected(step).accepts(&[403], |code| code == own_code))
    };
    for stage in &rules.stages {
        let excludes: Vec<_> = stage
            .excludes
            .iter()
            .copied()
            .filter(|excluded| {
                !refused(match excluded {
                    Excluded::Initiator => "review.initiator-excluded",
                    Excluded::PreviousStageReviewers => "operation.not-authorized",
                })
            })
            .collect();
        if !excludes.is_empty() {
            found.push(UnrefusedRule {
                project: None,
                rule: Rule::ReviewStage {
                    policy: stage.policy.clone(),
                    stage: stage.stage.clone(),
                    excludes,
                },
                reached_by_function: false,
            });
        }
    }
}

fn unrefused_breg(
    plan: &Plan,
    entry: &ProductPlan,
    rules: &BregRules,
    calls: &[Call],
    found: &mut Vec<UnrefusedRule>,
) {
    let functions: BTreeSet<&str> = plan
        .function_identities
        .values()
        .filter_map(|identity| identity.grant_for(entry))
        .flat_map(plan::Grant::profiles)
        .collect();
    let by_function = |rule: &ActionRule| {
        rule.profiles
            .iter()
            .any(|profile| functions.contains(profile.as_str()))
    };
    let mut push = |rule, reached_by_function| {
        found.push(UnrefusedRule {
            project: entry.id.clone(),
            rule,
            reached_by_function,
        });
    };
    for (id, rule) in &rules.actions {
        // Only a timer runs an Action that no profile is granted.
        if rule.profiles.is_empty()
            || (rule.guards.is_empty() && rule.bounded.is_empty() && rule.review.is_none())
            || calls
                .iter()
                .any(|call| call.reaches(id, rule) && call.may_refuse(rule))
        {
            continue;
        }
        push(
            Rule::Action {
                action: id.clone(),
                guards: rule.guards.clone(),
                // A refusal of an Action with guards was only sought from
                // those guards, so nothing is said about its other rules.
                bounded_record_types: if rule.guards.is_empty() {
                    rule.bounded.clone()
                } else {
                    BTreeSet::new()
                },
                review_authority: rule.review.clone().filter(|_| rule.guards.is_empty()),
                called: calls.iter().any(|call| call.reaches(id, rule)),
            },
            by_function(rule),
        );
    }
    for unique in &rules.unique {
        let writers = || {
            rules
                .actions
                .iter()
                .filter(|(_, rule)| rule.writes.contains(&unique.record_type))
        };
        let refused = calls.iter().any(|call| {
            let writes = match &call.target {
                Target::Record { record_type, write } => {
                    *write && *record_type == unique.record_type
                }
                _ => writers().any(|(id, rule)| call.reaches(id, rule)),
            } || call.target == Target::Unknown;
            writes
                && call
                    .expected
                    .accepts(&[409], |code| code == "mutation.conflict")
        });
        if !refused {
            push(
                Rule::UniqueConstraint {
                    record_type: unique.record_type.clone(),
                    fields: unique.fields.clone(),
                },
                writers().any(|(_, rule)| by_function(rule)),
            );
        }
    }
    for (profile, _) in rules.profiles.iter().filter(|(_, listed)| **listed) {
        if !calls
            .iter()
            .any(|call| call.expected.refusal() && call.profiles.contains(profile))
        {
            push(
                Rule::AccessProfile {
                    profile: profile.clone(),
                },
                functions.contains(profile.as_str()),
            );
        }
    }
}

fn expected(step: &Step) -> Expected {
    Expected {
        statuses: step.expect.status.values(),
        code: step.expect.code.clone(),
    }
}

/// The BReg calls of the plan's journey file.
fn plan_calls(plan: &Plan, journeys: &[Journey], rules: &BregRules) -> Vec<Call> {
    let mut calls = Vec::new();
    for journey in journeys {
        // The Action each capture's Proposal belongs to.
        let mut proposals = BTreeMap::<&str, String>::new();
        for step in journey
            .steps
            .iter()
            .filter(|step| step.product == Product::Breg)
        {
            let target = plan_target(step, rules, &proposals);
            if let Target::Action(action) = &target {
                for capture in step.capture.keys() {
                    proposals.insert(capture, action.clone());
                }
            }
            let (profiles, held) = plan_profiles(plan, step);
            calls.push(Call {
                profiles,
                held,
                target,
                expected: expected(step),
            });
        }
    }
    calls
}

/// The profile a step names, or every profile its person holds when the
/// request does not say which one applies, and whether the person holds it.
fn plan_profiles(plan: &Plan, step: &Step) -> (BTreeSet<String>, bool) {
    let grant = step
        .person
        .as_ref()
        .and_then(|person| plan.people.get(person))
        .and_then(|person| person.grants.get(&step.product));
    let named = step_url(step)
        .filter(|url| plan::uses_query_access_profile(step.product, url))
        .and_then(|url| plan::query_access_profile(&url))
        .filter(|profile| !profile.contains("{{"));
    if let Some(named) = named {
        let held = grant.is_some_and(|grant| grant.holds(&named));
        return (BTreeSet::from([named]), held);
    }
    let held = grant
        .into_iter()
        .flat_map(plan::Grant::profiles)
        .map(str::to_owned)
        .collect();
    (held, true)
}

fn step_url(step: &Step) -> Option<url::Url> {
    url::Url::parse(&format!("http://{}/", Ipv4Addr::LOCALHOST))
        .and_then(|origin| origin.join(&step.path))
        .ok()
}

fn plan_target(step: &Step, rules: &BregRules, proposals: &BTreeMap<&str, String>) -> Target {
    let authored = step.path.split('?').next().unwrap_or_default();
    let route = match step_url(step) {
        Some(url) if !authored.contains("{{") => url.path().to_owned(),
        _ => authored.to_owned(),
    };
    let mut segments = route.trim_start_matches('/').split('/').skip(1);
    let (Some(collection), member) = (segments.next(), segments.next()) else {
        return Target::Other;
    };
    if collection.contains("{{") {
        return Target::Unknown;
    }
    // A collection command follows its route after a colon.
    let member = member.map(|member| member.split(':').next().unwrap_or(member));
    match (collection, member) {
        ("records" | "actions", Some(member)) if member.contains("{{") => Target::Unknown,
        ("records", Some(member)) => {
            rules
                .routes
                .get(member)
                .map_or(Target::Other, |record_type| Target::Record {
                    record_type: record_type.clone(),
                    write: !matches!(step.method, Method::Get),
                })
        }
        ("actions", Some(member)) => Target::Action(member.to_owned()),
        ("proposals", Some(member)) => member
            .strip_prefix("{{")
            .and_then(|capture| capture.strip_suffix("}}"))
            .and_then(|capture| proposals.get(capture))
            .map_or(Target::AnyProposal, |action| Target::Action(action.clone())),
        _ => Target::Other,
    }
}

/// The calls of a BReg project's `tests/journeys.yaml`, which the check has
/// already read once to bind each step to a test person.
fn native_calls(project: &Path) -> Result<Vec<Call>> {
    let path = project.join("tests/journeys.yaml");
    if matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(Vec::new());
    }
    let bytes = plan::read(&path, registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64)
        .context("cannot read the BReg journeys file tests/journeys.yaml")?;
    let document = registry_platform_yaml::Reader::new("tests/journeys.yaml")
        .scan(&bytes)?
        .context("the BReg journeys file tests/journeys.yaml is empty")?
        .to_json_value();
    Ok(entries(&document["journeys"])
        .flat_map(|journey| entries(&journey["steps"]))
        .map(native_call)
        .collect())
}

fn native_call(step: &Value) -> Call {
    let target = if let Some(action) = step["action"].as_str() {
        Target::Action(action.to_owned())
    } else if let Some(record_type) = step["recordType"].as_str() {
        Target::Record {
            record_type: record_type.to_owned(),
            write: matches!(
                step["request"]["type"].as_str(),
                Some("create" | "patch" | "batch" | "import")
            ),
        }
    } else {
        Target::Other
    };
    Call {
        profiles: step["accessProfile"]
            .as_str()
            .map(str::to_owned)
            .into_iter()
            .collect(),
        held: true,
        target,
        expected: Expected {
            statuses: step["expect"]["status"]
                .as_u64()
                .and_then(|status| u16::try_from(status).ok())
                .into_iter()
                .collect(),
            code: step["expect"]["problemCode"].as_str().map(str::to_owned),
        },
    }
}

/// Writes the section, or nothing when there is nothing to list.
pub(super) fn write_human(found: &[UnrefusedRule], output: &mut dyn Write) -> io::Result<()> {
    if found.is_empty() {
        return Ok(());
    }
    let mut rules = Vec::new();
    let mut unique = BTreeMap::<_, Vec<String>>::new();
    let mut profiles = BTreeMap::<Option<&LocalId>, Vec<&str>>::new();
    for found in found {
        let project = found.project.as_ref();
        match &found.rule {
            Rule::AccessProfile { profile } => profiles.entry(project).or_default().push(profile),
            Rule::UniqueConstraint {
                record_type,
                fields,
            } => unique
                .entry((project, record_type))
                .or_default()
                .push(fields.join(" with ")),
            Rule::ReviewStage {
                policy,
                stage,
                excludes,
            } => rules.push(describe_stage(policy, stage, excludes)),
            Rule::Action {
                action,
                guards,
                bounded_record_types,
                review_authority,
                called,
            } => {
                let mut facts = Vec::new();
                if !guards.is_empty() {
                    facts.push(format!("guards on {}", guards.join(", ")));
                }
                if !bounded_record_types.is_empty() {
                    let types: Vec<_> = bounded_record_types.iter().map(String::as_str).collect();
                    facts.push(format!("row boundaries on {}", types.join(", ")));
                }
                if let Some(authority) = review_authority {
                    facts.push(format!("review by {authority}"));
                }
                if !called {
                    facts.push("no step calls it".to_owned());
                }
                rules.push(format!(
                    "Action {action}{}: {}",
                    project_note(project),
                    facts.join("; ")
                ));
            }
        }
    }
    let mut lines = Vec::new();
    for (project, names) in profiles {
        let more = names.len().saturating_sub(PRINTED_NAMES);
        let mut line = format!(
            "{}{}: {}",
            if names.len() == 1 {
                "Access profile"
            } else {
                "Access profiles"
            },
            project_note(project),
            names[..names.len() - more].join(", ")
        );
        if more > 0 {
            line.push_str(&format!(" and {more} more"));
        }
        lines.push(line);
    }
    lines.append(&mut rules);
    for ((project, record_type), fields) in unique {
        lines.push(format!(
            "Unique values of {record_type}{}: {}",
            project_note(project),
            fields.join(", ")
        ));
    }
    writeln!(output, "No journey step expects a refusal for:")?;
    for line in lines.iter().take(PRINTED_RULES) {
        writeln!(output, "  {line}")?;
    }
    if lines.len() > PRINTED_RULES {
        writeln!(
            output,
            "  {} more; --format json lists them all.",
            lines.len() - PRINTED_RULES
        )?;
    }
    let reached: Vec<_> = found
        .iter()
        .filter(|found| found.reached_by_function)
        .map(|found| match &found.rule {
            Rule::AccessProfile { profile } => profile.as_str(),
            Rule::Action { action, .. } => action,
            Rule::UniqueConstraint { record_type, .. } => record_type,
            Rule::ReviewStage { stage, .. } => stage,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(PRINTED_NAMES)
        .collect();
    if !reached.is_empty() {
        writeln!(
            output,
            "A function can reach {}. This check does not read a function's own tests.",
            reached.join(", ")
        )?;
    }
    writeln!(
        output,
        "To test a rule, add a journey step that breaks it and expects the 4xx status. A rule missing from this list is not proven tested."
    )
}

fn project_note(project: Option<&LocalId>) -> String {
    project.map_or_else(String::new, |id| format!(" (BReg project {id})"))
}

fn describe_stage(policy: &str, stage: &str, excludes: &[Excluded]) -> String {
    let excluded: Vec<_> = excludes
        .iter()
        .map(|excluded| match excluded {
            Excluded::Initiator => "the person who asked",
            Excluded::PreviousStageReviewers => "a reviewer of an earlier stage",
        })
        .collect();
    format!(
        "Casework review {policy}, stage {stage}: {} may not decide",
        excluded.join(" or ")
    )
}

/// A step that asks for a profile its person does not hold is refused whatever
/// the name, so a misspelt profile would pass for a refusal test. Returns the
/// field of the first such step whose profile the product does not declare.
pub(super) fn undeclared_profile(
    plan: &Plan,
    journeys: &[Journey],
    rules: &Rules,
) -> Option<plan::SemanticRefusal> {
    for (journey_index, journey) in journeys.iter().enumerate() {
        for (index, step) in journey.steps.iter().enumerate() {
            let Some(grant) = step
                .person
                .as_ref()
                .and_then(|person| plan.people.get(person))
                .and_then(|person| person.grants.get(&step.product))
            else {
                continue;
            };
            let Some(named) = step_url(step)
                .filter(|url| plan::uses_query_access_profile(step.product, url))
                .and_then(|url| plan::query_access_profile(&url))
                .filter(|named| !named.contains("{{") && !grant.holds(named))
            else {
                continue;
            };
            let (declared, manifest) = match step.product {
                Product::Breg => (
                    rules
                        .breg
                        .iter()
                        .any(|project| project.rules.profiles.contains_key(&named)),
                    "registry.yaml",
                ),
                Product::Casework => (rules.casework.profiles.contains(&named), "casework.yaml"),
                _ => continue,
            };
            if !declared {
                return Some(plan::SemanticRefusal::new(
                    format!("/journeys/{journey_index}/steps/{index}/path"),
                    format!(
                        "Step `{}` asks for an accessProfile that the {} project does not declare, so its refusal would prove nothing.",
                        step.id,
                        step.product.name()
                    ),
                    format!("Name an access profile declared in {manifest}."),
                ));
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "refusal_steps_tests.rs"]
mod tests;

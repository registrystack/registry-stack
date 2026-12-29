// SPDX-License-Identifier: Apache-2.0

//! The report envelope every `--format json` command shares, aligned with the
//! sibling ctls.
//!
//! A report is one JSON object on standard output. It opens with `ok`,
//! `command`, `status`, `apiVersion`, and `kind`, in that order, followed by
//! flat command members, the binary version, and diagnostics. `ok` is true
//! exactly when the process exits zero; `status` names what happened. A
//! report that is not ok carries a non-empty `diagnostics` array whose
//! entries each name a `suggestedAction`.

use std::io;

use serde_json::Value;

/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file, process, or service the command depends on was unavailable.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The status a failure envelope carries for each exit class.
pub(crate) fn failure_status(exit: u8) -> &'static str {
    match exit {
        USAGE_EXIT => "usage-error",
        OPERATIONAL_FAILURE_EXIT => "operational-failure",
        _ => "domain-refusal",
    }
}

/// Describe a command line clap refused by the error kind and the argument
/// name only. Clap's own message is never repeated because it quotes the
/// rejected token, which may carry an operator value such as a change
/// reference that is otherwise recorded only as a hash. A value one of our
/// own parsers refused is described by that parser's reason instead, as
/// long as the reason does not repeat the value; a reason that does not name
/// the argument follows it.
pub(crate) fn usage_message(error: &clap::Error) -> String {
    use clap::error::ErrorKind;
    let argument = refused_argument(error);
    let named = |text: &str| match &argument {
        Some(argument) => format!("{text} {argument}"),
        None => text.to_owned(),
    };
    match error.kind() {
        ErrorKind::ValueValidation => {
            let general = named("invalid value for");
            match validator_reason(error) {
                Some(reason) if argument.as_deref().is_none_or(|name| reason.contains(name)) => {
                    reason
                }
                Some(reason) => format!("{general}: {reason}"),
                None => general,
            }
        }
        ErrorKind::InvalidValue => named("invalid value for"),
        ErrorKind::UnknownArgument => named("unexpected argument"),
        ErrorKind::InvalidSubcommand => "unrecognized subcommand".to_owned(),
        ErrorKind::NoEquals => named("an equals sign is required for"),
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            named("wrong number of values for")
        }
        ErrorKind::ArgumentConflict => named("conflicting use of"),
        ErrorKind::MissingRequiredArgument => named("missing required argument"),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "missing subcommand".to_owned()
        }
        ErrorKind::InvalidUtf8 => "invalid UTF-8 in the command arguments".to_owned(),
        _ => "invalid command arguments".to_owned(),
    }
}

/// The reason one of our own value parsers gave, kept only while it does not
/// repeat the rejected value.
fn validator_reason(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue};
    let reason = std::error::Error::source(error)?.to_string();
    let rejected = match error.get(ContextKind::InvalidValue) {
        Some(ContextValue::String(value)) => value.as_str(),
        _ => return None,
    };
    let repeats = !rejected.is_empty() && reason.contains(rejected);
    (!reason.is_empty() && !repeats).then_some(reason)
}

/// The name of the argument clap refused, without any value. An unknown
/// argument is the operator's own token, so it is named only when it has the
/// shape of a long option and only up to any `=`.
fn refused_argument(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let names = match error.get(ContextKind::InvalidArg)? {
        ContextValue::String(name) => vec![name.as_str()],
        ContextValue::Strings(names) => names.iter().map(String::as_str).collect(),
        _ => return None,
    };
    let names = names
        .into_iter()
        .filter_map(|name| {
            if error.kind() == ErrorKind::UnknownArgument {
                let option = name.split('=').next()?;
                let flag = option.strip_prefix("--")?;
                let shaped = !flag.is_empty()
                    && flag.chars().all(|character| {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '-'
                    });
                shaped.then(|| option.to_owned())
            } else {
                name.split_whitespace().next().map(str::to_owned)
            }
        })
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

/// Write one report, envelope members first, and its trailing newline.
pub(crate) fn write(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    write_with_posture(report, stdout, None)
}

pub(crate) fn write_with_posture(
    report: &Value,
    stdout: &mut dyn io::Write,
    declared: Option<registry_platform_config::DeclaredPosture>,
) -> io::Result<()> {
    let report =
        registry_cli_report::Report::new(report, registry_platform_buildinfo::DISPLAY_VERSION)
            .map_err(io::Error::other)?;
    let report = match declared {
        Some(declared) => report.with_posture(declared),
        None => report,
    };
    serde_json::to_writer_pretty(&mut *stdout, &report).map_err(io::Error::other)?;
    writeln!(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn validation_error(parser: fn(&str) -> Result<String, String>, value: &str) -> clap::Error {
        clap::Command::new("ctl")
            .arg(
                clap::Arg::new("reference")
                    .long("reference")
                    .value_parser(parser),
            )
            .try_get_matches_from(["ctl", "--reference", value])
            .unwrap_err()
    }

    #[test]
    fn a_reason_that_does_not_name_the_argument_is_prefixed_with_it() {
        let port = |value: &str| {
            clap::Command::new("ctl")
                .arg(
                    clap::Arg::new("port")
                        .long("port")
                        .value_parser(clap::value_parser!(u16)),
                )
                .try_get_matches_from(["ctl", "--port", value])
                .unwrap_err()
        };
        assert_eq!(
            usage_message(&port("x1")),
            "invalid value for --port: invalid digit found in string"
        );
        assert_eq!(usage_message(&port("70000")), "invalid value for --port");
    }

    #[test]
    fn a_validator_reason_is_the_message_unless_it_repeats_the_value() {
        let empty = validation_error(|_| Err("--reference must not be empty".to_owned()), "");
        assert_eq!(usage_message(&empty), "--reference must not be empty");
        let control = validation_error(
            |_| Err("--reference must not contain control characters".to_owned()),
            "change\n42",
        );
        assert_eq!(
            usage_message(&control),
            "--reference must not contain control characters"
        );
        let echoing = validation_error(
            |value| Err(format!("--reference refused {value}")),
            "sentinel-7f3a9c",
        );
        assert_eq!(usage_message(&echoing), "invalid value for --reference");
    }

    #[test]
    fn a_report_opens_with_ok_command_and_status_in_that_order() {
        let mut out = Vec::new();
        write(
            &json!({"apiVersion": "v", "kind": "CtlReport", "status": "complete", "command": "check", "ok": true}),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(
                "{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n  \"apiVersion\""
            ),
            "{text}"
        );
    }

    #[test]
    fn failure_status_follows_the_exit_class() {
        assert_eq!(failure_status(1), "domain-refusal");
        assert_eq!(failure_status(USAGE_EXIT), "usage-error");
        assert_eq!(
            failure_status(OPERATIONAL_FAILURE_EXIT),
            "operational-failure"
        );
    }
}

pub(crate) const REPORT_API_VERSION: &str = "id.registrystack.org/formats/casework/report/v1";
pub(crate) const REPORT_KIND: &str = "CaseworkReport";

use registry_casework_core::*;
use registry_platform_yaml::Diagnostic;
use serde::{Deserialize, Serialize as DeriveSerialize};
use std::path::PathBuf;

#[derive(Clone, Debug, DeriveSerialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ReportStatus {
    Complete,
    DomainRefusal,
    UsageError,
    OperationalFailure,
}

#[derive(DeriveSerialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReportCommon {
    pub ok: bool,
    pub status: ReportStatus,
    #[cfg_attr(feature="schema",schemars(extend("const"=REPORT_API_VERSION)))]
    pub api_version: &'static str,
    #[cfg_attr(feature="schema",schemars(extend("const"=REPORT_KIND)))]
    pub kind: &'static str,
    pub version: &'static str,
    pub diagnostics: Vec<Diagnostic>,
}

macro_rules! payload {
    ($name:ident {$($(#[$meta:meta])* $field:ident:$ty:ty),* $(,)?})=>{
        #[derive(Deserialize,DeriveSerialize)]
        #[cfg_attr(feature="schema",derive(schemars::JsonSchema))]
        #[serde(rename_all="camelCase",deny_unknown_fields)]
        pub(crate) struct $name { $($(#[$meta])*pub $field:$ty),* }
    };
}
payload!(InitData {
    created: PathBuf,
    template: String,
    next: String
});
payload!(CheckData {project:PathBuf,policy_bindings:Vec<ReviewPolicyIdentity>,files_checked:usize,network_access:bool,database_access:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]runtime_config:Option<PathBuf>,
    #[serde(default,skip_serializing_if="Option::is_none")]explicit_production_settings:Option<Vec<ExplicitSettingData>>,
    #[serde(default,skip_serializing_if="Option::is_none")]breg_package:Option<ProducerAgreementData>});
// One explicit production setting the runtime file states: a fact for a
// reviewer, not a diagnostic. The summary is value-free.
payload!(ExplicitSettingData {
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    column: Option<usize>,
    summary: String
});
payload!(ProducerAgreementData {
    package: PathBuf,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    package_digest: String,
    agreements: Vec<ProducerAgreement>,
    network_access: bool,
    database_access: bool
});
payload!(ProducerAgreement {
    provider_id: String,
    context_contract: ReviewContextContract,
    registry_revision: String,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    schema_digest: String
});
payload!(ExplainStage {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    queue: String,
    deciding_profiles: Vec<String>,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::BoundedU32<1, { registry_casework_core::MAXIMUM_REVIEW_APPROVALS_PER_STAGE as u32 }>"))]
    required_approvals: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    outcomes: Vec<String>,
    negative_decisions: registry_casework_core::ReviewNegativeDecisionMode,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    asks: bool,
    exclude_initiator: bool,
    exclude_previous_stage_reviewers: bool
});

impl ExplainStage {
    pub(crate) fn effective(
        stage: &ReviewStagePolicy,
        policy_outcomes: &[ReviewOutcomePolicy],
    ) -> Self {
        Self {
            id: stage.id.clone(),
            label: stage.label.clone(),
            queue: stage.queue.clone(),
            deciding_profiles: stage.deciding_profiles.clone(),
            required_approvals: stage.required_approvals,
            outcomes: policy_outcomes
                .iter()
                .filter(|outcome| stage.offers_outcome(&outcome.id))
                .map(|outcome| outcome.id.clone())
                .collect(),
            negative_decisions: stage.negative_decisions,
            asks: stage.asks.is_some(),
            exclude_initiator: stage.exclude_initiator,
            exclude_previous_stage_reviewers: stage.exclude_previous_stage_reviewers,
        }
    }
}

/// What a resubmission's changed inputs do to a resumed review.
#[derive(Clone, Copy, Debug, Deserialize, DeriveSerialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExplainChangeEffect {
    /// Resume at the returning stage, carrying the earlier stages' approvals,
    /// when the producer's latest round for the subject under this policy was
    /// settled as changes requested, its result is retained, no later request
    /// of this producer and policy was erased, that round was under this same
    /// policy revision, that round is the submission the producer compared
    /// with, and no approval to be carried was approved by the
    /// resubmission's initiator on a stage that excludes the initiator.
    /// Otherwise start at the first stage.
    ResumeCarryingApprovals,
    /// Start again at the first stage.
    RestartAtFirstStage,
}
payload!(ExplainInputChange {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    input: String,
    effect: ExplainChangeEffect
});
payload!(ExplainResubmission {
    start: registry_casework_core::ReviewResubmissionPolicy,
    correctable: Vec<String>,
    /// A resubmission whose reported changes are all listed inputs has this
    /// effect, under the conditions of `resume-carrying-approvals`.
    on_change: Vec<ExplainInputChange>,
    /// Any other change the producer reports: a change to an input that is not
    /// listed, or a change outside the inputs, which a producer reports by
    /// sending no list of changed inputs.
    otherwise: ExplainChangeEffect,
    /// Present when a correctable input relaxes separation of duties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    separation_of_duties: Option<String>
});
impl ExplainResubmission {
    pub(crate) fn of(policy: &registry_casework_core::ReviewPolicy) -> Self {
        let resumes = policy.resubmission
            == registry_casework_core::ReviewResubmissionPolicy::ResumeAtReturningStage;
        let on_change = if resumes {
            policy
                .correctable
                .iter()
                .map(|input| ExplainInputChange {
                    input: input.clone(),
                    effect: ExplainChangeEffect::ResumeCarryingApprovals,
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let separation_of_duties = (!on_change.is_empty()).then(|| {
            "relaxed: a resubmission whose only reported changes are to correctable inputs resumes at the returning stage, and earlier stages do not review it: their approvals carry to the corrected version. It resumes only when the producer's latest round for the subject under this policy was settled as changes requested, its result is retained, no later request of this producer and policy was erased, that round was under this same policy revision, that round is the submission the producer compared with, and no approval to be carried was approved by the resubmission's initiator on a stage that excludes the initiator. Any other change the producer reports starts again at the first stage".to_owned()
        });
        Self {
            start: policy.resubmission,
            correctable: policy.correctable.clone(),
            on_change,
            otherwise: ExplainChangeEffect::RestartAtFirstStage,
            separation_of_duties,
        }
    }
}
payload!(ExplainPolicy {
    binding: ReviewPolicyIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    purpose: ReviewPurpose,
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-foreign" = "json-schema-2020-12"))
    )]
    display_schema: Value,
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-foreign" = "json-schema-2020-12"))
    )]
    result_schema: Option<Value>,
    clocks: Vec<String>,
    context: ReviewContextPolicy,
    context_custody: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[cfg_attr(feature="schema",schemars(schema_with = "required_review_answers_schema"))]
    required_answers: std::collections::BTreeMap<String, RequiredReviewAnswer>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[cfg_attr(feature="schema",schemars(schema_with = "review_answer_roles_schema"))]
    answer_roles: std::collections::BTreeMap<String, ReviewAnswerRole>,
    stages: Vec<ExplainStage>,
    outcomes: Vec<ReviewOutcomePolicy>,
    routing: Vec<RoutingRule>,
    routing_fields: Vec<String>,
    used_queues: Vec<String>,
    deciding_profiles: Vec<String>,
    eligible_deciding_profiles: Vec<String>,
    dependency_scope: String,
    dependencies: ReviewPolicyDependencies,
    retention: ReviewRetentionPolicy,
    resubmission: ExplainResubmission,
    recovery: Vec<String>,
    refusals: Vec<String>
});
payload!(ExplainStaffing {
    next: String,
    holdings: String,
    caseload: String,
    routing: String,
    clock_recompute: String
});
payload!(ExplainAccessProfile {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    id: String,
    principal_claim: String
});
payload!(ExplainData {
    project: ProjectIdentity,
    access_profiles: Vec<ExplainAccessProfile>,
    review_policies: Vec<ExplainPolicy>,
    context_providers: Vec<ReviewContextProviderPolicy>,
    clocks: Vec<ClockPolicy>,
    calendars: Vec<CalendarPolicy>,
    trusted_producers: Vec<ReviewProducerPolicy>,
    staffing: ExplainStaffing,
    authority: String
});
payload!(TestData {fixtures:Vec<PathBuf>,proof_boundary:String,production_closure:bool,network_access:bool,database_access:bool});
payload!(TypesData {output:PathBuf,files:Vec<String>});
payload!(IdentityFactsData {
    output: PathBuf,
    product: String,
    claims: u32,
    access_profiles: u32,
    assertion_issuers: u32
});
payload!(ReaderAuthority {profile:Option<String>,operation:String,source_writes:bool});
payload!(ProviderPairData {
    applied: bool,
    provider_id: String,
    description: PathBuf,
    contract: ReviewContextContract,
    registry_revision: String,
    reader_authority: ReaderAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task_grant_authority: Option<ReaderAuthority>,
    next: String
});
payload!(LifecycleData {#[cfg_attr(feature="schema",schemars(with="Vec<registry_casework_core::LifecycleDescription>"))]lifecycles:Vec<Value>});
payload!(PackageData {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    package_digest:String,
    #[serde(default,skip_serializing_if="Option::is_none")]dry_run:Option<bool>,
    #[serde(default,skip_serializing_if="Option::is_none")]files:Option<Vec<String>>,
    #[serde(default,skip_serializing_if="Option::is_none")]output:Option<PathBuf>,
    #[serde(default,skip_serializing_if="Option::is_none")]revision:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]secrets_included:Option<bool>});
payload!(DoctorChecks {
    configuration: String,
    package: String,
    database: String,
    audit: String
});
payload!(DoctorData {
    runtime_config: PathBuf,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    package_digest: String,
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_casework::ActivationPlan")
    )]
    activation: Value,
    checks: DoctorChecks
});
payload!(PlanData {
    runtime_config: PathBuf,
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_casework::ActivationPlan")
    )]
    plan: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apply_command: Option<String>
});
payload!(CancelReviewData {
    runtime_config: PathBuf,
    request_id: uuid::Uuid,
    policy: String,
    policy_version: String,
    producer: String,
    review_status: registry_casework_core::ReviewResultStatus,
    result_id: uuid::Uuid,
    blocked_by: Vec<String>
});
payload!(ApplyData {runtime_config:PathBuf,#[cfg_attr(feature="schema",schemars(extend("enum"=["activate","none"])))]change:String,applied:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]active_activation_id:Option<uuid::Uuid>,
    #[serde(default,skip_serializing_if="Option::is_none")]activated_at:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]next_step:Option<String>,#[cfg_attr(feature="schema",schemars(with="registry_casework::Activation"))]activation:Value,
    schema_versions_applied:Vec<i64>,#[cfg_attr(feature="schema",schemars(with="registry_casework::ActivationEffects"))]effects:Value,single_role_statement:Option<String>});
payload!(StatusData {runtime_config:PathBuf,#[cfg_attr(feature="schema",schemars(with="registry_casework::ActivationStatus"))]activation:Value,single_role_statement:Option<String>});
payload!(UsageData {});
payload!(InternalData {});

macro_rules! reports {
    ($($variant:ident => $name:literal : $data:ty),* $(,)?)=>{
        #[derive(DeriveSerialize)]
        #[cfg_attr(feature="schema",derive(schemars::JsonSchema))]
        #[serde(tag="command",deny_unknown_fields)]
        pub(crate) enum CliReport {$(#[serde(rename=$name)]$variant{#[serde(flatten)]common:ReportCommon,#[serde(flatten,skip_serializing_if="Option::is_none")]data:Option<$data>}),*}
        impl CliReport {
            fn assemble(command:&str,common:ReportCommon,data:Option<Value>)->anyhow::Result<Self>{
                Ok(match command {$($name=>Self::$variant{common,data:data.map(serde_json::from_value::<$data>).transpose()?},)* _=>anyhow::bail!("the CLI report command is not declared")})
            }
        }
        #[cfg(feature="schema")]
        pub(crate) fn payload_members(command:&str)->Option<PayloadMembers>{
            match command {$($name=>Some(serialized_payload_members::<$data>()),)* _=>None}
        }
    }
}

#[cfg(feature = "schema")]
pub(crate) struct PayloadMembers {
    pub(crate) required: Vec<String>,
    pub(crate) present: Vec<String>,
}

#[cfg(feature = "schema")]
fn serialized_payload_members<T: schemars::JsonSchema>() -> PayloadMembers {
    let mut settings = schemars::generate::SchemaSettings::draft2020_12();
    settings.contract = schemars::generate::Contract::Serialize;
    let schema = settings.into_generator().into_root_schema_for::<T>();
    let schema = serde_json::to_value(schema).expect("a generated payload schema serializes");
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|member| {
            member
                .as_str()
                .expect("a generated required member is a string")
                .to_owned()
        })
        .collect();
    let present = schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|properties| properties.keys().cloned())
        .collect();
    PayloadMembers { required, present }
}
reports!(Init=>"init":InitData,Check=>"check":CheckData,Explain=>"explain":ExplainData,Test=>"test":TestData,Types=>"types":TypesData,GenerateIdentityFacts=>"generate-identity-facts":IdentityFactsData,ProviderAdd=>"provider-add":crate::provider_add::ProviderAddData,ProviderPair=>"provider-pair":ProviderPairData,ProviderRefresh=>"provider-refresh":crate::provider_refresh::ProviderRefreshData,Lifecycle=>"lifecycle":LifecycleData,Package=>"package":PackageData,Doctor=>"doctor":DoctorData,Plan=>"plan":PlanData,Apply=>"apply":ApplyData,CancelReview=>"review-recovery-cancel-review":CancelReviewData,Status=>"status":StatusData,Usage=>"usage":UsageData,Internal=>"internal":InternalData);

impl CliReport {
    pub(crate) fn from_value(command: &str, value: Value) -> anyhow::Result<Self> {
        let mut fields = value
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("the CLI command returned no report object"))?;
        let ok = fields
            .remove("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        fields.remove("command");
        fields.remove("status");
        let diagnostics = fields
            .remove("diagnostics")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let mut diagnostics = diagnostics.into_iter().map(diagnostic).collect::<Vec<_>>();
        if !ok {
            if let Some(refusals) = fields
                .get("activation")
                .and_then(|v| v.get("refusals"))
                .and_then(Value::as_array)
            {
                for refusal in refusals.iter().cloned().map(diagnostic) {
                    if !diagnostics.contains(&refusal) {
                        diagnostics.push(refusal);
                    }
                }
            }
            if diagnostics.is_empty() {
                diagnostics.push(Diagnostic::error(
                    "casework.operation.refused",
                    "",
                    "the requested operation was refused",
                    "Read the command details, correct the named configuration, and try again.",
                ));
            }
        }
        let data = match command {
            "plan" => {
                let runtime = fields
                    .remove("runtimeConfig")
                    .ok_or_else(|| anyhow::anyhow!("plan report has no runtime configuration"))?;
                let apply = fields.remove("applyCommand");
                serde_json::json!({"runtimeConfig":runtime,"applyCommand":apply,"plan":fields})
            }
            "status" => {
                let runtime = fields
                    .remove("runtimeConfig")
                    .ok_or_else(|| anyhow::anyhow!("status report has no runtime configuration"))?;
                let statement = fields.remove("singleRoleStatement").unwrap_or(Value::Null);
                serde_json::json!({"runtimeConfig":runtime,"singleRoleStatement":statement,"activation":fields})
            }
            "apply" => {
                let runtime = fields
                    .remove("runtimeConfig")
                    .ok_or_else(|| anyhow::anyhow!("apply report has no runtime configuration"))?;
                let versions = fields
                    .remove("schemaVersionsApplied")
                    .ok_or_else(|| anyhow::anyhow!("apply report has no schema result"))?;
                let effects = fields
                    .remove("effects")
                    .ok_or_else(|| anyhow::anyhow!("apply report has no effects"))?;
                let statement = fields.remove("singleRoleStatement").unwrap_or(Value::Null);
                let mut data = serde_json::json!({"runtimeConfig":runtime,"schemaVersionsApplied":versions,"effects":effects,"singleRoleStatement":statement});
                for member in [
                    "change",
                    "applied",
                    "activeActivationId",
                    "activatedAt",
                    "nextStep",
                ] {
                    if let Some(value) = fields.remove(member) {
                        data[member] = value;
                    }
                }
                data["activation"] = Value::Object(fields);
                data
            }
            _ => Value::Object(fields),
        };
        let common = ReportCommon {
            ok,
            status: if ok {
                ReportStatus::Complete
            } else {
                ReportStatus::DomainRefusal
            },
            api_version: REPORT_API_VERSION,
            kind: REPORT_KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
            diagnostics,
        };
        Self::assemble(command, common, Some(data))
    }

    pub(crate) fn failure(
        command: &str,
        status: ReportStatus,
        diagnostics: Vec<Diagnostic>,
    ) -> anyhow::Result<Self> {
        Self::assemble(
            command,
            ReportCommon {
                ok: false,
                status,
                api_version: REPORT_API_VERSION,
                kind: REPORT_KIND,
                version: registry_platform_buildinfo::DISPLAY_VERSION,
                diagnostics,
            },
            None,
        )
    }
}

fn diagnostic(value: Value) -> Diagnostic {
    if let Ok(diagnostic) = serde_json::from_value::<Diagnostic>(value.clone()) {
        return diagnostic;
    }
    operator_refusal_diagnostic(
        value["code"]
            .as_str()
            .unwrap_or("casework.operation.refused"),
        value["path"].as_str().unwrap_or(""),
        value["message"]
            .as_str()
            .unwrap_or("the requested operation was refused"),
    )
}

pub(crate) fn operator_refusal_diagnostic(code: &str, path: &str, message: &str) -> Diagnostic {
    Diagnostic::error(code,path,message,match code {
        "casework.activation.schema-newer"=>"Use a Casework release that supports this database schema; preserve the database until then.",
        "casework.activation.already-active"=>"The package is already active. Check caseworkctl status before choosing a different package.",
        "casework.activation.retired-schema"=>"Preserve the old database with the release that wrote it and configure a fresh database.",
        "casework.activation.beta-schema"=>"This release supports fresh installs only. Preserve the old database with the release that wrote it, create a fresh database, and apply the package.",
        _=>"Follow the named refusal, then run caseworkctl plan --runtime-config FILE before applying.",
    })
}

#[cfg(all(test, feature = "schema"))]
mod typed_report_tests {
    use super::*;
    #[test]
    fn authored_command_reports_match_the_owning_schema() {
        let directory = crate::canonical_tempdir();
        let project = directory.path().join("review");
        let documents = crate::schema::report_documents().unwrap();
        let schema: Value = serde_json::from_str(&documents["report.schema.json"]).unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let reports = [
            (
                "init",
                crate::project::init(&project, "standalone-decision").unwrap(),
            ),
            (
                "check",
                crate::project::check(&project, false, false).unwrap(),
            ),
            ("explain", crate::project::explain(&project).unwrap()),
            ("test", crate::project::test(&project, false).unwrap()),
            (
                "types",
                crate::project_types::generate(&project, &directory.path().join("types")).unwrap(),
            ),
            (
                "generate-identity-facts",
                serde_json::json!({
                    "ok": true,
                    "output": "facts.yaml",
                    "product": "casework",
                    "claims": 1,
                    "accessProfiles": 4,
                    "assertionIssuers": 0,
                }),
            ),
            (
                "package",
                crate::project::package_dry_run(&project, None).unwrap(),
            ),
            (
                "lifecycle",
                serde_json::json!({"ok":true,"lifecycles":[review_lifecycle()]}),
            ),
            (
                "provider-pair",
                serde_json::json!({
                    "ok": true,
                    "applied": true,
                    "providerId": "applications",
                    "description": "context-providers/applications.json",
                    "contract": {
                        "id": "urn:example:review-context",
                        "revision": format!("sha256:{}", "a".repeat(64)),
                        "schemaDigest": format!("sha256:{}", "b".repeat(64)),
                    },
                    "registryRevision": format!("sha256:{}", "c".repeat(64)),
                    "readerAuthority": {
                        "profile": "review-status",
                        "operation": "get-review-status",
                        "sourceWrites": false,
                    },
                    "taskGrantAuthority": {
                        "profile": "task-context",
                        "operation": "get-task-grant-context",
                        "sourceWrites": false,
                    },
                    "next": "Bind the provider endpoint.",
                }),
            ),
            (
                "provider-refresh",
                serde_json::json!({
                    "ok": true,
                    "project": "review",
                    "providerId": "applications",
                    "actionId": "register-application",
                    "outcome": "refresh-needed",
                    "contract": {
                        "id": "urn:example:review-context",
                        "revision": format!("sha256:{}", "a".repeat(64)),
                        "schemaDigest": format!("sha256:{}", "b".repeat(64)),
                    },
                    "policies": [{
                        "policy": {
                            "id": "application-review",
                            "version": "1",
                            "digest": format!("sha256:{}", "c".repeat(64)),
                        },
                        "fieldsGained": ["applicant.town"],
                        "fieldsLost": [],
                        "fieldsChanged": ["summary"],
                    }],
                    "files": ["casework.yaml"],
                    "sourceWrites": false,
                    "next": "Decide whether reviewers should see these fields.",
                }),
            ),
        ];
        for (command, raw) in reports {
            let report = CliReport::from_value(command, raw)
                .unwrap_or_else(|error| panic!("{command} report: {error}"));
            let value = serde_json::to_value(report).unwrap();
            if let Err(errors) = validator.validate(&value) {
                panic!(
                    "{command} schema mismatch at {}",
                    errors
                        .map(|error| error.instance_path.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );
            }
            assert_eq!(
                value["apiVersion"],
                "id.registrystack.org/formats/casework/report/v1"
            );
            assert_eq!(value["kind"], REPORT_KIND);
        }
    }
    #[test]
    fn typed_report_rejects_unmodelled_payload_instead_of_losing_it() {
        assert!(CliReport::from_value(
            "types",
            serde_json::json!({"ok":true,"output":"types","files":[],"unexpected":true})
        )
        .is_err());
    }

    #[test]
    fn provider_add_command_words_are_flat_outcomes_not_report_statuses() {
        let report = CliReport::from_value(
            "provider-add",
            serde_json::json!({
                "ok": false,
                "outcome": "changes-needed",
                "project": "review",
                "actionId": "correct-address",
                "pattern": "single-reviewer-approval",
                "sourceNamespace": "facility-registry",
                "policyId": "correct-address-review",
                "authorityId": "correct-address-review-authority",
                "providerId": "correct-address-context",
                "contextFields": [],
                "changes": [],
                "deployment": [],
                "bypassPaths": [],
                "sourceWrites": false,
                "next": "Apply the intended BReg changes, then retry.",
                "diagnostics": [{
                    "severity":"error",
                    "code":"casework.provider-add.breg-changes-needed",
                    "path":"--breg-project",
                    "message":"The BReg Action needs authored changes.",
                    "suggestedAction":"Review the proposed changes, apply them, then retry."
                }]
            }),
        )
        .unwrap();
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(value["status"], "domain-refusal");
        assert_eq!(value["outcome"], "changes-needed");
        assert!(value.get("state").is_none());
        assert!(value.get("data").is_none());
    }

    #[test]
    fn usage_and_internal_failures_are_declared_closed_variants() {
        for command in ["usage", "internal"] {
            let report = CliReport::failure(
                command,
                ReportStatus::OperationalFailure,
                vec![Diagnostic::error(
                    "caseworkctl.internal-error",
                    "",
                    "The command stopped because of an internal error.",
                    "Preserve the input and report the diagnostic code.",
                )],
            );
            assert!(report.is_ok(), "{command} failure is not declared");
        }
    }

    #[test]
    fn failed_doctor_reports_keep_activation_refusals_beside_warnings() {
        let report = CliReport::from_value(
            "doctor",
            serde_json::json!({
                "ok": false,
                "runtimeConfig": "runtime.yaml",
                "packageDigest": format!("sha256:{}", "a".repeat(64)),
                "activation": {
                    "active": {"revision": "candidate"},
                    "refusals": [{
                        "severity":"error",
                        "code":"casework.activation.refused",
                        "path":"/package",
                        "message":"The candidate package was refused.",
                        "suggestedAction":"Correct the package, then run doctor again."
                    }]
                },
                "checks": {
                    "configuration":"ready",
                    "package":"ready",
                    "database":"ready",
                    "audit":"ready"
                },
                "diagnostics": [{
                    "severity":"warning",
                    "code":"casework.staffing.insufficient-distinct-approvers",
                    "path":"queues.review",
                    "message":"The serving team is understaffed.",
                    "suggestedAction":"Add another eligible reviewer."
                }]
            }),
        )
        .unwrap();
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(value["diagnostics"].as_array().unwrap().len(), 2);
        assert!(value["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["code"] == "casework.activation.refused"));
    }
}

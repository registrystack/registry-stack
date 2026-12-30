use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use registry_platform_config::claims;
pub use registry_platform_yaml::ProjectIdentity;
use registry_platform_yaml::{
    duplicate_display_text_diagnostics, local_id_collision_diagnostics, lookalike_local_id_pairs,
    ApiVersion, AuthoredDisplayText, AuthoredId, Decoded, Diagnostic, EnvelopeRule, Expect,
    FormatSpec, Identified, LocalId, Reader, Refusal, RemovedKey, Report, RetiredApiVersion,
    ScalarHook, ScalarSite,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::finding::{ConfigFinding, Findings, IDENTIFIER_ACTION, IDENTIFIER_MESSAGE};
use crate::CaseworkActsAs;
use crate::ReviewPolicy;
use crate::MAXIMUM_RECEIPT_RETENTION_DAYS;
use crate::{clock_policy_findings, routing_policy_findings, CalendarPolicy, ClockPolicy};

pub const CASEWORK_API_VERSION: &str = "id.registrystack.org/formats/casework/project/v1";
/// The project header in already sealed v0.52 packages.
pub const SEALED_V052_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/casework/project/v1alpha1";
pub const CASEWORK_KIND: &str = "CaseworkProject";
// Matches the maximum RFC 6749 scope-token size Casework accepts.
const MAXIMUM_REQUIRED_SCOPE_BYTES: usize = 256;
/// The most sources one project declares, which bounds the source
/// descriptions a project check reads.
pub const MAXIMUM_CONTEXT_PROVIDERS: usize = 64;

fn default_page_size() -> usize {
    25
}
fn default_candidate_budget() -> usize {
    100
}
fn default_source_read_budget() -> usize {
    25
}
fn default_concurrency() -> usize {
    4
}
fn default_deadline_ms() -> u64 {
    2_000
}

/// Whether an identifier can select a Casework access profile over HTTP.
#[must_use]
pub fn valid_profile_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAXIMUM_CASEWORK_PROFILE_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn reserved_principal_claim(name: &str, producer: bool) -> bool {
    match name {
        "sub" => false,
        "client_id" if producer => false,
        _ => claims::is_protocol_claim(name) || claims::is_issuer_owned_claim(name),
    }
}

fn valid_required_scope(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAXIMUM_REQUIRED_SCOPE_BYTES
        && value.bytes().all(|byte| {
            byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
        })
}

/// Whether an identifier can be stored and selected by the Casework directory.
#[must_use]
pub fn valid_directory_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAXIMUM_DIRECTORY_IDENTIFIER_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseworkProject {
    pub api_version: String,
    pub kind: String,
    pub project: ProjectIdentity,
    #[serde(
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<AccessProfile>")
    )]
    pub access_profiles: Vec<AccessProfile>,
    #[serde(
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<QueuePolicy>")
    )]
    pub queues: Vec<QueuePolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<crate::ReviewContextProviderPolicy>"
        )
    )]
    pub context_providers: Vec<crate::ReviewContextProviderPolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<TeamPolicy>")
    )]
    pub teams: Vec<TeamPolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "serialize_project_review_policies"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ReviewPolicy>")
    )]
    pub review_policies: Vec<ReviewPolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ReviewProducerPolicy>")
    )]
    pub trusted_producers: Vec<ReviewProducerPolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<CalendarPolicy>")
    )]
    pub calendars: Vec<CalendarPolicy>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "serialize_project_clocks"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ClockPolicy>")
    )]
    pub clocks: Vec<ClockPolicy>,
    #[serde(default)]
    pub inbox: InboxPolicy,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<crate::TaskTemplate>")
    )]
    pub task_templates: Vec<crate::TaskTemplate>,
    /// Task hooks, keyed by hook id (CFG-ID-5) and held sorted by id. Each
    /// tells one receiver that an officer has something to do. A project that
    /// tells nobody omits the member.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<crate::TaskHookPolicy, 0, 64>"
        )
    )]
    pub hooks: Vec<crate::TaskHookPolicy>,
}

/// Serialize one project collection in its authored, ID-keyed form. Some of
/// its item types deliberately serialize nested collections as arrays for the
/// served HTTP contract; a `CaseworkProject` must instead write those nested
/// collections in the mapping form its authored reader accepts.
fn serialize_project_collection<S, T>(
    items: &[T],
    nested_id_keyed_members: &[&str],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
    T: Serialize + Identified,
{
    use serde::ser::Error as _;

    let mut authored = BTreeMap::new();
    for item in items {
        let mut value = serde_json::to_value(item).map_err(S::Error::custom)?;
        let members = value
            .as_object_mut()
            .ok_or_else(|| S::Error::custom("an ID-keyed project item must serialize as a map"))?;
        members.remove("id");
        for member in nested_id_keyed_members {
            let Some(nested) = members.get_mut(*member) else {
                continue;
            };
            let serde_json::Value::Array(entries) = std::mem::take(nested) else {
                return Err(S::Error::custom(format!(
                    "the nested project collection `{member}` must serialize as a list"
                )));
            };
            let mut keyed = serde_json::Map::new();
            for mut entry in entries {
                let entry_members = entry.as_object_mut().ok_or_else(|| {
                    S::Error::custom(format!(
                        "an item in the nested project collection `{member}` must serialize as a map"
                    ))
                })?;
                let id = entry_members
                    .remove("id")
                    .and_then(|id| id.as_str().map(str::to_owned))
                    .ok_or_else(|| {
                        S::Error::custom(format!(
                            "an item in the nested project collection `{member}` must carry an id"
                        ))
                    })?;
                keyed.insert(id, entry);
            }
            *nested = serde_json::Value::Object(keyed);
        }
        authored.insert(item.id(), value);
    }
    authored.serialize(serializer)
}

fn serialize_project_review_policies<S>(
    policies: &[ReviewPolicy],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serialize_project_collection(policies, &["outcomes"], serializer)
}

fn serialize_project_clocks<S>(clocks: &[ClockPolicy], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serialize_project_collection(clocks, &["reminders"], serializer)
}

/// The pointer to a named item of an id-keyed collection (CFG-ID-5).
fn keyed(collection: &str, id: &str) -> String {
    format!(
        "/{collection}/{}",
        registry_platform_yaml::escape_pointer_segment(id)
    )
}

/// The named lists of a project are unique by `id` (CFG-ID-5).
macro_rules! identified {
    ($($item:ty),+ $(,)?) => {$(
        impl Identified for $item {
            fn id(&self) -> &str {
                &self.id
            }
        }
    )+};
}
identified!(
    AccessProfile,
    QueuePolicy,
    crate::ReviewContextProviderPolicy,
    TeamPolicy,
    ReviewPolicy,
    ReviewProducerPolicy,
    CalendarPolicy,
    crate::TaskTemplate,
);

impl Identified for ClockPolicy {
    fn id(&self) -> &str {
        ClockPolicy::id(self)
    }
}

const PROJECT_VERSION_REPLACEMENT: &str =
    "Write apiVersion: id.registrystack.org/formats/casework/project/v1.";
const EARLIER_PROJECT_VERSION: RetiredApiVersion<'static> = RetiredApiVersion {
    api_version: "registry.registrystack.org/casework/v1alpha1",
    replacement: PROJECT_VERSION_REPLACEMENT,
};

/// The format a `casework.yaml` file declares (CFG-ENV-1).
pub const CASEWORK_PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: CASEWORK_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(CASEWORK_API_VERSION)],
        retired_api_versions: &[
            RetiredApiVersion {
                api_version: SEALED_V052_PROJECT_API_VERSION,
                replacement: PROJECT_VERSION_REPLACEMENT,
            },
            EARLIER_PROJECT_VERSION,
        ],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/casework",
            replacement:
                "Write the project identity as project: {id: PROJECT_ID, version: \"VERSION\"}.",
        },
        RemovedKey {
            pointer: "/clocks/*/scope",
            replacement: "Write the clock's kind as type: subject or type: stage.",
        },
        RemovedKey {
            pointer: "/clocks/*/after/elapsed",
            replacement: "Write the budget in one unit, such as after: {hours: 48}; after: {minutes: N} and after: {days: N}, each day 24 hours, are also accepted. See row F1 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/reviewPolicies/*/retention/terminalDays",
            replacement: "Write the same number of days as retention.terminalRetentionDays. See row F2 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/reviewPolicies/*/retention/accountabilityDays",
            replacement: "Write the same number of days as retention.accountabilityRetentionDays. See row F2 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/trustedProducers/*/recoveryDays",
            replacement: "Write the same number of days as retention: {receiptRetentionDays: N}, at most 365. See row F3 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/accessProfiles/*/id",
            replacement: "Write accessProfiles as a mapping from each id to the rest of its entry, accessProfiles: {PROFILE_ID: {actsAs: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/accessProfiles/*/role",
            replacement: "Write the same value as actsAs.",
        },
        RemovedKey {
            pointer: "/queues/*/id",
            replacement: "Write queues as a mapping from each id to the rest of its entry, queues: {QUEUE_ID: {label: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/teams/*/id",
            replacement: "Write teams as a mapping from each id to the rest of its entry, teams: {TEAM_ID: {label: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/trustedProducers/*/id",
            replacement: "Write trustedProducers as a mapping from each id to the rest of its entry, trustedProducers: {PRODUCER_ID: {profile: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/calendars/*/id",
            replacement: "Write calendars as a mapping from each id to the rest of its entry, calendars: {CALENDAR_ID: {timezone: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/clocks/*/id",
            replacement: "Write clocks as a mapping from each id to the rest of its entry, clocks: {CLOCK_ID: {type: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/contextProviders/*/id",
            replacement: "Write contextProviders as a mapping from each id to the rest of its entry, contextProviders: {PROVIDER_ID: {capabilities: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/reviewPolicies/*/id",
            replacement: "Write reviewPolicies as a mapping from each id to the rest of its entry, reviewPolicies: {POLICY_ID: {version: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/taskTemplates/*/id",
            replacement: "Write taskTemplates as a mapping from each id to the rest of its entry, taskTemplates: {TEMPLATE_ID: {version: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/reviewPolicies/*/outcomes/*/id",
            replacement: "Write outcomes as a mapping from each id to the rest of its entry, outcomes: {OUTCOME_ID: {label: ...}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/clocks/*/reminders/*/id",
            replacement: "Write reminders as a mapping from each id to its lead time, reminders: {REMINDER_ID: {before: {workingDays: N}}}, with no id member. See row F4 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/clocks/*/completeOn",
            replacement: "Remove completeOn; a subject clock completes when the review result is terminal. See row F7 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/clocks/*/atRisk/workingDaysBefore",
            replacement: "Write the lead time as atRisk: {before: {workingDays: N}}. See row F8 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/clocks/*/reminders/*/workingDaysBefore",
            replacement: "Write the reminder's lead time as {before: {workingDays: N}}. See row F8 of the format table in the Casework CHANGELOG.",
        },
        RemovedKey {
            pointer: "/reviewPolicies/*/routing/*/when/activity",
            replacement: "Remove activity; routing applies whenever a task is created, and a rule that names a stage matches only that stage's tasks. See row F9 of the format table in the Casework CHANGELOG.",
        },
    ],
};

const SEALED_PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[
            ApiVersion::current(CASEWORK_API_VERSION),
            ApiVersion::current(SEALED_V052_PROJECT_API_VERSION),
        ],
        retired_api_versions: &[EARLIER_PROJECT_VERSION],
    },
    ..CASEWORK_PROJECT_FORMAT
};

/// The name a project read from bytes carries in its diagnostics.
pub const CASEWORK_PROJECT_FILE: &str = "casework.yaml";

const PROFILE_IDENTIFIER_MESSAGE: &str =
    "expected 1 to 128 ASCII letters, digits, '-', '_', '.', or ':'";
const PROFILE_IDENTIFIER_ACTION: &str = "Write an access profile identifier, such as caseworker.";
const REVIEW_NAME_MESSAGE: &str = "expected 1 to 128 ASCII letters, digits, '-', '_', '.', or ':'";
const UNKNOWN_QUEUE_MESSAGE: &str = "no queue in queues has this id";
const UNKNOWN_QUEUE_ACTION: &str = "Name a queue declared under queues.";
const UNKNOWN_CLOCK_MESSAGE: &str = "no clock in clocks has this id";
const UNKNOWN_CLOCK_ACTION: &str = "Name a clock declared under clocks.";
const INBOX_CONTINUATION_FLOOR_REASON: &str = "rechecking a current continuation anchor uses one source read and the next current task needs another";

/// Refuses every `${...}` expression in `casework.yaml`: substitution applies
/// to `runtime.yaml` only (CFG-SEC-2). The action names where the deployment
/// binds a value instead.
struct AuthoredSubstitution;

impl AuthoredSubstitution {
    fn check(site: &ScalarSite<'_>) -> Result<(), Refusal> {
        if !contains_environment_expression(site.text) {
            return Ok(());
        }
        let issuer = matches!(
            site.keys.last(),
            Some(&("issuer" | "trustedInitiatorIssuer"))
        );
        let suggested_action = if issuer {
            "Write the issuer in casework.yaml directly; runtime.yaml binds no issuer of an authored principal, so a deployment that trusts a different issuer builds its own package."
        } else {
            "Write the value in casework.yaml directly; substitution applies to runtime.yaml only, where sources.<id> binds a source endpoint and its credentials and destinations.hooks.<id> binds a completion destination."
        };
        Err(Refusal {
            code: "config.substitution-not-allowed".to_owned(),
            message: "a `${...}` expression is written in casework.yaml; substitution applies to runtime.yaml only".to_owned(),
            suggested_action: suggested_action.to_owned(),
        })
    }
}

impl ScalarHook for AuthoredSubstitution {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Self::check(site)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        Self::check(site)?;
        retired_clock_value(site).map(|()| None)
    }
}

/// Refuses a clock value the format table retired, naming its replacement
/// and its row. A retired key is refused through the format's removed keys;
/// these are values, so the reader's key table cannot see them.
fn retired_clock_value(site: &ScalarSite<'_>) -> Result<(), Refusal> {
    let in_clock = site.keys.first() == Some(&"clocks") && site.keys.len() <= 3;
    let (value, action) = match (in_clock, site.keys.last(), site.text) {
        (true, Some(&"type"), "activity") => (
            "activity",
            "Write type: stage. See row F5 of the format table in the Casework CHANGELOG.",
        ),
        (true, Some(&"anchor"), "request-accepted-at") => (
            "request-accepted-at",
            "Write anchor: {type: request-accepted}. See row F6 of the format table in the Casework CHANGELOG.",
        ),
        (true, Some(&"anchor"), "stage-entered-at") => (
            "stage-entered-at",
            "Write anchor: {type: stage-entered}. See row F6 of the format table in the Casework CHANGELOG.",
        ),
        _ => return Ok(()),
    };
    Err(Refusal {
        code: "config.unknown-variant".to_owned(),
        message: format!("`{value}` is no longer accepted"),
        suggested_action: action.to_owned(),
    })
}

/// Whether `text` holds a `${NAME}`, `${NAME:-default}`, or `${NAME:?message}`
/// expression, the forms runtime substitution reads.
pub(crate) fn contains_environment_expression(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let name_end = after
            .find(|character: char| character != '_' && !character.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        let name = &after[..name_end];
        let tail = &after[name_end..];
        let mut characters = name.chars();
        let valid_name =
            matches!(characters.next(), Some(first) if first == '_' || first.is_ascii_alphabetic());
        if valid_name && (tail.starts_with('}') || tail.starts_with(":-") || tail.starts_with(":?"))
        {
            return true;
        }
        rest = after;
    }
    false
}

impl CaseworkProject {
    /// Read and check one `casework.yaml` file through the shared reader.
    /// `file` is the name diagnostics carry. A refusal is the report a check
    /// command prints unchanged: every structural problem, or every finding
    /// of the semantic checks, each at its position.
    fn decode(file: &str, bytes: &[u8], format: &FormatSpec<'_>) -> Result<Decoded<Self>, Report> {
        let mut hook = AuthoredSubstitution;
        Reader::new(file)
            .with_hook(&mut hook)
            .decode::<Self>(bytes, &Expect::one(format))
            .map_err(|mut report| {
                for diagnostic in report.diagnostics_mut() {
                    if diagnostic.code == "config.out-of-range"
                        && matches!(
                            diagnostic.path.as_str(),
                            "/inbox/maximumSourceReads" | "/inbox/maximumCandidateScan"
                        )
                    {
                        diagnostic.message.push_str(": ");
                        diagnostic.message.push_str(INBOX_CONTINUATION_FLOOR_REASON);
                    }
                }
                report
            })
    }

    /// Discover exact local schema inputs without reading the filesystem.
    /// The same positioned, structural reader is used by compilation.
    pub fn schema_references(file: &str, bytes: &[u8]) -> Result<Vec<String>, Report> {
        Self::schema_references_with_format(file, bytes, &CASEWORK_PROJECT_FORMAT)
    }

    /// Discover schemas in project bytes captured against a verified package seal.
    pub fn sealed_schema_references(file: &str, bytes: &[u8]) -> Result<Vec<String>, Report> {
        Self::schema_references_with_format(file, bytes, &SEALED_PROJECT_FORMAT)
    }

    fn schema_references_with_format(
        file: &str,
        bytes: &[u8],
        format: &FormatSpec<'_>,
    ) -> Result<Vec<String>, Report> {
        let decoded = Self::decode(file, bytes, format)?;
        Ok(decoded
            .value
            .review_policies
            .iter()
            .filter_map(|policy| {
                policy
                    .display_schema
                    .get("$ref")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }

    /// Compile captured current project and schema bytes without ambient files.
    pub fn read_with_schemas(
        file: &str,
        bytes: &[u8],
        schemas: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Decoded<Self>, Report> {
        Self::read_with_schema_map(file, bytes, schemas, &CASEWORK_PROJECT_FORMAT)
    }

    /// Compile project and schema bytes captured against a verified package seal.
    /// Keep a v0.52 header for later policy validation. Only that sealed
    /// format can retain a trusted initiator issuer without a claim pin.
    pub fn read_sealed_with_schemas(
        file: &str,
        bytes: &[u8],
        schemas: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Decoded<Self>, Report> {
        Self::read_with_schema_map(file, bytes, schemas, &SEALED_PROJECT_FORMAT)
    }

    fn read_with_schema_map(
        file: &str,
        bytes: &[u8],
        schemas: &BTreeMap<String, Vec<u8>>,
        format: &FormatSpec<'_>,
    ) -> Result<Decoded<Self>, Report> {
        Self::read_with_resolver(file, bytes, format, |reference| {
            schemas.get(reference).cloned().ok_or(())
        })
    }

    pub fn read(file: &str, bytes: &[u8]) -> Result<Decoded<Self>, Report> {
        let directory = Path::new(file)
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Self::read_with_resolver(file, bytes, &CASEWORK_PROJECT_FORMAT, |reference| {
            let root = directory.canonicalize().map_err(|_| ())?;
            let path = root.join(reference).canonicalize().map_err(|_| ())?;
            if !path.starts_with(&root) {
                return Err(());
            }
            let metadata = std::fs::metadata(&path).map_err(|_| ())?;
            if !metadata.is_file() || metadata.len() > 64 * 1024 {
                return Err(());
            }
            std::fs::read(path).map_err(|_| ())
        })
    }

    fn read_with_resolver(
        file: &str,
        bytes: &[u8],
        format: &FormatSpec<'_>,
        resolver: impl Fn(&str) -> Result<Vec<u8>, ()>,
    ) -> Result<Decoded<Self>, Report> {
        let mut decoded = Self::decode(file, bytes, format)?;
        let integrity = project_integrity_diagnostics(&mut decoded);
        let schema_findings = decoded.value.resolve_display_schemas(resolver);
        if !schema_findings.is_empty() {
            return Err(decoded.document.report_with(
                schema_findings
                    .iter()
                    .map(|finding| finding.to_diagnostic(&decoded.document))
                    .chain(integrity),
            ));
        }
        let findings = decoded.value.semantic_findings();
        let report = decoded.document.report_with(
            findings
                .iter()
                .map(|finding| finding.to_diagnostic(&decoded.document))
                .chain(integrity),
        );
        if report.has_errors() {
            Err(report)
        } else {
            Ok(decoded)
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigLoadError> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(ConfigLoadError::Read)?;
        Self::read(&path.display().to_string(), &bytes)
            .map(|decoded| decoded.value)
            .map_err(ConfigLoadError::Refused)
    }

    /// Decode and validate one captured Casework project document.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ConfigLoadError> {
        Self::read(CASEWORK_PROJECT_FILE, bytes)
            .map(|decoded| decoded.value)
            .map_err(ConfigLoadError::Refused)
    }

    pub fn check(&self) -> Result<(), ConfigError> {
        let findings = self.findings();
        if findings.is_empty() {
            Ok(())
        } else {
            Err(ConfigError { findings })
        }
    }

    /// Every problem the semantic checks find, each located by an RFC 6901
    /// pointer into the project (CFG-DIAG-5).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn findings(&self) -> Vec<ConfigFinding> {
        let mut findings = self.semantic_findings();
        findings.extend(project_local_id_collision_findings(self));
        findings
    }

    #[allow(clippy::too_many_lines)]
    fn semantic_findings(&self) -> Vec<ConfigFinding> {
        let mut findings = Findings::default();
        // The authored reader refuses the v0.52 header. Policy compilation
        // also rechecks projects already captured by the sealed reader.
        if !matches!(
            self.api_version.as_str(),
            CASEWORK_API_VERSION | SEALED_V052_PROJECT_API_VERSION
        ) {
            findings.push(
                "casework.project.wrong-api-version",
                "/apiVersion",
                "this is not the Casework project apiVersion",
                PROJECT_VERSION_REPLACEMENT,
            );
        }
        if self.kind != CASEWORK_KIND {
            findings.push(
                "casework.project.wrong-kind",
                "/kind",
                "this is not the Casework project kind",
                format!("Write kind: {CASEWORK_KIND}."),
            );
        }
        if self.project.version.is_empty() {
            findings.push(
                "casework.project.empty-version",
                "/project/version",
                "the project version is empty",
                "Write the project version, such as 1.",
            );
        }
        self.task_template_findings(&mut findings);
        let queues: BTreeSet<_> = self.queues.iter().map(|queue| queue.id.clone()).collect();
        self.queue_findings(&mut findings);
        self.access_profile_findings(&mut findings);
        self.review_policy_findings(&mut findings, &queues);
        self.trusted_producer_findings(&mut findings);
        if self.review_policies.is_empty() {
            findings.push(
                "casework.project.no-work",
                "",
                "the project declares no reviewPolicies",
                "Declare a review policy under reviewPolicies.",
            );
        }
        for finding in clock_policy_findings(&self.calendars, &self.clocks, &queues) {
            findings.add(finding);
        }
        self.context_provider_findings(&mut findings);
        self.team_findings(&mut findings, &queues);
        self.inbox.findings(&mut findings);
        self.task_hook_findings(&mut findings);
        findings.into_vec()
    }

    pub fn compile_policy(
        &self,
        id: &str,
    ) -> Result<crate::ReviewPolicyClosure, crate::ReviewPolicyError> {
        self.review_policies
            .iter()
            .find(|policy| policy.id == id)
            .ok_or(crate::ReviewPolicyError::Identity)?
            .compile(self)
    }

    /// Purpose capabilities reachable from this policy, rather than every
    /// capability another policy may use on the same provider.
    pub fn required_context_capabilities(
        &self,
        policy: &ReviewPolicy,
    ) -> BTreeSet<crate::ReviewContextCapability> {
        use crate::ReviewContextCapability as Capability;
        if matches!(policy.context, crate::ReviewContextPolicy::Submitted) {
            return BTreeSet::new();
        }
        let mut required = BTreeSet::from([Capability::HumanDisplay, Capability::ServiceStatus]);
        if !policy.routing_fields().is_empty() {
            required.insert(Capability::RoutingContext);
        }
        if self.task_templates.iter().any(|template| {
            template.review_policies.contains(&policy.id) && !template.subjects.is_empty()
        }) {
            required.insert(Capability::TaskGrantContext);
        }
        required
    }

    /// The configuration a policy uses, and nothing else the project holds. The
    /// policy digest covers all of it, so an unrelated queue, team, profile or
    /// policy must not appear here.
    pub(crate) fn policy_dependencies(
        &self,
        policy: &ReviewPolicy,
    ) -> crate::ReviewPolicyDependencies {
        let clocks: Vec<_> = self
            .clocks
            .iter()
            .filter(|clock| policy.clocks.iter().any(|id| id == clock.id()))
            .cloned()
            .collect();
        let calendars = self.calendars.iter().filter(|calendar| clocks.iter().any(|clock| matches!(clock, ClockPolicy::Stage { calendar: id, .. } if *id == calendar.id))).cloned().collect();
        let trusted_producers: Vec<_> = self
            .trusted_producers
            .iter()
            .filter(|producer| producer.review_policies.contains(&policy.id))
            .cloned()
            .map(|mut producer| {
                producer.review_policies.retain(|id| *id == policy.id);
                producer
            })
            .collect();
        let office = policy.office_controls();
        let limit = office
            .as_ref()
            .and_then(|c| c.formal_return.as_ref())
            .and_then(|f| f.limit.as_ref());
        let used_queues: BTreeSet<&str> = policy
            .stages
            .iter()
            .map(|stage| stage.queue.as_str())
            .chain(policy.routing.iter().map(|rule| rule.queue.as_str()))
            .chain(limit.map(|limit| limit.escalation_queue.as_str()))
            .chain(clocks.iter().flat_map(|clock| {
                match clock {
                    ClockPolicy::Subject { .. } => Vec::new(),
                    ClockPolicy::Stage { steps, .. } => steps
                        .iter()
                        .map(|step| step.action.reassign.queue.as_str())
                        .collect(),
                }
            }))
            .collect();
        let teams: Vec<_> = self
            .teams
            .iter()
            .cloned()
            .map(|mut team| {
                team.serves
                    .retain(|queue| used_queues.contains(queue.as_str()));
                team
            })
            .filter(|team| !team.serves.is_empty())
            .collect();
        let mut used_profiles: BTreeSet<&str> = policy
            .stages
            .iter()
            .flat_map(|stage| stage.deciding_profiles.iter().map(String::as_str))
            .chain(
                trusted_producers
                    .iter()
                    .map(|producer| producer.profile.as_str()),
            )
            .collect();
        if office
            .as_ref()
            .is_some_and(|c| !c.questions.is_empty() || c.formal_return.is_some())
        {
            used_profiles.extend(
                trusted_producers
                    .iter()
                    .filter_map(|p| p.initiator_profile.as_deref()),
            );
        }
        let access_profiles = self
            .access_profiles
            .iter()
            .filter(|profile| used_profiles.contains(profile.id.as_str()))
            .cloned()
            .collect();
        crate::ReviewPolicyDependencies {
            access_profiles,
            queues: self
                .queues
                .iter()
                .filter(|queue| used_queues.contains(queue.id.as_str()))
                .cloned()
                .collect(),
            teams,
            clocks,
            calendars,
            context_provider: match &policy.context {
                crate::ReviewContextPolicy::Submitted => None,
                crate::ReviewContextPolicy::CurrentSource { provider, .. } => self
                    .context_providers
                    .iter()
                    .find(|candidate| candidate.id == *provider)
                    .cloned()
                    .map(|mut dependency| {
                        let required = self.required_context_capabilities(policy);
                        dependency
                            .capabilities
                            .retain(|capability| required.contains(capability));
                        dependency
                            .service_profiles
                            .retain(|capability, _| required.contains(capability));
                        dependency
                    }),
            },
            task_templates: self
                .task_templates
                .iter()
                .filter(|template| template.review_policies.contains(&policy.id))
                .map(|template| template.for_policy(&policy.id))
                .collect(),
            trusted_producers,
            inbox: None,
        }
    }

    fn resolve_display_schemas(
        &mut self,
        resolver: impl Fn(&str) -> Result<Vec<u8>, ()>,
    ) -> Vec<ConfigFinding> {
        let mut findings = Findings::default();
        for policy in &mut self.review_policies {
            let at = format!("{}/displaySchema", keyed("reviewPolicies", &policy.id));
            let reference = policy
                .display_schema
                .get("$ref")
                .and_then(serde_json::Value::as_str);
            let bytes = if let Some(reference) = reference {
                let relative = Path::new(reference);
                let safe = policy
                    .display_schema
                    .as_object()
                    .is_some_and(|object| object.len() == 1)
                    && !relative.is_absolute()
                    && !reference.is_empty()
                    && relative.components().all(|part| {
                        matches!(
                            part,
                            std::path::Component::Normal(_) | std::path::Component::CurDir
                        )
                    });
                let read = if safe { resolver(reference) } else { Err(()) };
                let Ok(bytes) = read else {
                    findings.push(
                        "casework.review-policy.schema-artifact",
                        format!("{at}/$ref"),
                        "the captured local display schema is absent or outside the project",
                        "Capture one bounded local JSON schema file relative to casework.yaml.",
                    );
                    continue;
                };
                bytes
            } else {
                let Ok(bytes) =
                    registry_platform_canonical_json::canonicalize_json(&policy.display_schema)
                else {
                    findings.push(
                        "casework.review-policy.schema-artifact",
                        &at,
                        "the inline schema cannot be canonically encoded",
                        "Write a bounded JSON schema object.",
                    );
                    continue;
                };
                bytes
            };
            if bytes.len() > 64 * 1024 {
                findings.push(
                    "casework.review-policy.schema-artifact",
                    &at,
                    "the display schema exceeds the artifact byte bound",
                    "Keep the schema within 64 KiB.",
                );
                continue;
            }
            if let crate::ReviewContextPolicy::CurrentSource { contract, .. } = &policy.context {
                if crate::ContentDigest::for_bytes(&bytes) != contract.schema_digest {
                    findings.push("casework.review-policy.schema-digest",&at,"the schema bytes do not match context.contract.schemaDigest", "Export the producer contract and file together; for inline schemas hash their canonical JSON bytes.");
                    continue;
                }
            }
            match serde_json::from_slice(&bytes) {
                Ok(schema) => policy.display_schema = schema,
                Err(_) => findings.push(
                    "casework.review-policy.schema-artifact",
                    &at,
                    "the captured display schema is not JSON",
                    "Export one bounded local JSON schema file.",
                ),
            }
        }
        findings.into_vec()
    }

    fn context_provider_findings(&self, findings: &mut Findings) {
        use crate::{ReviewContextCapability as Capability, ReviewContextPolicy};
        if self.context_providers.len() > MAXIMUM_CONTEXT_PROVIDERS {
            findings.push(
                "casework.context-provider.too-many",
                "/contextProviders",
                "at most 64 context providers may be declared",
                "Remove unused providers.",
            );
        }
        findings.repeated(
            self.context_providers
                .iter()
                .map(|p| (keyed("contextProviders", &p.id), p.id.as_str())),
            "casework.context-provider.duplicate-id",
            "this provider id is already declared",
            "Give each provider a unique id.",
        );
        for provider in &self.context_providers {
            let at = keyed("contextProviders", &provider.id);
            for (name, value) in [
                ("id", &provider.id),
                ("sourceNamespace", &provider.source_namespace),
                ("deploymentRef", &provider.deployment_ref),
            ] {
                if !valid_review_name(value) {
                    findings.push(
                        "casework.context-provider.invalid-identity",
                        format!("{at}/{name}"),
                        "a provider identity is invalid",
                        "Write one bounded identifier.",
                    );
                }
            }
            let unique: BTreeSet<_> = provider.capabilities.iter().copied().collect();
            if unique.is_empty() || unique.len() != provider.capabilities.len() {
                findings.push(
                    "casework.context-provider.capabilities",
                    format!("{at}/capabilities"),
                    "capabilities must be nonempty and unique",
                    "Declare each implemented purpose once.",
                );
            }
            for (capability, profile) in &provider.service_profiles {
                if *capability == Capability::HumanDisplay
                    || !unique.contains(capability)
                    || !valid_profile_identifier(profile)
                {
                    findings.push("casework.context-provider.service-profile",format!("{at}/serviceProfiles"),"serviceProfiles must name a declared service capability and a bounded source profile", "Bind only purpose-specific service profiles.");
                }
            }
        }
        let mut templates_reported = BTreeSet::new();
        for policy in &self.review_policies {
            if let ReviewContextPolicy::CurrentSource { provider, contract } = &policy.context {
                let at = format!("{}/context", keyed("reviewPolicies", &policy.id));
                if !bounded_config_text(&contract.id, crate::MAXIMUM_CONTEXT_CONTRACT_ID_BYTES) {
                    findings.push(
                        "casework.review-policy.context-contract",
                        format!("{at}/contract/id"),
                        "the contract id is invalid",
                        "Copy the producer contract's exact id.",
                    );
                }
                let Some(provider) = self
                    .context_providers
                    .iter()
                    .find(|candidate| candidate.id == *provider)
                else {
                    findings.push(
                        "casework.review-policy.unknown-provider",
                        format!("{at}/provider"),
                        "no context provider has this id",
                        "Declare this provider under contextProviders.",
                    );
                    continue;
                };
                let required = self.required_context_capabilities(policy);
                for capability in required {
                    if !provider.capabilities.contains(&capability)
                        || (capability != Capability::HumanDisplay
                            && !provider.service_profiles.contains_key(&capability))
                    {
                        if capability == Capability::TaskGrantContext {
                            // Only a template's subjects need this capability,
                            // so the finding names each template at its subjects.
                            for template in self.task_templates.iter().filter(|template| {
                                template.review_policies.contains(&policy.id)
                                    && !template.subjects.is_empty()
                            }) {
                                if templates_reported.insert(template.id.clone()) {
                                    findings.push(
                                        "casework.task-template.provider-capability",
                                        format!("{}/subjects", keyed("taskTemplates", &template.id)),
                                        format!(
                                            "task template {} declares subjects, which need the task-grant-context capability, and context provider {} does not declare it with a service profile",
                                            template.id, provider.id
                                        ),
                                        format!(
                                            "Remove `subjects` from task template {}, or bind the template to review policies whose source serves task-grant context.",
                                            template.id
                                        ),
                                    );
                                }
                            }
                            continue;
                        }
                        findings.push(
                            "casework.review-policy.provider-capability",
                            format!("{at}/provider"),
                            "the provider lacks a required purpose capability or service profile",
                            "Declare and implement only the service capabilities this policy uses.",
                        );
                    }
                }
                for producer in self
                    .trusted_producers
                    .iter()
                    .filter(|producer| producer.review_policies.contains(&policy.id))
                {
                    if !producer
                        .source_namespaces
                        .contains(&provider.source_namespace)
                    {
                        findings.push(
                            "casework.review-policy.provider-namespace",
                            format!("{at}/provider"),
                            "the provider namespace is not admitted for a trusted producer",
                            "Align the exact producer and context-provider namespace.",
                        );
                    }
                }
            }
            let projection = policy.routing_fields();
            if policy.routing.is_empty() {
                continue;
            }
            let metadata = crate::RoutingSourceMetadata {
                stages: policy.stages.iter().map(|stage| stage.id.clone()).collect(),
                fields: policy
                    .display_schema
                    .get("properties")
                    .and_then(serde_json::Value::as_object)
                    .into_iter()
                    .flat_map(|properties| properties.iter())
                    .filter(|(field, _)| projection.contains(field))
                    .map(|(field, schema)| crate::RoutingFieldDescriptor {
                        field: field.clone(),
                        api_name: field.clone(),
                        schema: schema.clone(),
                    })
                    .collect::<Vec<_>>(),
            };
            if let Some(stage) = policy.stages.first() {
                for finding in routing_policy_findings(
                    &stage.queue,
                    &projection,
                    &policy.routing,
                    &self.queues.iter().map(|queue| queue.id.clone()).collect(),
                    Some(&metadata),
                ) {
                    let path = match finding.path.as_str() {
                        // Every stage queue is already checked at its authored path.
                        "/queue" => continue,
                        // The projection is derived from rule predicates, not authored.
                        // Its unknown fields are also reported at each offending rule;
                        // only the aggregate size finding needs a project location.
                        "/projection" => "/routing",
                        path if path.starts_with("/projection/") => continue,
                        path => path,
                    };
                    findings.push(
                        finding.reason.code(),
                        format!("{}{path}", keyed("reviewPolicies", &policy.id)),
                        finding.reason.message(),
                        finding.reason.suggested_action(),
                    );
                }
            }
        }
    }

    fn team_findings(&self, findings: &mut Findings, queues: &BTreeSet<String>) {
        findings.repeated(
            self.teams
                .iter()
                .map(|t| (keyed("teams", &t.id), t.id.as_str())),
            "casework.team.duplicate-id",
            "this team id is already declared",
            "Give each team a unique id.",
        );
        for team in &self.teams {
            let at = keyed("teams", &team.id);
            if !valid_directory_identifier(&team.id) {
                findings.push(
                    "casework.team.identity",
                    &at,
                    "the team id is invalid",
                    "Write a bounded id.",
                );
            }
            if !crate::typed::valid_display_label(&team.label, 160) {
                findings.push(
                    "casework.team.identity",
                    format!("{at}/label"),
                    "the team label is empty, over 160 bytes, or contains a character that cannot be shown safely",
                    "Write a short display label without hidden reordering controls, line separators, byte-order marks, or Unicode noncharacters.",
                );
            }
            if team.serves.is_empty() || team.serves.iter().any(|queue| !queues.contains(queue)) {
                findings.push(
                    "casework.team.queues",
                    format!("{at}/serves"),
                    "the team must serve declared queues",
                    "Name one or more declared queues.",
                );
            }
            for (name, ids, role) in [
                (
                    "memberProfiles",
                    &team.member_profiles,
                    CaseworkActsAs::Staff,
                ),
                (
                    "supervisorProfiles",
                    &team.supervisor_profiles,
                    CaseworkActsAs::Supervisor,
                ),
            ] {
                if ids.is_empty()
                    || ids.iter().any(|id| {
                        !self
                            .access_profiles
                            .iter()
                            .any(|profile| profile.id == *id && profile.acts_as == role)
                    })
                {
                    findings.push(
                        "casework.team.profiles",
                        format!("{at}/{name}"),
                        "a team profile is absent or has the wrong role",
                        "Name declared profiles of the required role.",
                    );
                }
            }
        }
    }

    fn task_template_findings(&self, findings: &mut Findings) {
        if self.task_templates.len() > 64 {
            findings.push(
                "casework.task-template.too-many",
                "/taskTemplates",
                "at most 64 task templates may be declared",
                "Remove task templates until no more than the bound remain.",
            );
        }
        findings.repeated(
            self.task_templates
                .iter()
                .map(|template| (keyed("taskTemplates", &template.id), template.id.as_str())),
            "casework.task-template.duplicate-id",
            "this task template id is already declared",
            "Give every task template a unique id.",
        );
        for template in &self.task_templates {
            findings.extend_under(
                &keyed("taskTemplates", &template.id),
                template.findings(self),
            );
        }
    }

    fn queue_findings(&self, findings: &mut Findings) {
        if self.queues.is_empty() {
            findings.push(
                "casework.queue.none",
                "/queues",
                "a project declares at least one queue",
                "Declare a queue under queues.",
            );
        }
        findings.repeated(
            self.queues
                .iter()
                .map(|queue| (keyed("queues", &queue.id), queue.id.as_str())),
            "casework.queue.duplicate-id",
            "this queue id is already declared",
            "Give every queue a unique id.",
        );
        for queue in &self.queues {
            if !crate::typed::valid_local_identifier(&queue.id) {
                findings.push(
                    "casework.queue.invalid-id",
                    keyed("queues", &queue.id),
                    IDENTIFIER_MESSAGE,
                    IDENTIFIER_ACTION,
                );
            }
            if !crate::typed::valid_display_label(&queue.label, 160) {
                findings.push(
                    "casework.queue.invalid-label",
                    format!("{}/label", keyed("queues", &queue.id)),
                    "expected single-line display text of 1 to 160 bytes that is not only spaces",
                    "Write a short single-line display label without control or unsafe display characters.",
                );
            }
        }
    }

    fn access_profile_findings(&self, findings: &mut Findings) {
        for profile in &self.access_profiles {
            if !crate::typed::valid_local_identifier(&profile.id) {
                findings.push(
                    "casework.access-profile.invalid-id",
                    keyed("accessProfiles", &profile.id),
                    IDENTIFIER_MESSAGE,
                    PROFILE_IDENTIFIER_ACTION,
                );
            }
        }
        findings.repeated(
            self.access_profiles
                .iter()
                .map(|profile| (keyed("accessProfiles", &profile.id), profile.id.as_str())),
            "casework.access-profile.duplicate-id",
            "this access profile id is already declared",
            "Give every access profile a unique id.",
        );
        for profile in &self.access_profiles {
            let at = keyed("accessProfiles", &profile.id);
            if profile.principal_claim.is_empty() {
                findings.push(
                    "casework.access-profile.empty-principal-claim",
                    format!("{at}/principalClaim"),
                    "the principal claim is empty",
                    "Name the token claim that carries the caller's principal, such as registry_principal.",
                );
            }
            if profile.required_scopes.is_empty() {
                findings.push(
                    "casework.access-profile.no-required-scope",
                    format!("{at}/requiredScopes"),
                    "an access profile requires at least one scope",
                    "List the OAuth scope a caller holds to select this profile.",
                );
            }
            for (scope_index, scope) in profile.required_scopes.iter().enumerate() {
                if !valid_required_scope(scope) {
                    findings.push(
                        "casework.access-profile.invalid-scope",
                        format!("{at}/requiredScopes/{scope_index}"),
                        format!(
                            "expected an OAuth scope token of 1 to {MAXIMUM_REQUIRED_SCOPE_BYTES} printable ASCII characters, without spaces, '\"', or '\\'"
                        ),
                        "Write one OAuth scope per entry.",
                    );
                }
            }
        }
        self.principal_claim_findings(findings);
        for (role, name) in [
            (CaseworkActsAs::Staff, "staff"),
            (CaseworkActsAs::Supervisor, "supervisor"),
            (CaseworkActsAs::Administrator, "administrator"),
        ] {
            if !self
                .access_profiles
                .iter()
                .any(|profile| profile.acts_as == role)
            {
                findings.push(
                    "casework.access-profile.missing-acts-as",
                    "/accessProfiles",
                    format!("no access profile acts as {name}"),
                    format!("Declare an access profile with actsAs: {name}."),
                );
            }
        }
        for index in profiles_without_a_separate_scope(&self.access_profiles) {
            findings.push(
                "casework.access-profile.shared-scopes",
                format!(
                    "{}/requiredScopes",
                    keyed("accessProfiles", &self.access_profiles[index].id)
                ),
                "the combined scopes of other profiles could select this profile",
                "Require a scope absent from other profiles at the same or a lower role. Give each operator and recovery profile its own separate scope.",
            );
        }
        let defaults: Vec<&AccessProfile> = self
            .access_profiles
            .iter()
            .filter(|profile| profile.default)
            .collect();
        if defaults.len() > 1 {
            for profile in &defaults[1..] {
                findings.push(
                    "casework.project.multiple-default-profiles",
                    format!("{}/default", keyed("accessProfiles", &profile.id)),
                    "more than one access profile declares default: true",
                    "Keep default: true on at most one access profile in accessProfiles.",
                );
            }
        }
    }

    /// A deployment trusts one issuer, so profiles that name different
    /// principal claims would make one person two principals there, and
    /// separation-of-duties and one-seat checks compare principals. People
    /// (reviewers, initiators and requesters) share one claim; producers,
    /// which are services, share another. The two groups are not compared.
    fn principal_claim_findings(&self, findings: &mut Findings) {
        let is_producer = |profile: &AccessProfile| {
            profile.acts_as == CaseworkActsAs::Requester
                && self
                    .trusted_producers
                    .iter()
                    .any(|producer| producer.profile == profile.id)
        };
        for (producers, group) in [(false, "people"), (true, "producers")] {
            let mut members = Vec::new();
            for profile in self
                .access_profiles
                .iter()
                .filter(|profile| is_producer(profile) == producers)
            {
                if reserved_principal_claim(&profile.principal_claim, producers) {
                    findings.push(
                        "casework.access-profile.reserved-principal-claim",
                        format!("{}/principalClaim", keyed("accessProfiles", &profile.id)),
                        "principalClaim names a protocol or issuer-owned claim",
                        "Use sub or a dedicated principal claim. Only a trusted producer's requester profile may use client_id.",
                    );
                } else {
                    // Never suggest a reserved name as the claim to match.
                    members.push(profile);
                }
            }
            // The reference is the claim most members use; on a tie, the
            // claim of the first member by profile id (profiles are read
            // sorted by id, not in the order the file writes them).
            let mut counts: Vec<(&str, usize)> = Vec::new();
            for member in &members {
                match counts
                    .iter_mut()
                    .find(|(claim, _)| *claim == member.principal_claim)
                {
                    Some((_, count)) => *count += 1,
                    None => counts.push((member.principal_claim.as_str(), 1)),
                }
            }
            let Some(&(reference, _)) =
                counts
                    .iter()
                    .reduce(|best, next| if next.1 > best.1 { next } else { best })
            else {
                continue;
            };
            let Some(anchor) = members
                .iter()
                .find(|member| member.principal_claim == reference)
            else {
                continue;
            };
            for outlier in members
                .iter()
                .filter(|member| member.principal_claim != reference)
            {
                findings.add(
                    ConfigFinding::new(
                        "casework.access-profile.mixed-principal-claims",
                        format!("{}/principalClaim", keyed("accessProfiles", &outlier.id)),
                        format!(
                            "access profile '{}' names the principal claim \"{}\" and '{}' names \"{}\"; the {group} of one issuer must share one claim, or one person appears as two principals",
                            outlier.id, outlier.principal_claim, anchor.id, reference
                        ),
                        format!(
                            "Use one principal claim per issuer: set principalClaim to \"{reference}\" on '{}' to match the other {group}.",
                            outlier.id
                        ),
                    )
                    .with_related(
                        format!("{}/principalClaim", keyed("accessProfiles", &anchor.id)),
                        "the claim to match is written here",
                    ),
                );
            }
        }
    }

    fn review_policy_findings(&self, findings: &mut Findings, queues: &BTreeSet<String>) {
        if self.review_policies.len() > crate::MAXIMUM_REVIEW_POLICIES {
            findings.push(
                "casework.review-policy.too-many",
                "/reviewPolicies",
                format!(
                    "at most {} review policies may be declared",
                    crate::MAXIMUM_REVIEW_POLICIES
                ),
                "Remove review policies until no more than the bound remain.",
            );
        }
        findings.repeated(
            self.review_policies
                .iter()
                .map(|policy| (keyed("reviewPolicies", &policy.id), policy.id.as_str())),
            "casework.review-policy.duplicate-id",
            "this review policy id is already declared",
            "Give every review policy a unique id.",
        );
        for policy in &self.review_policies {
            let at = keyed("reviewPolicies", &policy.id);
            findings.extend_under(&at, policy.findings());
            policy.check_required_answers(self, &at, findings);
            policy.check_answer_roles(self, &at, findings);
            policy.check_office_grants(self, &at, findings);
            for (clock_index, clock_id) in policy.clocks.iter().enumerate() {
                if !self.clocks.iter().any(|clock| clock.id() == clock_id) {
                    findings.push(
                        "casework.review-policy.unknown-clock",
                        format!("{at}/clocks/{clock_index}"),
                        UNKNOWN_CLOCK_MESSAGE,
                        UNKNOWN_CLOCK_ACTION,
                    );
                }
            }
            for (stage_index, stage) in policy.stages.iter().enumerate() {
                let stage_at = format!("{at}/stages/{stage_index}");
                if !queues.contains(&stage.queue) {
                    findings.push(
                        "casework.review-policy.unknown-queue",
                        format!("{stage_at}/queue"),
                        UNKNOWN_QUEUE_MESSAGE,
                        UNKNOWN_QUEUE_ACTION,
                    );
                }
                for (profile_index, profile_id) in stage.deciding_profiles.iter().enumerate() {
                    if self
                        .access_profiles
                        .iter()
                        .find(|profile| profile.id == *profile_id)
                        .is_none_or(|profile| {
                            !matches!(
                                profile.acts_as,
                                CaseworkActsAs::Staff | CaseworkActsAs::Supervisor
                            )
                        })
                    {
                        findings.push(
                            "casework.review-policy.ineligible-deciding-profile",
                            format!("{stage_at}/decidingProfiles/{profile_index}"),
                            "no staff or supervisor access profile has this id",
                            "Name an access profile with actsAs staff or supervisor.",
                        );
                    }
                }
            }
        }
    }

    fn trusted_producer_findings(&self, findings: &mut Findings) {
        if self.trusted_producers.len() > 64 {
            findings.push(
                "casework.review-producer.too-many",
                "/trustedProducers",
                "at most 64 review producers may be declared",
                "Remove review producers until no more than the bound remain.",
            );
        }
        findings.repeated(
            self.trusted_producers.iter().map(|producer| {
                (
                    keyed("trustedProducers", &producer.id),
                    producer.id.as_str(),
                )
            }),
            "casework.review-producer.duplicate-id",
            "this review producer id is already declared",
            "Give every review producer a unique id.",
        );
        findings.repeated(
            self.trusted_producers.iter().map(|producer| {
                (
                    keyed("trustedProducers", &producer.id),
                    (
                        producer.profile.as_str(),
                        producer.issuer.as_str(),
                        producer.subject.as_str(),
                    ),
                )
            }),
            "casework.review-producer.duplicate-principal",
            "another review producer already has this profile, issuer, and subject",
            "Give each review producer its own principal.",
        );
        if !self.review_policies.is_empty() && self.trusted_producers.is_empty() {
            findings.push(
                "casework.review-producer.none",
                "/trustedProducers",
                "review policies are declared but no review producer may submit them",
                "Declare a review producer under trustedProducers, or remove reviewPolicies.",
            );
        }
        if self.review_policies.is_empty() && !self.trusted_producers.is_empty() {
            findings.push(
                "casework.review-producer.without-review-policys",
                "/trustedProducers",
                "review producers are declared but no review policy exists",
                "Declare the review policies they submit under reviewPolicies, or remove trustedProducers.",
            );
        }
        let producer_profiles: BTreeSet<&str> = self
            .trusted_producers
            .iter()
            .map(|producer| producer.profile.as_str())
            .collect();
        let human_claims: BTreeSet<&str> = self
            .access_profiles
            .iter()
            .filter(|profile| !producer_profiles.contains(profile.id.as_str()))
            .map(|profile| profile.principal_claim.as_str())
            .filter(|claim| !reserved_principal_claim(claim, false))
            .collect();
        let human_principal_claim = if human_claims.len() == 1 {
            human_claims.first().copied()
        } else {
            None
        };
        for producer in &self.trusted_producers {
            let at = keyed("trustedProducers", &producer.id);
            producer.findings(findings, &at);
            match (
                producer.trusted_initiator_issuer.as_ref(),
                producer.trusted_initiator_principal_claim.as_ref(),
            ) {
                (Some(_), None) if self.api_version != SEALED_V052_PROJECT_API_VERSION => findings.push(
                    "casework.review-producer.missing-trusted-initiator-principal-claim",
                    format!("{at}/trustedInitiatorPrincipalClaim"),
                    "trustedInitiatorIssuer needs the principal claim that names the same person to BReg and Casework",
                    "Add trustedInitiatorPrincipalClaim matching the principalClaim used by every human Casework access profile.",
                ),
                (None, Some(_)) => findings.push(
                    "casework.review-producer.missing-trusted-initiator-issuer",
                    format!("{at}/trustedInitiatorIssuer"),
                    "trustedInitiatorPrincipalClaim needs the issuer that authenticates initiators",
                    "Add trustedInitiatorIssuer, or remove trustedInitiatorPrincipalClaim.",
                ),
                _ => {}
            }
            if let Some(actual) = producer.trusted_initiator_principal_claim.as_deref() {
                if reserved_principal_claim(actual, false) {
                    findings.push(
                        "casework.review-producer.reserved-trusted-initiator-principal-claim",
                        format!("{at}/trustedInitiatorPrincipalClaim"),
                        "trustedInitiatorPrincipalClaim names a protocol or issuer-owned claim",
                        "Use sub or the dedicated principal claim shared by human access profiles.",
                    );
                } else if let Some(expected) =
                    human_principal_claim.filter(|claim| *claim != actual)
                {
                    findings.push(
                        "casework.review-producer.incompatible-trusted-initiator-principal-claim",
                        format!("{at}/trustedInitiatorPrincipalClaim"),
                        format!(
                            "trusted initiators use principal claim \"{actual}\", but human Casework profiles use \"{expected}\""
                        ),
                        format!(
                            "Set trustedInitiatorPrincipalClaim to \"{expected}\", and configure the producer to send that claim."
                        ),
                    );
                }
            }
            if self
                .access_profiles
                .iter()
                .find(|profile| profile.id == producer.profile)
                .is_none_or(|profile| profile.acts_as != CaseworkActsAs::Requester)
            {
                findings.push(
                    "casework.review-producer.not-a-requester-profile",
                    format!("{at}/profile"),
                    "no requester access profile has this id",
                    "Name an access profile with actsAs requester.",
                );
            }
            if let Some(initiator_profile) = &producer.initiator_profile {
                let requester_profile = self.access_profiles.iter().any(|profile| {
                    profile.id == *initiator_profile && profile.acts_as == CaseworkActsAs::Requester
                });
                let producer_profile = self
                    .trusted_producers
                    .iter()
                    .any(|other| other.profile == *initiator_profile);
                if !requester_profile || producer_profile {
                    findings.push(
                        "casework.review-producer.ineligible-initiator-profile",
                        format!("{at}/initiatorProfile"),
                        "the initiator profile must be a requester access profile that no review producer uses",
                        "Name a requester access profile reserved for initiators.",
                    );
                }
                if producer.trusted_initiator_issuer.is_none() {
                    findings.add(
                        ConfigFinding::new(
                            "casework.review-producer.missing-trusted-initiator-issuer",
                            format!("{at}/trustedInitiatorIssuer"),
                            "initiatorProfile needs trustedInitiatorIssuer",
                            "Add trustedInitiatorIssuer naming the issuer that authenticates initiators.",
                        )
                        .with_related(format!("{at}/initiatorProfile"), "initiatorProfile is written here"),
                    );
                }
            }
            let mut exclusion_reported = producer.trusted_initiator_issuer.is_some()
                || producer.trusted_initiator_principal_claim.is_some();
            let mut asks_reported = producer.reads_asks;
            for (policy_index, policy_id) in producer.review_policies.iter().enumerate() {
                let Some(policy) = self
                    .review_policies
                    .iter()
                    .find(|policy| policy.id == *policy_id)
                else {
                    findings.push(
                        "casework.review-producer.unknown-review-policy",
                        format!("{at}/reviewPolicies/{policy_index}"),
                        "no review policy in reviewPolicies has this id",
                        "Name a review policy declared under reviewPolicies.",
                    );
                    continue;
                };
                if policy.retention.terminal_retention_days
                    < producer.retention.receipt_retention_days
                {
                    findings.add(
                        ConfigFinding::new(
                            "casework.review-producer.receipt-retention-exceeds-result-retention",
                            format!("{at}/retention/receiptRetentionDays"),
                            "receiptRetentionDays is longer than the result retention of a review policy this producer submits",
                            "Make receiptRetentionDays no longer than that review policy's retention.terminalRetentionDays.",
                        )
                        .with_related(
                            format!(
                                "{}/retention/terminalRetentionDays",
                                keyed("reviewPolicies", &policy.id)
                            ),
                            "terminalRetentionDays is written here",
                        ),
                    );
                }
                if !asks_reported {
                    if let Some(stage_index) =
                        policy.stages.iter().position(|stage| stage.asks.is_some())
                    {
                        findings.add(
                            ConfigFinding::new(
                                "casework.review-producer.asks-not-read",
                                format!("{at}/readsAsks"),
                                "a review policy this producer submits lets a stage ask the applicant, and this producer does not read asks",
                                "Write readsAsks: true on the producer, or remove asks from the stage.",
                            )
                            .with_related(
                                format!("{}/stages/{stage_index}/asks", keyed("reviewPolicies", &policy.id)),
                                "asks is written here",
                            ),
                        );
                        asks_reported = true;
                    }
                }
                if !exclusion_reported {
                    if let Some(stage_index) = policy
                        .stages
                        .iter()
                        .position(|stage| stage.exclude_initiator)
                    {
                        exclusion_reported = true;
                        findings.add(
                            ConfigFinding::new(
                                "casework.review-producer.missing-trusted-initiator-issuer",
                                format!("{at}/trustedInitiatorIssuer"),
                                "a review policy this producer submits excludes the initiator from deciding, which needs trustedInitiatorIssuer",
                                "Add trustedInitiatorIssuer naming the issuer that authenticates initiators.",
                            )
                            .with_related(
                                format!(
                                    "{}/stages/{stage_index}/excludeInitiator",
                                    keyed("reviewPolicies", &policy.id)
                                ),
                                "excludeInitiator is set here",
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn local_id_collision_findings(
    code: &'static str,
    values: &[(String, String)],
) -> Vec<ConfigFinding> {
    lookalike_local_id_pairs(values.iter().map(|(id, _)| id.as_str()))
        .into_iter()
        .map(|(first, second)| {
            let first = &values[first];
            let second = &values[second];
            let repeat_ids = LocalId::new(first.0.as_str()).is_ok()
                && LocalId::new(second.0.as_str()).is_ok();
            let message = if repeat_ids {
                format!(
                    "local identifiers `{}` and `{}` differ only by `-` versus `_`",
                    first.0, second.0
                )
            } else {
                "two local identifiers differ only by `-` versus `_`".to_owned()
            };
            let related = if repeat_ids {
                format!("the other definition is `{}`", first.0)
            } else {
                "the other definition is here".to_owned()
            };
            ConfigFinding::new(
                code,
                second.1.clone(),
                message,
                "Rename one identifier so the two definitions remain distinct after separator normalization.",
            )
            .with_related(first.1.clone(), related)
        })
        .collect()
}

#[derive(Clone, Copy)]
enum LocalIdSite {
    Key,
    Value,
}

fn for_each_project_local_id_namespace(
    project: &CaseworkProject,
    mut visit: impl FnMut(&'static str, LocalIdSite, Vec<(String, String)>),
) {
    fn keyed_ids<T: Identified>(base: &str, values: &[T]) -> Vec<(String, String)> {
        values
            .iter()
            .map(|value| {
                let id = value.id().to_owned();
                let pointer = format!(
                    "{base}/{}",
                    registry_platform_yaml::escape_pointer_segment(&id)
                );
                (id, pointer)
            })
            .collect()
    }

    for (code, values) in [
        (
            "casework.project.access-profile-id-collision",
            keyed_ids("/accessProfiles", &project.access_profiles),
        ),
        (
            "casework.project.queue-id-collision",
            keyed_ids("/queues", &project.queues),
        ),
        (
            "casework.project.context-provider-id-collision",
            keyed_ids("/contextProviders", &project.context_providers),
        ),
        (
            "casework.project.team-id-collision",
            keyed_ids("/teams", &project.teams),
        ),
        (
            "casework.project.review-policy-id-collision",
            keyed_ids("/reviewPolicies", &project.review_policies),
        ),
        (
            "casework.project.trusted-producer-id-collision",
            keyed_ids("/trustedProducers", &project.trusted_producers),
        ),
        (
            "casework.project.calendar-id-collision",
            keyed_ids("/calendars", &project.calendars),
        ),
        (
            "casework.project.clock-id-collision",
            keyed_ids("/clocks", &project.clocks),
        ),
        (
            "casework.project.task-template-id-collision",
            keyed_ids("/taskTemplates", &project.task_templates),
        ),
        (
            "casework.project.hook-id-collision",
            keyed_ids("/hooks", &project.hooks),
        ),
    ] {
        visit(code, LocalIdSite::Key, values);
    }

    for policy in &project.review_policies {
        let base = format!(
            "/reviewPolicies/{}",
            registry_platform_yaml::escape_pointer_segment(&policy.id)
        );
        for (code, values) in [
            (
                "casework.review-policy.routing-id-collision",
                policy
                    .routing
                    .iter()
                    .enumerate()
                    .map(|(index, rule)| (rule.id.clone(), format!("{base}/routing/{index}/id")))
                    .collect::<Vec<_>>(),
            ),
            (
                "casework.review-policy.stage-id-collision",
                policy
                    .stages
                    .iter()
                    .enumerate()
                    .map(|(index, stage)| (stage.id.clone(), format!("{base}/stages/{index}/id")))
                    .collect(),
            ),
        ] {
            visit(code, LocalIdSite::Value, values);
        }
        visit(
            "casework.review-policy.answer-role-id-collision",
            LocalIdSite::Key,
            policy
                .answer_roles
                .keys()
                .map(|id| {
                    let key = registry_platform_yaml::escape_pointer_segment(id);
                    (id.clone(), format!("{base}/answerRoles/{key}"))
                })
                .collect(),
        );
        visit(
            "casework.review-policy.outcome-id-collision",
            LocalIdSite::Key,
            keyed_ids(&format!("{base}/outcomes"), &policy.outcomes),
        );
    }

    for clock in &project.clocks {
        let Some((reminders, steps)) = clock.authored_nested_ids() else {
            continue;
        };
        let base = format!(
            "/clocks/{}",
            registry_platform_yaml::escape_pointer_segment(clock.id())
        );
        visit(
            "casework.clock.reminder-id-collision",
            LocalIdSite::Key,
            keyed_ids(&format!("{base}/reminders"), reminders),
        );
        visit(
            "casework.clock.step-id-collision",
            LocalIdSite::Value,
            steps
                .iter()
                .enumerate()
                .map(|(index, step)| (step.id.clone(), format!("{base}/steps/{index}/id")))
                .collect::<Vec<_>>(),
        );
    }
}

fn project_local_id_collision_findings(project: &CaseworkProject) -> Vec<ConfigFinding> {
    let mut findings = Vec::new();
    for_each_project_local_id_namespace(project, |code, _, values| {
        findings.extend(local_id_collision_findings(code, &values));
    });
    findings
}

fn project_integrity_diagnostics(decoded: &mut Decoded<CaseworkProject>) -> Vec<Diagnostic> {
    fn duplicate_labels(
        document: &registry_platform_yaml::Document,
        code: &str,
        kind: &str,
        values: &[(String, String, String)],
    ) -> Vec<Diagnostic> {
        let entries = values
            .iter()
            .map(|(id, label, pointer)| AuthoredDisplayText {
                id,
                text: label,
                pointer,
            })
            .collect::<Vec<_>>();
        duplicate_display_text_diagnostics(document, code, kind, &entries)
    }

    let project = &decoded.value;
    let document = &decoded.document;
    let mut errors = Vec::new();
    for_each_project_local_id_namespace(project, |code, site, values| {
        let entries = values
            .iter()
            .map(|(id, pointer)| match site {
                LocalIdSite::Key => AuthoredId::at_key(id, pointer),
                LocalIdSite::Value => AuthoredId::at_value(id, pointer),
            })
            .collect::<Vec<_>>();
        errors.extend(local_id_collision_diagnostics(document, code, &entries));
    });

    let warning_groups = [
        (
            "casework.project.duplicate-queue-label",
            "queues",
            project
                .queues
                .iter()
                .map(|item| {
                    let pointer = format!(
                        "/queues/{}/label",
                        registry_platform_yaml::escape_pointer_segment(&item.id)
                    );
                    (item.id.clone(), item.label.clone(), pointer)
                })
                .collect::<Vec<_>>(),
        ),
        (
            "casework.project.duplicate-team-label",
            "teams",
            project
                .teams
                .iter()
                .map(|item| {
                    let pointer = format!(
                        "/teams/{}/label",
                        registry_platform_yaml::escape_pointer_segment(&item.id)
                    );
                    (item.id.clone(), item.label.clone(), pointer)
                })
                .collect(),
        ),
        (
            "casework.project.duplicate-task-template-label",
            "task templates",
            project
                .task_templates
                .iter()
                .map(|item| {
                    let pointer = format!(
                        "/taskTemplates/{}/label",
                        registry_platform_yaml::escape_pointer_segment(&item.id)
                    );
                    (item.id.clone(), item.label.clone(), pointer)
                })
                .collect(),
        ),
        (
            "casework.project.duplicate-review-policy-label",
            "review policies",
            project
                .review_policies
                .iter()
                .filter_map(|item| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/reviewPolicies/{}/label",
                            registry_platform_yaml::escape_pointer_segment(&item.id)
                        );
                        (item.id.clone(), label.clone(), pointer)
                    })
                })
                .collect(),
        ),
    ];
    let mut warnings = Vec::new();
    for (code, kind, values) in &warning_groups {
        warnings.extend(duplicate_labels(document, code, kind, values));
    }
    for policy in &project.review_policies {
        let policy_base = format!(
            "/reviewPolicies/{}",
            registry_platform_yaml::escape_pointer_segment(&policy.id)
        );
        let stage_labels = policy
            .stages
            .iter()
            .enumerate()
            .filter_map(|(index, stage)| {
                stage.label.as_ref().map(|label| {
                    (
                        stage.id.clone(),
                        label.clone(),
                        format!("{policy_base}/stages/{index}/label"),
                    )
                })
            })
            .collect::<Vec<_>>();
        warnings.extend(duplicate_labels(
            document,
            "casework.review-policy.duplicate-stage-label",
            "review stages",
            &stage_labels,
        ));
        let routing_labels = policy
            .routing
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| {
                rule.label.as_ref().map(|label| {
                    (
                        rule.id.clone(),
                        label.clone(),
                        format!("{policy_base}/routing/{index}/label"),
                    )
                })
            })
            .collect::<Vec<_>>();
        warnings.extend(duplicate_labels(
            document,
            "casework.review-policy.duplicate-routing-label",
            "routing rules",
            &routing_labels,
        ));
        if policy.resubmission == crate::ReviewResubmissionPolicy::ResumeAtReturningStage
            && policy.correctable.is_empty()
        {
            warnings.push(document.diagnostic_at_value(
                registry_platform_yaml::Severity::Warning,
                "casework.review-policy.resume-without-correctable",
                &format!("{policy_base}/resubmission"),
                "no input is correctable, so every resubmission restarts at the first stage",
                "List under correctable the inputs whose correction alone may keep the earlier stages' approvals, or remove resubmission.",
            ));
        }
        let base = format!(
            "/reviewPolicies/{}/outcomes",
            registry_platform_yaml::escape_pointer_segment(&policy.id)
        );
        let values = policy
            .outcomes
            .iter()
            .map(|outcome| {
                let pointer = format!(
                    "{base}/{}/label",
                    registry_platform_yaml::escape_pointer_segment(&outcome.id)
                );
                (outcome.id.clone(), outcome.label.clone(), pointer)
            })
            .collect::<Vec<_>>();
        warnings.extend(duplicate_labels(
            document,
            "casework.review-policy.duplicate-outcome-label",
            "review outcomes",
            &values,
        ));
    }
    for warning in warnings {
        decoded.document.push_warning(warning);
    }
    errors
}

/// The indices of the profiles that do not require a scope absent from the
/// combined scopes of every other profile at the same or a lower role. The
/// selected profile carries the caller's identity and role, so credentials
/// assembled from those other grants could select authority belonging to such
/// a profile, including authority retained under an earlier review policy. A
/// higher-role credential may still explicitly carry the scopes required by a
/// lower role. A profile that requires no scope is reported as such and not
/// here. Operator and recovery authority are independent of this hierarchy. Require
/// separation in both directions, including from administrators.
fn profiles_without_a_separate_scope(profiles: &[AccessProfile]) -> Vec<usize> {
    fn role_rank(role: CaseworkActsAs) -> u8 {
        match role {
            CaseworkActsAs::Requester => 0,
            CaseworkActsAs::Staff => 1,
            CaseworkActsAs::Supervisor => 2,
            CaseworkActsAs::Administrator => 3,
            CaseworkActsAs::Operator | CaseworkActsAs::Recovery => 4,
        }
    }
    profiles
        .iter()
        .enumerate()
        .filter(|(target_index, target)| {
            let target_rank = role_rank(target.acts_as);
            let other_same_or_lower_scopes: BTreeSet<&String> = profiles
                .iter()
                .enumerate()
                .filter(|(index, profile)| {
                    index != target_index
                        && (matches!(
                            profile.acts_as,
                            CaseworkActsAs::Operator | CaseworkActsAs::Recovery
                        ) || role_rank(profile.acts_as) <= target_rank)
                })
                .flat_map(|(_, profile)| profile.required_scopes.iter())
                .collect();
            !target.required_scopes.is_empty()
                && target
                    .required_scopes
                    .iter()
                    .all(|scope| other_same_or_lower_scopes.contains(scope))
        })
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn operator_authority_is_independent_of_all_existing_roles() {
    let profile = |role, scopes: &[&str]| AccessProfile {
        id: format!("{role:?}"),
        acts_as: role,
        label: None,
        description: None,
        principal_claim: "sub".into(),
        default: false,
        required_scopes: scopes.iter().map(|s| s.to_string()).collect(),
    };
    use CaseworkActsAs::*;
    let profiles = [
        profile(Staff, &["staff"]),
        profile(Administrator, &["admin"]),
        profile(Operator, &["staff", "admin"]),
    ];
    assert_eq!(profiles_without_a_separate_scope(&profiles), vec![0, 1, 2]);
    let profiles = [
        profile(Staff, &["staff"]),
        profile(Administrator, &["admin"]),
        profile(Operator, &["observe"]),
    ];
    assert!(profiles_without_a_separate_scope(&profiles).is_empty());
    let profiles = [
        profile(Operator, &["observe"]),
        profile(Recovery, &["observe"]),
    ];
    assert_eq!(profiles_without_a_separate_scope(&profiles), vec![0, 1]);
    let profiles = [
        profile(Operator, &["observe"]),
        profile(Recovery, &["recover"]),
    ];
    assert!(profiles_without_a_separate_scope(&profiles).is_empty());
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessProfile {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// A name for the profile, accepted for authoring and tooling; never matched against a caller. Part of the review policy description, which any caller who may read that description can see.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// What the profile is for, accepted for authoring and tooling; never matched against a caller. Part of the review policy description, which any caller who may read that description can see.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    pub principal_claim: String,
    #[serde(deserialize_with = "crate::typed::unique_list")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<String>", length(min = 1))
    )]
    pub required_scopes: Vec<String>,
    pub acts_as: CaseworkActsAs,
    /// When true, this profile wins when several profiles admit a request on a
    /// route without an explicit `accessProfile` query parameter. At most one
    /// access profile in a project may set `default: true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub default: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewProducerPolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub profile: String,
    #[serde(deserialize_with = "crate::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub issuer: String,
    pub subject: String,
    #[serde(
        default,
        deserialize_with = "crate::typed::optional_url",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub trusted_initiator_issuer: Option<String>,
    /// The claim the trusted initiator issuer uses to name the person. It must
    /// match the one human Casework profiles read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_initiator_principal_claim: Option<String>,
    /// The requester profile a person named as this producer's initiator
    /// authenticates with to read the requester-visible history of their own
    /// requests. Absent, no initiator reads anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_profile: Option<String>,
    pub source_namespaces: Vec<String>,
    pub review_policies: Vec<String>,
    pub retention: ProducerRetention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<ReviewCompletionDestinationPolicy>,
    /// Whether this producer reads reviewer asks through the ask feed and
    /// answers them. A review policy whose stage declares `asks` needs it
    /// on every producer that submits to the policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = false)))]
    pub reads_asks: bool,
}

/// How long Casework keeps what a producer needs to recover a submission.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProducerRetention {
    /// Days a submission receipt stays readable for recovery, at most 365.
    #[serde(
        deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_RECEIPT_RETENTION_DAYS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_RECEIPT_RETENTION_DAYS>")
    )]
    pub receipt_retention_days: u32,
}

impl ReviewProducerPolicy {
    /// The findings in the producer's own members, at `at`.
    fn findings(&self, findings: &mut Findings, at: &str) {
        if !crate::typed::valid_local_identifier(&self.id) {
            findings.push(
                "casework.review-producer.invalid-id",
                format!("{at}/id"),
                IDENTIFIER_MESSAGE,
                "Write a review producer identifier, such as benefits-portal.",
            );
        }
        if !valid_profile_identifier(&self.profile) {
            findings.push(
                "casework.review-producer.invalid-profile",
                format!("{at}/profile"),
                PROFILE_IDENTIFIER_MESSAGE,
                PROFILE_IDENTIFIER_ACTION,
            );
        }
        for (member, value, maximum, code) in [
            (
                "issuer",
                Some(&self.issuer),
                512,
                "casework.review-producer.invalid-issuer",
            ),
            (
                "subject",
                Some(&self.subject),
                256,
                "casework.review-producer.invalid-subject",
            ),
            (
                "trustedInitiatorIssuer",
                self.trusted_initiator_issuer.as_ref(),
                256,
                "casework.review-producer.invalid-trusted-initiator-issuer",
            ),
            (
                "trustedInitiatorPrincipalClaim",
                self.trusted_initiator_principal_claim.as_ref(),
                128,
                "casework.review-producer.invalid-trusted-initiator-principal-claim",
            ),
        ] {
            if value.is_some_and(|value| !bounded_config_text(value, maximum)) {
                findings.push(
                    code,
                    format!("{at}/{member}"),
                    format!(
                        "expected 1 to {maximum} bytes that are not only spaces and have no control characters"
                    ),
                    format!("Write {member} as the token issuer or subject sends it."),
                );
            }
        }
        if self
            .initiator_profile
            .as_ref()
            .is_some_and(|profile| !valid_profile_identifier(profile))
        {
            findings.push(
                "casework.review-producer.invalid-initiator-profile",
                format!("{at}/initiatorProfile"),
                PROFILE_IDENTIFIER_MESSAGE,
                PROFILE_IDENTIFIER_ACTION,
            );
        }
        if !(1..=crate::MAXIMUM_RECEIPT_RETENTION_DAYS)
            .contains(&self.retention.receipt_retention_days)
        {
            findings.push(
                "casework.review-producer.receipt-retention-out-of-range",
                format!("{at}/retention/receiptRetentionDays"),
                format!(
                    "expected a whole number of days from 1 to {}",
                    crate::MAXIMUM_RECEIPT_RETENTION_DAYS
                ),
                "Write a number of days within the bound.",
            );
        }
        name_list_findings(
            findings,
            &format!("{at}/sourceNamespaces"),
            &self.source_namespaces,
            64,
            [
                "casework.review-producer.no-source-namespaces",
                "casework.review-producer.too-many-source-namespaces",
                "casework.review-producer.invalid-source-namespace",
                "casework.review-producer.duplicate-source-namespace",
            ],
        );
        name_list_findings(
            findings,
            &format!("{at}/reviewPolicies"),
            &self.review_policies,
            crate::MAXIMUM_REVIEW_POLICIES,
            [
                "casework.review-producer.no-policies",
                "casework.review-producer.too-many-policies",
                "casework.review-producer.invalid-policy",
                "casework.review-producer.duplicate-policy",
            ],
        );
        if let Some(completion) = &self.completion {
            completion.findings(findings, &format!("{at}/completion"));
        }
    }
}

/// The findings of a non-empty, bounded list of distinct review names at
/// `pointer`: `codes` are the empty, too-many, invalid, and duplicate codes.
fn name_list_findings(
    findings: &mut Findings,
    pointer: &str,
    values: &[String],
    maximum: usize,
    [empty, too_many, invalid, duplicate]: [&'static str; 4],
) {
    if values.is_empty() {
        findings.push(
            empty,
            pointer,
            "expected at least one entry",
            "List at least one entry.",
        );
    }
    if values.len() > maximum {
        findings.push(
            too_many,
            pointer,
            format!("at most {maximum} entries may be listed"),
            "Remove entries until no more than the bound remain.",
        );
    }
    for (index, value) in values.iter().enumerate() {
        if !valid_review_name(value) {
            findings.push(
                invalid,
                format!("{pointer}/{index}"),
                REVIEW_NAME_MESSAGE,
                "Write a name of letters, digits, '-', '_', '.', or ':'.",
            );
        }
    }
    findings.repeated(
        values
            .iter()
            .enumerate()
            .map(|(index, value)| (format!("{pointer}/{index}"), value.as_str())),
        duplicate,
        "this entry is already listed",
        "List each entry once.",
    );
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCompletionDestinationPolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub destination_id: String,
    pub recipient_binding: String,
}

/// Whether `value` is both a valid local identifier (`CFG-ID-1`) and an
/// outbound destination origin identifier accepted by `EventDestinationPolicy`:
/// 1 to 64 ASCII bytes, starting with a lowercase letter, ending with a
/// lowercase letter or digit, and containing only lowercase letters, digits,
/// `-`, or `_`.
#[must_use]
pub fn valid_hook_destination_id(value: &str) -> bool {
    crate::typed::valid_local_identifier(value)
        && value
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
}

impl ReviewCompletionDestinationPolicy {
    fn findings(&self, findings: &mut Findings, at: &str) {
        if !valid_hook_destination_id(&self.destination_id) {
            findings.push(
                "casework.review-producer.invalid-completion-destination",
                format!("{at}/destinationId"),
                "expected a local identifier of 1 to 64 lowercase letters, digits, `-`, or `_` starting with a lowercase letter and ending with a letter or digit",
                "Name a lowercase completion destination identifier ending with a letter or digit that runtime.yaml binds under destinations.hooks.",
            );
        }
        if self.recipient_binding.is_empty()
            || self.recipient_binding.len() > 256
            || !self
                .recipient_binding
                .bytes()
                .all(|byte| matches!(byte, 0x21..=0x7e))
        {
            findings.push(
                "casework.review-producer.invalid-recipient-binding",
                format!("{at}/recipientBinding"),
                "expected 1 to 256 printable ASCII characters without spaces",
                "Write the recipient binding the completion destination expects.",
            );
        }
    }
}

fn valid_review_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn bounded_config_text(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= maximum
        && value.chars().all(|character| !character.is_control())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeamPolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub label: String,
    pub serves: Vec<String>,
    pub member_profiles: Vec<String>,
    pub supervisor_profiles: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueuePolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub label: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboxPolicy {
    #[serde(
        default = "default_page_size",
        deserialize_with = "crate::typed::bounded_usize::<_, 1, 100>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, 100>")
    )]
    pub default_page_size: usize,
    #[serde(
        default = "default_candidate_budget",
        deserialize_with = "crate::typed::bounded_usize::<_, 2, 10_000>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<2, 10_000>")
    )]
    pub maximum_candidate_scan: usize,
    #[serde(
        default = "default_source_read_budget",
        deserialize_with = "crate::typed::bounded_usize::<_, 2, 10_000>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<2, 10_000>")
    )]
    pub maximum_source_reads: usize,
    #[serde(
        default = "default_concurrency",
        deserialize_with = "crate::typed::bounded_usize::<_, 1, 32>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, 32>")
    )]
    pub maximum_concurrent_source_reads: usize,
    #[serde(
        default = "default_deadline_ms",
        deserialize_with = "crate::typed::bounded_u64::<_, 100, 30_000>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU64<100, 30_000>")
    )]
    pub page_deadline_milliseconds: u64,
}

impl Default for InboxPolicy {
    fn default() -> Self {
        Self {
            default_page_size: default_page_size(),
            maximum_candidate_scan: default_candidate_budget(),
            maximum_source_reads: default_source_read_budget(),
            maximum_concurrent_source_reads: default_concurrency(),
            page_deadline_milliseconds: default_deadline_ms(),
        }
    }
}

impl InboxPolicy {
    /// The reader refuses a file whose member is out of range; these
    /// findings hold the same bounds for a policy built in code, and the
    /// bounds between members for both.
    fn findings(&self, findings: &mut Findings) {
        let mut out_of_range = |member: &str, bound: &str| {
            findings.push(
                "casework.inbox.out-of-range",
                format!("/inbox/{member}"),
                format!("expected {bound}"),
                "Write a value within the bound.",
            );
        };
        if self.default_page_size == 0 || self.default_page_size > 100 {
            out_of_range("defaultPageSize", "a whole number from 1 to 100");
        }
        for (member, value) in [
            ("maximumCandidateScan", self.maximum_candidate_scan),
            ("maximumSourceReads", self.maximum_source_reads),
        ] {
            if !(2..=10_000).contains(&value) {
                out_of_range(
                    member,
                    &format!("a whole number from 2 to 10000: {INBOX_CONTINUATION_FLOOR_REASON}"),
                );
            }
        }
        if self.maximum_concurrent_source_reads == 0 || self.maximum_concurrent_source_reads > 32 {
            out_of_range(
                "maximumConcurrentSourceReads",
                "a whole number from 1 to 32",
            );
        }
        if !(100..=30_000).contains(&self.page_deadline_milliseconds) {
            out_of_range(
                "pageDeadlineMilliseconds",
                "a whole number of milliseconds from 100 to 30000",
            );
        }
        if self.maximum_candidate_scan < self.default_page_size {
            findings.add(
                ConfigFinding::new(
                    "casework.inbox.inconsistent-bounds",
                    "/inbox/maximumCandidateScan",
                    "maximumCandidateScan is smaller than defaultPageSize",
                    "Make maximumCandidateScan at least defaultPageSize.",
                )
                .with_related("/inbox/defaultPageSize", "defaultPageSize is set here"),
            );
        }
        if self.maximum_source_reads > self.maximum_candidate_scan {
            findings.add(
                ConfigFinding::new(
                    "casework.inbox.inconsistent-bounds",
                    "/inbox/maximumSourceReads",
                    "maximumSourceReads is larger than maximumCandidateScan",
                    "Make maximumSourceReads no larger than maximumCandidateScan.",
                )
                .with_related(
                    "/inbox/maximumCandidateScan",
                    "maximumCandidateScan is set here",
                ),
            );
        }
    }
}

/// Every problem [`CaseworkProject::check`] found, in the order it found
/// them. Never empty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError {
    findings: Vec<ConfigFinding>,
}

impl ConfigError {
    #[must_use]
    pub fn findings(&self) -> &[ConfigFinding] {
        &self.findings
    }

    #[must_use]
    pub fn into_findings(self) -> Vec<ConfigFinding> {
        self.findings
    }

    /// The pointer of the first finding.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.findings[0].pointer
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let first = &self.findings[0];
        let at = if first.pointer.is_empty() {
            "the project root"
        } else {
            first.pointer.as_str()
        };
        write!(formatter, "{} at {at}: {}", first.code, first.message)?;
        match self.findings.len() {
            1 => Ok(()),
            2 => formatter.write_str(" (and 1 more problem)"),
            count => write!(formatter, " (and {} more problems)", count - 1),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Error)]
pub enum ConfigLoadError {
    #[error("the Casework project could not be read")]
    Read(#[source] std::io::Error),
    /// The reader's or the semantic checks' report, printed unchanged.
    #[error(transparent)]
    Refused(Report),
}

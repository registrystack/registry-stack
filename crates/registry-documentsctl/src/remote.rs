// SPDX-License-Identifier: Apache-2.0

//! The commands that call a running Document Store over its operator
//! routes, through the Rust client: `list`, `show`, `replay`, and `discard`
//! for content verification jobs, erasure jobs, and hook deliveries.
//!
//! Each reads the operator's access token from a file, never prints it or
//! the service URL, and sends one request. A replay or discard carries an
//! idempotency key: the operator's own, or one generated here and reported,
//! so a command whose outcome is unknown can be rerun under it without
//! acting twice.

use std::io::Read as _;
use std::path::Path;

use registry_documents_client::{
    BearerToken, DocumentsClient, DocumentsClientConfig, DocumentsClientError, DocumentsComplete,
    DocumentsProtocolFailure, OperatorActionRequest, OperatorReasonCode, OperatorReference,
    PageRequest, PeerPolicy, ProblemCode, WorkState, MAXIMUM_PAGE_SIZE,
};
use registry_platform_config::{DeclaredPosture, Posture};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::operate::block_on;
use crate::report::{DOMAIN_REFUSAL_EXIT, OPERATIONAL_FAILURE_EXIT, USAGE_EXIT};
use crate::{Outcome, View};

/// The most bytes a token file may hold.
const MAXIMUM_TOKEN_FILE_BYTES: u64 = 16 * 1024;
/// The most bytes a certificate authority bundle file may hold.
const MAXIMUM_CA_FILE_BYTES: u64 = 1024 * 1024;

/// The family of operator work a command reaches.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Work {
    Verification,
    Erasure,
    Hook,
}

impl Work {
    /// The member a refusal about this family names, as the database
    /// commands name it.
    const fn path(self) -> &'static str {
        match self {
            Self::Verification => "verification",
            Self::Erasure => "erasure",
            Self::Hook => "hook",
        }
    }

    const fn noun(self) -> &'static str {
        match self {
            Self::Verification => "content verification jobs",
            Self::Erasure => "erasure jobs",
            Self::Hook => "hook deliveries",
        }
    }
}

/// What an action does to its item.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Replay,
    Discard,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Replay => "replay",
            Self::Discard => "discard",
        }
    }
}

/// The one item a `show`, `replay`, or `discard` names.
#[derive(Clone, Debug)]
pub(crate) enum Item {
    Version(Uuid),
    Delivery { event_id: Uuid, delivery_id: String },
}

/// The running service a command calls, and how.
pub(crate) struct Connection<'a> {
    pub(crate) url: &'a str,
    pub(crate) token_file: &'a Path,
    pub(crate) ca_file: Option<&'a Path>,
}

/// What an action sends: the generation the operator read, its reason code
/// and operator reference, and the key it acts under, when the operator
/// chose one.
pub(crate) struct ActionRequest {
    pub(crate) expected_generation: u64,
    pub(crate) reason_code: OperatorReasonCode,
    pub(crate) operator_reference: Option<OperatorReference>,
    pub(crate) idempotency_key: Option<String>,
}

/// A client for one command, and the token it sends.
struct Session {
    client: DocumentsClient,
    token: BearerToken,
}

/// One page of `work`, in `state` when one is given.
pub(crate) fn list(
    work: Work,
    connection: &Connection<'_>,
    declared: DeclaredPosture,
    limit: u16,
    state: Option<WorkState>,
    cursor: Option<String>,
) -> Outcome {
    if u32::from(limit) > MAXIMUM_PAGE_SIZE {
        return Outcome::refused(
            USAGE_EXIT,
            "usage.invalid",
            "arguments",
            format!("--limit over HTTP is 1 to {MAXIMUM_PAGE_SIZE}"),
        );
    }
    let session = match session(work, connection, declared) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    let page = PageRequest {
        cursor,
        limit: Some(u32::from(limit)),
    };
    let (client, token) = (&session.client, &session.token);
    let listed = block_on(async {
        match work {
            Work::Verification => answered(client.verification_jobs(token, state, &page).await),
            Work::Erasure => answered(client.erasure_jobs(token, state, &page).await),
            Work::Hook => answered(client.hook_deliveries(token, state, &page).await),
        }
    });
    match listed {
        Err(refused) => refused,
        Ok(Err(error)) => refusal(work, &error),
        Ok(Ok((page, trace_id))) => Outcome::new(
            json!({
                "state": state.map(WorkState::as_str),
                "limit": limit,
                "items": page["items"],
                "nextCursor": page.get("nextCursor"),
                "traceId": trace_id,
            }),
            View::WorkList(work),
        ),
    }
}

/// One item of `work`.
pub(crate) fn show(
    work: Work,
    connection: &Connection<'_>,
    declared: DeclaredPosture,
    item: &Item,
) -> Outcome {
    let session = match session(work, connection, declared) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    let (client, token) = (&session.client, &session.token);
    let read = block_on(async {
        match (work, item) {
            (Work::Verification, Item::Version(id)) => {
                answered(client.verification_job(token, &id.to_string()).await)
            }
            (Work::Erasure, Item::Version(id)) => {
                answered(client.erasure_job(token, &id.to_string()).await)
            }
            (
                Work::Hook,
                Item::Delivery {
                    event_id,
                    delivery_id,
                },
            ) => answered(
                client
                    .hook_delivery(token, &event_id.to_string(), delivery_id)
                    .await,
            ),
            _ => Err(DocumentsClientError::InvalidRequest {
                reason: "the item does not belong to this family",
            }),
        }
    });
    match read {
        Err(refused) => refused,
        Ok(Err(error)) => refusal(work, &error),
        Ok(Ok((item, trace_id))) => Outcome::new(
            json!({"item": item, "traceId": trace_id}),
            View::WorkItem(work),
        ),
    }
}

/// Replay or discard one item of `work` under the operator's key, or under
/// a generated one the report names.
pub(crate) fn act(
    work: Work,
    connection: &Connection<'_>,
    declared: DeclaredPosture,
    item: &Item,
    action: Action,
    request: ActionRequest,
) -> Outcome {
    let generated = request.idempotency_key.is_none();
    let key = request
        .idempotency_key
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let body = OperatorActionRequest {
        expected_generation: request.expected_generation,
        reason_code: request.reason_code,
        operator_reference: request.operator_reference,
    };
    let mut outcome = acted(work, connection, declared, item, action, &key, &body);
    outcome.report["idempotencyKey"] = json!(key);
    outcome.report["idempotencyKeyGenerated"] = json!(generated);
    outcome
}

fn acted(
    work: Work,
    connection: &Connection<'_>,
    declared: DeclaredPosture,
    item: &Item,
    action: Action,
    key: &str,
    body: &OperatorActionRequest,
) -> Outcome {
    let session = match session(work, connection, declared) {
        Ok(session) => session,
        Err(refused) => return refused,
    };
    let (client, token) = (&session.client, &session.token);
    let sent = block_on(async {
        match (work, action, item) {
            (Work::Verification, Action::Replay, Item::Version(id)) => answered(
                client
                    .replay_verification_job(token, key, &id.to_string(), body)
                    .await,
            ),
            (Work::Verification, Action::Discard, Item::Version(id)) => answered(
                client
                    .discard_verification_job(token, key, &id.to_string(), body)
                    .await,
            ),
            (Work::Erasure, Action::Replay, Item::Version(id)) => answered(
                client
                    .replay_erasure_job(token, key, &id.to_string(), body)
                    .await,
            ),
            (Work::Erasure, Action::Discard, Item::Version(id)) => answered(
                client
                    .discard_erasure_job(token, key, &id.to_string(), body)
                    .await,
            ),
            (
                Work::Hook,
                Action::Replay,
                Item::Delivery {
                    event_id,
                    delivery_id,
                },
            ) => answered(
                client
                    .replay_hook_delivery(token, key, &event_id.to_string(), delivery_id, body)
                    .await,
            ),
            (
                Work::Hook,
                Action::Discard,
                Item::Delivery {
                    event_id,
                    delivery_id,
                },
            ) => answered(
                client
                    .discard_hook_delivery(token, key, &event_id.to_string(), delivery_id, body)
                    .await,
            ),
            _ => Err(DocumentsClientError::InvalidRequest {
                reason: "the item does not belong to this family",
            }),
        }
    });
    match sent {
        Err(refused) => refused,
        Ok(Err(error)) => {
            let mut refused = refusal(work, &error);
            if error.is_outcome_unknown() {
                refused.report["outcomeUnknown"] = json!(true);
                refused.report["diagnostics"][0]["suggestedAction"] = json!(format!(
                    "The {} may have taken effect. Rerun the same command with --idempotency-key {key}: a repeat under the key answers the item as it stands and never acts twice, and a repeat answered operator.generation-mismatch means the item moved since, by the first attempt or another operator: read it before acting again.",
                    action.as_str()
                ));
            }
            refused
        }
        Ok(Ok((item, trace_id))) => Outcome::new(
            json!({
                "action": action.as_str(),
                "item": item,
                "traceId": trace_id,
            }),
            View::Acted(action),
        ),
    }
}

/// A completed call as its JSON value and trace identifier.
fn answered<T: Serialize>(
    result: Result<DocumentsComplete<T>, DocumentsClientError>,
) -> Result<(Value, String), DocumentsClientError> {
    let complete = result?;
    let value =
        serde_json::to_value(&complete.value).map_err(|_| DocumentsClientError::Protocol {
            status: 200,
            failure: DocumentsProtocolFailure::Body,
            trace_id: Some(complete.trace_id.clone()),
        })?;
    Ok((value, complete.trace_id))
}

/// The client and token for one command: the token file read, the service
/// URL and any certificate authority checked, and the peer policy the
/// declared posture sets. A production posture refuses a service that
/// declares itself a development one.
fn session(
    work: Work,
    connection: &Connection<'_>,
    declared: DeclaredPosture,
) -> Result<Session, Outcome> {
    let token = read_token(connection.token_file)?;
    let url = url::Url::parse(connection.url).map_err(|_| {
        Outcome::refused(
            USAGE_EXIT,
            "documentsctl.connection.invalid",
            "--url",
            "the service URL is not an absolute URL".to_owned(),
        )
    })?;
    let peer_policy = match declared.posture {
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
    };
    let mut config = DocumentsClientConfig::new(url, peer_policy).with_user_agent(format!(
        "documentsctl/{}",
        registry_platform_buildinfo::DISPLAY_VERSION
    ));
    if let Some(path) = connection.ca_file {
        let bundle = read_bounded(path, MAXIMUM_CA_FILE_BYTES).map_err(|()| {
            Outcome::refused(
                OPERATIONAL_FAILURE_EXIT,
                "documentsctl.ca.unreadable",
                "--ca-file",
                "the --ca-file file could not be read as a bounded regular file".to_owned(),
            )
        })?;
        config = config.with_trusted_root_certificates(bundle.to_vec());
    }
    let client = DocumentsClient::new(config).map_err(|error| refusal(work, &error))?;
    Ok(Session { client, token })
}

/// The access token in `path`: one line of visible ASCII, its line ending
/// dropped. Its text never reaches a report.
fn read_token(path: &Path) -> Result<BearerToken, Outcome> {
    let bytes = read_bounded(path, MAXIMUM_TOKEN_FILE_BYTES).map_err(|()| {
        Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "documentsctl.token.unreadable",
            "--token-file",
            "the --token-file file could not be read as a bounded regular file".to_owned(),
        )
    })?;
    let invalid = || {
        Outcome::refused(
            DOMAIN_REFUSAL_EXIT,
            "documentsctl.token.invalid",
            "--token-file",
            "the --token-file file does not hold one access token".to_owned(),
        )
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    BearerToken::new(text).map_err(|_| invalid())
}

/// The bytes of the regular file at `path`, when it holds at most
/// `maximum` of them.
fn read_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, ()> {
    let file = std::fs::File::open(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > maximum {
        return Err(());
    }
    Ok(bytes)
}

/// The report of a call to the service that did not succeed. A typed
/// problem names its own code; a 5xx is an operational failure, every other
/// problem a domain refusal.
fn refusal(work: Work, error: &DocumentsClientError) -> Outcome {
    match error {
        DocumentsClientError::Problem {
            status,
            code,
            current_generation,
            ..
        } => {
            let exit = if *status >= 500 {
                OPERATIONAL_FAILURE_EXIT
            } else {
                DOMAIN_REFUSAL_EXIT
            };
            let mut message = format!("{}: {}", code.title(), code.detail());
            if let Some(current) = current_generation {
                message.push_str(&format!(" The item is at generation {current}."));
            }
            let mut refused = Outcome::refused(exit, code.code(), work.path(), message);
            if let Some(current) = current_generation {
                refused.report["currentGeneration"] = json!(current);
            }
            if *code == ProblemCode::ResourceNotFound {
                refused.report["diagnostics"][0]["suggestedAction"] = json!(format!(
                    "Check the identifier with documentsctl {} list, and that the token's access profile operates the item's policy.",
                    work.path()
                ));
            }
            refused
        }
        DocumentsClientError::DevelopmentPeer => Outcome::refused(
            DOMAIN_REFUSAL_EXIT,
            "documentsctl.service.development-peer",
            "--url",
            "the service declares the development posture, and this command runs under the production posture".to_owned(),
        ),
        DocumentsClientError::Configuration { reason } => Outcome::refused(
            USAGE_EXIT,
            "documentsctl.connection.invalid",
            "arguments",
            (*reason).to_owned(),
        ),
        DocumentsClientError::InvalidRequest { reason } => {
            Outcome::refused(USAGE_EXIT, "usage.invalid", "arguments", (*reason).to_owned())
        }
        DocumentsClientError::Transport { kind } => Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "documentsctl.service.unreachable",
            "--url",
            format!("the Document Store exchange did not complete: {kind}"),
        ),
        DocumentsClientError::Protocol {
            status, failure, ..
        } => Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "documentsctl.service.protocol",
            "--url",
            format!("the service answered HTTP {status} outside the Document Store contract ({failure:?})"),
        ),
        _ => Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "documentsctl.service.unreachable",
            "--url",
            "the Document Store call failed".to_owned(),
        ),
    }
}

/// Human output for one listed or shown item: its key, state, generation,
/// attempts, and when it dead-lettered or is next due.
pub(crate) fn item_line(work: Work, item: &Value) -> String {
    let text = |name: &str| item[name].as_str().unwrap_or("").to_owned();
    let mut line = match work {
        Work::Verification | Work::Erasure => text("versionId"),
        Work::Hook => format!("{}/{}", text("eventId"), text("deliveryId")),
    };
    line.push_str(&format!(
        "  {}  generation {}  attempt {}",
        text("state"),
        item["generation"],
        item["attempt"]
    ));
    if let Some(at) = item["deadLetteredAt"].as_str() {
        line.push_str(&format!("  dead-lettered {at}"));
    }
    if let Some(at) = item["nextAttemptAt"].as_str() {
        line.push_str(&format!("  next attempt {at}"));
    }
    line
}

/// The sentence human output prints for an empty page.
pub(crate) fn empty_page(work: Work, state: Option<&str>) -> String {
    match state {
        Some(state) => format!("no {state} {}", work.noun()),
        None => format!("no {}", work.noun()),
    }
}

/// The key a human reader passes back to act on an item.
pub(crate) fn item_key(item: &Value) -> String {
    match (item["versionId"].as_str(), item["eventId"].as_str()) {
        (Some(version), _) => version.to_owned(),
        (None, Some(event)) => format!("{event}/{}", item["deliveryId"].as_str().unwrap_or("")),
        (None, None) => String::new(),
    }
}

/// The work state `text` names, for `--state`.
pub(crate) fn work_state(text: &str) -> Result<WorkState, String> {
    WorkState::from_str_exact(text).ok_or_else(|| {
        let states = WorkState::ALL
            .iter()
            .map(|state| state.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("--state must be one of {states}")
    })
}

/// The reason code `text` names, for `--reason-code`.
pub(crate) fn reason_code(text: &str) -> Result<OperatorReasonCode, String> {
    OperatorReasonCode::from_str_exact(text).ok_or_else(|| {
        let codes = OperatorReasonCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("--reason-code must be one of {codes}")
    })
}

/// The `--reason-code` parser: [`reason_code`], with every code offered as
/// a possible value so the help lists them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReasonCodes;

impl clap::builder::TypedValueParser for ReasonCodes {
    type Value = OperatorReasonCode;

    fn parse_ref(
        &self,
        command: &clap::Command,
        argument: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        reason_code.parse_ref(command, argument, value)
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>> {
        Some(Box::new(OperatorReasonCode::ALL.into_iter().map(|code| {
            clap::builder::PossibleValue::new(code.as_str())
        })))
    }
}

/// An operator reference the service accepts, for `--operator-reference`.
pub(crate) fn operator_reference(text: &str) -> Result<OperatorReference, String> {
    OperatorReference::parse(text).map_err(|_| {
        "--operator-reference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit".to_owned()
    })
}

/// An idempotency key the service accepts, for `--idempotency-key`.
pub(crate) fn idempotency_key(text: &str) -> Result<String, String> {
    if (1..=256).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_graphic()) {
        Ok(text.to_owned())
    } else {
        Err("--idempotency-key must be 1 to 256 visible ASCII characters".to_owned())
    }
}

/// A hook id, for `--delivery-id`.
pub(crate) fn delivery_id(text: &str) -> Result<String, String> {
    registry_platform_yaml::LocalId::new(text)
        .map(|_| text.to_owned())
        .map_err(|_| "--delivery-id must be a hook id from documents.yaml".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_value_parsers_never_repeat_the_value_they_refuse() {
        for (refusal, value) in [
            (work_state("Pending-sentinel-1"), "sentinel-1"),
            (
                reason_code("because-sentinel-2").map(|_| WorkState::Pending),
                "sentinel-2",
            ),
            (
                operator_reference("a sentence-sentinel-5").map(|_| WorkState::Pending),
                "sentinel-5",
            ),
            (
                idempotency_key("with space-sentinel-3").map(|_| WorkState::Pending),
                "sentinel-3",
            ),
            (
                delivery_id("Upper-sentinel-4").map(|_| WorkState::Pending),
                "sentinel-4",
            ),
        ] {
            let message = refusal.expect_err("refused");
            assert!(!message.contains(value), "{message}");
        }
        assert_eq!(work_state("dead-lettered"), Ok(WorkState::DeadLettered));
        for code in OperatorReasonCode::ALL {
            assert_eq!(reason_code(code.as_str()), Ok(code));
        }
        assert!(operator_reference(&format!("A{}", "9".repeat(63))).is_ok());
        assert!(operator_reference(&format!("A{}", "9".repeat(64))).is_err());
        assert!(idempotency_key(&"k".repeat(256)).is_ok());
        assert_eq!(
            idempotency_key(&"k".repeat(257)),
            Err("--idempotency-key must be 1 to 256 visible ASCII characters".to_owned())
        );
        assert!(delivery_id("document-ready").is_ok());
    }

    #[test]
    fn a_problem_names_its_code_and_a_conflict_its_generation() {
        let conflict = refusal(
            Work::Erasure,
            &DocumentsClientError::Problem {
                status: 409,
                code: ProblemCode::OperatorGenerationMismatch,
                current_generation: Some(7),
                trace_id: None,
            },
        );
        assert_eq!(conflict.exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(conflict.report["currentGeneration"], 7);
        assert_eq!(
            conflict.report["diagnostics"][0]["code"],
            "operator.generation-mismatch"
        );
        assert_eq!(conflict.report["diagnostics"][0]["path"], "erasure");
        let outage = refusal(
            Work::Hook,
            &DocumentsClientError::Problem {
                status: 503,
                code: ProblemCode::ServiceUnavailable,
                current_generation: None,
                trace_id: None,
            },
        );
        assert_eq!(outage.exit, OPERATIONAL_FAILURE_EXIT);
        assert!(outage.report.get("currentGeneration").is_none());
    }
}

//! Private owner operations. Only an opaque reference crosses this interface.
//! A separate, authenticated participant channel owns wallet interaction.
//! The caller owns retry and must retain the entire original request.
use std::{fmt, sync::Arc};

use chrono::{DateTime, Utc};
use registry_evidence_verifier::{
    model::{ChannelKind, Evidence, JwksDocument, PublicValue, SubjectLinkMode},
    status_list::StatusOutcome,
    verifier::{
        check_credential_status_report, revoked_key_ids_are_usable, trusted_keys_are_usable,
        verify_sd_jwt_vc_presentation_report, verify_sd_jwt_vc_report,
        EvidenceVerificationPolicyDocument, ExpectedFormDocument, ExpectedScalarFormDocument,
        HolderBoundPresentationPolicy, VerificationError,
    },
};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::{Credential, EvidenceClient, JSON_MEDIA_TYPE};
use crate::{
    nonce::RequestNonce, wire::decode_response_object, EvidenceClientError as Error,
    EvidenceRequestSpec, EvidenceResponseFormat, SubjectExpectations,
};

pub const PATH: &str = "/v1/evidence-operations";

/// How far ahead of this host the owner's clock may date an observation.
/// It is fixed, and an exclusive deadline never uses it.
pub const CLOCK_TOLERANCE_SECONDS: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Check,
    Presentation,
    Offer,
    Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Create,
    Observe,
    /// Prevent a still absent operation. An existing acceptance wins unchanged.
    Prevent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    VerifiedTrue,
    VerifiedFalse,
    NotEstablished,
    Unavailable,
    Current,
    Suspended,
    Revoked,
    NotChecked,
    Pending,
    Received,
    Offered,
    Issued,
    Declined,
    Expired,
    Failed,
    Abandoned,
    Prevented,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
// new-code: allow(closed-client-response): An issuer accepts this request only for the exact configured subject and filing scope.
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub key: String,
    pub kind: Kind,
    pub subject_ref: String,
    pub filing_ref: String,
    pub purpose: String,
    pub audience: String,
    /// Exact provider identifier (SD-JWT issuer), independent of the delivery host.
    pub issuer: String,
    pub requirement: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Request")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

impl Request {
    #[must_use]
    pub fn valid(&self) -> bool {
        fn bounded(s: &str, limit: usize) -> bool {
            !s.is_empty() && s.len() <= limit && s.bytes().all(|c| c.is_ascii_graphic())
        }
        bounded(&self.key, 256)
            && valid_digest(&self.revision)
            && bounded(&self.subject_ref, 256)
            && bounded(&self.filing_ref, 256)
            && [
                &self.purpose,
                &self.audience,
                &self.requirement,
                &self.issuer,
                &self.revision,
            ]
            .iter()
            .all(|field| bounded(field, 512))
            && match (&self.credential_ref, self.kind) {
                (Some(reference), Kind::Status) => bounded(reference, 256),
                (None, Kind::Status) | (Some(_), _) => false,
                _ => true,
            }
    }

    /// Compare all installed private context except the per-operation key.
    #[must_use]
    pub fn same_scope(&self, other: &Self) -> bool {
        let mut candidate = self.clone();
        candidate.key.clone_from(&other.key);
        &candidate == other
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    /// Owner fingerprint, verified against the original installation.
    pub generation: String,
    pub handle: String,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usable_until: Option<i64>,
}

impl fmt::Debug for Receipt {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("Receipt([REDACTED])")
    }
}

impl Receipt {
    /// An owner observation is historical after its exclusive deadline. Looking
    /// up the original operation never refreshes that deadline. The observation
    /// may lie up to [`CLOCK_TOLERANCE_SECONDS`] ahead.
    #[must_use]
    pub fn usable_at(&self, instant: i64) -> bool {
        self.is_timed()
            && matches!((self.verified_at, self.usable_until),
            (Some(at),Some(end)) if at > 0 && !self.is_ahead(instant) && instant < end)
    }

    fn is_ahead(&self, instant: i64) -> bool {
        let latest = instant.saturating_add(CLOCK_TOLERANCE_SECONDS.into());
        self.verified_at.is_some_and(|at| at > latest)
    }

    fn is_timed(&self) -> bool {
        use Outcome::*;
        matches!(
            self.outcome,
            VerifiedTrue | VerifiedFalse | Current | Suspended | Revoked
        )
    }

    fn accepts(&self, kind: Kind) -> bool {
        use Outcome::*;
        let timed = self.is_timed();
        let times = match (self.verified_at, self.usable_until) {
            (Some(start), Some(end)) => timed && start > 0 && start < end,
            (None, None) => !timed,
            _ => false,
        };
        times
            && RequestNonce::parse(&self.handle).is_ok()
            && match self.outcome {
                Prevented | Failed | Unavailable => true,
                VerifiedTrue | VerifiedFalse | NotEstablished => {
                    matches!(kind, Kind::Check | Kind::Presentation)
                }
                Current | Suspended | Revoked | NotChecked => kind == Kind::Status,
                Offered | Issued => kind == Kind::Offer,
                Received | Pending | Declined | Expired | Abandoned => {
                    matches!(kind, Kind::Presentation | Kind::Offer)
                }
            }
    }
}

#[derive(Serialize, Deserialize)]
// new-code: allow(closed-client-response): This is the inbound owner command. Reject extra caller-supplied instructions.
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Command {
    pub mode: Mode,
    pub expected_generation: String,
    pub request: Request,
    pub nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub nonce: String,
    pub generation: String,
    // Only explicit null can establish absence. A missing member is invalid.
    #[serde(deserialize_with = "Option::deserialize")]
    pub receipt: Option<Receipt>,
}

impl EvidenceClient {
    /// Exactly one authenticated POST. Only an explicit absent observation is
    /// `None`. A malformed, mismatched or unavailable peer is an error.
    /// Use the original installation's fingerprint even when recovering a key.
    /// A receipt dated more than [`CLOCK_TOLERANCE_SECONDS`] ahead decides
    /// nothing and is the only cause of [`VerificationError::Time`] here.
    pub async fn operation(
        &self,
        mode: Mode,
        request: &Request,
        expected_generation: &str,
    ) -> Result<Option<Receipt>, Error> {
        if !request.valid() || self.progressive.is_some() {
            return Err(Error::configuration(
                "the operation requires a complete private reference and an explicit caller",
            ));
        }
        if !valid_digest(expected_generation) {
            return Err(Error::configuration(
                "use the approved private operation generation digest",
            ));
        }
        let nonce = RequestNonce::generate()?;
        let command = Command {
            mode,
            expected_generation: expected_generation.to_owned(),
            request: request.clone(),
            nonce: nonce.as_str().to_owned(),
        };
        let body = serde_json::to_vec(&command).map_err(|_may_quote_private_reference| {
            Error::configuration("the operation cannot be encoded")
        })?;
        let outbound = self
            .http
            .post(self.endpoint(&PATH[1..])?)
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .body(body);
        let response = self.exchange(outbound, Credential::Required).await?;
        let incompatible = || {
            Error::configuration(
                "check the original generation and upgrade the Evidence client and owner together",
            )
        };
        let raw = self
            .expect_success(response, JSON_MEDIA_TYPE, 4096)
            .await
            .map_err(|error| match error {
                // Without a code it can be the page of something in between.
                Error::Protocol {
                    status: 400 | 404,
                    code: Some(_),
                    ..
                } => incompatible(),
                other => other,
            })?;
        let refused = |code: Option<&str>| Error::Protocol {
            status: 200,
            code: code.map(str::to_owned),
            trace_id: raw.trace_id.clone(),
            retry_after_seconds: None,
        };
        // Only the owner has read the nonce of this request.
        if !decode_response_object::<serde_json::Value>(&raw.body)
            .is_ok_and(|answer| answer["nonce"] == nonce.as_str())
        {
            return Err(refused(None));
        }
        let answer: Reply = decode_response_object(&raw.body).map_err(|()| incompatible())?;
        if answer.generation != expected_generation
            || answer
                .receipt
                .as_ref()
                .is_some_and(|r| r.generation != expected_generation)
        {
            return Err(incompatible());
        }
        let fits = match &answer.receipt {
            Some(receipt) => receipt.accepts(request.kind),
            None => mode == Mode::Observe,
        };
        if !fits {
            return Err(refused(Some("invalid_receipt")));
        }
        let now = Utc::now().timestamp();
        if answer.receipt.as_ref().is_some_and(|r| r.is_ahead(now)) {
            return Err(Error::Verification(VerificationError::Time));
        }
        Ok(answer.receipt)
    }

    /// Execute only an independently pinned, single required Boolean question.
    /// No match is a different result from a signed negative answer.
    pub async fn check_boolean(
        &self,
        question: &EvidenceRequestSpec,
        limits: Limits,
    ) -> Result<Finding, Error> {
        if !limits.valid() || !is_boolean_question(question) {
            return Err(invalid());
        }
        let prepared = self.prepare(question.clone())?;
        match self.request_and_verify(&prepared).await {
            Ok(verified) => limits.boolean(verified.evidence(), Utc::now()),
            Err(Error::NotAvailable { .. }) => Ok(Finding::untimed(Outcome::NotEstablished)),
            Err(Error::Unavailable { .. } | Error::Transport { .. }) => {
                Ok(Finding::untimed(Outcome::Unavailable))
            }
            Err(error) => Err(error),
        }
    }
}

/// Check the question's disclosure and subject shape at installation and use.
/// The normal client preparation still validates the entire specification.
#[must_use]
pub fn is_boolean_question(question: &EvidenceRequestSpec) -> bool {
    matches!(&question.subject_expectations, SubjectExpectations::Pinned(pins) if pins.len() == 1)
        && question.subjects.len() == 1
        && question.holder_keys.is_empty()
        && question.response_format == EvidenceResponseFormat::SignedJws
        && matches!(&question.expected_outputs[..], [one] if one.required &&
            matches!(one.form, ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean)))
}

fn invalid() -> Error {
    Error::Verification(VerificationError::Policy)
}

/// Time limits from the installed question, both in whole seconds.
#[derive(Clone, Copy)]
pub struct Limits {
    pub freshness_seconds: u32,
    pub maximum_age_seconds: u32,
}

pub struct Finding {
    pub outcome: Outcome,
    pub verified_at: Option<i64>,
    pub usable_until: Option<i64>,
}

impl Finding {
    fn untimed(outcome: Outcome) -> Self {
        Self {
            outcome,
            verified_at: None,
            usable_until: None,
        }
    }
}

impl Limits {
    #[must_use]
    pub fn valid(self) -> bool {
        self.freshness_seconds > 0 && self.maximum_age_seconds > 0
    }

    fn until(self, evidence: &Evidence, now: DateTime<Utc>) -> Result<i64, Error> {
        let second = |s: &str| {
            s.parse::<DateTime<Utc>>()
                .map(|t| t.timestamp())
                .map_err(|_invalid_evidence_time| invalid())
        };
        let observed = second(&evidence.observed_at)?;
        let issued = second(&evidence.issued_at)?;
        let mut until = second(&evidence.valid_until)?
            .min(observed + i64::from(self.freshness_seconds))
            .min(issued + i64::from(self.maximum_age_seconds));
        if let Some(credential) = &evidence.presented_credential {
            if credential.subject_link != SubjectLinkMode::AttributeMatch {
                return Err(invalid());
            }
            until = until.min(second(&credential.issued_at)? + i64::from(self.maximum_age_seconds));
        }
        if !self.valid()
            || observed > now.timestamp()
            || issued > now.timestamp()
            || until <= now.timestamp()
        {
            return Err(Error::Verification(VerificationError::Time));
        }
        Ok(until)
    }

    fn boolean(self, evidence: &Evidence, now: DateTime<Utc>) -> Result<Finding, Error> {
        let [one] = evidence.supported_values.as_slice() else {
            return Err(invalid());
        };
        let PublicValue::Boolean(value) = one.value else {
            return Err(invalid());
        };
        Ok(Finding {
            outcome: if value {
                Outcome::VerifiedTrue
            } else {
                Outcome::VerifiedFalse
            },
            verified_at: Some(now.timestamp()),
            usable_until: Some(self.until(evidence, now)?),
        })
    }

    /// An Evidence-issued holder presentation with an owner-generated
    /// challenge. A bare wallet original or possession alone never suffices.
    pub fn presentation(
        self,
        policy: &HolderBoundPresentationPolicy,
        keys: &JwksDocument,
        nonce: &str,
        bytes: &[u8],
        now: DateTime<Utc>,
    ) -> Result<Finding, Error> {
        if policy.expected_subjects.len() != 1
            || policy.accepted_channels != [ChannelKind::Source]
            || RequestNonce::parse(nonce).is_err()
        {
            return Err(invalid());
        }
        let mut current = policy.clone();
        current.now = now;
        current.key_binding_nonce = nonce.to_owned();
        let report = verify_sd_jwt_vc_presentation_report(bytes, keys, &current)
            .map_err(Error::Verification)?;
        if !report.currently_valid || report.status.is_some() {
            return Err(invalid());
        }
        self.boolean(&report.evidence, now)
    }
}

/// One owner observation. Re-reading a snapshot cannot renew its cache TTL.
pub struct StatusSnapshot {
    pub fetched_at: DateTime<Utc>,
    pub token: Vec<u8>,
}

/// A private, owner-fed Token Status List. The receiver is re-read at the
/// point of use and never accepts a caller's list or a wallet original.
pub enum StatusLists {
    Require(watch::Receiver<Option<Arc<StatusSnapshot>>>),
    NotChecked,
}

/// An audience-scoped SD-JWT VC and its pre-response verification policy.
pub struct PrivateCredential {
    bytes: Zeroizing<Vec<u8>>,
    policy: EvidenceVerificationPolicyDocument,
    keys: JwksDocument,
    lists: StatusLists,
}

impl PrivateCredential {
    pub fn new(
        bytes: Vec<u8>,
        policy: EvidenceVerificationPolicyDocument,
        keys: JwksDocument,
        lists: StatusLists,
    ) -> Result<Self, Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty()
            || bytes.len() > crate::config::DEFAULT_MAXIMUM_RESPONSE_BYTES as usize
            || policy.expected_subjects.len() != 1
            || policy.accepted_channels != [ChannelKind::Source]
        {
            return Err(invalid());
        }
        trusted_keys_are_usable(&keys).map_err(Error::Verification)?;
        revoked_key_ids_are_usable(&policy.revoked_key_ids).map_err(Error::Verification)?;
        Ok(Self {
            bytes,
            policy,
            keys,
            lists,
        })
    }

    #[must_use]
    pub fn matches(&self, request: &Request) -> bool {
        let policy = &self.policy;
        policy.provided_by == request.issuer
            && policy.requirement == request.requirement
            && policy.configuration_revision == request.revision
            && policy.audience == request.audience
            && policy.purpose == request.purpose
    }

    /// Reverify the credential before reading the issuer-signed list. Only
    /// the authenticated status reference from that credential can be used.
    pub fn observe(&self, now: DateTime<Utc>, limits: Limits) -> Result<Finding, Error> {
        let policy = self
            .policy
            .clone()
            .try_into_policy(now)
            .map_err(|_invalid_credential_policy| invalid())?;
        let report = verify_sd_jwt_vc_report(&self.bytes, &self.keys, &policy)
            .map_err(Error::Verification)?;
        if !report.currently_valid {
            return Err(Error::Verification(VerificationError::Time));
        }
        let until = limits.until(&report.evidence, now)?;
        let StatusLists::Require(reader) = &self.lists else {
            return Ok(Finding::untimed(Outcome::NotChecked));
        };
        let Some(reference) = report.status else {
            return Ok(Finding::untimed(Outcome::Unavailable));
        };
        let Some(snapshot) = reader
            .borrow()
            .clone()
            .filter(|value| reader.has_changed().is_ok() && value.fetched_at <= now)
        else {
            return Ok(Finding::untimed(Outcome::Unavailable));
        };
        let list = check_credential_status_report(
            &reference,
            &snapshot.token,
            &self.keys,
            &policy.revoked_key_ids,
            now,
        );
        let outcome = match list.outcome {
            StatusOutcome::Valid => Outcome::Current,
            StatusOutcome::Revoked => Outcome::Revoked,
            StatusOutcome::Suspended => Outcome::Suspended,
            StatusOutcome::Unavailable(_) => return Ok(Finding::untimed(Outcome::Unavailable)),
        };
        let until = until
            .min(list.honoured_until.ok_or_else(invalid)?.timestamp())
            .min(snapshot.fetched_at.timestamp().saturating_add(
                i64::try_from(list.ttl_seconds.ok_or_else(invalid)?).map_err(|_| invalid())?,
            ));
        if until <= now.timestamp() {
            return Ok(Finding::untimed(Outcome::Unavailable));
        }
        Ok(Finding {
            outcome,
            verified_at: Some(now.timestamp()),
            usable_until: Some(until),
        })
    }
}

#[cfg(test)]
mod reply_tests {
    use super::*;

    #[test]
    fn additive_metadata_cannot_replace_an_explicit_receipt_or_outcome() {
        let bytes =
            br#"{"nonce":"n","generation":"g","added":1,"receipt":{"generation":"g","handle":"h","outcome":"pending","added":2}}"#;
        let reply: Reply = decode_response_object(bytes).unwrap();
        assert_eq!(reply.receipt.unwrap().outcome, Outcome::Pending);
        assert!(
            decode_response_object::<Reply>(br#"{"nonce":"n","generation":"g","added":1}"#)
                .is_err()
        );
        assert!(decode_response_object::<Reply>(
            br#"{"nonce":"n","generation":"g","receipt":{"generation":"g","handle":"h","outcome":"unknown"}}"#
        )
        .is_err());
    }

    fn receipt(verified_at: i64, usable_until: i64) -> Receipt {
        Receipt {
            generation: "g".into(),
            handle: RequestNonce::generate().unwrap().as_str().to_owned(),
            outcome: Outcome::Current,
            verified_at: Some(verified_at),
            usable_until: Some(usable_until),
        }
    }

    #[test]
    fn an_observation_may_lie_sixty_seconds_ahead_and_its_end_stays_exact() {
        let now = 1_800_000_000;
        for (ahead, usable) in [
            (-5, true),
            (0, true),
            (1, true),
            (59, true),
            (60, true),
            (61, false),
        ] {
            let receipt = receipt(now + ahead, now + 100);
            assert!(receipt.accepts(Kind::Status));
            assert_eq!(receipt.usable_at(now), usable, "{ahead}");
            assert_eq!(receipt.is_ahead(now), !usable, "{ahead}");
            assert!(receipt.usable_at(now + 99), "{ahead}");
            assert!(!receipt.usable_at(now + 100), "{ahead}");
        }
        for (start, end) in [(now, now), (now + 1, now)] {
            assert!(!receipt(start, end).accepts(Kind::Status));
        }
    }

    #[tokio::test]
    async fn a_reply_dated_too_far_ahead_is_a_matter_of_time_and_not_a_refusal() {
        use crate::{fixtures::signed_evidence, EvidenceClientConfig, StaticToken};
        use serde_json::{json, Value};
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
            server.uri().parse().unwrap(),
            Arc::new(StaticToken::new("test-token").unwrap()),
            signed_evidence().trusted_jwks,
            Vec::new(),
        ))
        .unwrap();
        let mut request: Request = serde_json::from_str(include_str!(
            "../../../../products/evidence/fixtures/private-operations/presentation.json"
        ))
        .unwrap();
        request.kind = Kind::Status;
        request.credential_ref = Some("synthetic-credential-reference".into());
        let generation = format!("sha256:{}", "0".repeat(64));
        for (ahead, accepted) in [(1, true), (59, true), (90, false)] {
            let now = Utc::now().timestamp();
            let mut receipt = receipt(now + ahead, now + 200);
            receipt.generation.clone_from(&generation);
            let answer = json!({"generation":generation,"receipt":receipt});
            Mock::given(path(PATH))
                .respond_with(move |request: &wiremock::Request| {
                    let command = request.body_json::<Value>().unwrap();
                    let mut answer = answer.clone();
                    answer["nonce"] = command["nonce"].clone();
                    ResponseTemplate::new(200)
                        .insert_header(
                            "traceparent",
                            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                        )
                        .set_body_json(answer)
                })
                .expect(1)
                .mount(&server)
                .await;
            let result = client.operation(Mode::Observe, &request, &generation).await;
            if accepted {
                assert!(result.unwrap().is_some(), "{ahead}");
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Verification(VerificationError::Time))
                ));
            }
            server.verify().await;
            server.reset().await;
        }
    }
}

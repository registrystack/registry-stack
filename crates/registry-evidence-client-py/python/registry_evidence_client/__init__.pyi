"""Type stubs for the compiled `registry_evidence_client` extension module.

Hand-written, not generated: PyO3 does not emit a `.pyi` on its own. Kept
honest by `tests/python/test_drift.py`, which introspects the compiled
module's real classes and asserts this file names exactly the same methods
and attributes, in both directions.

Every "JSON-shaped" parameter and return value below crosses the FFI boundary
as a plain Python object graph built from `dict`/`list`/`str`/`int`/`float`/
`bool`/`None`, mirroring the wire JSON it stands for. The request specification
is typed because the binding constrains its complete top-level shape and its
explicit response format. Other JSON documents remain `Any` where the binding
does not narrow their structure beyond the wrapped Rust contract.

Every method on `EvidenceClient` is an ordinary, blocking call: the client
owns a private tokio runtime and blocks on it for every network call,
releasing the GIL for the duration so other Python threads keep running.
None of this crosses into `asyncio`; there is no `async def` anywhere here.
"""

from typing import (
    Any,
    Literal,
    Mapping,
    NotRequired,
    Optional,
    Sequence,
    TypedDict,
    Union,
)

EvidenceResponseFormat = Literal["signed-jws", "sd-jwt-vc"]

EvidenceChannel = Literal["source", "holder-presented"]

# Absent `acceptedChannels` means `["source"]` only, so a policy that never
# names a channel refuses an assertion a holder presented.
# `maximumCredentialAgeSeconds` bounds a `holder-presented` assertion only.
EvidenceVerificationPolicyDocument = TypedDict(
    "EvidenceVerificationPolicyDocument",
    {
        "apiVersion": Literal["id.registrystack.org/formats/evidence/verification-policy/v1"],
        "kind": Literal["EvidenceVerificationPolicy"],
        "expectedAssuranceProfile": str,
        "issuedBy": str,
        "providedBy": str,
        "requirement": str,
        "evidenceType": str,
        "purpose": str,
        "audience": str,
        "configurationRevision": str,
        "requestNonce": str,
        "expectedSubjects": Sequence[Mapping[str, Any]],
        "expectedOutputs": Sequence[Mapping[str, Any]],
        "revokedKeyIds": Sequence[str],
        "acceptedChannels": NotRequired[Sequence[EvidenceChannel]],
        "maximumCredentialAgeSeconds": NotRequired[int],
        "maximumAssertionLifetimeSeconds": int,
        "clockSkewSeconds": int,
    },
)

# What a `holder-presented` assertion states about the credential the holder
# presented. It is the `presentedCredential` member of `VerifiedEvidence.evidence`
# and is present if and only if `evidence["channel"]` is `"holder-presented"`.
PresentedCredential = TypedDict(
    "PresentedCredential",
    {
        "trustEntry": str,
        "issuer": str,
        "type": str,
        "issuedAt": str,
        "subjectLink": Literal["possession", "attribute-match"],
    },
)

# One credential status change for the operator routes: one entry as
# `<list-id>/<index>`, never a selector value.
StatusEntryChange = TypedDict(
    "StatusEntryChange", {"entry": str, "caseReference": str, "reason": str}
)

# What a credential status change did. A refused entry raises instead.
StatusChangeReport = TypedDict(
    "StatusChangeReport",
    {
        "action": Literal["suspend", "revoke", "reinstate"],
        "matched": int,
        "changed": int,
        "unchanged": int,
        "refused": Mapping[str, int],
    },
)

PendingReinstatement = TypedDict(
    "PendingReinstatement",
    {"entry": str, "requirement": str, "sourceRevision": int, "observedAt": str},
)

# `nextCursor` is absent on the last page.
PendingReinstatementPage = TypedDict(
    "PendingReinstatementPage",
    {
        "items": Sequence[PendingReinstatement],
        "nextCursor": NotRequired[str],
    },
)

SubjectRequest = TypedDict(
    "SubjectRequest", {"role": str, "lookup": str}
)
SubjectRequestWithValues = TypedDict(
    "SubjectRequestWithValues",
    {
        "role": str,
        "lookup": str,
        "selector_values": Mapping[str, Union[str, int, bool]],
    },
)
ExpectedSubject = TypedDict("ExpectedSubject", {"role": str, "binding": str})

# A holder public key a request may present. Public material only: there is no
# member here for a private key half, and a key carrying one (`d`, or any other
# private JWK member) is refused with that stated as the reason. `alg` and `kid`
# may each be `None`, which the binding reads exactly as omitting them. The four
# shapes below keep `alg` and `kid` independently optional instead of making a
# caller supply both whenever it supplies either.
HolderPublicKey = TypedDict(
    "HolderPublicKey",
    {"kty": Literal["EC"], "crv": Literal["P-256"], "x": str, "y": str},
)
HolderPublicKeyWithAlgorithm = TypedDict(
    "HolderPublicKeyWithAlgorithm",
    {
        "kty": Literal["EC"],
        "crv": Literal["P-256"],
        "x": str,
        "y": str,
        "alg": Optional[Literal["ES256"]],
    },
)
HolderPublicKeyWithKeyId = TypedDict(
    "HolderPublicKeyWithKeyId",
    {
        "kty": Literal["EC"],
        "crv": Literal["P-256"],
        "x": str,
        "y": str,
        "kid": Optional[str],
    },
)
HolderPublicKeyWithLabels = TypedDict(
    "HolderPublicKeyWithLabels",
    {
        "kty": Literal["EC"],
        "crv": Literal["P-256"],
        "x": str,
        "y": str,
        "alg": Optional[Literal["ES256"]],
        "kid": Optional[str],
    },
)
HolderPublicKeys = Sequence[
    Union[
        HolderPublicKey,
        HolderPublicKeyWithAlgorithm,
        HolderPublicKeyWithKeyId,
        HolderPublicKeyWithLabels,
    ]
]

EvidenceRequestSpec = TypedDict(
    "EvidenceRequestSpec",
    {
        "response_format": EvidenceResponseFormat,
        "requirement": str,
        "purpose": str,
        "audience": str,
        "evidence_type": str,
        "issued_by": str,
        "provided_by": str,
        "configuration_revision": str,
        "expected_assurance_profile": Any,
        "subjects": Sequence[Union[SubjectRequest, SubjectRequestWithValues]],
        "expected_outputs": Sequence[Mapping[str, Any]],
        "maximum_assertion_lifetime_seconds": int,
        "clock_skew_seconds": int,
        "accepted_channels": NotRequired[Sequence[EvidenceChannel]],
        "maximum_credential_age_seconds": NotRequired[int],
        "subject_expectations": Union[
            Literal["accept_first_use"], Sequence[ExpectedSubject]
        ],
    },
)
# The same specification, presenting holder public keys in the order the caller
# wants them answered. Spelled as its own shape, the way `SubjectRequest` and
# `SubjectRequestWithValues` are, because a `TypedDict` member is required and
# presenting no key stays the request this binding has always sent. A request
# presenting several keys can be answered with one credential per key, in that
# same order; see `SdJwtVcBatchResponse`.
EvidenceRequestSpecWithHolderKeys = TypedDict(
    "EvidenceRequestSpecWithHolderKeys",
    {
        "response_format": EvidenceResponseFormat,
        "requirement": str,
        "purpose": str,
        "audience": str,
        "evidence_type": str,
        "issued_by": str,
        "provided_by": str,
        "configuration_revision": str,
        "expected_assurance_profile": Any,
        "subjects": Sequence[Union[SubjectRequest, SubjectRequestWithValues]],
        "holder_keys": HolderPublicKeys,
        "expected_outputs": Sequence[Mapping[str, Any]],
        "maximum_assertion_lifetime_seconds": int,
        "clock_skew_seconds": int,
        "accepted_channels": NotRequired[Sequence[EvidenceChannel]],
        "maximum_credential_age_seconds": NotRequired[int],
        "subject_expectations": Union[
            Literal["accept_first_use"], Sequence[ExpectedSubject]
        ],
    },
)

EvidenceRequestBatchItem = TypedDict(
    "EvidenceRequestBatchItem",
    {
        "subjects": Sequence[Union[SubjectRequest, SubjectRequestWithValues]],
        "subject_expectations": Union[
            Literal["accept_first_use"], Sequence[ExpectedSubject]
        ],
    },
)
EvidenceRequestBatchSpec = TypedDict(
    "EvidenceRequestBatchSpec",
    {
        "requirement": str,
        "purpose": str,
        "audience": str,
        "evidence_type": str,
        "issued_by": str,
        "provided_by": str,
        "configuration_revision": str,
        "expected_assurance_profile": Any,
        "expected_outputs": Sequence[Mapping[str, Any]],
        "maximum_assertion_lifetime_seconds": int,
        "clock_skew_seconds": int,
        "accepted_channels": NotRequired[Sequence[EvidenceChannel]],
        "maximum_credential_age_seconds": NotRequired[int],
        "items": Sequence[EvidenceRequestBatchItem],
    },
)

class EvidenceClientError(Exception):
    """Base exception for every mapped failure this client reports.

    `kind` is always present, one of "configuration", "nonce", "token",
    "transport", "denied", "not-available", "invalid-request",
    "unavailable", "protocol", or "verification".
    Branch on `kind`, never on the rendered message, which this crate does
    not freeze. `status`, `code`, `problem_type`, `trace_id`,
    `retry_after_seconds`, `transport_kind`, and `token_kind` are set from
    the underlying failure. Unavailable attributes are `None`.

    No attribute here ever carries response bytes, a credential, a header
    value, a selector value, or a subject binding.

    Two failures escape this hierarchy entirely, since neither is a mapped
    failure with a `kind`: the client's internal runtime failing to start,
    which raises `RuntimeError`, and a serialization failure on a value this
    crate itself constructed, which raises `ValueError`.
    """

    kind: str
    status: Optional[int]
    code: Optional[str]
    problem_type: Optional[str]
    trace_id: Optional[str]
    retry_after_seconds: Optional[int]
    transport_kind: Optional[str]
    token_kind: Optional[str]

class ConfigurationError(EvidenceClientError):
    """The client cannot be used as configured, or a prepared request already
    spent the single send it allows."""

    ...

class NonceError(EvidenceClientError):
    """The request nonce could not be generated."""

    ...

class TokenError(EvidenceClientError):
    """The credential presented to the deployment could not be obtained. See
    the `token_kind` attribute for the specific cause."""

    ...

class TransportError(EvidenceClientError):
    """The exchange with the deployment failed below the HTTP layer. See the
    `transport_kind` attribute for the specific cause."""

    ...

class DeniedError(EvidenceClientError):
    """The deployment refused the request with a contract-coded problem
    response. See the `status`, `code`, and `retry_after_seconds`
    attributes."""

    ...

class NotAvailableError(EvidenceClientError):
    """The deployment returned HTTP 422. Status fallback for unrecognized
    problems also carries `status`, `code`, and `problem_type`."""

    ...

class InvalidRequestError(EvidenceClientError):
    """The deployment rejected the request shape or named resource. See the
    `status` and `code` attributes."""

    ...

class UnavailableError(EvidenceClientError):
    """The Evidence service or one of its authoritative sources is
    unavailable. See the `status` and `code` attributes. A retry requires a
    fresh request."""

    ...

class ProtocolError(EvidenceClientError):
    """The deployment answered outside its contract: an uncoded refusal, or a
    response this client could not parse. See the `status` attribute."""

    ...

class VerificationError(EvidenceClientError):
    """A signed response failed offline verification against the closed
    policy. See the `code` attribute for the verifier's own kind."""

    ...

class PreparedEvidenceRequest:
    """One request, closed and nonce-bearing, before any byte has left the
    process. No public constructor: obtain one only from
    `EvidenceClient.prepare`. Good for exactly one `send` or
    `request_and_verify` call."""

    request_nonce: str
    policy_document: EvidenceVerificationPolicyDocument
    subject_expectations: Union[str, Sequence[Any]]

class PreparedEvidenceRequestBatch:
    """One ordered request batch with one independently generated nonce and
    closed policy per item. No public constructor: obtain one only from
    `EvidenceClient.prepare_batch`. Good for exactly one `send_batch` or
    `request_and_verify_batch` call."""

    request_nonces: Sequence[str]
    policy_documents: Sequence[EvidenceVerificationPolicyDocument]
    subject_expectations: Sequence[Union[str, Sequence[Any]]]
    count: int

class RawEvidenceResponse:
    """A signed response, read but not yet judged. No public constructor:
    obtain one only from `EvidenceClient.send`. Reading either attribute
    judges nothing; `verify` is what decides whether these bytes are
    trustworthy."""

    body: bytes
    trace_id: Optional[str]

class RawEvidenceRequestBatchResponse:
    """A request-batch envelope read but not yet judged. No public
    constructor: obtain one only from `EvidenceClient.send_batch`."""

    body: bytes
    trace_id: Optional[str]

class SdJwtVcBatchResponse:
    """The issuance envelope answering one request that presented several
    holder keys, read but not yet judged. `credentials[i]` answers the key the
    request sent as `holder_keys[i]`, one credential per key, and there is no
    partial envelope. Reading it judges nothing: each credential is verified
    individually, exactly as a single credential is."""

    credentials: Sequence[str]
    count: int
    @staticmethod
    def parse(body: bytes) -> "SdJwtVcBatchResponse": ...
    def credential_for_holder_key(self, index: int) -> Optional[str]: ...

class VerifiedEvidence:
    """A response that satisfied every expectation.

    `evidence["channel"]` is `"source"` or `"holder-presented"`, and only a
    channel the request's policy accepted can appear; the default accepts
    `"source"` only. `evidence["presentedCredential"]` (a `PresentedCredential`)
    is present if and only if the channel is `"holder-presented"`.

    `credential_status` is the status of a credential that carries a status
    reference: `"valid"`, or `"unavailable"` when the client accepts an
    unavailable status. Suspended and revoked credentials never verify. It is
    `None` for a credential without one, and for every request batch member,
    which is a signed JWS.
    """

    evidence: Any
    trace_id: Optional[str]
    pinned_subject_expectations: Any
    credential_status: Optional[Literal["valid", "suspended", "revoked", "unavailable"]]

AvailableEvidenceRequestBatchItem = TypedDict(
    "AvailableEvidenceRequestBatchItem",
    {"status": Literal["available"], "verified": VerifiedEvidence},
)
UnavailableEvidenceRequestBatchItem = TypedDict(
    "UnavailableEvidenceRequestBatchItem",
    {"status": Literal["not_available"]},
)
VerifiedEvidenceRequestBatchItem = Union[
    AvailableEvidenceRequestBatchItem, UnavailableEvidenceRequestBatchItem
]

class VerifiedEvidenceRequestBatch:
    """Every ordered item of an atomically verified request-batch response."""

    items: Sequence[VerifiedEvidenceRequestBatchItem]
    trace_id: Optional[str]

class SubjectBindingReceipt:
    """A versioned opaque continuity receipt for application-owned storage.

    The client never persists this object. It contains verification scope and
    opaque role bindings, never selectors or disclosed values.
    """

    def to_json(self) -> str: ...
    @staticmethod
    def from_json(document: str) -> "SubjectBindingReceipt": ...

class SubjectContinuity:
    """The outcome of subject-continuity verification for one result."""

    status: Literal["first_use", "matched"]
    receipt: SubjectBindingReceipt

class VerifiedAssertion:
    """A locally verified signed JWS assertion, retaining its exact bytes.

    `credential_status` is always `None`: a signed JWS assertion carries no
    status reference.
    """

    evidence: Any
    trace_id: Optional[str]
    values: Mapping[str, Any]
    value: Any
    subject_continuity: SubjectContinuity
    assertion: bytes
    retained_verification: bytes
    credential_status: Optional[Literal["valid", "suspended", "revoked", "unavailable"]]

class VerifiedAudienceScopedCredential:
    """A locally verified audience-scoped SD-JWT VC response.

    `credential_status` is the status of a credential that carries a status
    reference: `"valid"`, or `"unavailable"` when the client accepts an
    unavailable status. Suspended and revoked credentials never verify. It is
    `None` for a credential without one.
    """

    evidence: Any
    trace_id: Optional[str]
    values: Mapping[str, Any]
    value: Any
    subject_continuity: SubjectContinuity
    credential: str
    retained_verification: bytes
    credential_status: Optional[Literal["valid", "suspended", "revoked", "unavailable"]]

def verify_retained(context: bytes, response: bytes) -> VerifiedEvidence:
    """Verify retained bytes as a current decision without network I/O."""
    ...

def verify_retained_as_of(
    context: bytes, response: bytes, as_of_unix_seconds: float
) -> VerifiedEvidence:
    """Replay a decision at its recorded instant without network I/O."""
    ...

class EvidenceClient:
    """A relying party's connection to one Evidence deployment."""

    def __init__(
        self,
        base_url: str,
        trusted_jwks: Any,
        revoked_key_ids: Sequence[str],
        token: Any = ...,
        attempt_timeout_seconds: Optional[float] = ...,
        connect_timeout_seconds: Optional[float] = ...,
        user_agent: Optional[str] = ...,
        trusted_root_certificates: Optional[bytes] = ...,
        maximum_response_bytes: Optional[int] = ...,
        max_metadata_bytes: Optional[int] = ...,
        authorization: Optional[Mapping[str, Any]] = ...,
        refuse_development_peer: bool = False,
        status_when_unavailable: Optional[Literal["refuse", "accept"]] = ...,
        maximum_status_list_bytes: Optional[int] = ...,
    ) -> None: ...
    @staticmethod
    def from_profile(
        profile_path: str,
        private_key_jwk: Optional[Mapping[str, Any]] = ...,
        refuse_development_peer: bool = False,
    ) -> "EvidenceClient": ...
    @staticmethod
    def from_profile_with_authorization(
        profile_path: str,
        authorization: Mapping[str, Any],
        refuse_development_peer: bool = False,
    ) -> "EvidenceClient": ...
    def refresh_metadata(self) -> None: ...
    def request(
        self,
        handle: str,
        response_format: EvidenceResponseFormat = ...,
        binding_receipt: Optional[SubjectBindingReceipt] = ...,
        subjects: Optional[Mapping[str, Mapping[str, Union[str, int, bool]]]] = ...,
        accepted_channels: Optional[Sequence[EvidenceChannel]] = ...,
        maximum_credential_age_seconds: Optional[int] = ...,
        **selectors: Union[str, int, bool],
    ) -> Union[VerifiedAssertion, VerifiedAudienceScopedCredential]: ...
    def prepare(
        self,
        spec: Union[EvidenceRequestSpec, EvidenceRequestSpecWithHolderKeys],
    ) -> PreparedEvidenceRequest: ...
    def prepare_batch(
        self, spec: EvidenceRequestBatchSpec
    ) -> PreparedEvidenceRequestBatch: ...
    def discover(self) -> Any: ...
    def fetch_jwks(self) -> Any: ...
    def pending_reinstatements(
        self, cursor: Optional[str] = ..., limit: Optional[int] = ...
    ) -> PendingReinstatementPage: ...
    def suspend_status_entry(
        self, idempotency_key: str, change: StatusEntryChange
    ) -> StatusChangeReport: ...
    def revoke_status_entry(
        self, idempotency_key: str, change: StatusEntryChange
    ) -> StatusChangeReport: ...
    def reinstate_status_entry(
        self, idempotency_key: str, change: StatusEntryChange
    ) -> StatusChangeReport: ...
    def send(self, prepared: PreparedEvidenceRequest) -> RawEvidenceResponse: ...
    def send_batch(
        self, prepared: PreparedEvidenceRequestBatch
    ) -> RawEvidenceRequestBatchResponse: ...
    def verify(
        self,
        prepared: PreparedEvidenceRequest,
        response: RawEvidenceResponse,
    ) -> VerifiedEvidence: ...
    def verify_batch(
        self,
        prepared: PreparedEvidenceRequestBatch,
        response: RawEvidenceRequestBatchResponse,
    ) -> VerifiedEvidenceRequestBatch: ...
    def request_and_verify(
        self, prepared: PreparedEvidenceRequest
    ) -> VerifiedEvidence: ...
    def request_and_verify_batch(
        self, prepared: PreparedEvidenceRequestBatch
    ) -> VerifiedEvidenceRequestBatch: ...
    def verify_as_of(
        self,
        prepared: PreparedEvidenceRequest,
        response: RawEvidenceResponse,
        as_of_unix_seconds: float,
    ) -> VerifiedEvidence: ...
    def verify_batch_as_of(
        self,
        prepared: PreparedEvidenceRequestBatch,
        response: RawEvidenceRequestBatchResponse,
        as_of_unix_seconds: float,
    ) -> VerifiedEvidenceRequestBatch: ...

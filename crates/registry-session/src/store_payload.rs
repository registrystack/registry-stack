// SPDX-License-Identifier: Apache-2.0

//! What the sealed part of a stored row holds, and how it is encoded.
//!
//! A row of `pending_sign_ins` seals everything a callback needs to finish a
//! sign-in on any replica: the kind, the return path, the audience of each
//! hop in order, the index of the hop in flight, `state`, `nonce`, the
//! verifier, the person once the first hop named them, and what each finished
//! hop obtained. A row of `sessions` seals the kind, the issuer, the subject,
//! the external flag, the claims, each audience's tokens and times, the
//! chosen register and party, the absolute deadline, and the digest and
//! expiry of each earlier review bearer still valid.
//!
//! The encoding is length-prefixed binary. It carries no layout version of
//! its own: the seal binds the layout. Times are absolute, to the
//! nanosecond. The encoded bytes live in a buffer that is wiped when dropped,
//! and every token, `state`, `nonce` and verifier decodes into a value that
//! is wiped when dropped. No error carries a value. `Debug` output shows only
//! the kind, an audience and the hop index: never a token, `state`, `nonce`,
//! verifier, issuer, subject, claim, return path, register, party or bearer
//! digest.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// The most earlier review bearers a session keeps.
pub(crate) const EARLIER_REVIEW_BEARERS: usize = 4;

/// Why a payload was not encoded or decoded. Carries nothing else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PayloadError {
    /// A field is too long for its length prefix, or the claims did not
    /// serialize.
    DoesNotEncode,
    /// The bytes are truncated, malformed, or followed by more bytes.
    DoesNotDecode,
}

/// What one audience's sign-in obtained: in a session, or for a finished hop
/// of a sign-in in progress.
pub(crate) struct GrantPayload {
    pub(crate) audience: String,
    pub(crate) access_token: Zeroizing<String>,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) issued_at: OffsetDateTime,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for GrantPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrantPayload")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// Who the first hop of a sign-in named.
pub(crate) struct PersonPayload {
    pub(crate) subject: String,
    pub(crate) claims: Map<String, Value>,
}

impl std::fmt::Debug for PersonPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersonPayload")
            .finish_non_exhaustive()
    }
}

/// The sealed part of a `pending_sign_ins` row.
pub(crate) struct PendingSignInPayload {
    pub(crate) kind: String,
    pub(crate) return_to: String,
    /// The audience of each hop, in the order the hops run.
    pub(crate) audiences: Vec<String>,
    /// The index of the hop in flight.
    pub(crate) hop: usize,
    pub(crate) state: Zeroizing<String>,
    pub(crate) nonce: Zeroizing<String>,
    pub(crate) verifier: Zeroizing<String>,
    pub(crate) person: Option<PersonPayload>,
    /// What the finished hops obtained, in the order they finished.
    pub(crate) grants: Vec<GrantPayload>,
}

impl std::fmt::Debug for PendingSignInPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingSignInPayload")
            .field("kind", &self.kind)
            .field("hop", &self.hop)
            .finish_non_exhaustive()
    }
}

/// The party a person chose to act for.
pub(crate) struct ActingForPayload {
    pub(crate) register: String,
    pub(crate) party: String,
}

impl std::fmt::Debug for ActingForPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActingForPayload")
            .finish_non_exhaustive()
    }
}

/// A review bearer the session held before its current one: the SHA-256 of
/// the token and the token's expiry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct EarlierBearer {
    pub(crate) digest: [u8; 32],
    pub(crate) expires_at: OffsetDateTime,
}

impl std::fmt::Debug for EarlierBearer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EarlierBearer")
            .finish_non_exhaustive()
    }
}

/// The sealed part of a `sessions` row.
pub(crate) struct SessionPayload {
    pub(crate) kind: String,
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) external: bool,
    pub(crate) claims: Map<String, Value>,
    /// Each audience's grant, in the session's order.
    pub(crate) grants: Vec<GrantPayload>,
    pub(crate) acting_for: Option<ActingForPayload>,
    /// The absolute end of the session, written once at admission.
    pub(crate) deadline: OffsetDateTime,
    /// The review bearers the session held before its current one and that
    /// are still valid, oldest first, at most `EARLIER_REVIEW_BEARERS`.
    pub(crate) earlier_review_bearers: Vec<EarlierBearer>,
}

impl std::fmt::Debug for SessionPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionPayload")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl PendingSignInPayload {
    /// The bytes to seal, in a buffer wiped when dropped.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PayloadError> {
        let mut writer = Writer::new();
        writer.text(&self.kind)?;
        writer.text(&self.return_to)?;
        writer.length(self.audiences.len())?;
        for audience in &self.audiences {
            writer.text(audience)?;
        }
        writer.length(self.hop)?;
        writer.text(&self.state)?;
        writer.text(&self.nonce)?;
        writer.text(&self.verifier)?;
        writer.flag(self.person.is_some());
        if let Some(person) = &self.person {
            writer.text(&person.subject)?;
            writer.claims(&person.claims)?;
        }
        writer.grants(&self.grants)?;
        Ok(writer.finish())
    }

    /// The payload `bytes` encode, all of them and nothing more.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let mut reader = Reader { rest: bytes };
        let kind = reader.text()?;
        let return_to = reader.text()?;
        let mut audiences = Vec::new();
        for _ in 0..reader.length()? {
            audiences.push(reader.text()?);
        }
        let hop = reader.length()?;
        let state = reader.secret()?;
        let nonce = reader.secret()?;
        let verifier = reader.secret()?;
        let person = if reader.flag()? {
            Some(PersonPayload {
                subject: reader.text()?,
                claims: reader.claims()?,
            })
        } else {
            None
        };
        let grants = reader.grants()?;
        reader.finish()?;
        Ok(Self {
            kind,
            return_to,
            audiences,
            hop,
            state,
            nonce,
            verifier,
            person,
            grants,
        })
    }
}

impl SessionPayload {
    /// The bytes to seal, in a buffer wiped when dropped.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PayloadError> {
        let mut writer = Writer::new();
        writer.text(&self.kind)?;
        writer.text(&self.issuer)?;
        writer.text(&self.subject)?;
        writer.flag(self.external);
        writer.claims(&self.claims)?;
        writer.grants(&self.grants)?;
        writer.flag(self.acting_for.is_some());
        if let Some(acting_for) = &self.acting_for {
            writer.text(&acting_for.register)?;
            writer.text(&acting_for.party)?;
        }
        writer.time(self.deadline);
        if self.earlier_review_bearers.len() > EARLIER_REVIEW_BEARERS {
            return Err(PayloadError::DoesNotEncode);
        }
        writer.length(self.earlier_review_bearers.len())?;
        for bearer in &self.earlier_review_bearers {
            writer.bytes(&bearer.digest);
            writer.time(bearer.expires_at);
        }
        Ok(writer.finish())
    }

    /// The payload `bytes` encode, all of them and nothing more.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let mut reader = Reader { rest: bytes };
        let kind = reader.text()?;
        let issuer = reader.text()?;
        let subject = reader.text()?;
        let external = reader.flag()?;
        let claims = reader.claims()?;
        let grants = reader.grants()?;
        let acting_for = if reader.flag()? {
            Some(ActingForPayload {
                register: reader.text()?,
                party: reader.text()?,
            })
        } else {
            None
        };
        let deadline = reader.time()?;
        let count = reader.length()?;
        if count > EARLIER_REVIEW_BEARERS {
            return Err(PayloadError::DoesNotDecode);
        }
        let mut earlier_review_bearers = Vec::with_capacity(count);
        for _ in 0..count {
            earlier_review_bearers.push(EarlierBearer {
                digest: reader.array()?,
                expires_at: reader.time()?,
            });
        }
        reader.finish()?;
        Ok(Self {
            kind,
            issuer,
            subject,
            external,
            claims,
            grants,
            acting_for,
            deadline,
            earlier_review_bearers,
        })
    }

    /// Whether the session holds the review bearer whose SHA-256 is `digest`
    /// at `now`: as the token of its grant for `review_audience`, before that
    /// grant's expiry, or as an earlier review bearer before its expiry.
    pub(crate) fn holds_review_bearer(
        &self,
        digest: &[u8; 32],
        review_audience: &str,
        now: OffsetDateTime,
    ) -> bool {
        let current = self.grants.iter().any(|grant| {
            grant.audience == review_audience
                && grant.expires_at > now
                && Sha256::digest(grant.access_token.as_bytes()).as_slice() == digest
        });
        current
            || self
                .earlier_review_bearers
                .iter()
                .any(|bearer| bearer.digest == *digest && bearer.expires_at > now)
    }

    /// Before the grant for `review_audience` takes `next_token`, keeps its
    /// current token as an earlier review bearer when the two differ and the
    /// current one is still valid at `now`.
    pub(crate) fn keep_replaced_review_bearer(
        &mut self,
        review_audience: &str,
        next_token: &str,
        now: OffsetDateTime,
    ) {
        let Some(grant) = self
            .grants
            .iter()
            .find(|grant| grant.audience == review_audience)
        else {
            return;
        };
        if grant.access_token.as_str() == next_token || grant.expires_at <= now {
            return;
        }
        let replaced = EarlierBearer {
            digest: Sha256::digest(grant.access_token.as_bytes()).into(),
            expires_at: grant.expires_at,
        };
        self.earlier_review_bearers.push(replaced);
    }

    /// Drops the earlier review bearers expired at `now`, then the oldest
    /// past `EARLIER_REVIEW_BEARERS`.
    pub(crate) fn prune_earlier_review_bearers(&mut self, now: OffsetDateTime) {
        self.earlier_review_bearers
            .retain(|bearer| bearer.expires_at > now);
        let excess = self
            .earlier_review_bearers
            .len()
            .saturating_sub(EARLIER_REVIEW_BEARERS);
        self.earlier_review_bearers.drain(..excess);
    }
}

/// Appends fields to a buffer that is wiped when dropped. When the buffer
/// must grow, the bytes move to a larger wiped buffer and the old one is
/// wiped, so no copy of a token is left in freed memory.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(1024)))
    }

    fn bytes(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(needed.max(2 * self.0.capacity())));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(bytes);
    }

    /// A length or count, as four bytes, big-endian.
    fn length(&mut self, length: usize) -> Result<(), PayloadError> {
        let length = u32::try_from(length).map_err(|_| PayloadError::DoesNotEncode)?;
        self.bytes(&length.to_be_bytes());
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), PayloadError> {
        self.length(text.len())?;
        self.bytes(text.as_bytes());
        Ok(())
    }

    fn flag(&mut self, flag: bool) {
        self.bytes(&[u8::from(flag)]);
    }

    /// Nanoseconds since the Unix epoch, as sixteen bytes, big-endian.
    fn time(&mut self, time: OffsetDateTime) {
        self.bytes(&time.unix_timestamp_nanos().to_be_bytes());
    }

    /// The claims as one JSON object, length-prefixed. The JSON is written
    /// straight into this buffer and its length filled in after.
    fn claims(&mut self, claims: &Map<String, Value>) -> Result<(), PayloadError> {
        let at = self.0.len();
        self.bytes(&[0; 4]);
        serde_json::to_writer(&mut *self, claims).map_err(|_| PayloadError::DoesNotEncode)?;
        let length =
            u32::try_from(self.0.len() - at - 4).map_err(|_| PayloadError::DoesNotEncode)?;
        self.0[at..at + 4].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    fn grants(&mut self, grants: &[GrantPayload]) -> Result<(), PayloadError> {
        self.length(grants.len())?;
        for grant in grants {
            self.text(&grant.audience)?;
            self.text(&grant.access_token)?;
            self.time(grant.expires_at);
            self.time(grant.issued_at);
            self.flag(grant.refresh_token.is_some());
            if let Some(refresh_token) = &grant.refresh_token {
                self.text(refresh_token)?;
            }
        }
        Ok(())
    }

    fn finish(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl std::io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.bytes(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Takes fields from the front of the bytes. Every failure is
/// `DoesNotDecode`.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], PayloadError> {
        if count > self.rest.len() {
            return Err(PayloadError::DoesNotDecode);
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PayloadError> {
        self.take(N)?
            .try_into()
            .map_err(|_| PayloadError::DoesNotDecode)
    }

    fn length(&mut self) -> Result<usize, PayloadError> {
        usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| PayloadError::DoesNotDecode)
    }

    fn utf8(&mut self) -> Result<&'a str, PayloadError> {
        let length = self.length()?;
        std::str::from_utf8(self.take(length)?).map_err(|_| PayloadError::DoesNotDecode)
    }

    fn text(&mut self) -> Result<String, PayloadError> {
        self.utf8().map(str::to_owned)
    }

    /// A secret, copied once into a value that is wiped when dropped.
    fn secret(&mut self) -> Result<Zeroizing<String>, PayloadError> {
        self.utf8().map(|text| Zeroizing::new(text.to_owned()))
    }

    fn flag(&mut self) -> Result<bool, PayloadError> {
        match self.array::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(PayloadError::DoesNotDecode),
        }
    }

    fn time(&mut self) -> Result<OffsetDateTime, PayloadError> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from_be_bytes(self.array()?))
            .map_err(|_| PayloadError::DoesNotDecode)
    }

    fn claims(&mut self) -> Result<Map<String, Value>, PayloadError> {
        let length = self.length()?;
        serde_json::from_slice(self.take(length)?).map_err(|_| PayloadError::DoesNotDecode)
    }

    fn grants(&mut self) -> Result<Vec<GrantPayload>, PayloadError> {
        let mut grants = Vec::new();
        for _ in 0..self.length()? {
            grants.push(GrantPayload {
                audience: self.text()?,
                access_token: self.secret()?,
                expires_at: self.time()?,
                issued_at: self.time()?,
                refresh_token: if self.flag()? {
                    Some(self.secret()?)
                } else {
                    None
                },
            });
        }
        Ok(grants)
    }

    fn finish(self) -> Result<(), PayloadError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(PayloadError::DoesNotDecode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_seal::{open, seal, SealingKey, SealingKeys, Table};
    use serde_json::json;

    fn at(nanos: i128) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp_nanos(nanos).expect("in range")
    }

    fn secret(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    fn claims(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => panic!("claims are an object"),
        }
    }

    fn synthetic_claims() -> Map<String, Value> {
        claims(json!({
            "name": "Synthetic Person \u{e9}\u{4e2d}",
            "age": 41,
            "big": u64::MAX,
            "negative": i64::MIN,
            "ratio": 0.1_f64 + 0.2_f64,
            "tiny": 5e-324_f64,
            "verified": true,
            "nickname": null,
            "roles": ["zeta", "alpha", "mu"],
            "address": {"region": "north", "lines": ["1 Synthetic Way", ""]}
        }))
    }

    fn grant(audience: &str, nanos: i128, refresh: Option<&str>) -> GrantPayload {
        GrantPayload {
            audience: audience.to_owned(),
            access_token: secret(&format!("synthetic-access-{audience}")),
            expires_at: at(nanos + 3_600_000_000_007),
            issued_at: at(nanos),
            refresh_token: refresh.map(secret),
        }
    }

    fn assert_same_grants(decoded: &[GrantPayload], expected: &[GrantPayload]) {
        assert_eq!(decoded.len(), expected.len());
        for (index, (decoded, expected)) in decoded.iter().zip(expected).enumerate() {
            assert_eq!(decoded.audience, expected.audience, "grant {index}");
            assert_eq!(
                decoded.access_token.as_str(),
                expected.access_token.as_str(),
                "grant {index}"
            );
            assert_eq!(decoded.expires_at, expected.expires_at, "grant {index}");
            assert_eq!(decoded.issued_at, expected.issued_at, "grant {index}");
            assert_eq!(
                decoded.refresh_token.as_deref().map(String::as_str),
                expected.refresh_token.as_deref().map(String::as_str),
                "grant {index}"
            );
        }
    }

    fn pending_without_person() -> PendingSignInPayload {
        PendingSignInPayload {
            kind: "citizen".to_owned(),
            return_to: "/synthetic/return?tab=1".to_owned(),
            audiences: vec!["person".to_owned()],
            hop: 0,
            state: secret("synthetic-state-0"),
            nonce: secret("synthetic-nonce-0"),
            verifier: secret("synthetic-verifier-0"),
            person: None,
            grants: Vec::new(),
        }
    }

    fn pending_mid_way() -> PendingSignInPayload {
        PendingSignInPayload {
            kind: "officer".to_owned(),
            return_to: "/desk/".to_owned(),
            audiences: vec![
                "zulu-registry".to_owned(),
                "alpha-casework".to_owned(),
                "mike-scheduling".to_owned(),
            ],
            hop: 2,
            state: secret("synthetic-state-2"),
            nonce: secret("synthetic-nonce-2"),
            verifier: secret("synthetic-verifier-2"),
            person: Some(PersonPayload {
                subject: "synthetic-subject-42".to_owned(),
                claims: synthetic_claims(),
            }),
            grants: vec![
                grant(
                    "zulu-registry",
                    1_765_000_000_123_456_789,
                    Some("synthetic-refresh-z"),
                ),
                grant("alpha-casework", 1_765_000_001_000_000_001, None),
            ],
        }
    }

    fn session(acting_for: Option<ActingForPayload>, external: bool) -> SessionPayload {
        SessionPayload {
            kind: "officer".to_owned(),
            issuer: "https://issuer.example.test/realm".to_owned(),
            subject: "synthetic-subject-42".to_owned(),
            external,
            claims: synthetic_claims(),
            grants: vec![
                grant(
                    "zulu-registry",
                    1_765_000_000_123_456_789,
                    Some("synthetic-refresh-z"),
                ),
                grant("alpha-casework", -1_000_000_001, None),
                grant(
                    "mike-scheduling",
                    1_765_000_002_999_999_999,
                    Some("synthetic-refresh-m"),
                ),
            ],
            acting_for,
            deadline: at(1_765_043_200_000_000_123),
            earlier_review_bearers: vec![
                earlier(0x41, 1_765_000_500_000_000_001),
                earlier(0x42, 1_765_000_900_999_999_999),
            ],
        }
    }

    fn earlier(byte: u8, nanos: i128) -> EarlierBearer {
        EarlierBearer {
            digest: [byte; 32],
            expires_at: at(nanos),
        }
    }

    fn chosen() -> ActingForPayload {
        ActingForPayload {
            register: "urn:register:synthetic-alpha".to_owned(),
            party: "11111111-1111-4111-8111-111111111111".to_owned(),
        }
    }

    fn round_trip_pending(payload: &PendingSignInPayload) -> PendingSignInPayload {
        let bytes = payload.encode().expect("encodes");
        PendingSignInPayload::decode(&bytes).expect("decodes")
    }

    fn round_trip_session(payload: &SessionPayload) -> SessionPayload {
        let bytes = payload.encode().expect("encodes");
        SessionPayload::decode(&bytes).expect("decodes")
    }

    fn assert_same_pending(decoded: &PendingSignInPayload, expected: &PendingSignInPayload) {
        assert_eq!(decoded.kind, expected.kind);
        assert_eq!(decoded.return_to, expected.return_to);
        assert_eq!(decoded.audiences, expected.audiences);
        assert_eq!(decoded.hop, expected.hop);
        assert_eq!(decoded.state.as_str(), expected.state.as_str());
        assert_eq!(decoded.nonce.as_str(), expected.nonce.as_str());
        assert_eq!(decoded.verifier.as_str(), expected.verifier.as_str());
        match (&decoded.person, &expected.person) {
            (None, None) => {}
            (Some(decoded), Some(expected)) => {
                assert_eq!(decoded.subject, expected.subject);
                assert_eq!(decoded.claims, expected.claims);
                assert!(decoded.claims.keys().eq(expected.claims.keys()));
            }
            _ => panic!("the person differs"),
        }
        assert_same_grants(&decoded.grants, &expected.grants);
    }

    fn assert_same_session(decoded: &SessionPayload, expected: &SessionPayload) {
        assert_eq!(decoded.kind, expected.kind);
        assert_eq!(decoded.issuer, expected.issuer);
        assert_eq!(decoded.subject, expected.subject);
        assert_eq!(decoded.external, expected.external);
        assert_eq!(decoded.claims, expected.claims);
        assert!(decoded.claims.keys().eq(expected.claims.keys()));
        assert_same_grants(&decoded.grants, &expected.grants);
        match (&decoded.acting_for, &expected.acting_for) {
            (None, None) => {}
            (Some(decoded), Some(expected)) => {
                assert_eq!(decoded.register, expected.register);
                assert_eq!(decoded.party, expected.party);
            }
            _ => panic!("the chosen party differs"),
        }
        assert_eq!(decoded.deadline, expected.deadline);
        assert_eq!(
            decoded.earlier_review_bearers,
            expected.earlier_review_bearers
        );
    }

    #[test]
    fn a_pending_sign_in_before_any_person_round_trips() {
        let payload = pending_without_person();
        assert_same_pending(&round_trip_pending(&payload), &payload);
    }

    #[test]
    fn a_pending_sign_in_mid_way_keeps_its_finished_hops_order_index_and_person() {
        let payload = pending_mid_way();
        let decoded = round_trip_pending(&payload);
        assert_same_pending(&decoded, &payload);
        assert_eq!(
            decoded.audiences,
            ["zulu-registry", "alpha-casework", "mike-scheduling"]
        );
        assert_eq!(decoded.hop, 2);
        assert_eq!(decoded.grants[0].audience, "zulu-registry");
        assert_eq!(decoded.grants[1].audience, "alpha-casework");
        assert!(decoded.grants[1].refresh_token.is_none());
    }

    #[test]
    fn a_session_without_a_chosen_party_round_trips() {
        let payload = session(None, false);
        let decoded = round_trip_session(&payload);
        assert_same_session(&decoded, &payload);
        assert!(decoded.acting_for.is_none());
        assert!(!decoded.external);
    }

    #[test]
    fn a_session_with_a_chosen_register_and_party_round_trips() {
        let payload = session(Some(chosen()), true);
        let decoded = round_trip_session(&payload);
        assert_same_session(&decoded, &payload);
        assert!(decoded.external);
        let acting_for = decoded.acting_for.expect("a chosen party");
        assert_eq!(acting_for.register, "urn:register:synthetic-alpha");
        assert_eq!(acting_for.party, "11111111-1111-4111-8111-111111111111");
    }

    /// Seal `plaintext` for one row of `table` under key version 1, rotate
    /// to version 2 with version 1 kept as the previous key, and open it.
    /// Then seal the opened bytes again, as a row rewrite does, and open them
    /// with version 2 alone. Returns both openings.
    fn sealed_across_rotation(
        table: Table,
        plaintext: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
        const ROW: [u8; 32] = [0x33; 32];
        let key = |version, byte| SealingKey::new(version, Zeroizing::new([byte; 32]));
        let before = SealingKeys::new(key(1, 0x5a), None).expect("one key");
        let rotated = SealingKeys::new(key(2, 0xa5), Some(key(1, 0x5a))).expect("two versions");
        let after = SealingKeys::new(key(2, 0xa5), None).expect("one key");

        let old = seal(&before, table, &ROW, plaintext).expect("seals");
        assert_eq!(old.key_version, 1);
        let opened = open(&rotated, table, &ROW, &old).expect("the previous key opens");
        let rewritten = seal(&rotated, table, &ROW, &opened).expect("seals");
        assert_eq!(rewritten.key_version, 2);
        let reopened = open(&after, table, &ROW, &rewritten).expect("the current key opens");
        (opened, reopened)
    }

    #[test]
    fn a_pending_sign_in_mid_way_is_recovered_whole_after_a_key_rotation() {
        let payload = pending_mid_way();
        let bytes = payload.encode().expect("encodes");
        let (opened, reopened) = sealed_across_rotation(Table::PendingSignIns, &bytes);
        for opened in [opened, reopened] {
            let decoded = PendingSignInPayload::decode(&opened).expect("decodes");
            assert_same_pending(&decoded, &payload);
            assert_eq!(decoded.hop, 2);
            assert!(decoded.person.is_some(), "the person is kept");
            assert_eq!(decoded.grants.len(), 2, "both acquired grants are kept");
        }
    }

    #[test]
    fn a_session_with_a_chosen_party_is_recovered_whole_after_a_key_rotation() {
        let payload = session(Some(chosen()), true);
        let bytes = payload.encode().expect("encodes");
        let (opened, reopened) = sealed_across_rotation(Table::Sessions, &bytes);
        for opened in [opened, reopened] {
            let decoded = SessionPayload::decode(&opened).expect("decodes");
            assert_same_session(&decoded, &payload);
            assert!(decoded.external);
            assert_eq!(decoded.grants.len(), 3, "every grant is kept");
            assert!(decoded.acting_for.is_some(), "the chosen party is kept");
        }
    }

    #[test]
    fn times_keep_their_nanoseconds_and_their_sign() {
        let times = [
            OffsetDateTime::UNIX_EPOCH,
            at(1),
            at(-1),
            at(1_765_000_000_123_456_789),
            OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT),
            OffsetDateTime::new_utc(
                time::Date::MAX,
                time::Time::from_hms_nano(23, 59, 59, 999_999_999).expect("time"),
            ),
        ];
        for when in times {
            let mut payload = session(None, false);
            payload.grants = vec![GrantPayload {
                audience: "person".to_owned(),
                access_token: secret("synthetic-access"),
                expires_at: when,
                issued_at: when,
                refresh_token: None,
            }];
            let decoded = round_trip_session(&payload);
            assert_eq!(decoded.grants[0].expires_at, when);
            assert_eq!(decoded.grants[0].issued_at, when);
            assert_eq!(
                decoded.grants[0].expires_at.unix_timestamp_nanos(),
                when.unix_timestamp_nanos()
            );
        }
    }

    #[test]
    fn empty_values_and_a_large_claim_round_trip() {
        let mut payload = session(None, false);
        payload.kind = String::new();
        payload.claims = claims(json!({"blob": "x".repeat(70_000), "": ""}));
        payload.grants = Vec::new();
        let decoded = round_trip_session(&payload);
        assert_same_session(&decoded, &payload);

        let mut pending = pending_without_person();
        pending.audiences = Vec::new();
        pending.return_to = String::new();
        pending.person = Some(PersonPayload {
            subject: String::new(),
            claims: Map::new(),
        });
        assert_same_pending(&round_trip_pending(&pending), &pending);
    }

    #[test]
    fn every_truncation_is_refused() {
        let pending = pending_mid_way().encode().expect("encodes");
        for length in 0..pending.len() {
            assert_eq!(
                PendingSignInPayload::decode(&pending[..length]).err(),
                Some(PayloadError::DoesNotDecode),
                "pending cut at {length}"
            );
        }
        let stored = session(Some(chosen()), true).encode().expect("encodes");
        for length in 0..stored.len() {
            assert_eq!(
                SessionPayload::decode(&stored[..length]).err(),
                Some(PayloadError::DoesNotDecode),
                "session cut at {length}"
            );
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut pending = pending_without_person().encode().expect("encodes").to_vec();
        pending.push(0);
        assert_eq!(
            PendingSignInPayload::decode(&pending).err(),
            Some(PayloadError::DoesNotDecode)
        );
        let mut stored = session(None, false).encode().expect("encodes").to_vec();
        stored.push(0);
        assert_eq!(
            SessionPayload::decode(&stored).err(),
            Some(PayloadError::DoesNotDecode)
        );
    }

    /// Encode `payload`, then put `replace` in place of the first occurrence
    /// of `find`.
    fn tampered_session(payload: &SessionPayload, find: &[u8], replace: &[u8]) -> Vec<u8> {
        let bytes = payload.encode().expect("encodes").to_vec();
        let at = bytes
            .windows(find.len())
            .position(|window| window == find)
            .expect("marker present");
        let mut tampered = bytes[..at].to_vec();
        tampered.extend_from_slice(replace);
        tampered.extend_from_slice(&bytes[at + find.len()..]);
        tampered
    }

    fn length_prefixed(value: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(value.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn malformed_fields_are_refused() {
        let payload = session(Some(chosen()), true);
        let refused = |bytes: &[u8], case: &str| {
            assert_eq!(
                SessionPayload::decode(bytes).err(),
                Some(PayloadError::DoesNotDecode),
                "{case}"
            );
        };

        // A string that is not UTF-8, in a plain field and in a secret one.
        let kind = length_prefixed(b"officer");
        refused(
            &tampered_session(&payload, &kind, &length_prefixed(&[0x6f, 0xff, 0xfe])),
            "a kind that is not UTF-8",
        );
        let access = length_prefixed(b"synthetic-access-zulu-registry");
        refused(
            &tampered_session(&payload, &access, &length_prefixed(&[0xc3, 0x28])),
            "an access token that is not UTF-8",
        );

        // A length larger than what follows.
        let mut long = u32::MAX.to_be_bytes().to_vec();
        long.extend_from_slice(b"officer");
        refused(
            &tampered_session(&payload, &kind, &long),
            "a length past the end",
        );

        // Claims that are not a JSON object.
        let encoded_claims = serde_json::to_vec(&payload.claims).expect("claims");
        let claims_field = length_prefixed(&encoded_claims);
        for not_an_object in [&b"[1]"[..], b"\"text\"", b"{\"a\":", b"{} {}", b""] {
            refused(
                &tampered_session(&payload, &claims_field, &length_prefixed(not_an_object)),
                "claims that are not one object",
            );
        }

        // A flag that is neither 0 nor 1: the external flag sits just before
        // the claims.
        let mut flag_then_claims = vec![1];
        flag_then_claims.extend_from_slice(&claims_field);
        let mut bad_flag = vec![2];
        bad_flag.extend_from_slice(&claims_field);
        refused(
            &tampered_session(&payload, &flag_then_claims, &bad_flag),
            "an external flag of 2",
        );

        // A time out of range.
        let issued = payload.grants[0]
            .issued_at
            .unix_timestamp_nanos()
            .to_be_bytes();
        refused(
            &tampered_session(&payload, &issued, &i128::MAX.to_be_bytes()),
            "a time out of range",
        );

        // A presence tag that is neither 0 nor 1: the person's tag follows
        // the verifier.
        let pending = pending_mid_way().encode().expect("encodes").to_vec();
        let person_tag = {
            let mut tag = length_prefixed(b"synthetic-verifier-2");
            tag.push(1);
            tag
        };
        let at = pending
            .windows(person_tag.len())
            .position(|window| window == person_tag.as_slice())
            .expect("person tag present");
        let mut bad_person = pending.clone();
        bad_person[at + person_tag.len() - 1] = 7;
        assert_eq!(
            PendingSignInPayload::decode(&bad_person).err(),
            Some(PayloadError::DoesNotDecode),
            "a person tag of 7"
        );
    }

    #[test]
    fn encode_returns_its_bytes_in_a_zeroizing_buffer() {
        fn is_zeroizing(_: &Zeroizing<Vec<u8>>) {}
        is_zeroizing(&pending_mid_way().encode().expect("encodes"));
        is_zeroizing(&session(Some(chosen()), true).encode().expect("encodes"));
    }

    #[test]
    fn debug_output_names_no_secret_or_personal_value() {
        let canaries = [
            "synthetic-access",
            "synthetic-refresh",
            "synthetic-state",
            "synthetic-nonce",
            "synthetic-verifier",
            "synthetic-subject",
            "Synthetic Person",
            "/desk/",
            "issuer.example.test",
            "urn:register",
            "11111111-1111",
            "65, 65",
        ];
        let shown = [
            format!("{:?}", pending_mid_way()),
            format!("{:?}", session(Some(chosen()), true)),
            format!("{:?}", pending_mid_way().grants),
            format!("{:?}", pending_mid_way().person),
            format!("{:?}", chosen()),
            format!("{:?}", earlier(0x41, 0)),
        ];
        for text in &shown {
            for canary in canaries {
                assert!(!text.contains(canary), "{canary} in {text}");
            }
        }
        assert!(
            shown[0].contains("officer") && shown[0].contains("hop: 2"),
            "{}",
            shown[0]
        );
    }

    #[test]
    fn a_session_keeps_its_deadline_and_every_earlier_review_bearer() {
        let mut payload = session(None, false);
        payload.earlier_review_bearers = (0..EARLIER_REVIEW_BEARERS)
            .map(|index| {
                let index = u8::try_from(index).expect("small");
                earlier(0x50 + index, 1_765_000_000_000_000_000 + i128::from(index))
            })
            .collect();
        let decoded = round_trip_session(&payload);
        assert_same_session(&decoded, &payload);
        assert_eq!(decoded.deadline, at(1_765_043_200_000_000_123));
        assert_eq!(decoded.earlier_review_bearers.len(), EARLIER_REVIEW_BEARERS);

        payload.earlier_review_bearers.clear();
        assert_same_session(&round_trip_session(&payload), &payload);
    }

    #[test]
    fn more_earlier_review_bearers_than_the_bound_are_refused() {
        let mut payload = session(None, false);
        payload.earlier_review_bearers = (0..=EARLIER_REVIEW_BEARERS)
            .map(|_| earlier(0x60, 1_765_000_000_000_000_000))
            .collect();
        assert_eq!(payload.encode().err(), Some(PayloadError::DoesNotEncode));

        // A count one past the bound, followed by that many entries.
        payload
            .earlier_review_bearers
            .truncate(EARLIER_REVIEW_BEARERS);
        let mut bytes = payload.encode().expect("encodes").to_vec();
        let entry = 32 + 16;
        let count_at = bytes.len() - EARLIER_REVIEW_BEARERS * entry - 4;
        let over = u32::try_from(EARLIER_REVIEW_BEARERS + 1).expect("small");
        bytes[count_at..count_at + 4].copy_from_slice(&over.to_be_bytes());
        let last = bytes[bytes.len() - entry..].to_vec();
        bytes.extend_from_slice(&last);
        assert_eq!(
            SessionPayload::decode(&bytes).err(),
            Some(PayloadError::DoesNotDecode)
        );
    }

    fn review_session(token: &str, expires_at: OffsetDateTime) -> SessionPayload {
        let mut payload = session(None, false);
        payload.grants.push(GrantPayload {
            audience: "review".to_owned(),
            access_token: secret(token),
            expires_at,
            issued_at: at(0),
            refresh_token: None,
        });
        payload
    }

    fn sha256(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }

    #[test]
    fn a_session_holds_its_review_bearer_and_its_earlier_ones_until_they_expire() {
        let now = at(1_765_000_000_000_000_000);
        let second = time::Duration::SECOND;
        let mut payload = review_session("current-review", now + second);
        payload.earlier_review_bearers = vec![
            EarlierBearer {
                digest: sha256("earlier-live"),
                expires_at: now + second,
            },
            EarlierBearer {
                digest: sha256("earlier-expired"),
                expires_at: now,
            },
        ];
        for (token, audience, when, held) in [
            ("current-review", "review", now, true),
            ("current-review", "review", now + second, false),
            ("current-review", "zulu-registry", now, false),
            ("synthetic-access-zulu-registry", "review", now, false),
            ("earlier-live", "review", now, true),
            ("earlier-live", "review", now + second, false),
            ("earlier-live", "elsewhere", now, true),
            ("earlier-expired", "review", now, false),
            ("never-held", "review", now, false),
        ] {
            assert_eq!(
                payload.holds_review_bearer(&sha256(token), audience, when),
                held,
                "{token} for {audience}"
            );
        }
    }

    #[test]
    fn a_replaced_review_bearer_is_kept_until_it_expires_and_the_list_stays_bounded() {
        let now = at(1_765_000_000_000_000_000);
        let second = time::Duration::SECOND;

        // The same token again adds nothing.
        let mut payload = review_session("current", now + second);
        payload.earlier_review_bearers.clear();
        payload.keep_replaced_review_bearer("review", "current", now);
        assert!(payload.earlier_review_bearers.is_empty());

        // An expired token is not kept, nor anything for an audience the
        // session has no grant for.
        let mut expired = review_session("current", now);
        expired.earlier_review_bearers.clear();
        expired.keep_replaced_review_bearer("review", "next", now);
        expired.keep_replaced_review_bearer("no-such-audience", "next", now);
        assert!(expired.earlier_review_bearers.is_empty());

        // A different live token is kept with its expiry.
        payload.keep_replaced_review_bearer("review", "next", now);
        assert_eq!(
            payload.earlier_review_bearers,
            [EarlierBearer {
                digest: sha256("current"),
                expires_at: now + second,
            }]
        );

        // Pruning drops the expired, then the oldest past the bound.
        payload.earlier_review_bearers = (0..=EARLIER_REVIEW_BEARERS + 1)
            .map(|index| EarlierBearer {
                digest: [u8::try_from(index).expect("small"); 32],
                expires_at: now + second * i32::try_from(index).expect("small"),
            })
            .collect();
        payload.prune_earlier_review_bearers(now);
        let kept: Vec<u8> = payload
            .earlier_review_bearers
            .iter()
            .map(|bearer| bearer.digest[0])
            .collect();
        assert_eq!(kept, [2, 3, 4, 5]);
    }

    #[test]
    fn errors_carry_no_value() {
        assert_eq!(
            format!("{:?}", PayloadError::DoesNotDecode),
            "DoesNotDecode"
        );
        assert_eq!(
            format!("{:?}", PayloadError::DoesNotEncode),
            "DoesNotEncode"
        );
    }
}

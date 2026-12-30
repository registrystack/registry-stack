// SPDX-License-Identifier: Apache-2.0

//! The source-neutral booking model: lifecycle states, the authoritative
//! supply ledger, the environment records admission runs against, and the
//! admission request with its idempotent request hash.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use registry_platform_calendar::{
    CalendarEvaluationError, CalendarException, CalendarExceptionKind,
};
use registry_platform_yaml::{
    escape_pointer_segment, local_id_collision_diagnostics, lookalike_local_id_pairs, ApiVersion,
    AuthoredId, Decoded, Diagnostic, EnvelopeRule, Expect, FormatSpec, Identified, Reader,
    RemovedKey, Report, RetiredApiVersion,
};

use crate::diagnostics::{BookingDiagnostic, FindingArea, PolicyCheckReason};
use crate::naming::{BOOKING_RECORDS_API_VERSION, BOOKING_RECORDS_KIND};
use crate::party::{ManagerSelection, PartyCounts, PartyReference};
use crate::policy::{
    valid_hh_mm, valid_interval_end, valid_iso_date, window_record_path, AuthoredWindow,
    BookingPolicy, Channel, PublishedWindow, MAXIMUM_COLLECTION_ENTRIES,
};
use crate::resolve::{location_open_intervals, ResolveError};
use crate::typed::{
    MAXIMUM_ADDITIONAL_ALLOCATIONS, MAXIMUM_BOOKING_DURATION_MINUTES, MAXIMUM_RESOURCE_UNITS,
    MAXIMUM_UNITS,
};
use crate::wire::ExternalReference;

/// Lifecycle of a temporary hold. An expired hold stops consuming capacity the
/// moment it expires, whether or not a cleanup worker has run since.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HoldState {
    Active,
    Consumed,
    Released,
    Expired,
}

/// Lifecycle of a confirmed booking.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BookingState {
    Confirmed,
    Cancelled,
}

/// What a ledger entry allocates supply for.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum LedgerKind {
    /// A confirmed booking.
    Booking,
    /// A temporary hold.
    Hold,
    /// A published window's own reservation of the physical `resources` it
    /// declares. Its allocations are shared by every booking in the window
    /// and consume once; it never consumes the window's units.
    Window,
}

/// One entry in the authoritative supply ledger.
///
/// `start` and `end` are the occupied interval including any setup and cleanup
/// buffers, so two claims that merely touch at their displayed times still
/// conflict when their buffers overlap.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LedgerClaim {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The offering whose duplicate-active policy owns this claim.
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub offering: String,
    /// The pool member resource (exact time) or the window (arrival) this
    /// claim occupies.
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub supply_id: String,
    pub kind: LedgerKind,
    /// The authenticated channel the claim was allocated in, when the supply
    /// carries channel subquotas.
    #[serde(
        default,
        deserialize_with = "optional_channel_name",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<Channel>"))]
    pub channel: Option<String>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// Recipient units consumed. Exact-time claims on one member consume one.
    #[serde(deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_UNITS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_UNITS>")
    )]
    pub units: u32,
    /// The duplicate-active key this claim holds, when the offering defines
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_key: Option<String>,
    /// Hold expiry. An expired hold stops consuming capacity at this instant
    /// even when the cleanup worker is delayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// A channel written by its closed name, kept as that name.
fn optional_channel_name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Channel>::deserialize(deserializer)
        .map(|channel| channel.map(|channel| channel.as_str().to_owned()))
}

/// The authoritative supply ledger at one observed instant, holding exactly
/// the claims that consume capacity now.
///
/// The store is expected to have filtered released, cancelled, and consumed
/// claims before building a snapshot; the evaluator still re-checks hold
/// expiry against `now` so a delayed cleanup worker can never keep an expired
/// hold alive.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerSnapshot {
    pub claims: Vec<LedgerClaim>,
}

impl LedgerSnapshot {
    /// The claims that consume capacity at `now`.
    pub fn consuming<'a>(
        &'a self,
        now: DateTime<Utc>,
    ) -> impl Iterator<Item = &'a LedgerClaim> + 'a {
        self.claims
            .iter()
            .filter(move |claim| claim.consumes_at(now))
    }

    /// Whether any consuming claim occupies `supply_id` in the half-open
    /// interval `[start, end)`, ignoring `exclude`.
    pub fn supply_occupied(
        &self,
        supply_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        exclude: Option<&str>,
        now: DateTime<Utc>,
    ) -> bool {
        self.consuming(now).any(|claim| {
            claim.supply_id == supply_id
                && Some(claim.id.as_str()) != exclude
                && claim.start < end
                && start < claim.end
        })
    }

    /// Recipient units consuming a window's supply at `now`, all channels or
    /// one channel only, ignoring `exclude`.
    pub fn window_units_allocated(
        &self,
        window_id: &str,
        channel: Option<&str>,
        exclude: Option<&str>,
        now: DateTime<Utc>,
    ) -> u32 {
        self.consuming(now)
            .filter(|claim| {
                matches!(claim.kind, LedgerKind::Booking | LedgerKind::Hold)
                    && claim.supply_id == window_id
                    && Some(claim.id.as_str()) != exclude
                    && channel.is_none_or(|wanted| claim.channel == Some(wanted.to_owned()))
            })
            .map(|claim| claim.units)
            // A snapshot past u32 units is already broken; saturating keeps
            // every later admission refused instead of wrapping toward zero
            // and re-admitting capacity no window holds.
            .fold(0, u32::saturating_add)
    }

    /// Whether a consuming claim already holds `duplicate_key` at `now`,
    /// ignoring `exclude`.
    ///
    /// The key admits one live claim per party for an offering, so a claim
    /// holds it only until the time it occupies has passed. A booking keeps
    /// consuming capacity for overlap forever, but a party whose appointment
    /// is behind them is free to book the offering again.
    pub fn duplicate_active(
        &self,
        offering: &str,
        duplicate_key: &str,
        exclude: Option<&str>,
        now: DateTime<Utc>,
    ) -> bool {
        self.consuming(now).any(|claim| {
            claim.offering == offering
                && claim.duplicate_key.as_deref() == Some(duplicate_key)
                && Some(claim.id.as_str()) != exclude
                && claim.end > now
        })
    }
}

impl LedgerClaim {
    /// A confirmed booking always consumes; a hold consumes only until it
    /// expires.
    pub fn consumes_at(&self, now: DateTime<Utc>) -> bool {
        match self.kind {
            LedgerKind::Booking | LedgerKind::Window => true,
            LedgerKind::Hold => self.expires_at.is_some_and(|expiry| expiry > now),
        }
    }
}

/// A location record: the layer of configuration an operator maintains at
/// runtime, not inside the authored policy.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocationRecord {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// A named IANA timezone such as `Asia/Bangkok`.
    pub timezone: String,
}

impl Identified for LocationRecord {
    fn id(&self) -> &str {
        &self.id
    }
}

/// One interchangeable member of a resource pool.
///
/// `available` carries no reason. Why a member is unavailable is private staff
/// information; the public answer to a caller is that capacity is exhausted.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PoolMember {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub resource_id: String,
    /// The capabilities this member carries. Omitted or `[]`, it carries
    /// none and serves only offerings that require none.
    #[serde(
        default,
        deserialize_with = "crate::typed::unique_local_ids",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueList<registry_platform_yaml::LocalId>",
            length(max = 256)
        )
    )]
    pub capabilities: Vec<String>,
    pub available: bool,
    /// Physical units this member contributes. Omitted legacy records carry
    /// one unit. Zero records complete current loss without erasing the
    /// resource identifier from retained allocations.
    #[serde(
        default = "one_resource_unit",
        deserialize_with = "crate::typed::bounded_u32::<_, 0, MAXIMUM_RESOURCE_UNITS>",
        skip_serializing_if = "is_one_resource_unit"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<0, MAXIMUM_RESOURCE_UNITS>")
    )]
    pub capacity_units: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<crate::ResourceAvailability>,
}

impl PoolMember {
    /// Static and dated supply must cover the complete occupied interval.
    #[must_use]
    pub fn available_during(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
        self.available
            && start < end
            && self
                .availability
                .as_ref()
                .is_none_or(|facts| facts.covers(start, end))
    }

    /// Whether this member carries every capability an offering requires.
    /// Availability counting and admission share this one predicate, so a
    /// free count never advertises a member admission would refuse.
    #[must_use]
    pub fn serves(&self, requires_capabilities: &[String]) -> bool {
        requires_capabilities
            .iter()
            .all(|wanted| self.capabilities.iter().any(|held| held == wanted))
    }
}

impl Identified for PoolMember {
    const KEY_MEMBER: &'static str = "resourceId";

    fn id(&self) -> &str {
        &self.resource_id
    }
}

/// A pool of interchangeable resources backing exact-time offerings. A pool is
/// its concrete members, never an independent counter.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourcePool {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(length(max = 256)))]
    pub members: Vec<PoolMember>,
}

impl Identified for ResourcePool {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The authoring shape of a resource pool. The record in service responses
/// and runtime state carries its members as a list.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthoredResourcePool {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    id: String,
    #[serde(
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<PoolMember, 0, 256>"
        )
    )]
    members: Vec<PoolMember>,
}

impl Identified for AuthoredResourcePool {
    fn id(&self) -> &str {
        &self.id
    }
}

impl From<AuthoredResourcePool> for ResourcePool {
    fn from(pool: AuthoredResourcePool) -> Self {
        Self {
            id: pool.id,
            members: pool.members,
        }
    }
}

impl From<ResourcePool> for AuthoredResourcePool {
    fn from(pool: ResourcePool) -> Self {
        Self {
            id: pool.id,
            members: pool.members,
        }
    }
}

/// An owned dated exception over local wall-clock time, the record form of
/// `registry_platform_calendar::CalendarException`. An exception is scoped to
/// one location: a closure at one counter never closes another.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarExceptionRecord {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The location this exception applies to.
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub location: String,
    pub kind: ExceptionRecordKind,
    /// The local date, `YYYY-MM-DD`.
    pub date: String,
    /// The local start time, `HH:MM`.
    pub start_time: String,
    /// The local end time, `HH:MM`.
    pub end_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reopens: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
}

impl Identified for CalendarExceptionRecord {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The layer an exception occupies, mirrored for records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExceptionRecordKind {
    Closure,
    Opening,
}

impl CalendarExceptionRecord {
    /// Borrow this record for calendar expansion.
    pub fn borrowed(&self) -> CalendarException<'_> {
        CalendarException {
            id: &self.id,
            kind: match self.kind {
                ExceptionRecordKind::Closure => CalendarExceptionKind::Closure,
                ExceptionRecordKind::Opening => CalendarExceptionKind::Opening,
            },
            date: &self.date,
            start_time: &self.start_time,
            end_time: &self.end_time,
            reopens: self.reopens.as_deref(),
            authority: self.authority.as_deref(),
        }
    }
}

/// The environment records an admission runs against: locations, pools,
/// published windows, and dated exceptions. In production these are runtime records; in an offline
/// replay they are fixture facts. The evaluator never reads or mutates them
/// directly; its caller resolves them into the context the evaluator takes.
/// A fixture may omit an empty collection; replay fails fast when a case
/// references a record the facts do not carry.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BookingFacts {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_id_list"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<LocationRecord>",
            length(max = 256)
        )
    )]
    pub locations: Vec<LocationRecord>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_id_list"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<ResourcePool>",
            length(max = 256)
        )
    )]
    pub pools: Vec<ResourcePool>,
    /// Published arrival-window supply owned by this deployment's operator
    /// records. The policy references these records by identifier.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_id_list"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<PublishedWindow>",
            length(max = 256)
        )
    )]
    pub windows: Vec<PublishedWindow>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_id_list"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<CalendarExceptionRecord>",
            length(max = 256)
        )
    )]
    pub exceptions: Vec<CalendarExceptionRecord>,
}

/// Fixture facts read through the same authoring shapes as `records.yaml`.
/// The evaluator and store receive the established array-backed facts.
#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(remote = "BookingFacts", rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(!remote))]
pub(crate) struct AuthoredBookingFacts {
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<LocationRecord, 0, 256>"
        )
    )]
    locations: Vec<LocationRecord>,
    #[serde(
        default,
        deserialize_with = "read_authored_supply::<_, AuthoredResourcePool, _>",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<AuthoredResourcePool, 0, 256>"
        )
    )]
    pools: Vec<ResourcePool>,
    #[serde(
        default,
        deserialize_with = "read_authored_windows",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<AuthoredWindow>",
            length(max = 256)
        )
    )]
    windows: Vec<PublishedWindow>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<CalendarExceptionRecord, 0, 256>"
        )
    )]
    exceptions: Vec<CalendarExceptionRecord>,
}

fn read_authored_supply<'de, D, A, R>(de: D) -> Result<Vec<R>, D::Error>
where
    D: Deserializer<'de>,
    A: Deserialize<'de> + Identified + Into<R>,
{
    registry_platform_yaml::id_keyed_by_local_id::<D, A>(de)
        .map(|items| items.into_iter().map(Into::into).collect())
}

fn write_authored_supply<S, A, R>(items: &[R], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    A: Serialize + Identified + From<R>,
    R: Clone,
{
    let authored: Vec<A> = items.iter().cloned().map(Into::into).collect();
    registry_platform_yaml::serialize_id_keyed(&authored, serializer)
}

fn read_authored_windows<'de, D>(de: D) -> Result<Vec<PublishedWindow>, D::Error>
where
    D: Deserializer<'de>,
{
    crate::typed::unique_id_list::<D, AuthoredWindow>(de)
        .map(|windows| windows.into_iter().map(Into::into).collect())
}

fn write_authored_windows<S>(windows: &[PublishedWindow], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let authored: Vec<AuthoredWindow> = windows.iter().cloned().map(Into::into).collect();
    authored.serialize(serializer)
}

impl BookingFacts {
    #[must_use]
    pub fn location(&self, id: &str) -> Option<&LocationRecord> {
        self.locations.iter().find(|location| location.id == id)
    }

    #[must_use]
    pub fn pool(&self, id: &str) -> Option<&ResourcePool> {
        self.pools.iter().find(|pool| pool.id == id)
    }

    #[must_use]
    pub fn window(&self, id: &str) -> Option<&PublishedWindow> {
        self.windows.iter().find(|window| window.id == id)
    }

    /// The checks the store cannot make, against `policy`: the tables it
    /// writes have primary keys and typed columns, so an inconsistent
    /// document would fail mid-swap with a database error naming none of the
    /// author's vocabulary. Every finding points into the records document,
    /// except an offering's reference to a window, which points into the
    /// project.
    #[must_use]
    pub fn check(&self, policy: &BookingPolicy) -> Vec<BookingDiagnostic> {
        let mut findings = Vec::new();
        let finding = |path: String, reason| BookingDiagnostic::records(path, reason);
        for (name, length) in [
            ("/locations", self.locations.len()),
            ("/pools", self.pools.len()),
            ("/exceptions", self.exceptions.len()),
        ] {
            if length > MAXIMUM_COLLECTION_ENTRIES {
                findings.push(finding(name.to_owned(), PolicyCheckReason::TooManyEntries));
            }
        }
        let locations: std::collections::BTreeSet<&str> = self
            .locations
            .iter()
            .map(|location| location.id.as_str())
            .collect();
        for location in &self.locations {
            if location
                .timezone
                .parse::<registry_platform_calendar::Zone>()
                .is_err()
            {
                findings.push(finding(
                    format!(
                        "/locations/{}/timezone",
                        escape_pointer_segment(&location.id)
                    ),
                    PolicyCheckReason::UnknownTimezone,
                ));
            }
        }
        let pools: std::collections::BTreeSet<&str> =
            self.pools.iter().map(|pool| pool.id.as_str()).collect();
        let mut resources = std::collections::BTreeSet::new();
        for pool in &self.pools {
            let pool_path = format!("/pools/{}", escape_pointer_segment(&pool.id));
            if pool.members.len() > MAXIMUM_COLLECTION_ENTRIES {
                findings.push(finding(
                    format!("{pool_path}/members"),
                    PolicyCheckReason::TooManyEntries,
                ));
            }
            for member in &pool.members {
                let member_path = format!(
                    "{pool_path}/members/{}",
                    escape_pointer_segment(&member.resource_id)
                );
                if let Some(availability) = &member.availability {
                    for (kind, intervals) in [
                        ("openings", availability.openings.as_deref().unwrap_or(&[])),
                        ("closures", availability.closures.as_slice()),
                    ] {
                        let pointer = format!("{member_path}/availability/{kind}");
                        if intervals.len() > MAXIMUM_COLLECTION_ENTRIES {
                            findings
                                .push(finding(pointer.clone(), PolicyCheckReason::TooManyEntries));
                        }
                        for (interval_index, interval) in intervals.iter().enumerate() {
                            if !interval.is_valid() {
                                findings.push(finding(
                                    format!("{pointer}/{interval_index}/end"),
                                    if interval.start >= interval.end {
                                        PolicyCheckReason::InvertedRange
                                    } else {
                                        PolicyCheckReason::PatternSpanTooLarge
                                    },
                                ));
                            }
                        }
                    }
                }
                if !resources.insert(member.resource_id.as_str()) {
                    findings.push(finding(member_path, PolicyCheckReason::ResourceInManyPools));
                }
            }
        }
        findings.extend(policy.check_window_records(&self.windows));
        for (index, window) in self.windows.iter().enumerate() {
            let path = window_record_path(index);
            if !locations.contains(window.location.as_str()) {
                findings.push(finding(
                    format!("{path}/location"),
                    PolicyCheckReason::UnknownLocation,
                ));
            }
            if pools.contains(window.id.as_str()) {
                findings.push(finding(
                    format!("{path}/id"),
                    PolicyCheckReason::SupplyIdentifierCollision,
                ));
            }
            if let Some(staffing) = &window.staffing {
                if !pools.contains(staffing.pool.as_str()) {
                    findings.push(finding(
                        format!("{path}/staffing/pool"),
                        PolicyCheckReason::UnknownPool,
                    ));
                }
            }
            findings.extend(self.check_window_resources(policy, &path, window));
        }
        for exception in &self.exceptions {
            let path = format!("/exceptions/{}", escape_pointer_segment(&exception.id));
            if !locations.contains(exception.location.as_str()) {
                findings.push(finding(
                    format!("{path}/location"),
                    PolicyCheckReason::UnknownLocation,
                ));
            }
            if !valid_iso_date(&exception.date) {
                findings.push(finding(
                    format!("{path}/date"),
                    PolicyCheckReason::MalformedValue,
                ));
            }
            for (member, time) in [
                ("startTime", &exception.start_time),
                ("endTime", &exception.end_time),
            ] {
                if !(if member == "endTime" {
                    valid_interval_end(time)
                } else {
                    valid_hh_mm(time)
                }) {
                    findings.push(finding(
                        format!("{path}/{member}"),
                        PolicyCheckReason::MalformedValue,
                    ));
                }
            }
            // Both times are zero-padded `HH:MM`, so their text orders as the
            // times do.
            if valid_hh_mm(&exception.start_time)
                && valid_interval_end(&exception.end_time)
                && exception.end_time <= exception.start_time
            {
                findings.push(finding(
                    format!("{path}/endTime"),
                    PolicyCheckReason::InvertedRange,
                ));
            }
        }
        // The calendar runs only over records every check above accepted, so
        // its refusal is about the schedule the records and the policy make
        // together, never a malformed value it would repeat.
        if findings.is_empty() {
            for location in &self.locations {
                let exceptions: Vec<_> = self
                    .exceptions
                    .iter()
                    .filter(|exception| exception.location == location.id)
                    .map(CalendarExceptionRecord::borrowed)
                    .collect();
                if let Err(error) =
                    location_open_intervals(policy, &location.id, &location.timezone, &exceptions)
                {
                    // A refusal that names one exception is placed at that
                    // exception; any other concerns the location's schedule.
                    let path = refused_exception(&error)
                        .and_then(|id| self.exceptions.iter().find(|exception| exception.id == id))
                        .map_or_else(
                            || format!("/locations/{}", escape_pointer_segment(&location.id)),
                            |exception| {
                                format!("/exceptions/{}", escape_pointer_segment(&exception.id))
                            },
                        );
                    findings.push(finding(path, PolicyCheckReason::CalendarRefused));
                }
            }
        }
        findings
    }

    /// Whether each resource one window's `resources` names is a member of
    /// the pool the requirement's exact-time offering sells. The policy
    /// checks the requirements themselves in `check_window_records`, which
    /// the database writes run too; only the records carry the pools.
    fn check_window_resources(
        &self,
        policy: &BookingPolicy,
        path: &str,
        window: &PublishedWindow,
    ) -> Vec<BookingDiagnostic> {
        let mut findings = Vec::new();
        for (requirement_index, requirement) in window.resources.iter().enumerate() {
            let (Some(resource), Some(exact)) = (
                &requirement.resource,
                policy.window_resource_supply(window, requirement),
            ) else {
                continue;
            };
            let known = self.pool(&exact.pool).is_some_and(|pool| {
                pool.members
                    .iter()
                    .any(|member| &member.resource_id == resource)
            });
            if !known {
                findings.push(BookingDiagnostic::records(
                    format!("{path}/resources/{requirement_index}/resource"),
                    PolicyCheckReason::UnknownResource,
                ));
            }
        }
        findings
    }
}

/// The identifier of the exception a calendar refusal names, if it names
/// one.
fn refused_exception(error: &ResolveError) -> Option<&str> {
    let ResolveError::Calendar(error) = error else {
        return None;
    };
    match error {
        CalendarEvaluationError::InvalidExceptionDate { id }
        | CalendarEvaluationError::DuplicateExceptionId { id }
        | CalendarEvaluationError::ClosureCarriesReopeningFields { id }
        | CalendarEvaluationError::UnknownReopenedClosure { id }
        | CalendarEvaluationError::ReopenAuthorityMissing { id }
        | CalendarEvaluationError::ReopenOutsideClosure { id }
        | CalendarEvaluationError::ReopenOverlapsUnrelatedClosure { id }
        | CalendarEvaluationError::ReopenOutsidePattern { id } => Some(id),
        _ => None,
    }
}

/// The operator records document a deployment applies with
/// `bookingctl records apply`: its locations, pools and their members,
/// published windows, and dated exceptions.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BookingRecords {
    #[cfg_attr(
        feature = "schema",
        schemars(extend("const" = "id.registrystack.org/formats/booking/records/v1alpha1"))
    )]
    pub api_version: String,
    #[cfg_attr(feature = "schema", schemars(extend("const" = "BookingRecords")))]
    pub kind: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<LocationRecord, 0, 256>"
        )
    )]
    pub locations: Vec<LocationRecord>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "read_authored_supply::<_, AuthoredResourcePool, _>",
        serialize_with = "write_authored_supply::<_, AuthoredResourcePool, _>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<AuthoredResourcePool, 0, 256>"
        )
    )]
    pub pools: Vec<ResourcePool>,
    /// Published windows reserve physical resources in the order written here.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "read_authored_windows",
        serialize_with = "write_authored_windows"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueIdList<AuthoredWindow>",
            length(max = 256)
        )
    )]
    pub windows: Vec<PublishedWindow>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<CalendarExceptionRecord, 0, 256>"
        )
    )]
    pub exceptions: Vec<CalendarExceptionRecord>,
}

/// The records document and the units policy members a window renamed.
pub const BOOKING_RECORDS_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: BOOKING_RECORDS_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(BOOKING_RECORDS_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/scheduling/records/v1alpha1",
            replacement: "Write apiVersion: id.registrystack.org/formats/booking/records/v1alpha1 and kind: BookingRecords.",
        }],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/windows/*/unitsPolicy/kind",
            replacement: "Write type: fixed, per-recipient, or banded-table.",
        },
        RemovedKey {
            pointer: "/windows/*/unitsPolicy/aboveHighestBand/policy",
            replacement: "Write type: refuse or units.",
        },
    ],
};

/// The name a records document read from bytes carries in its diagnostics.
pub const BOOKING_RECORDS_FILE: &str = "records.yaml";

impl BookingRecords {
    /// Decode one records document through the shared reader. Product
    /// adapters call [`Self::integrity_diagnostics`] beside their semantic
    /// checks so independently computable findings are reported together.
    pub fn decode(file: &str, bytes: &[u8]) -> Result<Decoded<Self>, Report> {
        let mut hook = registry_platform_config::AuthoredExpressions;
        Reader::new(file)
            .with_hook(&mut hook)
            .decode::<Self>(bytes, &Expect::one(&BOOKING_RECORDS_FORMAT))
    }

    /// Source-positioned integrity findings for the record ID namespaces.
    #[must_use]
    pub fn integrity_diagnostics(decoded: &Decoded<Self>) -> Vec<Diagnostic> {
        records_integrity_diagnostics(decoded)
    }

    /// Read one records document and check it against `policy`: every
    /// structural problem, or every finding of [`BookingFacts::check`],
    /// each at its position.
    pub fn read(file: &str, bytes: &[u8], policy: &BookingPolicy) -> Result<Decoded<Self>, Report> {
        let decoded = Self::decode(file, bytes)?;
        let integrity = Self::integrity_diagnostics(&decoded);
        let findings = decoded.value.facts().check(policy);
        let project_findings: Vec<_> = findings
            .iter()
            .filter(|finding| finding.area != FindingArea::Records)
            .collect();
        // An offering's reference to a window the records do not carry is a
        // finding against the project, which this document cannot place.
        let mut report = decoded.document.report_with(
            findings
                .iter()
                .filter(|finding| finding.area == FindingArea::Records)
                .map(|finding| finding.to_diagnostic(&decoded.document))
                .chain(integrity),
        );
        for finding in project_findings {
            report.push(finding.to_unplaced_diagnostic());
        }
        if report.has_errors() {
            Err(report)
        } else {
            Ok(decoded)
        }
    }

    /// The facts this document carries.
    #[must_use]
    pub fn facts(&self) -> BookingFacts {
        BookingFacts {
            locations: self.locations.clone(),
            pools: self.pools.clone(),
            windows: self.windows.clone(),
            exceptions: self.exceptions.clone(),
        }
    }

    /// The facts this document carries, consuming it.
    #[must_use]
    pub fn into_facts(self) -> BookingFacts {
        BookingFacts {
            locations: self.locations,
            pools: self.pools,
            windows: self.windows,
            exceptions: self.exceptions,
        }
    }
}

fn records_integrity_diagnostics(decoded: &Decoded<BookingRecords>) -> Vec<Diagnostic> {
    facts_integrity_diagnostics(
        &decoded.document,
        &decoded.value.facts(),
        "",
        "booking.records",
    )
}

struct FactId<'a> {
    id: &'a str,
    pointer: String,
    is_key: bool,
}

type FactsIdNamespace<'a> = (&'static str, Vec<FactId<'a>>);

fn facts_id_namespaces<'a>(
    facts: &'a BookingFacts,
    pointer_prefix: &str,
) -> Vec<FactsIdNamespace<'a>> {
    fn keyed_ids<'a, T: Identified>(base: &str, values: &'a [T]) -> Vec<FactId<'a>> {
        values
            .iter()
            .map(|value| FactId {
                id: value.id(),
                pointer: format!("{base}/{}", escape_pointer_segment(value.id())),
                is_key: true,
            })
            .collect()
    }

    let mut supplies = keyed_ids(&format!("{pointer_prefix}/pools"), &facts.pools);
    supplies.extend(
        facts
            .windows
            .iter()
            .enumerate()
            .map(|(index, window)| FactId {
                id: &window.id,
                pointer: format!("{pointer_prefix}{}/id", window_record_path(index)),
                is_key: false,
            }),
    );
    let resources = facts
        .pools
        .iter()
        .flat_map(|pool| {
            keyed_ids(
                &format!(
                    "{pointer_prefix}/pools/{}/members",
                    escape_pointer_segment(&pool.id)
                ),
                &pool.members,
            )
        })
        .collect::<Vec<_>>();
    let mut namespaces = vec![
        (
            "location-id-collision",
            keyed_ids(&format!("{pointer_prefix}/locations"), &facts.locations),
        ),
        (
            "exception-id-collision",
            keyed_ids(&format!("{pointer_prefix}/exceptions"), &facts.exceptions),
        ),
        ("supply-id-collision", supplies),
        ("pool-member-id-collision", resources),
    ];
    for (index, window) in facts.windows.iter().enumerate() {
        namespaces.push((
            "window-subquota-id-collision",
            keyed_ids(
                &format!("{pointer_prefix}{}/subquotas", window_record_path(index)),
                &window.subquotas,
            ),
        ));
    }
    namespaces
}

pub(crate) fn facts_id_collision(facts: &BookingFacts) -> Option<(&str, &str)> {
    facts_id_namespaces(facts, "")
        .into_iter()
        .find_map(|(_, values)| {
            lookalike_local_id_pairs(values.iter().map(|value| value.id))
                .into_iter()
                .next()
                .map(|(first, second)| (values[first].id, values[second].id))
        })
}

pub(crate) fn facts_integrity_diagnostics(
    document: &registry_platform_yaml::Document,
    facts: &BookingFacts,
    pointer_prefix: &str,
    code_prefix: &str,
) -> Vec<Diagnostic> {
    facts_id_namespaces(facts, pointer_prefix)
        .into_iter()
        .flat_map(|(suffix, values)| {
            let entries = values
                .iter()
                .map(|value| {
                    if value.is_key {
                        AuthoredId::at_key(value.id, &value.pointer)
                    } else {
                        AuthoredId::at_value(value.id, &value.pointer)
                    }
                })
                .collect::<Vec<_>>();
            local_id_collision_diagnostics(document, &format!("{code_prefix}.{suffix}"), &entries)
        })
        .collect()
}

/// One secondary physical allocation in a logical reservation. Its displayed
/// interval is the primary request's interval; its offering supplies its own
/// occupied buffers and resource policy.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdditionalAllocationRequest {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub offering: String,
    /// An exact member selection. Omission requests fungible selection.
    #[serde(
        default,
        deserialize_with = "crate::typed::optional_local_id",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    pub resource: Option<String>,
    /// Physical resource units, independent of party counts.
    #[serde(
        default = "one_resource_unit",
        deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_RESOURCE_UNITS>",
        skip_serializing_if = "is_one_resource_unit"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_RESOURCE_UNITS>")
    )]
    pub units: u32,
}

/// A request for one logical admission decision. The evaluator is pure: it
/// resolves nothing, fetches nothing, and reads exactly what it is handed.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionRequest {
    pub offering: String,
    pub start: DateTime<Utc>,
    /// The displayed interval selected by the caller. Omitted, exact-time
    /// admission uses the offering's `durationMinutes`; arrival-window
    /// admission refuses this member as out of policy.
    #[serde(
        default,
        deserialize_with = "crate::typed::optional_bounded_u32::<_, 1, MAXIMUM_BOOKING_DURATION_MINUTES>",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Option<registry_platform_yaml::BoundedU32<1, MAXIMUM_BOOKING_DURATION_MINUTES>>"
        )
    )]
    pub duration_minutes: Option<u32>,
    /// The exact pool member the caller requires. This is a hard constraint
    /// only when the offering opts into named selection; omission preserves
    /// fungible allocation.
    #[serde(
        default,
        deserialize_with = "crate::typed::optional_local_id",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    pub resource: Option<String>,
    /// Physical units required from the primary offering's pool. Omitted or
    /// one preserves the legacy single-resource request and idempotency hash.
    #[serde(
        default = "one_resource_unit",
        deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_RESOURCE_UNITS>",
        skip_serializing_if = "is_one_resource_unit"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_RESOURCE_UNITS>")
    )]
    pub resource_units: u32,
    /// Secondary requirements committed atomically with the primary line.
    /// Their order carries no meaning; hashing and resolution canonicalize it.
    #[serde(
        default,
        deserialize_with = "crate::typed::bounded_list::<_, _, MAXIMUM_ADDITIONAL_ALLOCATIONS>",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(length(max = MAXIMUM_ADDITIONAL_ALLOCATIONS))
    )]
    pub additional_allocations: Vec<AdditionalAllocationRequest>,
    /// The declared people whose booking-time counts participate in policy.
    /// Exact-time policy may explicitly allow this to be omitted for a
    /// resource reservation; arrival-window admission always requires it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<PartyCounts>,
    /// Select the fixed signed source manager subject. Omission leaves the
    /// verified caller as manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<ManagerSelection>,
    /// The authenticated channel, when the deployment allocates supply
    /// through channel subquotas.
    pub channel: Option<String>,
    /// The duplicate-active key, derived the same way the offering's policy
    /// prescribes.
    pub duplicate_key: Option<String>,
    /// The policy revision the caller resolved the offering under.
    pub policy_revision: u64,
    /// The window revision the caller resolved an arrival window under.
    pub window_revision: Option<u64>,
    /// The party's held capability references, matched against the offering's
    /// requirements.
    pub capabilities: Vec<String>,
    /// The party's held prerequisite references, matched against the
    /// offering's requirements.
    pub prerequisites: Vec<String>,
    /// Opaque record links Booking retains with the hold or booking. Their
    /// order is not significant.
    #[serde(default)]
    pub external_references: Vec<ExternalReference>,
    /// Typed source-owned party links retained as booking data. They prove no
    /// relationship and confer no read or mutation authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub party_references: Vec<PartyReference>,
}

/// The idempotent hash of an admission request.
///
/// The tuple is fixed in code, in this order, so a field reorder elsewhere can
/// never change a stored hash. The same request always hashes identically;
/// the same idempotency key with a different payload hashes differently, which
/// is exactly the distinction a retry must be able to make.
///
/// Capabilities, prerequisites, and external references are sets the caller
/// happens to send in an order, so they are sorted before hashing: two
/// spellings of one set are one request, and a retry that reorders them
/// replays rather than executing a second time. Repeats are kept, because a
/// hash never edits its input; the HTTP edge refuses repeated references.
#[must_use]
pub fn admission_request_hash(request: &AdmissionRequest) -> String {
    let mut capabilities = request.capabilities.clone();
    capabilities.sort();
    let mut prerequisites = request.prerequisites.clone();
    prerequisites.sort();
    let mut external_references = request.external_references.clone();
    external_references.sort();
    let mut party_references = request.party_references.clone();
    party_references.sort();
    let mut additional_allocations = request.additional_allocations.clone();
    additional_allocations.sort();
    // The public selector changed names, but the two established hash tuples
    // must still find an assisted caller's original attempt and receipt.
    let manager = request.manager.map(|selector| match selector {
        ManagerSelection::BookingManager => "schedulingManager",
    });
    // Preserve the pre-selection tuples when both new choices are absent.
    // Their stored idempotency hashes must remain replayable across upgrade.
    let value = if request.resource_units != 1 || !additional_allocations.is_empty() {
        serde_json::to_value((
            "scheduling-admission-v6",
            (
                &request.offering,
                request.start.to_rfc3339(),
                request.party,
                manager,
                &request.channel,
                &request.duplicate_key,
                request.policy_revision,
                request.window_revision,
                &capabilities,
                &prerequisites,
                &external_references,
                request.duration_minutes,
                &request.resource,
                &party_references,
            ),
            request.resource_units,
            &additional_allocations,
        ))
    } else if request.manager.is_some() {
        serde_json::to_value((
            "scheduling-admission-v5",
            &request.offering,
            request.start.to_rfc3339(),
            request.party,
            manager,
            &request.channel,
            &request.duplicate_key,
            request.policy_revision,
            request.window_revision,
            &capabilities,
            &prerequisites,
            &external_references,
            request.duration_minutes,
            &request.resource,
            &party_references,
        ))
    } else if let Some(party) = request.party.filter(|_| party_references.is_empty()) {
        if request.duration_minutes.is_none()
            && request.resource.is_none()
            && external_references.is_empty()
        {
            serde_json::to_value((
                &request.offering,
                request.start.to_rfc3339(),
                party.recipients,
                party.attendees,
                &request.channel,
                &request.duplicate_key,
                request.policy_revision,
                request.window_revision,
                &capabilities,
                &prerequisites,
            ))
        } else if request.duration_minutes.is_none() && request.resource.is_none() {
            serde_json::to_value((
                &request.offering,
                request.start.to_rfc3339(),
                party.recipients,
                party.attendees,
                &request.channel,
                &request.duplicate_key,
                request.policy_revision,
                request.window_revision,
                &capabilities,
                &prerequisites,
                &external_references,
            ))
        } else {
            serde_json::to_value((
                &request.offering,
                request.start.to_rfc3339(),
                party.recipients,
                party.attendees,
                &request.channel,
                &request.duplicate_key,
                request.policy_revision,
                request.window_revision,
                &capabilities,
                &prerequisites,
                &external_references,
                request.duration_minutes,
                &request.resource,
            ))
        }
    } else {
        serde_json::to_value((
            "scheduling-admission-v4",
            &request.offering,
            request.start.to_rfc3339(),
            request.party,
            &request.channel,
            &request.duplicate_key,
            request.policy_revision,
            request.window_revision,
            &capabilities,
            &prerequisites,
            &external_references,
            request.duration_minutes,
            &request.resource,
            &party_references,
        ))
    }
    .expect("the fixed tuple always serializes");
    let canonical = registry_platform_canonical_json::canonicalize_json(&value)
        .expect("the fixed tuple always canonicalizes");
    let digest = Sha256::digest(&canonical);
    format!("sha256:{}", hex(&digest))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut rendered = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        rendered.push(HEX[(byte >> 4) as usize] as char);
        rendered.push(HEX[(byte & 0x0f) as usize] as char);
    }
    rendered
}

const fn one_resource_unit() -> u32 {
    1
}

const fn is_one_resource_unit(value: &u32) -> bool {
    *value == 1
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;
    use chrono::TimeZone as _;

    fn utc(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 5, hour, minute, 0).unwrap()
    }

    fn request() -> AdmissionRequest {
        AdmissionRequest {
            offering: "registry-update-30".to_owned(),
            start: utc(2, 0),
            duration_minutes: None,
            resource: None,
            resource_units: 1,
            additional_allocations: Vec::new(),
            party: Some(PartyCounts {
                recipients: 1,
                attendees: 1,
            }),
            manager: None,
            channel: Some("public".to_owned()),
            duplicate_key: Some("subject:one".to_owned()),
            policy_revision: 4,
            window_revision: None,
            capabilities: Vec::new(),
            prerequisites: Vec::new(),
            external_references: Vec::new(),
            party_references: Vec::new(),
        }
    }

    #[test]
    fn a_confirmed_booking_consumes_but_an_expired_hold_does_not() {
        let now = utc(4, 0);
        let booking = LedgerClaim {
            id: "claim-1".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "station-1".to_owned(),
            kind: LedgerKind::Booking,
            channel: None,
            start: utc(2, 0),
            end: utc(3, 0),
            units: 1,
            duplicate_key: None,
            expires_at: None,
        };
        let live_hold = LedgerClaim {
            id: "claim-2".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "station-2".to_owned(),
            kind: LedgerKind::Hold,
            channel: None,
            start: utc(2, 0),
            end: utc(3, 0),
            units: 1,
            duplicate_key: None,
            expires_at: Some(utc(4, 30)),
        };
        let expired_hold = LedgerClaim {
            id: "claim-3".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "station-3".to_owned(),
            kind: LedgerKind::Hold,
            channel: None,
            start: utc(2, 0),
            end: utc(3, 0),
            units: 1,
            duplicate_key: None,
            expires_at: Some(now),
        };
        let snapshot = LedgerSnapshot {
            claims: vec![booking, live_hold.clone(), expired_hold],
        };

        let consuming: Vec<&str> = snapshot
            .consuming(now)
            .map(|claim| claim.id.as_str())
            .collect();
        assert_eq!(consuming, vec!["claim-1", "claim-2"]);

        // A hold that expires exactly at `now` is already expired: expiry is
        // exclusive, so the caller can never observe a hold that died while
        // being evaluated.
        assert!(!live_hold.consumes_at(live_hold.expires_at.unwrap()));
    }

    #[test]
    fn supply_occupancy_is_half_open_and_honors_the_excluded_claim() {
        let now = utc(4, 0);
        let claim = LedgerClaim {
            id: "claim-1".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "station-1".to_owned(),
            kind: LedgerKind::Booking,
            channel: None,
            start: utc(2, 0),
            end: utc(3, 0),
            units: 1,
            duplicate_key: None,
            expires_at: None,
        };
        let snapshot = LedgerSnapshot {
            claims: vec![claim],
        };

        assert!(snapshot.supply_occupied("station-1", utc(1, 30), utc(2, 30), None, now));
        // Touching at an endpoint is not overlapping: [3:00, 3:30) starts
        // exactly where the claim ends.
        assert!(!snapshot.supply_occupied("station-1", utc(3, 0), utc(3, 30), None, now));
        assert!(!snapshot.supply_occupied("station-2", utc(2, 0), utc(3, 0), None, now));
        // A reschedule excludes its own allocation.
        assert!(!snapshot.supply_occupied("station-1", utc(2, 0), utc(3, 0), Some("claim-1"), now));
    }

    #[test]
    fn window_allocation_sums_per_channel_or_overall() {
        let now = utc(4, 0);
        let claim = |id: &str, channel: Option<&str>, units: u32| LedgerClaim {
            id: id.to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "morning-window".to_owned(),
            kind: LedgerKind::Booking,
            channel: channel.map(str::to_owned),
            start: utc(1, 0),
            end: utc(4, 0),
            units,
            duplicate_key: None,
            expires_at: None,
        };
        let snapshot = LedgerSnapshot {
            claims: vec![
                claim("claim-1", Some("public"), 2),
                claim("claim-2", Some("assisted"), 1),
            ],
        };

        assert_eq!(
            snapshot.window_units_allocated("morning-window", None, None, now),
            3
        );
        assert_eq!(
            snapshot.window_units_allocated("morning-window", Some("public"), None, now),
            2
        );
        assert_eq!(
            snapshot.window_units_allocated("morning-window", Some("walk-in"), None, now),
            0
        );
        assert_eq!(
            snapshot.window_units_allocated("morning-window", None, Some("claim-2"), now),
            2
        );
    }

    #[test]
    fn window_allocation_saturates_instead_of_wrapping_past_u32() {
        let now = utc(4, 0);
        let claim = |id: &str, units: u32| LedgerClaim {
            id: id.to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "morning-window".to_owned(),
            kind: LedgerKind::Booking,
            channel: None,
            start: utc(1, 0),
            end: utc(4, 0),
            units,
            duplicate_key: None,
            expires_at: None,
        };
        let snapshot = LedgerSnapshot {
            claims: vec![claim("claim-1", u32::MAX), claim("claim-2", 1)],
        };
        // The saturated total keeps refusing; a wrapped one would read as 0
        // and hand the window its whole capacity back.
        assert_eq!(
            snapshot.window_units_allocated("morning-window", None, None, now),
            u32::MAX
        );
    }

    #[test]
    fn duplicate_keys_are_detected_only_on_consuming_claims() {
        let now = utc(4, 0);
        let expired_hold = LedgerClaim {
            id: "claim-1".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "morning-window".to_owned(),
            kind: LedgerKind::Hold,
            channel: None,
            start: utc(1, 0),
            end: utc(4, 0),
            units: 1,
            duplicate_key: Some("subject:one".to_owned()),
            expires_at: Some(utc(3, 0)),
        };
        let other_offering = LedgerClaim {
            id: "claim-2".to_owned(),
            offering: "offering-b".to_owned(),
            kind: LedgerKind::Booking,
            end: utc(5, 0),
            expires_at: None,
            ..expired_hold.clone()
        };
        let snapshot = LedgerSnapshot {
            claims: vec![expired_hold, other_offering],
        };
        assert!(!snapshot.duplicate_active("offering-a", "subject:one", None, now));
        assert!(snapshot.duplicate_active("offering-b", "subject:one", None, now));
    }

    #[test]
    fn an_elapsed_booking_stops_holding_the_duplicate_key() {
        let booking = LedgerClaim {
            id: "claim-1".to_owned(),
            offering: "offering-a".to_owned(),
            supply_id: "morning-window".to_owned(),
            kind: LedgerKind::Booking,
            channel: None,
            start: utc(1, 0),
            end: utc(2, 0),
            units: 1,
            duplicate_key: Some("subject:one".to_owned()),
            expires_at: None,
        };
        let snapshot = LedgerSnapshot {
            claims: vec![booking],
        };
        // The key names one live booking per party, so it is held while the
        // appointment stands and released once the appointment has passed.
        assert!(snapshot.duplicate_active("offering-a", "subject:one", None, utc(1, 30)));
        assert!(!snapshot.duplicate_active("offering-a", "subject:one", None, utc(2, 0)));
        assert!(!snapshot.duplicate_active("offering-a", "subject:one", None, utc(3, 0)));
    }

    #[test]
    fn the_same_request_always_hashes_identically() {
        assert_eq!(
            admission_request_hash(&request()),
            admission_request_hash(&request())
        );
        assert!(admission_request_hash(&request()).starts_with("sha256:"));
        assert_eq!(
            admission_request_hash(&request()).len(),
            "sha256:".len() + 64
        );
        assert_eq!(
            admission_request_hash(&request()),
            "sha256:2e9fc6fb84480aff3532f84255ef1ac3a40d46ac60d4eb528671fae633852f69",
            "an empty external-reference set preserves the pre-upgrade idempotency hash"
        );
    }

    /// AT-06, pure half: a changed payload under the same caller-visible key
    /// must hash differently, or a retry could silently return the wrong
    /// appointment.
    #[test]
    fn a_changed_payload_hashes_differently() {
        let base = admission_request_hash(&request());

        let moved_start = AdmissionRequest {
            start: utc(2, 30),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&moved_start));

        let grew_party = AdmissionRequest {
            party: Some(PartyCounts {
                recipients: 2,
                attendees: 3,
            }),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&grew_party));

        let other_offering = AdmissionRequest {
            offering: "registry-update-45".to_owned(),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&other_offering));

        let other_channel = AdmissionRequest {
            channel: Some("assisted".to_owned()),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&other_channel));

        let other_duration = AdmissionRequest {
            duration_minutes: Some(45),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&other_duration));

        let selected_resource = AdmissionRequest {
            resource: Some("station-2".to_owned()),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&selected_resource));

        let assisted_manager = AdmissionRequest {
            manager: Some(ManagerSelection::BookingManager),
            ..request()
        };
        assert_ne!(base, admission_request_hash(&assisted_manager));
        // These are the pre-rename v5 and v6 request identities. A caller
        // gets the original receipt even though the selector on the wire changed.
        assert_eq!(
            admission_request_hash(&assisted_manager),
            "sha256:a9f06f1e139c9c52033575f7ccc9cec3b61ed2aec59dcc0e1588b522604780bf"
        );
        assert_eq!(
            admission_request_hash(&AdmissionRequest {
                resource_units: 2,
                ..assisted_manager
            }),
            "sha256:253ec6516886762df2582e11590f3d5faafd095a628fa5b52c040b25c6e45f06"
        );
    }

    #[test]
    fn omitted_interval_and_resource_preserve_the_legacy_request_shape_and_hash() {
        let json = serde_json::to_value(request()).expect("request serializes");
        assert!(json.get("durationMinutes").is_none());
        assert!(json.get("resource").is_none());
        assert_eq!(
            admission_request_hash(&request()),
            "sha256:2e9fc6fb84480aff3532f84255ef1ac3a40d46ac60d4eb528671fae633852f69"
        );

        let parsed: AdmissionRequest = serde_json::from_value(serde_json::json!({
            "offering": "registry-update-30",
            "start": "2026-10-05T02:00:00Z",
            "durationMinutes": 45,
            "resource": "station-2",
            "party": { "recipients": 1, "attendees": 1 },
            "channel": "public",
            "duplicateKey": "subject:one",
            "policyRevision": 4,
            "windowRevision": null,
            "capabilities": [],
            "prerequisites": [],
            "externalReferences": []
        }))
        .expect("bounded interval and exact resource are accepted request members");
        assert_eq!(parsed.duration_minutes, Some(45));
        assert_eq!(parsed.resource.as_deref(), Some("station-2"));
    }

    #[test]
    fn exception_records_borrow_into_calendar_expansion_form() {
        let record = CalendarExceptionRecord {
            id: "staff-meeting".to_owned(),
            location: "north-counter".to_owned(),
            kind: ExceptionRecordKind::Closure,
            date: "2026-10-05".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "10:00".to_owned(),
            reopens: None,
            authority: None,
        };
        let borrowed = record.borrowed();
        assert_eq!(borrowed.id, "staff-meeting");
        assert_eq!(borrowed.kind, CalendarExceptionKind::Closure);
        assert_eq!(borrowed.date, "2026-10-05");
    }

    #[test]
    fn lifecycle_enums_round_trip_and_refuse_unknown_states() {
        let hold: HoldState = serde_norway::from_str("active").unwrap();
        assert_eq!(hold, HoldState::Active);
        assert!(serde_norway::from_str::<HoldState>("parked").is_err());

        let booking: BookingState = serde_norway::from_str("confirmed").unwrap();
        assert_eq!(booking, BookingState::Confirmed);
    }

    #[test]
    fn ledger_and_request_shapes_refuse_unknown_fields() {
        let claim_yaml =
            "id: claim-1\noffering: registry-update-30\nsupplyId: station-1\nkind: booking\n\
                          start: 2026-10-05T02:00:00Z\nend: 2026-10-05T03:00:00Z\nunits: 1\n";
        assert!(serde_norway::from_str::<LedgerClaim>(claim_yaml).is_ok());
        assert!(
            serde_norway::from_str::<LedgerClaim>(&format!("{claim_yaml}note: stray\n")).is_err()
        );

        assert!(serde_norway::from_str::<PartyCounts>("recipients: 1\nattendees: 2\n").is_ok());
        assert!(serde_norway::from_str::<PartyCounts>("recipients: 1\n").is_err());
    }

    /// The wire request carries no exclusion of its own. A caller who names a
    /// claim to leave out of the capacity check is refused at the edge, so no
    /// create path can be handed another caller's allocation to ignore.
    #[test]
    fn an_admission_request_refuses_a_caller_supplied_exclusion() {
        let body = "offering: registry-update-30\nstart: 2026-10-05T02:00:00Z\n\
                    party:\n  recipients: 1\n  attendees: 1\npolicyRevision: 4\n\
                    capabilities: []\nprerequisites: []\n";
        assert!(serde_norway::from_str::<AdmissionRequest>(body).is_ok());
        assert!(
            serde_norway::from_str::<AdmissionRequest>(&format!("{body}rescheduleOf: claim-1\n"))
                .is_err(),
            "the exclusion is the runtime's to supply, never the caller's"
        );
    }

    /// Capabilities, prerequisites, and external references are sets the
    /// caller happens to send in an order. Two spellings of the same set are
    /// the same request, so a retry that reorders them replays instead of
    /// executing again.
    #[test]
    fn set_order_never_changes_the_request_hash() {
        let ordered = AdmissionRequest {
            capabilities: vec!["cap-a".to_owned(), "cap-b".to_owned()],
            prerequisites: vec!["proof-a".to_owned(), "proof-b".to_owned()],
            external_references: vec![
                ExternalReference {
                    product: "registry-casework".to_owned(),
                    record_type: "case".to_owned(),
                    identifier: "case:1".to_owned(),
                },
                ExternalReference {
                    product: "registry-breg".to_owned(),
                    record_type: "record".to_owned(),
                    identifier: "record:2".to_owned(),
                },
            ],
            ..request()
        };
        let reordered = AdmissionRequest {
            capabilities: vec!["cap-b".to_owned(), "cap-a".to_owned()],
            prerequisites: vec!["proof-b".to_owned(), "proof-a".to_owned()],
            external_references: ordered.external_references.iter().rev().cloned().collect(),
            ..request()
        };
        assert_eq!(
            admission_request_hash(&ordered),
            admission_request_hash(&reordered)
        );

        // Membership still counts: a set with a different member is a
        // different request.
        let widened = AdmissionRequest {
            capabilities: vec!["cap-a".to_owned(), "cap-c".to_owned()],
            ..ordered.clone()
        };
        assert_ne!(
            admission_request_hash(&ordered),
            admission_request_hash(&widened)
        );

        let relinked = AdmissionRequest {
            external_references: vec![ExternalReference {
                product: "registry-casework".to_owned(),
                record_type: "case".to_owned(),
                identifier: "case:3".to_owned(),
            }],
            ..ordered.clone()
        };
        assert_ne!(
            admission_request_hash(&ordered),
            admission_request_hash(&relinked)
        );
    }

    const RECORDS_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/booking/project/v1alpha1
kind: BookingProject
project:
  id: registry-updates
  version: "1"
services:
  registry-update:
    label: Registry record update
offerings:
  registry-update-30:
    service: registry-update
    label: 30-minute counter update
    mode: exact-time
    location: north-counter
    because: A 30-minute update at an interchangeable station.
    exactTime:
      durationMinutes: 30
      bufferBeforeMinutes: 5
      bufferAfterMinutes: 5
      leadTimeMinutes: 120
      horizonDays: 60
      pool: stations
      startIncrementMinutes: 30
      maximumRecipients: 1
    cancellationCutoffMinutes: 240
holidaySets:
  office-holidays:
    revision: 1
    label: Public holidays observed by the registry office.
    dates: ["2026-12-25"]
openings:
  counter-hours:
    location: north-counter
    holidaySet: office-holidays
    weekdays: [mon, tue, wed, thu, fri]
    startTime: "09:00"
    endTime: "12:30"
    effectiveFrom: "2026-10-01"
    effectiveUntil: "2026-12-31"
    because: Counter opening hours reviewed by the office manager.
channels: [public, assisted]
holdPolicy:
  ttlMinutes: 5
  maximumPerCaller: 3
  because: Holds are short because counter capacity is scarce.
"#;

    const RECORDS_HEAD: &str =
        "apiVersion: id.registrystack.org/formats/booking/records/v1alpha1\n\
        kind: BookingRecords\n\
        locations:\n  north-counter:\n    timezone: Asia/Bangkok\n";

    fn records_policy() -> BookingPolicy {
        BookingPolicy::read(crate::AUTHORED_POLICY_FILE, RECORDS_PROJECT.as_bytes())
            .unwrap_or_else(|report| panic!("{}", report.render_human()))
            .value
    }

    #[test]
    fn authored_supply_lists_are_refused_with_the_map_shape() {
        let records = concat!(
            "apiVersion: id.registrystack.org/formats/booking/records/v1alpha1\n",
            "kind: BookingRecords\n",
        );
        let fixture = concat!(
            "apiVersion: id.registrystack.org/formats/booking/fixture/v1alpha1\n",
            "kind: BookingFixture\nname: shape-check\nnow: 2026-10-05T00:00:00Z\nfacts:\n",
        );
        for (body, pointer) in [
            ("locations: [{id: office, timezone: UTC}]", "/locations"),
            ("pools: [{id: stations, members: []}]", "/pools"),
            ("exceptions: []", "/exceptions"),
            (
                "pools: {stations: {members: [{resourceId: station-1, available: true}]}}",
                "/pools/stations/members",
            ),
            (
                "windows: [{id: morning, subquotas: []}]",
                "/windows/0/subquotas",
            ),
        ] {
            let report = BookingRecords::decode(
                BOOKING_RECORDS_FILE,
                format!("{records}{body}\n").as_bytes(),
            )
            .expect_err("authored records require id-keyed supply");
            let fixture_body = format!("{fixture}  {body}\ncases: []\n");
            let fixture_report =
                crate::BookingFixture::decode("fixture.yaml", fixture_body.as_bytes())
                    .expect_err("fixture facts require id-keyed supply");
            for (report, pointer) in [
                (report, pointer.to_owned()),
                (fixture_report, format!("/facts{pointer}")),
            ] {
                assert!(
                    report
                        .diagnostics()
                        .iter()
                        .any(|finding| finding.path == pointer
                            && finding.code == "config.invalid-type"
                            && finding.message.contains("expected a mapping keyed")
                            && finding.message.contains("list")),
                    "{pointer}: {}",
                    report.render_human(),
                );
            }
        }
    }

    #[test]
    fn authored_windows_refuse_maps_in_records_and_fixtures() {
        let records = concat!(
            "apiVersion: id.registrystack.org/formats/booking/records/v1alpha1\n",
            "kind: BookingRecords\nwindows: {}\n",
        );
        let fixture = concat!(
            "apiVersion: id.registrystack.org/formats/booking/fixture/v1alpha1\n",
            "kind: BookingFixture\nname: shape-check\nnow: 2026-10-05T00:00:00Z\n",
            "facts: {windows: {}}\ncases: []\n",
        );
        let records = BookingRecords::decode(BOOKING_RECORDS_FILE, records.as_bytes())
            .expect_err("records require a window list");
        let fixture = crate::BookingFixture::decode("fixture.yaml", fixture.as_bytes())
            .expect_err("fixture facts require a window list");
        for (report, pointer) in [(records, "/windows"), (fixture, "/facts/windows")] {
            assert!(report.diagnostics().iter().any(|finding| finding.path == pointer
                && finding.code == "config.invalid-type"), "{}", report.render_human());
        }
    }

    #[test]
    fn authored_location_pool_and_exception_permutations_preserve_facts() {
        let maps = [
            (
                "locations",
                [
                    "  north-counter: {timezone: Asia/Bangkok}\n",
                    "  south-counter: {timezone: UTC}\n",
                ],
            ),
            (
                "pools",
                [
                    "  stations: {members: {station-1: {available: true}}}\n",
                    "  spare: {members: {station-2: {available: true}}}\n",
                ],
            ),
            (
                "exceptions",
                [
                    "  training: {location: north-counter, kind: closure, date: '2026-10-07', startTime: '09:00', endTime: '10:00'}\n",
                    "  maintenance: {location: north-counter, kind: closure, date: '2026-10-08', startTime: '09:00', endTime: '10:00'}\n",
                ],
            ),
        ];
        let policy = records_policy();
        let read = |order: [usize; 2]| {
            let mut yaml = format!(
                "apiVersion: {BOOKING_RECORDS_API_VERSION}\nkind: {BOOKING_RECORDS_KIND}\n"
            );
            for (name, entries) in maps {
                yaml.push_str(&format!("{name}:\n"));
                for index in order {
                    yaml.push_str(entries[index]);
                }
            }
            let records = BookingRecords::read(BOOKING_RECORDS_FILE, yaml.as_bytes(), &policy)
                .unwrap_or_else(|report| panic!("{}", report.render_human()));
            serde_json::to_vec(&records.value.into_facts()).unwrap()
        };
        assert_eq!(read([0, 1]), read([1, 0]));
    }

    /// The diagnostics a refused records document reports, as `pointer code`.
    fn records_refusals(yaml: &str) -> Vec<String> {
        match BookingRecords::read(BOOKING_RECORDS_FILE, yaml.as_bytes(), &records_policy()) {
            Ok(_) => Vec::new(),
            Err(report) => report
                .diagnostics()
                .iter()
                .map(|diagnostic| format!("{} {}", diagnostic.path, diagnostic.code))
                .collect(),
        }
    }

    #[test]
    fn a_consistent_records_document_reads() {
        let yaml = format!(
            "{RECORDS_HEAD}pools:\n  stations:\n    members:\n      station-1:\n\
             \x20       capabilities: []\n        available: true\n\
             exceptions:\n  training:\n    location: north-counter\n    kind: closure\n\
             \x20   date: '2026-10-07'\n    startTime: '09:00'\n    endTime: '12:30'\n"
        );
        assert_eq!(records_refusals(&yaml), Vec::<String>::new());
        let facts = BookingRecords::read(BOOKING_RECORDS_FILE, yaml.as_bytes(), &records_policy())
            .unwrap()
            .value
            .into_facts();
        assert_eq!(facts.pools[0].members.len(), 1);
        assert_eq!(facts.exceptions[0].id, "training");
    }

    /// An arrival-window workshop that names no window, and the exact-time
    /// room hire whose rooms its windows reserve.
    const WORKSHOP_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/booking/project/v1alpha1
kind: BookingProject
project:
  id: workshops
  version: "1"
services:
  workshop:
    label: Household workshop
offerings:
  workshop:
    service: workshop
    label: Household workshop session
    mode: arrival-window
    location: north-counter
    because: Households attend a dated workshop session together.
    arrival:
      leadTimeMinutes: 60
      horizonDays: 60
    cancellationCutoffMinutes: 60
  room-hire:
    service: workshop
    label: Room hire
    mode: exact-time
    location: north-counter
    because: Rooms are reserved by the hour.
    exactTime:
      durationMinutes: 60
      bufferBeforeMinutes: 0
      bufferAfterMinutes: 0
      leadTimeMinutes: 60
      horizonDays: 60
      pool: rooms
      startIncrementMinutes: 30
      maximumRecipients: 1
      partyCounts: optional
    cancellationCutoffMinutes: 60
holidaySets:
  office-holidays:
    revision: 1
    label: Public holidays observed by the registry office.
openings:
  counter-hours:
    location: north-counter
    holidaySet: office-holidays
    weekdays: [mon, tue, wed, thu, fri]
    startTime: "09:00"
    endTime: "12:30"
    effectiveFrom: "2026-10-01"
    effectiveUntil: "2026-12-31"
    because: Counter opening hours reviewed by the office manager.
channels: [public, assisted]
holdPolicy:
  ttlMinutes: 5
  maximumPerCaller: 3
  because: Holds are short because counter capacity is scarce.
"#;

    fn workshop_records(resource: &str) -> String {
        format!(
            "{RECORDS_HEAD}pools:\n  rooms:\n    members:\n      room-a:\n\
             \x20       capabilities: []\n        available: true\n\
             windows:\n  - id: workshop-12\n    revision: 1\n    offering: workshop\n\
             \x20   location: north-counter\n    start: 2026-10-12T03:00:00Z\n\
             \x20   end: 2026-10-12T04:00:00Z\n    units: 12\n\
             \x20   unitsPolicy:\n      type: fixed\n      units: 1\n      because: One unit per booking.\n\
             \x20   resources:\n      - requirement: room\n        offering: room-hire\n\
             \x20       resource: {resource}\n        units: 1\n\
             \x20   because: The October workshop session.\n"
        )
    }

    fn workshop_refusals(yaml: &str) -> Vec<String> {
        let policy = BookingPolicy::read(crate::AUTHORED_POLICY_FILE, WORKSHOP_PROJECT.as_bytes())
            .unwrap_or_else(|report| panic!("{}", report.render_human()))
            .value;
        match BookingRecords::read(BOOKING_RECORDS_FILE, yaml.as_bytes(), &policy) {
            Ok(_) => Vec::new(),
            Err(report) => report
                .diagnostics()
                .iter()
                .map(|diagnostic| format!("{} {}", diagnostic.path, diagnostic.code))
                .collect(),
        }
    }

    #[test]
    fn a_window_reserves_named_resources_from_an_exact_time_pool() {
        assert_eq!(
            workshop_refusals(&workshop_records("room-a")),
            Vec::<String>::new()
        );
        let refused = workshop_refusals(&workshop_records("room-z"));
        assert!(
            refused.contains(
                &"/windows/0/resources/0/resource booking.records.unknown-resource".to_owned()
            ),
            "{refused:?}"
        );
        let unknown_offering =
            workshop_records("room-a").replace("offering: room-hire", "offering: room-rental");
        assert!(workshop_refusals(&unknown_offering).contains(
            &"/windows/0/resources/0/offering booking.records.unknown-offering".to_owned()
        ));
        // The parent reservation spans the window, so the resource offering
        // must sell that duration.
        let unsellable = workshop_records("room-a")
            .replace("end: 2026-10-12T04:00:00Z", "end: 2026-10-12T04:30:00Z");
        assert!(workshop_refusals(&unsellable).contains(
            &"/windows/0/resources/0/offering booking.records.mismatched-reference".to_owned()
        ));
    }

    #[test]
    fn records_integrity_uses_the_supply_and_global_resource_namespaces() {
        let yaml = format!(
            "{RECORDS_HEAD}pools:\n  service-pool:\n    members:\n      station-1:\n        available: true\n  reserve-pool:\n    members:\n      station_1:\n        available: true\nwindows:\n  - id: service_pool\n    revision: 1\n    offering: missing-arrival-offering\n    location: north-counter\n    start: 2026-10-10T01:00:00Z\n    end: 2026-10-10T02:00:00Z\n    units: 1\n    unitsPolicy:\n      type: fixed\n      units: 1\n      because: One party uses one unit.\n    because: A published test window.\n"
        );
        let report = BookingRecords::read(BOOKING_RECORDS_FILE, yaml.as_bytes(), &records_policy())
            .expect_err("separator lookalikes in either real namespace are refused");

        for (code, path, related, first, second) in [
            (
                "booking.records.supply-id-collision",
                "/windows/0/id",
                "/pools/service-pool",
                "service-pool",
                "service_pool",
            ),
            (
                "booking.records.pool-member-id-collision",
                "/pools/service-pool/members/station-1",
                "/pools/reserve-pool/members/station_1",
                "station-1",
                "station_1",
            ),
        ] {
            let diagnostic = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == code)
                .unwrap_or_else(|| panic!("missing {code}: {report:#?}"));
            assert_eq!(diagnostic.path, path);
            assert_eq!(diagnostic.related[0].path, related);
            assert!(diagnostic.message.contains(first));
            assert!(diagnostic.message.contains(second));
        }
    }

    #[test]
    fn inconsistent_records_are_refused_at_their_members() {
        let cases = [
            (
                "apiVersion: id.registrystack.org/formats/booking/records/v1alpha1\n\
                 kind: BookingRecords\n\
                 locations:\n  north-counter:\n    timezone: Asia/Bangkok\n\
                 \x20 north-counter:\n    timezone: Asia/Bangkok\n"
                    .to_owned(),
                "/locations/north-counter yaml.duplicate-key",
            ),
            (
                RECORDS_HEAD.replace("Asia/Bangkok", "Mars/Olympus"),
                "/locations/north-counter/timezone booking.records.unknown-timezone",
            ),
            (
                RECORDS_HEAD.replace("Asia/Bangkok", "asia/bangkok"),
                "/locations/north-counter/timezone booking.records.unknown-timezone",
            ),
            (
                format!(
                    "{RECORDS_HEAD}pools:\n  stations:\n    members:\n      r1:\n\
                     \x20       capabilities: []\n        available: true\n\
                     \x20 stations-other:\n    members:\n      r1:\n\
                     \x20       capabilities: []\n        available: true\n"
                ),
                "/pools/stations-other/members/r1 booking.records.resource-in-many-pools",
            ),
            (
                format!(
                    "{RECORDS_HEAD}exceptions:\n  x:\n    location: elsewhere\n    kind: closure\n\
                     \x20   date: '2026-10-07'\n    startTime: '09:00'\n    endTime: '12:30'\n"
                ),
                "/exceptions/x/location booking.records.unknown-location",
            ),
            (
                format!(
                    "{RECORDS_HEAD}exceptions:\n  x:\n    location: north-counter\n    kind: closure\n\
                     \x20   date: '2026-10-7'\n    startTime: '09:00'\n    endTime: '12:30'\n"
                ),
                "/exceptions/x/date booking.records.malformed-value",
            ),
            (
                format!(
                    "{RECORDS_HEAD}exceptions:\n  x:\n    location: north-counter\n    kind: closure\n\
                     \x20   date: '2026-10-07'\n    startTime: '9:00'\n    endTime: '12:30'\n"
                ),
                "/exceptions/x/startTime booking.records.malformed-value",
            ),
            (
                format!(
                    "{RECORDS_HEAD}exceptions:\n  x:\n    location: north-counter\n    kind: closure\n\
                     \x20   date: '2026-10-07'\n    startTime: '11:00'\n    endTime: '10:00'\n"
                ),
                "/exceptions/x/endTime booking.records.inverted-range",
            ),
            (
                format!("{RECORDS_HEAD}schedule: daily\n"),
                "/schedule config.unknown-key",
            ),
        ];
        for (document, expected) in cases {
            assert_eq!(records_refusals(&document), [expected], "{document}");
        }
    }

    /// The calendar's refusals of the exception layer are placed at the
    /// exception they concern, never only at its location.
    #[test]
    fn exception_layer_semantics_are_refused_at_the_exception() {
        let cases = [
            (
                "opening without a named closure",
                "  reopening:\n    location: north-counter\n    kind: opening\n    date: '2026-10-07'\n    startTime: '09:30'\n    endTime: '10:00'\n",
                "/exceptions/reopening",
            ),
            (
                "opening without authority",
                "  closure:\n    location: north-counter\n    kind: closure\n    date: '2026-10-07'\n    startTime: '09:00'\n    endTime: '11:00'\n\
                 \x20 reopening:\n    location: north-counter\n    kind: opening\n    date: '2026-10-07'\n    startTime: '09:30'\n    endTime: '10:00'\n    reopens: closure\n",
                "/exceptions/reopening",
            ),
            (
                "opening names an unknown closure",
                "  reopening:\n    location: north-counter\n    kind: opening\n    date: '2026-10-07'\n    startTime: '09:30'\n    endTime: '10:00'\n    reopens: absent\n    authority: office-manager\n",
                "/exceptions/reopening",
            ),
            (
                "closure carries reopening fields",
                "  closure:\n    location: north-counter\n    kind: closure\n    date: '2026-10-07'\n    startTime: '09:00'\n    endTime: '10:00'\n    reopens: another\n    authority: office-manager\n",
                "/exceptions/closure",
            ),
            (
                "reopening outside the pattern",
                "  early-closure:\n    location: north-counter\n    kind: closure\n    date: '2026-10-07'\n    startTime: '08:00'\n    endTime: '10:00'\n\
                 \x20 early-reopening:\n    location: north-counter\n    kind: opening\n    date: '2026-10-07'\n    startTime: '08:00'\n    endTime: '08:30'\n    reopens: early-closure\n    authority: office-manager\n",
                "/exceptions/early-reopening",
            ),
        ];
        for (name, exceptions, pointer) in cases {
            assert_eq!(
                records_refusals(&format!("{RECORDS_HEAD}exceptions:\n{exceptions}")),
                [format!("{pointer} booking.records.calendar-refused")],
                "{name}"
            );
        }
        // A repeated exception id is the records' own finding, at the
        // repetition.
        assert_eq!(
            records_refusals(&format!(
                "{RECORDS_HEAD}exceptions:\n\
                 \x20 repeated:\n    location: north-counter\n    kind: closure\n    date: '2026-10-07'\n    startTime: '09:00'\n    endTime: '10:00'\n\
                 \x20 repeated:\n    location: north-counter\n    kind: closure\n    date: '2026-10-07'\n    startTime: '10:00'\n    endTime: '11:00'\n"
            )),
            ["/exceptions/repeated yaml.duplicate-key"]
        );
    }

    #[test]
    fn a_records_document_without_its_envelope_is_refused() {
        let bare = "locations:\n  north-counter:\n    timezone: Asia/Bangkok\n";
        let refusals = records_refusals(bare);
        assert!(
            refusals
                .iter()
                .any(|refusal| refusal.starts_with("/apiVersion ")
                    || refusal.starts_with(" config.")),
            "{refusals:?}"
        );
    }
}

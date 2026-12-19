// SPDX-License-Identifier: Apache-2.0
//! Bounded statistical-dataset exchanges.

use std::collections::BTreeMap;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use time::{Date, Month};

use crate::client::{access_profile_query, validate_breg_identifier};
use crate::{
    BRegComplete, BRegIdempotencyKey, BRegRawDocument, BaseRegistryClient, BaseRegistryClientError,
};

pub const STATISTICS_JSON_MEDIA_TYPE: &str = "application/json";
pub const STATISTICS_CSV_MEDIA_TYPE: &str = "text/csv";
/// The reserved table id carrying the dataset's grand total (no dimensions).
pub const STATISTICS_TOTAL_TABLE: &str = "_total";
const MAX_PERIOD_CODE_BYTES: usize = 10;
// CursorCodec emits base64url without padding over one version byte, a 24-byte
// nonce, at most 8 KiB of plaintext, and a 16-byte authentication tag.
const MAX_SKIP_TOKEN_BYTES: usize = ((1_usize + 24 + 8 * 1024 + 16) * 4).div_ceil(3);
const MAX_RELEASE_PAGE_SIZE: u16 = 100;
/// The most ids or codes one `measure` or `dimension.{field}` list names.
pub const MAX_STATISTICS_SELECTED_CODES: usize = 32;
/// The most reads one statistics batch carries.
pub const MAX_STATISTICS_BATCH_READS: usize = 10;
const MAX_SELECTED_CODE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BRegStatisticsFormat {
    #[default]
    Json,
    Csv,
}

impl BRegStatisticsFormat {
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Json => STATISTICS_JSON_MEDIA_TYPE,
            Self::Csv => STATISTICS_CSV_MEDIA_TYPE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BRegReleaseStatus {
    Provisional,
    Final,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BRegReleaseSelection {
    Any,
    Final,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegWithdrawalReason {
    ComputationError,
    SourceDataError,
    DisclosureRisk,
}

/// The statistics read a [`BRegStatisticsRead`] names, by its operation name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegStatisticsOperation {
    ReadLive,
    ReadExact,
    ReadReleasedSeries,
    ReadLatestRelease,
    ReadReleaseVersion,
}

/// `status=final` on a released series or latest-release read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BRegReleaseStatusFilter {
    Final,
}

/// One statistics document read with an optional table and cell selection. It
/// is the item of a batch read as the wire carries it, and is sent alone as
/// the GET its operation names. `table` names one published table (use
/// [`Self::total_table`] for the grand total `_total`), required for CSV reads
/// and for any `dimension` selection. `measure` and `dimension` keep only the
/// matching cells; each list names 1 to 32 entries. `definition_digest` reads
/// releases stored under an earlier definition on release operations only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegStatisticsRead {
    pub dataset: String,
    pub operation: BRegStatisticsOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<BRegReleaseStatusFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measure: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dimension: BTreeMap<String, Vec<String>>,
}

impl BRegStatisticsRead {
    /// A read of `dataset` by `operation` with no range, period, profile or
    /// selection yet.
    #[must_use]
    pub fn new(dataset: impl Into<String>, operation: BRegStatisticsOperation) -> Self {
        Self {
            dataset: dataset.into(),
            operation,
            access_profile: None,
            definition_digest: None,
            from: None,
            to: None,
            status: None,
            period: None,
            version: None,
            table: None,
            measure: Vec::new(),
            dimension: BTreeMap::new(),
        }
    }

    /// Select one published table by id.
    #[must_use]
    pub fn table(mut self, table: impl Into<String>) -> Self {
        self.table = Some(table.into());
        self
    }

    /// Select the dataset's grand-total table (`_total`).
    #[must_use]
    pub fn total_table(self) -> Self {
        self.table(STATISTICS_TOTAL_TABLE)
    }

    /// Read releases stored under `digest` (`sha256:` and 64 lowercase hex
    /// digits) instead of the active definition.
    #[must_use]
    pub fn definition_digest(mut self, digest: impl Into<String>) -> Self {
        self.definition_digest = Some(digest.into());
        self
    }

    /// Check every member the operation takes, and refuse one it does not.
    fn validate(&self) -> Result<(), BaseRegistryClientError> {
        use BRegStatisticsOperation as Operation;
        validate_dataset(&self.dataset)?;
        let (range, status, period, version, range_required, allows_definition_digest) =
            match self.operation {
                Operation::ReadLive => (true, false, false, false, false, false),
                Operation::ReadExact => (true, false, false, false, true, false),
                Operation::ReadReleasedSeries => (true, true, false, false, true, true),
                Operation::ReadLatestRelease => (false, true, true, false, false, true),
                Operation::ReadReleaseVersion => (false, false, true, true, false, true),
            };
        let shape = (range || (self.from.is_none() && self.to.is_none()))
            && (!range_required || (self.from.is_some() && self.to.is_some()))
            && (status || self.status.is_none())
            && (period == self.period.is_some())
            && (version == self.version.is_some())
            && (allows_definition_digest || self.definition_digest.is_none());
        if !shape {
            return Err(invalid(
                "the statistics read names members its operation does not take",
            ));
        }
        range_query(self.from.as_deref(), self.to.as_deref())?;
        if let Some(period) = &self.period {
            validate_period(period)?;
        }
        if let Some(version) = self.version {
            validate_version(version)?;
        }
        if let Some(digest) = self.definition_digest.as_deref() {
            validate_definition_digest(digest)?;
        }
        if let Some(table) = self.table.as_deref() {
            validate_table(table)?;
        }
        access_profile_query(self.access_profile.as_deref())?;
        validate_selected(&self.measure, true)?;
        if !self.dimension.is_empty() {
            let Some(table) = self.table.as_deref() else {
                return Err(invalid("a statistics dimension selection requires a table"));
            };
            for (field, codes) in &self.dimension {
                validate_breg_identifier(field, "the statistics dimension identifier is invalid")?;
                if !table_contains_dimension(table, field) {
                    return Err(invalid(
                        "the statistics dimension does not belong to the selected table",
                    ));
                }
                if codes.is_empty() {
                    return Err(invalid("the statistics cell selection is invalid"));
                }
                validate_selected(codes, false)?;
            }
        }
        Ok(())
    }

    fn segments(&self) -> Vec<String> {
        let dataset = self.dataset.as_str();
        let period = self.period.clone().unwrap_or_default();
        let mut segments = vec!["v1".to_owned(), "statistics".to_owned()];
        match self.operation {
            BRegStatisticsOperation::ReadLive => segments.push(format!("{dataset}:live")),
            BRegStatisticsOperation::ReadExact => segments.push(format!("{dataset}:exact")),
            BRegStatisticsOperation::ReadReleasedSeries => {
                segments.extend([dataset.to_owned(), "releases:series".to_owned()]);
            }
            BRegStatisticsOperation::ReadLatestRelease => {
                segments.extend([dataset.to_owned(), "releases".to_owned(), period]);
            }
            BRegStatisticsOperation::ReadReleaseVersion => segments.extend([
                dataset.to_owned(),
                "releases".to_owned(),
                period,
                "versions".to_owned(),
                self.version.unwrap_or_default().to_string(),
            ]),
        }
        segments
    }

    fn query(&self) -> Result<Vec<(String, String)>, BaseRegistryClientError> {
        let mut pairs = range_query(self.from.as_deref(), self.to.as_deref())?;
        if self.status == Some(BRegReleaseStatusFilter::Final) {
            pairs.push(("status".to_owned(), "final".to_owned()));
        }
        if let Some(digest) = &self.definition_digest {
            pairs.push(("definitionDigest".to_owned(), digest.clone()));
        }
        if let Some(table) = &self.table {
            pairs.push(("table".to_owned(), table.clone()));
        }
        if !self.measure.is_empty() {
            pairs.push(("measure".to_owned(), self.measure.join(",")));
        }
        for (field, codes) in &self.dimension {
            pairs.push((format!("dimension.{field}"), codes.join(",")));
        }
        pairs.extend(access_profile_query(self.access_profile.as_deref())?);
        Ok(pairs)
    }
}

#[derive(Serialize)]
struct BatchReadBody<'a> {
    reads: &'a [BRegStatisticsRead],
}

#[derive(Serialize)]
struct PublishBody {
    status: BRegReleaseStatus,
}

#[derive(Serialize)]
struct WithdrawalBody {
    reason: BRegWithdrawalReason,
}

impl BaseRegistryClient {
    /// Read one bounded live statistical document as JSON. CSV requires a
    /// table; use [`Self::statistics_read`] with `table` set.
    pub async fn statistics_live(
        &self,
        dataset: &str,
        from: Option<&str>,
        to: Option<&str>,
        access_profile: Option<&str>,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        refuse_shorthand_csv(format)?;
        validate_dataset(dataset)?;
        let mut pairs = range_query(from, to)?;
        pairs.extend(access_profile_query(access_profile)?);
        self.statistics_get_raw(
            &["v1", "statistics", &format!("{dataset}:live")],
            &pairs,
            format.media_type(),
            true,
        )
        .await
    }

    /// Read one bounded exact statistical document, over a required period
    /// range, as JSON. CSV requires a table; use [`Self::statistics_read`]
    /// with `table` set.
    pub async fn statistics_exact(
        &self,
        dataset: &str,
        from: &str,
        to: &str,
        access_profile: Option<&str>,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        refuse_shorthand_csv(format)?;
        validate_dataset(dataset)?;
        let mut pairs = range_query(Some(from), Some(to))?;
        pairs.extend(access_profile_query(access_profile)?);
        self.statistics_get_raw(
            &["v1", "statistics", &format!("{dataset}:exact")],
            &pairs,
            format.media_type(),
            true,
        )
        .await
    }

    /// List one caller-chosen page of release version headers, optionally
    /// scoped to an earlier `definition_digest`. Pass the same
    /// `definition_digest` across continuation pages because the cursor is
    /// bound to it.
    pub async fn statistics_releases(
        &self,
        dataset: &str,
        limit: Option<u16>,
        cursor: Option<&str>,
        access_profile: Option<&str>,
        definition_digest: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_dataset(dataset)?;
        let mut pairs = Vec::new();
        if let Some(limit) = limit {
            if limit == 0 || limit > MAX_RELEASE_PAGE_SIZE {
                return Err(invalid("the statistics release page size is invalid"));
            }
            pairs.push(("limit".to_owned(), limit.to_string()));
        }
        if let Some(token) = cursor {
            validate_release_cursor(token)?;
            pairs.push(("cursor".to_owned(), token.to_owned()));
        }
        if let Some(digest) = definition_digest {
            validate_definition_digest(digest)?;
            pairs.push(("definitionDigest".to_owned(), digest.to_owned()));
        }
        pairs.extend(access_profile_query(access_profile)?);
        self.statistics_get_raw(
            &["v1", "statistics", dataset, "releases"],
            &pairs,
            STATISTICS_JSON_MEDIA_TYPE,
            false,
        )
        .await
    }

    /// List up to 100 dataset definitions that have stored releases.
    pub async fn statistics_release_definitions(
        &self,
        dataset: &str,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_dataset(dataset)?;
        let pairs = access_profile_query(access_profile)?;
        self.statistics_get_raw(
            &["v1", "statistics", dataset, "releases:definitions"],
            &pairs,
            STATISTICS_JSON_MEDIA_TYPE,
            false,
        )
        .await
    }

    /// Read the latest release, or latest final release, for one period. CSV
    /// requires a table; use [`Self::statistics_read`] with `table` set.
    pub async fn statistics_latest_release(
        &self,
        dataset: &str,
        period: &str,
        selection: BRegReleaseSelection,
        access_profile: Option<&str>,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        refuse_shorthand_csv(format)?;
        validate_dataset(dataset)?;
        validate_period(period)?;
        let mut pairs = Vec::new();
        if selection == BRegReleaseSelection::Final {
            pairs.push(("status".to_owned(), "final".to_owned()));
        }
        pairs.extend(access_profile_query(access_profile)?);
        self.statistics_get_raw(
            &["v1", "statistics", dataset, "releases", period],
            &pairs,
            format.media_type(),
            true,
        )
        .await
    }

    /// Read one exact immutable release version. CSV requires a table; use
    /// [`Self::statistics_read`] with `table` set.
    pub async fn statistics_release_version(
        &self,
        dataset: &str,
        period: &str,
        version: u64,
        access_profile: Option<&str>,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        refuse_shorthand_csv(format)?;
        validate_dataset(dataset)?;
        validate_period(period)?;
        if version == 0 || version > i64::MAX as u64 {
            return Err(invalid("the statistics release version is invalid"));
        }
        let pairs = access_profile_query(access_profile)?;
        self.statistics_get_raw(
            &[
                "v1",
                "statistics",
                dataset,
                "releases",
                period,
                "versions",
                &version.to_string(),
            ],
            &pairs,
            format.media_type(),
            true,
        )
        .await
    }

    /// Read the latest selected release for each period in a bounded range.
    /// CSV requires a table; use [`Self::statistics_read`] with `table` set.
    pub async fn statistics_release_series(
        &self,
        dataset: &str,
        from: &str,
        to: &str,
        selection: BRegReleaseSelection,
        access_profile: Option<&str>,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        refuse_shorthand_csv(format)?;
        validate_dataset(dataset)?;
        let mut pairs = range_query(Some(from), Some(to))?;
        if selection == BRegReleaseSelection::Final {
            pairs.push(("status".to_owned(), "final".to_owned()));
        }
        pairs.extend(access_profile_query(access_profile)?);
        self.statistics_get_raw(
            &["v1", "statistics", dataset, "releases:series"],
            &pairs,
            format.media_type(),
            true,
        )
        .await
    }

    /// Read one statistics document, keeping only the table and cells `read`
    /// selects, as the GET its operation names. CSV requires `read.table`. The
    /// document echoes the normalised selection as `selection`.
    pub async fn statistics_read(
        &self,
        read: &BRegStatisticsRead,
        format: BRegStatisticsFormat,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        read.validate()?;
        if format == BRegStatisticsFormat::Csv && read.table.is_none() {
            return Err(invalid("a CSV statistics read requires a table"));
        }
        let pairs = read.query()?;
        let segments = read.segments();
        let segments = segments.iter().map(String::as_str).collect::<Vec<_>>();
        self.statistics_get_raw(&segments, &pairs, format.media_type(), true)
            .await
    }

    /// Run 1 to 10 statistics reads in one request. The answer is
    /// `{"results": [...]}` in request order; each result holds the read's
    /// own status and either its `document` or its `problem`. It changes no
    /// state, so it is sent once and never resent.
    pub async fn statistics_batch_read(
        &self,
        reads: &[BRegStatisticsRead],
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        if reads.is_empty() || reads.len() > MAX_STATISTICS_BATCH_READS {
            return Err(invalid("a statistics batch carries 1 to 10 reads"));
        }
        for read in reads {
            read.validate()?;
        }
        let body = serde_json::to_vec(&BatchReadBody { reads })
            .map_err(|_| invalid("the statistics batch request is invalid"))?;
        self.statistics_post_unkeyed_json(&["v1", "statistics:batch-read"], &[], body)
            .await
    }

    /// Explicitly compute and persist one release version. A publication whose
    /// outcome is unknown is resent identically under the same idempotency
    /// key, at most as many times as the configured mutation retry count.
    pub async fn statistics_publish(
        &self,
        dataset: &str,
        period: &str,
        status: BRegReleaseStatus,
        access_profile: &str,
        idempotency_key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_dataset(dataset)?;
        validate_period(period)?;
        let pairs = access_profile_query(Some(access_profile))?;
        let body = serde_json::to_vec(&PublishBody { status })
            .map_err(|_| invalid("the statistics publish request is invalid"))?;
        self.statistics_post_json(
            &["v1", "statistics", dataset, "releases", period, "versions"],
            &pairs,
            body,
            idempotency_key,
            StatusCode::CREATED,
        )
        .await
    }

    /// Compute the release document a publication would store now, with the
    /// reason for each suppressed cell, without storing anything. It changes
    /// no state and takes no idempotency key, so it is sent once and never
    /// resent.
    pub async fn statistics_release_dry_run(
        &self,
        dataset: &str,
        period: &str,
        status: BRegReleaseStatus,
        access_profile: &str,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_dataset(dataset)?;
        validate_period(period)?;
        let pairs = access_profile_query(Some(access_profile))?;
        let body = serde_json::to_vec(&PublishBody { status })
            .map_err(|_| invalid("the statistics release dry run request is invalid"))?;
        self.statistics_post_unkeyed_json(
            &[
                "v1",
                "statistics",
                dataset,
                "releases",
                period,
                "versions:dry-run",
            ],
            &pairs,
            body,
        )
        .await
    }

    /// Withdraw one version with a closed reason code. A withdrawal whose
    /// outcome is unknown is resent identically under the same idempotency
    /// key, at most as many times as the configured mutation retry count.
    pub async fn statistics_withdraw(
        &self,
        dataset: &str,
        period: &str,
        version: u64,
        reason: BRegWithdrawalReason,
        access_profile: &str,
        idempotency_key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_dataset(dataset)?;
        validate_period(period)?;
        if version == 0 || version > i64::MAX as u64 {
            return Err(invalid("the statistics release version is invalid"));
        }
        let pairs = access_profile_query(Some(access_profile))?;
        let body = serde_json::to_vec(&WithdrawalBody { reason })
            .map_err(|_| invalid("the statistics withdrawal request is invalid"))?;
        self.statistics_post_json(
            &[
                "v1",
                "statistics",
                dataset,
                "releases",
                period,
                "versions",
                &version.to_string(),
                "withdrawal",
            ],
            &pairs,
            body,
            idempotency_key,
            StatusCode::OK,
        )
        .await
    }
}

fn range_query(
    from: Option<&str>,
    to: Option<&str>,
) -> Result<Vec<(String, String)>, BaseRegistryClientError> {
    let mut pairs = Vec::with_capacity(2);
    if let Some(from) = from {
        validate_period(from)?;
        pairs.push(("from".to_owned(), from.to_owned()));
    }
    if let Some(to) = to {
        validate_period(to)?;
        pairs.push(("to".to_owned(), to.to_owned()));
    }
    Ok(pairs)
}

fn validate_version(version: u64) -> Result<(), BaseRegistryClientError> {
    if version == 0 || version > i64::MAX as u64 {
        return Err(invalid("the statistics release version is invalid"));
    }
    Ok(())
}

fn refuse_shorthand_csv(format: BRegStatisticsFormat) -> Result<(), BaseRegistryClientError> {
    if format == BRegStatisticsFormat::Csv {
        return Err(invalid(
            "CSV statistics reads require a table; use statistics_read with a table",
        ));
    }
    Ok(())
}

fn validate_definition_digest(digest: &str) -> Result<(), BaseRegistryClientError> {
    let valid = digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !valid {
        return Err(invalid("the statistics definition digest is invalid"));
    }
    Ok(())
}

fn validate_table(table: &str) -> Result<(), BaseRegistryClientError> {
    if table == STATISTICS_TOTAL_TABLE {
        return Ok(());
    }
    let parts: Vec<&str> = table.split('.').collect();
    let distinct: std::collections::BTreeSet<&str> = parts.iter().copied().collect();
    let valid = !parts.is_empty()
        && distinct.len() == parts.len()
        && parts
            .iter()
            .all(|part| crate::client::valid_breg_identifier(part));
    if !valid {
        return Err(invalid("the statistics table identifier is invalid"));
    }
    Ok(())
}

fn table_contains_dimension(table: &str, field: &str) -> bool {
    table != STATISTICS_TOTAL_TABLE && table.split('.').any(|segment| segment == field)
}

/// A `measure` list names identifiers; a `dimension.{field}` list names codes,
/// which the server checks against the declared domain. Neither may repeat an
/// entry or carry the comma the query uses to join them; an empty `measure`
/// list selects no measure. `_T` is not a selectable code.
fn validate_selected(entries: &[String], identifiers: bool) -> Result<(), BaseRegistryClientError> {
    let distinct = entries.iter().collect::<std::collections::BTreeSet<_>>();
    let valid = entries.len() <= MAX_STATISTICS_SELECTED_CODES
        && distinct.len() == entries.len()
        && entries.iter().all(|entry| {
            if identifiers {
                crate::client::valid_breg_identifier(entry)
            } else {
                !entry.is_empty()
                    && entry != "_T"
                    && entry.len() <= MAX_SELECTED_CODE_BYTES
                    && !entry.contains(',')
                    && !entry.chars().any(char::is_control)
            }
        });
    if !valid {
        return Err(invalid("the statistics cell selection is invalid"));
    }
    Ok(())
}

fn validate_dataset(dataset: &str) -> Result<(), BaseRegistryClientError> {
    validate_breg_identifier(dataset, "the statistical dataset identifier is invalid")
}

fn validate_period(period: &str) -> Result<(), BaseRegistryClientError> {
    let bytes = period.as_bytes();
    let valid = bytes.len() <= MAX_PERIOD_CODE_BYTES
        && parse_ascii_decimal(bytes.get(..4).unwrap_or_default())
            .filter(|year| (1..=9999).contains(year))
            .is_some_and(|year| match bytes.len() {
                4 => year < 9999,
                7 if bytes[4] == b'-' && bytes[5] == b'Q' => parse_ascii_decimal(&bytes[6..])
                    .filter(|quarter| (1..=4).contains(quarter))
                    .is_some_and(|quarter| year < 9999 || quarter < 4),
                7 if bytes[4] == b'-' => parse_ascii_decimal(&bytes[5..])
                    .filter(|month| (1..=12).contains(month))
                    .is_some_and(|month| year < 9999 || month < 12),
                10 if bytes[4] == b'-' && bytes[7] == b'-' => {
                    let month = parse_ascii_decimal(&bytes[5..7])
                        .and_then(|month| u8::try_from(month).ok())
                        .and_then(|month| Month::try_from(month).ok());
                    let day =
                        parse_ascii_decimal(&bytes[8..]).and_then(|day| u8::try_from(day).ok());
                    match (month, day) {
                        (Some(month), Some(day)) => {
                            Date::from_calendar_date(year as i32, month, day).is_ok()
                                && !(year == 9999 && month == Month::December && day == 31)
                        }
                        _ => false,
                    }
                }
                _ => false,
            });
    if !valid {
        return Err(invalid("the statistics period code is invalid"));
    }
    Ok(())
}

fn parse_ascii_decimal(bytes: &[u8]) -> Option<u32> {
    (!bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)).then(|| {
        bytes
            .iter()
            .fold(0_u32, |value, byte| value * 10 + u32::from(byte - b'0'))
    })
}

fn validate_release_cursor(token: &str) -> Result<(), BaseRegistryClientError> {
    if token.is_empty() || token.len() > MAX_SKIP_TOKEN_BYTES || token.chars().any(char::is_control)
    {
        return Err(invalid("the statistics release continuation is invalid"));
    }
    Ok(())
}

fn invalid(reason: &'static str) -> BaseRegistryClientError {
    BaseRegistryClientError::invalid_request(reason)
}

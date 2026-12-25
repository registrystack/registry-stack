// SPDX-License-Identifier: Apache-2.0
//! Pure statistical-dataset periods, aggregation, disclosure, and representations.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, Duration, NaiveDate};
use registry_platform_canonical_json::canonicalize_json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::contract::FieldTypeSource;

pub const MAX_CELLS_PER_RESPONSE: usize = 10_000;
pub const MAX_PERIODS_PER_READ: usize = 366;
pub const TOTAL_CODE: &str = "_T";
pub const UNKNOWN_CODE: &str = "_U";
pub const STATISTICS_DOCUMENT_FORMAT_V2: &str = "id.registrystack.org/formats/breg/statistics/v2";
pub const TOTAL_TABLE_ID: &str = "_total";

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeriodGranularity {
    Day,
    Month,
    Quarter,
    Year,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeriodKind {
    Flow,
    Stock,
}

/// How a release protects the values it states.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(
    tag = "method",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum DisclosureMethod {
    /// `minimum_count` applies to the distinct contributors of a cell, as
    /// `contributor` defines them, for every measure.
    MinimumCountAndRounding {
        minimum_count: u64,
        rounding_base: u64,
        /// A model sealed before the contributor was required carries
        /// none. It counted Records, which is what `each-record` states.
        #[serde(default = "sealed_without_a_contributor")]
        contributor: Contributor,
    },
    ExactPublicValues,
}

fn sealed_without_a_contributor() -> Contributor {
    Contributor::EachRecord
}

impl DisclosureMethod {
    /// The method name a release document states.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MinimumCountAndRounding { .. } => "minimum-count-and-rounding",
            Self::ExactPublicValues => "exact-public-values",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Period {
    pub code: String,
    pub start: NaiveDate,
    pub end: NaiveDate,
    pub reference_date: NaiveDate,
    pub ended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimensionDomain {
    pub field: String,
    pub vocabulary: String,
    pub codes: Vec<String>,
    pub include_unknown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupedCell {
    pub period: String,
    pub codes: Vec<String>,
    /// One value per declared measure, in declaration order.
    pub values: Vec<Option<CellValue>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    Exact,
    Suppressed,
    Rounded,
    /// The measure has no value for this cell, and nothing is withheld: a mean
    /// or percentile over no values, or a ratio over a zero denominator.
    #[serde(rename = "not-applicable")]
    NotApplicable,
}

/// The value of one cell. A count is a JSON integer; any other measure is a
/// decimal string, which keeps every digit the database computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CellValue {
    Count(u64),
    Decimal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cell {
    pub period: String,
    pub dimensions: BTreeMap<String, String>,
    /// The id of the declared measure this cell reports.
    pub measure: String,
    pub value: Option<CellValue>,
    pub status: CellStatus,
}

/// One table of a statistics document: a named grouping of dimensions and its
/// cells, where each cell carries only this table's dimensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticsTable {
    pub id: String,
    pub dimensions: Vec<String>,
    pub cells: Vec<Cell>,
}

/// The stable identifier for a table over `dimensions` (in declared order), or
/// `_total` for the table with no dimensions.
pub fn table_id(dimensions: &[String]) -> String {
    if dimensions.is_empty() {
        TOTAL_TABLE_ID.to_owned()
    } else {
        dimensions.join(".")
    }
}

/// Every table grouping of `dimensions` in canonical order: more dimensions
/// first, then by the declared positions of the dimensions.
pub fn cube_table_specs(dimensions: &[String]) -> Vec<(String, Vec<String>)> {
    fn combinations(
        n: usize,
        k: usize,
        start: usize,
        current: &mut Vec<usize>,
        out: &mut Vec<Vec<usize>>,
    ) {
        if current.len() == k {
            out.push(current.clone());
            return;
        }
        let remaining = k - current.len();
        for index in start..=(n - remaining) {
            current.push(index);
            combinations(n, k, index + 1, current, out);
            current.pop();
        }
    }

    let n = dimensions.len();
    let mut specs = Vec::with_capacity(1_usize.checked_shl(n as u32).unwrap_or(0));
    for k in (0..=n).rev() {
        let mut subsets = Vec::new();
        combinations(n, k, 0, &mut Vec::with_capacity(k), &mut subsets);
        for subset in subsets {
            let fields: Vec<String> = subset
                .into_iter()
                .map(|index| dimensions[index].clone())
                .collect();
            let id = table_id(&fields);
            specs.push((id, fields));
        }
    }
    specs
}

/// Group flat cube cells (where totals carry `_T`) into one table per subset of
/// `dimensions` in canonical table order. Each cell keeps only its own table's
/// dimensions, `_T` is removed, and cell order within each table preserves the
/// cube's order.
pub fn group_cube_cells(
    dimensions: &[String],
    cells: Vec<Cell>,
) -> Result<Vec<StatisticsTable>, StatisticsError> {
    let grouped = group_cube_cells_with_positions(dimensions, cells)?;
    Ok(grouped.tables)
}

/// Group flat cube cells into canonical tables and map each flat-cube
/// suppression to its `(table, cell)` location, ordered by table order then
/// cell index within the table.
pub fn group_cube_cells_with_suppressions(
    dimensions: &[String],
    cells: Vec<Cell>,
    cube_suppressions: &[CubeCellSuppression],
) -> Result<(Vec<StatisticsTable>, Vec<CellSuppression>), StatisticsError> {
    let grouped = group_cube_cells_with_positions(dimensions, cells)?;
    let tables = grouped.tables;
    let positions = grouped.positions;
    let mut mapped = Vec::with_capacity(cube_suppressions.len());
    for suppression in cube_suppressions {
        let &(table_index, cell_index) =
            positions
                .get(suppression.cell)
                .ok_or(StatisticsError::InvalidDocument(
                    "suppression index exceeds cube cell count",
                ))?;
        mapped.push((table_index, cell_index, suppression.reason));
    }
    mapped.sort_by_key(|&(table_index, cell_index, _)| (table_index, cell_index));
    let suppressions = mapped
        .into_iter()
        .map(|(table_index, cell, reason)| CellSuppression {
            table: tables[table_index].id.clone(),
            cell,
            reason,
        })
        .collect();
    Ok((tables, suppressions))
}

pub(crate) struct GroupedCubeCells {
    pub(crate) tables: Vec<StatisticsTable>,
    pub(crate) positions: Vec<(usize, usize)>,
}

/// Group flat cube cells into canonical tables, also returning for each input
/// cube cell index its `(table_index, cell_index_within_table)` destination.
pub(crate) fn group_cube_cells_with_positions(
    dimensions: &[String],
    cells: Vec<Cell>,
) -> Result<GroupedCubeCells, StatisticsError> {
    if dimensions.len() > MAX_ANCESTOR_DIMENSIONS {
        return Err(StatisticsError::InvalidDocument(
            "too many dimensions to group into tables",
        ));
    }
    let specs = cube_table_specs(dimensions);
    let mut table_index_by_id = BTreeMap::new();
    let mut tables = Vec::with_capacity(specs.len());
    for (index, (id, fields)) in specs.into_iter().enumerate() {
        table_index_by_id.insert(id.clone(), index);
        tables.push(StatisticsTable {
            id,
            dimensions: fields,
            cells: Vec::new(),
        });
    }
    let mut positions = Vec::with_capacity(cells.len());
    for cell in cells {
        if cell.dimensions.len() != dimensions.len() {
            return Err(StatisticsError::InvalidDocument(
                "each cube cell must carry every declared dimension",
            ));
        }
        let mut active_fields = Vec::with_capacity(dimensions.len());
        let mut table_dimensions = BTreeMap::new();
        for field in dimensions {
            let Some(code) = cell.dimensions.get(field) else {
                return Err(StatisticsError::InvalidDocument(
                    "each cube cell must carry every declared dimension",
                ));
            };
            if code != TOTAL_CODE {
                active_fields.push(field.clone());
                table_dimensions.insert(field.clone(), code.clone());
            }
        }
        let id = table_id(&active_fields);
        let &table_index = table_index_by_id
            .get(&id)
            .ok_or(StatisticsError::InvalidDocument(
                "cube cell did not match a declared table",
            ))?;
        let cell_index = tables[table_index].cells.len();
        tables[table_index].cells.push(Cell {
            period: cell.period,
            dimensions: table_dimensions,
            measure: cell.measure,
            value: cell.value,
            status: cell.status,
        });
        positions.push((table_index, cell_index));
    }
    Ok(GroupedCubeCells { tables, positions })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStatus {
    Provisional,
    Final,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WithdrawalReason {
    ComputationError,
    SourceDataError,
    DisclosureRisk,
}

/// One declared measure: its local id and how its value is computed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Measure {
    /// The number of unit Records in the population.
    Count { id: String },
    /// The sum of a field over the records that have a value for it, with
    /// `scale` fractional digits.
    Sum {
        id: String,
        field: String,
        scale: u8,
    },
    /// The mean of a field over the records that have a value for it, rounded
    /// half away from zero to `scale` fractional digits.
    Mean {
        id: String,
        field: String,
        scale: u8,
    },
    /// The number of distinct values of a `reference` field among the records
    /// that have a value for it.
    DistinctCount { id: String, field: String },
    /// The value of the `numerator` measure over the `denominator` measure, both
    /// of the same dataset, rounded half away from zero to `scale` fractional
    /// digits. A zero denominator gives no value.
    Ratio {
        id: String,
        numerator: String,
        denominator: String,
        scale: u8,
    },
    /// The `percentile` (1 to 99) of a field over the records that have a value
    /// for it, by Hyndman and Fan definition 2, rounded half away from zero to
    /// `scale` fractional digits.
    Percentile {
        id: String,
        field: String,
        percentile: u8,
        scale: u8,
    },
}

impl Measure {
    pub fn id(&self) -> &str {
        match self {
            Self::Count { id }
            | Self::Sum { id, .. }
            | Self::Mean { id, .. }
            | Self::DistinctCount { id, .. }
            | Self::Ratio { id, .. }
            | Self::Percentile { id, .. } => id,
        }
    }

    /// True when a total of this measure is computed from the cells' values:
    /// a count adds up across the cells, a sum and a mean are computed from the
    /// cells' sums and counts, and a ratio from its operands' cell values. A
    /// distinct count and a percentile are not: the owners of two districts are
    /// not the sum of each district's owners, and the median of a country is
    /// not a function of its districts' medians, so a dataset that declares one
    /// computes its totals over the records.
    pub fn is_additive(&self) -> bool {
        !matches!(self, Self::DistinctCount { .. } | Self::Percentile { .. })
    }

    /// True for a measure whose value is a whole number of records or values,
    /// which a minimum-count-and-rounding release suppresses and rounds.
    pub fn is_count_like(&self) -> bool {
        matches!(self, Self::Count { .. } | Self::DistinctCount { .. })
    }

    /// True for a sum.
    pub fn is_sum(&self) -> bool {
        matches!(self, Self::Sum { .. })
    }

    /// The value of a cell no record falls into: a count, a distinct count and
    /// a sum are zero, and a mean, a ratio and a percentile have none.
    fn empty_value(&self) -> Option<CellValue> {
        match self {
            Self::Count { .. } | Self::DistinctCount { .. } => Some(CellValue::Count(0)),
            Self::Sum { scale, .. } => Some(CellValue::Decimal(zero_decimal(*scale))),
            Self::Mean { .. } | Self::Ratio { .. } | Self::Percentile { .. } => None,
        }
    }

    /// True when `value` is a value this measure can report.
    fn admits(&self, value: &Option<CellValue>) -> bool {
        match (self, value) {
            (Self::Count { .. } | Self::DistinctCount { .. }, Some(CellValue::Count(_))) => true,
            (
                Self::Sum { scale, .. }
                | Self::Mean { scale, .. }
                | Self::Ratio { scale, .. }
                | Self::Percentile { scale, .. },
                Some(CellValue::Decimal(text)),
            ) => is_decimal_text(text, *scale),
            (Self::Mean { .. } | Self::Ratio { .. } | Self::Percentile { .. }, None) => true,
            _ => false,
        }
    }
}

fn zero_decimal(scale: u8) -> String {
    if scale == 0 {
        "0".to_owned()
    } else {
        format!("0.{}", "0".repeat(usize::from(scale)))
    }
}

/// True when `text` is a plain decimal, `-?(0|[1-9][0-9]*)(\.[0-9]+)?`, with
/// exactly `scale` fractional digits.
pub fn is_decimal_text(text: &str, scale: u8) -> bool {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (integer, fraction) = match unsigned.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction)),
        None => (unsigned, None),
    };
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    !integer.is_empty()
        && digits(integer)
        && (integer == "0" || !integer.starts_with('0'))
        && match fraction {
            Some(fraction) => {
                usize::from(scale) > 0 && fraction.len() == usize::from(scale) && digits(fraction)
            }
            None => scale == 0,
        }
}

/// The most characters a sum, mean or percentile over a field of `field_type` can
/// take as a decimal string: every digit, the point when there are fractional digits, and
/// the sign. A count, and a field that is not `int64` or `decimal`, has none.
///
/// - A sum adds at most 10^19 values (one per record, bounded by an `int64` row
///   count), so it gains 19 integer digits over the field's `p - s` (19 for
///   `int64`) and keeps the field's `s` fractional digits.
/// - A mean or percentile never exceeds the field's largest value in magnitude, so
///   it keeps the field's integer digits (at least one, the zero of a value below
///   one), plus one when a scale below the field's rounds 99.99 up to 100, and has
///   the measure's `scale` fractional digits.
///
/// A ratio has no field; [`maximum_measure_characters`] bounds it.
///
/// The compiler sizes its byte bound with this, and the runtime refuses a value
/// longer than it.
pub fn maximum_decimal_characters(
    measure: &Measure,
    field_type: &FieldTypeSource,
) -> Option<usize> {
    let (integer_digits, field_scale) = match field_type {
        FieldTypeSource::Int64 => (19_usize, 0_usize),
        FieldTypeSource::Decimal {
            precision, scale, ..
        } => (
            // PostgreSQL prints the zero of a value below one.
            usize::from(*precision)
                .saturating_sub(usize::from(*scale))
                .max(1),
            usize::from(*scale),
        ),
        _ => return None,
    };
    let (extra_integer_digits, scale) = match measure {
        Measure::Count { .. } | Measure::DistinctCount { .. } | Measure::Ratio { .. } => {
            return None
        }
        Measure::Sum { scale, .. } => (19, usize::from(*scale)),
        Measure::Mean { scale, .. } | Measure::Percentile { scale, .. } => (
            usize::from(usize::from(*scale) < field_scale),
            usize::from(*scale),
        ),
    };
    let point = usize::from(scale > 0);
    Some(integer_digits + extra_integer_digits + scale + point + 1)
}

/// The most characters `measure` can take as a decimal string, whatever its
/// type: [`maximum_decimal_characters`] for a sum, mean or percentile, and for a
/// ratio a bound from its operands, found among `measures`. `field_type` gives
/// the type of a unit Record field. A count, a distinct count, and a measure
/// whose field or operands cannot be resolved, have none.
///
/// A ratio never exceeds its numerator over the smallest nonzero magnitude of
/// its denominator, which is one unit of the denominator's scale (a count and a
/// distinct count are whole numbers). The quotient gains one integer digit for
/// each fractional digit of the denominator, and one more when rounding carries
/// 99.99 up to 100.
pub fn maximum_measure_characters(
    measure: &Measure,
    measures: &[Measure],
    field_type: &dyn Fn(&str) -> Option<FieldTypeSource>,
) -> Option<usize> {
    let Measure::Ratio {
        numerator,
        denominator,
        scale,
        ..
    } = measure
    else {
        let field = match measure {
            Measure::Sum { field, .. }
            | Measure::Mean { field, .. }
            | Measure::Percentile { field, .. } => field,
            Measure::Count { .. } | Measure::DistinctCount { .. } | Measure::Ratio { .. } => {
                return None
            }
        };
        return maximum_decimal_characters(measure, &field_type(field)?);
    };
    let operand_shape = |id: &str| -> Option<(usize, usize)> {
        let operand = measures.iter().find(|candidate| candidate.id() == id)?;
        match operand {
            Measure::Count { .. } | Measure::DistinctCount { .. } => Some((19, 0)),
            Measure::Sum { field, scale, .. } => {
                let integer_digits = match field_type(field)? {
                    FieldTypeSource::Int64 => 19,
                    FieldTypeSource::Decimal {
                        precision, scale, ..
                    } => usize::from(precision).saturating_sub(usize::from(scale)),
                    _ => return None,
                };
                Some((integer_digits + 19, usize::from(*scale)))
            }
            Measure::Mean { .. } | Measure::Ratio { .. } | Measure::Percentile { .. } => None,
        }
    };
    let (numerator_digits, _) = operand_shape(numerator)?;
    let (_, denominator_scale) = operand_shape(denominator)?;
    let scale = usize::from(*scale);
    Some(numerator_digits + denominator_scale + 1 + scale + usize::from(scale > 0) + 1)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetDocument {
    pub id: String,
    pub unit_type: String,
    /// Declared measures in publication order; every cell names one of them.
    pub measures: Vec<Measure>,
    pub period_kind: PeriodKind,
    pub granularity: PeriodGranularity,
    pub population: String,
    pub definition_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeriodVersionHeader {
    pub version: u64,
    pub status: ReleaseStatus,
    pub content_digest: String,
    pub snapshot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalDocument {
    pub withdrawn_at: String,
    pub reason: WithdrawalReason,
}

/// Complete immutable header returned by release listings and mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseVersionHeader {
    pub dataset: String,
    pub period: String,
    pub version: u64,
    pub status: ReleaseStatus,
    pub snapshot: Option<String>,
    pub computed_at: String,
    pub package_digest: String,
    pub definition_digest: String,
    /// Names the stored document. A withdrawn header carries none: withdrawal
    /// deletes the document, and a digest of it would let a reader confirm
    /// guessed cell values offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawal: Option<WithdrawalDocument>,
}

/// Summary of one dataset definition that has stored releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseDefinitionSummary {
    pub definition_digest: String,
    pub active: bool,
    pub first_period: String,
    pub last_period: String,
    pub releases: u64,
    pub withdrawn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeriodDocument {
    pub code: String,
    pub start: String,
    pub end: String,
    pub reference_date: String,
    pub ended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<PeriodVersionHeader>,
}

impl From<&Period> for PeriodDocument {
    fn from(period: &Period) -> Self {
        Self {
            code: period.code.clone(),
            start: period.start.to_string(),
            end: period.end.to_string(),
            reference_date: period.reference_date.to_string(),
            ended: period.ended,
            version: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DimensionDocument {
    pub field: String,
    pub vocabulary: String,
    pub codes: Vec<String>,
}

/// One vocabulary dimension's member codes as recorded on a release header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCodeList {
    pub vocabulary: String,
    pub codes: Vec<String>,
    pub digest: String,
}

/// SHA-256 digest of the canonical JSON array of `codes`, preserving order.
pub fn code_list_digest(codes: &[String]) -> Result<String, StatisticsError> {
    let value = serde_json::to_value(codes).map_err(|_| StatisticsError::Canonicalization)?;
    let bytes = canonicalize_json(&value).map_err(|_| StatisticsError::Canonicalization)?;
    Ok(format!("sha256:{}", sha256_hex(&bytes)))
}

/// The vocabulary code lists carried by `dataset`, keyed by dimension field id.
/// Boolean dimensions have no code list and are omitted.
pub fn code_lists_for_dataset(
    dataset: &crate::model::CompiledStatisticalDataset,
) -> Result<BTreeMap<String, ReleaseCodeList>, StatisticsError> {
    use crate::model::CompiledStatisticalDimensionDomain;
    let mut lists = BTreeMap::new();
    for dimension in &dataset.dimensions {
        if let CompiledStatisticalDimensionDomain::Vocabulary { vocabulary } = &dimension.domain {
            lists.insert(
                dimension.field.clone(),
                ReleaseCodeList {
                    vocabulary: vocabulary.clone(),
                    codes: dimension.codes.clone(),
                    digest: code_list_digest(&dimension.codes)?,
                },
            );
        }
    }
    Ok(lists)
}

/// The declared dimensions of a compiled dataset, in declaration order.
pub fn dimension_domains(
    dataset: &crate::model::CompiledStatisticalDataset,
) -> Vec<DimensionDomain> {
    use crate::model::CompiledStatisticalDimensionDomain;
    dataset
        .dimensions
        .iter()
        .map(|dimension| DimensionDomain {
            field: dimension.field.clone(),
            vocabulary: match &dimension.domain {
                CompiledStatisticalDimensionDomain::Boolean => "boolean".to_owned(),
                CompiledStatisticalDimensionDomain::Vocabulary { vocabulary } => vocabulary.clone(),
            },
            codes: dimension.codes.clone(),
            include_unknown: dimension.include_unknown,
        })
        .collect()
}

/// The periods a read names, as far as the cells it returns depend on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPeriods<'a> {
    /// A live read; an absent bound is the current period.
    Live {
        from: Option<&'a str>,
        to: Option<&'a str>,
    },
    /// An exact read over ended periods.
    Exact {
        from: Option<&'a str>,
        to: Option<&'a str>,
    },
    /// A released series.
    Series {
        from: Option<&'a str>,
        to: Option<&'a str>,
    },
    /// One release version.
    Release,
}

impl DimensionDomain {
    pub fn document(&self) -> DimensionDocument {
        let mut codes = self.codes.clone();
        if self.include_unknown {
            codes.push(UNKNOWN_CODE.to_owned());
        }
        DimensionDocument {
            field: self.field.clone(),
            vocabulary: self.vocabulary.clone(),
            codes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseDocument {
    pub period: String,
    pub version: u64,
    pub status: ReleaseStatus,
    pub snapshot: Option<String>,
    pub computed_at: String,
    pub package_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveDocument {
    pub evaluated_at: String,
    pub access_profile: String,
}

/// Metadata of an exact read: the ended periods' values as they stand when
/// evaluated, for the caller's profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactDocument {
    pub evaluated_at: String,
    pub access_profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "method",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum DisclosureDocument {
    /// The three members after `totals` are present exactly when the dataset
    /// declares a sum. They state who a value belongs to and which rules
    /// withhold a sum; the percentage of the dominance rule is never stated.
    MinimumCountAndRounding {
        minimum_count: u64,
        rounding_base: u64,
        rounding_rule: String,
        totals: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contributor: Option<Contributor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dominance_rule: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sum_totals: Option<String>,
    },
    ExactPublicValues,
}

/// The `dominanceRule` a release of sums states.
pub const DOMINANCE_RULE: &str = "p-percent";
/// The `sumTotals` a release of sums states.
pub const SUM_TOTALS_RULE: &str = "suppressed-when-containing-a-suppressed-sum";

impl From<DisclosureMethod> for DisclosureDocument {
    fn from(method: DisclosureMethod) -> Self {
        Self::for_release(&method, None)
    }
}

impl DisclosureDocument {
    /// The disclosure a release document states. Every protected release
    /// states its `contributor`; `dominanceRule` and `sumTotals` appear when
    /// the dataset releases a sum under minimum-count-and-rounding.
    pub fn for_release(method: &DisclosureMethod, sums: Option<&SumDisclosure>) -> Self {
        match method {
            DisclosureMethod::MinimumCountAndRounding {
                minimum_count,
                rounding_base,
                contributor,
            } => Self::MinimumCountAndRounding {
                minimum_count: *minimum_count,
                rounding_base: *rounding_base,
                rounding_rule: "nearest-multiple-halves-up".to_owned(),
                totals: "rounded-independently".to_owned(),
                contributor: Some(contributor.clone()),
                dominance_rule: sums.map(|_| DOMINANCE_RULE.to_owned()),
                sum_totals: sums.map(|_| SUM_TOTALS_RULE.to_owned()),
            },
            DisclosureMethod::ExactPublicValues => Self::ExactPublicValues,
        }
    }
}

/// Who stands behind a cell when minimum-count-and-rounding counts
/// contributors, and who a summed value belongs to for the dominance rule.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Contributor {
    /// The value of a `reference` field of the unit record.
    Field { field: String },
    /// Each record is its own contributor.
    EachRecord,
}

/// What a minimum-count-and-rounding release of sums needs beyond
/// `DisclosureMethod`: the percentage of the dominance rule, and which sums
/// are over an `int64` field (rounded) rather than a `decimal` field (exact).
/// The percentage is a secret of the publisher: it appears in no release
/// document.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SumDisclosure {
    /// p of the p% rule, 1 to 100.
    pub dominance_percent: u8,
    /// The ids of the sum measures over an `int64` field.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub integer_sums: BTreeSet<String>,
}

/// True when the dataset computes its totals over the records rather than from
/// its base cells: a measure that is not additive, or a release that counts
/// contributors (a released sum or a contributor field), since contributor
/// counts and largest contributions are not additive either.
pub fn uses_row_cube(measures: &[Measure], releases_contributor_counts: bool) -> bool {
    releases_contributor_counts || measures.iter().any(|measure| !measure.is_additive())
}

/// A canonical statistics document returned by live, exact, release, series,
/// dry-run, and batch-read endpoints, and stored for published releases.
///
/// `format` marks the stored form (`STATISTICS_DOCUMENT_FORMAT_V2`). With
/// `dimensions` (the code lists as used), `tables` and `dataset.measures`, a
/// document states its domain. Inside the domain no cell is absent, a zero is
/// an exact zero and a suppressed cell is present. A series read joins
/// releases: its `dimensions` are the active lists, and each period holds the
/// cells of the list its own release used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticsDocument {
    pub format: String,
    pub dataset: DatasetDocument,
    pub periods: Vec<PeriodDocument>,
    pub dimensions: Vec<DimensionDocument>,
    pub tables: Vec<StatisticsTable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<ReleaseDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact: Option<ExactDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<DisclosureDocument>,
    /// The cell selection a read applied, normalized. Absent from a stored
    /// release and from any read that names no selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<CellFilter>,
}

impl StatisticsDocument {
    /// Total cells across all tables in this document.
    #[must_use]
    pub fn cell_count(&self) -> usize {
        self.tables.iter().map(|table| table.cells.len()).sum()
    }

    /// Look up one table by id.
    #[must_use]
    pub fn table(&self, id: &str) -> Option<&StatisticsTable> {
        self.tables.iter().find(|table| table.id == id)
    }
}

/// The most ids or codes one `measure` or `dimension.{field}` parameter lists.
pub const MAX_SELECTED_CODES: usize = 32;

/// A projection over the tables and cells one statistics read already returns,
/// asked for with `table=`, `measure=`, and `dimension.{field}=`. `table=`
/// keeps one table; `measure=` applies to every table returned; and
/// `dimension.{field}=` requires `table=` and a field of that table. The
/// projection never recomputes a value or forms a total, so every kept cell
/// is byte-equal to a cell of the full answer and a release keeps its
/// disclosure decision. It is echoed as the document's `selection` member,
/// each list in declaration order without repeats.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measure: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dimension: BTreeMap<String, Vec<String>>,
}

/// The query parameter a refused cell selection names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellFilterRefusal {
    /// The requested table is not published by this dataset or document. Its
    /// caller-supplied id is never echoed.
    TableNotPublished,
    Measure,
    /// A declared dimension of the selected table, named by its field id.
    Dimension(String),
    /// A dimension selection without `table`, or a dimension not belonging to
    /// the selected table. Its caller-supplied name is not echoed.
    UnknownDimension,
}

impl CellFilterRefusal {
    pub fn parameter(&self) -> String {
        match self {
            Self::TableNotPublished => "table".to_owned(),
            Self::Measure => "measure".to_owned(),
            Self::Dimension(field) => format!("dimension.{field}"),
            Self::UnknownDimension => "dimension".to_owned(),
        }
    }
}

impl CellFilter {
    /// Read a selection against a compiled dataset's measures and dimensions.
    pub fn for_dataset<'a>(
        dataset: &crate::model::CompiledStatisticalDataset,
        table: Option<&str>,
        measure: Option<&str>,
        dimensions: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, CellFilterRefusal> {
        Self::parse(
            table,
            measure,
            dimensions,
            &dataset.measures,
            &dimension_domains(dataset),
        )
    }

    /// Read `table`, the comma-separated `measure` value, and each
    /// `dimension.{field}` value against a stored document's own tables,
    /// measures, and dimension code lists.
    pub fn for_document<'a>(
        document: &StatisticsDocument,
        table: Option<&str>,
        measure: Option<&str>,
        dimensions: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, CellFilterRefusal> {
        let (table, table_dimensions) = match table {
            Some(requested) => {
                let found = document
                    .tables
                    .iter()
                    .find(|candidate| candidate.id == requested)
                    .ok_or(CellFilterRefusal::TableNotPublished)?;
                (Some(found.id.clone()), Some(found.dimensions.as_slice()))
            }
            None => (None, None),
        };
        let measure = measure
            .map(|value| {
                let declared = document
                    .dataset
                    .measures
                    .iter()
                    .map(Measure::id)
                    .collect::<Vec<_>>();
                select_listed(value, &declared).ok_or(CellFilterRefusal::Measure)
            })
            .transpose()?;
        let mut dimension = BTreeMap::new();
        for (field, value) in dimensions {
            let Some(table_fields) = table_dimensions else {
                return Err(CellFilterRefusal::UnknownDimension);
            };
            if !table_fields.iter().any(|candidate| candidate == field) {
                return Err(CellFilterRefusal::UnknownDimension);
            }
            let doc_dim = document
                .dimensions
                .iter()
                .find(|candidate| candidate.field == field)
                .ok_or(CellFilterRefusal::UnknownDimension)?;
            let declared = doc_dim.codes.iter().map(String::as_str).collect::<Vec<_>>();
            let refused = || CellFilterRefusal::Dimension(doc_dim.field.clone());
            let selected = select_listed(value, &declared).ok_or_else(refused)?;
            if dimension.insert(doc_dim.field.clone(), selected).is_some() {
                return Err(refused());
            }
        }
        Ok(Self {
            table,
            measure,
            dimension,
        })
    }

    /// Read `table`, the comma-separated `measure` value, and each
    /// `dimension.{field}` value against the dataset's declared measures and
    /// dimensions. A dimension selection requires `table` and a field of that
    /// table. A dimension named twice is refused.
    pub fn parse<'a>(
        table: Option<&str>,
        measure: Option<&str>,
        dimensions: impl IntoIterator<Item = (&'a str, &'a str)>,
        measures: &[Measure],
        domains: &[DimensionDomain],
    ) -> Result<Self, CellFilterRefusal> {
        let dim_ids: Vec<String> = domains.iter().map(|domain| domain.field.clone()).collect();
        let (table, table_dimensions) = match table {
            Some(requested) => {
                let (id, fields) = cube_table_specs(&dim_ids)
                    .into_iter()
                    .find(|(id, _)| id == requested)
                    .ok_or(CellFilterRefusal::TableNotPublished)?;
                (Some(id), Some(fields))
            }
            None => (None, None),
        };
        let measure = measure
            .map(|value| {
                let declared = measures.iter().map(Measure::id).collect::<Vec<_>>();
                select_listed(value, &declared).ok_or(CellFilterRefusal::Measure)
            })
            .transpose()?;
        let mut dimension = BTreeMap::new();
        for (field, value) in dimensions {
            let Some(table_fields) = table_dimensions.as_ref() else {
                return Err(CellFilterRefusal::UnknownDimension);
            };
            if !table_fields.iter().any(|candidate| candidate == field) {
                return Err(CellFilterRefusal::UnknownDimension);
            }
            let domain = domains
                .iter()
                .find(|domain| domain.field == field)
                .ok_or(CellFilterRefusal::UnknownDimension)?;
            let codes = domain.document().codes;
            let declared = codes.iter().map(String::as_str).collect::<Vec<_>>();
            let refused = || CellFilterRefusal::Dimension(domain.field.clone());
            let selected = select_listed(value, &declared).ok_or_else(refused)?;
            if dimension.insert(domain.field.clone(), selected).is_some() {
                return Err(refused());
            }
        }
        Ok(Self {
            table,
            measure,
            dimension,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_none() && self.measure.is_none() && self.dimension.is_empty()
    }

    pub fn keeps(&self, cell: &Cell) -> bool {
        self.measure
            .as_ref()
            .is_none_or(|ids| ids.contains(&cell.measure))
            && self.dimension.iter().all(|(field, codes)| {
                cell.dimensions
                    .get(field)
                    .is_some_and(|code| codes.contains(code))
            })
    }

    /// The cells this selection keeps from one period of the dataset. An
    /// empty selection keeps every published cell across all tables. A read of
    /// one table counts only that table's cells.
    pub fn cells_per_period(&self, measures: &[Measure], domains: &[DimensionDomain]) -> usize {
        let measures = self.measure.as_ref().map_or(measures.len(), Vec::len);
        if let Some(target_table) = self.table.as_deref() {
            let dim_ids: Vec<String> = domains.iter().map(|domain| domain.field.clone()).collect();
            let Some((_, table_fields)) = cube_table_specs(&dim_ids)
                .into_iter()
                .find(|(id, _)| id == target_table)
            else {
                return 0;
            };
            return table_fields.iter().fold(measures, |count, field| {
                let Some(domain) = domains.iter().find(|domain| domain.field == *field) else {
                    return 0;
                };
                let codes = self.dimension.get(field).map_or_else(
                    || domain.codes.len() + usize::from(domain.include_unknown),
                    Vec::len,
                );
                count.saturating_mul(codes)
            });
        }
        domains.iter().fold(measures, |count, domain| {
            let codes = domain.codes.len() + usize::from(domain.include_unknown) + 1;
            count.saturating_mul(codes)
        })
    }

    /// Keep the selected table and cells and echo the selection. An empty
    /// selection leaves the document unchanged.
    pub fn apply(&self, document: &mut StatisticsDocument) -> Result<(), CellFilterRefusal> {
        if self.is_empty() {
            return Ok(());
        }
        if let Some(target_table) = self.table.as_deref() {
            if !document.tables.iter().any(|table| table.id == target_table) {
                return Err(CellFilterRefusal::TableNotPublished);
            }
            document.tables.retain(|table| table.id == target_table);
        }
        for table in &mut document.tables {
            table.cells.retain(|cell| self.keeps(cell));
        }
        document.selection = Some(self.clone());
        Ok(())
    }
}

/// The values of one comma-separated parameter in declaration order without
/// repeats, or `None` when one is empty or undeclared or the list is longer
/// than `MAX_SELECTED_CODES`.
fn select_listed(value: &str, declared: &[&str]) -> Option<Vec<String>> {
    let listed = value.split(',').collect::<Vec<_>>();
    if listed.len() > MAX_SELECTED_CODES || listed.iter().any(|item| !declared.contains(item)) {
        return None;
    }
    Some(
        declared
            .iter()
            .filter(|code| listed.contains(code))
            .map(|code| (*code).to_owned())
            .collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalDocument {
    pub bytes: Vec<u8>,
    pub content_digest: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StatisticsError {
    #[error("invalid {granularity:?} period code `{code}`")]
    InvalidPeriodCode {
        granularity: PeriodGranularity,
        code: String,
    },
    #[error("the period range starts after it ends")]
    ReversedPeriodRange,
    #[error("the period range exceeds the {MAX_PERIODS_PER_READ}-period limit")]
    TooManyPeriods,
    #[error("the statistical response exceeds the {MAX_CELLS_PER_RESPONSE}-cell limit")]
    TooManyCells,
    #[error(
        "the statistical dataset `{dataset}` produced a value outside dimension `{dimension}`"
    )]
    UnknownCode { dataset: String, dimension: String },
    #[error("the statistical dataset `{dataset}` produced a row with an invalid dimension count")]
    DimensionCount { dataset: String },
    #[error("the statistical dataset `{dataset}` produced an unknown period")]
    UnknownPeriod { dataset: String },
    #[error("the statistical dataset `{dataset}` produced the same grouped cell more than once")]
    DuplicateGroupedCell { dataset: String },
    #[error("the statistical dataset `{dataset}` produced a total that differs from its cells")]
    InconsistentTotal { dataset: String },
    #[error("the statistical dataset has an invalid dimension domain for `{dimension}`")]
    InvalidDimensionDomain { dimension: String },
    #[error("the statistical dataset `{dataset}` produced a row with the wrong number of values")]
    MeasureValueCount { dataset: String },
    #[error(
        "the statistical dataset `{dataset}` produced an invalid value for measure `{measure}`"
    )]
    InvalidMeasureValue { dataset: String, measure: String },
    #[error("statistical count arithmetic overflowed")]
    CountOverflow,
    #[error("minimumCount and roundingBase must each be at least 2")]
    InvalidDisclosureParameters,
    #[error("the statistics document is structurally invalid: {0}")]
    InvalidDocument(&'static str),
    #[error("the statistics document could not be canonicalized")]
    Canonicalization,
}

pub fn period_for_code(
    granularity: PeriodGranularity,
    code: &str,
    today: NaiveDate,
) -> Result<Period, StatisticsError> {
    let (canonical, start, end) = parse_period_bounds(granularity, code)?;
    let current = start <= today && today < end;
    let reference_date = if current {
        today
    } else {
        end.checked_sub_signed(Duration::days(1))
            .ok_or_else(|| invalid_period(granularity, code))?
    };
    Ok(Period {
        code: canonical,
        start,
        end,
        reference_date,
        ended: end <= today,
    })
}

pub fn current_period(
    granularity: PeriodGranularity,
    today: NaiveDate,
) -> Result<Period, StatisticsError> {
    let code = match granularity {
        PeriodGranularity::Day => today.format("%Y-%m-%d").to_string(),
        PeriodGranularity::Month => today.format("%Y-%m").to_string(),
        PeriodGranularity::Quarter => format!("{:04}-Q{}", today.year(), today.month0() / 3 + 1),
        PeriodGranularity::Year => format!("{:04}", today.year()),
    };
    period_for_code(granularity, &code, today)
}

pub fn period_range(
    granularity: PeriodGranularity,
    from: &str,
    to: &str,
    today: NaiveDate,
) -> Result<Vec<Period>, StatisticsError> {
    let first = period_for_code(granularity, from, today)?;
    let last = period_for_code(granularity, to, today)?;
    if first.start > last.start {
        return Err(StatisticsError::ReversedPeriodRange);
    }
    let mut periods = Vec::new();
    let mut next = first;
    loop {
        if periods.len() == MAX_PERIODS_PER_READ {
            return Err(StatisticsError::TooManyPeriods);
        }
        let done = next.start == last.start;
        let next_start = next.end;
        periods.push(next);
        if done {
            break;
        }
        next = period_for_code(granularity, &code_for_start(granularity, next_start), today)?;
        if next.start > last.start {
            return Err(StatisticsError::ReversedPeriodRange);
        }
    }
    Ok(periods)
}

pub fn build_exact_cells(
    dataset: &str,
    periods: &[Period],
    dimensions: &[DimensionDomain],
    measures: &[Measure],
    grouped: &[GroupedCell],
) -> Result<Vec<Cell>, StatisticsError> {
    validate_dimensions(dimensions)?;
    validate_measures(measures)?;
    let period_codes: BTreeSet<&str> = periods.iter().map(|period| period.code.as_str()).collect();
    let base_codes: Vec<Vec<String>> = dimensions
        .iter()
        .map(|dimension| {
            let mut codes = dimension.codes.clone();
            if dimension.include_unknown {
                codes.push(UNKNOWN_CODE.to_owned());
            }
            codes
        })
        .collect();
    let output_codes: Vec<Vec<String>> = base_codes
        .iter()
        .map(|codes| {
            let mut codes = codes.clone();
            codes.push(TOTAL_CODE.to_owned());
            codes
        })
        .collect();
    let cells_per_period = checked_product(output_codes.iter().map(Vec::len))?;
    let total_cells = cells_per_period
        .checked_mul(measures.len())
        .and_then(|cells| cells.checked_mul(periods.len()))
        .ok_or(StatisticsError::TooManyCells)?;
    if total_cells > MAX_CELLS_PER_RESPONSE {
        return Err(StatisticsError::TooManyCells);
    }

    // The database returns base cells and total cells alike, each a finished value.
    let mut returned = BTreeMap::<(String, Vec<String>), &[Option<CellValue>]>::new();
    for row in grouped {
        if !period_codes.contains(row.period.as_str()) {
            return Err(StatisticsError::UnknownPeriod {
                dataset: dataset.to_owned(),
            });
        }
        if row.codes.len() != dimensions.len() {
            return Err(StatisticsError::DimensionCount {
                dataset: dataset.to_owned(),
            });
        }
        for (index, code) in row.codes.iter().enumerate() {
            if !output_codes[index].contains(code) {
                return Err(StatisticsError::UnknownCode {
                    dataset: dataset.to_owned(),
                    dimension: dimensions[index].field.clone(),
                });
            }
        }
        if row.values.len() != measures.len() {
            return Err(StatisticsError::MeasureValueCount {
                dataset: dataset.to_owned(),
            });
        }
        if let Some((measure, _)) = measures
            .iter()
            .zip(&row.values)
            .find(|(measure, value)| !measure.admits(value))
        {
            return Err(StatisticsError::InvalidMeasureValue {
                dataset: dataset.to_owned(),
                measure: measure.id().to_owned(),
            });
        }
        if returned
            .insert((row.period.clone(), row.codes.clone()), &row.values)
            .is_some()
        {
            return Err(StatisticsError::DuplicateGroupedCell {
                dataset: dataset.to_owned(),
            });
        }
    }

    // A cell the database returned no row for has no records: its measures take
    // their empty value.
    let mut values = BTreeMap::<(String, Vec<String>), Vec<Option<CellValue>>>::new();
    for period in periods {
        for_each_combination(&output_codes, |codes| {
            let row = match returned.get(&(period.code.clone(), codes.clone())) {
                Some(row) => row.to_vec(),
                None => measures.iter().map(Measure::empty_value).collect(),
            };
            values.insert((period.code.clone(), codes), row);
        });
    }
    // Only counts add up across totals; a sum has its own database total and a
    // mean does not add up at all.
    for (index, measure) in measures.iter().enumerate() {
        if !matches!(measure, Measure::Count { .. }) {
            continue;
        }
        let mut counts = BTreeMap::new();
        for (key, row) in &values {
            let Some(CellValue::Count(count)) = row[index] else {
                return Err(StatisticsError::InvalidMeasureValue {
                    dataset: dataset.to_owned(),
                    measure: measure.id().to_owned(),
                });
            };
            counts.insert(key.clone(), count);
        }
        check_totals(dataset, periods, &base_codes, &output_codes, &counts)?;
    }

    let mut cells = Vec::with_capacity(total_cells);
    for period in periods {
        for_each_combination(&output_codes, |codes| {
            let dimensions_map: BTreeMap<String, String> = dimensions
                .iter()
                .zip(&codes)
                .map(|(dimension, code)| (dimension.field.clone(), code.clone()))
                .collect();
            let row = &values[&(period.code.clone(), codes)];
            for (measure, value) in measures.iter().zip(row) {
                cells.push(Cell {
                    period: period.code.clone(),
                    dimensions: dimensions_map.clone(),
                    measure: measure.id().to_owned(),
                    value: value.clone(),
                    status: if value.is_some() {
                        CellStatus::Exact
                    } else {
                        CellStatus::NotApplicable
                    },
                });
            }
        });
    }
    Ok(cells)
}

/// What the release query computes for one cell of a protected release. Never
/// serialized: no document carries it.
///
/// Records with no value for the contributor field form one contributor
/// together, the cautious reading, so an optional contributor field never
/// inflates the count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CellDisclosureInput {
    /// The distinct contributors in the cell (for a sum cell, among the
    /// records with a value for the summed field); `None` when the release
    /// counts records, that is under `each-record` with no sum.
    pub contributors: Option<u64>,
    /// The distinct contributors among all of the cell's records, whatever the
    /// summed field holds; `None` when the release counts records.
    pub cell_contributors: Option<u64>,
    /// For a sum cell, whether the p% rule holds, from
    /// `dominance_predicate_sql`. False for every other measure.
    pub dominant: bool,
}

/// Why a cell was suppressed. Reported to the publisher's dry run, never in a
/// release document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuppressionReason {
    MinimumCount,
    MinimumContributors,
    Dominance,
    ContainsSuppressedSum,
    ContainsSuppressedCount,
}

/// The reason one cube cell, by its flat cube index, was suppressed before
/// grouping into tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CubeCellSuppression {
    pub cell: usize,
    pub reason: SuppressionReason,
}

/// The reason one cell in a table was suppressed, reported to the publisher's
/// dry run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellSuppression {
    pub table: String,
    pub cell: usize,
    pub reason: SuppressionReason,
}

/// The SQL text of the p% dominance rule: the cell's sum `total` is dominated
/// when what remains after its two largest contributions `largest` and
/// `second` is under `percent` per cent of the largest, that is
/// `100 * (T - x1 - x2) < p * x1`. Each argument is a SQL expression; the
/// comparison runs in PostgreSQL `numeric`, which holds a decimal field's
/// precision exactly. Equality is not sensitive.
pub fn dominance_predicate_sql(total: &str, largest: &str, second: &str, percent: &str) -> String {
    format!(
        "(100::numeric * (({total}) - ({largest}) - ({second})) < ({percent})::numeric * ({largest}))"
    )
}

/// Applies minimum-count-and-rounding to every cell of a release that may
/// carry sums and returns why each suppressed cell is suppressed, ordered by
/// cell index. `inputs` has one entry per cell; `integer_sums` names the sum
/// measures over an `int64` field, which are rounded like counts, while the
/// other sums are exact. Each cell takes the first reason that applies:
/// minimum count, contributor minimum, dominance, then containing a suppressed
/// cell. A suppressed sum always withholds the totals that contain it. A
/// suppressed count does so under a contributor field only: under `each-record`
/// a suppressed count is below the minimum, and its totals stay published.
pub fn apply_protected_disclosure(
    cells: &mut [Cell],
    inputs: &[CellDisclosureInput],
    method: &DisclosureMethod,
    measures: &[Measure],
    integer_sums: &BTreeSet<String>,
) -> Result<Vec<CubeCellSuppression>, StatisticsError> {
    let &DisclosureMethod::MinimumCountAndRounding {
        minimum_count,
        rounding_base,
        ref contributor,
    } = method
    else {
        return Ok(Vec::new());
    };
    let counts_withhold_totals = matches!(contributor, Contributor::Field { .. });
    if minimum_count < 2 || rounding_base < 2 {
        return Err(StatisticsError::InvalidDisclosureParameters);
    }
    if inputs.len() != cells.len() {
        return Err(StatisticsError::InvalidDocument(
            "disclosure control needs one input per cell",
        ));
    }
    let sums: BTreeSet<&str> = measures
        .iter()
        .filter(|measure| measure.is_sum())
        .map(Measure::id)
        .collect();
    let mut reasons: Vec<Option<SuppressionReason>> = vec![None; cells.len()];
    let mut primary = Vec::new();
    for (index, (cell, input)) in cells.iter().zip(inputs).enumerate() {
        let is_sum = sums.contains(cell.measure.as_str());
        let below = |contributors: Option<u64>| {
            contributors
                .is_some_and(|contributors| contributors > 0 && contributors < minimum_count)
        };
        let below_contributors = below(input.contributors);
        reasons[index] = if is_sum {
            // A small cell is withheld even when none of its records has a
            // value for the summed field: a zero would say they left it unset.
            if below_contributors || below(input.cell_contributors) {
                Some(SuppressionReason::MinimumContributors)
            } else if input.dominant {
                Some(SuppressionReason::Dominance)
            } else {
                None
            }
        } else {
            let Some(CellValue::Count(value)) = cell.value else {
                return Err(StatisticsError::InvalidDocument(
                    "disclosure control requires exact count cells",
                ));
            };
            if value > 0 && value < minimum_count {
                Some(SuppressionReason::MinimumCount)
            } else if below_contributors {
                Some(SuppressionReason::MinimumContributors)
            } else {
                None
            }
        };
        if reasons[index].is_some() && (is_sum || counts_withhold_totals) {
            primary.push(index);
        }
    }

    // A value withheld for its contributors is recoverable from the totals that
    // contain it, so every such total of the same measure and period goes too.
    // Containment is transitive, so enumerating each primary cell's ancestors
    // once reaches every level.
    let by_key: BTreeMap<(&str, &str, &BTreeMap<String, String>), usize> = cells
        .iter()
        .enumerate()
        .map(|(index, cell)| {
            (
                (
                    cell.period.as_str(),
                    cell.measure.as_str(),
                    &cell.dimensions,
                ),
                index,
            )
        })
        .collect();
    let mut contained = Vec::new();
    for index in primary {
        let cell = &cells[index];
        let open: Vec<&String> = cell
            .dimensions
            .iter()
            .filter(|(_, code)| code.as_str() != TOTAL_CODE)
            .map(|(field, _)| field)
            .collect();
        if open.len() > MAX_ANCESTOR_DIMENSIONS {
            return Err(StatisticsError::InvalidDocument(
                "a withheld cell has more dimensions than a totals check covers",
            ));
        }
        for mask in 1_usize..(1 << open.len()) {
            let mut ancestor = cell.dimensions.clone();
            for (bit, field) in open.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    ancestor.insert((*field).clone(), TOTAL_CODE.to_owned());
                }
            }
            if let Some(found) =
                by_key.get(&(cell.period.as_str(), cell.measure.as_str(), &ancestor))
            {
                contained.push(*found);
            }
        }
    }
    for index in contained {
        let reason = if sums.contains(cells[index].measure.as_str()) {
            SuppressionReason::ContainsSuppressedSum
        } else {
            SuppressionReason::ContainsSuppressedCount
        };
        reasons[index].get_or_insert(reason);
    }

    for (index, (cell, input)) in cells.iter_mut().zip(inputs).enumerate() {
        if reasons[index].is_some() {
            cell.value = None;
            cell.status = CellStatus::Suppressed;
        } else if sums.contains(cell.measure.as_str()) {
            if input.contributors == Some(0) {
                cell.status = CellStatus::Exact;
            } else if integer_sums.contains(&cell.measure) {
                let Some(CellValue::Decimal(text)) = &cell.value else {
                    return Err(StatisticsError::InvalidDocument(
                        "a sum cell carries a decimal string",
                    ));
                };
                let value = parse_whole_number(text)?;
                cell.value = Some(CellValue::Decimal(
                    round_halves_up_wide(value, u128::from(rounding_base))?.to_string(),
                ));
                cell.status = CellStatus::Rounded;
            } else {
                cell.status = CellStatus::Exact;
            }
        } else {
            let Some(CellValue::Count(value)) = cell.value else {
                return Err(StatisticsError::InvalidDocument(
                    "disclosure control requires exact count cells",
                ));
            };
            if value == 0 {
                cell.status = CellStatus::Exact;
            } else {
                cell.value = Some(CellValue::Count(round_halves_up(value, rounding_base)?));
                cell.status = CellStatus::Rounded;
            }
        }
    }
    Ok(reasons
        .iter()
        .enumerate()
        .filter_map(|(cell, reason)| reason.map(|reason| CubeCellSuppression { cell, reason }))
        .collect())
}

/// The most open dimensions of one cell whose totals are enumerated.
const MAX_ANCESTOR_DIMENSIONS: usize = 12;

/// An `int64` sum as a non-negative whole number; a negative or fractional
/// value is an internal error, since the publish path refuses negative inputs
/// before disclosure control runs.
fn parse_whole_number(text: &str) -> Result<u128, StatisticsError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StatisticsError::InvalidDocument(
            "an int64 sum is a non-negative whole number",
        ));
    }
    text.parse().map_err(|_| StatisticsError::CountOverflow)
}

fn round_halves_up_wide(value: u128, base: u128) -> Result<u128, StatisticsError> {
    let quotient = value / base;
    let halfway = base / 2 + base % 2;
    let rounded = if value % base >= halfway {
        quotient
            .checked_add(1)
            .ok_or(StatisticsError::CountOverflow)?
    } else {
        quotient
    };
    rounded
        .checked_mul(base)
        .ok_or(StatisticsError::CountOverflow)
}

pub fn canonical_document(document: &StatisticsDocument) -> Result<Vec<u8>, StatisticsError> {
    validate_document(document)?;
    let value = serde_json::to_value(document).map_err(|_| StatisticsError::Canonicalization)?;
    canonicalize_json(&value).map_err(|_| StatisticsError::Canonicalization)
}

pub fn canonical_document_and_digest(
    document: &StatisticsDocument,
) -> Result<CanonicalDocument, StatisticsError> {
    let bytes = canonical_document(document)?;
    Ok(CanonicalDocument {
        content_digest: format!("sha256:{}", sha256_hex(&bytes)),
        bytes,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("String writes cannot fail");
    }
    encoded
}

/// True when `value` has the `sha256:<64 lowercase hex>` wire form.
#[must_use]
pub fn is_valid_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// A verified stored statistical release document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStoredDocument {
    pub document: StatisticsDocument,
    /// True when the stored bytes were already in the current v2 canonical form.
    pub is_current_format: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyFlatDatasetDocument {
    id: String,
    unit: String,
    measures: Vec<Measure>,
    period_kind: PeriodKind,
    granularity: PeriodGranularity,
    population: String,
    definition_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyFlatStatisticsDocument {
    dataset: LegacyFlatDatasetDocument,
    periods: Vec<PeriodDocument>,
    dimensions: Vec<DimensionDocument>,
    cells: Vec<Cell>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<ReleaseDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    live: Option<LiveDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exact: Option<ExactDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disclosure: Option<DisclosureDocument>,
}

/// Verify stored release `bytes` against `expected_content_digest` and decode
/// them into the current `StatisticsDocument` form.
///
/// A stored document carrying `"format"` is verified directly in the current
/// tabled form. A stored document without `"format"` is verified as a legacy
/// flat-cells document against its stored bytes and digest, then converted into
/// the tabled form through [`group_cube_cells`] and checked as one.
///
/// The legacy form stated a contributor only beside a sum. Its minimum count
/// counted Records, so the converted document states `each-record`, whatever
/// contributor the dataset declares today.
pub fn decode_and_verify_stored_document(
    bytes: &[u8],
    expected_content_digest: &str,
) -> Result<VerifiedStoredDocument, StatisticsError> {
    let raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| StatisticsError::InvalidDocument("not JSON"))?;
    let object = raw.as_object().ok_or(StatisticsError::InvalidDocument(
        "document must be an object",
    ))?;
    if object.contains_key("format") {
        let document: StatisticsDocument = serde_json::from_slice(bytes)
            .map_err(|_| StatisticsError::InvalidDocument("invalid v2 statistics document"))?;
        let canonical = canonical_document_and_digest(&document)?;
        if canonical.bytes != bytes || canonical.content_digest != expected_content_digest {
            return Err(StatisticsError::InvalidDocument(
                "stored document bytes or digest mismatch",
            ));
        }
        return Ok(VerifiedStoredDocument {
            document,
            is_current_format: true,
        });
    }

    let legacy: LegacyFlatStatisticsDocument = serde_json::from_slice(bytes)
        .map_err(|_| StatisticsError::InvalidDocument("invalid legacy flat statistics document"))?;
    let legacy_value =
        serde_json::to_value(&legacy).map_err(|_| StatisticsError::Canonicalization)?;
    let legacy_bytes =
        canonicalize_json(&legacy_value).map_err(|_| StatisticsError::Canonicalization)?;
    let legacy_digest = format!("sha256:{}", sha256_hex(&legacy_bytes));
    if legacy_bytes != bytes || legacy_digest != expected_content_digest {
        return Err(StatisticsError::InvalidDocument(
            "stored legacy document bytes or digest mismatch",
        ));
    }

    let dim_ids: Vec<String> = legacy
        .dimensions
        .iter()
        .map(|dimension| dimension.field.clone())
        .collect();
    let tables = group_cube_cells(&dim_ids, legacy.cells)?;
    let dimensions = legacy
        .dimensions
        .into_iter()
        .map(|dimension| DimensionDocument {
            field: dimension.field,
            vocabulary: dimension.vocabulary,
            codes: dimension
                .codes
                .into_iter()
                .filter(|code| code != TOTAL_CODE)
                .collect(),
        })
        .collect();
    if matches!(
        &legacy.disclosure,
        Some(DisclosureDocument::MinimumCountAndRounding {
            contributor: None,
            dominance_rule: Some(_),
            ..
        })
    ) {
        return Err(StatisticsError::InvalidDocument(
            "a stored sum release must state its contributor",
        ));
    }
    let disclosure = legacy.disclosure.map(|disclosure| match disclosure {
        DisclosureDocument::MinimumCountAndRounding {
            minimum_count,
            rounding_base,
            rounding_rule,
            totals,
            contributor,
            dominance_rule,
            sum_totals,
        } => DisclosureDocument::MinimumCountAndRounding {
            minimum_count,
            rounding_base,
            rounding_rule,
            totals,
            contributor: Some(contributor.unwrap_or(Contributor::EachRecord)),
            dominance_rule,
            sum_totals,
        },
        DisclosureDocument::ExactPublicValues => DisclosureDocument::ExactPublicValues,
    });
    let document = StatisticsDocument {
        format: STATISTICS_DOCUMENT_FORMAT_V2.to_owned(),
        dataset: DatasetDocument {
            id: legacy.dataset.id,
            unit_type: legacy.dataset.unit,
            measures: legacy.dataset.measures,
            period_kind: legacy.dataset.period_kind,
            granularity: legacy.dataset.granularity,
            population: legacy.dataset.population,
            definition_digest: legacy.dataset.definition_digest,
        },
        periods: legacy.periods,
        dimensions,
        tables,
        release: legacy.release,
        live: legacy.live,
        exact: legacy.exact,
        disclosure,
        selection: None,
    };
    validate_document(&document)?;
    Ok(VerifiedStoredDocument {
        document,
        is_current_format: false,
    })
}

pub fn document_csv(document: &StatisticsDocument) -> Result<Vec<u8>, StatisticsError> {
    validate_document(document)?;
    let [table] = document.tables.as_slice() else {
        return Err(StatisticsError::InvalidDocument(
            "CSV output requires exactly one table",
        ));
    };
    let period_by_code: BTreeMap<&str, &PeriodDocument> = document
        .periods
        .iter()
        .map(|period| (period.code.as_str(), period))
        .collect();
    let mut output = Vec::new();
    let mut header = vec![
        "period".to_owned(),
        "periodStart".to_owned(),
        "periodEnd".to_owned(),
    ];
    header.extend(table.dimensions.iter().cloned());
    header.extend([
        "measure".to_owned(),
        "value".to_owned(),
        "status".to_owned(),
    ]);
    write_csv_row(&mut output, &header);
    for cell in &table.cells {
        let period =
            period_by_code
                .get(cell.period.as_str())
                .ok_or(StatisticsError::InvalidDocument(
                    "a cell names a period outside the document",
                ))?;
        let mut row = vec![
            cell.period.clone(),
            period.start.clone(),
            period.end.clone(),
        ];
        for field in &table.dimensions {
            row.push(
                cell.dimensions
                    .get(field)
                    .ok_or(StatisticsError::InvalidDocument(
                        "a cell omits a table dimension",
                    ))?
                    .clone(),
            );
        }
        row.push(cell.measure.clone());
        row.push(match &cell.value {
            Some(CellValue::Count(count)) => count.to_string(),
            Some(CellValue::Decimal(decimal)) => decimal.clone(),
            None => String::new(),
        });
        row.push(
            match cell.status {
                CellStatus::Exact => "exact",
                CellStatus::Suppressed => "suppressed",
                CellStatus::Rounded => "rounded",
                CellStatus::NotApplicable => "not-applicable",
            }
            .to_owned(),
        );
        write_csv_row(&mut output, &row);
    }
    Ok(output)
}

fn parse_period_bounds(
    granularity: PeriodGranularity,
    code: &str,
) -> Result<(String, NaiveDate, NaiveDate), StatisticsError> {
    let invalid = || invalid_period(granularity, code);
    // Query values are untrusted UTF-8. Admit the closed ASCII grammar before
    // slicing, and keep every period and its exclusive end in the wire's
    // four-digit calendar-year domain.
    if code.len() < 4
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'Q'))
        || parse_year(&code[..4]).is_none()
    {
        return Err(invalid());
    }
    let (start, end) = match granularity {
        PeriodGranularity::Day => {
            if code.len() != 10 || code.as_bytes()[4] != b'-' || code.as_bytes()[7] != b'-' {
                return Err(invalid());
            }
            let start = NaiveDate::parse_from_str(code, "%Y-%m-%d").map_err(|_| invalid())?;
            let end = start
                .checked_add_signed(Duration::days(1))
                .ok_or_else(invalid)?;
            (start, end)
        }
        PeriodGranularity::Month => {
            if code.len() != 7 || code.as_bytes().get(4) != Some(&b'-') {
                return Err(invalid());
            }
            let year = parse_year(&code[..4]).ok_or_else(invalid)?;
            let month = code[5..]
                .parse::<u32>()
                .ok()
                .filter(|month| (1..=12).contains(month))
                .ok_or_else(invalid)?;
            let start = NaiveDate::from_ymd_opt(year, month, 1).ok_or_else(invalid)?;
            let (next_year, next_month) = if month == 12 {
                (year.checked_add(1).ok_or_else(invalid)?, 1)
            } else {
                (year, month + 1)
            };
            let end = NaiveDate::from_ymd_opt(next_year, next_month, 1).ok_or_else(invalid)?;
            (start, end)
        }
        PeriodGranularity::Quarter => {
            if code.len() != 7 || &code[4..6] != "-Q" {
                return Err(invalid());
            }
            let year = parse_year(&code[..4]).ok_or_else(invalid)?;
            let quarter = code[6..]
                .parse::<u32>()
                .ok()
                .filter(|quarter| (1..=4).contains(quarter))
                .ok_or_else(invalid)?;
            let month = (quarter - 1) * 3 + 1;
            let start = NaiveDate::from_ymd_opt(year, month, 1).ok_or_else(invalid)?;
            let (next_year, next_month) = if quarter == 4 {
                (year.checked_add(1).ok_or_else(invalid)?, 1)
            } else {
                (year, month + 3)
            };
            let end = NaiveDate::from_ymd_opt(next_year, next_month, 1).ok_or_else(invalid)?;
            (start, end)
        }
        PeriodGranularity::Year => {
            if code.len() != 4 {
                return Err(invalid());
            }
            let year = parse_year(code).ok_or_else(invalid)?;
            let start = NaiveDate::from_ymd_opt(year, 1, 1).ok_or_else(invalid)?;
            let end = NaiveDate::from_ymd_opt(year.checked_add(1).ok_or_else(invalid)?, 1, 1)
                .ok_or_else(invalid)?;
            (start, end)
        }
    };
    if end.year() > 9999 {
        return Err(invalid());
    }
    Ok((code.to_owned(), start, end))
}

fn parse_year(value: &str) -> Option<i32> {
    (value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse::<i32>().ok())
        .flatten()
        .filter(|year| *year >= 1)
}

fn code_for_start(granularity: PeriodGranularity, start: NaiveDate) -> String {
    match granularity {
        PeriodGranularity::Day => start.format("%Y-%m-%d").to_string(),
        PeriodGranularity::Month => start.format("%Y-%m").to_string(),
        PeriodGranularity::Quarter => format!("{:04}-Q{}", start.year(), start.month0() / 3 + 1),
        PeriodGranularity::Year => format!("{:04}", start.year()),
    }
}

fn invalid_period(granularity: PeriodGranularity, code: &str) -> StatisticsError {
    StatisticsError::InvalidPeriodCode {
        granularity,
        code: code.to_owned(),
    }
}

fn validate_dimensions(dimensions: &[DimensionDomain]) -> Result<(), StatisticsError> {
    let mut fields = BTreeSet::new();
    for dimension in dimensions {
        let codes: BTreeSet<&str> = dimension.codes.iter().map(String::as_str).collect();
        if dimension.field.is_empty()
            || !fields.insert(dimension.field.as_str())
            || dimension.codes.is_empty()
            || codes.len() != dimension.codes.len()
            || codes.contains(TOTAL_CODE)
            || codes.contains(UNKNOWN_CODE)
            || dimension.codes.iter().any(|code| code.starts_with('_'))
        {
            return Err(StatisticsError::InvalidDimensionDomain {
                dimension: dimension.field.clone(),
            });
        }
    }
    Ok(())
}

fn validate_measures(measures: &[Measure]) -> Result<(), StatisticsError> {
    let ids: BTreeSet<&str> = measures.iter().map(Measure::id).collect();
    if measures.is_empty() || ids.len() != measures.len() || ids.contains("") {
        return Err(StatisticsError::InvalidDocument(
            "measures must be a non-empty list of unique ids",
        ));
    }
    Ok(())
}

fn checked_product(lengths: impl IntoIterator<Item = usize>) -> Result<usize, StatisticsError> {
    let product = lengths
        .into_iter()
        .try_fold(1_usize, usize::checked_mul)
        .ok_or(StatisticsError::TooManyCells)?;
    if product > MAX_CELLS_PER_RESPONSE {
        Err(StatisticsError::TooManyCells)
    } else {
        Ok(product)
    }
}

fn for_each_combination(domains: &[Vec<String>], mut visit: impl FnMut(Vec<String>)) {
    fn recurse(
        domains: &[Vec<String>],
        index: usize,
        current: &mut Vec<String>,
        visit: &mut dyn FnMut(Vec<String>),
    ) {
        if index == domains.len() {
            visit(current.clone());
            return;
        }
        for code in &domains[index] {
            current.push(code.clone());
            recurse(domains, index + 1, current, visit);
            current.pop();
        }
    }
    recurse(
        domains,
        0,
        &mut Vec::with_capacity(domains.len()),
        &mut visit,
    );
}

/// Every count total must equal the sum of the cells it totals along each total
/// position. The database computes the totals; this guards against a wrong grouping.
fn check_totals(
    dataset: &str,
    periods: &[Period],
    base_codes: &[Vec<String>],
    output_codes: &[Vec<String>],
    values: &BTreeMap<(String, Vec<String>), u64>,
) -> Result<(), StatisticsError> {
    let mut failure = None;
    for period in periods {
        for_each_combination(output_codes, |codes| {
            if failure.is_some() {
                return;
            }
            for (index, code) in codes.iter().enumerate() {
                if code != TOTAL_CODE {
                    continue;
                }
                let mut sum = 0_u64;
                for base in &base_codes[index] {
                    let mut part = codes.clone();
                    part[index].clone_from(base);
                    let value = values
                        .get(&(period.code.clone(), part))
                        .copied()
                        .unwrap_or(0);
                    let Some(next) = sum.checked_add(value) else {
                        failure = Some(StatisticsError::CountOverflow);
                        return;
                    };
                    sum = next;
                }
                let total = values
                    .get(&(period.code.clone(), codes.clone()))
                    .copied()
                    .unwrap_or(0);
                if sum != total {
                    failure = Some(StatisticsError::InconsistentTotal {
                        dataset: dataset.to_owned(),
                    });
                    return;
                }
            }
        });
    }
    failure.map_or(Ok(()), Err)
}

fn round_halves_up(value: u64, base: u64) -> Result<u64, StatisticsError> {
    let quotient = value / base;
    let remainder = value % base;
    let halfway = base / 2 + base % 2;
    let rounded = if remainder >= halfway {
        quotient
            .checked_add(1)
            .ok_or(StatisticsError::CountOverflow)?
    } else {
        quotient
    };
    rounded
        .checked_mul(base)
        .ok_or(StatisticsError::CountOverflow)
}

fn validate_document(document: &StatisticsDocument) -> Result<(), StatisticsError> {
    if document.format != STATISTICS_DOCUMENT_FORMAT_V2 {
        return Err(StatisticsError::InvalidDocument(
            "statistics document format must be the v2 marker",
        ));
    }
    if document.periods.is_empty() {
        return Err(StatisticsError::InvalidDocument(
            "periods must not be empty",
        ));
    }
    if document.periods.len() > MAX_PERIODS_PER_READ {
        return Err(StatisticsError::TooManyPeriods);
    }
    if document.cell_count() > MAX_CELLS_PER_RESPONSE {
        return Err(StatisticsError::TooManyCells);
    }
    if document.tables.is_empty() {
        return Err(StatisticsError::InvalidDocument("tables must not be empty"));
    }
    let metadata = [
        document.release.is_some(),
        document.live.is_some(),
        document.exact.is_some(),
    ];
    if metadata.into_iter().filter(|present| *present).count() > 1 {
        return Err(StatisticsError::InvalidDocument(
            "release, live, and exact metadata are mutually exclusive",
        ));
    }
    if document.exact.is_some() && document.disclosure.is_some() {
        return Err(StatisticsError::InvalidDocument(
            "an exact document carries no disclosure method",
        ));
    }
    if let Some(release) = &document.release {
        if release.version == 0 {
            return Err(StatisticsError::InvalidDocument(
                "release.version must be allocated before canonicalization",
            ));
        }
        if document.periods.len() != 1 || document.periods[0].code != release.period {
            return Err(StatisticsError::InvalidDocument(
                "a release document must contain its one release period",
            ));
        }
        if document.disclosure.is_none() {
            return Err(StatisticsError::InvalidDocument(
                "a release document must state its disclosure method",
            ));
        }
    }
    let period_codes: BTreeSet<&str> = document
        .periods
        .iter()
        .map(|period| period.code.as_str())
        .collect();
    let mut field_positions: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, dimension) in document.dimensions.iter().enumerate() {
        if field_positions
            .insert(dimension.field.as_str(), index)
            .is_some()
        {
            return Err(StatisticsError::InvalidDocument(
                "dimension field ids must be unique",
            ));
        }
        if dimension.codes.iter().any(|code| code == TOTAL_CODE) {
            return Err(StatisticsError::InvalidDocument(
                "dimension codes must not include _T",
            ));
        }
    }
    validate_measures(&document.dataset.measures)?;
    let measures: BTreeMap<&str, &Measure> = document
        .dataset
        .measures
        .iter()
        .map(|measure| (measure.id(), measure))
        .collect();
    if let Some(DisclosureDocument::MinimumCountAndRounding {
        contributor,
        dominance_rule,
        sum_totals,
        ..
    }) = &document.disclosure
    {
        if document
            .dataset
            .measures
            .iter()
            .any(|measure| !measure.is_count_like() && !measure.is_sum())
        {
            return Err(StatisticsError::InvalidDocument(
                "a minimum-count-and-rounding release carries counts, distinct counts and sums only",
            ));
        }
        if contributor.is_none() {
            return Err(StatisticsError::InvalidDocument(
                "a minimum-count-and-rounding release must state its contributor",
            ));
        }
        let declares_sum = document.dataset.measures.iter().any(Measure::is_sum);
        let states_sum_rules = dominance_rule.as_deref() == Some(DOMINANCE_RULE)
            && sum_totals.as_deref() == Some(SUM_TOTALS_RULE);
        let states_no_sum_rules = dominance_rule.is_none() && sum_totals.is_none();
        if (declares_sum && !states_sum_rules) || (!declares_sum && !states_no_sum_rules) {
            return Err(StatisticsError::InvalidDocument(
                "a minimum-count-and-rounding release states sum rules exactly when it carries a sum",
            ));
        }
    }
    let mut previous_order_key: Option<(std::cmp::Reverse<usize>, Vec<usize>)> = None;
    for table in &document.tables {
        let mut positions = Vec::with_capacity(table.dimensions.len());
        for field in &table.dimensions {
            let Some(&position) = field_positions.get(field.as_str()) else {
                return Err(StatisticsError::InvalidDocument(
                    "a table names a dimension the dataset does not declare",
                ));
            };
            if positions.last().is_some_and(|&prior| position <= prior) {
                return Err(StatisticsError::InvalidDocument(
                    "table dimensions must appear in declared order without duplicates",
                ));
            }
            positions.push(position);
        }
        if table.id != table_id(&table.dimensions) {
            return Err(StatisticsError::InvalidDocument(
                "table id must match its dimensions",
            ));
        }
        let order_key = (std::cmp::Reverse(positions.len()), positions);
        if previous_order_key
            .as_ref()
            .is_some_and(|prior| *prior >= order_key)
        {
            return Err(StatisticsError::InvalidDocument(
                "tables must appear in canonical order without duplicates",
            ));
        }
        previous_order_key = Some(order_key);

        let table_fields: BTreeSet<&str> = table.dimensions.iter().map(String::as_str).collect();
        let mut seen_cells = BTreeSet::new();
        for cell in &table.cells {
            validate_cell(
                cell,
                document.exact.is_some(),
                document.disclosure.as_ref(),
                &document.dataset.measures,
                &period_codes,
                &table_fields,
                &measures,
                &mut seen_cells,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_cell<'a>(
    cell: &'a Cell,
    is_exact: bool,
    disclosure: Option<&DisclosureDocument>,
    dataset_measures: &[Measure],
    period_codes: &BTreeSet<&str>,
    expected_fields: &BTreeSet<&str>,
    measures: &BTreeMap<&str, &Measure>,
    seen_cells: &mut BTreeSet<(&'a str, &'a BTreeMap<String, String>, &'a str)>,
) -> Result<(), StatisticsError> {
    if is_exact && matches!(cell.status, CellStatus::Suppressed | CellStatus::Rounded) {
        return Err(StatisticsError::InvalidDocument(
            "an exact document carries no suppressed or rounded cell",
        ));
    }
    match (disclosure, cell.status) {
        (
            Some(DisclosureDocument::ExactPublicValues),
            CellStatus::Suppressed | CellStatus::Rounded,
        ) => {
            return Err(StatisticsError::InvalidDocument(
                "an exact-public-values release carries no suppressed or rounded cell",
            ))
        }
        (Some(DisclosureDocument::MinimumCountAndRounding { .. }), CellStatus::NotApplicable) => {
            return Err(StatisticsError::InvalidDocument(
                "a minimum-count-and-rounding release carries no not-applicable cell",
            ))
        }
        _ => {}
    }
    if matches!(
        disclosure,
        Some(DisclosureDocument::MinimumCountAndRounding { .. })
    ) && cell.status == CellStatus::Rounded
        && matches!(
            dataset_measures
                .iter()
                .find(|measure| measure.id() == cell.measure),
            Some(Measure::Sum { scale, .. }) if *scale != 0
        )
    {
        return Err(StatisticsError::InvalidDocument(
            "a rounded sum is over a whole-number field",
        ));
    }
    if !period_codes.contains(cell.period.as_str()) {
        return Err(StatisticsError::InvalidDocument(
            "a cell names a period outside the document",
        ));
    }
    if cell.dimensions.len() != expected_fields.len()
        || !cell
            .dimensions
            .keys()
            .all(|field| expected_fields.contains(field.as_str()))
    {
        return Err(StatisticsError::InvalidDocument(
            "each cell must carry exactly the expected dimensions",
        ));
    }
    if cell.dimensions.values().any(|code| code == TOTAL_CODE) {
        return Err(StatisticsError::InvalidDocument(
            "table cells must not carry _T",
        ));
    }
    let Some(measure) = measures.get(cell.measure.as_str()) else {
        return Err(StatisticsError::InvalidDocument(
            "a cell names a measure the dataset does not declare",
        ));
    };
    if !seen_cells.insert((&cell.period, &cell.dimensions, &cell.measure)) {
        return Err(StatisticsError::InvalidDocument(
            "a period, dimension combination, and measure appears more than once",
        ));
    }
    match (cell.status, &cell.value) {
        (CellStatus::Suppressed | CellStatus::NotApplicable, None)
        | (CellStatus::Exact | CellStatus::Rounded, Some(_)) => {}
        _ => {
            return Err(StatisticsError::InvalidDocument(
                "cell value and status disagree",
            ))
        }
    }
    if cell.status != CellStatus::Suppressed && !measure.admits(&cell.value) {
        return Err(StatisticsError::InvalidDocument(
            "a cell value does not fit its measure's type and scale",
        ));
    }
    Ok(())
}

fn write_csv_row(output: &mut Vec<u8>, fields: &[String]) {
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        let quote = field
            .as_bytes()
            .iter()
            .any(|byte| matches!(byte, b',' | b'"' | b'\r' | b'\n'));
        if quote {
            output.push(b'"');
            for byte in field.as_bytes() {
                if *byte == b'"' {
                    output.extend_from_slice(b"\"\"");
                } else {
                    output.push(*byte);
                }
            }
            output.push(b'"');
        } else {
            output.extend_from_slice(field.as_bytes());
        }
    }
    output.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod table_grouping_tests {
    use super::*;

    fn test_period() -> Period {
        period_for_code(
            PeriodGranularity::Month,
            "2026-02",
            NaiveDate::from_ymd_opt(2026, 3, 15).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn cube_table_specs_orders_more_dimensions_first_then_declared_positions() {
        let zero = cube_table_specs(&[]);
        assert_eq!(zero, vec![("_total".to_owned(), vec![])]);

        let one = cube_table_specs(&["district".to_owned()]);
        assert_eq!(
            one,
            vec![
                ("district".to_owned(), vec!["district".to_owned()]),
                ("_total".to_owned(), vec![]),
            ]
        );

        let two = cube_table_specs(&["district".to_owned(), "sex".to_owned()]);
        assert_eq!(
            two.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec!["district.sex", "district", "sex", "_total"]
        );

        let three = cube_table_specs(&["z_dim".to_owned(), "a_dim".to_owned(), "m_dim".to_owned()]);
        assert_eq!(
            three.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec![
                "z_dim.a_dim.m_dim",
                "z_dim.a_dim",
                "z_dim.m_dim",
                "a_dim.m_dim",
                "z_dim",
                "a_dim",
                "m_dim",
                "_total",
            ]
        );
    }

    #[test]
    fn group_cube_cells_is_a_disclosure_preserving_bijection_without_total_codes() {
        let period = test_period();
        let domains = vec![
            DimensionDomain {
                field: "district".to_owned(),
                vocabulary: "districts".to_owned(),
                codes: vec!["north".to_owned(), "south".to_owned()],
                include_unknown: true,
            },
            DimensionDomain {
                field: "sex".to_owned(),
                vocabulary: "sexes".to_owned(),
                codes: vec!["f".to_owned(), "m".to_owned()],
                include_unknown: false,
            },
        ];
        let measures = vec![Measure::Count {
            id: "births".to_owned(),
        }];
        let grouped = vec![
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["north".to_owned(), "f".to_owned()],
                values: vec![Some(CellValue::Count(8))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["south".to_owned(), "m".to_owned()],
                values: vec![Some(CellValue::Count(2))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_U".to_owned(), "f".to_owned()],
                values: vec![Some(CellValue::Count(4))],
            },
            // Totals matching the base cells
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["north".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(8))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["south".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(2))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_U".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(4))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "f".to_owned()],
                values: vec![Some(CellValue::Count(12))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "m".to_owned()],
                values: vec![Some(CellValue::Count(2))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(14))],
            },
        ];
        let mut cube = build_exact_cells("births", &[period], &domains, &measures, &grouped)
            .expect("cube builds");
        let inputs = vec![CellDisclosureInput::default(); cube.len()];
        let method = DisclosureMethod::MinimumCountAndRounding {
            minimum_count: 3,
            rounding_base: 5,
            contributor: Contributor::EachRecord,
        };
        apply_protected_disclosure(&mut cube, &inputs, &method, &measures, &BTreeSet::new())
            .expect("disclosure applies");

        let dim_ids: Vec<String> = domains.iter().map(|d| d.field.clone()).collect();
        let tables = group_cube_cells(&dim_ids, cube.clone()).expect("grouping succeeds");

        // Table ids and order
        assert_eq!(
            tables.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            vec!["district.sex", "district", "sex", "_total"]
        );
        // Cell counts: 3*2=6, 3, 2, 1 => total 12 == cube.len()
        assert_eq!(
            tables.iter().map(|t| t.cells.len()).collect::<Vec<_>>(),
            vec![6, 3, 2, 1]
        );
        assert_eq!(
            tables.iter().map(|t| t.cells.len()).sum::<usize>(),
            cube.len()
        );

        // No `_T` appears anywhere in any table, and each cell has only its table's dimensions.
        for table in &tables {
            let expected_keys: BTreeSet<&str> =
                table.dimensions.iter().map(String::as_str).collect();
            for cell in &table.cells {
                let actual_keys: BTreeSet<&str> =
                    cell.dimensions.keys().map(String::as_str).collect();
                assert_eq!(actual_keys, expected_keys);
                assert!(cell.dimensions.values().all(|code| code != TOTAL_CODE));
            }
        }
        // Cell order within district.sex preserves cube order (north/f, north/m, south/f, south/m, _U/f, _U/m).
        let detail_pairs: Vec<(&str, &str)> = tables[0]
            .cells
            .iter()
            .map(|cell| {
                (
                    cell.dimensions["district"].as_str(),
                    cell.dimensions["sex"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            detail_pairs,
            vec![
                ("north", "f"),
                ("north", "m"),
                ("south", "f"),
                ("south", "m"),
                ("_U", "f"),
                ("_U", "m"),
            ]
        );

        // Bijection back to the cube: fill missing declared dimensions with `_T`.
        let mut reconstructed: BTreeMap<(String, BTreeMap<String, String>, String), Cell> =
            BTreeMap::new();
        for table in &tables {
            for cell in &table.cells {
                let mut full_dims = cell.dimensions.clone();
                for field in &dim_ids {
                    full_dims
                        .entry(field.clone())
                        .or_insert_with(|| TOTAL_CODE.to_owned());
                }
                let restored = Cell {
                    period: cell.period.clone(),
                    dimensions: full_dims.clone(),
                    measure: cell.measure.clone(),
                    value: cell.value.clone(),
                    status: cell.status,
                };
                assert!(
                    reconstructed
                        .insert(
                            (cell.period.clone(), full_dims, cell.measure.clone()),
                            restored
                        )
                        .is_none(),
                    "duplicate cell in tables"
                );
            }
        }
        let expected_cube: BTreeMap<(String, BTreeMap<String, String>, String), Cell> = cube
            .into_iter()
            .map(|cell| {
                (
                    (
                        cell.period.clone(),
                        cell.dimensions.clone(),
                        cell.measure.clone(),
                    ),
                    cell,
                )
            })
            .collect();
        assert_eq!(reconstructed, expected_cube);
    }

    #[test]
    fn group_cube_cells_handles_zero_dimensions_as_single_total_table() {
        let period = test_period();
        let measures = vec![Measure::Count {
            id: "births".to_owned(),
        }];
        let grouped = vec![GroupedCell {
            period: "2026-02".to_owned(),
            codes: vec![],
            values: vec![Some(CellValue::Count(7))],
        }];
        let cube = build_exact_cells("births", &[period], &[], &measures, &grouped).unwrap();
        let tables = group_cube_cells(&[], cube).unwrap();
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].id, "_total");
        assert!(tables[0].dimensions.is_empty());
        assert_eq!(tables[0].cells.len(), 1);
        assert!(tables[0].cells[0].dimensions.is_empty());
        assert_eq!(tables[0].cells[0].value, Some(CellValue::Count(7)));
    }

    #[test]
    fn group_cube_cells_with_suppressions_maps_and_orders_by_table_and_cell_index() {
        let period = test_period();
        let domains = vec![
            DimensionDomain {
                field: "district".to_owned(),
                vocabulary: "districts".to_owned(),
                codes: vec!["north".to_owned(), "south".to_owned()],
                include_unknown: false,
            },
            DimensionDomain {
                field: "sex".to_owned(),
                vocabulary: "sexes".to_owned(),
                codes: vec!["f".to_owned(), "m".to_owned()],
                include_unknown: false,
            },
        ];
        let measures = vec![Measure::Count {
            id: "births".to_owned(),
        }];
        let grouped = vec![
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["north".to_owned(), "f".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["south".to_owned(), "m".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["north".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["south".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "f".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "m".to_owned()],
                values: vec![Some(CellValue::Count(1))],
            },
            GroupedCell {
                period: "2026-02".to_owned(),
                codes: vec!["_T".to_owned(), "_T".to_owned()],
                values: vec![Some(CellValue::Count(2))],
            },
        ];
        let mut cube =
            build_exact_cells("births", &[period], &domains, &measures, &grouped).unwrap();
        let inputs = vec![CellDisclosureInput::default(); cube.len()];
        let method = DisclosureMethod::MinimumCountAndRounding {
            minimum_count: 3,
            rounding_base: 5,
            contributor: Contributor::EachRecord,
        };
        let cube_suppressions =
            apply_protected_disclosure(&mut cube, &inputs, &method, &measures, &BTreeSet::new())
                .unwrap();
        let dim_ids: Vec<String> = domains.iter().map(|d| d.field.clone()).collect();
        let (tables, suppressions) =
            group_cube_cells_with_suppressions(&dim_ids, cube, &cube_suppressions).unwrap();

        assert_eq!(suppressions.len(), cube_suppressions.len());
        let expected_order = vec![
            ("district.sex", 0), // north, f
            ("district.sex", 3), // south, m
            ("district", 0),     // north
            ("district", 1),     // south
            ("sex", 0),          // f
            ("sex", 1),          // m
            ("_total", 0),       // total = 2
        ];
        let actual_order: Vec<(&str, usize)> = suppressions
            .iter()
            .map(|s| (s.table.as_str(), s.cell))
            .collect();
        assert_eq!(actual_order, expected_order);
        for s in &suppressions {
            let table = tables.iter().find(|t| t.id == s.table).unwrap();
            assert_eq!(table.cells[s.cell].status, CellStatus::Suppressed);
            assert_eq!(s.reason, SuppressionReason::MinimumCount);
        }
    }

    #[test]
    fn legacy_flat_stored_document_verifies_digest_and_upgrades_to_v2_tables() {
        let legacy_json = serde_json::json!({
            "dataset": {
                "id": "births",
                "unit": "birth",
                "measures": [{"id": "count", "type": "count"}],
                "periodKind": "flow",
                "granularity": "month",
                "population": "active eq true",
                "definitionDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            },
            "periods": [{
                "code": "2026-02",
                "start": "2026-02-01",
                "end": "2026-03-01",
                "referenceDate": "2026-02-28",
                "ended": true
            }],
            "dimensions": [{
                "field": "district",
                "vocabulary": "districts",
                "codes": ["north", "south", "_T"]
            }],
            "cells": [
                {"period": "2026-02", "dimensions": {"district": "north"}, "measure": "count", "value": 5, "status": "rounded"},
                {"period": "2026-02", "dimensions": {"district": "south"}, "measure": "count", "value": null, "status": "suppressed"},
                {"period": "2026-02", "dimensions": {"district": "_T"}, "measure": "count", "value": 5, "status": "rounded"}
            ],
            "release": {
                "period": "2026-02",
                "version": 1,
                "status": "final",
                "snapshot": null,
                "computedAt": "2026-03-01T00:00:00Z",
                "packageDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            },
            "disclosure": {
                "method": "minimum-count-and-rounding",
                "minimumCount": 3,
                "roundingBase": 5,
                "roundingRule": "nearest-multiple-halves-up",
                "totals": "rounded-independently"
            }
        });
        let legacy_bytes = canonicalize_json(&legacy_json).unwrap();
        let legacy_digest = format!("sha256:{}", sha256_hex(&legacy_bytes));

        // The earlier form counted Records under the minimum count, whatever
        // contributor the dataset declares today.
        let verified = decode_and_verify_stored_document(&legacy_bytes, &legacy_digest)
            .expect("legacy document verifies and upgrades");
        assert!(!verified.is_current_format);
        let doc = verified.document;
        assert_eq!(doc.format, STATISTICS_DOCUMENT_FORMAT_V2);
        assert_eq!(doc.dataset.unit_type, "birth");
        assert_eq!(doc.dimensions[0].codes, vec!["north", "south"]);
        assert_eq!(doc.tables.len(), 2);
        assert_eq!(doc.tables[0].id, "district");
        assert_eq!(doc.tables[0].cells.len(), 2);
        assert_eq!(doc.tables[1].id, "_total");
        assert_eq!(doc.tables[1].cells.len(), 1);
        assert!(doc.tables[1].cells[0].dimensions.is_empty());
        assert_eq!(
            doc.disclosure,
            Some(DisclosureDocument::MinimumCountAndRounding {
                minimum_count: 3,
                rounding_base: 5,
                rounding_rule: "nearest-multiple-halves-up".to_owned(),
                totals: "rounded-independently".to_owned(),
                contributor: Some(Contributor::EachRecord),
                dominance_rule: None,
                sum_totals: None,
            })
        );

        // Wrong digest fails closed.
        assert!(decode_and_verify_stored_document(
            &legacy_bytes,
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        )
        .is_err());

        // A stored sum release named its contributor. One that does not is
        // refused, never relabelled.
        let mut sum_json = legacy_json.clone();
        sum_json["dataset"]["measures"] = serde_json::json!([
            {"type": "count", "id": "count"},
            {"type": "sum", "id": "amount", "field": "amount", "scale": 0}
        ]);
        sum_json["disclosure"]["dominanceRule"] = serde_json::json!(DOMINANCE_RULE);
        sum_json["disclosure"]["sumTotals"] = serde_json::json!(SUM_TOTALS_RULE);
        let sum_bytes = canonicalize_json(&sum_json).unwrap();
        let sum_digest = format!("sha256:{}", sha256_hex(&sum_bytes));
        assert_eq!(
            decode_and_verify_stored_document(&sum_bytes, &sum_digest),
            Err(StatisticsError::InvalidDocument(
                "a stored sum release must state its contributor"
            ))
        );

        // Single-table CSV works on one selected table and omits `_T`.
        let mut single = doc.clone();
        single.tables.retain(|t| t.id == "district");
        let csv = String::from_utf8(document_csv(&single).unwrap()).unwrap();
        assert_eq!(
            csv,
            "period,periodStart,periodEnd,district,measure,value,status\r\n2026-02,2026-02-01,2026-03-01,north,count,5,rounded\r\n2026-02,2026-02-01,2026-03-01,south,count,,suppressed\r\n"
        );

        // Multi-table document cannot be rendered directly to CSV.
        assert!(document_csv(&doc).is_err());

        // `_total` CSV has no dimension columns.
        let mut total_only = doc;
        total_only.tables.retain(|t| t.id == "_total");
        let total_csv = String::from_utf8(document_csv(&total_only).unwrap()).unwrap();
        assert_eq!(
            total_csv,
            "period,periodStart,periodEnd,measure,value,status\r\n2026-02,2026-02-01,2026-03-01,count,5,rounded\r\n"
        );
    }

    #[test]
    fn cell_filter_requires_table_for_dimensions_refuses_total_code_and_counts_single_table() {
        let domains = vec![
            DimensionDomain {
                field: "district".to_owned(),
                vocabulary: "districts".to_owned(),
                codes: vec!["north".to_owned(), "south".to_owned()],
                include_unknown: true,
            },
            DimensionDomain {
                field: "sex".to_owned(),
                vocabulary: "sexes".to_owned(),
                codes: vec!["f".to_owned(), "m".to_owned()],
                include_unknown: false,
            },
        ];
        let measures = vec![
            Measure::Count {
                id: "births".to_owned(),
            },
            Measure::Count {
                id: "live".to_owned(),
            },
        ];

        // Unknown table -> TableNotPublished.
        assert_eq!(
            CellFilter::parse(Some("nonexistent"), None, [], &measures, &domains),
            Err(CellFilterRefusal::TableNotPublished)
        );
        // Dimension without table -> UnknownDimension.
        assert_eq!(
            CellFilter::parse(None, None, [("district", "north")], &measures, &domains),
            Err(CellFilterRefusal::UnknownDimension)
        );
        // Dimension not in selected table -> UnknownDimension.
        assert_eq!(
            CellFilter::parse(
                Some("sex"),
                None,
                [("district", "north")],
                &measures,
                &domains
            ),
            Err(CellFilterRefusal::UnknownDimension)
        );
        // Dimension on `_total` -> UnknownDimension.
        assert_eq!(
            CellFilter::parse(
                Some("_total"),
                None,
                [("district", "north")],
                &measures,
                &domains
            ),
            Err(CellFilterRefusal::UnknownDimension)
        );
        // `_T` is no longer a selectable code.
        assert_eq!(
            CellFilter::parse(
                Some("district"),
                None,
                [("district", "_T")],
                &measures,
                &domains
            ),
            Err(CellFilterRefusal::Dimension("district".to_owned()))
        );
        // `_U` stays selectable when include_unknown is true.
        let district_u = CellFilter::parse(
            Some("district"),
            Some("births"),
            [("district", "_U,north")],
            &measures,
            &domains,
        )
        .unwrap();
        assert_eq!(district_u.table.as_deref(), Some("district"));
        assert_eq!(district_u.measure, Some(vec!["births".to_owned()]));
        assert_eq!(
            district_u.dimension["district"],
            vec!["north".to_owned(), "_U".to_owned()]
        );
        assert_eq!(district_u.cells_per_period(&measures, &domains), 2);

        // Full cube without table: 2 measures * (2+1+1) * (2+1) = 24.
        let empty = CellFilter::default();
        assert_eq!(empty.cells_per_period(&measures, &domains), 24);
        // Measure without table applies to every table: 1 * 4 * 3 = 12.
        let one_measure = CellFilter::parse(None, Some("births"), [], &measures, &domains).unwrap();
        assert_eq!(one_measure.cells_per_period(&measures, &domains), 12);
        // Single table `district.sex`: 2 measures * 3 * 2 = 12.
        let detail =
            CellFilter::parse(Some("district.sex"), None, [], &measures, &domains).unwrap();
        assert_eq!(detail.cells_per_period(&measures, &domains), 12);
        // Single table `district`: 2 measures * 3 = 6.
        let by_district =
            CellFilter::parse(Some("district"), None, [], &measures, &domains).unwrap();
        assert_eq!(by_district.cells_per_period(&measures, &domains), 6);
        // Single table `_total`: 2 measures * 1 = 2.
        let total = CellFilter::parse(Some("_total"), None, [], &measures, &domains).unwrap();
        assert_eq!(total.cells_per_period(&measures, &domains), 2);
    }

    #[test]
    fn cell_filter_for_document_validates_against_stored_tables_measures_and_dimensions() {
        let document = StatisticsDocument {
            format: STATISTICS_DOCUMENT_FORMAT_V2.to_owned(),
            dataset: DatasetDocument {
                id: "births".to_owned(),
                unit_type: "birth".to_owned(),
                measures: vec![
                    Measure::Count {
                        id: "count".to_owned(),
                    },
                    Measure::Sum {
                        id: "legacy-sum".to_owned(),
                        field: "amount".to_owned(),
                        scale: 0,
                    },
                ],
                period_kind: PeriodKind::Flow,
                granularity: PeriodGranularity::Month,
                population: "active eq true".to_owned(),
                definition_digest: format!("sha256:{}", "a".repeat(64)),
            },
            periods: vec![PeriodDocument::from(&test_period())],
            dimensions: vec![DimensionDocument {
                field: "legacy_dim".to_owned(),
                vocabulary: "legacy_vocab".to_owned(),
                codes: vec!["x".to_owned(), "y".to_owned(), "_U".to_owned()],
            }],
            tables: vec![
                StatisticsTable {
                    id: "legacy_dim".to_owned(),
                    dimensions: vec!["legacy_dim".to_owned()],
                    cells: Vec::new(),
                },
                StatisticsTable {
                    id: "_total".to_owned(),
                    dimensions: Vec::new(),
                    cells: Vec::new(),
                },
            ],
            release: None,
            live: None,
            exact: None,
            disclosure: Some(DisclosureDocument::ExactPublicValues),
            selection: None,
        };

        let ok = CellFilter::for_document(
            &document,
            Some("legacy_dim"),
            Some("legacy-sum,count"),
            [("legacy_dim", "_U,x")],
        )
        .expect("document selection succeeds");
        assert_eq!(ok.table.as_deref(), Some("legacy_dim"));
        assert_eq!(
            ok.measure,
            Some(vec!["count".to_owned(), "legacy-sum".to_owned()])
        );
        assert_eq!(
            ok.dimension["legacy_dim"],
            vec!["x".to_owned(), "_U".to_owned()]
        );

        assert_eq!(
            CellFilter::for_document(&document, Some("other_table"), None, []),
            Err(CellFilterRefusal::TableNotPublished)
        );
        assert_eq!(
            CellFilter::for_document(&document, None, Some("missing"), []),
            Err(CellFilterRefusal::Measure)
        );
        assert_eq!(
            CellFilter::for_document(&document, None, None, [("legacy_dim", "x")]),
            Err(CellFilterRefusal::UnknownDimension)
        );
        assert_eq!(
            CellFilter::for_document(&document, Some("_total"), None, [("legacy_dim", "x")]),
            Err(CellFilterRefusal::UnknownDimension)
        );
        assert_eq!(
            CellFilter::for_document(&document, Some("legacy_dim"), None, [("legacy_dim", "_T")]),
            Err(CellFilterRefusal::Dimension("legacy_dim".to_owned()))
        );
        let too_many = vec!["x"; MAX_SELECTED_CODES + 1].join(",");
        assert_eq!(
            CellFilter::for_document(
                &document,
                Some("legacy_dim"),
                None,
                [("legacy_dim", too_many.as_str())]
            ),
            Err(CellFilterRefusal::Dimension("legacy_dim".to_owned()))
        );

        assert!(is_valid_sha256_digest(&format!(
            "sha256:{}",
            "0123456789abcdef".repeat(4)
        )));
        assert!(!is_valid_sha256_digest("sha256:short"));
        assert!(!is_valid_sha256_digest(&format!(
            "sha256:{}",
            "A".repeat(64)
        )));
        assert!(!is_valid_sha256_digest(&"0".repeat(64)));
    }
}

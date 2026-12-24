// SPDX-License-Identifier: Apache-2.0
//! BReg bridge over `registry-platform-predicate`.
//!
//! Owns BReg-specific field classification, encryption rules, derived/stored
//! checks, disclosure exposure checks, site profiles, PostgreSQL SQL rendering,
//! and registry-local date resolution.

pub mod portable_regex;
pub mod site;
pub mod sql;

pub use portable_regex::is_portable_regex_pattern;

pub use site::{
    breg_neutral_type, breg_subject_spec, catalog_for_entity, catalog_for_inputs,
    check_action_input_rule, check_disclosure_when, check_evidence_when, check_filter_expr,
    check_guard_when, check_hook_side, check_record_field_rule, check_statistics_population,
    check_timer_when, check_unique_when, field_rule_constraint_name, field_rule_id, BregSite,
};
#[cfg(feature = "runtime")]
pub(crate) use site::{field_rule_is_readable, profile_reads_every_field_rule};
pub use sql::{
    render_check_sql, render_select_bool_sql, render_where_sql, SqlBoundValue, SqlColumnResolver,
    SqlPredicate, SqlRenderError,
};

/// Resolve the registry's local calendar date at `now` for `{today}` operands.
/// Fails closed if the registry has no timezone or the offset overflows.
#[cfg(feature = "runtime")]
pub fn registry_local_date(
    registry: &crate::model::CompiledRegistry,
    now: time::OffsetDateTime,
) -> Option<chrono::NaiveDate> {
    registry.local_date_at(now).ok()
}

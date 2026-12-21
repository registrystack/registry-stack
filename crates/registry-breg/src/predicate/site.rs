// SPDX-License-Identifier: Apache-2.0
//! BReg predicate site profiles and BReg-specific validations (#3522 D4, D6, D9; #3523 D7, D8, D12).

use crate::contract::{ActionInputSource, FieldTypeSource};
use crate::diagnostics::Diagnostic;
use crate::model::{CompiledEntity, CompiledField};
use registry_platform_predicate::{
    typecheck, CheckedPredicate, FieldOperator, InputSpec, NeutralType, Operand,
    PredicateDiagnostic, PredicateExpr, SiteProfile, SubjectCatalog, SubjectSpec,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Every BReg site that consumes the unified predicate language.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BregSite {
    CommitGuard,
    EvidenceWhen,
    DisclosureWhen,
    UniqueWhen,
    HookBefore,
    HookAfter,
    TimerWhen,
    StatisticsPopulation,
    RecordFieldRule,
    ActionInputRule,
    QueryFilter,
}

impl BregSite {
    pub fn profile(self) -> SiteProfile {
        match self {
            Self::CommitGuard => SiteProfile::guard("commit-guard"),
            Self::EvidenceWhen => SiteProfile::evidence_output("evidence-when"),
            Self::DisclosureWhen => SiteProfile::literal_fields("disclosure-when"),
            Self::UniqueWhen => SiteProfile::literal_fields("unique-when"),
            Self::HookBefore => SiteProfile::literal_fields("hook-before"),
            Self::HookAfter => SiteProfile::literal_fields("hook-after"),
            Self::TimerWhen => SiteProfile::literal_fields("timer-when"),
            Self::StatisticsPopulation => SiteProfile::literal_fields("statistics-population"),
            Self::RecordFieldRule => SiteProfile::literal_fields("record-field-rule"),
            Self::ActionInputRule => SiteProfile::action_input_rule("action-input-rule"),
            Self::QueryFilter => SiteProfile::query_filter("query-filter"),
        }
    }

    /// Whether this site forbids encrypted fields in predicates (#3522 D6).
    /// Timer `when` evaluates decrypted values, so it is the sole exception.
    pub const fn refuses_encrypted(self) -> bool {
        !matches!(self, Self::TimerWhen | Self::ActionInputRule | Self::EvidenceWhen)
    }

    /// Whether this site requires stored (non-derived) fields (#3522 D4).
    pub const fn refuses_derived(self) -> bool {
        matches!(
            self,
            Self::UniqueWhen | Self::RecordFieldRule | Self::DisclosureWhen | Self::TimerWhen
        )
    }
}

/// Convert a BReg field type into the product-neutral predicate type.
pub fn breg_neutral_type(field_type: &FieldTypeSource) -> NeutralType {
    match field_type {
        FieldTypeSource::Boolean => NeutralType::Boolean,
        FieldTypeSource::String { .. } => NeutralType::String,
        FieldTypeSource::Text { .. } => NeutralType::Text,
        FieldTypeSource::VocabularyCode { .. } => NeutralType::VocabularyCode,
        FieldTypeSource::Int64 => NeutralType::Int64,
        FieldTypeSource::Decimal { .. } => NeutralType::Decimal,
        FieldTypeSource::Date => NeutralType::Date,
        FieldTypeSource::Timestamp => NeutralType::Timestamp,
        FieldTypeSource::Uuid => NeutralType::Uuid,
        FieldTypeSource::Reference { .. } => NeutralType::Reference,
        FieldTypeSource::Structured { .. } => NeutralType::Structured,
        FieldTypeSource::Crs84Point { .. } | FieldTypeSource::Crs84Polygon { .. } => {
            NeutralType::Geometry
        }
    }
}

pub fn breg_subject_spec(field_type: &FieldTypeSource) -> SubjectSpec {
    match field_type {
        FieldTypeSource::VocabularyCode { values, .. } => {
            SubjectSpec::vocabulary(values.iter().map(String::as_str))
        }
        other => SubjectSpec::simple(breg_neutral_type(other)),
    }
}

pub fn catalog_for_entity(
    entity: &CompiledEntity,
    inputs: Option<&[ActionInputSource]>,
) -> SubjectCatalog {
    let mut catalog = SubjectCatalog::default();
    for (id, field) in &entity.fields {
        catalog
            .fields
            .insert(id.clone(), breg_subject_spec(&field.field_type));
    }
    if let Some(inputs) = inputs {
        for input in inputs {
            catalog.inputs.insert(
                input.id.clone(),
                InputSpec {
                    ty: breg_neutral_type(&input.field_type),
                    required: input.required,
                },
            );
        }
    }
    catalog
}

pub fn catalog_for_inputs(inputs: &[ActionInputSource]) -> SubjectCatalog {
    let mut catalog = SubjectCatalog::default();
    for input in inputs {
        catalog.fields.insert(
            input.id.clone(),
            breg_subject_spec(&input.field_type),
        );
    }
    catalog
}

fn check_breg_field_rules(
    site: BregSite,
    checked: &CheckedPredicate,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    for subject in &checked.referenced_subjects {
        if site.refuses_derived() && derived_ids.contains(subject) {
            errors.push(Diagnostic::error(
                "breg.predicate.field-not-stored",
                base_path,
                &format!("field `{subject}` is derived and cannot be used at site `{}`", site.profile().name),
            ));
        }
        if site.refuses_encrypted() {
            if let Some(field) = fields.get(subject) {
                if field.encryption.is_some() {
                    errors.push(Diagnostic::error(
                        "breg.predicate.field-encrypted",
                        base_path,
                        &format!("field `{subject}` is encrypted and cannot be read by a predicate"),
                    ));
                }
            }
        }
    }
}

fn map_diagnostics(diags: Vec<PredicateDiagnostic>, errors: &mut Vec<Diagnostic>) {
    for d in diags {
        errors.push(Diagnostic::error(d.code, d.path, &d.message));
    }
}

fn check_input_domain_compatibility(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    inputs: &[ActionInputSource],
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    match expr {
        PredicateExpr::AllOf(items) | PredicateExpr::AnyOf(items) => {
            for item in items {
                check_input_domain_compatibility(item, fields, inputs, base_path, errors);
            }
        }
        PredicateExpr::Not(inner) => {
            check_input_domain_compatibility(inner, fields, inputs, base_path, errors);
        }
        PredicateExpr::Test(test) => {
            let input_id = match &test.operator {
                FieldOperator::Equals(Operand::Input(id))
                | FieldOperator::AtLeast(Operand::Input(id))
                | FieldOperator::AtMost(Operand::Input(id))
                | FieldOperator::LessThan(Operand::Input(id))
                | FieldOperator::GreaterThan(Operand::Input(id)) => id,
                _ => return,
            };
            let Some(field) = fields.get(&test.subject) else {
                return;
            };
            let Some(input) = inputs.iter().find(|entry| entry.id == *input_id) else {
                return;
            };
            match (&field.field_type, &input.field_type) {
                (
                    FieldTypeSource::Reference {
                        target: f_target, ..
                    },
                    FieldTypeSource::Reference {
                        target: i_target, ..
                    },
                ) if f_target != i_target => {
                    errors.push(Diagnostic::error(
                        "predicate.input-type",
                        base_path,
                        "reference input must target the same record type as the guarded field",
                    ));
                }
                (
                    FieldTypeSource::VocabularyCode {
                        vocabulary: f_vocab,
                        values: f_values,
                    },
                    FieldTypeSource::VocabularyCode {
                        vocabulary: i_vocab,
                        values: i_values,
                    },
                ) if f_vocab != i_vocab || !i_values.iter().all(|v| f_values.contains(v)) => {
                    errors.push(Diagnostic::error(
                        "predicate.input-type",
                        base_path,
                        "vocabulary input must share the guarded field's vocabulary and values",
                    ));
                }
                (FieldTypeSource::VocabularyCode { .. }, other)
                    if !matches!(other, FieldTypeSource::VocabularyCode { .. }) =>
                {
                    errors.push(Diagnostic::error(
                        "predicate.input-type",
                        base_path,
                        "vocabulary field must be compared with a vocabulary input",
                    ));
                }
                _ => {}
            }
        }
    }
}

pub fn check_guard_when(
    expr: &PredicateExpr,
    entity: &CompiledEntity,
    inputs: &[ActionInputSource],
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let catalog = catalog_for_entity(entity, Some(inputs));
    match typecheck(expr, &catalog, &BregSite::CommitGuard.profile(), base_path) {
        Ok(checked) => {
            let derived = entity.derived_fields.keys().cloned().collect();
            let before = errors.len();
            check_breg_field_rules(
                BregSite::CommitGuard,
                &checked,
                &entity.fields,
                &derived,
                base_path,
                errors,
            );
            check_input_domain_compatibility(
                &checked.expr,
                &entity.fields,
                inputs,
                base_path,
                errors,
            );
            (errors.len() == before).then_some(checked)
        }
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

pub fn check_evidence_when(
    expr: &PredicateExpr,
    output_types: &BTreeMap<String, SubjectSpec>,
    inputs: &[ActionInputSource],
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let mut catalog = SubjectCatalog::default();
    catalog.outputs = output_types.clone();
    for input in inputs {
        catalog.inputs.insert(
            input.id.clone(),
            InputSpec {
                ty: breg_neutral_type(&input.field_type),
                required: input.required,
            },
        );
    }
    match typecheck(expr, &catalog, &BregSite::EvidenceWhen.profile(), base_path) {
        Ok(checked) => Some(checked),
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

pub fn check_disclosure_when(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(BregSite::DisclosureWhen, expr, fields, derived_ids, base_path, errors)
}

pub fn check_unique_when(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(BregSite::UniqueWhen, expr, fields, derived_ids, base_path, errors)
}

pub fn check_hook_side(
    site: BregSite,
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(site, expr, fields, derived_ids, base_path, errors)
}

pub fn check_timer_when(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(BregSite::TimerWhen, expr, fields, derived_ids, base_path, errors)
}

pub fn check_statistics_population(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_specs: &BTreeMap<String, SubjectSpec>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let mut catalog = SubjectCatalog::default();
    for (id, field) in fields {
        catalog
            .fields
            .insert(id.clone(), breg_subject_spec(&field.field_type));
    }
    for (id, spec) in derived_specs {
        catalog.fields.insert(id.clone(), spec.clone());
    }
    match typecheck(
        expr,
        &catalog,
        &BregSite::StatisticsPopulation.profile(),
        base_path,
    ) {
        Ok(checked) => {
            let empty = std::collections::BTreeSet::new();
            let before = errors.len();
            check_breg_field_rules(
                BregSite::StatisticsPopulation,
                &checked,
                fields,
                &empty,
                base_path,
                errors,
            );
            (errors.len() == before).then_some(checked)
        }
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

pub fn check_record_field_rule(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(BregSite::RecordFieldRule, expr, fields, derived_ids, base_path, errors)
}

pub fn check_action_input_rule(
    expr: &PredicateExpr,
    inputs: &[ActionInputSource],
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let catalog = catalog_for_inputs(inputs);
    match typecheck(expr, &catalog, &BregSite::ActionInputRule.profile(), base_path) {
        Ok(checked) => Some(checked),
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

pub fn check_filter_expr(
    expr: &PredicateExpr,
    filterable_specs: &BTreeMap<String, SubjectSpec>,
) -> Result<CheckedPredicate, Vec<PredicateDiagnostic>> {
    let mut catalog = SubjectCatalog::default();
    catalog.fields = filterable_specs.clone();
    typecheck(expr, &catalog, &BregSite::QueryFilter.profile(), "$filter")
}

fn check_entity_site(
    site: BregSite,
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let mut catalog = SubjectCatalog::default();
    for (id, field) in fields {
        catalog
            .fields
            .insert(id.clone(), breg_subject_spec(&field.field_type));
    }
    match typecheck(expr, &catalog, &site.profile(), base_path) {
        Ok(checked) => {
            let before = errors.len();
            check_breg_field_rules(site, &checked, fields, derived_ids, base_path, errors);
            (errors.len() == before).then_some(checked)
        }
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

/// Canonical contract rule id (`<field>.required-when` or `<field>.allowed-when`, #3523 D12).
pub fn field_rule_id(field: &str, kind: &str) -> String {
    format!("{field}.{kind}")
}

/// Managed digest PostgreSQL constraint name for a Record field rule (#3523 D12).
///
/// Format: `breg_field_rule_<20hex>` derived from SHA-256 of
/// `breg/field-rule/v1/<record-type>/<field>/<kind>`.
pub fn field_rule_constraint_name(record_type: &str, field: &str, kind: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("breg/field-rule/v1/{record_type}/{field}/{kind}").as_bytes());
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(20);
    for byte in &digest[..10] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    format!("breg_field_rule_{hex_out}")
}

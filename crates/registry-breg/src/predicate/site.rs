// SPDX-License-Identifier: Apache-2.0
//! BReg predicate site profiles and BReg-specific validations (#3522 D4, D6, D9; #3523 D7, D8, D12).

use crate::contract::{ActionInputSource, AttachmentSlotSource, FieldTypeSource};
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
    ProposalSlotRule,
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
            Self::ProposalSlotRule => SiteProfile::action_input_rule("proposal-slot-rule"),
            Self::QueryFilter => SiteProfile::query_filter("query-filter"),
        }
    }

    /// Whether this site forbids encrypted fields in predicates (#3522 D6).
    /// Timer `when` evaluates decrypted values, so it is the sole exception.
    pub const fn refuses_encrypted(self) -> bool {
        !matches!(
            self,
            Self::TimerWhen | Self::ActionInputRule | Self::ProposalSlotRule | Self::EvidenceWhen
        )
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
        catalog
            .fields
            .insert(input.id.clone(), breg_subject_spec(&input.field_type));
    }
    catalog
}

/// The neutral type a slot condition reads another slot as: its stated document
/// type, or presence alone when the slot declares no types.
pub(crate) const fn slot_neutral_type(has_document_types: bool) -> NeutralType {
    if has_document_types {
        NeutralType::VocabularyCode
    } else {
        NeutralType::Structured
    }
}

/// The subject types a compiled Proposal's slot conditions evaluate under.
pub(crate) fn submission_subject_types(
    action: &crate::model::CompiledAction,
    slots: &BTreeMap<String, crate::model::CompiledAttachmentSlot>,
) -> BTreeMap<String, NeutralType> {
    action
        .inputs
        .iter()
        .map(|input| (input.id.clone(), breg_neutral_type(&input.field_type)))
        .chain(slots.iter().map(|(id, slot)| {
            (
                id.clone(),
                slot_neutral_type(!slot.document_types.is_empty()),
            )
        }))
        .collect()
}

/// The subjects a Proposal slot condition may name: the Action's inputs and
/// the Proposal's slots. Slot ids never collide with input ids.
pub(crate) fn catalog_for_slots(
    slots: &[AttachmentSlotSource],
    inputs: &[ActionInputSource],
) -> SubjectCatalog {
    let mut catalog = catalog_for_inputs(inputs);
    for slot in slots {
        let spec = match &slot.document_types {
            Some(types) => SubjectSpec::vocabulary(types.iter().map(|item| item.id.as_str())),
            None => SubjectSpec::simple(slot_neutral_type(false)),
        };
        catalog.fields.insert(slot.id.clone(), spec);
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
                &format!(
                    "field `{subject}` is derived and cannot be used at site `{}`",
                    site.profile().name
                ),
            ));
        }
        if site.refuses_encrypted() {
            if let Some(field) = fields.get(subject) {
                if field.encryption.is_some() {
                    errors.push(Diagnostic::error(
                        "breg.predicate.field-encrypted",
                        base_path,
                        &format!(
                            "field `{subject}` is encrypted and cannot be read by a predicate"
                        ),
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
    let mut catalog = SubjectCatalog {
        outputs: output_types.clone(),
        ..Default::default()
    };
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
    check_entity_site(
        BregSite::DisclosureWhen,
        expr,
        fields,
        derived_ids,
        base_path,
        errors,
    )
}

pub fn check_unique_when(
    expr: &PredicateExpr,
    fields: &BTreeMap<String, CompiledField>,
    derived_ids: &std::collections::BTreeSet<String>,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    check_entity_site(
        BregSite::UniqueWhen,
        expr,
        fields,
        derived_ids,
        base_path,
        errors,
    )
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
    check_entity_site(
        BregSite::TimerWhen,
        expr,
        fields,
        derived_ids,
        base_path,
        errors,
    )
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
    check_entity_site(
        BregSite::RecordFieldRule,
        expr,
        fields,
        derived_ids,
        base_path,
        errors,
    )
}

pub fn check_action_input_rule(
    expr: &PredicateExpr,
    inputs: &[ActionInputSource],
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) -> Option<CheckedPredicate> {
    let catalog = catalog_for_inputs(inputs);
    match typecheck(
        expr,
        &catalog,
        &BregSite::ActionInputRule.profile(),
        base_path,
    ) {
        Ok(checked) => Some(checked),
        Err(diags) => {
            map_diagnostics(diags, errors);
            None
        }
    }
}

pub(crate) fn check_proposal_slot_rule(
    expr: &PredicateExpr,
    catalog: &SubjectCatalog,
    base_path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    if let Err(diags) = typecheck(
        expr,
        catalog,
        &BregSite::ProposalSlotRule.profile(),
        base_path,
    ) {
        map_diagnostics(diags, errors);
    }
}

pub fn check_filter_expr(
    expr: &PredicateExpr,
    filterable_specs: &BTreeMap<String, SubjectSpec>,
) -> Result<CheckedPredicate, Vec<PredicateDiagnostic>> {
    let catalog = SubjectCatalog {
        fields: filterable_specs.clone(),
        ..Default::default()
    };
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

/// Whether a refusal may name a field rule: the reader sees the governed field
/// and every field the rule tests.
#[cfg(feature = "runtime")]
pub(crate) fn field_rule_is_readable(
    readable_fields: &std::collections::BTreeSet<String>,
    field_id: &str,
    expr: &registry_platform_predicate::PredicateExpr,
) -> bool {
    readable_fields.contains(field_id)
        && expr
            .subjects()
            .iter()
            .all(|subject| readable_fields.contains(subject))
}

/// [`field_rule_is_readable`] for every field rule of the Record type, through
/// the profile's own Get or List grant.
#[cfg(feature = "runtime")]
pub(crate) fn profile_reads_every_field_rule(
    entity: &crate::model::CompiledEntity,
    access_profile: &str,
) -> bool {
    use crate::contract::Operation;
    let profile = entity.access_profiles.get(access_profile);
    entity.fields.values().all(|field| {
        field.field_rules().all(|(_, expr)| {
            profile.is_some_and(|profile| {
                (profile.operations.contains(&Operation::Get)
                    || profile.operations.contains(&Operation::List))
                    && field_rule_is_readable(&profile.readable_fields, &field.id, expr)
            })
        })
    })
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

const MAX_SAFE_JCS_INT: i64 = (1_i64 << 53) - 1;

/// Convert a predicate to canonical JSON form suitable for
/// `registry_platform_canonical_json::canonicalize_json`, encoding any integer
/// outside `-(2^53 - 1)..=(2^53 - 1)` as `{"$i64": "<decimal>"}` so valid
/// `int64` rules never fail JCS canonicalization.
pub(crate) fn canonical_predicate_value(expr: &PredicateExpr) -> serde_json::Value {
    let mut value =
        serde_json::to_value(expr.canonicalized()).expect("predicate expression serializes");
    encode_unsafe_jcs_integers(&mut value);
    value
}

fn encode_unsafe_jcs_integers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Number(num) => {
            let unsafe_int = if let Some(n) = num.as_i64() {
                (!(-MAX_SAFE_JCS_INT..=MAX_SAFE_JCS_INT).contains(&n)).then(|| n.to_string())
            } else if let Some(n) = num.as_u64() {
                (n > MAX_SAFE_JCS_INT as u64).then(|| n.to_string())
            } else {
                None
            };
            if let Some(encoded) = unsafe_int {
                let mut map = serde_json::Map::new();
                map.insert("$i64".to_owned(), serde_json::Value::String(encoded));
                *value = serde_json::Value::Object(map);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                encode_unsafe_jcs_integers(item);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                encode_unsafe_jcs_integers(val);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {}
    }
}

/// Check conditional field/input rules `(owner_id, kind, expr)` for
/// self-references (`breg.field-rule.self-reference`) and dependency cycles
/// (`breg.field-rule.cycle`).
pub(crate) fn check_field_rule_cycles<'a>(
    rules: impl IntoIterator<Item = (&'a str, &'a str, &'a PredicateExpr)>,
    known_ids: &std::collections::BTreeSet<&'a str>,
    rule_path: impl Fn(&str, &str) -> String,
    owner_path: impl Fn(&str) -> String,
    subject_label: &str,
    errors: &mut Vec<Diagnostic>,
) {
    use std::collections::BTreeSet;

    let mut deps: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();
    for (owner, kind, expr) in rules {
        let subjects = expr.subjects();
        if subjects.contains(owner) {
            errors.push(Diagnostic::error(
                "breg.field-rule.self-reference",
                rule_path(owner, kind),
                &format!("{subject_label} `{owner}` cannot reference itself in `{kind}`"),
            ));
        }
        for subject in subjects {
            if subject != owner {
                if let Some(&target) = known_ids.get(subject.as_str()) {
                    deps.entry(owner).or_default().insert(target);
                }
            }
        }
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum VisitState {
        Visiting,
        Done,
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs<'a>(
        node: &'a str,
        deps: &BTreeMap<&'a str, BTreeSet<&'a str>>,
        state: &mut BTreeMap<&'a str, VisitState>,
        stack: &mut Vec<&'a str>,
        reported: &mut BTreeSet<Vec<&'a str>>,
        owner_path: &impl Fn(&str) -> String,
        subject_label: &str,
        errors: &mut Vec<Diagnostic>,
    ) {
        state.insert(node, VisitState::Visiting);
        stack.push(node);
        if let Some(nexts) = deps.get(node) {
            for &next in nexts {
                match state.get(next).copied() {
                    Some(VisitState::Visiting) => {
                        if let Some(pos) = stack.iter().position(|&item| item == next) {
                            let mut cycle = stack[pos..].to_vec();
                            if let Some((min_idx, _)) =
                                cycle.iter().enumerate().min_by_key(|(_, id)| **id)
                            {
                                cycle.rotate_left(min_idx);
                            }
                            if reported.insert(cycle.clone()) {
                                let mut display = cycle.clone();
                                display.push(cycle[0]);
                                errors.push(Diagnostic::error(
                                    "breg.field-rule.cycle",
                                    owner_path(node),
                                    &format!(
                                        "conditional {subject_label} rules form a cycle: {}",
                                        display.join(" -> ")
                                    ),
                                ));
                            }
                        }
                    }
                    Some(VisitState::Done) => {}
                    None => dfs(
                        next,
                        deps,
                        state,
                        stack,
                        reported,
                        owner_path,
                        subject_label,
                        errors,
                    ),
                }
            }
        }
        stack.pop();
        state.insert(node, VisitState::Done);
    }

    let mut state: BTreeMap<&'a str, VisitState> = BTreeMap::new();
    let mut stack: Vec<&'a str> = Vec::new();
    let mut reported: BTreeSet<Vec<&'a str>> = BTreeSet::new();
    let roots: Vec<&'a str> = deps.keys().copied().collect();
    for root in roots {
        if !state.contains_key(root) {
            dfs(
                root,
                &deps,
                &mut state,
                &mut stack,
                &mut reported,
                &owner_path,
                subject_label,
                errors,
            );
        }
    }
}

/// Remap every `SubjectKind::Field` subject in `expr` through `mapping`.
/// Returns `None` if any subject is missing from `mapping` or addresses an output.
pub(crate) fn remap_predicate_subjects(
    expr: &PredicateExpr,
    mapping: &BTreeMap<String, String>,
) -> Option<PredicateExpr> {
    use registry_platform_predicate::{FieldTest, SubjectKind};

    match expr {
        PredicateExpr::AllOf(items) => {
            let mapped = items
                .iter()
                .map(|item| remap_predicate_subjects(item, mapping))
                .collect::<Option<Vec<_>>>()?;
            Some(PredicateExpr::AllOf(mapped))
        }
        PredicateExpr::AnyOf(items) => {
            let mapped = items
                .iter()
                .map(|item| remap_predicate_subjects(item, mapping))
                .collect::<Option<Vec<_>>>()?;
            Some(PredicateExpr::AnyOf(mapped))
        }
        PredicateExpr::Not(inner) => Some(PredicateExpr::Not(Box::new(remap_predicate_subjects(
            inner, mapping,
        )?))),
        PredicateExpr::Test(test) => {
            if test.subject_kind != SubjectKind::Field {
                return None;
            }
            let mapped_subject = mapping.get(&test.subject)?;
            Some(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: mapped_subject.clone(),
                operator: test.operator.clone(),
            }))
        }
    }
}

/// Combine derived predicates with `allOf`, flattening top-level `allOf`
/// groups and deduplicating structurally identical canonicalized clauses.
pub(crate) fn combine_predicates_all_of(exprs: Vec<PredicateExpr>) -> Option<PredicateExpr> {
    let mut seen = std::collections::BTreeSet::new();
    let mut unique = Vec::new();
    for expr in exprs {
        let clauses = match expr {
            PredicateExpr::AllOf(items) => items,
            single => vec![single],
        };
        for clause in clauses {
            let canonical = clause.canonicalized();
            let key =
                serde_json::to_string(&canonical_predicate_value(&canonical)).unwrap_or_default();
            if seen.insert(key) {
                unique.push(canonical);
            }
        }
    }
    match unique.len() {
        0 => None,
        1 => unique.pop(),
        _ => Some(PredicateExpr::AllOf(unique)),
    }
}

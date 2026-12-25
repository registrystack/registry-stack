// SPDX-License-Identifier: Apache-2.0
//! Host-agnostic type checking and site-profile enforcement for [`PredicateExpr`].

use crate::ast::{
    FieldOperator, FieldTest, Operand, OperandKind, PredicateExpr, ScalarValue, SubjectKind,
    TestKind,
};
use crate::decimal::DecimalValue;
use crate::diagnostic::{join_index, join_key, PredicateDiagnostic};
use crate::timestamp::parse_timestamp_micros;
use std::collections::{BTreeMap, BTreeSet};

/// Product-neutral field / output types.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NeutralType {
    Boolean,
    String,
    Text,
    VocabularyCode,
    Int64,
    Decimal,
    Date,
    Timestamp,
    Uuid,
    Reference,
    Structured,
    Geometry,
}

impl NeutralType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Boolean => "boolean",
            Self::String => "string",
            Self::Text => "text",
            Self::VocabularyCode => "vocabulary-code",
            Self::Int64 => "int64",
            Self::Decimal => "decimal",
            Self::Date => "date",
            Self::Timestamp => "timestamp",
            Self::Uuid => "uuid",
            Self::Reference => "reference",
            Self::Structured => "structured",
            Self::Geometry => "geometry",
        }
    }

    pub const fn supports_ordering(self) -> bool {
        matches!(
            self,
            Self::Int64 | Self::Decimal | Self::Date | Self::Timestamp
        )
    }

    pub const fn is_null_only(self) -> bool {
        matches!(self, Self::Structured | Self::Geometry)
    }

    pub const fn is_text_like(self) -> bool {
        matches!(self, Self::String | Self::Text | Self::VocabularyCode)
    }

    /// Whether two types can be compared with `equals` or ordering via `{input}`.
    pub const fn input_compatible_with(self, other: Self) -> bool {
        if matches!(
            (self, other),
            (
                Self::String | Self::Text | Self::VocabularyCode,
                Self::String | Self::Text | Self::VocabularyCode
            )
        ) {
            return true;
        }
        matches!(
            (self, other),
            (Self::Boolean, Self::Boolean)
                | (Self::Int64, Self::Int64)
                | (Self::Decimal, Self::Decimal)
                | (Self::Date, Self::Date)
                | (Self::Timestamp, Self::Timestamp)
                | (Self::Uuid, Self::Uuid)
                | (Self::Reference, Self::Reference)
                | (Self::Uuid, Self::Reference)
                | (Self::Reference, Self::Uuid)
        )
    }
}

/// Host-declared metadata for one subject (`field` or `output`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectSpec {
    pub ty: NeutralType,
    /// Optional closed vocabulary values for `VocabularyCode` subjects.
    pub vocabulary: Option<BTreeSet<String>>,
}

impl SubjectSpec {
    pub fn simple(ty: NeutralType) -> Self {
        Self {
            ty,
            vocabulary: None,
        }
    }

    pub fn vocabulary(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            ty: NeutralType::VocabularyCode,
            vocabulary: Some(values.into_iter().map(Into::into).collect()),
        }
    }
}

/// Host-declared metadata for an `{input: <id>}` operand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputSpec {
    pub ty: NeutralType,
    pub required: bool,
}

/// Host-declared subject and input catalog passed into [`typecheck`].
#[derive(Clone, Debug, Default)]
pub struct SubjectCatalog {
    pub fields: BTreeMap<String, SubjectSpec>,
    pub outputs: BTreeMap<String, SubjectSpec>,
    pub inputs: BTreeMap<String, InputSpec>,
}

/// What a predicate site permits.
#[derive(Clone, Debug)]
pub struct SiteProfile {
    pub name: &'static str,
    pub allowed_subjects: BTreeSet<SubjectKind>,
    pub allowed_tests: BTreeSet<TestKind>,
    pub allowed_operands: BTreeSet<OperandKind>,
    pub enforce_authored_limits: bool,
}

impl SiteProfile {
    /// Standard authored profile allowing all core tests and literal operands only.
    pub fn literal_fields(name: &'static str) -> Self {
        Self {
            name,
            allowed_subjects: [SubjectKind::Field].into_iter().collect(),
            allowed_tests: Self::core_tests(),
            allowed_operands: [OperandKind::Literal].into_iter().collect(),
            enforce_authored_limits: true,
        }
    }

    /// Standard authored profile for commit guards (literal, input, today).
    pub fn guard(name: &'static str) -> Self {
        Self {
            name,
            allowed_subjects: [SubjectKind::Field].into_iter().collect(),
            allowed_tests: Self::core_tests(),
            allowed_operands: [OperandKind::Literal, OperandKind::Input, OperandKind::Today]
                .into_iter()
                .collect(),
            enforce_authored_limits: true,
        }
    }

    /// Standard authored profile for Evidence `when` over `output:` subjects.
    pub fn evidence_output(name: &'static str) -> Self {
        Self {
            name,
            allowed_subjects: [SubjectKind::Output].into_iter().collect(),
            allowed_tests: Self::core_tests(),
            allowed_operands: [OperandKind::Literal, OperandKind::Input]
                .into_iter()
                .collect(),
            enforce_authored_limits: true,
        }
    }

    /// Standard authored profile for Action input rules (literal + today).
    pub fn action_input_rule(name: &'static str) -> Self {
        Self {
            name,
            allowed_subjects: [SubjectKind::Field].into_iter().collect(),
            allowed_tests: Self::core_tests(),
            allowed_operands: [OperandKind::Literal, OperandKind::Today]
                .into_iter()
                .collect(),
            enforce_authored_limits: true,
        }
    }

    /// Caller `$filter` profile (adds `startswith` and `contains`, keeps `$filter` limits).
    pub fn query_filter(name: &'static str) -> Self {
        let mut tests = Self::core_tests();
        tests.insert(TestKind::StartsWith);
        tests.insert(TestKind::Contains);
        Self {
            name,
            allowed_subjects: [SubjectKind::Field].into_iter().collect(),
            allowed_tests: tests,
            allowed_operands: [OperandKind::Literal].into_iter().collect(),
            enforce_authored_limits: false,
        }
    }

    pub fn core_tests() -> BTreeSet<TestKind> {
        [
            TestKind::Equals,
            TestKind::In,
            TestKind::IsNull,
            TestKind::AtLeast,
            TestKind::AtMost,
            TestKind::LessThan,
            TestKind::GreaterThan,
        ]
        .into_iter()
        .collect()
    }
}

/// A type-checked predicate carrying its normalized tree, resolved subject
/// types, referenced subjects/inputs, and whether `{today}` is used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedPredicate {
    pub expr: PredicateExpr,
    pub subject_types: BTreeMap<String, NeutralType>,
    pub referenced_subjects: BTreeSet<String>,
    pub referenced_inputs: BTreeSet<String>,
    pub uses_today: bool,
}

impl CheckedPredicate {
    /// Whether this predicate uses any test or type that a JSON Schema browser
    /// evaluator cannot reproduce faithfully.
    pub fn has_non_portable_schema_check(&self) -> bool {
        if self.uses_today {
            return true;
        }
        node_has_non_portable(&self.expr, &self.subject_types)
    }
}

fn node_has_non_portable(node: &PredicateExpr, types: &BTreeMap<String, NeutralType>) -> bool {
    const JS_SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
    match node {
        PredicateExpr::AllOf(items) | PredicateExpr::AnyOf(items) => {
            items.iter().any(|i| node_has_non_portable(i, types))
        }
        PredicateExpr::Not(inner) => node_has_non_portable(inner, types),
        PredicateExpr::Test(test) => {
            let Some(&ty) = types.get(&test.subject) else {
                return true;
            };
            if test.operator.kind().is_ordering()
                && matches!(
                    ty,
                    NeutralType::Date | NeutralType::Timestamp | NeutralType::Decimal
                )
            {
                return true;
            }
            if ty == NeutralType::Timestamp
                && matches!(
                    test.operator,
                    FieldOperator::Equals(_) | FieldOperator::In(_)
                )
            {
                return true;
            }
            if ty == NeutralType::Decimal
                && matches!(
                    test.operator,
                    FieldOperator::Equals(_) | FieldOperator::In(_)
                )
            {
                return true;
            }
            if ty == NeutralType::Int64 {
                match &test.operator {
                    FieldOperator::Equals(Operand::Literal(ScalarValue::Integer(n)))
                    | FieldOperator::AtLeast(Operand::Literal(ScalarValue::Integer(n)))
                    | FieldOperator::AtMost(Operand::Literal(ScalarValue::Integer(n)))
                    | FieldOperator::LessThan(Operand::Literal(ScalarValue::Integer(n)))
                    | FieldOperator::GreaterThan(Operand::Literal(ScalarValue::Integer(n)))
                        if n.unsigned_abs() > JS_SAFE_INT_MAX as u64 =>
                    {
                        return true;
                    }
                    FieldOperator::In(vals)
                        if vals.iter().any(|v| match v {
                            ScalarValue::Integer(n) => n.unsigned_abs() > JS_SAFE_INT_MAX as u64,
                            _ => false,
                        }) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
    }
}

/// Type-check `expr` against `catalog` and `profile`, returning a normalized
/// [`CheckedPredicate`] or all discovered diagnostics.
pub fn typecheck(
    expr: &PredicateExpr,
    catalog: &SubjectCatalog,
    profile: &SiteProfile,
    base_path: &str,
) -> Result<CheckedPredicate, Vec<PredicateDiagnostic>> {
    let mut errors = Vec::new();
    if profile.enforce_authored_limits {
        expr.validate_authored_limits(base_path, &mut errors);
    }
    let mut normalized = expr.clone();
    let mut subject_types = BTreeMap::new();
    check_node(
        &mut normalized,
        catalog,
        profile,
        base_path,
        &mut subject_types,
        &mut errors,
    );
    if !errors.is_empty() {
        return Err(errors);
    }
    let referenced_subjects = normalized.subjects();
    let referenced_inputs = normalized.inputs();
    let uses_today = normalized.uses_today();
    Ok(CheckedPredicate {
        expr: normalized,
        subject_types,
        referenced_subjects,
        referenced_inputs,
        uses_today,
    })
}

fn check_node(
    node: &mut PredicateExpr,
    catalog: &SubjectCatalog,
    profile: &SiteProfile,
    path: &str,
    subject_types: &mut BTreeMap<String, NeutralType>,
    errors: &mut Vec<PredicateDiagnostic>,
) {
    match node {
        PredicateExpr::AllOf(items) => {
            let group_path = join_key(path, "allOf");
            for (idx, item) in items.iter_mut().enumerate() {
                check_node(
                    item,
                    catalog,
                    profile,
                    &join_index(&group_path, idx),
                    subject_types,
                    errors,
                );
            }
        }
        PredicateExpr::AnyOf(items) => {
            let group_path = join_key(path, "anyOf");
            for (idx, item) in items.iter_mut().enumerate() {
                check_node(
                    item,
                    catalog,
                    profile,
                    &join_index(&group_path, idx),
                    subject_types,
                    errors,
                );
            }
        }
        PredicateExpr::Not(inner) => {
            check_node(
                inner,
                catalog,
                profile,
                &join_key(path, "not"),
                subject_types,
                errors,
            );
        }
        PredicateExpr::Test(test) => {
            check_test(test, catalog, profile, path, subject_types, errors);
        }
    }
}

fn check_test(
    test: &mut FieldTest,
    catalog: &SubjectCatalog,
    profile: &SiteProfile,
    path: &str,
    subject_types: &mut BTreeMap<String, NeutralType>,
    errors: &mut Vec<PredicateDiagnostic>,
) {
    if !profile.allowed_subjects.contains(&test.subject_kind) {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-not-allowed",
            join_key(path, test.subject_kind.as_str()),
            format!(
                "`{}` subject is not allowed at site `{}`",
                test.subject_kind.as_str(),
                profile.name
            ),
        ));
        return;
    }

    let spec = match test.subject_kind {
        SubjectKind::Field => catalog.fields.get(&test.subject),
        SubjectKind::Output => catalog.outputs.get(&test.subject),
    };
    let Some(spec) = spec else {
        errors.push(PredicateDiagnostic::new(
            "predicate.field-unknown",
            join_key(path, test.subject_kind.as_str()),
            format!("unknown {}", test.subject_kind.as_str()),
        ));
        return;
    };
    subject_types.insert(test.subject.clone(), spec.ty);

    let test_kind = test.operator.kind();
    let op_path = join_key(path, test_kind.as_str());
    if test_kind == TestKind::Within {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-reserved",
            &op_path,
            "`within` is reserved and not yet supported",
        ));
        return;
    }
    if !profile.allowed_tests.contains(&test_kind) {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-not-allowed",
            &op_path,
            format!(
                "test `{}` is not allowed at site `{}`",
                test_kind.as_str(),
                profile.name
            ),
        ));
        return;
    }

    if spec.ty.is_null_only() && test_kind != TestKind::IsNull {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-type",
            &op_path,
            format!(
                "type `{}` supports only `isNull`, not `{}`",
                spec.ty.as_str(),
                test_kind.as_str()
            ),
        ));
        return;
    }

    if test_kind.is_ordering() && !spec.ty.supports_ordering() {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-type",
            &op_path,
            format!(
                "ordering test `{}` is not supported for type `{}`",
                test_kind.as_str(),
                spec.ty.as_str()
            ),
        ));
        return;
    }

    if test_kind.is_caller_only() && !spec.ty.is_text_like() {
        errors.push(PredicateDiagnostic::new(
            "predicate.test-type",
            &op_path,
            format!(
                "function `{}` requires a text field, not `{}`",
                test_kind.as_str(),
                spec.ty.as_str()
            ),
        ));
        return;
    }

    match &mut test.operator {
        FieldOperator::IsNull(_)
        | FieldOperator::StartsWith(_)
        | FieldOperator::Contains(_)
        | FieldOperator::Within(_) => {}
        FieldOperator::In(values) => {
            if !profile.allowed_operands.contains(&OperandKind::Literal) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.operand-not-allowed",
                    &op_path,
                    format!(
                        "literal operands are not allowed at site `{}`",
                        profile.name
                    ),
                ));
                return;
            }
            let errors_before = errors.len();
            for (idx, lit) in values.iter_mut().enumerate() {
                check_and_normalize_literal(lit, spec, &join_index(&op_path, idx), errors);
            }
            if errors.len() == errors_before {
                let mut seen = BTreeSet::new();
                for lit in values.iter() {
                    if !seen.insert(lit) {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.in-size",
                            &op_path,
                            "`in` values must be distinct",
                        ));
                        break;
                    }
                }
            }
        }
        FieldOperator::Equals(operand)
        | FieldOperator::AtLeast(operand)
        | FieldOperator::AtMost(operand)
        | FieldOperator::LessThan(operand)
        | FieldOperator::GreaterThan(operand) => {
            let op_kind = operand.kind();
            if !profile.allowed_operands.contains(&op_kind) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.operand-not-allowed",
                    &op_path,
                    format!(
                        "`{}` operand is not allowed at site `{}`",
                        op_kind.as_str(),
                        profile.name
                    ),
                ));
                return;
            }
            match operand {
                Operand::Literal(lit) => check_and_normalize_literal(lit, spec, &op_path, errors),
                Operand::Input(input_id) => {
                    let Some(input_spec) = catalog.inputs.get(input_id.as_str()) else {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.input-type",
                            &op_path,
                            "unknown input".to_owned(),
                        ));
                        return;
                    };
                    if !input_spec.required {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.input-type",
                            &op_path,
                            "referenced input must be required".to_owned(),
                        ));
                    }
                    let compatible = if test_kind.is_ordering() {
                        spec.ty == input_spec.ty
                    } else {
                        spec.ty.input_compatible_with(input_spec.ty)
                    };
                    if !compatible {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.input-type",
                            &op_path,
                            format!(
                                "input of type `{}` is incompatible with field type `{}`",
                                input_spec.ty.as_str(),
                                spec.ty.as_str()
                            ),
                        ));
                    }
                }
                Operand::Today(_) => {
                    if spec.ty != NeutralType::Date {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.test-type",
                            &op_path,
                            format!(
                                "`today` operand requires a `date` subject, not `{}`",
                                spec.ty.as_str()
                            ),
                        ));
                    }
                }
            }
        }
    }
}

fn check_and_normalize_literal(
    lit: &mut ScalarValue,
    spec: &SubjectSpec,
    path: &str,
    errors: &mut Vec<PredicateDiagnostic>,
) {
    match spec.ty {
        NeutralType::Boolean => {
            if !matches!(lit, ScalarValue::Boolean(_)) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.literal-type",
                    path,
                    "expected a boolean literal",
                ));
            }
        }
        NeutralType::Int64 => {
            if !matches!(lit, ScalarValue::Integer(_)) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.literal-type",
                    path,
                    "expected an integer literal",
                ));
            }
        }
        NeutralType::String | NeutralType::Text => {
            if !matches!(lit, ScalarValue::String(_)) {
                errors.push(PredicateDiagnostic::new(
                    "predicate.literal-type",
                    path,
                    "expected a string literal",
                ));
            }
        }
        NeutralType::VocabularyCode => match lit {
            ScalarValue::String(s) => {
                if let Some(vocab) = &spec.vocabulary {
                    if !vocab.contains(s.as_str()) {
                        errors.push(PredicateDiagnostic::new(
                            "predicate.literal-type",
                            path,
                            "value is not a declared code in the field's vocabulary",
                        ));
                    }
                }
            }
            _ => {
                errors.push(PredicateDiagnostic::new(
                    "predicate.literal-type",
                    path,
                    "expected a string vocabulary code literal",
                ));
            }
        },
        NeutralType::Decimal => match lit {
            ScalarValue::String(s) => match DecimalValue::parse(s) {
                Some(canonical) => *s = canonical.canonical_string(),
                None => errors.push(PredicateDiagnostic::new(
                    "predicate.literal-type",
                    path,
                    "expected a decimal string matching `^-?(0|[1-9][0-9]*)(\\.[0-9]+)?$`",
                )),
            },
            _ => errors.push(PredicateDiagnostic::new(
                "predicate.literal-type",
                path,
                "expected a decimal string literal",
            )),
        },
        NeutralType::Date => match lit {
            ScalarValue::String(s) => {
                if chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_err() || s.len() != 10 {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.literal-type",
                        path,
                        "expected a date string formatted as `YYYY-MM-DD`",
                    ));
                }
            }
            _ => errors.push(PredicateDiagnostic::new(
                "predicate.literal-type",
                path,
                "expected a date string literal",
            )),
        },
        NeutralType::Timestamp => match lit {
            ScalarValue::String(s) => {
                if parse_timestamp_micros(s).is_none() {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.literal-type",
                        path,
                        "expected an RFC 3339 timestamp string literal",
                    ));
                }
            }
            _ => errors.push(PredicateDiagnostic::new(
                "predicate.literal-type",
                path,
                "expected an RFC 3339 timestamp string literal",
            )),
        },
        NeutralType::Uuid | NeutralType::Reference => match lit {
            ScalarValue::String(s) => {
                if !is_canonical_uuid(s) {
                    errors.push(PredicateDiagnostic::new(
                        "predicate.literal-type",
                        path,
                        "expected a canonical lowercase UUID string literal",
                    ));
                }
            }
            _ => errors.push(PredicateDiagnostic::new(
                "predicate.literal-type",
                path,
                "expected a UUID string literal",
            )),
        },
        NeutralType::Structured | NeutralType::Geometry => {
            errors.push(PredicateDiagnostic::new(
                "predicate.test-type",
                path,
                format!("type `{}` supports only `isNull`", spec.ty.as_str()),
            ));
        }
    }
}

pub(crate) fn is_canonical_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
    }
    true
}

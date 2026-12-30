// SPDX-License-Identifier: Apache-2.0
//! Reviewed, local calculations. Callers pin the declaration in the package,
//! check the actual input mappings and their origins, and compare the effective
//! limits with installation policy. Only the closed business projection enters
//! Rhai. A result carries no private source, receipt, identity or authority.
//!
//! The single public entry defaults to `transform(input)`. Use checked integer
//! operators, `min` and `max`, iterate arrays, and use `len` on an array, map
//! or string. `contains` tests a map key or substring. Strings also support
//! `starts_with` and `ends_with`. Private functions share the same work budget.
use crate::{fields, problem, Basis, Checked, Diagnostic, Field, Fields, Type};
use registry_platform_script::rhai::{self as platform, RhaiBaseEngine, RhaiLimits, RhaiProfile};
use registry_platform_yaml::{BoundedU32, Digest, LocalId};
use rhai::{
    Array, Engine, EvalAltResult, Expr, FnAccess, Map, OptimizationLevel, ParseErrorType, Position,
    Stmt, AST, INT,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

mod task;
pub use task::{ResultRecord, Run};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Rhai,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Script {
    pub runtime: Runtime,
    /// Relative `scripts/<local-id>.rhai` file inside this project.
    pub file: String,
    #[serde(default = "default_entry")]
    pub entry: LocalId,
    pub inputs: Fields,
    pub outputs: Fields,
}

fn default_entry() -> LocalId {
    LocalId::new("transform").expect("fixed identifier")
}

/// Effective limits are part of the reviewed execution identity. No zero or
/// omitted setting may silently disable a bound. Rhai counts aggregate array
/// entries, map values and string bytes within each structured value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub maximum_operations: BoundedU32<1, 100000>,
    pub maximum_call_levels: BoundedU32<1, 32>,
    pub maximum_expression_depth: BoundedU32<1, 64>,
    pub maximum_string_bytes: BoundedU32<1, 16384>,
    pub maximum_array_items: BoundedU32<1, 256>,
    pub maximum_map_entries: BoundedU32<1, 256>,
    pub maximum_source_bytes: BoundedU32<1, 65536>,
    pub maximum_input_bytes: BoundedU32<1, 131072>,
    pub maximum_output_bytes: BoundedU32<1, 131072>,
    pub maximum_evaluation_milliseconds: BoundedU32<1, 1000>,
}

impl Default for Limits {
    fn default() -> Self {
        fn ceiling<const MAX: u32>() -> BoundedU32<1, MAX> {
            BoundedU32::new(MAX).expect("positive upper bound")
        }
        Self {
            maximum_operations: ceiling(),
            maximum_call_levels: ceiling(),
            maximum_expression_depth: ceiling(),
            maximum_string_bytes: ceiling(),
            maximum_array_items: ceiling(),
            maximum_map_entries: ceiling(),
            maximum_source_bytes: ceiling(),
            maximum_input_bytes: ceiling(),
            maximum_output_bytes: ceiling(),
            maximum_evaluation_milliseconds: ceiling(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Pins {
    pub source_digest: Digest,
    pub engine: String,
    pub helpers: String,
    pub limits: Limits,
}

impl Pins {
    /// Construct at review. Reuse the approved pins when compiling for a run.
    pub fn new(source: &[u8], limits: Limits) -> Self {
        Self {
            source_digest: Digest::new(registry_platform_config::sha256_uri(source))
                .expect("SHA-256 digest"),
            engine: "rhai-1.27.0".into(),
            helpers: "flow-pure-v1".into(),
            limits,
        }
    }
}

impl Limits {
    fn engine(self, deadline: Option<Instant>) -> Engine {
        let profile = RhaiProfile {
            base: RhaiBaseEngine::Raw,
            limits: RhaiLimits {
                operations: self.maximum_operations.get().into(),
                call_levels: self.maximum_call_levels.get() as usize,
                expression_depth: self.maximum_expression_depth.get() as usize,
                string_bytes: self.maximum_string_bytes.get() as usize,
                array_items: self.maximum_array_items.get() as usize,
                map_entries: self.maximum_map_entries.get() as usize,
                modules: 0,
            },
            maximum_source_bytes: self.maximum_source_bytes.get() as usize,
            disabled_symbols: &[
                "import", "export", "eval", "print", "debug", "Fn", "call", "curry", "try",
                "catch", "**", "**=",
            ],
            allow_anonymous_fn: false,
        };
        platform::build_engine(&profile, deadline, |engine| {
            // Check even unreachable branches. Do not fold a call away or
            // substitute a missing variable or property with a default.
            engine
                .set_optimization_level(OptimizationLevel::None)
                .set_strict_variables(true)
                .set_fail_on_invalid_map_property(true)
                .set_max_functions(128)
                .set_max_variables(128)
                .register_iterator::<Array>()
                .register_fn("min", INT::min)
                .register_fn("max", INT::max)
                .register_fn("len", |s: &str| s.chars().count() as INT)
                .register_fn("len", |a: &mut Array| a.len() as INT)
                .register_fn("len", |m: &mut Map| m.len() as INT)
                .register_fn("contains", |m: &mut Map, key: &str| m.contains_key(key))
                .register_fn("contains", |s: &str, part: &str| s.contains(part))
                .register_fn("starts_with", |s: &str, part: &str| s.starts_with(part))
                .register_fn("ends_with", |s: &str, part: &str| s.ends_with(part));
        })
    }
}

/// A checked in-memory program. Persist the reviewed bytes and pins, never the AST.
#[derive(Clone)]
pub struct Compiled {
    script: Script,
    ast: AST,
    limits: Limits,
}

impl std::fmt::Debug for Compiled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiled")
            .field("file", &self.script.file)
            .field("entry", &self.script.entry)
            .finish_non_exhaustive()
    }
}

fn valid_contract(fields: &Fields, output: bool, proposed: bool) -> bool {
    let valid = |f: &Field| {
        (!f.publish || output && f.kind != Type::Collection)
            && f.on.is_empty()
            && f.basis != Basis::Unclassified
            && (!f.constant || !output && f.basis != Basis::Confirmed)
            && (!output
                || (f.kind != Type::Reference
                    && f.identity.is_none()
                    && (f.basis == Basis::Proposed || !proposed && f.basis == Basis::Derived)))
    };
    fields.len() <= 128
        && fields.iter().all(|(name, f)| {
            fields::field_name(name)
                && f.well_formed()
                && valid(f)
                && f.items
                    .as_ref()
                    .is_none_or(|row| row.values().all(|f| valid(f) && !f.publish))
        })
}

impl Script {
    fn failure(&self, class: &str, message: &str, remedy: &str, position: Position) -> Diagnostic {
        let mut d = problem(class, &self.entry, message, remedy).at(&self.file);
        if let Some(source) = &mut d.finding.source {
            source.line = position.line();
            source.column = position.position();
        }
        d
    }

    fn exhausted(&self, position: Position) -> Diagnostic {
        self.failure("script.resource-limit", "The calculation exceeded a pinned work, size or time limit.",
            "Reduce source size, mapped data, nesting or work and test against the approved limits.", position)
    }

    /// Check the exact packaged bytes without reading a file or invoking the entry.
    pub fn compile(&self, source: &[u8], pins: &Pins) -> Checked<Compiled> {
        if !self
            .file
            .strip_prefix("scripts/")
            .and_then(|s| s.strip_suffix(".rhai"))
            .is_some_and(fields::local)
        {
            return Err(problem(
                "script.file",
                &self.entry,
                "A script must be a local packaged file.",
                "Use scripts/<local-id>.rhai relative to flow.yaml.",
            )
            .at("flow.yaml"));
        }
        if source.len() > pins.limits.maximum_source_bytes.get() as usize {
            return Err(self.exhausted(Position::NONE));
        }
        if *pins != Pins::new(source, pins.limits) {
            return Err(self.failure(
                "script.pin",
                "The script source, interpreter or helpers differ from review.",
                "Supply the reviewed source and the pinned interpreter and helper versions.",
                Position::NONE,
            ));
        }
        let proposed = self.inputs.values().any(|f| f.basis == Basis::Proposed);
        if !valid_contract(&self.inputs, false, false)
            || self.outputs.is_empty()
            || !valid_contract(&self.outputs, true, proposed)
        {
            return Err(self.failure("script.contract", "The script contract has an invalid shape or basis.",
                "Declare bounded inputs and derived outputs. Mark all outputs proposed if any input is proposed. Return no references.", Position::NONE));
        }
        let syntax = |position| {
            self.failure(
                "script.syntax",
                "The script has invalid or disabled syntax.",
                "Use UTF-8 Rhai with only declared variables, local functions and pure helpers.",
                position,
            )
        };
        let source =
            std::str::from_utf8(source).map_err(|_script_not_utf8| syntax(Position::NONE))?;
        let engine = pins.limits.engine(None);
        // Compile on this engine so strict variables and the unoptimized
        // call inventory apply to the entire source, including private helpers.
        let ast = engine.compile(source).map_err(|e| match e.err_type() {
            ParseErrorType::ExprTooDeep
            | ParseErrorType::TooManyFunctions
            | ParseErrorType::LiteralTooLarge(..) => self.exhausted(e.position()),
            _ => syntax(e.position()),
        })?;
        self.check_calls(&engine, &ast)?;
        Ok(Compiled {
            script: self.clone(),
            ast,
            limits: pins.limits,
        })
    }

    fn check_calls(&self, engine: &Engine, ast: &AST) -> Checked<()> {
        use rhai::ASTNode::{Expr as Expression, Stmt as Statement};
        let entry = |pos| {
            self.failure("script.entry", "The script entry does not match the declaration.",
            "Define one public function taking one input object. Keep helpers private and remove top-level statements.", pos)
        };
        if let Some(stmt) = ast.statements().first() {
            return Err(entry(stmt.position()));
        }
        let mut functions: crate::Index<usize> = engine
            .collect_fn_metadata(
                None,
                |f| Some((f.metadata.name.to_string(), f.metadata.num_params)),
                true,
            )
            .into_iter()
            .collect();
        let mut found = false;
        for f in ast.iter_functions() {
            let public = f.access == FnAccess::Public;
            if public != (f.name == self.entry.as_str())
                || public && f.params.len() != 1
                || f.this_type.is_some()
                || functions.insert(f.name.into(), f.params.len()).is_some()
            {
                return Err(entry(Position::NONE));
            }
            found |= public;
        }
        if !found {
            return Err(entry(Position::NONE));
        }
        let mut invalid = None;
        ast.walk(&mut |path| {
            let (call, pos, receiver) = match path.last() {
                Some(Expression(Expr::FnCall(call, pos)) | Statement(Stmt::FnCall(call, pos))) => {
                    (call, pos, 0)
                }
                Some(Expression(Expr::MethodCall(call, pos))) => (call, pos, 1),
                Some(Expression(Expr::FloatConstant(_, pos) | Expr::ThisPtr(pos))) => {
                    invalid = Some(*pos);
                    return false;
                }
                _ => return true,
            };
            if call.is_qualified()
                || call.capture_parent_scope
                || call.op_token.is_none()
                    && functions.get(call.name.as_str()) != Some(&(call.args.len() + receiver))
            {
                invalid = Some(*pos);
                return false;
            }
            true
        });
        if let Some(pos) = invalid {
            return Err(self.failure("script.helper", "The calculation uses an unsupported value or call.",
                "Use integer arithmetic, local functions or the approved string, map and array helpers.", pos));
        }
        Ok(())
    }

    fn evaluation_error(&self, mut error: &EvalAltResult) -> Diagnostic {
        while let EvalAltResult::ErrorInFunctionCall(_, _, inner, _) = error {
            error = inner;
        }
        let pos = error.position();
        if platform::classify_failure(error) == platform::RhaiFailureCategory::ResourceExhausted
            || matches!(
                error,
                EvalAltResult::ErrorTerminated(..) | EvalAltResult::ErrorTooManyVariables(..)
            )
        {
            self.exhausted(pos)
        } else if matches!(error, EvalAltResult::ErrorArithmetic(..)) {
            self.failure(
                "script.arithmetic",
                "A checked arithmetic operation failed.",
                "Check divisors and the integer range of each intermediate result.",
                pos,
            )
        } else {
            self.failure("script.execution", "The calculation failed.",
                "Check argument types, optional fields and collection indices at the indicated expression.", pos)
        }
    }
}

impl Script {
    fn bad_input(&self, field: &str) -> Diagnostic {
        problem(
            "script.input",
            field,
            "The input object does not match the script contract.",
            "Map exactly the permitted fields with their declared types and bounds.",
        )
        .at(&self.file)
    }

    fn bad_output(&self, field: &str) -> Diagnostic {
        problem(
            "script.output",
            field,
            "The result does not match the script contract.",
            "Return one object containing exactly the declared outputs within their bounds.",
        )
        .at(&self.file)
    }

    fn bounded_bytes(&self, value: &Value, limit: u32) -> Checked<Vec<u8>> {
        registry_platform_canonical_json::canonicalize_json(value)
            .ok()
            .filter(|bytes| bytes.len() <= limit as usize)
            .ok_or_else(|| self.exhausted(Position::NONE))
    }

    fn checked_input(&self, input: &Value, limits: Limits) -> Checked<Vec<u8>> {
        fields::validate(&self.inputs, input, &self.entry).map_err(|e| self.bad_input(&e.field))?;
        self.bounded_bytes(input, limits.maximum_input_bytes.get())
    }

    fn check_result(&self, output: &Value, limits: Limits) -> Checked<()> {
        fields::validate(&self.outputs, output, &self.entry)
            .map_err(|e| self.bad_output(&e.field))?;
        self.bounded_bytes(output, limits.maximum_output_bytes.get())
            .map(drop)
    }
}

impl Compiled {
    /// Keep a supplier diagnostic attached to the pinned file in its package.
    pub(crate) fn imported(&self, file: &str) -> Self {
        let mut compiled = self.clone();
        compiled.script.file = file.into();
        compiled
    }

    /// One fresh scope per call. The monotonic deadline may stop work, but the
    /// program cannot observe it. A failure returns no partial or default result.
    pub fn evaluate(&self, input: &Value) -> Checked<Value> {
        self.script.checked_input(input, self.limits)?;
        self.evaluate_checked(input)
    }

    fn evaluate_checked(&self, input: &Value) -> Checked<Value> {
        let script = &self.script;
        let argument = rhai::serde::to_dynamic(input)
            .map_err(|_may_quote_script_input| script.bad_input(&script.entry))?;
        let deadline = Instant::now()
            + Duration::from_millis(self.limits.maximum_evaluation_milliseconds.get().into());
        let engine = self.limits.engine(Some(deadline));
        engine
            .ensure_data_size_within_limits(&argument)
            .map_err(|e| script.evaluation_error(&e))?;
        let result =
            platform::call_with_fresh_scope(&engine, &self.ast, &script.entry, (argument,))
                .map_err(|e| script.evaluation_error(&e))?;
        engine
            .ensure_data_size_within_limits(&result)
            .map_err(|e| script.evaluation_error(&e))?;
        let output = rhai::serde::from_dynamic(&result)
            .map_err(|_may_quote_script_result| script.bad_output(&script.entry))?;
        script.check_result(&output, self.limits)?;
        if Instant::now() >= deadline {
            return Err(script.exhausted(Position::NONE));
        }
        Ok(output)
    }
}

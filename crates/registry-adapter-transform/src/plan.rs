// SPDX-License-Identifier: Apache-2.0

//! Compile only reviewed, deterministic code. No pack, file, service or
//! ambient process state is consulted when the plan is applied.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use registry_platform_config::sha256_uri;
use registry_platform_script::rhai::{
    build_engine, call_with_fresh_scope, classify_failure, compile_entrypoint, RhaiBaseEngine,
    RhaiFailureCategory, RhaiLimits, RhaiProfile,
};
use registry_platform_yaml::Diagnostic;
use rhai::{Dynamic, EvalAltResult, AST};
use serde_json::Value;

use crate::joins::JoinPlan;
use crate::public_schema::{check_public_schema, CheckedPublicSchema};
use crate::{
    AdapterMapping, Budget, CodeMap, IngestionMode, MappingTarget, Refusal, MAXIMUM_DOCUMENT_BYTES,
    MAXIMUM_OPERATIONS,
};

mod selection;
use selection::Projection;

/// Rhai counts string bytes, array items and map entries over the whole
/// nested value, not per container. A script holds the reply it was given,
/// at most [`MAXIMUM_DOCUMENT_BYTES`], and may keep a second copy beside it,
/// so each ceiling is sized from that cap: any reply the runtime accepts can
/// be processed at the declared page maximum.
const STRING_BYTES: usize = 2 * MAXIMUM_DOCUMENT_BYTES;
/// An array item needs at least two bytes of JSON (a value and a comma).
const ARRAY_ITEMS: usize = MAXIMUM_DOCUMENT_BYTES / 2;
/// A map entry needs at least four bytes of JSON (a key, a colon, a value).
const MAP_ENTRIES: usize = MAXIMUM_DOCUMENT_BYTES / 4;

/// The engine contract the entrypoints compile and run under. The
/// operations, depth and source ceilings are the limits every maintained
/// runtime profile publishes; the data ceilings follow the reply cap. The
/// deterministic base has no native call that reads the clock or blocks, so
/// the call deadline bounds every entrypoint run.
pub const SCRIPT_PROFILE: RhaiProfile = RhaiProfile {
    limits: RhaiLimits {
        operations: MAXIMUM_OPERATIONS,
        call_levels: 32,
        expression_depth: 64,
        modules: 0,
        string_bytes: STRING_BYTES,
        array_items: ARRAY_ITEMS,
        map_entries: MAP_ENTRIES,
    },
    base: RhaiBaseEngine::Deterministic,
    disabled_symbols: &["import", "export", "eval", "print", "debug"],
    allow_anonymous_fn: false,
    maximum_source_bytes: crate::MAXIMUM_GENERATED_SCRIPT_BYTES,
};

/// Change this identifier whenever execution semantics change independently
/// of the generated script or checked model.
const EXECUTION_PROFILE: &str = "adapter/transform/v2";

enum Selection {
    Scalar(Vec<(usize, Vec<crate::PathSegment>)>),
    Prepared(Projection),
}

/// The checked program is immutable. Each application builds and drops
/// its own indices, selected values, budget and Rhai scope.
pub struct TransformPlan {
    model: AdapterMapping,
    schema: CheckedPublicSchema,
    script: AST,
    tables: BTreeMap<String, CodeMap>,
    selection: Selection,
    joins: Option<JoinPlan>,
    identity: String,
}

impl std::fmt::Debug for TransformPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransformPlan")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

use crate::tables::{invalid, prepare};

impl TransformPlan {
    /// Resolve only referenced code tables. An unrelated table belongs to
    /// its own consumer and does not change the meaning of this mapping.
    pub fn compile(
        model: &AdapterMapping,
        schema: &Value,
        tables: &[CodeMap],
    ) -> Result<Self, Vec<Diagnostic>> {
        Self::build(model, schema, tables, None)
    }

    /// Verify an already captured script against its model and compile
    /// those same bytes. The host verifies the artifact pins and paths.
    pub fn compile_reviewed(
        model: &AdapterMapping,
        schema: &Value,
        tables: &[CodeMap],
        model_file: &str,
        script: &[u8],
    ) -> Result<Self, Vec<Diagnostic>> {
        Self::build(model, schema, tables, Some((model_file, script)))
    }

    fn build(
        model: &AdapterMapping,
        schema: &Value,
        tables: &[CodeMap],
        reviewed: Option<(&str, &[u8])>,
    ) -> Result<Self, Vec<Diagnostic>> {
        if model.mapping.target == MappingTarget::SourceRequest {
            return Err(invalid(
                "/mapping/target",
                "source-request supports check and generation only",
            ));
        }
        let schema = check_public_schema(schema.clone()).map_err(|_| {
            invalid(
                "/mapping/targetSchema",
                "the target must be a closed, bounded, versioned schema",
            )
        })?;
        let (script, resolved) = prepare(model, schema.as_value(), tables, reviewed)?;
        let joins = if model.joins.is_empty() {
            None
        } else {
            Some(
                JoinPlan::compile(&model.joins)
                    .map_err(|_| invalid("/joins", "invalid relationship plan"))?,
            )
        };
        let selection = if model.requires_binding() {
            Selection::Prepared(Projection::compile(model, schema.as_value())?)
        } else {
            let selectors = model
                .assignments
                .iter()
                .enumerate()
                .filter_map(|(i, a)| {
                    let path = a.from.as_deref()?;
                    let steps = crate::parse_selector(path).expect("checked selector");
                    Some((i, steps))
                })
                .collect();
            Selection::Scalar(selectors)
        };
        let ast = compile_entrypoint(&SCRIPT_PROFILE, &script, model.entrypoint(), &[1]).map_err(
            |_| {
                invalid(
                    "/mapping/entrypoint",
                    "the generated script cannot compile under the Adapter execution profile",
                )
            },
        )?;
        // The typed model contains the target, wrapper, joins and entrypoint.
        // The generated header names a local file. Hosts separately bind
        // its exact approved bytes. The semantic identity is portable.
        let identity = sha256_uri(
            &serde_json::to_vec(&(
                EXECUTION_PROFILE,
                model,
                schema.as_value(),
                &resolved,
                script.lines().skip(3).collect::<Vec<_>>(),
            ))
            .expect("checked plan is serializable"),
        );
        Ok(Self {
            model: model.clone(),
            schema,
            script: ast,
            tables: resolved,
            selection,
            joins,
            identity,
        })
    }

    #[must_use]
    pub fn identity(&self) -> &str {
        &self.identity
    }
    #[must_use]
    pub fn schema(&self) -> &CheckedPublicSchema {
        &self.schema
    }
    #[must_use]
    pub fn model(&self) -> &AdapterMapping {
        &self.model
    }
    #[must_use]
    pub fn code_map_ids(&self) -> BTreeSet<&str> {
        self.tables.keys().map(String::as_str).collect()
    }

    /// Return just the typed result. A refusal never returns a partial document.
    pub fn apply(&self, source: &Value, mut budget: Budget) -> Result<Value, Refusal> {
        budget.charge(1)?;
        check_size(source, budget.bytes)?;
        let argument = match &self.selection {
            Selection::Prepared(projection) => {
                let relations = self
                    .joins
                    .as_ref()
                    .map(|j| j.evaluate(source, &mut budget))
                    .transpose()?;
                let selected =
                    projection.select(source, relations.as_ref(), &self.tables, &mut budget)?;
                Dynamic::from(Prepared(selected))
            }
            Selection::Scalar(selectors) => {
                for (index, steps) in selectors {
                    let assignment = &self.model.assignments[*index];
                    let target = &assignment.target;
                    let omit = assignment.when_missing == crate::WhenMissing::Omit;
                    let value = selection::walk(source, steps, target, &mut budget)?;
                    selection::scalar(value, target, omit, None, &mut budget)?;
                }
                if !crate::integers_fit_engine(source) {
                    return Err(Refusal::new("mapping.engine", ""));
                }
                rhai::serde::to_dynamic(source).map_err(|_| Refusal::new("mapping.engine", ""))?
            }
        };
        let argument = if self.model.mapping.target == MappingTarget::Ingestion {
            let mut exchange = rhai::Map::new();
            exchange.insert("body".into(), argument);
            Dynamic::from_map(exchange)
        } else {
            argument
        };
        budget.charge(1)?;
        // Rhai interprets a zero operations limit as unlimited.
        if budget.remaining == 0 {
            return Err(Refusal::exhausted());
        }
        let mut profile = SCRIPT_PROFILE;
        profile.limits.operations = budget.remaining;
        let engine = build_engine(&profile, Some(budget.deadline), |engine| {
            if matches!(self.selection, Selection::Prepared(_)) {
                engine.register_fn("mapping_bound", |prepared: Prepared| prepared.0);
            }
        });
        let result =
            call_with_fresh_scope(&engine, &self.script, self.model.entrypoint(), (argument,))
                .map_err(|err| self.refusal(&err))?;
        let output: Value =
            rhai::serde::from_dynamic(&result).map_err(|_| Refusal::new("mapping.engine", ""))?;
        check_size(&output, budget.bytes)?;
        if Instant::now() >= budget.deadline {
            return Err(Refusal::exhausted());
        }
        let item = if self.model.mapping.ingestion_mode == Some(IngestionMode::Proposal) {
            &output["startInput"]["input"]
        } else {
            &output
        };
        let valid = self.schema.validates(item);
        if Instant::now() >= budget.deadline {
            return Err(Refusal::exhausted());
        }
        if !valid {
            return Err(Refusal::new("mapping.schema", ""));
        }
        Ok(output)
    }

    fn refusal(&self, mut cause: &EvalAltResult) -> Refusal {
        while let EvalAltResult::ErrorInFunctionCall(_, _, inner, _) = cause {
            cause = inner;
        }
        if matches!(cause, EvalAltResult::ErrorTerminated(..))
            || classify_failure(cause) == RhaiFailureCategory::ResourceExhausted
        {
            return Refusal::exhausted();
        }
        if let EvalAltResult::ErrorRuntime(payload, _) = cause {
            if let Ok(text) = payload.as_immutable_string_ref() {
                if let Some((category, target)) = text.split_once(": ") {
                    for code in ["mapping.missing", "mapping.duplicate", "mapping.conversion"] {
                        if code == category && self.model.read_targets().iter().any(|t| t == target)
                        {
                            return Refusal::new(code, target);
                        }
                    }
                }
            }
        }
        Refusal::new("mapping.engine", "")
    }
}

/// This value can only be constructed by the checked native selection.
/// Ordinary Rhai hosts cannot run a generated join against an unchecked map.
#[derive(Clone)]
struct Prepared(Dynamic);

struct ByteLimit(usize);
impl std::io::Write for ByteLimit {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(std::io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn check_size(value: &Value, limit: usize) -> Result<(), Refusal> {
    serde_json::to_writer(ByteLimit(limit), value).map_err(|_| Refusal::exhausted())
}

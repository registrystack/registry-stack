// SPDX-License-Identifier: Apache-2.0
//! Compile-only inspection of a caller's Action Plan. The caller supplies the
//! declarations, never an engine or an executable. Ranges are UTF-8 byte
//! offsets into this exact source, excluding string delimiters.

use super::{
    compile_entrypoint_detailed, engine_with_date, register_action_helpers, EntrypointCompileError,
    MAXIMUM_SOURCE_BYTES, SCRIPT_PROFILE,
};
use crate::rhai_literal_lint as lint;
use rhai::{ASTNode, Engine, Expr, Position, Stmt};
use std::ops::Range;

pub struct Context<'a> {
    pub entrypoint: &'a str,
    pub effects: &'a [&'a str],
    pub refusals: &'a [&'a str],
    pub timezone: Option<&'a str>,
    pub evidence: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Input,
    RefusalField,
    Effect,
    Refusal,
    /// A set key is scoped to a particular literal effect ID.
    Field(String),
    /// Only optional fields on a patch can be cleared.
    Clear(String),
}

#[derive(Debug)]
pub struct Literal {
    pub kind: Kind,
    pub key: String,
    pub range: Range<usize>,
    pub quoted: bool,
}

#[derive(Debug)]
pub struct Finding {
    pub code: &'static str,
    pub recovery: &'static str,
    pub offset: Option<usize>,
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub helpers: Vec<String>,
    pub disabled_symbols: Vec<&'static str>,
    pub findings: Vec<Finding>,
    pub literals: Vec<Literal>,
    /// Dynamic accesses, indirect returns and unsupported spellings have no target.
    pub partial: bool,
}

mod bindings;
pub use bindings::{
    bindings, bindings_with_assets, module_assets, module_matches, Binding, BindingError,
    Declaration,
};

pub fn analyze(source: &str, context: &Context<'_>) -> Analysis {
    let mut result = Analysis::default();
    if source.is_empty() || source.len() > MAXIMUM_SOURCE_BYTES {
        result.fault(
            "breg.action.handler-source-bound",
            "Supply a nonempty script of at most 65536 bytes.",
            None,
        );
        return result;
    }

    // Register helpers without a clock, scope or module resolver. Use the
    // actual registrations so overloads and helper additions stay in sync.
    let date = time::macros::date!(2000 - 01 - 01);
    let zone = context.timezone.is_some_and(|name| {
        registry_platform_calendar::local_date(chrono::DateTime::UNIX_EPOCH, name).is_ok()
    });
    let mut helpers = Engine::new_raw();
    register_action_helpers(&mut helpers, zone.then_some(date));
    result.helpers = lint::function_names(&helpers).into_iter().collect();
    if context.evidence {
        result.helpers.push("evidence::resolve".to_owned());
    }
    let mut engine = engine_with_date(None, Some(date));
    result.disabled_symbols = SCRIPT_PROFILE.disabled_symbols.to_vec();
    if engine.is_symbol_disabled("curry") {
        result.disabled_symbols.push("curry");
    }

    let offsets = Offsets::new(source);
    // Keep the same entrypoint and Evidence checks as the Action compiler.
    if let Err(error) = compile_entrypoint_detailed(source, context.entrypoint) {
        match error {
            EntrypointCompileError::Parse(pos) => result.fault(
                "breg.action.handler-parse",
                "Correct the Rhai syntax or unsupported construct.",
                offsets.at(pos),
            ),
            EntrypointCompileError::Entrypoint => result.fault(
                "breg.action.handler-entrypoint",
                "Declare one public entry point with one parameter and no overloaded functions.",
                None,
            ),
            EntrypointCompileError::SourceBound => result.fault(
                "breg.action.handler-source-bound",
                "Reduce the script size.",
                None,
            ),
        }
        return result;
    }
    if crate::action_handler::compile_source_for_function(
        source,
        context.entrypoint,
        context.evidence,
    )
    .is_err()
    {
        result.fault(
            "breg.action.handler-helper-contract",
            "Check the Action's Evidence declaration and the two arguments to evidence::resolve.",
            None,
        );
    }
    if !zone && crate::action_handler::source_uses_today(source, context.entrypoint) {
        result.fault(
            if context.timezone.is_some() {
                "breg.timezone.unknown"
            } else {
                "breg.timezone.required"
            },
            "Declare a valid project timezone before calling today().",
            None,
        );
    }
    let Ok(mut ast) = engine
        .set_optimization_level(rhai::OptimizationLevel::None)
        .compile(source)
    else {
        result.partial = true;
        return result;
    };
    for call in lint::unavailable_in(&ast, &engine) {
        result.fault(
            "breg.action.plan-unavailable",
            "Remove the call unavailable to Action Plans.",
            offsets.at(call.position),
        );
    }
    ast.clear_statements();
    ast.retain_functions(|_, _, name, arity| name == context.entrypoint && arity == 1);
    let Some(param) = super::platform::entrypoint_parameters(&ast, context.entrypoint)
        .first()
        .copied()
    else {
        result.partial = true;
        return result;
    };
    result.read_inputs(&ast, param, &offsets);
    let outcomes = lint::direct_returns(&ast);
    result.partial |= outcomes.is_empty();
    for outcome in &outcomes {
        result.read_outcome(outcome, &offsets);
    }
    let refusals = context.refusals.iter().copied().collect();
    let effects = context.effects.iter().copied().collect();
    for fault in lint::check_returns(outcomes, &refusals, &effects) {
        result.fault(fault.code, fault.message, offsets.at(fault.position));
    }
    result.literals.sort_by_key(|item| item.range.start);
    result
}

impl Analysis {
    fn fault(&mut self, code: &'static str, recovery: &'static str, offset: Option<usize>) {
        self.partial = true;
        self.findings.push(Finding {
            code,
            recovery,
            offset,
        });
    }

    fn read_inputs(&mut self, ast: &rhai::AST, param: &str, offsets: &Offsets<'_>) {
        // A shadow, rebinding or mutation anywhere in this entry point makes
        // input provenance uncertain. No local dataflow is assumed.
        let mut rebound = false;
        ast.walk(&mut |path| {
            match path.last() {
                Some(ASTNode::Stmt(Stmt::Var(v, ..))) => rebound |= v.0.name == param,
                Some(ASTNode::Stmt(Stmt::For(v, ..))) => {
                    rebound |= v.0.name == param || v.1.as_ref().is_some_and(|i| i.name == param)
                }
                Some(ASTNode::Stmt(Stmt::TryCatch(v, ..))) => rebound |= variable(&v.expr, param),
                Some(ASTNode::Stmt(Stmt::Assignment(v))) => {
                    let lhs = match &v.1.lhs {
                        Expr::Dot(dot, ..) | Expr::Index(dot, ..) => &dot.lhs,
                        expr => expr,
                    };
                    rebound |= variable(lhs, param);
                }
                Some(ASTNode::Expr(expr)) if variable(expr, param) => {
                    let [.., ASTNode::Expr(Expr::Dot(dot, ..)), _] = path else {
                        self.partial = true;
                        return true;
                    };
                    let (Expr::Index(access, ..) | Expr::Dot(access, ..)) = &dot.rhs else {
                        self.partial = true;
                        return true;
                    };
                    if !matches!(&access.lhs, Expr::Property(name,_) if name.2=="inputs") {
                        self.partial = true;
                        return true;
                    }
                    match &access.rhs {
                        Expr::Property(name, pos) => {
                            self.record(Kind::Input, &name.2, *pos, offsets)
                        }
                        key => self.string(Kind::Input, key, offsets),
                    }
                }
                _ => {}
            }
            true
        });
        if rebound {
            self.partial = true;
            self.literals.clear();
        }
    }

    fn read_outcome(&mut self, outcome: &Expr, offsets: &Offsets<'_>) {
        let Expr::Map(map, _) = outcome else {
            self.partial = true;
            return;
        };
        let [(name, value)] = map.0.as_slice() else {
            self.partial = true;
            return;
        };
        match (name.name.as_str(), value) {
            ("refusal", Expr::Map(..)) => {
                if let Some(code) = member(value, "code") {
                    self.string(Kind::Refusal, code, offsets);
                }
                if let Some(field) = member(value, "field") {
                    self.string(Kind::RefusalField, field, offsets);
                }
            }
            ("effects", Expr::Array(items, _)) => {
                for item in items {
                    let Some(id @ Expr::StringConstant(key, _)) = member(item, "id") else {
                        self.partial = true;
                        continue;
                    };
                    self.string(Kind::Effect, id, offsets);
                    if let Some(set) = member(item, "set") {
                        if let Expr::Map(fields, _) = set {
                            for (field, _) in &fields.0 {
                                self.record(
                                    Kind::Field(key.to_string()),
                                    &field.name,
                                    field.pos,
                                    offsets,
                                );
                            }
                        } else {
                            self.partial = true;
                        }
                    }
                    if let Some(clear) = member(item, "clear") {
                        if let Expr::Array(fields, _) = clear {
                            for field in fields {
                                self.string(Kind::Clear(key.to_string()), field, offsets);
                            }
                        } else {
                            self.partial = true;
                        }
                    }
                }
            }
            _ => self.partial = true,
        }
    }

    fn string(&mut self, kind: Kind, expr: &Expr, offsets: &Offsets<'_>) {
        if let Expr::StringConstant(key, pos) = expr {
            self.record(kind, key, *pos, offsets);
        } else {
            self.partial = true;
        }
    }

    fn record(&mut self, kind: Kind, key: &str, pos: Position, offsets: &Offsets<'_>) {
        let Some(byte) = offsets.at(pos) else {
            self.partial = true;
            return;
        };
        let quoted = offsets.source.as_bytes()[byte] == b'"';
        let start = byte + usize::from(quoted);
        let end = start + key.len();
        // Do not use the length of decoded text as an escaped source span.
        if offsets.source.get(start..end) != Some(key)
            || quoted && offsets.source.as_bytes().get(end) != Some(&b'"')
        {
            self.partial = true;
            return;
        }
        self.literals.push(Literal {
            kind,
            key: key.to_owned(),
            range: start..end,
            quoted,
        });
    }
}

fn variable(expr: &Expr, parameter: &str) -> bool {
    matches!(expr, Expr::Variable(v,..) if v.2.is_empty() && v.1==parameter)
}

fn member<'a>(expr: &'a Expr, key: &str) -> Option<&'a Expr> {
    let Expr::Map(fields, ..) = expr else {
        return None;
    };
    fields.0.iter().find(|(k, _)| k.name == key).map(|(_, v)| v)
}

// Rhai positions count characters from one. Mapping once also keeps a file
// with many accesses on one long line linear in its source size.
struct Offsets<'a> {
    source: &'a str,
    lines: Vec<usize>,
    bytes: Vec<usize>,
}

impl<'a> Offsets<'a> {
    fn new(source: &'a str) -> Self {
        let mut lines = vec![0];
        let mut bytes = Vec::new();
        for (byte, ch) in source.char_indices() {
            bytes.push(byte);
            if ch == '\n' {
                lines.push(bytes.len());
            }
        }
        Self {
            source,
            lines,
            bytes,
        }
    }

    fn at(&self, pos: Position) -> Option<usize> {
        let start = self.lines.get(pos.line()? - 1)?;
        self.bytes.get(start + pos.position()? - 1).copied()
    }
}

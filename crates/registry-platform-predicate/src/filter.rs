// SPDX-License-Identifier: Apache-2.0
//! OData-style `$filter` parser producing the unified [`PredicateExpr`] tree.
//!
//! Keeps the caller-facing limits (`MAX_FILTER_DEPTH`, `MAX_FILTER_NODES`,
//! `MAX_FILTER_PREDICATES`, `MAX_IN_VALUES`, `MAX_IDENTIFIER_BYTES`,
//! `MAX_LITERAL_BYTES`). Maps:
//! - `field ne lit` -> `Not(Equals(lit))`
//! - `field eq null` -> `IsNull(true)`
//! - `field ne null` -> `IsNull(false)`
//! - `null` inside `in (...)` -> refused
//! - `startswith(field, 'prefix')` and `contains(field, 'sub')` -> caller-only leaves

use crate::ast::{FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue, SubjectKind};
use crate::diagnostic::PredicateDiagnostic;

pub const MAX_FILTER_DEPTH: usize = 16;
pub const MAX_FILTER_NODES: usize = 128;
pub const MAX_FILTER_PREDICATES: usize = 32;
pub const MAX_FILTER_IN_VALUES: usize = 100;
pub const MAX_IDENTIFIER_BYTES: usize = 128;
pub const MAX_LITERAL_BYTES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FilterParseError {
    InvalidSyntax,
    TooComplex,
    NullInList,
    ReservedTest,
}

impl FilterParseError {
    pub fn into_diagnostic(self, path: &str) -> PredicateDiagnostic {
        match self {
            Self::InvalidSyntax => {
                PredicateDiagnostic::new("predicate.syntax", path, "invalid $filter syntax")
            }
            Self::TooComplex => PredicateDiagnostic::new(
                "predicate.too-deep",
                path,
                "$filter exceeds query complexity limits",
            ),
            Self::NullInList => PredicateDiagnostic::new(
                "predicate.literal-type",
                path,
                "`null` is not allowed inside `in (...)`",
            ),
            Self::ReservedTest => PredicateDiagnostic::new(
                "predicate.test-reserved",
                path,
                "`within` is reserved and not yet supported",
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum FilterLiteral {
    String(String),
    Integer(i64),
    Decimal(String),
    Boolean(bool),
    Null,
}

impl FilterLiteral {
    fn into_scalar(self) -> Option<ScalarValue> {
        match self {
            Self::String(s) => Some(ScalarValue::String(s)),
            Self::Integer(n) => Some(ScalarValue::Integer(n)),
            Self::Decimal(d) => Some(ScalarValue::String(d)),
            Self::Boolean(b) => Some(ScalarValue::Boolean(b)),
            Self::Null => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Token {
    Ident(String),
    Literal(FilterLiteral),
    LParen,
    RParen,
    Comma,
}

/// Parse a `$filter` string directly into the unified [`PredicateExpr`] tree.
pub fn parse_filter(input: &str) -> Result<PredicateExpr, FilterParseError> {
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(FilterParseError::InvalidSyntax);
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        nodes: 0,
        predicates: 0,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos != parser.tokens.len() {
        return Err(FilterParseError::InvalidSyntax);
    }
    Ok(expr)
}

fn tokenize(input: &str) -> Result<Vec<Token>, FilterParseError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b'\'' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            s.push('\'');
                            i += 2;
                        } else {
                            closed = true;
                            i += 1;
                            break;
                        }
                    } else {
                        let ch = input[i..]
                            .chars()
                            .next()
                            .ok_or(FilterParseError::InvalidSyntax)?;
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                    if s.len() > MAX_LITERAL_BYTES {
                        return Err(FilterParseError::TooComplex);
                    }
                }
                if !closed {
                    return Err(FilterParseError::InvalidSyntax);
                }
                out.push(Token::Literal(FilterLiteral::String(s)));
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if bytes[i] == b'-' {
                    i += 1;
                    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                        return Err(FilterParseError::InvalidSyntax);
                    }
                }
                let mut has_dot = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_digit() {
                        i += 1;
                    } else if c == b'.' && !has_dot {
                        has_dot = true;
                        i += 1;
                        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                            return Err(FilterParseError::InvalidSyntax);
                        }
                    } else {
                        break;
                    }
                }
                let slice = &input[start..i];
                if slice.len() > MAX_LITERAL_BYTES {
                    return Err(FilterParseError::TooComplex);
                }
                if has_dot {
                    out.push(Token::Literal(FilterLiteral::Decimal(slice.to_owned())));
                } else {
                    // Only a decimal field holds a number wider than 64 bits,
                    // and a decimal literal is its text.
                    out.push(Token::Literal(slice.parse::<i64>().map_or_else(
                        |_| FilterLiteral::Decimal(slice.to_owned()),
                        FilterLiteral::Integer,
                    )));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1;
                }
                let ident = &input[start..i];
                if ident.len() > MAX_IDENTIFIER_BYTES {
                    return Err(FilterParseError::TooComplex);
                }
                match ident {
                    "true" => out.push(Token::Literal(FilterLiteral::Boolean(true))),
                    "false" => out.push(Token::Literal(FilterLiteral::Boolean(false))),
                    "null" => out.push(Token::Literal(FilterLiteral::Null)),
                    _ => out.push(Token::Ident(ident.to_owned())),
                }
            }
            _ => return Err(FilterParseError::InvalidSyntax),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    nodes: usize,
    predicates: usize,
}

impl<'a> Parser<'a> {
    fn bump_node(&mut self, depth: usize) -> Result<(), FilterParseError> {
        self.nodes += 1;
        if depth > MAX_FILTER_DEPTH || self.nodes > MAX_FILTER_NODES {
            return Err(FilterParseError::TooComplex);
        }
        Ok(())
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_or(&mut self, depth: usize) -> Result<PredicateExpr, FilterParseError> {
        let mut items = vec![self.parse_and(depth)?];
        while matches!(self.peek(), Some(Token::Ident(s)) if s == "or") {
            self.bump_node(depth)?;
            self.next();
            items.push(self.parse_and(depth)?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(PredicateExpr::AnyOf(items))
        }
    }

    fn parse_and(&mut self, depth: usize) -> Result<PredicateExpr, FilterParseError> {
        let mut items = vec![self.parse_unary(depth)?];
        while matches!(self.peek(), Some(Token::Ident(s)) if s == "and") {
            self.bump_node(depth)?;
            self.next();
            items.push(self.parse_unary(depth)?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(PredicateExpr::AllOf(items))
        }
    }

    fn parse_unary(&mut self, depth: usize) -> Result<PredicateExpr, FilterParseError> {
        if matches!(self.peek(), Some(Token::Ident(s)) if s == "not") {
            self.bump_node(depth + 1)?;
            self.next();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(PredicateExpr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<PredicateExpr, FilterParseError> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.bump_node(depth + 1)?;
            self.next();
            let inner = self.parse_or(depth + 1)?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(FilterParseError::InvalidSyntax);
            }
            return Ok(inner);
        }
        self.bump_node(depth)?;
        self.predicates += 1;
        if self.predicates > MAX_FILTER_PREDICATES {
            return Err(FilterParseError::TooComplex);
        }
        let Some(Token::Ident(first)) = self.next() else {
            return Err(FilterParseError::InvalidSyntax);
        };
        if matches!(self.peek(), Some(Token::LParen)) {
            // Caller-only string function call.
            self.next();
            let Some(Token::Ident(field)) = self.next() else {
                return Err(FilterParseError::InvalidSyntax);
            };
            if !matches!(self.next(), Some(Token::Comma)) {
                return Err(FilterParseError::InvalidSyntax);
            }
            let Some(Token::Literal(FilterLiteral::String(arg))) = self.next() else {
                return Err(FilterParseError::InvalidSyntax);
            };
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(FilterParseError::InvalidSyntax);
            }
            let operator = match first.as_str() {
                "startswith" => FieldOperator::StartsWith(arg.clone()),
                "contains" => FieldOperator::Contains(arg.clone()),
                "within" => return Err(FilterParseError::ReservedTest),
                _ => return Err(FilterParseError::InvalidSyntax),
            };
            return Ok(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: field.clone(),
                operator,
            }));
        }

        let field = first.clone();
        let Some(Token::Ident(op)) = self.next() else {
            return Err(FilterParseError::InvalidSyntax);
        };
        match op.as_str() {
            "eq" => {
                let lit = self.parse_literal()?;
                let operator = match lit {
                    FilterLiteral::Null => FieldOperator::IsNull(true),
                    other => FieldOperator::Equals(Operand::Literal(
                        other.into_scalar().ok_or(FilterParseError::InvalidSyntax)?,
                    )),
                };
                Ok(PredicateExpr::Test(FieldTest {
                    subject_kind: SubjectKind::Field,
                    subject: field,
                    operator,
                }))
            }
            "ne" => {
                let lit = self.parse_literal()?;
                match lit {
                    FilterLiteral::Null => Ok(PredicateExpr::Test(FieldTest {
                        subject_kind: SubjectKind::Field,
                        subject: field,
                        operator: FieldOperator::IsNull(false),
                    })),
                    other => Ok(PredicateExpr::Not(Box::new(PredicateExpr::Test(
                        FieldTest {
                            subject_kind: SubjectKind::Field,
                            subject: field,
                            operator: FieldOperator::Equals(Operand::Literal(
                                other.into_scalar().ok_or(FilterParseError::InvalidSyntax)?,
                            )),
                        },
                    )))),
                }
            }
            "lt" | "le" | "gt" | "ge" => {
                let lit = self.parse_literal()?;
                let scalar = lit.into_scalar().ok_or(FilterParseError::InvalidSyntax)?;
                let operator = match op.as_str() {
                    "lt" => FieldOperator::LessThan(Operand::Literal(scalar)),
                    "le" => FieldOperator::AtMost(Operand::Literal(scalar)),
                    "gt" => FieldOperator::GreaterThan(Operand::Literal(scalar)),
                    "ge" => FieldOperator::AtLeast(Operand::Literal(scalar)),
                    _ => unreachable!(),
                };
                Ok(PredicateExpr::Test(FieldTest {
                    subject_kind: SubjectKind::Field,
                    subject: field,
                    operator,
                }))
            }
            "in" => {
                if !matches!(self.next(), Some(Token::LParen)) {
                    return Err(FilterParseError::InvalidSyntax);
                }
                let mut values = Vec::new();
                loop {
                    let lit = self.parse_literal()?;
                    if matches!(lit, FilterLiteral::Null) {
                        return Err(FilterParseError::NullInList);
                    }
                    values.push(lit.into_scalar().ok_or(FilterParseError::InvalidSyntax)?);
                    if values.len() > MAX_FILTER_IN_VALUES {
                        return Err(FilterParseError::TooComplex);
                    }
                    match self.next() {
                        Some(Token::Comma) => continue,
                        Some(Token::RParen) => break,
                        _ => return Err(FilterParseError::InvalidSyntax),
                    }
                }
                Ok(PredicateExpr::Test(FieldTest {
                    subject_kind: SubjectKind::Field,
                    subject: field,
                    operator: FieldOperator::In(values),
                }))
            }
            "within" => Err(FilterParseError::ReservedTest),
            _ => Err(FilterParseError::InvalidSyntax),
        }
    }

    fn parse_literal(&mut self) -> Result<FilterLiteral, FilterParseError> {
        match self.next() {
            Some(Token::Literal(lit)) => Ok(lit.clone()),
            _ => Err(FilterParseError::InvalidSyntax),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_integer_literal_wider_than_64_bits_keeps_its_digits() {
        assert_eq!(
            parse_filter("amount ge 99999999999999999999").unwrap(),
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "amount".to_owned(),
                operator: FieldOperator::AtLeast(Operand::Literal(ScalarValue::String(
                    "99999999999999999999".to_owned()
                ))),
            })
        );
    }

    #[test]
    fn parses_ne_and_null_into_unified_tree() {
        assert_eq!(
            parse_filter("status ne 'revoked'").unwrap(),
            PredicateExpr::Not(Box::new(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::Equals(Operand::Literal(ScalarValue::String(
                    "revoked".to_owned()
                ))),
            })))
        );
        assert_eq!(
            parse_filter("status eq null").unwrap(),
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::IsNull(true),
            })
        );
        assert_eq!(
            parse_filter("status ne null").unwrap(),
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "status".to_owned(),
                operator: FieldOperator::IsNull(false),
            })
        );
        assert_eq!(
            parse_filter("status in ('a', null)").unwrap_err(),
            FilterParseError::NullInList
        );
        assert_eq!(
            parse_filter("startswith(name, 'ab')").unwrap(),
            PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "name".to_owned(),
                operator: FieldOperator::StartsWith("ab".to_owned()),
            })
        );
    }
}

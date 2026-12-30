// SPDX-License-Identifier: Apache-2.0
// Adapted from NanoBPM, https://github.com/nanobpm/nano-bpm
// Original files: engine-core/src/feel/parser.rs and, for the grammar of
// table cells, engine-core/src/dmn/eval.rs
// Commit: a87d5d68d78ca2698523467403236c2429322144
// This file was changed: it reads only comparisons, both grammars share one
// parser, every operand is typed while it is read, and anything else is
// refused with its place.
//! The FEEL parser: a Pratt parser for conditions and unary tests.
use crate::{
    ast::{BinOp, Node, Operand},
    lexer::{tokenize, Tok},
    Error, Reason, Value, INPUT, MAX_DEPTH,
};
use registry_platform_predicate::DecimalValue;

const OR_LBP: u8 = 1;
const AND_LBP: u8 = 3;

/// A condition of a process, with the optional leading `=` of Camunda.
pub fn condition(src: &str) -> Result<Node, Error> {
    let mut parser = Parser::new(src, false)?;
    if parser.peek() == Some(&Tok::Eq) {
        parser.pos += 1;
    }
    let node = parser.parse_bp(0)?;
    parser.expect_end()?;
    Ok(node)
}

/// The unary tests of one table cell, applied to [`INPUT`].
pub fn cell(src: &str) -> Result<Node, Error> {
    let mut parser = Parser::new(src, true)?;
    let node = if parser.tokens.len() == 1 && parser.peek() == Some(&Tok::Minus) {
        parser.pos += 1;
        Node::Any
    } else if parser.eat_keyword("not") {
        parser.expect(&Tok::LParen)?;
        let tests = parser.parse_tests(INPUT)?;
        parser.expect(&Tok::RParen)?;
        Node::Not(Box::new(tests))
    } else {
        parser.parse_tests(INPUT)?
    };
    parser.expect_end()?;
    Ok(node)
}

struct Parser {
    tokens: Vec<(Tok, usize)>,
    pos: usize,
    end: usize,
    depth: usize,
    cell: bool,
}

impl Parser {
    fn new(src: &str, cell: bool) -> Result<Self, Error> {
        Ok(Self {
            tokens: tokenize(src)?,
            pos: 0,
            end: src.len(),
            depth: 0,
            cell,
        })
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos).map(|(tok, _)| tok)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.peek().cloned();
        self.pos += usize::from(tok.is_some());
        tok
    }

    /// The place of the current token.
    fn error(&self, reason: Reason) -> Error {
        Error::at(reason, self.tokens.get(self.pos).map_or(self.end, |t| t.1))
    }

    /// Say what an unexpected token would have started.
    fn unexpected(&self) -> Error {
        self.error(match self.peek() {
            Some(Tok::Minus | Tok::Calculate) => Reason::Calculation,
            Some(Tok::Ident(name)) if name == "not" => Reason::Negation,
            Some(Tok::Ident(_) | Tok::Path(_))
                if self.tokens.get(self.pos + 1).map(|t| &t.0) == Some(&Tok::LParen) =>
            {
                Reason::Function
            }
            _ => Reason::Syntax,
        })
    }

    fn expect_end(&self) -> Result<(), Error> {
        match self.peek() {
            None => Ok(()),
            Some(_) => Err(self.unexpected()),
        }
    }

    fn eat(&mut self, want: &Tok) -> bool {
        let found = self.peek() == Some(want);
        self.pos += usize::from(found);
        found
    }

    fn expect(&mut self, want: &Tok) -> Result<(), Error> {
        if self.eat(want) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    fn eat_keyword(&mut self, want: &str) -> bool {
        let found = matches!(self.peek(), Some(Tok::Ident(s)) if s == want);
        self.pos += usize::from(found);
        found
    }

    fn expect_keyword(&mut self, want: &str) -> Result<(), Error> {
        if self.eat_keyword(want) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    /// Parses comparisons joined with a binding power of at least `min_bp`.
    /// Only brackets recurse here, and they are counted.
    fn parse_bp(&mut self, min_bp: u8) -> Result<Node, Error> {
        let mut lhs = self.parse_prefix()?;
        loop {
            let (and, lbp) = match self.peek() {
                Some(Tok::Ident(k)) if k == "and" => (true, AND_LBP),
                Some(Tok::Ident(k)) if k == "or" => (false, OR_LBP),
                _ => return Ok(lhs),
            };
            if lbp < min_bp {
                return Ok(lhs);
            }
            self.pos += 1;
            let rhs = self.parse_bp(lbp + 1)?;
            lhs = lhs.join(and, rhs);
        }
    }

    fn parse_prefix(&mut self) -> Result<Node, Error> {
        if self.peek() != Some(&Tok::LParen) {
            return self.parse_comparison();
        }
        if self.depth == MAX_DEPTH {
            return Err(self.error(Reason::TooDeep));
        }
        self.pos += 1;
        self.depth += 1;
        let inner = self.parse_bp(0)?;
        self.expect(&Tok::RParen)?;
        self.depth -= 1;
        Ok(inner)
    }

    fn parse_comparison(&mut self) -> Result<Node, Error> {
        let at = self.pos;
        let left = self.parse_operand()?;
        if let Some(op) = self.eat_operator() {
            let right_at = self.pos;
            let right = self.parse_operand()?;
            return match (left, right) {
                (Operand::Var(value), with) => self.compare(op, &value, with, right_at),
                (with, Operand::Var(value)) => self.compare(mirrored(op), &value, with, at),
                _ => {
                    self.pos = at;
                    Err(self.error(Reason::Syntax))
                }
            };
        }
        let Operand::Var(value) = left else {
            return Err(self.unexpected());
        };
        if self.eat_keyword("between") {
            let low = self.parse_operand()?;
            self.expect_keyword("and")?;
            let high = self.parse_operand()?;
            return self.range(&value, (BinOp::Ge, low), (BinOp::Le, high), at);
        }
        if self.eat_keyword("in") {
            return self.parse_in(&value);
        }
        Err(self.unexpected())
    }

    /// The right side of `in`: one test, or several in brackets.
    fn parse_in(&mut self, value: &str) -> Result<Node, Error> {
        let close = match self.peek() {
            Some(Tok::LParen) if !self.at_interval() => Tok::RParen,
            Some(Tok::LBracket) if !self.at_interval() => Tok::RBracket,
            _ => return self.parse_test(value),
        };
        self.pos += 1;
        let tests = self.parse_tests(value)?;
        self.expect(&close)?;
        Ok(tests)
    }

    /// An interval has `..` before its first comma or closing bracket. A date
    /// literal inside it brings its own pair of brackets.
    fn at_interval(&self) -> bool {
        let mut depth = 0usize;
        for (tok, _) in self.tokens.iter().skip(self.pos + 1) {
            match tok {
                Tok::DotDot if depth == 0 => return true,
                Tok::LParen | Tok::LBracket => depth += 1,
                Tok::Comma if depth == 0 => return false,
                Tok::RParen | Tok::RBracket if depth == 0 => return false,
                Tok::RParen | Tok::RBracket => depth -= 1,
                _ => {}
            }
        }
        false
    }

    /// `test, test, ...`: one of them must match.
    fn parse_tests(&mut self, value: &str) -> Result<Node, Error> {
        let mut tests = self.parse_test(value)?;
        while self.eat(&Tok::Comma) {
            let next = self.parse_test(value)?;
            tests = tests.join(false, next);
        }
        Ok(tests)
    }

    /// One unary test: a comparison without its left side, an interval, or a
    /// value that must be equal.
    fn parse_test(&mut self, value: &str) -> Result<Node, Error> {
        let at = self.pos;
        if matches!(self.peek(), Some(Tok::LParen | Tok::LBracket)) {
            let start = if self.next() == Some(Tok::LBracket) {
                BinOp::Ge
            } else {
                BinOp::Gt
            };
            let low = self.parse_operand()?;
            self.expect(&Tok::DotDot)?;
            let high = self.parse_operand()?;
            let end = if self.eat(&Tok::RBracket) {
                BinOp::Le
            } else {
                self.expect(&Tok::RParen)?;
                BinOp::Lt
            };
            return self.range(value, (start, low), (end, high), at);
        }
        let op = self.eat_operator().unwrap_or(BinOp::Eq);
        let at = self.pos;
        let with = self.parse_operand()?;
        self.compare(op, value, with, at)
    }

    fn range(
        &mut self,
        value: &str,
        (start, low): (BinOp, Operand),
        (end, high): (BinOp, Operand),
        at: usize,
    ) -> Result<Node, Error> {
        if let (Operand::Literal(a), Operand::Literal(b)) = (&low, &high) {
            let closed = start == BinOp::Ge && end == BinOp::Le;
            if a.compare(b)
                .is_some_and(|order| order.is_gt() || order.is_eq() && !closed)
            {
                self.pos = at;
                return Err(self.error(Reason::EmptyRange));
            }
        }
        let low = self.compare(start, value, low, at)?;
        let high = self.compare(end, value, high, at)?;
        Ok(low.join(true, high))
    }

    fn compare(&mut self, op: BinOp, value: &str, with: Operand, at: usize) -> Result<Node, Error> {
        if with == Operand::Null && !matches!(op, BinOp::Eq | BinOp::Ne) {
            self.pos = at;
            return Err(self.error(Reason::MissingOrder));
        }
        Ok(Node::Bin(op, value.to_owned(), with))
    }

    fn eat_operator(&mut self) -> Option<BinOp> {
        let op = match self.peek()? {
            Tok::Eq => BinOp::Eq,
            Tok::Ne => BinOp::Ne,
            Tok::Lt => BinOp::Lt,
            Tok::Le => BinOp::Le,
            Tok::Gt => BinOp::Gt,
            Tok::Ge => BinOp::Ge,
            _ => return None,
        };
        self.pos += 1;
        Some(op)
    }

    fn parse_operand(&mut self) -> Result<Operand, Error> {
        let at = self.pos;
        let literal = match self.peek().cloned() {
            Some(Tok::Path(_)) if self.cell => return Err(self.error(Reason::OtherInput)),
            Some(Tok::Path(name))
                if self.tokens.get(at + 1).map(|t| &t.0) != Some(&Tok::LParen) =>
            {
                self.pos += 1;
                return Ok(Operand::Var(name));
            }
            Some(Tok::Str(text)) => Value::Text(text),
            Some(Tok::Num(digits)) => self.number(&digits)?,
            Some(Tok::Minus) => {
                self.pos += 1;
                let Some(Tok::Num(digits)) = self.peek().cloned() else {
                    self.pos = at;
                    return Err(self.unexpected());
                };
                self.number(&format!("-{digits}"))?
            }
            Some(Tok::At(text)) => {
                if text.contains('T') {
                    self.date_time(&text)?
                } else {
                    self.date(&text)?
                }
            }
            Some(Tok::Ident(word)) => match word.as_str() {
                "null" => {
                    self.pos += 1;
                    return Ok(Operand::Null);
                }
                "true" => Value::YesNo(true),
                "false" => Value::YesNo(false),
                "date" => return self.parse_date().map(Operand::Literal),
                _ => return Err(self.unexpected()),
            },
            _ => return Err(self.unexpected()),
        };
        self.pos += 1;
        Ok(Operand::Literal(literal))
    }

    /// `date("...")` or `date and time("...")`.
    fn parse_date(&mut self) -> Result<Value, Error> {
        self.pos += 1;
        let time = self.eat_keyword("and");
        if time {
            self.expect_keyword("time")?;
        }
        self.expect(&Tok::LParen)?;
        let Some(Tok::Str(text)) = self.peek().cloned() else {
            return Err(self.unexpected());
        };
        let value = if time {
            self.date_time(&text)?
        } else {
            self.date(&text)?
        };
        self.pos += 1;
        self.expect(&Tok::RParen)?;
        Ok(value)
    }

    fn number(&self, text: &str) -> Result<Value, Error> {
        let digits = text.trim_start_matches('-');
        let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
        DecimalValue::parse(text)
            .filter(|_| whole.len() <= 19 && fraction.len() <= 18)
            .map(Value::Number)
            .ok_or_else(|| self.error(Reason::Number))
    }

    fn date(&self, text: &str) -> Result<Value, Error> {
        Value::date(text).ok_or_else(|| self.error(Reason::Date))
    }

    fn date_time(&self, text: &str) -> Result<Value, Error> {
        Value::date_time(text).ok_or_else(|| {
            self.error(if Value::date_time(&format!("{text}Z")).is_some() {
                Reason::Offset
            } else {
                Reason::DateTime
            })
        })
    }
}

/// The same comparison read from its other side.
fn mirrored(op: BinOp) -> BinOp {
    match op {
        BinOp::Lt => BinOp::Gt,
        BinOp::Le => BinOp::Ge,
        BinOp::Gt => BinOp::Lt,
        BinOp::Ge => BinOp::Le,
        same => same,
    }
}

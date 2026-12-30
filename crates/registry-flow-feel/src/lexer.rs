// SPDX-License-Identifier: Apache-2.0
// Adapted from NanoBPM, https://github.com/nanobpm/nano-bpm
// Original file: engine-core/src/feel/lexer.rs
// Commit: a87d5d68d78ca2698523467403236c2429322144
// This file was changed: numbers stay exact decimals, a dotted name is one
// token, every token keeps its place, and unknown escapes, single quotes and
// `==` are refused.
//! The FEEL tokenizer.
use crate::{Error, Reason, MAX_TEXT_BYTES};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    /// The digits as written. The parser adds a sign.
    Num(String),
    Str(String),
    /// `@"..."`, a date or a date-time.
    At(String),
    /// A keyword or the start of a function name.
    Ident(String),
    /// A value of the process, such as `check.amount`.
    Path(String),
    Minus,
    /// `+`, `*`, `/` or `**`.
    Calculate,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    LBracket,
    RBracket,
    DotDot,
    Comma,
}

/// Tokens with their byte offset. The size limit comes before any work.
pub fn tokenize(src: &str) -> Result<Vec<(Tok, usize)>, Error> {
    if src.len() > MAX_TEXT_BYTES {
        return Err(Error {
            reason: Reason::TooLong,
            value: None,
            at: None,
        });
    }
    let mut tokens = Vec::new();
    let mut rest = src;
    loop {
        rest = rest.trim_start();
        let at = src.len() - rest.len();
        let Some(c) = rest.chars().next() else {
            return Ok(tokens);
        };
        let (tok, length) = match c {
            '"' => {
                let (text, length) = lex_string(rest).ok_or(Error::at(Reason::Text, at))?;
                (Tok::Str(text), length)
            }
            '@' => {
                let (text, length) = rest[1..]
                    .starts_with('"')
                    .then(|| lex_string(&rest[1..]))
                    .flatten()
                    .ok_or(Error::at(Reason::Text, at))?;
                (Tok::At(text), length + 1)
            }
            c if c.is_ascii_digit() => {
                let length = lex_number(rest);
                (Tok::Num(rest[..length].to_owned()), length)
            }
            c if c.is_ascii_alphabetic() => {
                let length = lex_name(rest);
                let name = rest[..length].to_owned();
                if name.contains('.') {
                    (Tok::Path(name), length)
                } else {
                    (Tok::Ident(name), length)
                }
            }
            _ => symbol(rest).ok_or(Error::at(Reason::Syntax, at))?,
        };
        tokens.push((tok, at));
        rest = &rest[length..];
    }
}

fn symbol(rest: &str) -> Option<(Tok, usize)> {
    const SYMBOLS: [(&str, Tok); 18] = [
        ("**", Tok::Calculate),
        ("!=", Tok::Ne),
        ("<=", Tok::Le),
        (">=", Tok::Ge),
        ("..", Tok::DotDot),
        ("-", Tok::Minus),
        ("+", Tok::Calculate),
        ("*", Tok::Calculate),
        ("/", Tok::Calculate),
        ("=", Tok::Eq),
        ("<", Tok::Lt),
        (">", Tok::Gt),
        ("(", Tok::LParen),
        (")", Tok::RParen),
        ("[", Tok::LBracket),
        ("]", Tok::RBracket),
        (",", Tok::Comma),
        // A minus sign copied from a text document.
        ("\u{2212}", Tok::Minus),
    ];
    SYMBOLS
        .iter()
        .find(|(text, _)| rest.starts_with(text))
        .map(|(text, tok)| (tok.clone(), text.len()))
}

/// A name may contain hyphens, as the names of steps and fields do. A point
/// belongs to it only when another name follows, so `..` stays an interval.
fn lex_name(src: &str) -> usize {
    let bytes = src.as_bytes();
    let mut end = 0;
    while let Some(b) = bytes.get(end) {
        let inside = b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-')
            || *b == b'.' && bytes.get(end + 1).is_some_and(u8::is_ascii_alphabetic);
        if !inside {
            break;
        }
        end += 1;
    }
    end
}

/// The length of the digits, with a fraction when digits follow the point.
fn lex_number(src: &str) -> usize {
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let whole = digits(src);
    match src[whole..].strip_prefix('.').map(digits) {
        None | Some(0) => whole,
        Some(fraction) => whole + 1 + fraction,
    }
}

/// The decoded text and its length in the source, including both quotes.
fn lex_string(src: &str) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut chars = src.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((text, i + 1)),
            '\\' => text.push(match chars.next()?.1 {
                c @ ('"' | '\\' | '\'') => c,
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                _ => return None,
            }),
            c => text.push(c),
        }
    }
    None
}

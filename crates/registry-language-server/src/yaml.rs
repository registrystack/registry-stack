// SPDX-License-Identifier: Apache-2.0
//! YAML parsing: a small tree-sitter-backed value tree and UTF-16 position mapping.

use anyhow::{Context, Result};
use tower_lsp_server::ls_types::{Position, Range};
use tree_sitter::{Node, Parser, Tree};

#[derive(Clone, Debug)]
pub(crate) struct YamlScalar {
    pub(crate) value: String,
    pub(crate) range: Range,
    pub(crate) style: ScalarStyle,
}

/// How a scalar is written, which is what decides how text put in its place has to be spelled.
///
/// A quoted scalar's range covers the value and not the quotes around it, so what goes there is
/// escaped for that quote and brings no delimiters of its own. A plain scalar has no quotes to sit
/// inside, so what goes there brings whatever punctuation it needs.
///
/// A block scalar is not here because [`scalar_from_node`] indexes none: its text is not its value,
/// so nothing points at one and nothing is offered at one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScalarStyle {
    /// Insertion between a YAML indicator and the next token, never a declaration.
    Empty {
        flow_list: bool,
        before_comment: bool,
    },
    Plain,
    SingleQuoted,
    DoubleQuoted,
}

/// How `value` is written to occupy the place a scalar of this style occupies, or `None` when it
/// cannot be written there at all.
///
/// A value carrying a line break or another control character is refused rather than escaped. A
/// single-quoted scalar has no escape for either, so there is one style that could not take it, and
/// a name that holds one is a name no author typed and no source published on purpose.
pub(crate) fn written_as(value: &str, style: ScalarStyle) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    Some(match style {
        ScalarStyle::Empty { .. } => return written_as(value, ScalarStyle::Plain),
        ScalarStyle::Plain if is_plain(value) => value.to_owned(),
        // A plain scalar that would not read back as itself is written as a quoted one instead. The
        // range covers the whole of what the author wrote and none of a quote, so the delimiters go
        // in with it. A JSON string is a YAML double-quoted scalar, so the escaping is the one
        // `serde_json` writes.
        ScalarStyle::Plain => quoted(value),
        ScalarStyle::DoubleQuoted => {
            let quoted = quoted(value);
            quoted[1..quoted.len() - 1].to_owned()
        }
        ScalarStyle::SingleQuoted => value.replace('\'', "''"),
    })
}

/// `value` as a double-quoted scalar, delimiters and all.
fn quoted(value: &str) -> String {
    serde_json::to_string(value).expect("a string writes as a JSON string")
}

/// Whether `value` is read back as this exact string wherever a plain scalar may sit.
///
/// The rule is narrower than YAML's, deliberately. A flow collection gives `[`, `]`, `{`, `}`, and
/// `,` a meaning a block context does not, and the same field of the same form is written both
/// ways, so a value holding any of them is refused here rather than judged against a context this
/// cannot see. What is left is refused too if the reader resolves it to something other than the
/// string it is spelled with, which is what `null`, `true`, and `42` are. A value refused here is
/// quoted, which is never wrong and at worst is more punctuation than the author would have typed.
///
/// An indicator character only opens a node, so the first character is judged by a shorter list than
/// the rest. That is what lets a fact path keep its `*` and stay the plain scalar its author wrote.
fn is_plain(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_' || first == '/') {
        return false;
    }
    if value
        .chars()
        .any(|character| !(character.is_ascii_alphanumeric() || "-_./*".contains(character)))
    {
        return false;
    }
    read_scalar(value).is_some_and(|read| read == value)
}

/// The text the shared configuration reader reads `source` as, when `source` is one scalar it reads
/// as text. The authoring form reads every document with that reader, so this is the reading a
/// stored value has to agree with.
pub(crate) fn read_scalar(source: &str) -> Option<String> {
    let node = registry_platform_yaml::Reader::new("")
        .scan(source.as_bytes())
        .ok()??;
    match node.value {
        registry_platform_yaml::NodeValue::String(text) => Some(text.text),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct YamlPair {
    pub(crate) key: YamlScalar,
    pub(crate) value: YamlValue,
}

#[derive(Clone, Debug)]
pub(crate) enum YamlValue {
    /// Unlike an authored scalar, a gap is visible only to reference completion.
    Empty(YamlScalar),
    Scalar(YamlScalar),
    Mapping(Vec<YamlPair>),
    Sequence(Vec<YamlValue>),
    Other,
}

impl YamlValue {
    pub(crate) fn as_mapping(&self) -> Option<&[YamlPair]> {
        match self {
            Self::Mapping(entries) => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn as_sequence(&self) -> Option<&[YamlValue]> {
        match self {
            Self::Sequence(entries) => Some(entries),
            Self::Empty(YamlScalar {
                style:
                    ScalarStyle::Empty {
                        flow_list: true, ..
                    },
                ..
            }) => Some(&[]),
            _ => None,
        }
    }

    pub(crate) fn as_scalar(&self) -> Option<&YamlScalar> {
        match self {
            Self::Scalar(scalar) => Some(scalar),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&YamlValue> {
        self.as_mapping()?
            .iter()
            .find(|entry| entry.key.value == key)
            .map(|entry| &entry.value)
    }

    pub(crate) fn get_scalar(&self, key: &str) -> Option<&YamlScalar> {
        self.get(key)?.as_scalar()
    }
}

/// One parsed document: every value the parser could recover, and the range of the first syntax
/// error when the source does not parse cleanly. A document that carries a syntax error still
/// contributes the symbols it does yield, so an edit in one file never blinds the rest of the
/// project.
#[derive(Clone, Debug)]
pub(crate) struct ParsedDocument {
    pub(crate) value: YamlValue,
    pub(crate) syntax_error: Option<Range>,
}

/// The nesting the value tree will follow before it stops descending. Deeper structure degrades to
/// `YamlValue::Other`, which keeps both construction and drop off a stack that would otherwise grow
/// with the input.
pub(crate) const MAX_PARSE_DEPTH: usize = 128;

pub(crate) fn parse_yaml(source: &str) -> Result<ParsedDocument> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_yaml::LANGUAGE.into())
        .context("failed to load the YAML parser")?;
    let tree = parser
        .parse(source, None)
        .context("the YAML parser did not produce a syntax tree")?;
    let source_map = SourceMap::new(source);
    let root = tree.root_node();
    Ok(ParsedDocument {
        value: value_from_node(root, source, &source_map, 0),
        syntax_error: first_syntax_error(root, &source_map),
    })
}

/// One parsed YAML syntax tree and UTF-16 line index reused for every pointer in a bound document.
#[derive(Debug)]
pub(crate) struct YamlPointerResolver {
    source: String,
    tree: Tree,
    line_starts: Vec<usize>,
}

impl YamlPointerResolver {
    pub(crate) fn parse(source: String) -> Option<Self> {
        let line_starts = source_line_starts(&source);
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_yaml::LANGUAGE.into())
            .ok()?;
        let tree = parser.parse(&source, None)?;
        Some(Self {
            source,
            tree,
            line_starts,
        })
    }

    /// Resolve a JSON pointer into a precise token range for cursor navigation.
    ///
    /// Scalar ranges cover their content and exclude quote delimiters, as native indexing does.
    /// A mapping pointer resolves only its identifying `id` scalar. Empty pointers, sequences, and
    /// mappings without an `id` have no precise positional range.
    pub(crate) fn range_at_pointer(&self, pointer: &str) -> Option<Range> {
        if pointer.is_empty() {
            return None;
        }
        let node = self.node_at_pointer(pointer)?;
        if let Some((_, _, start, end)) = scalar_parts(node, &self.source, 0) {
            return Some(self.range(start, end));
        }
        if matches!(node.kind(), "block_mapping" | "flow_mapping" | "ERROR") {
            let value = mapping_value(node, "id", &self.source)?;
            let (_, _, start, end) = scalar_parts(value, &self.source, 0)?;
            return Some(self.range(start, end));
        }
        None
    }

    pub(crate) fn document_range(&self) -> Range {
        self.range(0, self.source.len())
    }

    fn node_at_pointer(&self, pointer: &str) -> Option<Node<'_>> {
        let segments = pointer_segments(pointer)?;
        let mut node = unwrap_value_node(self.tree.root_node())?;
        for segment in segments {
            node = match node.kind() {
                "block_mapping" | "flow_mapping" | "ERROR" => {
                    mapping_value(node, &segment, &self.source)?
                }
                "block_sequence" | "flow_sequence" => {
                    let index = segment.parse::<usize>().ok()?;
                    if index.to_string() != segment {
                        return None;
                    }
                    meaningful_named_children(node).get(index).copied()?
                }
                _ => return None,
            };
            node = unwrap_value_node(node)?;
        }
        Some(node)
    }

    fn range(&self, start: usize, end: usize) -> Range {
        Range::new(self.position(start), self.position(end))
    }

    fn position(&self, byte: usize) -> Position {
        position_from_line_starts(&self.source, &self.line_starts, byte)
    }
}

fn mapping_value<'tree>(node: Node<'tree>, key: &str, source: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let pair = node
        .named_children(&mut cursor)
        .filter(|child| matches!(child.kind(), "block_mapping_pair" | "flow_pair"))
        .find(|pair| {
            pair.child_by_field_name("key")
                .and_then(|key| scalar_parts(key, source, 0))
                .is_some_and(|(value, _, _, _)| value == key)
        })?;
    pair.child_by_field_name("value")
}

fn unwrap_value_node(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "stream" | "document" | "block_node" | "flow_node" | "plain_scalar" | "block_sequence_item"
    ) {
        node = meaningful_named_children(node).last().copied()?;
    }
    Some(node)
}

fn pointer_segments(pointer: &str) -> Option<Vec<String>> {
    let pointer = pointer.strip_prefix('/')?;
    pointer.split('/').map(decode_pointer_segment).collect()
}

fn decode_pointer_segment(segment: &str) -> Option<String> {
    let mut decoded = String::with_capacity(segment.len());
    let mut characters = segment.chars();
    while let Some(character) = characters.next() {
        if character != '~' {
            decoded.push(character);
            continue;
        }
        decoded.push(match characters.next()? {
            '0' => '~',
            '1' => '/',
            _ => return None,
        });
    }
    Some(decoded)
}

/// Where a document stops parsing, as one range.
///
/// tree-sitter reports a YAML syntax error by wrapping the whole document in a single ERROR node
/// whose children are the fragments it recovered, so that node's own range spans the entire file.
/// Its last child is the debris the parser could not place, which is the position an author needs.
fn first_syntax_error(root: Node<'_>, source_map: &SourceMap<'_>) -> Option<Range> {
    if !root.has_error() {
        return None;
    }

    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.is_error() || node.is_missing() {
            let mut children = node.walk();
            let anchor = node.children(&mut children).last().unwrap_or(node);
            return Some(source_map.range(anchor.start_byte(), anchor.end_byte()));
        }
        if node.has_error() && cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                // A tree that reports an error always holds an ERROR or MISSING node; anchor at the
                // document start rather than stay silent if a grammar ever says otherwise.
                return Some(source_map.range(root.start_byte(), root.start_byte()));
            }
        }
    }
}

/// Keep the whitespace as a cursor hit area. An edit is always zero width, so
/// it never rewrites trailing spaces, a comment, or the following line ending.
fn empty_value(source_map: &SourceMap<'_>, start: usize, flow_list: bool) -> YamlValue {
    let Some(rest) = source_map.source.get(start..) else {
        return YamlValue::Other;
    };
    let end = start
        + rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
    YamlValue::Empty(YamlScalar {
        value: String::new(),
        range: source_map.range(start, end),
        style: ScalarStyle::Empty {
            flow_list,
            before_comment: source_map.source.as_bytes().get(end) == Some(&b'#'),
        },
    })
}

fn value_from_node(
    node: Node<'_>,
    source: &str,
    source_map: &SourceMap<'_>,
    depth: usize,
) -> YamlValue {
    if depth >= MAX_PARSE_DEPTH {
        return YamlValue::Other;
    }
    match node.kind() {
        "block_sequence_item" if meaningful_named_children(node).is_empty() => {
            empty_value(source_map, node.start_byte() + 1, false)
        }
        "stream"
        | "document"
        | "block_node"
        | "flow_node"
        | "plain_scalar"
        | "block_sequence_item" => meaningful_named_children(node)
            .last()
            .copied()
            .map(|child| value_from_node(child, source, source_map, depth + 1))
            .unwrap_or(YamlValue::Other),
        // An ERROR node holds the pairs tree-sitter recovered either side of the break, so it reads
        // as the mapping the author was writing.
        "block_mapping" | "flow_mapping" | "ERROR" => {
            let mut entries = Vec::new();
            let mut cursor = node.walk();
            for pair in node
                .named_children(&mut cursor)
                .filter(|child| matches!(child.kind(), "block_mapping_pair" | "flow_pair"))
            {
                let Some(key_node) = pair.child_by_field_name("key") else {
                    continue;
                };
                let Some(key) = scalar_from_node(key_node, source, source_map, depth + 1) else {
                    continue;
                };
                let value = pair
                    .child_by_field_name("value")
                    .map(|value| value_from_node(value, source, source_map, depth + 1))
                    .unwrap_or_else(|| {
                        let mut cursor = pair.walk();
                        let colon = pair.children(&mut cursor).find(|child| child.kind() == ":");
                        colon.map_or(YamlValue::Other, |colon| {
                            empty_value(source_map, colon.end_byte(), false)
                        })
                    });
                entries.push(YamlPair { key, value });
            }
            YamlValue::Mapping(entries)
        }
        "block_sequence" | "flow_sequence" => {
            let children = meaningful_named_children(node);
            if node.kind() == "flow_sequence" && children.is_empty() {
                return empty_value(source_map, node.start_byte() + 1, true);
            }
            let values = children
                .into_iter()
                .map(|child| value_from_node(child, source, source_map, depth + 1))
                .collect();
            YamlValue::Sequence(values)
        }
        kind if kind.ends_with("_scalar") => scalar_from_node(node, source, source_map, depth + 1)
            .map(YamlValue::Scalar)
            .unwrap_or(YamlValue::Other),
        _ => YamlValue::Other,
    }
}

fn scalar_from_node(
    node: Node<'_>,
    source: &str,
    source_map: &SourceMap<'_>,
    depth: usize,
) -> Option<YamlScalar> {
    let (value, style, start_byte, end_byte) = scalar_parts(node, source, depth)?;
    Some(YamlScalar {
        value,
        style,
        range: source_map.range(start_byte, end_byte),
    })
}

fn scalar_parts(
    node: Node<'_>,
    source: &str,
    depth: usize,
) -> Option<(String, ScalarStyle, usize, usize)> {
    if depth >= MAX_PARSE_DEPTH {
        return None;
    }
    if matches!(
        node.kind(),
        "stream" | "document" | "block_node" | "flow_node" | "plain_scalar" | "block_sequence_item"
    ) {
        return meaningful_named_children(node)
            .last()
            .copied()
            .and_then(|child| scalar_parts(child, source, depth + 1));
    }
    if !node.kind().ends_with("_scalar") {
        return None;
    }

    let raw = source.get(node.byte_range())?;
    // Two forms whose source text is not their value, and neither is decoded here.
    //
    // A block scalar's text opens with the indicator that decides how it ends and how much of each
    // line's indentation belongs to the value, so `|-`, the newline, and the indentation are all in
    // `raw` and in none of what the document means. A scalar of any other form written over more
    // than one line is folded, plainly and inside quotes alike, so its line breaks and the
    // indentation that continues it are not in the value either.
    //
    // What is stored has to be what the shared configuration reader reads, because that is the
    // reader the authoring form reads the same document with. A name stored as its source text resolves to
    // nothing on screen while the compiler resolves it, which reports a project the compiler
    // accepts. Storing nothing costs the navigation on that one field and reports nothing at all,
    // so it is what a form no cheap rule decodes faithfully is worth.
    if node.kind() == "block_scalar" || raw.contains('\n') {
        return None;
    }

    // A quoted scalar's escapes are decoded by handing its own source text to that reader, rather
    // than by a hand-written unescaper, because `raw` is already a complete, valid YAML document on
    // its own: a quoted scalar's meaning does not depend on the block or flow context around it. A
    // double-quoted scalar accepts escapes `serde_json` does not (`\x41`, `\_`, `\e`, and more), and a
    // hand-written single-quote rule that trims every leading and trailing quote mishandles a value
    // whose content itself starts or ends with an escaped quote, such as `'''a'''`. Both are the same
    // mistake `written_as` warns against for the double-quoted case above: a decoder that is not the
    // one the compiler reads with. An escape the reader refuses is refused here too, by the same
    // precedent that leaves a folded scalar out of the index rather than store its raw spelling.
    Some(match node.kind() {
        "double_quote_scalar" | "single_quote_scalar" => {
            let value = read_scalar(raw)?;
            let style = if node.kind() == "double_quote_scalar" {
                ScalarStyle::DoubleQuoted
            } else {
                ScalarStyle::SingleQuoted
            };
            (
                value,
                style,
                node.start_byte() + 1,
                node.end_byte().saturating_sub(1),
            )
        }
        _ => (
            raw.to_owned(),
            ScalarStyle::Plain,
            node.start_byte(),
            node.end_byte(),
        ),
    })
}

fn meaningful_named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !matches!(child.kind(), "comment" | "anchor" | "tag"))
        .collect()
}

pub(crate) struct SourceMap<'a> {
    source: &'a str,
    line_starts: Vec<usize>,
}

impl<'a> SourceMap<'a> {
    pub(crate) fn new(source: &'a str) -> Self {
        let line_starts = source_line_starts(source);
        Self {
            source,
            line_starts,
        }
    }

    pub(crate) fn range(&self, start: usize, end: usize) -> Range {
        Range::new(self.position(start), self.position(end))
    }

    pub(crate) fn position(&self, byte: usize) -> Position {
        position_from_line_starts(self.source, &self.line_starts, byte)
    }
}

fn source_line_starts(source: &str) -> Vec<usize> {
    let mut line_starts = vec![0];
    for (index, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            line_starts.push(index + 1);
        }
    }
    line_starts
}

fn position_from_line_starts(source: &str, line_starts: &[usize], byte: usize) -> Position {
    let byte = byte.min(source.len());
    let line = line_starts
        .partition_point(|line_start| *line_start <= byte)
        .saturating_sub(1);
    let line_start = line_starts[line];
    let prefix = &source[line_start..byte];
    let character = if prefix.is_ascii() {
        prefix.len()
    } else {
        prefix.encode_utf16().count()
    };
    Position::new(line as u32, character as u32)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use registry_platform_yaml::{NodeValue, Reader};

    #[test]
    fn json_pointer_resolves_flow_sequence_scalar_with_utf16_range() {
        let source = "steps:\n  - { label: \"🩺\", action: apply }\n";
        let resolver = YamlPointerResolver::parse(source.to_owned()).expect("document parses");
        let range = resolver
            .range_at_pointer("/steps/0/action")
            .expect("pointer resolves");
        assert_eq!(range.start, Position::new(1, 27));
        assert_eq!(range.end, Position::new(1, 32));

        let service = "kind: PlatformService\nname: nursing\nmap:\n  steps:\n    - { label: \"🩺\", action: apply }\n";
        let resolver = YamlPointerResolver::parse(service.to_owned()).expect("service parses");
        let range = resolver
            .range_at_pointer("/map/steps/0/action")
            .expect("nested pointer resolves");
        assert_eq!(range.start, Position::new(4, 29));
        assert_eq!(range.end, Position::new(4, 34));

        let quoted = "name: \"apply\"\nmap: { id: item, key: value }\n";
        let resolver = YamlPointerResolver::parse(quoted.to_owned()).expect("document parses once");
        let range = resolver
            .range_at_pointer("/name")
            .expect("quoted scalar resolves");
        assert_eq!(range.start, Position::new(0, 7));
        assert_eq!(range.end, Position::new(0, 12));
        let range = resolver
            .range_at_pointer("/map")
            .expect("mapping resolves to its id from the same tree");
        assert_eq!(range.start, Position::new(1, 11));
        assert_eq!(range.end, Position::new(1, 15));
        assert_eq!(resolver.range_at_pointer(""), None);
        assert_eq!(resolver.document_range().start, Position::new(0, 0));
    }

    use super::*;

    /// The string members of a mapping, read the way the shared configuration reader reads them.
    fn read(source: &str) -> BTreeMap<String, String> {
        let node = Reader::new("")
            .scan(source.as_bytes())
            .unwrap_or_else(|report| panic!("{source:?} does not parse: {report:?}"))
            .expect("the fragment is a document");
        let NodeValue::Mapping(entries) = node.value else {
            panic!("{source:?} is not a mapping");
        };
        entries
            .into_iter()
            .filter_map(|entry| match entry.value.value {
                NodeValue::String(text) => Some((entry.key, text.text)),
                _ => None,
            })
            .collect()
    }

    fn value_depth(value: &YamlValue) -> usize {
        match value {
            YamlValue::Mapping(entries) => {
                1 + entries
                    .iter()
                    .map(|entry| value_depth(&entry.value))
                    .max()
                    .unwrap_or(0)
            }
            YamlValue::Sequence(entries) => 1 + entries.iter().map(value_depth).max().unwrap_or(0),
            YamlValue::Empty(_) | YamlValue::Scalar(_) | YamlValue::Other => 1,
        }
    }

    /// Every form a scalar can be written in, against the reading the compiler will do of it.
    ///
    /// The shared configuration reader is what `registry_evidence_authoring` reads a document with, so a
    /// value stored here that differs from the one it reads is a name resolved against a document
    /// the compiler reads differently: the editor would report a project it accepts, which is the
    /// one thing an editor beside a compiler may not do. A form left out of the index is allowed,
    /// and is what this asks for wherever a cheap rule cannot decode the form faithfully.
    #[test]
    fn a_scalar_is_read_as_the_compiler_reads_it_or_left_out_of_the_index() {
        for source in [
            "concept: is_adult\n",
            "concept: \"is_adult\"\n",
            "concept: 'is_adult'\n",
            "concept: \"is: adult\"\n",
            "concept: 'it''s'\n",
            "concept: \"\\u00e9t\\u00e9\"\n",
            "concept: |-\n  is_adult\n",
            "concept: |\n  is_adult\n",
            "concept: >-\n  is_adult\n",
            "concept: >\n  is_adult\n",
            "concept: |-\n  is_adult\n  and_more\n",
            "concept: is\n  adult\n",
            "concept: \"is\n  adult\"\n",
            "concept: 'is\n  adult'\n",
        ] {
            let parsed = parse_yaml(source).expect("the fragment parses");
            let Some(indexed) = parsed.value.get_scalar("concept") else {
                continue;
            };
            assert_eq!(
                Some(&indexed.value),
                read(source).get("concept"),
                "{source:?}"
            );
        }
    }

    /// The forms the authoring form's own names are written in are all read, so the rule above
    /// cannot be satisfied by indexing nothing.
    #[test]
    fn the_forms_a_name_is_written_in_are_all_read() {
        for (source, value) in [
            ("concept: is_adult\n", "is_adult"),
            ("concept: \"is_adult\"\n", "is_adult"),
            ("concept: 'is_adult'\n", "is_adult"),
        ] {
            assert_eq!(
                parse_yaml(source)
                    .unwrap()
                    .value
                    .get_scalar("concept")
                    .map(|scalar| scalar.value.as_str()),
                Some(value),
                "{source:?}"
            );
        }
    }

    /// The forms that are left out, named so that a change of mind about one of them is a change to
    /// this list. Each one is folded by a rule of its own, and the source text is not the value in
    /// any of them.
    #[test]
    fn a_scalar_written_over_more_than_one_line_is_left_out_of_the_index() {
        for source in [
            "concept: |-\n  is_adult\n",
            "concept: |\n  is_adult\n",
            "concept: >-\n  is_adult\n",
            "concept: is\n  adult\n",
            "concept: \"is\n  adult\"\n",
            "concept: 'is\n  adult'\n",
        ] {
            assert!(
                parse_yaml(source)
                    .unwrap()
                    .value
                    .get_scalar("concept")
                    .is_none(),
                "{source:?}"
            );
        }
    }

    /// A name written for the style of the scalar it lands in reads back as that name.
    ///
    /// The check is the reading rather than the spelling. The document is built the way an accepted
    /// offer builds one, by putting the text where the value stood, and it is read back with the
    /// reader the form itself uses, so a rule that escaped a character wrongly fails here whatever
    /// the escaping looks like.
    #[test]
    fn a_name_written_for_a_style_reads_back_as_that_name() {
        for name in [
            "readPerson",
            "/records/*/date_of_birth",
            "read: person",
            "say \"hi\"",
            "it's",
            "both ' and \"",
            "null",
            "42",
            "a, b",
            "]",
            "#comment",
            " leading",
            "trailing ",
            "",
        ] {
            for (style, document) in [
                (ScalarStyle::Plain, "concept: {}\n"),
                (ScalarStyle::DoubleQuoted, "concept: \"{}\"\n"),
                (ScalarStyle::SingleQuoted, "concept: '{}'\n"),
            ] {
                let written =
                    written_as(name, style).expect("a name free of control characters is written");
                let source = document.replace("{}", &written);
                assert_eq!(
                    read(&source).get("concept").map(String::as_str),
                    Some(name),
                    "{source:?}"
                );
            }
        }
    }

    /// A name carrying a control character is written for no style at all. A single-quoted scalar
    /// has no escape for one, so refusing it everywhere keeps the three styles answerable by the
    /// same rule.
    #[test]
    fn a_name_carrying_a_control_character_is_written_for_no_style() {
        for style in [
            ScalarStyle::Plain,
            ScalarStyle::DoubleQuoted,
            ScalarStyle::SingleQuoted,
        ] {
            assert_eq!(written_as("two\nlines", style), None, "{style:?}");
        }
    }

    /// A double-quoted scalar accepts escapes JSON does not, such as `\x` and `\_`. Decoding it any
    /// other way than the shared reader itself stores a name the compiler reads differently, which is
    /// exactly the report the governing rule above forbids.
    #[test]
    fn a_double_quoted_scalar_decodes_escapes_serde_json_does_not_accept() {
        let source = "concept: \"is\\x5fadult\"\n";
        assert_eq!(read(source)["concept"], "is_adult");

        let indexed = parse_yaml(source)
            .unwrap()
            .value
            .get_scalar("concept")
            .cloned()
            .expect("the scalar decodes");
        assert_eq!(indexed.value, read(source)["concept"]);
    }

    /// An escape the shared reader itself refuses is left out of the index rather than stored as its raw
    /// spelling, the same precedent a block scalar sets above.
    #[test]
    fn a_double_quoted_scalar_with_an_invalid_escape_is_left_out_of_the_index() {
        let source = "concept: \"bad\\q\"\n";
        assert!(parse_yaml(source)
            .unwrap()
            .value
            .get_scalar("concept")
            .is_none());
    }

    #[test]
    fn an_ordinary_double_quoted_scalar_is_unchanged() {
        let source = "concept: \"is_adult\"\n";
        assert_eq!(
            parse_yaml(source)
                .unwrap()
                .value
                .get_scalar("concept")
                .map(|scalar| scalar.value.as_str()),
            Some("is_adult")
        );
    }

    /// `trim_matches` strips every leading and trailing quote rather than only the one pair YAML
    /// treats as delimiters, so a doubled quote at either edge of the content used to disappear along
    /// with the real delimiters. `'''a'''` is YAML for `'a'`: the outer quotes delimit the scalar and
    /// the inner `''` is an escaped quote, not a second delimiter.
    #[test]
    fn single_quoted_scalars_decode_doubled_quotes_at_any_position() {
        for (source, value) in [
            ("concept: 'it''s'\n", "it's"),
            ("concept: '''a'''\n", "'a'"),
        ] {
            assert_eq!(
                parse_yaml(source)
                    .unwrap()
                    .value
                    .get_scalar("concept")
                    .map(|scalar| scalar.value.as_str()),
                Some(value),
                "{source:?}"
            );
        }
    }

    /// Decoding the scalar through the shared reader changes what `value` holds but must not change what
    /// `range` covers: completion still has to replace exactly the text between the quotes, not the
    /// (possibly shorter) decoded value.
    #[test]
    fn a_decoded_scalars_range_still_covers_only_the_quoted_content() {
        let source = "concept: \"is\\x5fadult\"\n";
        let parsed = parse_yaml(source).unwrap();
        let scalar = parsed.value.get_scalar("concept").unwrap();
        assert_eq!(scalar.value, "is_adult");

        let opening_quote = source.find('"').unwrap();
        let closing_quote = source.rfind('"').unwrap();
        assert_eq!(
            scalar.range.start,
            Position::new(0, (opening_quote + 1) as u32)
        );
        assert_eq!(scalar.range.end, Position::new(0, closing_quote as u32));
    }

    #[test]
    fn token_columns_count_utf16_units_in_the_line_prefix() {
        for (prefix, column) in [("A ", 2), ("é ", 2), ("😀 ", 3)] {
            let source = format!("first line\n{prefix}token");
            let map = SourceMap::new(&source);
            assert_eq!(
                map.position(source.find("token").unwrap()),
                Position::new(1, column)
            );
        }
    }

    #[test]
    fn converts_byte_offsets_to_utf16_positions() {
        let parsed = parse_yaml("registry: { id: \"😀demo\" }\n").unwrap();
        let id = parsed
            .value
            .get("registry")
            .and_then(|registry| registry.get_scalar("id"))
            .unwrap();
        assert_eq!(id.range.start, Position::new(0, 17));
        assert_eq!(id.range.end, Position::new(0, 23));
    }

    #[test]
    fn clean_documents_report_no_syntax_error() {
        assert!(parse_yaml("registry: { id: demo }\n")
            .unwrap()
            .syntax_error
            .is_none());
    }

    #[test]
    fn a_syntax_error_is_reported_once_and_leaves_earlier_values_readable() {
        let parsed = parse_yaml("registry:\n  id: demo\nservices:\n  a: [\n").unwrap();

        let error = parsed.syntax_error.expect("the open sequence is reported");
        assert_eq!(error.start, Position::new(3, 5));
        assert_eq!(error.end, Position::new(3, 6));
        assert_eq!(
            parsed
                .value
                .get("registry")
                .and_then(|registry| registry.get_scalar("id"))
                .map(|id| id.value.as_str()),
            Some("demo")
        );
    }

    #[test]
    fn nesting_deeper_than_the_parse_bound_cannot_exhaust_the_stack() {
        let source = format!("value: {}{}\n", "[".repeat(200_000), "]".repeat(200_000));
        assert!(source.len() < 1024 * 1024);

        let parsed = parse_yaml(&source).unwrap();

        assert!(parsed.syntax_error.is_none());
        assert!(value_depth(&parsed.value) <= MAX_PARSE_DEPTH);
    }
}

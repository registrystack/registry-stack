// SPDX-License-Identifier: Apache-2.0
//! The nesting depth of an XML document, read without recursion.

/// The byte offset of the first element nested deeper than `limit`, where the
/// root element has depth 1.
///
/// XML parsers call themselves once for each open element, so a small file of
/// open tags can use up the stack before any limit on the parsed tree applies.
/// Ask this first. The scan follows a document only as far as it is well
/// formed, and leaves every other finding to the parser.
pub fn first_xml_element_deeper_than(text: &str, limit: usize) -> Option<usize> {
    let after = |rest: &str, opening: usize, closing: &str| {
        rest.get(opening..)?
            .find(closing)
            .map(|at| opening + at + closing.len())
    };
    let (mut at, mut depth) = (0, 0_usize);
    while let Some(open) = text[at..].find('<') {
        let start = at + open;
        let rest = &text[start..];
        let length = if rest.starts_with("<!--") {
            after(rest, 4, "-->")?
        } else if rest.starts_with("<![CDATA[") {
            after(rest, 9, "]]>")?
        } else if rest.starts_with("<?") {
            after(rest, 2, "?>")?
        } else if rest.starts_with("</") {
            depth = depth.saturating_sub(1);
            after(rest, 2, ">")?
        } else {
            let length = tag_length(rest)?;
            if depth == limit {
                return Some(start);
            }
            if !rest[..length].ends_with("/>") {
                depth += 1;
            }
            length
        };
        at = start + length;
    }
    None
}

/// The length of a start tag. A quoted attribute value can hold `>`.
fn tag_length(tag: &str) -> Option<usize> {
    let mut quote = None;
    for (at, byte) in tag.bytes().enumerate() {
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if matches!(byte, b'"' | b'\'') => quote = Some(byte),
            None if byte == b'>' => return Some(at + 1),
            None => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::first_xml_element_deeper_than as deeper;

    #[test]
    fn only_open_elements_count() {
        let text = r#"<?xml version="1.0"?><!-- <a><a> --><r x="<>/>" y='">'>
<e/><e></e><![CDATA[<a><a><a>]]><e><f/></e></r>"#;
        assert_eq!(deeper(text, 3), None);
        assert_eq!(deeper(text, 2), text.find("<f/>"));
        assert_eq!(deeper(text, 1), text.find("<e/>"));
    }

    #[test]
    fn an_unfinished_document_is_left_to_the_parser() {
        for text in ["", "text", "<a", "<a b='>", "<!-- <a>", "</a></a><a>"] {
            assert_eq!(deeper(text, 1), None, "{text}");
        }
        assert_eq!(deeper(&"<a>".repeat(100_000), 32), Some(32 * 3));
    }
}

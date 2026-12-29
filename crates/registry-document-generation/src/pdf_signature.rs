//! PAdES signature fields, written as a PDF incremental update.
//!
//! A seal never changes Document Generation's bytes: it is one incremental update
//! (ISO 32000-2 7.5.6) appended after the exact first revision, so a signed
//! file can always be cut back to the rendered document and hashed.
//!
//! The render worker returns the first revision only; everything here runs
//! in the key-holding parent, so every byte after the first revision is the
//! parent's own:
//!
//! - [`prepare`] reads the single-revision PDF, first with a bounded reader
//!   that walks every object and the page tree, then with `hayro-syntax`,
//!   and appends the catalog rewritten with an AcroForm and a DocMDP
//!   permission, the first page rewritten with the widget in `/Annots`, an
//!   invisible signature field merged with its widget, an empty appearance
//!   stream, and a certification signature dictionary whose `/Contents` is a
//!   run of zero hex digits. The `/ByteRange` already holds its final values
//!   when `prepare` returns.
//! - The parent then digests [`PreparedPdf::signed_parts`], signs, and
//!   splices the CMS in with [`PreparedPdf::embed`].
//!
//! The signature dictionary carries `/ByteRange [0 a b c]`, padded with
//! trailing spaces to `BYTE_RANGE_TEXT_LEN` bytes, immediately followed by
//! `/Contents ` and the hex string the byte range leaves out.

mod syntax;

use std::collections::BTreeSet;

use chrono::{DateTime, Datelike, Timelike, Utc};
use hayro_syntax::object::{Array, Dict, MaybeRef, Name, Object, ObjectIdentifier};
use pdf_writer::types::{AnnotationFlags, FieldType};
use pdf_writer::{Chunk, Rect, Ref, Settings, TextStr};
use sha2::{Digest, Sha256};

use crate::manifest::PdfStandardSpec;

/// The largest CMS signature, in bytes, a field may reserve room for.
pub const MAX_CONTENTS_CAPACITY: usize = 256 * 1024;

/// The longest field name, in bytes, `prepare` writes.
pub const MAX_FIELD_NAME_LEN: usize = 127;

/// Width of the `/ByteRange [...]` text: `/ByteRange [`, four numbers of up
/// to ten digits with three separating spaces, and `]`. Shorter values are
/// padded with trailing spaces, so the final values are written in place.
const BYTE_RANGE_TEXT_LEN: usize = 12 + 4 * 10 + 3 + 1;

const CONTENTS_KEY: &[u8] = b"/Contents ";

/// Nesting bound when walking from the catalog to the first page.
const MAX_PAGE_TREE_DEPTH: usize = 32;

/// What the signature field carries, fixed by the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureField {
    /// Written as the signature dictionary's `/M`, in UTC. PAdES baseline
    /// signatures carry the claimed signing time here rather than in a CMS
    /// signing-time attribute. Must be a whole second.
    pub signing_time: DateTime<Utc>,
    /// Bytes reserved for the DER CMS signature; `/Contents` holds twice as
    /// many hex digits. At most [`MAX_CONTENTS_CAPACITY`].
    pub contents_capacity: usize,
    /// The field's partial name, `/T`. Non-empty, at most
    /// [`MAX_FIELD_NAME_LEN`] bytes, no period and no control character.
    pub field_name: String,
    /// Whether the signed dictionary identifies a local test seal.
    pub test_only: bool,
}

/// Document Generation's PDF with the signature field appended. Only [`prepare`] makes
/// one, so its `/ByteRange` states where its `/Contents` placeholder sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPdf {
    bytes: Vec<u8>,
    byte_range: [usize; 4],
}

/// Why a signature field could not be prepared or filled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PdfSignatureError {
    #[error("the input is not a PDF this signer can read: {0}")]
    Malformed(&'static str),
    #[error("the input PDF is encrypted")]
    Encrypted,
    #[error("the input PDF has more than one revision")]
    NotSingleRevision,
    #[error("the input PDF uses a cross-reference stream; this signer reads cross-reference tables only")]
    CrossReferenceStream,
    #[error("the input PDF already has {0}")]
    AlreadyHas(&'static str),
    #[error("the signature field is invalid: {0}")]
    InvalidField(&'static str),
    #[error("the CMS signature is {len} bytes but the field reserves {capacity}")]
    SignatureTooLarge { len: usize, capacity: usize },
    #[error("the CMS signature is empty")]
    EmptySignature,
}

/// Append a signature field to Document Generation's single-revision PDF.
///
/// Deterministic: the same `first_revision` and `field` give the same bytes.
/// Refuses, without panicking, a file that is not a single-revision PDF with
/// a cross-reference table, an encrypted file, a file whose objects or page
/// tree nest deeper than a bounded reader allows, a page tree that reaches a
/// node twice, and a file that already has an
/// interactive form, a permissions dictionary, a document security store, or
/// a signature.
pub fn prepare(
    first_revision: &[u8],
    field: &SignatureField,
) -> Result<PreparedPdf, PdfSignatureError> {
    field.validate()?;
    let revision = syntax::read_revision(first_revision)?;
    let original = read_original(first_revision, &revision)?;
    write_update(first_revision, &revision, &original, field)
}

/// Whether a document rendered under `standard` stays conformant once
/// sealed with a field reserving `contents_capacity` bytes, with a short
/// reason when it does not.
///
/// The widget is printable, has only a normal appearance, and has a
/// zero-size rectangle; veraPDF counts such a widget as outside the crop
/// box, so the PDF/UA-1 and accessible PDF/A rules that ask a visible widget
/// to be tagged do not apply to it. The first page carries `/Tabs /S`, which
/// PDF/UA-1 (ISO 14289-1 7.18.3) asks of a page with an annotation, and
/// [`prepare`] refuses a page with another tab order. What remains is the
/// string-length limit of PDF/A-1 (ISO 19005-1 6.1.12) and of PDF/A-2 and
/// PDF/A-3 (ISO 32000-1 Annex C, through ISO 19005-2 and -3 6.1.13): the
/// reserved `/Contents` is one string of `contents_capacity` bytes.
///
/// Conformance holds for the embedded file only: until [`PreparedPdf::embed`]
/// writes a signature, PDF/A-2 and PDF/A-3 (6.4.3) refuse the empty
/// `/Contents`.
pub fn sealable(
    standard: Option<PdfStandardSpec>,
    contents_capacity: usize,
) -> Result<(), &'static str> {
    use PdfStandardSpec as S;
    if contents_capacity == 0 || contents_capacity > MAX_CONTENTS_CAPACITY {
        return Err("contents capacity must be between 1 and 262144 bytes");
    }
    let Some(standard) = standard else {
        return Ok(());
    };
    match standard {
        S::A1a | S::A1b if contents_capacity > 65_535 => Err(
            "PDF/A-1 limits a string to 65535 bytes, so a seal can reserve at most 65535 bytes for the signature",
        ),
        S::A2a | S::A2b | S::A2u | S::A3a | S::A3b | S::A3u if contents_capacity > 32_767 => Err(
            "PDF/A-2 and PDF/A-3 limit a string to 32767 bytes, so a seal can reserve at most 32767 bytes for the signature",
        ),
        S::V1_4
        | S::V1_5
        | S::V1_6
        | S::V1_7
        | S::V2_0
        | S::A1a
        | S::A1b
        | S::A2a
        | S::A2b
        | S::A2u
        | S::A3a
        | S::A3b
        | S::A3u
        | S::A4
        | S::A4f
        | S::A4e
        | S::Ua1 => Ok(()),
    }
}

impl SignatureField {
    fn validate(&self) -> Result<(), PdfSignatureError> {
        if self.contents_capacity == 0 || self.contents_capacity > MAX_CONTENTS_CAPACITY {
            return Err(PdfSignatureError::InvalidField(
                "contents capacity must be between 1 and MAX_CONTENTS_CAPACITY bytes",
            ));
        }
        if self.signing_time.nanosecond() != 0 {
            return Err(PdfSignatureError::InvalidField(
                "signing time must be a whole second",
            ));
        }
        if !(0..=9999).contains(&self.signing_time.year()) {
            return Err(PdfSignatureError::InvalidField(
                "signing time year must have four digits",
            ));
        }
        if self.field_name.is_empty() || self.field_name.len() > MAX_FIELD_NAME_LEN {
            return Err(PdfSignatureError::InvalidField(
                "field name must be between 1 and MAX_FIELD_NAME_LEN bytes",
            ));
        }
        if self.field_name.contains('.') {
            return Err(PdfSignatureError::InvalidField(
                "field name must not contain a period",
            ));
        }
        if self.field_name.chars().any(char::is_control) {
            return Err(PdfSignatureError::InvalidField(
                "field name must not contain a control character",
            ));
        }
        Ok(())
    }
}

impl PreparedPdf {
    /// The whole file: the first revision followed by the update.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signature dictionary's `/ByteRange`: `[0, gap start, gap end,
    /// bytes after the gap]`, where the gap is the `/Contents` hex string
    /// including its angle brackets.
    pub fn byte_range(&self) -> [usize; 4] {
        self.byte_range
    }

    /// Bytes reserved for the DER CMS signature.
    pub fn contents_capacity(&self) -> usize {
        (self.byte_range[2] - self.byte_range[1] - 2) / 2
    }

    /// The two ranges the signature covers, in order: everything before the
    /// `/Contents` hex string and everything after it. The CMS message
    /// digest is computed over their concatenation.
    pub fn signed_parts(&self) -> [&[u8]; 2] {
        [
            &self.bytes[..self.byte_range[1]],
            &self.bytes[self.byte_range[2]..],
        ]
    }

    /// Write `cms_der` as uppercase hex at the start of the reserved
    /// `/Contents` string; the remaining zero digits stay as padding. The
    /// file length and every byte the signature covers are unchanged.
    pub fn embed(self, cms_der: &[u8]) -> Result<Vec<u8>, PdfSignatureError> {
        if cms_der.is_empty() {
            return Err(PdfSignatureError::EmptySignature);
        }
        let capacity = self.contents_capacity();
        if cms_der.len() > capacity {
            return Err(PdfSignatureError::SignatureTooLarge {
                len: cms_der.len(),
                capacity,
            });
        }
        let mut bytes = self.bytes;
        let digits = hex::encode_upper(cms_der);
        let start = self.byte_range[1] + 1;
        bytes[start..start + digits.len()].copy_from_slice(digits.as_bytes());
        Ok(bytes)
    }
}

/// `/ByteRange [a b c d]` padded with trailing spaces to
/// `BYTE_RANGE_TEXT_LEN` bytes, or `None` when a value has more than ten
/// digits.
fn byte_range_text(range: [usize; 4]) -> Option<[u8; BYTE_RANGE_TEXT_LEN]> {
    const TEN_DIGITS: u64 = 9_999_999_999;
    if range.iter().any(|value| *value as u64 > TEN_DIGITS) {
        return None;
    }
    let text = format!(
        "/ByteRange [{} {} {} {}]",
        range[0], range[1], range[2], range[3]
    );
    if text.len() > BYTE_RANGE_TEXT_LEN {
        return None;
    }
    let mut padded = [b' '; BYTE_RANGE_TEXT_LEN];
    padded[..text.len()].copy_from_slice(text.as_bytes());
    Some(padded)
}

/// What `prepare` takes from the original revision: the catalog and first
/// page as their exact dictionary bytes, and the page's annotations.
struct Original {
    catalog: u32,
    catalog_dict: Vec<u8>,
    page: u32,
    page_dict: Vec<u8>,
    /// The span of the page's `/Annots` value inside `page_dict`, if any.
    page_annots: Option<std::ops::Range<usize>>,
    /// Whether the page already has `/Tabs /S`.
    page_tabs: bool,
    /// The page's existing annotation references, in order.
    annotations: Vec<(u32, i32)>,
}

fn read_original(
    first_revision: &[u8],
    revision: &syntax::Revision,
) -> Result<Original, PdfSignatureError> {
    let pdf = hayro_syntax::Pdf::new(first_revision.to_vec()).map_err(|error| match error {
        hayro_syntax::LoadPdfError::Decryption(_) => PdfSignatureError::Encrypted,
        hayro_syntax::LoadPdfError::Invalid => {
            PdfSignatureError::Malformed("hayro-syntax cannot read the file")
        }
    })?;
    let xref = pdf.xref();
    let root = xref.root_id();
    if root != ObjectIdentifier::new(revision.root, 0) {
        return Err(PdfSignatureError::Malformed(
            "the trailer and hayro-syntax disagree on the catalog",
        ));
    }
    let catalog: Dict<'_> = xref.get(root).ok_or(PdfSignatureError::Malformed(
        "the catalog is not a dictionary",
    ))?;
    if !has_name(&catalog, b"Type", b"Catalog") {
        return Err(PdfSignatureError::Malformed("the root is not a catalog"));
    }
    for (key, what) in [
        (&b"AcroForm"[..], "an interactive form"),
        (b"Perms", "a permissions dictionary"),
        (b"DSS", "a document security store"),
    ] {
        if catalog.contains_key(key) {
            return Err(PdfSignatureError::AlreadyHas(what));
        }
    }
    refuse_signatures(&pdf)?;

    let page_id = first_page(xref, &catalog)?;
    let hayro_first = pdf.pages().first().and_then(|page| page.raw().obj_id());
    if hayro_first != Some(page_id) {
        return Err(PdfSignatureError::Malformed(
            "the page tree and hayro-syntax disagree on the first page",
        ));
    }
    let page: Dict<'_> = xref.get(page_id).ok_or(PdfSignatureError::Malformed(
        "the first page is not a dictionary",
    ))?;
    let annotations = match page.get_raw::<Object<'_>>(b"Annots") {
        None => Vec::new(),
        Some(_) => {
            let annots: Array<'_> = page.get(b"Annots").ok_or(PdfSignatureError::Malformed(
                "the first page's /Annots is not an array",
            ))?;
            annots
                .raw_iter()
                .map(|item| match item {
                    MaybeRef::Ref(reference) => Ok((reference.obj_number, reference.gen_number)),
                    MaybeRef::NotRef(_) => Err(PdfSignatureError::Malformed(
                        "an annotation on the first page is not an indirect object",
                    )),
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    // The widget makes the page one with an annotation, which PDF/UA-1
    // (ISO 14289-1 7.18.3) orders by structure; another order is not
    // overridden.
    let page_tabs = match page.get_raw::<Object<'_>>(b"Tabs") {
        None => false,
        Some(_) if has_name(&page, b"Tabs", b"S") => true,
        Some(_) => {
            return Err(PdfSignatureError::AlreadyHas(
                "a first-page tab order other than structure order",
            ));
        }
    };

    let catalog_dict = catalog.data().to_vec();
    let page_dict = page.data().to_vec();
    entries_matching(&catalog, &catalog_dict)?;
    let page_entries = entries_matching(&page, &page_dict)?;
    let page_annots = page_entries
        .into_iter()
        .find(|entry| entry.key == b"Annots")
        .map(|entry| entry.value);

    Ok(Original {
        catalog: revision.root,
        catalog_dict,
        page: page_id.obj_number,
        page_dict,
        page_annots,
        page_tabs,
        annotations,
    })
}

fn has_name(dict: &Dict<'_>, key: &[u8], value: &[u8]) -> bool {
    dict.get::<Name<'_>>(key)
        .is_some_and(|name| name.as_ref() == value)
}

/// Refuse any object that is or belongs to a signature.
fn refuse_signatures(pdf: &hayro_syntax::Pdf) -> Result<(), PdfSignatureError> {
    for object in pdf.objects() {
        let dict = match &object {
            Object::Dict(dict) => dict,
            Object::Stream(stream) => stream.dict(),
            _ => continue,
        };
        if has_name(dict, b"Type", b"Sig")
            || has_name(dict, b"Type", b"DocTimeStamp")
            || has_name(dict, b"FT", b"Sig")
            || dict.contains_key(b"ByteRange")
        {
            return Err(PdfSignatureError::AlreadyHas("a signature"));
        }
    }
    Ok(())
}

/// Walk `/Pages` down the first kid of each node to the first page.
fn first_page(
    xref: &hayro_syntax::xref::XRef,
    catalog: &Dict<'_>,
) -> Result<ObjectIdentifier, PdfSignatureError> {
    let mut node_ref = catalog
        .get_ref(b"Pages")
        .ok_or(PdfSignatureError::Malformed("the catalog has no page tree"))?;
    for _ in 0..MAX_PAGE_TREE_DEPTH {
        let node: Dict<'_> = xref
            .get(node_ref.into())
            .ok_or(PdfSignatureError::Malformed(
                "a page tree node is not a dictionary",
            ))?;
        if has_name(&node, b"Type", b"Page") {
            return Ok(node_ref.into());
        }
        if !has_name(&node, b"Type", b"Pages") {
            return Err(PdfSignatureError::Malformed(
                "a page tree node is neither a page nor a page tree",
            ));
        }
        let kids: Array<'_> = node.get(b"Kids").ok_or(PdfSignatureError::Malformed(
            "a page tree node has no /Kids",
        ))?;
        node_ref = kids
            .raw_iter()
            .next()
            .and_then(|kid| kid.as_obj_ref())
            .ok_or(PdfSignatureError::Malformed(
                "the document has no first page",
            ))?;
    }
    Err(PdfSignatureError::Malformed(
        "the page tree nests too deeply",
    ))
}

/// Split `raw` (a dictionary's exact bytes) into its top-level entries and
/// check they name the same keys `hayro-syntax` read.
fn entries_matching(dict: &Dict<'_>, raw: &[u8]) -> Result<Vec<syntax::Entry>, PdfSignatureError> {
    let (entries, end) = syntax::dict_entries(raw, 0)?;
    if end != raw.len() {
        return Err(PdfSignatureError::Malformed(
            "a dictionary has bytes after its end",
        ));
    }
    let ours: BTreeSet<&[u8]> = entries.iter().map(|entry| entry.key.as_slice()).collect();
    let theirs: BTreeSet<Vec<u8>> = dict.keys().map(|key| key.to_vec()).collect();
    let theirs: BTreeSet<&[u8]> = theirs.iter().map(Vec::as_slice).collect();
    if ours != theirs {
        return Err(PdfSignatureError::Malformed(
            "a dictionary reads differently byte by byte and with hayro-syntax",
        ));
    }
    Ok(entries)
}

fn write_update(
    first_revision: &[u8],
    revision: &syntax::Revision,
    original: &Original,
    field: &SignatureField,
) -> Result<PreparedPdf, PdfSignatureError> {
    let size = revision.size;
    if size > i32::MAX as u32 - 3 {
        return Err(PdfSignatureError::Malformed(
            "the file has too many objects",
        ));
    }
    let field_id = size;
    let appearance_id = size + 1;
    let signature_id = size + 2;
    let new_size = size + 3;

    let mut out = Vec::with_capacity(first_revision.len() + 2 * field.contents_capacity + 4096);
    out.extend_from_slice(first_revision);
    out.push(b'\n');
    let mut offsets: Vec<(u32, usize)> = Vec::with_capacity(5);

    // The catalog, every original entry kept, with the form and the DocMDP
    // permission appended.
    offsets.push((original.catalog, out.len()));
    let catalog_body = &original.catalog_dict[..original.catalog_dict.len() - 2];
    out.extend_from_slice(format!("{} 0 obj\n", original.catalog).as_bytes());
    out.extend_from_slice(catalog_body);
    out.extend_from_slice(
        format!(
            "/AcroForm<</Fields[{field_id} 0 R]/SigFlags 3>>/Perms<</DocMDP {signature_id} 0 R>>>>\nendobj\n"
        )
        .as_bytes(),
    );

    // The first page, every original entry kept, with the widget appended
    // to its annotations and `/Tabs /S` added if missing.
    let mut annots = String::from("[");
    for (number, generation) in &original.annotations {
        annots.push_str(&format!("{number} {generation} R "));
    }
    annots.push_str(&format!("{field_id} 0 R]"));
    offsets.push((original.page, out.len()));
    out.extend_from_slice(format!("{} 0 obj\n", original.page).as_bytes());
    let page_body = &original.page_dict[..original.page_dict.len() - 2];
    match &original.page_annots {
        Some(span) => {
            out.extend_from_slice(&page_body[..span.start]);
            out.extend_from_slice(annots.as_bytes());
            out.extend_from_slice(&page_body[span.end..]);
        }
        None => {
            out.extend_from_slice(page_body);
            out.extend_from_slice(b"/Annots");
            out.extend_from_slice(annots.as_bytes());
        }
    }
    if !original.page_tabs {
        out.extend_from_slice(b"/Tabs/S");
    }
    out.extend_from_slice(b">>\nendobj\n");

    // The signature field merged with its widget: invisible (zero-size
    // rectangle), printable as PDF/A-4 6.3.2 requires, locked, on the first
    // page, with an empty appearance stream.
    let settings = Settings { pretty: false };
    let mut widget = Chunk::with_settings(settings);
    {
        let mut form_field = widget.form_field(object_ref(field_id));
        form_field
            .field_type(FieldType::Signature)
            .partial_name(TextStr(&field.field_name));
        form_field.pair(pdf_writer::Name(b"V"), object_ref(signature_id));
        let mut annotation = form_field.into_annotation();
        annotation
            .rect(Rect::new(0.0, 0.0, 0.0, 0.0))
            .flags(AnnotationFlags::PRINT | AnnotationFlags::LOCKED)
            .page(object_ref(original.page));
        annotation
            .appearance()
            .normal()
            .stream(object_ref(appearance_id));
    }
    offsets.push((field_id, out.len()));
    out.extend_from_slice(widget.as_bytes());

    let mut appearance = Chunk::with_settings(settings);
    appearance
        .form_xobject(object_ref(appearance_id), &[])
        .bbox(Rect::new(0.0, 0.0, 0.0, 0.0));
    offsets.push((appearance_id, out.len()));
    out.extend_from_slice(appearance.as_bytes());

    // The certification signature dictionary: `/ByteRange` text, then
    // `/Contents ` and the zero hex string.
    offsets.push((signature_id, out.len()));
    out.extend_from_slice(
        format!(
            "{signature_id} 0 obj\n<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:{}Z)/Reference[<</Type/SigRef/TransformMethod/DocMDP/TransformParams<</Type/TransformParams/P 2/V/1.2>>>>]",
            field.signing_time.format("%Y%m%d%H%M%S")
        )
        .as_bytes(),
    );
    if field.test_only {
        out.extend_from_slice(b"/Reason (Registry Stack test seal: not an official document)");
    }
    let byte_range_at = out.len();
    out.extend_from_slice(&byte_range_text([0; 4]).expect("zeros fit the ByteRange text"));
    out.extend_from_slice(CONTENTS_KEY);
    let gap_start = out.len();
    out.push(b'<');
    out.resize(out.len() + 2 * field.contents_capacity, b'0');
    out.push(b'>');
    let gap_end = out.len();
    out.extend_from_slice(b">>\nendobj\n");

    // The second file identifier changes with the update (ISO 32000-2
    // 14.4); it is derived from the bytes so far to stay deterministic.
    let second_id = hex::encode_upper(&Sha256::digest(&out)[..16]);

    let xref_at = out.len();
    out.extend_from_slice(b"xref\n");
    offsets.sort_unstable();
    for run in offsets.chunk_by(|a, b| b.0 == a.0 + 1) {
        out.extend_from_slice(format!("{} {}\n", run[0].0, run.len()).as_bytes());
        for (_, offset) in run {
            out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
    }

    // Every original trailer entry, with `/Size` and the second `/ID`
    // updated and `/Prev` added (ISO 32000-2 7.5.6).
    out.extend_from_slice(b"trailer\n<<");
    for entry in &revision.trailer {
        match entry.key.as_slice() {
            b"Size" => out.extend_from_slice(format!("/Size {new_size}").as_bytes()),
            b"ID" => {
                out.extend_from_slice(b"/ID[");
                out.extend_from_slice(&first_revision[revision.id_first.clone()]);
                out.extend_from_slice(format!("<{second_id}>]").as_bytes());
            }
            _ => out.extend_from_slice(&first_revision[entry.start..entry.value.end]),
        }
    }
    out.extend_from_slice(
        format!(
            "/Prev {}>>\nstartxref\n{xref_at}\n%%EOF\n",
            revision.xref_offset
        )
        .as_bytes(),
    );

    let byte_range = [0, gap_start, gap_end, out.len() - gap_end];
    let text = byte_range_text(byte_range).ok_or(PdfSignatureError::Malformed(
        "the file is too large for the ByteRange text",
    ))?;
    out[byte_range_at..byte_range_at + BYTE_RANGE_TEXT_LEN].copy_from_slice(&text);
    Ok(PreparedPdf {
        bytes: out,
        byte_range,
    })
}

/// A `pdf-writer` reference to an object number already checked to be
/// between 1 and `i32::MAX`.
fn object_ref(number: u32) -> Ref {
    Ref::new(i32::try_from(number).expect("object numbers are bounded by write_update"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use pdf_writer::types::AnnotationType;
    use pdf_writer::{Name as WriterName, Pdf};

    fn field() -> SignatureField {
        SignatureField {
            signing_time: Utc.with_ymd_and_hms(2026, 11, 6, 9, 30, 15).unwrap(),
            contents_capacity: 64,
            field_name: "Seal".to_owned(),
            test_only: false,
        }
    }

    #[derive(Default, Clone, Copy)]
    struct Fixture {
        inline_link: bool,
        indirect_link: bool,
        acroform: bool,
        perms: bool,
        stray_signature: bool,
        xref_stream: bool,
        /// The first page's `/Tabs` name, if any.
        tabs: Option<&'static [u8]>,
    }

    const CATALOG: Ref = Ref::new(1);
    const PAGES: Ref = Ref::new(2);
    const PAGE: Ref = Ref::new(3);
    const CONTENT: Ref = Ref::new(4);
    const LINK: Ref = Ref::new(5);
    const ANNOTS: Ref = Ref::new(6);
    const STRAY: Ref = Ref::new(7);

    /// A one-page PDF written by `pdf-writer`, the writer krilla uses.
    fn fixture(options: Fixture) -> Vec<u8> {
        let mut pdf = Pdf::new();
        pdf.set_file_id((b"fixture-id".to_vec(), b"fixture-id".to_vec()));
        {
            let mut catalog = pdf.catalog(CATALOG);
            catalog.pages(PAGES);
            if options.acroform {
                catalog
                    .insert(WriterName(b"AcroForm"))
                    .dict()
                    .insert(WriterName(b"Fields"))
                    .array();
            }
            if options.perms {
                catalog
                    .insert(WriterName(b"Perms"))
                    .dict()
                    .pair(WriterName(b"UR3"), STRAY);
            }
        }
        pdf.pages(PAGES).kids([PAGE]).count(1);
        {
            let mut page = pdf.page(PAGE);
            page.parent(PAGES)
                .media_box(Rect::new(0.0, 0.0, 200.0, 100.0))
                .contents(CONTENT);
            if options.inline_link {
                page.annotations([LINK]);
            }
            if options.indirect_link {
                page.pair(WriterName(b"Annots"), ANNOTS);
            }
            if let Some(tabs) = options.tabs {
                page.pair(WriterName(b"Tabs"), WriterName(tabs));
            }
        }
        pdf.stream(CONTENT, b"");
        if options.inline_link || options.indirect_link {
            pdf.annotation(LINK)
                .subtype(AnnotationType::Link)
                .rect(Rect::new(10.0, 10.0, 50.0, 20.0))
                .flags(AnnotationFlags::PRINT);
        }
        if options.indirect_link {
            pdf.indirect(ANNOTS).array().item(LINK);
        }
        if options.stray_signature {
            pdf.indirect(STRAY)
                .dict()
                .pair(WriterName(b"Type"), WriterName(b"Sig"));
        }
        if options.xref_stream {
            pdf.finish_with_xref_stream(Ref::new(20))
        } else {
            pdf.finish()
        }
    }

    /// The first object number the update allocates: the field and widget.
    fn next_object(original: &[u8]) -> u32 {
        syntax::read_revision(original).expect("revision").size
    }

    fn page_annotations(bytes: &[u8]) -> Vec<(u32, i32)> {
        let pdf = hayro_syntax::Pdf::new(bytes.to_vec()).expect("reads");
        let page = pdf.pages()[0].raw().clone();
        let annots: Array<'_> = page.get(b"Annots").expect("Annots");
        annots
            .raw_iter()
            .map(|item| {
                let reference = item.as_obj_ref().expect("indirect");
                (reference.obj_number, reference.gen_number)
            })
            .collect()
    }

    #[test]
    fn prepare_appends_the_widget_after_existing_inline_annotations() {
        let original = fixture(Fixture {
            inline_link: true,
            ..Fixture::default()
        });
        let prepared = prepare(&original, &field()).expect("prepare");
        assert!(prepared.bytes().starts_with(&original));
        let widget = (next_object(&original), 0);
        assert_eq!(page_annotations(prepared.bytes()), vec![(5, 0), widget]);
    }

    #[test]
    fn prepare_inlines_an_indirect_annotation_array_with_the_widget() {
        let original = fixture(Fixture {
            indirect_link: true,
            ..Fixture::default()
        });
        let prepared = prepare(&original, &field()).expect("prepare");
        let widget = (next_object(&original), 0);
        assert_eq!(page_annotations(prepared.bytes()), vec![(5, 0), widget]);
    }

    #[test]
    fn prepare_adds_annotations_to_a_page_without_them() {
        let original = fixture(Fixture::default());
        let prepared = prepare(&original, &field()).expect("prepare");
        assert_eq!(
            page_annotations(prepared.bytes()),
            vec![(next_object(&original), 0)]
        );
    }

    /// PDF/UA-1 (ISO 14289-1 7.18.3) asks every page that has an annotation
    /// for `/Tabs /S`. The widget is an annotation, so the rewritten first
    /// page carries `/Tabs /S`, once, whatever annotations it had; another
    /// tab order is refused rather than overridden.
    #[test]
    fn prepare_orders_the_first_page_tabs_by_structure() {
        for options in [
            Fixture::default(),
            Fixture {
                inline_link: true,
                ..Fixture::default()
            },
            Fixture {
                indirect_link: true,
                ..Fixture::default()
            },
            Fixture {
                tabs: Some(b"S"),
                ..Fixture::default()
            },
        ] {
            let prepared = prepare(&fixture(options), &field()).expect("prepare");
            let pdf = hayro_syntax::Pdf::new(prepared.bytes().to_vec()).expect("reads");
            let page = pdf.pages()[0].raw().clone();
            let tabs: Name<'_> = page.get(b"Tabs").expect("Tabs");
            assert_eq!(tabs.as_ref(), b"S");
            syntax::dict_entries(page.data(), 0).expect("each key once");
        }
        assert_eq!(
            prepare(
                &fixture(Fixture {
                    tabs: Some(b"R"),
                    ..Fixture::default()
                }),
                &field()
            ),
            Err(PdfSignatureError::AlreadyHas(
                "a first-page tab order other than structure order"
            ))
        );
    }

    #[test]
    fn prepare_refuses_existing_forms_permissions_and_signatures() {
        for (options, what) in [
            (
                Fixture {
                    acroform: true,
                    ..Fixture::default()
                },
                "an interactive form",
            ),
            (
                Fixture {
                    perms: true,
                    stray_signature: true,
                    ..Fixture::default()
                },
                "a permissions dictionary",
            ),
            (
                Fixture {
                    stray_signature: true,
                    ..Fixture::default()
                },
                "a signature",
            ),
        ] {
            assert_eq!(
                prepare(&fixture(options), &field()),
                Err(PdfSignatureError::AlreadyHas(what))
            );
        }
    }

    #[test]
    fn prepare_names_a_cross_reference_stream_and_encryption() {
        let streamed = fixture(Fixture {
            xref_stream: true,
            ..Fixture::default()
        });
        assert_eq!(
            prepare(&streamed, &field()),
            Err(PdfSignatureError::CrossReferenceStream)
        );

        let plain = fixture(Fixture::default());
        let at = plain
            .windows(b"trailer\n<<".len())
            .position(|window| window == b"trailer\n<<")
            .expect("trailer");
        let mut encrypted = plain[..at + b"trailer\n<<".len()].to_vec();
        encrypted.extend_from_slice(b"/Encrypt 9 0 R");
        encrypted.extend_from_slice(&plain[at + b"trailer\n<<".len()..]);
        assert_eq!(
            prepare(&encrypted, &field()),
            Err(PdfSignatureError::Encrypted)
        );
    }

    /// A hand-written one-page file whose catalog also holds `catalog_extra`.
    fn hand_written(catalog_extra: &[u8]) -> Vec<u8> {
        hand_written_objects(&[
            [&b"<</Type/Catalog/Pages 2 0 R"[..], catalog_extra, b">>"].concat(),
            b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>".to_vec(),
        ])
    }

    /// A hand-written single-revision file of these objects, numbered from
    /// 1; object 1 is the catalog.
    fn hand_written_objects(bodies: &[Vec<u8>]) -> Vec<u8> {
        let objects: Vec<Vec<u8>> = bodies
            .iter()
            .enumerate()
            .map(|(index, body)| {
                [
                    format!("{} 0 obj\n", index + 1).as_bytes(),
                    body,
                    b"\nendobj\n",
                ]
                .concat()
            })
            .collect();
        single_revision(&objects)
    }

    /// A single-revision file of these objects, each written in full from
    /// its `N 0 obj` line: the `N`th must be object `N`, and object 1 is the
    /// catalog. The cross-reference table follows the last one directly.
    fn single_revision(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object);
        }
        let xref = pdf.len();
        let size = objects.len() + 1;
        pdf.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f\r\n").as_bytes());
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<</Size {size}/Root 1 0 R/ID[(a)(a)]>>\nstartxref\n{xref}\n%%EOF\n")
                .as_bytes(),
        );
        pdf
    }

    /// A file whose page tree is a chain of `levels` page tree nodes, each
    /// the only kid of the one before, ending in its one page.
    fn page_chain(levels: usize) -> Vec<u8> {
        let mut bodies = vec![b"<</Type/Catalog/Pages 2 0 R>>".to_vec()];
        for level in 0..levels {
            let number = level + 2;
            let parent = if level == 0 {
                String::new()
            } else {
                format!("/Parent {} 0 R", number - 1)
            };
            bodies.push(
                format!("<</Type/Pages{parent}/Kids[{} 0 R]/Count 1>>", number + 1).into_bytes(),
            );
        }
        bodies.push(
            format!(
                "<</Type/Page/Parent {} 0 R/MediaBox[0 0 200 100]>>",
                levels + 1
            )
            .into_bytes(),
        );
        hand_written_objects(&bodies)
    }

    /// Run `prepare` on a small stack, where an unbounded reader overflows.
    fn prepare_on_a_small_stack(original: Vec<u8>) -> Result<PreparedPdf, PdfSignatureError> {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || prepare(&original, &field()))
            .expect("thread")
            .join()
            .expect("prepare does not panic")
    }

    /// `hayro-syntax` builds its page list while it opens the file,
    /// recursing once per page tree level and once per parent of a shared
    /// node. Each object can be shallow while the indirect chain is deep, so
    /// the page tree is walked with a depth bound and each node once before
    /// `hayro-syntax` reads the file: a deep chain would abort the process,
    /// and a cycle or a node with two parents would never finish.
    #[test]
    fn prepare_refuses_a_page_tree_an_unbounded_reader_cannot_finish() {
        let at_the_bound = page_chain(MAX_PAGE_TREE_DEPTH - 1);
        prepare_on_a_small_stack(at_the_bound).expect("a tree at the bound prepares");
        for levels in [MAX_PAGE_TREE_DEPTH, 5_000] {
            assert_eq!(
                prepare_on_a_small_stack(page_chain(levels)),
                Err(PdfSignatureError::Malformed(
                    "the page tree nests too deeply"
                )),
                "{levels} levels"
            );
        }

        let page = b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>".to_vec();
        for (label, bodies) in [
            (
                "a cycle",
                vec![
                    b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
                    b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
                    b"<</Type/Pages/Parent 2 0 R/Kids[2 0 R 4 0 R]/Count 1>>".to_vec(),
                    page.clone(),
                ],
            ),
            (
                "a node that is its own kid",
                vec![
                    b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
                    b"<</Type/Pages/Kids[2 0 R 3 0 R]/Count 1>>".to_vec(),
                    page.clone(),
                ],
            ),
            (
                "a node with two parents",
                vec![
                    b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
                    b"<</Type/Pages/Kids[3 0 R 3 0 R]/Count 2>>".to_vec(),
                    page.clone(),
                ],
            ),
        ] {
            assert_eq!(
                prepare_on_a_small_stack(hand_written_objects(&bodies)),
                Err(PdfSignatureError::Malformed(
                    "the page tree reaches a node twice"
                )),
                "{label}"
            );
        }

        for (pages, refusal) in [
            (
                &b"<</Type/Pages/Kids 4 0 R/Count 1>>"[..],
                "a page tree node's /Kids is not an array",
            ),
            (
                b"<</Type/Pages/Kids[<</Type/Page>>]/Count 1>>",
                "a page tree reference is not an object reference",
            ),
            (
                b"<</Type/Pages/Kids[9 0 R]/Count 1>>",
                "a page tree reference names no object",
            ),
            (
                b"<</Type/Pages/Kids[4 0 R]/Count 1>>",
                "a page tree node is not a dictionary",
            ),
        ] {
            let bodies = [
                b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
                pages.to_vec(),
                page.clone(),
                b"[3 0 R]".to_vec(),
            ];
            assert_eq!(
                prepare(&hand_written_objects(&bodies), &field()),
                Err(PdfSignatureError::Malformed(refusal))
            );
        }
    }

    /// `hayro-syntax` recurses without a depth limit, and a stack overflow
    /// aborts the process instead of panicking, so the bounded walk has to
    /// refuse deep nesting before `hayro-syntax` reads the file. On this
    /// small stack an unbounded reader overflows long before a million
    /// levels.
    #[test]
    fn prepare_refuses_deep_nesting_before_an_unbounded_reader_sees_it() {
        prepare(&hand_written(b""), &field()).expect("the hand-written file prepares");
        let levels = 1_000_000;
        let mut deep = b"/Deep".to_vec();
        deep.extend(std::iter::repeat_n(b'[', levels));
        deep.extend(std::iter::repeat_n(b']', levels));
        assert_eq!(
            prepare_on_a_small_stack(hand_written(&deep)),
            Err(PdfSignatureError::Malformed("objects nest too deeply"))
        );
    }

    /// `refuse_signatures` sees only the objects `hayro-syntax` reads, and
    /// its stream reader gives up on a stream that names an external file,
    /// one whose keyword is not followed by an end-of-line, and one without
    /// `endstream`. The bounded reader refuses each of those, with
    /// `/FFilter` and `/FDecodeParms`, so no stream is missed by the check.
    #[test]
    fn prepare_refuses_a_stream_hayro_syntax_cannot_read() {
        let with = |stream: &[u8]| {
            hand_written_objects(&[
                b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
                b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
                b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>".to_vec(),
                stream.to_vec(),
            ])
        };
        for stream in [
            &b"<</Length 4>>stream\nabcd\nendstream"[..],
            b"<</Length 4>>\r\nstream\r\nabcd\r\nendstream",
        ] {
            prepare(&with(stream), &field()).expect("a stream it reads");
        }
        assert_eq!(
            prepare(
                &with(b"<</Type/Sig/Length 0>>stream\n\nendstream"),
                &field()
            ),
            Err(PdfSignatureError::AlreadyHas("a signature"))
        );
        for (stream, refusal) in [
            (
                &b"<</Type/Sig/F(signed.pdf)/Length 0>>stream\n\nendstream"[..],
                "a stream names an external file",
            ),
            (
                b"<</FFilter/FlateDecode/Length 0>>stream\n\nendstream",
                "a stream names an external file",
            ),
            (
                b"<</FDecodeParms<<>>/Length 0>>stream\n\nendstream",
                "a stream names an external file",
            ),
            (
                b"<</Type/Sig/Length 0>>stream endstream",
                "a stream keyword is not followed by an end-of-line",
            ),
            (
                b"<</Type/Sig/Length 0>>stream\rendstream",
                "a stream keyword is not followed by an end-of-line",
            ),
            (
                b"<</Type/Sig/Length 4>>stream\nabcd",
                "a stream has no endstream",
            ),
            (
                b"<</Type/Sig/Length 0>>%stream\nstream\n\nendstream",
                "a comment sits before a stream keyword",
            ),
        ] {
            assert_eq!(
                prepare(&with(stream), &field()),
                Err(PdfSignatureError::Malformed(refusal)),
                "{}",
                String::from_utf8_lossy(stream)
            );
        }
    }

    /// When `hayro-syntax` cannot read the cross-reference table as written,
    /// or an object it was pointed at neither reads nor skips, it rebuilds
    /// the table by scanning every byte of the file for `N G obj` and reads
    /// what follows each one without a depth limit, stream data included.
    /// The bounded reader accepts only files whose table and objects
    /// `hayro-syntax` reads as written, so stream data that looks like a
    /// deeply nested object is never read as one.
    #[test]
    fn prepare_refuses_a_file_hayro_syntax_would_rebuild_by_scanning() {
        let mut data = b"1 0 obj ".to_vec();
        data.extend(std::iter::repeat_n(b'[', 1_000_000));
        let stream = [
            format!("4 0 obj\n<</Length {}>>stream\n", data.len()).as_bytes(),
            &data,
            b"\nendstream\nendobj\n",
        ]
        .concat();
        let objects = |last: &[u8]| {
            let mut objects = vec![
                b"1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n".to_vec(),
                b"2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n".to_vec(),
                b"3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>\nendobj\n".to_vec(),
                stream.clone(),
            ];
            if !last.is_empty() {
                objects.push(last.to_vec());
            }
            single_revision(&objects)
        };
        prepare_on_a_small_stack(objects(b"")).expect("the stream is read as a stream");

        let replaced = |from: &[u8], to: &[u8]| {
            let mut pdf = objects(b"");
            let at = pdf
                .windows(from.len())
                .position(|window| window == from)
                .expect("present");
            pdf.splice(at..at + from.len(), to.iter().copied());
            pdf
        };
        for (label, original, refusal) in [
            (
                "a free entry whose offset does not fit 32 bits",
                replaced(b"0000000000 65535 f", b"9999999999 65535 f"),
                "a cross-reference entry is malformed",
            ),
            (
                "a comment between trailer and its dictionary",
                replaced(b"trailer\n<<", b"trailer\n%c\n<<"),
                "a dictionary does not start with <<",
            ),
            (
                "an object whose number runs into the table",
                objects(b"5 0 obj\n123"),
                "a number is malformed",
            ),
        ] {
            assert_eq!(
                prepare_on_a_small_stack(original),
                Err(PdfSignatureError::Malformed(refusal)),
                "{label}"
            );
        }
    }

    #[test]
    fn prepare_writes_a_non_ascii_field_name_as_a_text_string() {
        let original = fixture(Fixture::default());
        let mut named = field();
        named.field_name = "Sceau ministériel".to_owned();
        let prepared = prepare(&original, &named).expect("prepare");
        let pdf = hayro_syntax::Pdf::new(prepared.bytes().to_vec()).expect("reads");
        let catalog: Dict<'_> = pdf.xref().get(pdf.xref().root_id()).expect("catalog");
        let form: Dict<'_> = catalog.get(b"AcroForm").expect("form");
        let fields: Array<'_> = form.get(b"Fields").expect("fields");
        let widget = fields.iter::<Dict<'_>>().next().expect("widget");
        let name = widget
            .get::<hayro_syntax::object::String<'_>>(b"T")
            .expect("T");
        let mut expected = vec![0xFE, 0xFF];
        expected.extend(
            "Sceau ministériel"
                .encode_utf16()
                .flat_map(u16::to_be_bytes),
        );
        assert_eq!(name.as_bytes(), expected.as_slice());
    }

    #[test]
    fn field_validation_refuses_each_bad_knob() {
        let mut cases = Vec::new();
        for capacity in [0, MAX_CONTENTS_CAPACITY + 1] {
            let mut bad = field();
            bad.contents_capacity = capacity;
            cases.push(bad);
        }
        let mut fractional = field();
        fractional.signing_time += chrono::Duration::milliseconds(250);
        cases.push(fractional);
        let mut far = field();
        far.signing_time = Utc.with_ymd_and_hms(10_000, 1, 1, 0, 0, 0).unwrap();
        cases.push(far);
        for name in [
            String::new(),
            "Seal.Ministry".to_owned(),
            "Seal\nMinistry".to_owned(),
            "x".repeat(MAX_FIELD_NAME_LEN + 1),
        ] {
            let mut bad = field();
            bad.field_name = name;
            cases.push(bad);
        }
        let original = fixture(Fixture::default());
        for bad in cases {
            assert!(
                matches!(
                    prepare(&original, &bad),
                    Err(PdfSignatureError::InvalidField(_))
                ),
                "{bad:?} should be refused"
            );
        }
        let mut largest = field();
        largest.contents_capacity = MAX_CONTENTS_CAPACITY;
        largest.field_name = "x".repeat(MAX_FIELD_NAME_LEN);
        assert!(prepare(&original, &largest).is_ok());
    }

    #[test]
    fn byte_range_text_has_a_fixed_width() {
        let zeros = byte_range_text([0; 4]).expect("zeros");
        let widest = byte_range_text([9_999_999_999; 4]).expect("ten digits");
        assert_eq!(zeros.len(), widest.len());
        assert!(zeros.starts_with(b"/ByteRange [0 0 0 0]   "));
        assert_eq!(widest.last(), Some(&b']'));
        assert_eq!(byte_range_text([0, 10_000_000_000, 0, 0]), None);
    }

    const EVERY_STANDARD: [Option<PdfStandardSpec>; 18] = [
        None,
        Some(PdfStandardSpec::V1_4),
        Some(PdfStandardSpec::V1_5),
        Some(PdfStandardSpec::V1_6),
        Some(PdfStandardSpec::V1_7),
        Some(PdfStandardSpec::V2_0),
        Some(PdfStandardSpec::A1b),
        Some(PdfStandardSpec::A1a),
        Some(PdfStandardSpec::A2b),
        Some(PdfStandardSpec::A2u),
        Some(PdfStandardSpec::A2a),
        Some(PdfStandardSpec::A3b),
        Some(PdfStandardSpec::A3u),
        Some(PdfStandardSpec::A3a),
        Some(PdfStandardSpec::A4),
        Some(PdfStandardSpec::A4f),
        Some(PdfStandardSpec::A4e),
        Some(PdfStandardSpec::Ua1),
    ];

    #[test]
    fn every_standard_is_sealable_with_room_for_a_timestamped_signature() {
        for standard in EVERY_STANDARD {
            assert_eq!(sealable(standard, 16 * 1024), Ok(()), "{standard:?}");
        }
    }

    #[test]
    fn sealable_holds_pdf_a_1_2_and_3_to_their_string_length_limits() {
        use PdfStandardSpec as S;
        let limited: [(&[S], usize, &str); 2] = [
            (
                &[S::A1a, S::A1b],
                65_535,
                "PDF/A-1 limits a string to 65535 bytes, so a seal can reserve at most 65535 bytes for the signature",
            ),
            (
                &[S::A2a, S::A2b, S::A2u, S::A3a, S::A3b, S::A3u],
                32_767,
                "PDF/A-2 and PDF/A-3 limit a string to 32767 bytes, so a seal can reserve at most 32767 bytes for the signature",
            ),
        ];
        for (standards, limit, reason) in limited {
            for standard in standards {
                assert_eq!(sealable(Some(*standard), limit), Ok(()), "{standard:?}");
                assert_eq!(
                    sealable(Some(*standard), limit + 1),
                    Err(reason),
                    "{standard:?}"
                );
            }
        }
        for standard in [
            None,
            Some(S::V1_4),
            Some(S::V1_5),
            Some(S::V1_6),
            Some(S::V1_7),
            Some(S::V2_0),
            Some(S::A4),
            Some(S::A4f),
            Some(S::A4e),
            Some(S::Ua1),
        ] {
            assert_eq!(
                sealable(standard, MAX_CONTENTS_CAPACITY),
                Ok(()),
                "{standard:?}"
            );
        }
    }

    #[test]
    fn sealable_refuses_a_capacity_prepare_refuses() {
        for standard in EVERY_STANDARD {
            for capacity in [0, MAX_CONTENTS_CAPACITY + 1] {
                let reason = sealable(standard, capacity).expect_err("out of range");
                assert!(
                    reason.contains(&MAX_CONTENTS_CAPACITY.to_string()),
                    "{reason}"
                );
                let mut bad = field();
                bad.contents_capacity = capacity;
                assert!(bad.validate().is_err());
            }
        }
    }
}

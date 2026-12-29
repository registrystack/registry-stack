//! The Document Generation problem model: one closed vocabulary for every failure, with
//! stable exit codes for the CLI and status codes for HTTP.

use std::fmt;

use registry_platform_yaml::{Diagnostic, Report};

/// Base URI for RFC 9457 problem types, shared by HTTP responses and CLI
/// `--format json` failure documents. Clients match these released type
/// identifiers independently of the product code prefix.
pub const PROBLEM_TYPE_BASE: &str = "https://render.registrystack.org/problems";

/// The closed set of Document Generation failure kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProblemKind {
    /// A CLI or request argument is malformed.
    InvalidArgument,
    /// The bundle manifest is missing or structurally invalid.
    ManifestInvalid,
    /// A package does not match its shared checksum envelope.
    BundleTampered,
    /// A runtime package lacks the shared checksum envelope.
    PackageChecksumsMissing,
    /// A requested document type or locale is not in the bundle.
    UnknownDocument,
    /// A label referenced by a document is missing or invalid.
    LabelsInvalid,
    /// A bundle font cannot be loaded.
    FontInvalid,
    /// Request data violates the document's JSON Schema (pointers attached).
    DataInvalid,
    /// A request asset is missing, oversized, or not an allowed media type.
    AssetInvalid,
    /// `issuedAt` is absent where it is required.
    IssuedAtMissing,
    /// The Typst compile failed (message with file/line where resolvable).
    CompileFailed,
    /// Typst completed but reported warnings and `--strict` refused them.
    StrictWarnings,
    /// The render exceeded its output-size cap.
    OutputTooLarge,
    /// The worker was killed at the render timeout.
    RenderTimeout,
    /// The render worker panicked (recycled).
    RenderPanicked,
    /// The bearer credential is missing or invalid (HTTP 401).
    Unauthorized,
    /// The verified credential is not admitted for this Document Generation operation (HTTP 403).
    Forbidden,
    /// The credential verifier cannot reach a verdict (HTTP 503).
    AuthenticationUnavailable,
    /// The HTTP route is not exposed by the adapter (HTTP 404).
    NotFound,
    /// The request body exceeds the configured ceiling (HTTP 413).
    BodyTooLarge,
    /// The caller exceeded a limit (HTTP 429/413 semantics).
    RateLimited,
    /// The audit destination refused or failed (fail closed before responding).
    AuditFailed,
    /// The runtime configuration is invalid.
    RuntimeInvalid,
    /// An internal invariant broke; never carries data.
    Internal,
    /// The seal's signer cannot sign now: its key provider is not ready
    /// (HTTP 503). Plain rendering is unaffected.
    SigningUnavailable,
    /// The seal's certificate cannot be used: unreadable, malformed, without
    /// a signing key usage, not matching its key, or outside its validity.
    SealCertificateInvalid,
    /// The timestamp authority did not return a usable token for a B-T seal
    /// (HTTP 502). Document Generation never falls back to an untimestamped seal.
    TimestampFailed,
    /// The document type declares no seal, so it cannot be sealed.
    DocumentNotSealable,
    /// The verified client is not in the seal's `allowedClients` (HTTP 403).
    SealClientNotAllowed,
}

impl ProblemKind {
    /// Stable process exit code for CLI use (`--format json` scripts rely on it).
    /// One code per kind: scripts must be able to branch exactly.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidArgument => 2,
            Self::ManifestInvalid => 3,
            Self::BundleTampered => 4,
            Self::PackageChecksumsMissing => 5,
            Self::UnknownDocument => 6,
            Self::LabelsInvalid => 7,
            Self::FontInvalid => 8,
            Self::DataInvalid => 9,
            Self::AssetInvalid => 10,
            Self::IssuedAtMissing => 11,
            Self::CompileFailed => 12,
            Self::StrictWarnings => 13,
            Self::OutputTooLarge => 14,
            Self::RenderTimeout => 15,
            Self::RenderPanicked => 16,
            Self::Unauthorized => 17,
            Self::Forbidden => 23,
            Self::AuthenticationUnavailable => 24,
            Self::NotFound => 25,
            Self::BodyTooLarge => 22,
            Self::RateLimited => 18,
            Self::AuditFailed => 19,
            Self::RuntimeInvalid => 20,
            Self::Internal => 21,
            Self::SigningUnavailable => 26,
            Self::SealCertificateInvalid => 27,
            Self::TimestampFailed => 28,
            Self::DocumentNotSealable => 29,
            Self::SealClientNotAllowed => 30,
        }
    }

    /// Shared HTTP problem code; CLI exit codes and slugs remain product-owned.
    pub fn http_code(&self) -> &'static str {
        match self {
            Self::InvalidArgument => "document-generation.invalid-argument",
            Self::ManifestInvalid => "document-generation.manifest-invalid",
            Self::BundleTampered => "document-generation.bundle-tampered",
            Self::PackageChecksumsMissing => "document-generation.package-checksums-missing",
            Self::UnknownDocument => "document-generation.unknown-document",
            Self::LabelsInvalid => "document-generation.labels-invalid",
            Self::FontInvalid => "document-generation.font-invalid",
            Self::DataInvalid => "document-generation.data-invalid",
            Self::AssetInvalid => "document-generation.asset-invalid",
            Self::IssuedAtMissing => "document-generation.issued-at-missing",
            Self::CompileFailed => "document-generation.compile-failed",
            Self::StrictWarnings => "document-generation.strict-warnings",
            Self::OutputTooLarge => "document-generation.output-too-large",
            Self::RenderTimeout => "document-generation.render-timeout",
            Self::RenderPanicked => "document-generation.render-panicked",
            Self::Unauthorized => "document-generation.unauthorized",
            Self::Forbidden => "document-generation.forbidden",
            Self::AuthenticationUnavailable => "document-generation.authentication-unavailable",
            Self::NotFound => "document-generation.not-found",
            Self::BodyTooLarge => "document-generation.body-too-large",
            Self::RateLimited => "document-generation.rate-limited",
            Self::AuditFailed => "document-generation.audit-failed",
            Self::RuntimeInvalid => "document-generation.runtime-invalid",
            Self::Internal => "document-generation.internal",
            Self::SigningUnavailable => "document-generation.signing-unavailable",
            Self::SealCertificateInvalid => "document-generation.seal-certificate-invalid",
            Self::TimestampFailed => "document-generation.timestamp-failed",
            Self::DocumentNotSealable => "document-generation.document-not-sealable",
            Self::SealClientNotAllowed => "document-generation.seal-client-not-allowed",
        }
    }

    /// HTTP status for serve mode.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidArgument
            | Self::ManifestInvalid
            | Self::BundleTampered
            | Self::PackageChecksumsMissing
            | Self::UnknownDocument
            | Self::LabelsInvalid
            | Self::FontInvalid
            | Self::DataInvalid
            | Self::AssetInvalid
            | Self::IssuedAtMissing
            | Self::DocumentNotSealable => 400,
            Self::CompileFailed | Self::StrictWarnings | Self::OutputTooLarge => 422,
            Self::RenderTimeout => 504,
            Self::RenderPanicked | Self::Internal => 500,
            Self::Unauthorized => 401,
            Self::Forbidden | Self::SealClientNotAllowed => 403,
            Self::AuthenticationUnavailable => 503,
            Self::NotFound => 404,
            Self::BodyTooLarge => 413,
            Self::RateLimited => 429,
            Self::AuditFailed
            | Self::RuntimeInvalid
            | Self::SigningUnavailable
            | Self::SealCertificateInvalid => 503,
            Self::TimestampFailed => 502,
        }
    }

    /// Machine-readable problem type slug (becomes the RFC 9457 type URI's
    /// final segment).
    pub fn slug(&self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid-argument",
            Self::ManifestInvalid => "manifest-invalid",
            Self::BundleTampered => "bundle-tampered",
            Self::PackageChecksumsMissing => "package-checksums-missing",
            Self::UnknownDocument => "unknown-document",
            Self::LabelsInvalid => "labels-invalid",
            Self::FontInvalid => "font-invalid",
            Self::DataInvalid => "data-invalid",
            Self::AssetInvalid => "asset-invalid",
            Self::IssuedAtMissing => "issued-at-missing",
            Self::CompileFailed => "compile-failed",
            Self::StrictWarnings => "strict-warnings",
            Self::OutputTooLarge => "output-too-large",
            Self::RenderTimeout => "render-timeout",
            Self::RenderPanicked => "render-panicked",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::AuthenticationUnavailable => "authentication-unavailable",
            Self::NotFound => "not-found",
            Self::BodyTooLarge => "body-too-large",
            Self::RateLimited => "rate-limited",
            Self::AuditFailed => "audit-failed",
            Self::RuntimeInvalid => "runtime-invalid",
            Self::Internal => "internal",
            Self::SigningUnavailable => "signing-unavailable",
            Self::SealCertificateInvalid => "seal-certificate-invalid",
            Self::TimestampFailed => "timestamp-failed",
            Self::DocumentNotSealable => "document-not-sealable",
            Self::SealClientNotAllowed => "seal-client-not-allowed",
        }
    }
}

/// One Document Generation failure: kind, human detail, and optional JSON pointers into
/// the request data or file paths inside the bundle. Problems never carry
/// request data values.
#[derive(Debug, Clone)]
pub struct DocumentGenerationProblem {
    pub kind: ProblemKind,
    pub detail: String,
    /// JSON pointers (RFC 6901) into the request data, for schema failures.
    pub pointers: Vec<String>,
    /// Locations inside the bundle or template, for compile failures.
    pub locations: Vec<String>,
    /// The shared reader's diagnostics, unchanged, when a configuration file
    /// was refused (CFG-DIAG-1). The detail is the one sentence Document Generation puts
    /// before them.
    pub diagnostics: Vec<Diagnostic>,
    /// Boxed, since few problems carry them: every `Result` holding a
    /// problem stays small.
    notes: Option<Box<ProblemNotes>>,
}

/// The fixed texts a problem may carry beyond its kind and detail.
#[derive(Debug, Clone, Default)]
struct ProblemNotes {
    /// Fixed, value-free text an HTTP caller reads in place of the kind's
    /// default guidance, when one kind covers several failing pieces (the
    /// timestamp authority unreachable or refusing, say). The problem's
    /// `detail` stays the operator's text and never reaches the caller.
    public_detail: Option<&'static str>,
    /// A value-free reason from a closed vocabulary, for the operator: which
    /// check of the timestamp exchange failed, say. The audit and the log
    /// record it; the caller never reads it.
    reason: Option<&'static str>,
}

impl DocumentGenerationProblem {
    pub fn new(kind: ProblemKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            pointers: Vec::new(),
            locations: Vec::new(),
            diagnostics: Vec::new(),
            notes: None,
        }
    }

    pub fn with_public_detail(mut self, detail: &'static str) -> Self {
        self.notes.get_or_insert_with(Box::default).public_detail = Some(detail);
        self
    }

    pub fn with_reason(mut self, reason: &'static str) -> Self {
        self.notes.get_or_insert_with(Box::default).reason = Some(reason);
        self
    }

    /// The text an HTTP caller reads in place of the kind's default
    /// guidance, if any.
    pub fn public_detail(&self) -> Option<&'static str> {
        self.notes.as_ref().and_then(|notes| notes.public_detail)
    }

    /// The value-free reason the operator reads, if any.
    pub fn reason(&self) -> Option<&'static str> {
        self.notes.as_ref().and_then(|notes| notes.reason)
    }

    pub fn with_pointers(mut self, pointers: Vec<String>) -> Self {
        self.pointers = pointers;
        self
    }

    pub fn with_locations(mut self, locations: Vec<String>) -> Self {
        self.locations = locations;
        self
    }

    pub fn with_diagnostics(mut self, diagnostics: Vec<Diagnostic>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    pub fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }

    /// The problem as an operator reads it on standard error: one line of
    /// Document Generation's own, then each reader diagnostic in the shared human shape
    /// with its summary line (CFG-DIAG-2).
    pub fn render_human(&self) -> String {
        let mut out = format!("registry-document-generation: {self}\n");
        if !self.diagnostics.is_empty() {
            out.push_str(&Report::new(self.diagnostics.clone()).render_human());
        }
        out
    }
}

impl fmt::Display for DocumentGenerationProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.slug(), self.detail)?;
        if !self.pointers.is_empty() {
            write!(f, " (at {})", self.pointers.join(", "))?;
        }
        if !self.locations.is_empty() {
            write!(f, " (in {})", self.locations.join(", "))?;
        }
        Ok(())
    }
}

impl std::error::Error for DocumentGenerationProblem {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_stable_and_unique() {
        let kinds = [
            ProblemKind::InvalidArgument,
            ProblemKind::ManifestInvalid,
            ProblemKind::BundleTampered,
            ProblemKind::PackageChecksumsMissing,
            ProblemKind::UnknownDocument,
            ProblemKind::LabelsInvalid,
            ProblemKind::FontInvalid,
            ProblemKind::DataInvalid,
            ProblemKind::AssetInvalid,
            ProblemKind::IssuedAtMissing,
            ProblemKind::CompileFailed,
            ProblemKind::StrictWarnings,
            ProblemKind::OutputTooLarge,
            ProblemKind::RenderTimeout,
            ProblemKind::RenderPanicked,
            ProblemKind::Unauthorized,
            ProblemKind::Forbidden,
            ProblemKind::AuthenticationUnavailable,
            ProblemKind::NotFound,
            ProblemKind::BodyTooLarge,
            ProblemKind::RateLimited,
            ProblemKind::AuditFailed,
            ProblemKind::RuntimeInvalid,
            ProblemKind::Internal,
            ProblemKind::SigningUnavailable,
            ProblemKind::SealCertificateInvalid,
            ProblemKind::TimestampFailed,
            ProblemKind::DocumentNotSealable,
            ProblemKind::SealClientNotAllowed,
        ];
        let slugs: Vec<&str> = kinds.iter().map(|k| k.slug()).collect();
        let mut sorted = slugs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), slugs.len(), "slugs must be unique");
        let mut codes: Vec<i32> = kinds.iter().map(|k| k.exit_code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), kinds.len(), "exit codes must be unique");
    }

    #[test]
    fn seal_kinds_name_their_status_type_and_exit_code() {
        for (kind, status, slug, exit) in [
            (
                ProblemKind::SigningUnavailable,
                503,
                "signing-unavailable",
                26,
            ),
            (
                ProblemKind::SealCertificateInvalid,
                503,
                "seal-certificate-invalid",
                27,
            ),
            (ProblemKind::TimestampFailed, 502, "timestamp-failed", 28),
            (
                ProblemKind::DocumentNotSealable,
                400,
                "document-not-sealable",
                29,
            ),
            (
                ProblemKind::SealClientNotAllowed,
                403,
                "seal-client-not-allowed",
                30,
            ),
        ] {
            assert_eq!(kind.http_status(), status, "{kind:?}");
            assert_eq!(kind.slug(), slug);
            assert_eq!(kind.http_code(), format!("document-generation.{slug}"));
            assert_eq!(kind.exit_code(), exit);
            assert_eq!(
                ProblemKind::from_slug(slug),
                ProblemKind::Internal,
                "the worker holds no signer, so a worker naming a signing failure is an internal fault"
            );
        }
    }

    #[test]
    fn a_public_detail_names_the_failing_piece_and_nothing_else() {
        let problem = DocumentGenerationProblem::new(ProblemKind::TimestampFailed, "operator text")
            .with_public_detail("The timestamp authority could not be reached; retry later.");
        assert_eq!(
            problem.public_detail(),
            Some("The timestamp authority could not be reached; retry later.")
        );
        assert_eq!(problem.reason(), None);
        let problem = problem.with_reason("timed-out");
        assert_eq!(problem.reason(), Some("timed-out"));
        assert_eq!(
            problem.public_detail(),
            Some("The timestamp authority could not be reached; retry later.")
        );
        let plain = DocumentGenerationProblem::new(ProblemKind::Internal, "x");
        assert_eq!(plain.public_detail(), None);
        assert_eq!(plain.reason(), None);
    }

    #[test]
    fn a_problem_is_small_enough_to_return_in_a_result() {
        // Clippy's result_large_err holds an error under 128 bytes, and
        // nearly every Document Generation function returns this one.
        assert!(std::mem::size_of::<DocumentGenerationProblem>() < 128);
    }
}

//! Bounded, strict loading of an operator runtime configuration document.
//!
//! Every Registry Stack runtime reads its `runtime.yaml` through
//! [`RuntimeConfigLoader`], so the same file rules, the same reader and the
//! same environment substitution apply everywhere:
//!
//! 1. the path is absolute and lexically normal, and no component of it is a
//!    symbolic link;
//! 2. the file is a regular file of at most the configured size, opened without
//!    following a link and checked to be the same file before and after the
//!    read;
//! 3. the shared configuration reader (`registry-platform-yaml`) checks the
//!    bytes: UTF-8, at most 1 MiB, and one document in the shared YAML subset.
//!    `${NAME}`, `${NAME:-fallback}` and `${NAME:?message}` are substituted in
//!    string values while the reader builds the document, so a diagnostic
//!    about a substituted value points at the text as written (CFG-SEC-2);
//! 4. `apiVersion` and `kind` must be literally the product's envelope;
//! 5. removed keys are refused with a diagnostic naming their replacement;
//! 6. the document is decoded into the product's typed configuration; every
//!    unknown and removed key is reported, and decoding stops at the first
//!    other error.
//!
//! Substitution is refused in keys, in `apiVersion` and `kind`, in every
//! member whose key ends in `Ref` or `Refs` and everything below it, and
//! everywhere under `secretProviders`. A substituted value is text: it fills a
//! string member and never an integer or boolean one (CFG-VAL-3). There is no
//! escape syntax, and substitution is a single pass, so a literal `${` reaches
//! the configuration as the value of a variable. `${` followed by a name
//! character or `}` starts an expression, and one that is not well formed is
//! refused; any other `${` is text.
//!
//! A refusal is a [`RuntimeConfigError`] carrying the reader's diagnostics
//! (CFG-DIAG-1). No refusal repeats a configured or substituted value; a
//! substitution refusal names the environment variable and nothing else.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use registry_platform_yaml::{
    escape_pointer_segment, ApiVersion, Diagnostic, EnvelopeRule, Expect, FormatSpec, Reader,
    Refusal, RemovedKey as RemovedPointer, Report, RetiredApiVersion, ScalarHook, ScalarSite,
    Severity, Source,
};
use serde::de::DeserializeOwned;

use crate::posture::{
    collect_posture_settings, DeclaredPosture, DevelopmentWitness, Posture, PostureReport,
    PostureSource,
};
use crate::{resolve_config_env_expression, sha256_uri};

/// The default size cap for a runtime configuration document.
pub const DEFAULT_MAX_RUNTIME_CONFIG_BYTES: u64 = 1024 * 1024;

/// The longest runtime configuration path the loader accepts, in bytes.
pub const MAX_RUNTIME_CONFIG_PATH_BYTES: usize = 4096;

/// The name diagnostics carry for a document checked from text rather than a
/// file, such as an unsaved buffer.
const BUFFER_NAME: &str = "runtime.yaml";

/// The name diagnostics carry for an authored document checked from text.
const AUTHORED_BUFFER_NAME: &str = "authored file";

/// The `apiVersion` and `kind` a product's runtime configuration carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeEnvelope {
    pub api_version: &'static str,
    pub kind: &'static str,
}

/// A key a runtime configuration no longer accepts, and what replaced it.
///
/// `path` is dotted from the document root; a `*` segment matches any mapping
/// key or sequence index, and a `name[tag=value]` segment matches the member
/// `name` only when its `tag` is `value`, for a key renamed in one variant of
/// a tagged union. `replacement` names what to write instead; it is the
/// refusal's suggested action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemovedKey {
    pub path: &'static str,
    pub replacement: &'static str,
}

/// The single-URL JWKS key the shared OIDC issuer block replaced with
/// `jwksSource`, for a runtime whose issuer block sits at `authentication.oidc`.
pub const REMOVED_OIDC_JWKS_URI: RemovedKey = RemovedKey {
    path: "authentication.oidc.jwksUri",
    replacement:
        "Declare `authentication.oidc.jwksSource` with `type: uri` and `uri` set to the https URL.",
};

/// The `kind` tag of the shared `jwksSource` union, which is tagged by `type`
/// (CFG-ID-7), for a runtime whose issuer block sits at `authentication.oidc`.
pub const REMOVED_OIDC_JWKS_SOURCE_KIND: RemovedKey = RemovedKey {
    path: "authentication.oidc.jwksSource.kind",
    replacement: "Write `authentication.oidc.jwksSource.type` with the same value.",
};

/// The retired plaintext boolean the shared database block replaced with
/// `transport`, for a runtime or operator file whose database block sits at
/// `database`.
pub const REMOVED_DATABASE_TEST_ONLY_PLAINTEXT: RemovedKey = RemovedKey {
    path: "database.testOnlyPlaintext",
    replacement: "Remove `database.testOnlyPlaintext`. Omit `database.transport` (or set it to \
                  `verified-tls`) for the verified TLS default, or set `database.transport` to \
                  `loopback-plaintext` for loopback or Unix-socket connections.",
};

/// Codes of the refusals the loader reports itself, before the reader runs
/// (CFG-DIAG-3).
const CODE_PATH: &str = "platform.runtime-config.path";
const CODE_UNSAFE_FILE: &str = "platform.runtime-config.unsafe-file";
/// The code of the refusal for a configuration file that cannot be read.
pub const UNAVAILABLE_CODE: &str = "platform.runtime-config.unavailable";
/// The reader's code for a document over the size bound (CFG-YAML-6).
const CODE_TOO_LARGE: &str = "yaml.too-large";

/// The reader's code for a `${...}` expression written where substitution is
/// refused.
const CODE_NOT_ALLOWED: &str = "config.substitution-not-allowed";
/// The reader's code for a `${...}` expression that cannot be substituted.
const CODE_SUBSTITUTION: &str = "config.substitution";

/// A refused runtime configuration: the diagnostics that say where and what to
/// do (CFG-DIAG-1). A consumer classifies a refusal by a diagnostic's `code`.
/// No part of it repeats a configured value.
///
/// `Display` renders every diagnostic in the human form (CFG-DIAG-2).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.render())]
pub struct RuntimeConfigError {
    /// Boxed, so the products' error types that carry a refusal stay small.
    detail: Box<RefusalDetail>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RefusalDetail {
    file: Option<PathBuf>,
    diagnostics: Vec<Diagnostic>,
}

impl RuntimeConfigError {
    /// A refusal about the file as a whole, found before the reader ran.
    fn file_level(
        code: &str,
        message: impl Into<String>,
        suggested_action: impl Into<String>,
    ) -> Self {
        Self::from_report(Report::new(vec![Diagnostic::error(
            code,
            "",
            message,
            suggested_action,
        )]))
    }

    /// A refusal of a rule that spans members, which the reader's types
    /// cannot carry, found after the file read cleanly. `pointer` is the
    /// RFC 6901 pointer of the member to correct in `file`.
    #[must_use]
    pub fn at_pointer(
        file: &Path,
        code: &str,
        pointer: &str,
        message: impl Into<String>,
        suggested_action: impl Into<String>,
    ) -> Self {
        Self::from_report(Report::new(vec![Diagnostic::error(
            code,
            pointer,
            message,
            suggested_action,
        )]))
        .in_file(file)
    }

    /// A refusal that carries `diagnostics`, in `file`.
    pub(crate) fn from_diagnostics(file: &Path, diagnostics: Vec<Diagnostic>) -> Self {
        Self::from_report(Report::new(diagnostics)).in_file(file)
    }

    /// This refusal with `diagnostics` listed after its own.
    pub(crate) fn with_diagnostics(mut self, diagnostics: Vec<Diagnostic>) -> Self {
        self.detail.diagnostics.extend(diagnostics);
        self
    }

    fn from_report(report: Report) -> Self {
        let diagnostics = report.into_diagnostics();
        assert!(
            !diagnostics.is_empty(),
            "a refusal carries at least one diagnostic"
        );
        Self {
            detail: Box::new(RefusalDetail {
                file: None,
                diagnostics,
            }),
        }
    }

    /// Name `file` as the refused file, and as the source of every
    /// diagnostic that did not name one.
    fn in_file(mut self, file: &Path) -> Self {
        let name = file.display().to_string();
        for diagnostic in &mut self.detail.diagnostics {
            if diagnostic.source.is_none() {
                diagnostic.source = Some(Source {
                    file: name.clone(),
                    line: None,
                    column: None,
                });
            }
        }
        self.detail.file = Some(file.to_owned());
        self
    }

    /// The runtime configuration file, when the refusal came from one.
    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        self.detail.file.as_deref()
    }

    /// Every diagnostic the refusal carries, in the order the reader
    /// reported them: the first error of each structural kind, every unknown
    /// and removed key, and the first other decoding error (CFG-DIAG-5).
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.detail.diagnostics
    }

    /// The error a consumer words the refusal from: the first of the
    /// earliest rank (a file or syntax problem, then the envelope, then a
    /// substitution, then a removed key, then an unknown key, then any other
    /// value problem). An unknown key decides ahead of the missing member it
    /// is usually a typo of. A consumer classifies it by the diagnostic's code
    /// and path.
    #[must_use]
    pub fn deciding_diagnostic(&self) -> &Diagnostic {
        deciding_diagnostic(&self.detail.diagnostics)
            .expect("a runtime configuration error always carries a diagnostic")
    }

    fn render(&self) -> String {
        let mut rendered: String = self
            .detail
            .diagnostics
            .iter()
            .map(Diagnostic::render_human)
            .collect();
        rendered.truncate(rendered.trim_end().len());
        rendered
    }
}

/// Select the first error of the lowest rank, or the first diagnostic if
/// there are no errors. An empty list has no deciding diagnostic.
#[must_use]
pub fn deciding_diagnostic(diagnostics: &[Diagnostic]) -> Option<&Diagnostic> {
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .min_by_key(|diagnostic| rank(diagnostic))
        .or_else(|| diagnostics.first())
}

/// How early a diagnostic decides the refusal; lower decides first.
fn rank(diagnostic: &Diagnostic) -> u8 {
    let envelope_member = diagnostic.path == "/apiVersion" || diagnostic.path == "/kind";
    match diagnostic.code.as_str() {
        "yaml.too-large" => 0,
        "yaml.not-utf8" => 1,
        code if code.starts_with("yaml.") => 2,
        "config.invalid-type" if diagnostic.path.is_empty() => 2,
        "config.missing-envelope" | "config.wrong-kind" => 3,
        "config.unsupported-api-version"
        | "config.retired-api-version"
        | "config.deprecated-api-version" => 4,
        "config.expected-string" | "config.null-value" | CODE_NOT_ALLOWED if envelope_member => 4,
        CODE_NOT_ALLOWED => 5,
        CODE_SUBSTITUTION => 6,
        "config.removed-key" => 7,
        "config.unknown-key" => 8,
        _ => 9,
    }
}

/// A dotted removed-key path as the reader's pointer.
fn pointer_of(dotted: &str) -> String {
    dotted
        .split('.')
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

/// A loaded runtime configuration and the digest of what the runtime runs.
///
/// `Debug` prints no member: the configuration may hold substituted values.
#[derive(Clone)]
pub struct LoadedRuntimeConfig<T> {
    pub config: T,
    /// `sha256:` label over the RFC 8785 canonical JSON of the document after
    /// substitution: two files that differ only in comments, layout or the
    /// spelling of an environment expression that resolved to the same value
    /// carry the same digest.
    pub effective_digest: String,
    /// `effective_digest` without the members that
    /// [`RuntimeConfigLoader::places`] names, or the same digest if it names
    /// none.
    pub digest_without_places: String,
    /// The declared posture and every development-only setting the document
    /// holds. A loader made without a posture reports production and records
    /// no setting.
    pub posture: PostureReport,
    /// Proof that the process declared development: `Some` only then, and
    /// the only way to read a value that selects a development-only setting.
    pub development: Option<DevelopmentWitness>,
}

impl<T> std::fmt::Debug for LoadedRuntimeConfig<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoadedRuntimeConfig")
            .finish_non_exhaustive()
    }
}

/// Require a runtime configuration path owned by root or the effective user,
/// with neither the file nor an ancestor writable by others. Production also
/// refuses group write permission. A
/// root-owned sticky ancestor is allowed. The path must be absolute,
/// lexically normalized, and contain no symbolic-link component.
///
/// This checks only the path and its metadata. It neither opens nor parses the
/// file, so a caller with its own stable-read boundary can apply the shared
/// path policy before that read without consuming the bytes twice.
pub fn require_trusted_runtime_path(
    path: &Path,
    posture: Posture,
) -> Result<(), RuntimeConfigError> {
    validate_absolute_lexical_path(path)
        .and_then(|()| reject_symlink_components(path))
        .and_then(|()| require_trusted_ownership(path, posture))
        .map_err(|error| error.in_file(path))
}

/// Loads one product's runtime configuration under the shared rules.
#[derive(Clone, Debug)]
pub struct RuntimeConfigLoader {
    envelope: RuntimeEnvelope,
    removed_keys: &'static [RemovedKey],
    retired_api_versions: &'static [RetiredApiVersion<'static>],
    trusted_ownership: bool,
    places: &'static [&'static str],
    /// The posture the process declared. `None` for a loader made without a
    /// posture, which refuses and records no development-only setting.
    posture: Option<DeclaredPosture>,
}

/// What a parse does with the development-only settings it found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    /// Refuse the document when the posture is production and it holds one.
    Refuse,
    /// Return the document and the settings, for a check that reports them.
    Report,
}

impl RuntimeConfigLoader {
    /// A loader for a process that declared `declared`. A document that
    /// holds a development-only setting is refused in production, with every
    /// such setting listed beside any other problem, and accepted in
    /// development, which also yields the witness that reads those settings.
    #[must_use]
    pub const fn new(envelope: RuntimeEnvelope, declared: DeclaredPosture) -> Self {
        Self {
            envelope,
            removed_keys: &[],
            retired_api_versions: &[],
            trusted_ownership: false,
            places: &[],
            posture: Some(declared),
        }
    }

    /// A loader that declares no posture. It reports production, never
    /// issues the witness, and neither refuses nor records a development-only
    /// setting: a runtime that has not adopted the posture keeps the
    /// behaviour it had.
    #[must_use]
    pub const fn new_without_posture(envelope: RuntimeEnvelope) -> Self {
        Self {
            envelope,
            removed_keys: &[],
            retired_api_versions: &[],
            trusted_ownership: false,
            places: &[],
            posture: None,
        }
    }

    /// Refuse each of these keys with a diagnostic naming its replacement.
    #[must_use]
    pub const fn removed_keys(mut self, removed_keys: &'static [RemovedKey]) -> Self {
        self.removed_keys = removed_keys;
        self
    }

    /// Refuse each of these `apiVersion` values with
    /// `config.retired-api-version` and the sentence naming what to write
    /// instead (CFG-CHANGE-2).
    #[must_use]
    pub const fn retired_api_versions(
        mut self,
        retired_api_versions: &'static [RetiredApiVersion<'static>],
    ) -> Self {
        self.retired_api_versions = retired_api_versions;
        self
    }

    /// Additionally require every directory above the file to be owned by root
    /// or the effective user and not writable by group or others (a root-owned
    /// sticky directory excepted), and the file itself to be owned by root or
    /// the effective user and not writable by group or others. Platforms
    /// without Unix ownership refuse every file under this rule.
    #[must_use]
    pub const fn require_trusted_ownership(mut self) -> Self {
        self.trusted_ownership = true;
        self
    }

    /// The JSON Pointers of members that only say where a file lies.
    /// [`LoadedRuntimeConfig::digest_without_places`] leaves them out. Name a
    /// member only if the product verifies and records what the file holds.
    #[must_use]
    pub const fn places(mut self, places: &'static [&'static str]) -> Self {
        self.places = places;
        self
    }

    #[must_use]
    pub const fn envelope(&self) -> RuntimeEnvelope {
        self.envelope
    }

    /// Load `path`, substituting environment expressions from the process
    /// environment.
    pub fn load<T: DeserializeOwned>(
        &self,
        path: &Path,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        self.load_with(path, |name| std::env::var(name).ok())
    }

    /// Load `path`, substituting environment expressions from `lookup`.
    pub fn load_with<T: DeserializeOwned>(
        &self,
        path: &Path,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        let bytes = self.read_file(path)?;
        self.parse_file(path, &bytes, &lookup, Decision::Refuse)
    }

    /// Check captured runtime bytes without reopening the file.
    ///
    /// The caller owns file admission and capture. `path` names the source in
    /// diagnostics. As with [`Self::check_offline`], the loader reports posture
    /// settings while returning the decoded document, without deciding posture.
    pub fn check_offline_bytes<T: DeserializeOwned>(
        &self,
        path: &Path,
        bytes: &[u8],
        substitute: bool,
        stand_in_for: fn(&str) -> &'static str,
    ) -> crate::RuntimeFileCheck<T> {
        self.check_offline_input(path, Ok(bytes), substitute, stand_in_for)
    }

    /// Read once under this loader's path, ownership and size rules. A check
    /// selecting a version from the envelope must pass these same bytes to
    /// [`Self::check_offline_bytes`] for typed decoding and posture checks.
    pub fn read_file(&self, path: &Path) -> Result<Vec<u8>, RuntimeConfigError> {
        self.read(path).map_err(|error| error.in_file(path))
    }

    /// Apply every rule after the file read to the `bytes` read from `path`.
    pub(crate) fn parse_file<T: DeserializeOwned>(
        &self,
        path: &Path,
        bytes: &[u8],
        lookup: &dyn Fn(&str) -> Option<String>,
        decision: Decision,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        self.parse(
            &path.display().to_string(),
            bytes,
            Fill::Variables(lookup),
            decision,
        )
        .map_err(|error| error.in_file(path))
    }

    /// Apply every rule after the file read to the `bytes` read from `path`,
    /// with no environment: a value that holds an expression is replaced as a
    /// whole by what `stand_in` returns for the pointer of its member.
    pub(crate) fn parse_file_with_stand_ins<T: DeserializeOwned>(
        &self,
        path: &Path,
        bytes: &[u8],
        stand_in: &dyn Fn(&str) -> String,
        decision: Decision,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        self.parse(
            &path.display().to_string(),
            bytes,
            Fill::StandIns(stand_in),
            decision,
        )
        .map_err(|error| error.in_file(path))
    }

    /// Apply every rule after the file read to `text`. Used by authoring tools
    /// that check an unsaved buffer, and by tests. Diagnostics name the
    /// buffer `runtime.yaml`.
    pub fn parse_str<T: DeserializeOwned>(
        &self,
        text: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        self.parse(
            BUFFER_NAME,
            text.as_bytes(),
            Fill::Variables(&lookup),
            Decision::Refuse,
        )
    }

    /// Decode the document, then settle the posture: collect the
    /// development-only and explicit production settings the decode finds, and under
    /// [`Decision::Refuse`] refuse them in production.
    fn parse<T: DeserializeOwned>(
        &self,
        file: &str,
        bytes: &[u8],
        fill: Fill<'_>,
        decision: Decision,
    ) -> Result<LoadedRuntimeConfig<T>, RuntimeConfigError> {
        let Some(declared) = self.posture else {
            let (config, effective_digest, digest_without_places) =
                self.decode::<T>(file, bytes, fill)?;
            return Ok(LoadedRuntimeConfig {
                config,
                effective_digest,
                digest_without_places,
                posture: PostureReport::new(DeclaredPosture {
                    posture: Posture::Production,
                    source: PostureSource::Default,
                }),
                development: None,
            });
        };
        let (decoded, found) = collect_posture_settings(|| self.decode::<T>(file, bytes, fill));
        let mut posture = PostureReport::new(declared);
        for setting in found.development {
            posture.record(setting);
        }
        for setting in found.explicit {
            posture.record_explicit(setting);
        }
        let named = Path::new(file);
        match decoded {
            Ok((config, effective_digest, digest_without_places)) => {
                if decision == Decision::Refuse {
                    posture.decide(named)?;
                }
                Ok(LoadedRuntimeConfig {
                    config,
                    effective_digest,
                    digest_without_places,
                    posture,
                    development: (declared.posture == Posture::Development)
                        .then(DevelopmentWitness::issue),
                })
            }
            // The settings found before the failure are still reported, so
            // one run lists every problem (CFG-DIAG-5).
            Err(error) => Err(match decision {
                Decision::Refuse if declared.posture == Posture::Development => error,
                _ => error.with_diagnostics(posture.diagnostics(named)),
            }),
        }
    }

    fn decode<T: DeserializeOwned>(
        &self,
        file: &str,
        bytes: &[u8],
        fill: Fill<'_>,
    ) -> Result<(T, String, String), RuntimeConfigError> {
        let removed: Vec<(String, String)> = self
            .removed_keys
            .iter()
            .map(|removed| (pointer_of(removed.path), sentence(removed.replacement)))
            .collect();
        let removed: Vec<RemovedPointer<'_>> = removed
            .iter()
            .map(|(pointer, replacement)| RemovedPointer {
                pointer,
                replacement,
            })
            .collect();
        let api_versions = [ApiVersion::current(self.envelope.api_version)];
        let format = FormatSpec {
            kind: self.envelope.kind,
            envelope: EnvelopeRule::ApiVersionKind {
                api_versions: &api_versions,
                retired_api_versions: self.retired_api_versions,
            },
            removed_keys: &removed,
        };
        let mut substitution = Substitution { fill };
        let decoded = Reader::new(file)
            .with_hook(&mut substitution)
            .decode::<T>(bytes, &Expect::one(&format))
            .map_err(RuntimeConfigError::from_report)?;
        let mut document = decoded.document.to_json_value();
        let effective = canonical_digest(&document)?;
        for place in self.places {
            if let Some((parent, member)) = place.rsplit_once('/') {
                if let Some(parent) = document
                    .pointer_mut(parent)
                    .and_then(serde_json::Value::as_object_mut)
                {
                    parent.remove(member);
                }
            }
        }
        let without_places = canonical_digest(&document)?;
        Ok((decoded.value, effective, without_places))
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, RuntimeConfigError> {
        if self.trusted_ownership {
            let posture = self
                .posture
                .map_or(Posture::Production, |declared| declared.posture);
            require_trusted_runtime_path(path, posture)?;
        } else {
            validate_absolute_lexical_path(path)?;
            reject_symlink_components(path)?;
        }
        read_bounded(path, DEFAULT_MAX_RUNTIME_CONFIG_BYTES)
    }
}

fn canonical_digest(document: &serde_json::Value) -> Result<String, RuntimeConfigError> {
    let canonical = registry_platform_canonical_json::canonicalize_json(document).map_err(
        |_noncanonical_config_value| {
            RuntimeConfigError::file_level(
                "platform.runtime-config.canonical-form",
                "the runtime configuration holds a value that has no canonical JSON form",
                "Write every number as a plain decimal within the range JSON can carry.",
            )
        },
    )?;
    Ok(sha256_uri(&canonical))
}

/// A removed key's replacement as a suggested action: the text as the
/// product wrote it, opening with a capital letter and ending in a full stop.
fn sentence(replacement: &str) -> String {
    let replacement = replacement.trim_end();
    let mut characters = replacement.chars();
    let mut sentence: String = characters
        .next()
        .map(|first| first.to_uppercase().chain(characters).collect())
        .unwrap_or_default();
    if !sentence.ends_with('.') {
        sentence.push('.');
    }
    sentence
}

/// Whether `text` holds an environment expression the runtime loader would
/// substitute: `${NAME}`, `${NAME:-...}` or `${NAME:?...}` with `NAME` a valid
/// environment variable name.
#[must_use]
pub fn contains_environment_expression(text: &str) -> bool {
    expression_names(text).next().is_some()
}

/// The variables a runtime configuration's `${NAME}` expressions read, as the
/// loader would: the names in the decoded string values it substitutes. A
/// name in a comment, in a key, or in a value the loader refuses to fill
/// (a `*Ref` member, a `secretProviders` setting, the envelope) is not
/// included. Text the shared reader refuses names nothing; the loader
/// refuses it when the file is loaded.
#[must_use]
pub fn substituted_variable_names(text: &str) -> BTreeSet<String> {
    let mut hook = NamedValues::default();
    let scanned = Reader::new(AUTHORED_BUFFER_NAME)
        .with_hook(&mut hook)
        .scan(text.as_bytes());
    if scanned.is_err() {
        return BTreeSet::new();
    }
    hook.names
}

/// Collects the variable names of the values [`Substitution`] would fill.
#[derive(Default)]
struct NamedValues {
    names: BTreeSet<String>,
}

impl ScalarHook for NamedValues {
    fn key(&mut self, _site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Ok(())
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        if literal_at(site).is_none() {
            self.names
                .extend(expression_names(site.text).map(str::to_owned));
        }
        Ok(None)
    }
}

fn expression_names(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        while let Some(start) = rest.find("${") {
            let after = &rest[start + 2..];
            rest = after;
            let name_end = after
                .find(|character: char| character != '_' && !character.is_ascii_alphanumeric())
                .unwrap_or(after.len());
            let name = &after[..name_end];
            let tail = &after[name_end..];
            if crate::valid_env_key(name)
                && (tail.starts_with('}') || tail.starts_with(":-") || tail.starts_with(":?"))
            {
                return Some(name);
            }
        }
        None
    })
}

/// Whether the text after a `${` makes it the start of an expression: a name
/// character or `}`. Any other `${` is text.
fn opens_expression(after: &str) -> bool {
    after.starts_with(|character: char| {
        character == '_' || character == '}' || character.is_ascii_alphanumeric()
    })
}

/// Whether `text` holds a `${` that starts an expression.
fn has_expression_start(text: &str) -> bool {
    text.match_indices("${")
        .any(|(start, _)| opens_expression(&text[start + 2..]))
}

/// Refuse an authored project file that holds an environment expression in a
/// key or a string value.
///
/// Environment substitution applies to `runtime.yaml` only. An authored file
/// is reviewed and packaged as written, so an expression in it would either be
/// taken literally or make the reviewed text differ from what runs. The file
/// is read by the shared reader without an envelope, and a file the reader
/// refuses is refused here, so a file never passes unchecked because a
/// product's parser accepts what this reader does not. Text that is not an
/// expression, such as a lone `${`, is accepted.
///
/// There is no escape for a literal `${NAME}` in an authored file.
pub fn reject_environment_expressions_in_authored_yaml(
    text: &str,
) -> Result<(), RuntimeConfigError> {
    let mut hook = AuthoredExpressions;
    Reader::new(AUTHORED_BUFFER_NAME)
        .with_hook(&mut hook)
        .scan(text.as_bytes())
        .map(|_| ())
        .map_err(RuntimeConfigError::from_report)
}

/// Refuses every environment expression in a key or text value of an
/// authored file (CFG-SEC-2), as a [`ScalarHook`] a product passes to the
/// shared reader that decodes the file.
pub struct AuthoredExpressions;

impl AuthoredExpressions {
    fn check(text: &str) -> Result<(), Refusal> {
        if contains_environment_expression(text) {
            return Err(refusal(
                CODE_NOT_ALLOWED,
                "a `${...}` expression is written in an authored file; substitution applies to \
                 runtime.yaml only",
                "Write the value in the authored file directly.",
            ));
        }
        Ok(())
    }
}

impl ScalarHook for AuthoredExpressions {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Self::check(site.text)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        Self::check(site.text).map(|()| None)
    }
}

fn refusal(code: &str, message: impl Into<String>, suggested_action: impl Into<String>) -> Refusal {
    Refusal {
        code: code.to_owned(),
        message: message.into(),
        suggested_action: suggested_action.into(),
    }
}

/// Substitutes environment expressions in an operator file's string values
/// while the reader builds the document (CFG-SEC-2).
struct Substitution<'l> {
    fill: Fill<'l>,
}

/// What fills a value that holds an environment expression.
enum Fill<'l> {
    /// Each expression, by the variable it names.
    Variables(&'l dyn Fn(&str) -> Option<String>),
    /// The whole value, by the stand-in of the member that holds it, named by
    /// its pointer. The expressions are still checked by syntax.
    StandIns(&'l dyn Fn(&str) -> String),
}

/// Why substitution is refused at a value.
enum Literal<'k> {
    /// `apiVersion` or `kind` at the root.
    Envelope(&'k str),
    /// A member whose key ends in `Ref` or `Refs`, or a value below one.
    Reference(&'k str),
    /// A value under `secretProviders`. A provider setting chooses which
    /// secret a reference resolves to, so substitution is refused under it as
    /// it is in a reference.
    SecretProvider,
}

impl Literal<'_> {
    fn refusal(&self) -> Refusal {
        match self {
            Literal::Envelope(member) => refusal(
                CODE_NOT_ALLOWED,
                format!("{member} is never filled by substitution"),
                format!("Write {member} in the file as plain text."),
            ),
            Literal::Reference(key) => refusal(
                CODE_NOT_ALLOWED,
                format!("`{key}` holds secret references, which are never filled by substitution"),
                "Write the reference itself, as secret:env/NAME or secret:file/name.",
            ),
            Literal::SecretProvider => refusal(
                CODE_NOT_ALLOWED,
                "a secret provider setting is never filled by substitution",
                "Write the setting in runtime.yaml as plain text.",
            ),
        }
    }
}

/// The first reason, from the root down, that substitution is refused at
/// the value `site` describes.
fn literal_at<'k>(site: &ScalarSite<'k>) -> Option<Literal<'k>> {
    if let [member @ ("apiVersion" | "kind")] = site.keys {
        if site.pointer == format!("/{member}") {
            return Some(Literal::Envelope(member));
        }
    }
    site.keys.iter().find_map(|key| {
        if *key == "secretProviders" {
            Some(Literal::SecretProvider)
        } else if key.ends_with("Ref") || key.ends_with("Refs") {
            Some(Literal::Reference(key))
        } else {
            None
        }
    })
}

impl ScalarHook for Substitution<'_> {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        if has_expression_start(site.text) {
            return Err(refusal(
                CODE_NOT_ALLOWED,
                "a key is never filled by substitution",
                "Write the key as plain text; substitution fills string values only.",
            ));
        }
        Ok(())
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        if !has_expression_start(site.text) {
            return Ok(None);
        }
        if let Some(literal) = literal_at(site) {
            return Err(literal.refusal());
        }
        match self.fill {
            Fill::Variables(lookup) => substitute_string(site.text, lookup).map(Some),
            Fill::StandIns(stand_in) => {
                substitute_string(site.text, &|_| Some(String::from("set")))?;
                Ok(Some(stand_in(site.pointer)))
            }
        }
    }
}

fn malformed_expression() -> Refusal {
    refusal(
        CODE_SUBSTITUTION,
        "the `${...}` expression is not well formed",
        "Write ${NAME}, ${NAME:-fallback}, or ${NAME:?message}, where NAME is letters, digits, \
         and underscores and does not start with a digit.",
    )
}

/// Substitute every expression in `text` in one pass. A refusal names the
/// variable and never its value or a `:?` message.
fn substitute_string(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Refusal> {
    let mut substituted = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        substituted.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        if !opens_expression(after_start) {
            substituted.push_str("${");
            rest = after_start;
            continue;
        }
        let Some(end) = after_start.find('}') else {
            return Err(malformed_expression());
        };
        let expression = &after_start[..end];
        let (name, value) = match resolve_config_env_expression(expression, lookup) {
            Ok(resolved) => resolved,
            Err(_) => return Err(unresolved(expression)),
        };
        if value.contains('\0') {
            return Err(refusal(
                CODE_SUBSTITUTION,
                format!("the environment variable {name} holds a NUL byte"),
                format!("Remove the NUL byte from {name}."),
            ));
        }
        // The reader's own rule for text written in the file: a control
        // character other than tab, line feed, and carriage return.
        if value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        {
            return Err(refusal(
                CODE_SUBSTITUTION,
                format!("the environment variable {name} holds a control character"),
                format!("Remove the control character from {name}."),
            ));
        }
        substituted.push_str(&value);
        rest = &after_start[end + 1..];
    }
    substituted.push_str(rest);
    Ok(substituted)
}

/// The refusal for an expression that did not resolve: malformed, or a
/// variable that is unset or empty without a fallback. The expression is
/// split the way `resolve_config_env_expression` splits it.
fn unresolved(expression: &str) -> Refusal {
    let (name, message) = if let Some((name, _)) = expression.split_once(":-") {
        (name, None)
    } else if let Some((name, message)) = expression.split_once(":?") {
        (name, Some(message))
    } else {
        (expression, None)
    };
    if !crate::valid_env_key(name) {
        return malformed_expression();
    }
    match message {
        Some(message) if !message.trim().is_empty() => refusal(
            CODE_SUBSTITUTION,
            format!(
                "the environment variable {name} is unset or empty; the message written for it \
                 is withheld"
            ),
            format!("Set {name} in the runtime's environment."),
        ),
        Some(_) => refusal(
            CODE_SUBSTITUTION,
            format!("the environment variable {name} is unset or empty"),
            format!("Set {name} in the runtime's environment."),
        ),
        None => refusal(
            CODE_SUBSTITUTION,
            format!("the environment variable {name} is unset or empty"),
            format!(
                "Set {name} in the runtime's environment, or write a fallback as \
                 ${{{name}:-fallback}}."
            ),
        ),
    }
}

fn unsafe_file(message: &str, suggested_action: &str) -> RuntimeConfigError {
    RuntimeConfigError::file_level(CODE_UNSAFE_FILE, message, suggested_action)
}

fn unavailable() -> RuntimeConfigError {
    RuntimeConfigError::file_level(
        UNAVAILABLE_CODE,
        "the runtime configuration could not be read",
        "Check that the file exists and that the runtime user can read it.",
    )
}

fn out_of_bounds(maximum: u64) -> RuntimeConfigError {
    RuntimeConfigError::file_level(
        CODE_TOO_LARGE,
        format!("the runtime configuration is larger than {maximum} bytes"),
        format!("Keep the runtime configuration to at most {maximum} bytes."),
    )
}

fn not_regular() -> RuntimeConfigError {
    unsafe_file(
        "the runtime configuration must be a regular file",
        "Point the path at a regular file.",
    )
}

fn changed() -> RuntimeConfigError {
    unsafe_file(
        "the runtime configuration changed while it was read",
        "Load the runtime configuration again once nothing is writing to it.",
    )
}

fn validate_absolute_lexical_path(path: &Path) -> Result<(), RuntimeConfigError> {
    let normal = !path.as_os_str().is_empty()
        && path.is_absolute()
        && path.as_os_str().len() <= MAX_RUNTIME_CONFIG_PATH_BYTES
        && !has_current_directory_component(path)
        && path.components().all(|component| {
            matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        });
    if normal {
        Ok(())
    } else {
        Err(RuntimeConfigError::file_level(
            CODE_PATH,
            "the runtime configuration path must be absolute, without . or .. components",
            "Give the absolute path of the runtime configuration file, without . or .. \
             components.",
        ))
    }
}

/// `Path::components` drops interior `.` components, so they are found in the
/// raw path instead.
fn has_current_directory_component(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .split(|byte| std::path::is_separator(char::from(*byte)))
        .any(|component| component == b".")
}

/// Refuse a path any of whose components is a symbolic link.
fn reject_symlink_components(path: &Path) -> Result<(), RuntimeConfigError> {
    let mut checked = PathBuf::new();
    for component in path.components() {
        checked.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&checked) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(unsafe_file(
                    "the runtime configuration path must not pass through a symbolic link",
                    "Give the path of the file itself, with no symbolic link in it.",
                ))
            }
            Ok(_) => {}
            Err(_) => return Err(unavailable()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn require_trusted_ownership(path: &Path, posture: Posture) -> Result<(), RuntimeConfigError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let effective_user = rustix::process::geteuid().as_raw();
    let count = path.components().count();
    let mut current = PathBuf::new();
    for (index, component) in path.components().enumerate() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current).map_err(|_| unavailable())?;
        let last = index + 1 == count;
        let owner = metadata.uid();
        let mode = metadata.permissions().mode();
        let root_sticky = !last && owner == 0 && mode & 0o1000 != 0;
        require_trusted_entry(
            &current,
            posture,
            effective_user,
            owner,
            mode,
            root_sticky,
            last,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn require_trusted_entry(
    path: &Path,
    posture: Posture,
    effective_user: u32,
    owner: u32,
    mode: u32,
    root_sticky: bool,
    last: bool,
) -> Result<(), RuntimeConfigError> {
    let mask = match posture {
        Posture::Production => 0o022,
        Posture::Development => 0o002,
    };
    let forbidden = if root_sticky { 0 } else { mode & mask };
    let unsafe_write = match forbidden {
        0 => None,
        0o022 => Some(("others", "go-w")),
        0o002 => Some(("others", "o-w")),
        _ => Some(("its group", "g-w")),
    };
    let entry = path.display();
    let shell_path = || format!("'{}'", entry.to_string().replace('\'', "'\\''"));
    if owner != 0 && owner != effective_user {
        let alternative = if last {
            ""
        } else {
            ", or move the file under a directory that root or the runtime user owns"
        };
        let shell_path = shell_path();
        let message = format!("`{entry}` is owned by another user");
        let command = format!("`chown {effective_user} -- {shell_path}`");
        let (message, command) = match unsafe_write {
            Some((who, permission)) => (
                format!("{message} and is writable by {who}"),
                format!("{command} then `chmod {permission} -- {shell_path}`"),
            ),
            None => (message, command),
        };
        return Err(RuntimeConfigError::file_level(
            CODE_UNSAFE_FILE,
            message,
            format!("Run {command} (you may need `sudo`){alternative}."),
        ));
    }
    if let Some((who, permission)) = unsafe_write {
        let shell_path = shell_path();
        let action = if permission == "g-w" && !last {
            format!("Run `chmod g-w -- {shell_path}`, or declare development with `--posture development` if this is a development machine.")
        } else {
            format!("Run `chmod {permission} -- {shell_path}`.")
        };
        return Err(RuntimeConfigError::file_level(
            CODE_UNSAFE_FILE,
            format!("`{entry}` is writable by {who}"),
            action,
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_trusted_ownership(_path: &Path, _posture: Posture) -> Result<(), RuntimeConfigError> {
    Err(unsafe_file(
        "trusted ownership of the runtime configuration cannot be checked on this platform",
        "Run the runtime on a platform with Unix file ownership.",
    ))
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, RuntimeConfigError> {
    let scanned = fs::symlink_metadata(path).map_err(|_| unavailable())?;
    if scanned.file_type().is_symlink() || !scanned.is_file() {
        return Err(not_regular());
    }
    if scanned.len() > maximum {
        return Err(out_of_bounds(maximum));
    }
    let file = open_no_follow(path)?;
    let opened = file.metadata().map_err(|_| unavailable())?;
    let current = fs::symlink_metadata(path).map_err(|_| unavailable())?;
    if current.file_type().is_symlink() || !opened.is_file() {
        return Err(not_regular());
    }
    if !same_file(&scanned, &opened) || !same_file(&opened, &current) {
        return Err(changed());
    }
    let capacity = usize::try_from(opened.len()).map_err(|_| out_of_bounds(maximum))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve(capacity)
        .map_err(|_| out_of_bounds(maximum))?;
    let mut reader = file.take(maximum + 1);
    reader.read_to_end(&mut bytes).map_err(|_| unavailable())?;
    let after = reader.get_ref().metadata().map_err(|_| unavailable())?;
    if bytes.len() as u64 > maximum {
        return Err(out_of_bounds(maximum));
    }
    if !same_file(&opened, &after) || bytes.len() as u64 != after.len() {
        return Err(changed());
    }
    Ok(bytes)
}

fn open_no_follow(path: &Path) -> Result<fs::File, RuntimeConfigError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC).bits() as i32,
        );
    }
    options.open(path).map_err(|_| {
        fs::symlink_metadata(path).map_or_else(
            |_| unavailable(),
            |metadata| {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    not_regular()
                } else {
                    unavailable()
                }
            },
        )
    })
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.permissions().mode() == right.permissions().mode()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[cfg(not(unix))]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.len() == right.len()
        && left.permissions().readonly() == right.permissions().readonly()
        && left.modified().ok() == right.modified().ok()
        && left.created().ok() == right.created().ok()
}

#[cfg(test)]
#[path = "loader_tests.rs"]
mod tests;

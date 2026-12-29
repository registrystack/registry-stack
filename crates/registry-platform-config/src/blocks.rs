//! The runtime configuration blocks every Registry Stack runtime shares.
//!
//! A product's runtime configuration embeds these types under the same keys,
//! so an operator reads `secretProviders`, `database`, `listener.bind`,
//! `package`, `audit.hashKeyRef` and `authentication.oidc` the same way in
//! every product, and one implementation checks them. Product-specific
//! siblings stay in the product's own configuration types: the audit key and
//! the OIDC issuer and clients are embedded with `#[serde(flatten)]` beside
//! them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use registry_platform_yaml::{BoundedU32, ExternalId, Invalid, LocalId, Url};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    DestinationTransport, DevelopmentClass, DevelopmentOnlyRefused, DevelopmentSetting,
    DevelopmentWitness, ExplicitClass, ExplicitProductionSetting, Gated, PrivateRanges,
    ProtectedSecret, SecretError, SecretProvider, SecretReference, SecretResolver, Stated,
    MAX_SECRET_BYTES,
};

/// The schema pattern of a field that must name an enabled secret provider.
pub const SECRET_PROVIDER_PATTERN: &str = "^secret:(?:env|file)/";

/// The schema pattern of an exact secret reference.
pub const SECRET_REFERENCE_PATTERN: &str = registry_platform_yaml::SECRET_REFERENCE_PATTERN;

/// Why a shared block was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigBlockErrorKind {
    /// A path that must be absolute is not.
    RelativePath,
    /// `secretProviders` enables no provider.
    NoSecretProvider,
    /// A `*Ref` field is not an exact secret reference.
    InvalidSecretReference,
    /// A `*Ref` field names a provider `secretProviders` does not enable.
    SecretProviderDisabled,
    /// A required value is empty.
    Empty,
    /// `package.expectedDigest` is not a `sha256:` label.
    InvalidDigest,
    /// A JWKS URI or an OIDC issuer is not an absolute `https` URL.
    InvalidUri,
    /// An OIDC audience is empty, too long, or holds a control character.
    InvalidAudience,
    /// `assertionIssuers` exceeds a bound, names an empty value, or repeats
    /// an issuer for one client.
    InvalidAssertionIssuers,
}

/// A shared block refusal naming its field and never a configured value.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigBlockError {
    kind: ConfigBlockErrorKind,
    field: String,
    message: String,
}

impl ConfigBlockError {
    fn new(kind: ConfigBlockErrorKind, field: &str, message: String) -> Self {
        Self {
            kind,
            field: field.to_owned(),
            message,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> ConfigBlockErrorKind {
        self.kind
    }

    /// The dotted field the refusal concerns.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }
}

fn require_absolute(field: &str, path: &Path) -> Result<(), ConfigBlockError> {
    let normal = path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        });
    if normal {
        Ok(())
    } else {
        Err(ConfigBlockError::new(
            ConfigBlockErrorKind::RelativePath,
            field,
            format!("{field} must be an absolute path without . or .. components"),
        ))
    }
}

/// The secret providers a runtime enables. A reference is resolved only by a
/// provider declared here: `secret:file/name` under `file.root`, and
/// `secret:env/NAME` only when `environment: {}` is present.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(extend("anyOf" = [
        {"required": ["file"], "properties": {"file": {"$ref": "#/$defs/FileSecretProviderConfig"}}},
        {"required": ["environment"], "properties": {"environment": {"$ref": "#/$defs/EnvironmentSecretProviderConfig"}}}
    ]))
)]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretProvidersConfig {
    /// Enables `secret:file/name` references, read from files under `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "FileSecretProviderConfig"))]
    pub file: Option<FileSecretProviderConfig>,
    /// Enables `secret:env/NAME` references, read from the process
    /// environment. Declared as an empty mapping: `environment: {}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "EnvironmentSecretProviderConfig"))]
    pub environment: Option<EnvironmentSecretProviderConfig>,
}

/// The file secret provider.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileSecretProviderConfig {
    /// Absolute directory holding one file per secret. A name may be a
    /// relative link that stays below this directory, through at most 8 links.
    /// The file it reaches must be a regular file with one hard link, owned by
    /// the runtime user with mode 0400 or 0600, or owned by root with no
    /// access beyond group read (0440 or 0640) when the runtime is not root.
    /// A process that declared development loads a file with looser read or
    /// mode bits and logs a warning. A public document, such as a static JWKS
    /// or a CA bundle, may also be readable by group and others.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^/")))]
    pub root: PathBuf,
    /// `compose-native` also accepts a root-owned regular file with one hard
    /// link and mode exactly 0444, the shape of a Docker Compose secret mount.
    /// Every user in the container can read such a file. Startup and `check`
    /// report this explicit production setting. Without it, only the file
    /// shapes `root` describes are accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Stated<SecretMountPolicy>"))]
    mount_policy: Option<Stated<SecretMountPolicy>>,
}

impl FileSecretProviderConfig {
    /// The standard file provider, with the strict production permission policy.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            mount_policy: None,
        }
    }
}

static COMPOSE_NATIVE_SECRET_MOUNT: ExplicitProductionSetting = ExplicitProductionSetting {
    code: "platform.posture.compose-native-secret-mount",
    key: "mountPolicy",
    summary: "The file secret provider accepts root-owned, mode 0444 Compose mounts",
};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum SecretMountPolicy {
    ComposeNative,
}

impl ExplicitClass for SecretMountPolicy {
    const SETTINGS: &'static [&'static ExplicitProductionSetting] = &[&COMPOSE_NATIVE_SECRET_MOUNT];

    fn explicit_setting(&self) -> Option<&'static ExplicitProductionSetting> {
        match self {
            Self::ComposeNative => Some(&COMPOSE_NATIVE_SECRET_MOUNT),
        }
    }
}

/// The environment secret provider. It takes no settings.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSecretProviderConfig {}

impl SecretProvidersConfig {
    /// At least one provider is enabled, and the file root is absolute.
    pub fn check(&self) -> Result<(), ConfigBlockError> {
        if self.file.is_none() && self.environment.is_none() {
            return Err(ConfigBlockError::new(
                ConfigBlockErrorKind::NoSecretProvider,
                "secretProviders",
                "secretProviders must enable file, environment, or both".to_owned(),
            ));
        }
        if let Some(file) = &self.file {
            require_absolute("secretProviders.file.root", &file.root)?;
        }
        Ok(())
    }

    /// `raw`, configured at `field`, is an exact secret reference whose
    /// provider this block enables.
    pub fn check_reference(&self, field: &str, raw: &str) -> Result<(), ConfigBlockError> {
        let reference = SecretReference::parse(raw).map_err(|_| {
            ConfigBlockError::new(
                ConfigBlockErrorKind::InvalidSecretReference,
                field,
                format!("{field} must be an exact secret:env/NAME or secret:file/name reference"),
            )
        })?;
        let (enabled, provider) = match reference.provider() {
            SecretProvider::File => (self.file.is_some(), "secretProviders.file"),
            SecretProvider::Environment => {
                (self.environment.is_some(), "secretProviders.environment")
            }
        };
        if enabled {
            Ok(())
        } else {
            Err(ConfigBlockError::new(
                ConfigBlockErrorKind::SecretProviderDisabled,
                field,
                format!("{field} uses a provider that is not enabled; declare {provider}"),
            ))
        }
    }

    /// The providers this block enables.
    #[must_use]
    pub fn providers(&self) -> Vec<SecretProvider> {
        let mut providers = Vec::new();
        if self.file.is_some() {
            providers.push(SecretProvider::File);
        }
        if self.environment.is_some() {
            providers.push(SecretProvider::Environment);
        }
        providers
    }

    /// Whether the file provider states `mountPolicy: compose-native`. A
    /// product whose contract keeps the strict file rule refuses the block
    /// when this is true.
    #[must_use]
    pub fn compose_native_mounts(&self) -> bool {
        self.file.as_ref().is_some_and(|file| {
            file.mount_policy
                .as_ref()
                .is_some_and(|policy| *policy.get() == SecretMountPolicy::ComposeNative)
        })
    }

    /// A resolver for exactly the providers this block enables. When the
    /// process holds a [`DevelopmentWitness`], the file provider relaxes the
    /// read and mode-bit checks to a warning.
    pub fn resolver(
        &self,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<SecretResolver, SecretError> {
        SecretResolver::new(
            self.providers(),
            self.file
                .as_ref()
                .map_or_else(|| Path::new(""), |file| file.root.as_path()),
        )
        .map(|resolver| {
            let resolver = resolver.in_development(witness);
            if self.compose_native_mounts() {
                resolver.with_compose_native_mounts()
            } else {
                resolver
            }
        })
    }
}

/// The secret providers without the Compose mount policy, so the strict file
/// rule always applies. An operator-local file read outside any runtime, such
/// as a saved CLI connection or a task connection, uses it because nothing
/// reports an explicit production setting for that file. A runtime whose keys
/// keep the strict rule publishes it as the shape of its `secretProviders`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(extend("anyOf" = [
        {"required": ["file"], "properties": {"file": {"$ref": "#/$defs/StrictFileSecretProviderConfig"}}},
        {"required": ["environment"], "properties": {"environment": {"$ref": "#/$defs/EnvironmentSecretProviderConfig"}}}
    ]))
)]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StrictSecretProvidersConfig {
    /// Enables `secret:file/name` references, read from files under `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "StrictFileSecretProviderConfig"))]
    pub file: Option<StrictFileSecretProviderConfig>,
    /// Enables `secret:env/NAME` references, read from the process
    /// environment. Declared as an empty mapping: `environment: {}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "EnvironmentSecretProviderConfig"))]
    pub environment: Option<EnvironmentSecretProviderConfig>,
}

/// The file secret provider without the Compose mount policy.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StrictFileSecretProviderConfig {
    /// Absolute directory holding one file per secret. A name may be a
    /// relative link that stays below this directory, through at most 8 links.
    /// The file it reaches must be a regular file with one hard link, owned by
    /// the user running the process with mode 0400 or 0600, or owned by root
    /// with no access beyond group read (0440 or 0640) when that user is not
    /// root. A process that declared development loads a file with looser read
    /// or mode bits and logs a warning. A public document, such as a static
    /// JWKS or a CA bundle, may also be readable by group and others.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^/")))]
    pub root: PathBuf,
}

impl StrictSecretProvidersConfig {
    /// The same providers as a runtime block with no `mountPolicy`, which is
    /// how every check and the resolver read them.
    #[must_use]
    pub fn as_runtime_block(&self) -> SecretProvidersConfig {
        SecretProvidersConfig {
            file: self
                .file
                .as_ref()
                .map(|file| FileSecretProviderConfig::new(file.root.clone())),
            environment: self.environment.clone(),
        }
    }

    /// See [`SecretProvidersConfig::check`].
    pub fn check(&self) -> Result<(), ConfigBlockError> {
        self.as_runtime_block().check()
    }

    /// See [`SecretProvidersConfig::check_reference`].
    pub fn check_reference(&self, field: &str, raw: &str) -> Result<(), ConfigBlockError> {
        self.as_runtime_block().check_reference(field, raw)
    }

    /// A resolver with the strict file rule. See [`SecretProvidersConfig::resolver`].
    pub fn resolver(
        &self,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<SecretResolver, SecretError> {
        self.as_runtime_block().resolver(witness)
    }
}

/// Explain one refused secret reference without disclosing what it protects.
///
/// The reference is operator-authored text read from a configuration file, so
/// it is never repeated: the member path and a fixed reason are named. The
/// resolved bytes and opened path never appear either. The reference parameter
/// stays so a caller keeps one call shape; it is not read.
///
/// For a refused file or public document the sentence ends with the error's
/// fix, because a runtime refusal carries no separate fix field. A caller that
/// reports [`SecretError::suggested_action`] beside the message uses
/// [`describe_secret_reason`] instead.
#[must_use]
pub fn describe_secret_failure(field: &str, _reference: &str, error: &SecretError) -> String {
    let reason = describe_secret_reason(field, error);
    match error {
        SecretError::UnsafeFile(_)
        | SecretError::UnsafePublicDocument(_)
        | SecretError::PrivateKeyInPublicDocument => {
            format!("{reason}. {}", error.suggested_action())
        }
        SecretError::InvalidReference
        | SecretError::ProviderDisabled
        | SecretError::InvalidProviderConfiguration
        | SecretError::Unavailable
        | SecretError::Read
        | SecretError::InvalidValue => reason,
    }
}

/// [`describe_secret_failure`] without the fix, for a diagnostic that reports
/// [`SecretError::suggested_action`] in its own field.
#[must_use]
pub fn describe_secret_reason(field: &str, error: &SecretError) -> String {
    let reason = match error {
        SecretError::InvalidReference => {
            "it is not an exact secret:env/NAME or secret:file/name reference".to_owned()
        }
        SecretError::ProviderDisabled => "its provider is not enabled for this runtime".to_owned(),
        SecretError::InvalidProviderConfiguration => {
            "the secret provider configuration is invalid".to_owned()
        }
        SecretError::Unavailable => {
            "no readable secret of that name exists under the configured provider".to_owned()
        }
        SecretError::UnsafeFile(check) => format!("{} ({})", check.message(), check.code()),
        SecretError::UnsafePublicDocument(check) => {
            format!("{} ({})", check.public_message(), check.code())
        }
        SecretError::PrivateKeyInPublicDocument => {
            "the public document holds a PEM private key block".to_owned()
        }
        SecretError::Read => "the secret could not be read".to_owned(),
        SecretError::InvalidValue => format!(
            "the secret value must be non-empty text of at most {MAX_SECRET_BYTES} bytes \
             without NUL bytes"
        ),
    };
    format!("the secret reference configured at {field} could not be resolved: {reason}")
}

/// Smallest PostgreSQL runtime pool size accepted by
/// `database.pool.maximumConnections`. Stateful runtimes can hold an outer
/// transaction or advisory lock while taking a second connection for recovery,
/// payment saves, or commit read-back, so with a single-connection pool the
/// second checkout waits out its 5-second timeout and answers unavailable.
pub const MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS: u32 = 2;

/// Default maximum PostgreSQL connections a runtime pool opens when
/// `database.pool.maximumConnections` is omitted.
pub const DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS: u32 = 10;

/// Largest PostgreSQL runtime pool size accepted by
/// `database.pool.maximumConnections`.
pub const MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS: u32 = 128;

/// Optional connection-pool bounds under `database.pool`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabasePoolConfig {
    /// Maximum number of PostgreSQL connections the runtime pool keeps open.
    #[serde(
        default = "default_database_pool_maximum_connections",
        deserialize_with = "database_pool_maximum_connections"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU32<MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS, MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS>"
        )
    )]
    pub maximum_connections: u32,
}

impl Default for DatabasePoolConfig {
    fn default() -> Self {
        Self {
            maximum_connections: DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS,
        }
    }
}

impl DatabasePoolConfig {
    /// Effective pool size, defaulting to
    /// [`DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS`] when `database.pool` is
    /// omitted.
    #[must_use]
    pub fn effective_maximum_connections(pool: Option<&Self>) -> usize {
        pool.map_or(
            DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS as usize,
            |config| config.maximum_connections as usize,
        )
    }
}

/// The PostgreSQL connection a stateful runtime uses. Both URLs are secret
/// references and may name the same secret.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Secret reference to the least-privileged runtime connection URL.
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub runtime_url_ref: String,
    /// Secret reference to the migration connection URL.
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub migration_url_ref: String,
    /// Secret reference to a PEM root certificate the connection trusts.
    /// Absent, the connection trusts the platform's root certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub ca_bundle_ref: Option<String>,
    /// How the connection is protected. Absent means `verified-tls`. A
    /// plaintext transport must match the database hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Gated<DatabaseTransport>"))]
    pub transport: Option<Gated<DatabaseTransport>>,
}

/// The PostgreSQL connection a stateful runtime uses, with optional runtime
/// connection-pool bounds under `pool`. Both URLs are secret references and
/// may name the same secret.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PooledDatabaseConfig {
    /// Secret reference to the least-privileged runtime connection URL.
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub runtime_url_ref: String,
    /// Secret reference to the migration connection URL.
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub migration_url_ref: String,
    /// Secret reference to a PEM root certificate the connection trusts.
    /// Absent, the connection trusts the platform's root certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub ca_bundle_ref: Option<String>,
    /// How the connection is protected. Absent means `verified-tls`. A
    /// plaintext transport must match the database hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Gated<DatabaseTransport>"))]
    pub transport: Option<Gated<DatabaseTransport>>,
    /// Optional runtime connection-pool bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "DatabasePoolConfig"))]
    pub pool: Option<DatabasePoolConfig>,
}

/// One secret reference of a database block, and how a tool reads it: the CA
/// bundle is a public document, and each URL is a secret. A provisioning tool
/// names the member it reads, so the read follows the member and a renamed key
/// cannot fall back to the wrong rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseMember {
    RuntimeUrl,
    MigrationUrl,
    CaBundle,
}

impl DatabaseMember {
    /// The member's key in the database block.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::RuntimeUrl => "runtimeUrlRef",
            Self::MigrationUrl => "migrationUrlRef",
            Self::CaBundle => "caBundleRef",
        }
    }

    /// Read the member's reference with the rule the member takes. A CA
    /// bundle is a public document; its certificates are read by
    /// `registry_platform_postgres::pem_roots` where it is used, so the bytes
    /// are returned as they are.
    pub fn read(
        self,
        resolver: &SecretResolver,
        reference: &str,
    ) -> Result<ProtectedSecret, SecretError> {
        match self {
            Self::CaBundle => resolver.resolve_public_document(reference),
            Self::RuntimeUrl | Self::MigrationUrl => resolver.resolve(reference),
        }
    }

    /// [`Self::read`] for a parsed reference.
    pub fn read_reference(
        self,
        resolver: &SecretResolver,
        reference: &SecretReference,
    ) -> Result<ProtectedSecret, SecretError> {
        match self {
            Self::CaBundle => resolver.resolve_public_document_reference(reference),
            Self::RuntimeUrl | Self::MigrationUrl => resolver.resolve_reference(reference),
        }
    }
}

impl fmt::Display for DatabaseMember {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.key())
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabaseConfig")
            .field("runtime_url_ref", &"<redacted>")
            .field("migration_url_ref", &"<redacted>")
            .field(
                "ca_bundle_ref",
                &self.ca_bundle_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("transport", &self.transport)
            .finish()
    }
}

impl DatabaseConfig {
    /// Every secret reference this block configures, with its field.
    #[must_use]
    pub fn references(&self) -> Vec<(&'static str, &str)> {
        let mut references = vec![
            ("database.runtimeUrlRef", self.runtime_url_ref.as_str()),
            ("database.migrationUrlRef", self.migration_url_ref.as_str()),
        ];
        if let Some(reference) = &self.ca_bundle_ref {
            references.push(("database.caBundleRef", reference.as_str()));
        }
        references
    }
}

impl fmt::Debug for PooledDatabaseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PooledDatabaseConfig")
            .field("runtime_url_ref", &"<redacted>")
            .field("migration_url_ref", &"<redacted>")
            .field(
                "ca_bundle_ref",
                &self.ca_bundle_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("transport", &self.transport)
            .field("pool", &self.pool)
            .finish()
    }
}

impl PooledDatabaseConfig {
    /// Every secret reference this block configures, with its field.
    #[must_use]
    pub fn references(&self) -> Vec<(&'static str, &str)> {
        let mut references = vec![
            ("database.runtimeUrlRef", self.runtime_url_ref.as_str()),
            ("database.migrationUrlRef", self.migration_url_ref.as_str()),
        ];
        if let Some(reference) = &self.ca_bundle_ref {
            references.push(("database.caBundleRef", reference.as_str()));
        }
        references
    }

    /// The connection settings without the runtime pool block.
    #[must_use]
    pub fn as_database_config(&self) -> DatabaseConfig {
        DatabaseConfig {
            runtime_url_ref: self.runtime_url_ref.clone(),
            migration_url_ref: self.migration_url_ref.clone(),
            ca_bundle_ref: self.ca_bundle_ref.clone(),
            transport: self.transport.clone(),
        }
    }

    /// Effective runtime pool size, defaulting to
    /// [`DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS`] when `database.pool` is
    /// omitted.
    #[must_use]
    pub fn effective_maximum_connections(&self) -> usize {
        DatabasePoolConfig::effective_maximum_connections(self.pool.as_ref())
    }
}

/// How a PostgreSQL connection is protected.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatabaseTransport {
    /// TLS with verification. `caBundleRef` is optional.
    #[default]
    VerifiedTls,
    /// No TLS. Every host must be a Unix socket, a numeric loopback address
    /// or `localhost`.
    LoopbackPlaintext,
    /// No TLS, in development only. Every host must also be loopback, a
    /// socket, a private IPv4 address (RFC 1918), an IPv6 unique local
    /// address (`fc00::/7`), or a name that resolves only to such addresses.
    PrivateNetworkPlaintext,
}

static DATABASE_PRIVATE_PLAINTEXT: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.database-private-plaintext",
    key: "transport",
    summary: "The database connection is not encrypted and reaches a private network",
    production: "Write database.transport: verified-tls, and give the database a certificate the runtime trusts.",
};

impl DevelopmentClass for DatabaseTransport {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&DATABASE_PRIVATE_PLAINTEXT];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::VerifiedTls | Self::LoopbackPlaintext => None,
            Self::PrivateNetworkPlaintext => Some(&DATABASE_PRIVATE_PLAINTEXT),
        }
    }
}

/// A host a PostgreSQL URL names, once the secret is resolved and the URL
/// parsed by the product's driver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DatabaseHost {
    /// A host name or address, with no brackets required around an IPv6
    /// literal.
    Tcp(String),
    /// A Unix socket directory.
    Unix,
}

/// TLS policy for PostgreSQL connection-string diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseSslModePolicy {
    /// Only settings compatible with plaintext are accepted.
    Plaintext,
    /// The caller accepts the driver modes without interpreting verify-full.
    DriverModes,
    /// A verified TLS connector accepts verify-full in URL form.
    VerifiedUrl,
    /// A verified TLS connector received a keyword connection string.
    VerifiedKeywords,
}

/// Value-free PostgreSQL connection string refusals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseUrlError {
    /// The connection string could not be parsed.
    Invalid,
    /// The spelling is unsupported by this connection-string form or policy.
    UnsupportedSslMode(DatabaseSslModePolicy),
    /// A verify-full URL has another sslmode parameter.
    DuplicateSslMode,
    /// The URL requests TLS and the selected transport uses plaintext.
    SslModeTransportMismatch,
}

impl DatabaseUrlError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "platform.database.invalid-url",
            Self::UnsupportedSslMode(_) => "platform.database.unsupported-sslmode",
            Self::DuplicateSslMode => "platform.database.duplicate-sslmode",
            Self::SslModeTransportMismatch => "platform.database.sslmode-transport-mismatch",
        }
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Invalid => "the PostgreSQL connection URL is invalid",
            Self::UnsupportedSslMode(DatabaseSslModePolicy::VerifiedUrl) => {
                "unsupported PostgreSQL sslmode; accepted values are disable, prefer, require, and verify-full"
            }
            Self::UnsupportedSslMode(DatabaseSslModePolicy::Plaintext) => {
                "unsupported PostgreSQL sslmode; accepted values for plaintext are disable and prefer"
            }
            Self::UnsupportedSslMode(_) => {
                "unsupported PostgreSQL sslmode; accepted values are disable, prefer, and require"
            }
            Self::DuplicateSslMode => "the PostgreSQL URL must specify sslmode only once",
            Self::SslModeTransportMismatch => "the PostgreSQL sslmode disagrees with the plaintext transport",
        }
    }

    #[must_use]
    pub const fn suggested_action(self) -> &'static str {
        match self {
            Self::Invalid => "Supply a valid PostgreSQL connection URL.",
            Self::UnsupportedSslMode(DatabaseSslModePolicy::VerifiedUrl) => {
                "Set sslmode to verify-full or require. Verified TLS checks the server certificate and hostname."
            }
            Self::UnsupportedSslMode(DatabaseSslModePolicy::VerifiedKeywords) => {
                "Write the connection as a postgresql:// URL to use verify-full."
            }
            Self::UnsupportedSslMode(_) => "Use a supported sslmode or omit it.",
            Self::DuplicateSslMode => "Keep only one sslmode query parameter.",
            Self::SslModeTransportMismatch => {
                "Set the transport to verified-tls, or remove sslmode from the connection URL to use the configured plaintext transport."
            }
        }
    }
}

/// Why a database transport was refused. No variant repeats a configured
/// value, except that `BracketedHost` names the IP address literal it
/// refuses: never a name, a port or a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseTransportError {
    /// The runtime or migration connection string was refused.
    Url(DatabaseUrlError, Option<DatabaseMember>),
    /// A host is not one the plaintext transport permits.
    HostMismatch(DatabaseTransport),
    /// The transport is development-only and the caller holds no witness.
    DevelopmentOnly(DevelopmentOnlyRefused),
    /// A keyword connection string writes every host the driver dials as an
    /// IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`.
    /// The driver would look the bracketed text up as a name and never
    /// connect. The first such address is named.
    BracketedHost(IpAddr),
}

impl DatabaseTransportError {
    /// Attach the configuration member to a URL refusal.
    #[must_use]
    pub fn at_url(self, member: DatabaseMember) -> Self {
        match self {
            Self::Url(error, _) => Self::Url(error, Some(member)),
            other => other,
        }
    }

    #[must_use]
    pub const fn url_member(self) -> Option<DatabaseMember> {
        match self {
            Self::Url(_, member) => member,
            _ => None,
        }
    }

    #[must_use]
    pub fn database_pointer(self) -> &'static str {
        match self.url_member() {
            Some(DatabaseMember::RuntimeUrl) => "/database/runtimeUrlRef",
            Some(DatabaseMember::MigrationUrl) => "/database/migrationUrlRef",
            Some(DatabaseMember::CaBundle) => "/database/caBundleRef",
            None => "/database/transport",
        }
    }

    #[must_use]
    pub fn database_field(self) -> &'static str {
        match self.url_member() {
            Some(DatabaseMember::RuntimeUrl) => "database.runtimeUrlRef",
            Some(DatabaseMember::MigrationUrl) => "database.migrationUrlRef",
            Some(DatabaseMember::CaBundle) => "database.caBundleRef",
            None => "database.transport",
        }
    }

    /// The stable code of the refusal (CFG-DIAG-3).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Url(error, _) => error.code(),
            Self::HostMismatch(_) => "platform.database.transport-host-mismatch",
            Self::DevelopmentOnly(refused) => refused.setting.code,
            Self::BracketedHost(_) => "platform.database.bracketed-host",
        }
    }

    /// What to write instead.
    #[must_use]
    pub const fn suggested_action(&self) -> &'static str {
        match self {
            Self::Url(error, _) => error.suggested_action(),
            Self::HostMismatch(DatabaseTransport::PrivateNetworkPlaintext) => {
                "Name a Unix socket, a loopback address, a private-network address or a name that resolves only to such addresses, or write database.transport: verified-tls."
            }
            Self::HostMismatch(_) => {
                "Name a Unix socket, a loopback address, or localhost where it resolves only to loopback addresses, or write database.transport: verified-tls."
            }
            Self::DevelopmentOnly(refused) => refused.setting.production,
            Self::BracketedHost(_) => {
                "Write the IP address host without brackets in a keyword connection string, such as host=::1; brackets belong only in a URL authority."
            }
        }
    }

    /// The value-free description shared by runtime and CLI diagnostics.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::Url(error, _) => error.message(),
            Self::HostMismatch(_) => {
                "a database host is not one the configured plaintext transport permits"
            }
            Self::DevelopmentOnly(_) => {
                "the database transport is accepted only when the process declares development"
            }
            Self::BracketedHost(_) => {
                "the database host is an IP address written in brackets in a keyword connection string"
            }
        }
    }
}

impl From<DatabaseUrlError> for DatabaseTransportError {
    fn from(error: DatabaseUrlError) -> Self {
        Self::Url(error, None)
    }
}

impl fmt::Display for DatabaseTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::BracketedHost(address) = self {
            return write!(
                formatter,
                "the database host [{address}] is written in brackets in a keyword connection string"
            );
        }
        formatter.write_str(self.message())
    }
}

impl std::error::Error for DatabaseTransportError {}

impl DatabaseConfig {
    /// The named transport, defaulting to verified TLS, before checking hosts.
    pub fn declared_transport(
        &self,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<DatabaseTransport, DatabaseTransportError> {
        match &self.transport {
            None => Ok(DatabaseTransport::VerifiedTls),
            Some(gated) => gated
                .get(witness)
                .copied()
                .map_err(DatabaseTransportError::DevelopmentOnly),
        }
    }

    /// The transport the connection uses, once `hosts` are known, and under a
    /// plaintext transport the numeric addresses each host was checked as. A
    /// plaintext transport is returned only when every host is one it
    /// permits. A development-only transport is readable with `witness`
    /// alone. A name, `localhost` included, is resolved here, once, and a name
    /// that does not resolve is refused. The pool dials the checked addresses,
    /// never the name, so a second answer for the name cannot reach an
    /// address that was not checked.
    pub fn permitted_transport(
        &self,
        hosts: &[DatabaseHost],
        witness: Option<&DevelopmentWitness>,
    ) -> Result<PermittedTransport, DatabaseTransportError> {
        permitted_transport_with(self, hosts, witness, &resolve_database_host)
    }

    /// [`DatabaseConfig::permitted_transport`] with the host names looked up
    /// by `resolve`, which a runtime sets to [`resolve_database_host`].
    pub fn permitted_transport_with_resolver(
        &self,
        hosts: &[DatabaseHost],
        witness: Option<&DevelopmentWitness>,
        resolve: &HostResolver,
    ) -> Result<PermittedTransport, DatabaseTransportError> {
        permitted_transport_with(self, hosts, witness, resolve)
    }
}

/// A database transport and what its host check accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermittedTransport {
    /// The transport the connection uses.
    pub transport: DatabaseTransport,
    /// Under a plaintext transport, one entry for each host given to the
    /// check, in the same order. `None` under `verified-tls`: certificate
    /// verification needs the name, and nothing is resolved.
    pub checked: Option<Vec<CheckedHost>>,
}

/// One host as a plaintext transport's check accepted it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckedHost {
    /// A Unix socket directory, which no lookup reaches.
    Unix,
    /// The numeric addresses the host was checked as: the literal itself, or
    /// every answer the name resolved to, in the resolver's order.
    Tcp(Vec<IpAddr>),
}

/// Looks a database host name up: every address it resolves to, in order.
pub type HostResolver = dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>;

/// The system resolver, as the PostgreSQL driver itself would ask it. Every
/// runtime passes this; tests pass a fixed answer instead.
pub fn resolve_database_host(name: &str) -> std::io::Result<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;
    (name, 0)
        .to_socket_addrs()
        .map(|addresses| addresses.map(|address| address.ip()).collect())
}

pub(crate) fn permitted_transport_with(
    config: &DatabaseConfig,
    hosts: &[DatabaseHost],
    witness: Option<&DevelopmentWitness>,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Result<PermittedTransport, DatabaseTransportError> {
    let transport = config.declared_transport(witness)?;
    check_database_hosts(transport, hosts, resolve)
}

/// Check `hosts` against a `transport` already read from its gate, as
/// [`DatabaseConfig::permitted_transport`] does. For a caller that holds no
/// database block and permits one transport only.
pub fn check_database_hosts(
    transport: DatabaseTransport,
    hosts: &[DatabaseHost],
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Result<PermittedTransport, DatabaseTransportError> {
    if transport == DatabaseTransport::VerifiedTls {
        return Ok(PermittedTransport {
            transport,
            checked: None,
        });
    }
    let mismatch = DatabaseTransportError::HostMismatch(transport);
    let checked = hosts
        .iter()
        .map(|host| match host {
            DatabaseHost::Unix => Ok(CheckedHost::Unix),
            DatabaseHost::Tcp(name) => plaintext_host_addresses(transport, name, resolve)
                .map(CheckedHost::Tcp)
                .ok_or_else(|| {
                    if transport == DatabaseTransport::LoopbackPlaintext {
                        if let Some(address) = name
                            .strip_prefix('[')
                            .and_then(|name| name.strip_suffix(']'))
                            .and_then(|name| name.parse().ok())
                        {
                            return DatabaseTransportError::BracketedHost(address);
                        }
                    }
                    mismatch
                }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PermittedTransport {
        transport,
        checked: Some(checked),
    })
}

/// The numeric addresses a plaintext `transport` permits a TCP host `name`
/// to reach, looked up once with `resolve`, or `None` when the transport
/// refuses the host. `verified-tls` checks no address and answers `None`.
///
/// Under `loopback-plaintext` that is a loopback literal, or the name
/// `localhost` resolving, and resolving only, to loopback addresses. Under
/// `private-network-plaintext` it is also a private IPv4 address, an IPv6
/// unique local address, or a name that resolves, and resolves only, to such
/// addresses. A caller dials the returned addresses, never the name.
pub fn plaintext_host_addresses(
    transport: DatabaseTransport,
    name: &str,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Option<Vec<IpAddr>> {
    match transport {
        DatabaseTransport::VerifiedTls => None,
        DatabaseTransport::LoopbackPlaintext => loopback_database_addresses(name, resolve),
        DatabaseTransport::PrivateNetworkPlaintext => private_network_addresses(name, resolve),
    }
}

/// The addresses of a loopback address literal, or of the name `localhost`
/// when it resolves, and resolves only, to loopback addresses. `localhost` is
/// looked up rather than trusted by its spelling.
fn loopback_database_addresses(
    name: &str,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Option<Vec<IpAddr>> {
    match registry_platform_loopback::loopback_host(name)? {
        registry_platform_loopback::LoopbackHost::Literal(address) => Some(vec![address]),
        host @ registry_platform_loopback::LoopbackHost::LocalhostName => resolve(name)
            .ok()
            .filter(|addresses| host.pinned_by(addresses)),
    }
}

/// The addresses of a loopback host, a private IPv4 address, an IPv6 unique
/// local address, or a name that resolves, and resolves only, to such
/// addresses. A name is looked up once, and its answer is judged first as
/// `localhost` resolving only to loopback addresses, then as private.
fn private_network_addresses(
    name: &str,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Option<Vec<IpAddr>> {
    let localhost = match registry_platform_loopback::loopback_host(name) {
        Some(registry_platform_loopback::LoopbackHost::Literal(address)) => {
            return Some(vec![address]);
        }
        Some(host @ registry_platform_loopback::LoopbackHost::LocalhostName) => Some(host),
        None => None,
    };
    let literal = name
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(name);
    if let Ok(address) = literal.parse::<IpAddr>() {
        return private_address(address).then(|| vec![address]);
    }
    let addresses = resolve(name).ok()?;
    let loopback = localhost.is_some_and(|host| host.pinned_by(&addresses));
    let private = !addresses.is_empty() && addresses.iter().copied().all(private_address);
    (loopback || private).then_some(addresses)
}

fn private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_loopback() || address.is_private(),
        IpAddr::V6(address) => address.is_loopback() || is_unique_local(address),
    }
}

static ISSUER_LOOPBACK_PLAINTEXT: ExplicitProductionSetting = ExplicitProductionSetting {
    code: "platform.posture.issuer-loopback-plaintext",
    key: "issuer",
    summary: "An issuer endpoint uses plain HTTP on loopback",
};

#[derive(Deserialize)]
#[serde(transparent)]
struct IssuerEndpoint(Url);

impl ExplicitClass for IssuerEndpoint {
    const SETTINGS: &'static [&'static ExplicitProductionSetting] = &[&ISSUER_LOOPBACK_PLAINTEXT];

    fn explicit_setting(&self) -> Option<&'static ExplicitProductionSetting> {
        let url = self.0.to_url();
        (url.scheme() == "http"
            && url
                .host_str()
                .and_then(registry_platform_loopback::loopback_host)
                .is_some())
        .then_some(&ISSUER_LOOPBACK_PLAINTEXT)
    }
}

/// Read an issuer or key endpoint while recording an authored loopback HTTP URL.
pub fn deserialize_issuer_endpoint<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Url, D::Error> {
    Stated::<IssuerEndpoint>::deserialize(deserializer).map(|endpoint| endpoint.into_inner().0)
}

static MCP_HTTP_PUBLISHED_ISSUER: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.mcp-http-published-issuer",
    key: "issuer",
    summary: "The published resource server issuer is plain http",
    production: "Use an https issuer.",
};

#[derive(Deserialize)]
#[serde(transparent)]
struct PublishedIssuer(Url);

impl DevelopmentClass for PublishedIssuer {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&MCP_HTTP_PUBLISHED_ISSUER];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        (self.0.to_url().scheme() == "http").then_some(&MCP_HTTP_PUBLISHED_ISSUER)
    }
}

/// The development-only posture setting for a plain HTTP published issuer.
#[must_use]
pub const fn published_http_issuer_setting() -> &'static DevelopmentSetting {
    &MCP_HTTP_PUBLISHED_ISSUER
}

/// Read an issuer URL published in protected-resource metadata, recording any
/// plain HTTP URL (including loopback) as development-only.
pub fn deserialize_published_issuer<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Url, D::Error> {
    Gated::<PublishedIssuer>::deserialize(deserializer).map(|issuer| issuer.into_inner().0)
}

/// A product's `authentication.callContext` block for verifying Session's
/// signed call context independently of the access token issuer.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallContextVerifierConfig {
    /// Session's public origin exactly as signed in `aud`. Use the canonical
    /// HTTP or HTTPS origin with no path, trailing slash or default port.
    #[serde(deserialize_with = "call_context_origin")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "pattern" = "^https?://[^A-Z/?#]+$",
            "not" = serde_json::json!({"pattern": "^https://.*:443$|^http://.*:80$"})
        ))
    )]
    pub trust_domain: Url,
    /// The mounted public key set for Session's call context signatures.
    jwks_source: CallContextJwksSource,
}

impl CallContextVerifierConfig {
    /// The public JWKS document to resolve before constructing the verifier.
    #[must_use]
    pub fn document_ref(&self) -> &SecretReference {
        &self.jwks_source.document_ref
    }
}

impl fmt::Debug for CallContextVerifierConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CallContextVerifierConfig(<configured>)")
    }
}

fn call_context_origin<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    let origin = Url::deserialize(deserializer)?;
    if origin.as_str() != origin.to_url().origin().ascii_serialization() {
        return Err(Invalid::expected(
            "Session's canonical public origin",
            "Use the lower-case scheme and host, with no default port, path, query or fragment.",
        )
        .into_error());
    }
    Ok(origin)
}

// Keep the static JwksSource spelling without admitting issuer discovery,
// remote keys, test issuers or a default when the source is omitted.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(inline))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CallContextJwksSource {
    #[serde(rename = "type")]
    kind: CallContextJwksType,
    /// A `secret:file/` reference to the mounted public JWKS document.
    #[serde(deserialize_with = "call_context_document_ref")]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^secret:file/")))]
    document_ref: SecretReference,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(inline))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum CallContextJwksType {
    Static,
}

fn call_context_document_ref<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretReference, D::Error> {
    let reference = SecretReference::deserialize(deserializer)?;
    if reference.provider() != SecretProvider::File {
        return Err(Invalid::expected(
            "a mounted call context public key set",
            "Use a secret:file/ reference to the public JWKS document.",
        )
        .into_error());
    }
    Ok(reference)
}

/// Where a runtime obtains the OIDC issuer's signing keys.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum JwksSource {
    /// Read `jwks_uri` from the issuer's OpenID Connect discovery document.
    // A struct variant, so `deny_unknown_fields` refuses a `uri` or a
    // `documentRef` written beside `type: discovery`; serde ignores extra
    // members on a unit variant of an internally tagged enum.
    Discovery {},
    /// Fetch the key set from this absolute `https` URI, skipping discovery.
    /// A plain `http` URI is accepted on loopback for supervised local
    /// development, and beyond loopback only when the issuer block sets
    /// `allowInsecureHttp`.
    Uri {
        #[serde(deserialize_with = "deserialize_issuer_endpoint")]
        uri: Url,
    },
    /// Read the key set from a secret, for deployments without network access
    /// to the issuer.
    Static {
        #[serde(rename = "documentRef")]
        #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
        document_ref: String,
    },
    /// Read the key set from a secret, as `static` does, for a test issuer a
    /// development run supervises. Development only: production refuses it.
    TestIssuer {
        #[serde(rename = "documentRef")]
        #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
        document_ref: String,
    },
}

registry_platform_yaml::tagged_union!(JwksSource);

static TEST_ISSUER: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.test-issuer",
    key: "type",
    summary: "The issuer's signing keys come from a test issuer",
    production:
        "Write jwksSource: {type: discovery}, or a static or uri source for the real issuer.",
};

impl DevelopmentClass for JwksSource {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&TEST_ISSUER];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::Discovery {} | Self::Uri { .. } | Self::Static { .. } => None,
            Self::TestIssuer { .. } => Some(&TEST_ISSUER),
        }
    }
}

impl Serialize for JwksSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let (tag, member) = match self {
            Self::Discovery {} => ("discovery", None),
            Self::Uri { uri } => ("uri", Some(("uri", uri.as_str()))),
            Self::Static { document_ref } => {
                ("static", Some(("documentRef", document_ref.as_str())))
            }
            Self::TestIssuer { document_ref } => {
                ("test-issuer", Some(("documentRef", document_ref.as_str())))
            }
        };
        let mut map = serializer.serialize_map(Some(1 + usize::from(member.is_some())))?;
        map.serialize_entry("type", tag)?;
        if let Some((key, value)) = member {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl Default for JwksSource {
    fn default() -> Self {
        Self::Discovery {}
    }
}

impl JwksSource {
    /// A `uri` source names an absolute `https` URL without credentials. A
    /// loopback `http` URL is accepted only when `allow_loopback_http` is set,
    /// for supervised local development.
    pub fn check(&self, field: &str, allow_loopback_http: bool) -> Result<(), ConfigBlockError> {
        self.check_with_insecure_http(field, allow_loopback_http, false)
    }

    /// Check this key source while carrying the containing issuer's explicit
    /// plain-HTTP decision into a fixed endpoint.
    pub fn check_with_insecure_http(
        &self,
        field: &str,
        allow_loopback_http: bool,
        allow_insecure_http: bool,
    ) -> Result<(), ConfigBlockError> {
        match self {
            Self::Discovery {} => Ok(()),
            Self::Uri { uri } => {
                let field = format!("{field}.uri");
                if valid_jwks_uri(uri, allow_loopback_http, allow_insecure_http) {
                    Ok(())
                } else {
                    Err(ConfigBlockError::new(
                        ConfigBlockErrorKind::InvalidUri,
                        &field,
                        format!(
                            "{field} must be an absolute https URL without credentials; plain http beyond loopback needs allowInsecureHttp: true"
                        ),
                    ))
                }
            }
            Self::Static { document_ref } | Self::TestIssuer { document_ref } => {
                if document_ref.is_empty() {
                    let field = format!("{field}.documentRef");
                    Err(ConfigBlockError::new(
                        ConfigBlockErrorKind::Empty,
                        &field,
                        format!("{field} must be a secret reference"),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The URI a `uri` source fetches from.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        match self {
            Self::Uri { uri } => Some(uri),
            _ => None,
        }
    }

    /// The secret reference a `static` or `test-issuer` source reads.
    #[must_use]
    pub fn document_ref(&self) -> Option<&str> {
        match self {
            Self::Static { document_ref } | Self::TestIssuer { document_ref } => Some(document_ref),
            _ => None,
        }
    }
}

fn valid_jwks_uri(value: &Url, allow_loopback_http: bool, allow_insecure_http: bool) -> bool {
    let parsed = value.to_url();
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.host().is_none() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => {
            allow_insecure_http
                || (allow_loopback_http
                    && parsed
                        .host_str()
                        .and_then(registry_platform_loopback::loopback_host)
                        .is_some())
        }
        _ => false,
    }
}

/// The key for the keyed references an audit record carries in place of raw
/// identifiers, written `audit.hashKeyRef` beside the product's own audit
/// settings.
// A product's `audit` block holds this as a member renamed to the reader's
// shared-block marker `registry-platform-yaml/shared-block/...`, which the
// reader reads as this block's members inline, so every product spells the key
// the same way and one implementation checks it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct AuditKeyConfig {
    /// Secret reference to the audit hash key.
    pub hash_key_ref: SecretReference,
    /// Who provisioned the key. Absent means `operator-provisioned`.
    /// `development-generated` marks a key a development tool made.
    #[serde(
        default = "operator_provisioned",
        skip_serializing_if = "is_operator_provisioned"
    )]
    pub hash_key_custody: Gated<AuditKeyCustody>,
}

/// Who provisioned the audit hash key.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditKeyCustody {
    /// The operator provisioned the key.
    #[default]
    OperatorProvisioned,
    /// A development tool generated the key.
    DevelopmentGenerated,
}

static GENERATED_AUDIT_KEY: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.generated-audit-key",
    key: "hashKeyCustody",
    summary: "The audit hash key was generated by a development tool",
    production: "Provision an audit hash key, reference it in audit.hashKeyRef, and write audit.hashKeyCustody: operator-provisioned.",
};

impl DevelopmentClass for AuditKeyCustody {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&GENERATED_AUDIT_KEY];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::OperatorProvisioned => None,
            Self::DevelopmentGenerated => Some(&GENERATED_AUDIT_KEY),
        }
    }
}

fn operator_provisioned() -> Gated<AuditKeyCustody> {
    Gated::wrap(AuditKeyCustody::OperatorProvisioned)
}

fn is_operator_provisioned(custody: &Gated<AuditKeyCustody>) -> bool {
    custody.development_setting().is_none()
}

impl AuditKeyConfig {
    /// The key names a provider `secret_providers` enables.
    pub fn check(&self, secret_providers: &SecretProvidersConfig) -> Result<(), ConfigBlockError> {
        secret_providers.check_reference("audit.hashKeyRef", self.hash_key_ref.as_str())
    }
}

/// The longest `authentication.oidc.audience` accepted, in characters.
pub const MAX_OIDC_AUDIENCE_CHARACTERS: usize = 512;

/// The OIDC issuer a runtime accepts access tokens from: the exact `iss`
/// value, the `aud` value a token must carry, and where the issuer's signing
/// keys come from, written under `authentication.oidc` beside the product's
/// own token rules.
// A product's `authentication.oidc` block holds this as a member renamed to the
// reader's shared-block marker `registry-platform-yaml/shared-block/...`, which
// the reader reads as this block's members inline, beside the product's own
// token rules.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct OidcIssuerConfig {
    /// Exact issuer accepted in access-token `iss` claims, an absolute
    /// `https` URL, or a plain `http` URL when `allowInsecureHttp` is set.
    #[serde(deserialize_with = "deserialize_issuer_endpoint")]
    pub issuer: Url,
    /// The audience every accepted access token must carry in `aud`.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 512)))]
    pub audience: String,
    /// Where the issuer's signing keys come from. Absent reads the issuer's
    /// OpenID Connect discovery document.
    #[serde(default, deserialize_with = "deserialize_jwks_source")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-development-only" = ["platform.posture.test-issuer"]))
    )]
    pub jwks_source: JwksSource,
    /// Permit plain HTTP beyond loopback to the configured issuer and to a
    /// JWKS URI declared in configuration. Loopback needs no setting. The
    /// value `true` is a development-only setting: the loader records it, and
    /// production refuses it.
    #[serde(default, deserialize_with = "deserialize_insecure_http")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-development-only" = ["platform.posture.insecure-issuer-http"]))
    )]
    pub allow_insecure_http: bool,
}

/// The value of `allowInsecureHttp`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct InsecureHttp(pub bool);

static INSECURE_ISSUER_HTTP: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.insecure-issuer-http",
    key: "allowInsecureHttp",
    summary: "Plain http is permitted to an issuer beyond loopback",
    production: "Delete allowInsecureHttp and use an https issuer.",
};

impl DevelopmentClass for InsecureHttp {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&INSECURE_ISSUER_HTTP];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        self.0.then_some(&INSECURE_ISSUER_HTTP)
    }
}

/// Read `allowInsecureHttp` through [`Gated`], so a loader that collects
/// development-only settings records `true` with its pointer.
pub fn deserialize_insecure_http<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    Gated::<InsecureHttp>::deserialize(deserializer)
        .map(|value| value.development_setting().is_some())
}

/// Read `jwksSource` through [`Gated`], so a loader that collects
/// development-only settings records a test issuer with its pointer.
pub fn deserialize_jwks_source<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<JwksSource, D::Error> {
    Gated::<JwksSource>::deserialize(deserializer).map(Gated::into_inner)
}

impl OidcIssuerConfig {
    /// The issuer is an absolute `https` URL without credentials, query, or
    /// fragment, a loopback `http` one, or a plain `http` one when
    /// `allow_insecure_http` is set, the audience is non-empty bounded text
    /// without control characters, and the key source passes
    /// [`JwksSource::check`]. Loopback needs no setting in any posture. A
    /// plain `http` issuer beyond loopback is accepted here when
    /// `allow_insecure_http` is set, and the posture decision refuses it in
    /// production. `field` is the dotted path of the block, such as
    /// `authentication.oidc`.
    pub fn check(&self, field: &str) -> Result<(), ConfigBlockError> {
        self.check_without_posture(field, true)
    }

    /// [`OidcIssuerConfig::check`] for a runtime that has not adopted the
    /// posture: a loopback `http` issuer or key URI is accepted only when
    /// `allow_loopback_http` is set.
    pub fn check_without_posture(
        &self,
        field: &str,
        allow_loopback_http: bool,
    ) -> Result<(), ConfigBlockError> {
        let issuer = self.issuer.to_url();
        let issuer_ok = valid_jwks_uri(&self.issuer, allow_loopback_http, self.allow_insecure_http)
            && issuer.query().is_none()
            && issuer.fragment().is_none();
        if !issuer_ok {
            let field = format!("{field}.issuer");
            return Err(ConfigBlockError::new(
                ConfigBlockErrorKind::InvalidUri,
                &field,
                format!(
                    "{field} must be an absolute https URL without credentials, query, or fragment; plain http beyond loopback needs allowInsecureHttp: true"
                ),
            ));
        }
        let audience_ok = !self.audience.is_empty()
            && self.audience.chars().count() <= MAX_OIDC_AUDIENCE_CHARACTERS
            && !self.audience.chars().any(char::is_control);
        if !audience_ok {
            let field = format!("{field}.audience");
            return Err(ConfigBlockError::new(
                ConfigBlockErrorKind::InvalidAudience,
                &field,
                format!(
                    "{field} must be non-empty text of at most {MAX_OIDC_AUDIENCE_CHARACTERS} \
                     characters without control characters"
                ),
            ));
        }
        self.jwks_source.check_with_insecure_http(
            &format!("{field}.jwksSource"),
            allow_loopback_http,
            self.allow_insecure_http,
        )
    }
}

/// The most clients `authentication.oidc.assertionIssuers` may list.
pub const MAX_ASSERTION_ISSUER_CLIENTS: usize = 64;
/// The longest client key in `assertionIssuers`, in bytes.
pub const MAX_ASSERTION_ISSUER_CLIENT_BYTES: usize = 128;
/// The most assertion issuers one client may list.
pub const MAX_ASSERTION_ISSUERS_PER_CLIENT: usize = 16;
/// The longest assertion issuer, in bytes.
pub const MAX_ASSERTION_ISSUER_BYTES: usize = 512;

/// The OAuth clients a runtime admits access tokens for, and the assertion
/// authorities each client may exchange a subject token from, written under
/// `authentication.oidc` beside the issuer.
// A product's `authentication.oidc` block embeds this with
// `#[serde(flatten)]`, so the bounds on the authored map hold in every
// product that exchanges tokens.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct OidcClientsConfig {
    /// The OAuth clients whose access tokens are admitted: `unrestricted` to
    /// admit a token from every client the issuer verifies, or a list of at
    /// least one distinct client. A runtime decides whether `unrestricted`
    /// is acceptable in production.
    // Held as the list the token verifier takes, where empty admits every
    // client.
    #[serde(
        deserialize_with = "allowed_clients",
        serialize_with = "serialize_allowed_clients"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "OidcAllowedClients"))]
    pub allowed_clients: Vec<String>,
    /// Assertion authorities each client may exchange a subject token from,
    /// keyed by client identifier. Omitted, a token carrying
    /// `registry_assertion_issuer` is refused. Written, it
    /// lists at least one client, each with at least one authority. Once a
    /// client is listed, a token it exchanged is accepted only for one of that
    /// client's declared authorities, and a client that is not listed may
    /// exchange from no authority.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "non_empty_assertion_issuers"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "assertion_issuers_schema"))]
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
}

const UNRESTRICTED: &str = "unrestricted";

fn allowed_clients_refused<E: serde::de::Error>() -> E {
    registry_platform_yaml::Invalid::expected(
        "unrestricted, or a list of at least one OAuth client",
        "List the OAuth clients whose access tokens are admitted, or write unrestricted to admit every client the issuer verifies.",
    )
    .into_error()
}

/// How `allowedClients` is written (CFG-EMPTY-2): the keyword `unrestricted`,
/// or a list of at least one client. An empty list is refused, because it
/// reads as both "none" and "any".
// Its schema name is the block's own: a runtime that reads the member through
// a type of its own keeps that definition under a different name, which the
// shared-block drift check compares by name.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub(crate) enum OidcAllowedClients {
    /// Admit a token from every client the issuer verifies.
    Unrestricted(UnrestrictedClients),
    /// Admit a token only from a listed client.
    Listed(ListedClients),
}

registry_platform_yaml::shape_union!(OidcAllowedClients { scalar => Unrestricted, list => Listed });

/// The keyword `unrestricted`.
pub(crate) struct UnrestrictedClients;

impl<'de> Deserialize<'de> for UnrestrictedClients {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if String::deserialize(deserializer)? == UNRESTRICTED {
            Ok(Self)
        } else {
            Err(allowed_clients_refused())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for UnrestrictedClients {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "UnrestrictedClients".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "const": UNRESTRICTED})
    }
}

/// At least one client, none repeated (CFG-ID-6).
pub(crate) struct ListedClients(pub(crate) Vec<String>);

impl<'de> Deserialize<'de> for ListedClients {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let clients = registry_platform_yaml::UniqueList::<String>::deserialize(deserializer)?;
        if clients.is_empty() {
            return Err(allowed_clients_refused());
        }
        Ok(Self(clients.into_iter().collect()))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ListedClients {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ListedClients".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<registry_platform_yaml::UniqueList<String>>();
        schema.insert("minItems".to_owned(), 1.into());
        schema
    }
}

/// Reads the authored member into the list the token verifier holds, where
/// empty admits every client.
fn allowed_clients<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(match OidcAllowedClients::deserialize(deserializer)? {
        OidcAllowedClients::Unrestricted(UnrestrictedClients) => Vec::new(),
        OidcAllowedClients::Listed(ListedClients(clients)) => clients,
    })
}

fn serialize_allowed_clients<S: serde::Serializer>(
    clients: &[String],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if clients.is_empty() {
        serializer.serialize_str(UNRESTRICTED)
    } else {
        clients.serialize(serializer)
    }
}

/// Client identifiers are external identifiers (CFG-ID-2) with a stated
/// bound, so the schema types the keys with the shared `ExternalId` and states
/// the bounds `OidcClientsConfig::check` enforces. A product that holds
/// `assertionIssuers` in its own issuer entry uses it as `schema_with`.
#[cfg(feature = "schema")]
pub fn assertion_issuers_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut client = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    client.insert(
        "maxLength".to_owned(),
        serde_json::json!(MAX_ASSERTION_ISSUER_CLIENT_BYTES),
    );
    schemars::json_schema!({
        "type": "object",
        "minProperties": 1,
        "maxProperties": MAX_ASSERTION_ISSUER_CLIENTS,
        "propertyNames": client,
        "additionalProperties": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_ASSERTION_ISSUERS_PER_CLIENT,
            "uniqueItems": true,
            "items": {"type": "string", "minLength": 1, "maxLength": MAX_ASSERTION_ISSUER_BYTES}
        }
    })
}

/// An empty mapping is not how a file says "refuse tokens naming an assertion authority"
/// (CFG-EMPTY-2): omitting the member says it. A product that holds
/// `assertionIssuers` in its own issuer entry reads it with this as
/// `deserialize_with`, beside `#[serde(default)]`.
pub fn non_empty_assertion_issuers<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<String>>, D::Error> {
    let issuers = BTreeMap::<String, ListedIssuers>::deserialize(deserializer)?;
    if issuers.is_empty() {
        return Err(registry_platform_yaml::Invalid::expected(
            "at least one client",
            "List at least one client with its assertion issuers, or omit assertionIssuers to refuse tokens carrying registry_assertion_issuer.",
        )
        .into_error());
    }
    Ok(issuers
        .into_iter()
        .map(|(client, issuers)| (client, issuers.0))
        .collect())
}

/// The assertion issuers of one listed client. An empty list is not how a
/// file says "no authority" (CFG-EMPTY-2): leaving the client out says it.
struct ListedIssuers(Vec<String>);

impl<'de> Deserialize<'de> for ListedIssuers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let issuers = Vec::<String>::deserialize(deserializer)?;
        if issuers.is_empty() {
            return Err(registry_platform_yaml::Invalid::expected(
                "at least one assertion issuer",
                "List at least one assertion issuer for this client, or remove the client: a client that is not listed may exchange from no authority.",
            )
            .into_error());
        }
        Ok(Self(issuers))
    }
}

impl OidcClientsConfig {
    /// Refuse an assertion-issuer map with too many clients, an empty or
    /// oversized client key or issuer, too many issuers for one client, or an
    /// issuer repeated within one client's list, so one operator document
    /// cannot become an unbounded verifier input. `field` is the dotted path
    /// of the block, such as `authentication.oidc`.
    pub fn check(&self, field: &str) -> Result<(), ConfigBlockError> {
        let within_bounds = self.assertion_issuers.len() <= MAX_ASSERTION_ISSUER_CLIENTS
            && self.assertion_issuers.iter().all(|(client, issuers)| {
                let mut seen = BTreeSet::new();
                !client.is_empty()
                    && client.len() <= MAX_ASSERTION_ISSUER_CLIENT_BYTES
                    && issuers.len() <= MAX_ASSERTION_ISSUERS_PER_CLIENT
                    && issuers.iter().all(|issuer| {
                        !issuer.is_empty()
                            && issuer.len() <= MAX_ASSERTION_ISSUER_BYTES
                            && seen.insert(issuer)
                    })
            });
        if within_bounds {
            return Ok(());
        }
        let field = format!("{field}.assertionIssuers");
        Err(ConfigBlockError::new(
            ConfigBlockErrorKind::InvalidAssertionIssuers,
            &field,
            format!(
                "{field} must list at most {MAX_ASSERTION_ISSUER_CLIENTS} non-empty client \
                 identifiers of at most {MAX_ASSERTION_ISSUER_CLIENT_BYTES} bytes, each with at \
                 most {MAX_ASSERTION_ISSUERS_PER_CLIENT} distinct non-empty issuers of at most \
                 {MAX_ASSERTION_ISSUER_BYTES} bytes"
            ),
        ))
    }
}

const FROM_PACKAGE: &str = "from-package";

/// How `allowedClients` is written where the governed package names the
/// clients (CFG-EMPTY-2): the keyword `from-package`, the keyword
/// `unrestricted`, or a list of at least one client. The member stays
/// required and an empty list is refused. A runtime resolves the value with
/// [`PackageClients::resolve`] before it builds a token verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageClients {
    /// Admit exactly the clients the package's access profiles name.
    FromPackage,
    /// Admit a token from every client the issuer verifies. A runtime decides
    /// whether that is acceptable in production.
    Unrestricted,
    /// Admit the listed clients, which must cover every package client.
    Listed(Vec<String>),
}

/// The keywords `allowedClients` takes beside a list.
enum PackageClientsKeyword {
    FromPackage,
    Unrestricted,
}

fn package_clients_refused<E: serde::de::Error>() -> E {
    registry_platform_yaml::Invalid::expected(
        "from-package, unrestricted, or a list of at least one OAuth client",
        "Write from-package to admit the package's requester clients, list the OAuth clients whose access tokens are admitted, or write unrestricted to admit every client the issuer verifies.",
    )
    .into_error()
}

impl<'de> Deserialize<'de> for PackageClientsKeyword {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            FROM_PACKAGE => Ok(Self::FromPackage),
            UNRESTRICTED => Ok(Self::Unrestricted),
            _ => Err(package_clients_refused()),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PackageClientsKeyword {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PackageClientsKeyword".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "enum": [FROM_PACKAGE, UNRESTRICTED]})
    }
}

/// The authored shape of [`PackageClients`], so the schema and the reader
/// agree on the two forms.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
enum OidcPackageAllowedClients {
    /// A keyword.
    Keyword(PackageClientsKeyword),
    /// Admit a token only from a listed client.
    Listed(ListedClients),
}

registry_platform_yaml::shape_union!(OidcPackageAllowedClients { scalar => Keyword, list => Listed });

impl<'de> Deserialize<'de> for PackageClients {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match OidcPackageAllowedClients::deserialize(deserializer)? {
                OidcPackageAllowedClients::Keyword(PackageClientsKeyword::FromPackage) => {
                    Self::FromPackage
                }
                OidcPackageAllowedClients::Keyword(PackageClientsKeyword::Unrestricted) => {
                    Self::Unrestricted
                }
                OidcPackageAllowedClients::Listed(ListedClients(clients)) => Self::Listed(clients),
            },
        )
    }
}

impl Serialize for PackageClients {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::FromPackage => serializer.serialize_str(FROM_PACKAGE),
            Self::Unrestricted => serializer.serialize_str(UNRESTRICTED),
            Self::Listed(clients) => clients.serialize(serializer),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PackageClients {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "OidcPackageAllowedClients".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        OidcPackageAllowedClients::json_schema(generator)
    }
}

/// The OAuth clients a runtime admits access tokens for when the governed
/// package names its requester clients, and the assertion authorities each
/// client may exchange a subject token from, written under
/// `authentication.oidc` beside the issuer. Runtimes whose package does not
/// name clients keep [`OidcClientsConfig`].
// A product's `authentication.oidc` block embeds this with
// `#[serde(flatten)]`, as it does `OidcClientsConfig`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct OidcPackageClientsConfig {
    /// The OAuth clients whose access tokens are admitted: `from-package` for
    /// the package's requester clients, `unrestricted` for every client the
    /// issuer verifies, or a list of at least one distinct client that covers
    /// the package's requester clients.
    pub allowed_clients: PackageClients,
    /// Assertion authorities each client may exchange a subject token from,
    /// with the meaning and bounds of `OidcClientsConfig::assertion_issuers`.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "non_empty_assertion_issuers"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "assertion_issuers_schema"))]
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
}

impl OidcPackageClientsConfig {
    /// The bounds of [`OidcClientsConfig::check`] on `assertionIssuers`.
    pub fn check(&self, field: &str) -> Result<(), ConfigBlockError> {
        OidcClientsConfig {
            allowed_clients: Vec::new(),
            assertion_issuers: self.assertion_issuers.clone(),
        }
        .check(field)
    }
}

/// A non-empty, sorted list of the clients a token verifier admits. It is the
/// only value a runtime passes to a verifier built from [`PackageClients`], so
/// an unresolved keyword cannot reach it as the empty list, which a verifier
/// reads as "every client".
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedClients(Vec<String>);

impl AdmittedClients {
    /// The sorted, de-duplicated clients, or `None` when there are none.
    #[must_use]
    pub fn new(clients: Vec<String>) -> Option<Self> {
        let clients: BTreeSet<String> = clients.into_iter().collect();
        if clients.is_empty() {
            None
        } else {
            Some(Self(clients.into_iter().collect()))
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<String> {
        self.0
    }
}

/// Why [`PackageClients::resolve`] produced no admitted clients. Client
/// identifiers are not secrets.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PackageClientsError {
    /// `allowedClients` is `unrestricted`, which this resolution never turns
    /// into a list.
    #[error("allowedClients is unrestricted and admits no resolved list of clients")]
    Unrestricted,
    /// The resolved list has no client: the package names none, or the list
    /// is empty.
    #[error("allowedClients resolves to no client")]
    Empty,
    /// The explicit list leaves out a client the package names.
    #[error("allowedClients does not list the package client {0}")]
    Missing(String),
}

impl PackageClients {
    /// The clients to admit, given the requester clients of every access
    /// profile of the loaded package. `FromPackage` is the sorted union of
    /// `package_clients`. `Listed` is returned when it covers every package
    /// client, and refused naming the first missing one otherwise. Extra
    /// clients in a list stay admitted. `Unrestricted` and an empty result are
    /// errors: the runtime decides what `Unrestricted` means for it.
    pub fn resolve(
        &self,
        package_clients: &[String],
    ) -> Result<AdmittedClients, PackageClientsError> {
        match self {
            Self::Unrestricted => Err(PackageClientsError::Unrestricted),
            Self::FromPackage => {
                AdmittedClients::new(package_clients.to_vec()).ok_or(PackageClientsError::Empty)
            }
            Self::Listed(listed) => {
                let admitted =
                    AdmittedClients::new(listed.clone()).ok_or(PackageClientsError::Empty)?;
                let missing = package_clients
                    .iter()
                    .filter(|client| !admitted.0.contains(client))
                    .min();
                match missing {
                    Some(client) => Err(PackageClientsError::Missing(client.clone())),
                    None => Ok(admitted),
                }
            }
        }
    }
}

/// The package a runtime serves: `root` is the absolute package directory,
/// and `expectedDigest`, when set, pins the package digest the runtime must
/// find there. The package digest is the digest of the package's
/// `SHA256SUMS` file; see [`crate::package`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageConfig {
    /// Absolute path of the package directory.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^/")))]
    pub root: PathBuf,
    /// `sha256:` label of the package digest, the digest of the package's
    /// `SHA256SUMS` file. When set, the runtime refuses to start on any other
    /// package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    pub expected_digest: Option<String>,
}

impl PackageConfig {
    /// `root` is absolute and `expectedDigest`, if set, is a `sha256:` label.
    pub fn check(&self) -> Result<(), ConfigBlockError> {
        require_absolute("package.root", &self.root)?;
        if let Some(digest) = &self.expected_digest {
            if !is_sha256_label(digest) {
                return Err(ConfigBlockError::new(
                    ConfigBlockErrorKind::InvalidDigest,
                    "package.expectedDigest",
                    "package.expectedDigest must be sha256: followed by 64 lowercase hex digits"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Compare the digest of the package found at `root` with the pin.
    pub fn verify_digest(&self, found: &str) -> Result<(), PackageDigestMismatch> {
        match &self.expected_digest {
            Some(expected) if expected != found => Err(PackageDigestMismatch {
                expected: expected.clone(),
                found: found.to_owned(),
            }),
            _ => Ok(()),
        }
    }
}

/// The package at `package.root` is not the one `package.expectedDigest` pins.
/// Both values are package identities, not secrets.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "package.expectedDigest is {expected} but the package at package.root is {found}; \
     deploy the pinned package or update package.expectedDigest"
)]
pub struct PackageDigestMismatch {
    pub expected: String,
    pub found: String,
}

/// Whether `value` is `sha256:` followed by 64 lowercase hex digits.
#[must_use]
pub fn is_sha256_label(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// The longest `listener.bind` text accepted. A socket address parser accepts
/// any number of leading zeroes in the port, so the text is bounded first.
pub const MAX_LISTENER_BIND_CHARACTERS: usize = 128;

/// A listener socket address written `host:port`, with an IP literal host
/// (`[addr]:port` for IPv6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerBind(pub SocketAddr);

impl ListenerBind {
    #[must_use]
    pub const fn socket_addr(self) -> SocketAddr {
        self.0
    }

    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0.ip()
    }
}

impl FromStr for ListenerBind {
    type Err = std::net::AddrParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

impl Serialize for ListenerBind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ListenerBind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let bounded = value.chars().count() <= MAX_LISTENER_BIND_CHARACTERS;
        bounded
            .then(|| value.parse().ok())
            .flatten()
            .ok_or_else(|| {
                serde::de::Error::custom(registry_platform_yaml::Invalid::expected(
                    "host:port with an IP address host, such as 127.0.0.1:8080 or [::1]:8080",
                    "Write the address as host:port with an IP address host.",
                ))
            })
    }
}

/// An IPv4 address or a bracketed IPv6 one, then a decimal port. The reader
/// also refuses a bracketed address that is not an IPv6 literal.
#[cfg(feature = "schema")]
const LISTENER_BIND_PATTERN: &str = r"^(?:(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|\[[0-9A-Fa-f:.]+(?:%[0-9]+)?\]):0*(?:[0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$";

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ListenerBind {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ListenerBind".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Socket address the runtime listens on, written host:port with an IP address host ([addr]:port for IPv6).",
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_LISTENER_BIND_CHARACTERS,
            "pattern": LISTENER_BIND_PATTERN
        })
    }
}

/// The listener of a runtime that declares no TLS or exposure settings.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerConfig {
    pub bind: ListenerBind,
}

/// The operator-private metrics listener of a runtime. `networkExposure`
/// has the meaning it has on the serving listener: `private-address` (the
/// default) requires a loopback or private address, and `container-private`
/// also permits the unspecified address inside a private container network.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MetricsListenerConfig {
    pub bind: ListenerBind,
    #[serde(default)]
    pub network_exposure: ListenerNetworkExposure,
}

/// Declares the trusted transport boundary for a runtime's plaintext HTTP
/// listener. Production listeners require operator-controlled upstream TLS
/// termination; direct plaintext is limited to the explicit loopback-only
/// development mode.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsTermination {
    OperatorControlledUpstream,
    DevelopmentLoopback,
    /// Plaintext on a loopback bind, behind a proxy on the same host. Valid
    /// in every posture. It is placement only: it relaxes nothing a product
    /// relaxes under `development-loopback`.
    LoopbackPlaintext,
}

/// The operator-declared private network placement of an HTTP listener.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListenerNetworkExposure {
    #[default]
    PrivateAddress,
    ContainerPrivate,
}

/// The listener of a runtime that declares its TLS termination and network
/// exposure.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateListenerConfig {
    pub bind: ListenerBind,
    pub tls_termination: TlsTermination,
    #[serde(default)]
    pub network_exposure: ListenerNetworkExposure,
}

impl PrivateListenerConfig {
    /// Whether the bind address is allowed for the declared TLS termination
    /// and network exposure: loopback only in development; a loopback or
    /// private address behind an operator-controlled terminator; the
    /// unspecified address only inside a private container network.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let address = self.bind.ip();
        if address.is_multicast() {
            return false;
        }
        match self.tls_termination {
            TlsTermination::DevelopmentLoopback => {
                return self.network_exposure == ListenerNetworkExposure::PrivateAddress
                    && address.is_loopback();
            }
            TlsTermination::LoopbackPlaintext => {
                return self.network_exposure == ListenerNetworkExposure::PrivateAddress
                    && registry_platform_loopback::loopback_address(address);
            }
            TlsTermination::OperatorControlledUpstream => {}
        }
        match (address, self.network_exposure) {
            (IpAddr::V4(address), ListenerNetworkExposure::PrivateAddress) => {
                address.is_loopback() || address.is_private()
            }
            (IpAddr::V6(address), ListenerNetworkExposure::PrivateAddress) => {
                address.is_loopback() || is_unique_local(address)
            }
            (IpAddr::V4(address), ListenerNetworkExposure::ContainerPrivate) => {
                address.is_unspecified() || address.is_loopback() || address.is_private()
            }
            (IpAddr::V6(address), ListenerNetworkExposure::ContainerPrivate) => {
                address.is_unspecified() || address.is_loopback() || is_unique_local(address)
            }
        }
    }
}

fn is_unique_local(address: Ipv6Addr) -> bool {
    address.octets()[0] & 0xfe == 0xfc
}

/// The status route a task-grant status check appends to `baseUrl` when
/// `statusPath` is omitted, Casework's route.
pub const DEFAULT_TASK_GRANT_STATUS_PATH: &str = "/v1/task-grants/{grantId}/status";

/// The scope a task-grant status credential is requested with when
/// `statusScope` is omitted, Casework's status scope.
pub const DEFAULT_TASK_GRANT_STATUS_SCOPE: &str = "casework:grants:status";

/// Whether `issuer` has the form a BReg task-grant profile accepts for
/// `taskGrant.sourceIssuer`: a lowercase `https://` identifier without
/// whitespace. The identifier is compared exactly and never fetched. The BReg
/// project compiler and `rstack dev` share this check.
pub fn is_https_task_grant_source_issuer(issuer: &str) -> bool {
    issuer.starts_with("https://") && !issuer.chars().any(char::is_whitespace)
}

/// One task authority whose grants a runtime checks for fresh status, and the
/// runtime's own credentials for that check, written as one entry of
/// `taskGrantStatus`. The status route and scope default to Casework's.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskGrantStatusConfig {
    /// The task authority's issuer, exactly as the authority states it,
    /// including an absolute URN issuer. It is compared rather than fetched
    /// and must be an absolute resource URI.
    pub source_issuer: ExternalId,
    /// The authority's base URL the status check calls. It is `https`;
    /// `http` is accepted only for a loopback host, for local development.
    pub base_url: Url,
    pub token_endpoint: Url,
    pub client_assertion_audience: ExternalId,
    pub client_id: ExternalId,
    pub private_key_ref: SecretReference,
    /// The audience the runtime requests its status credential for, an
    /// absolute resource URI.
    pub status_resource: ExternalId,
    /// The one scope the runtime requests its status credential with.
    /// Omitted, `casework:grants:status`.
    #[serde(default = "default_task_grant_status_scope")]
    pub status_scope: ExternalId,
    /// The status route appended to `baseUrl`'s path. It starts with `/` and
    /// has exactly one whole `{grantId}` segment; every other segment uses
    /// only letters, digits, `-`, `.`, `_`, and `~`. Omitted,
    /// `/v1/task-grants/{grantId}/status`.
    #[serde(default = "default_task_grant_status_path")]
    pub status_path: String,
    /// PEM CA bundle for the authority and its token endpoint. Omitted, the
    /// platform's trusted roots verify them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub ca_bundle_ref: Option<SecretReference>,
}

impl fmt::Debug for TaskGrantStatusConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TaskGrantStatusConfig(<configured>)")
    }
}

fn default_task_grant_status_scope() -> ExternalId {
    ExternalId::new(DEFAULT_TASK_GRANT_STATUS_SCOPE)
        .expect("the default status scope is an external id")
}

fn default_task_grant_status_path() -> String {
    DEFAULT_TASK_GRANT_STATUS_PATH.to_owned()
}

/// One operator binding in `mandateChecks`. The register audience identifies
/// the service token resource. The check goes to the configured base URL.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateCheckConfig {
    /// The register's exact audience, an absolute resource URI.
    pub audience: ExternalId,
    /// Register base URL. HTTP is accepted only on loopback.
    pub base_url: Url,
    /// Token endpoint. HTTP is accepted only on loopback.
    pub token_endpoint: Url,
    pub client_assertion_audience: ExternalId,
    pub client_id: ExternalId,
    pub private_key_ref: SecretReference,
    /// One scope token. Omitted, `registry:mandates:check`.
    #[serde(default = "default_mandate_check_scope")]
    pub scope: ExternalId,
    /// PEM CA bundle for both endpoints. Omitted, the platform's trusted
    /// roots verify them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub ca_bundle_ref: Option<SecretReference>,
}

impl fmt::Debug for MandateCheckConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MandateCheckConfig(<configured>)")
    }
}

fn default_mandate_check_scope() -> ExternalId {
    ExternalId::new("registry:mandates:check").expect("the default mandate scope is an external id")
}

/// The longest one object-store or verifier attempt may run, body included,
/// the upper bound of each block's `attemptTimeoutMilliseconds`.
pub const MAX_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 60_000;

/// The shortest attempt an object-store or verifier block accepts.
pub const MIN_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 100;

/// The attempt timeout an object-store or verifier block applies when
/// `attemptTimeoutMilliseconds` is omitted.
pub const DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 10_000;

/// A bounded attempt timeout in milliseconds.
pub type AttemptTimeoutMilliseconds = registry_platform_yaml::BoundedU64<
    MIN_ATTEMPT_TIMEOUT_MILLISECONDS,
    MAX_ATTEMPT_TIMEOUT_MILLISECONDS,
>;

/// One S3-compatible bucket a runtime keeps content bytes in, and the
/// runtime's credentials for it. The decode checks only the shape; the
/// object-store transport refuses a non-loopback `http` URL, a URL carrying a
/// path, query, or fragment, and a malformed bucket or region name before it
/// sends anything.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObjectStorageConfig {
    /// The service's base URL, with no path. It is `https`; `http` is
    /// accepted only for a loopback host, for local development.
    pub url: Url,
    /// The bucket name: lowercase letters, digits, `-` and `.`.
    #[cfg_attr(feature = "schema", schemars(length(min = 3, max = 63)))]
    pub bucket: String,
    /// The signing region: lowercase letters, digits and `-`.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 64)))]
    pub region: String,
    /// Address the bucket as a path under `url` rather than as a host name.
    /// Omitted, `true`.
    #[serde(default = "default_path_style")]
    pub path_style: bool,
    pub access_key_id_ref: SecretReference,
    pub secret_access_key_ref: SecretReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub session_token_ref: Option<SecretReference>,
    /// PEM CA bundle for the service. Omitted, the platform's trusted roots
    /// verify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub ca_bundle_ref: Option<SecretReference>,
    /// The longest one request may run, body included. Omitted, 10000.
    #[serde(default = "default_attempt_timeout")]
    pub attempt_timeout_milliseconds: AttemptTimeoutMilliseconds,
}

impl fmt::Debug for ObjectStorageConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ObjectStorageConfig(<configured>)")
    }
}

/// One external HTTP verifier a runtime submits content bytes to for an
/// `approved` or `rejected` verdict, and the runtime's bearer credential for
/// it. The block carries no default: a runtime that makes verification
/// optional states its own disabled form beside it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachmentVerifierConfig {
    /// The URL the content is posted to. It is `https`; `http` is accepted
    /// only for a loopback host, for local development.
    pub url: Url,
    pub authorization_ref: SecretReference,
    /// Non-secret identity of the external scanner and its rules generation.
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 128), regex(pattern = r"^[\x21-\x7E]+$"))
    )]
    pub policy_id: String,
    /// The longest one verification attempt may run, body included.
    /// Omitted, 10000.
    #[serde(default = "default_attempt_timeout")]
    pub attempt_timeout_milliseconds: AttemptTimeoutMilliseconds,
}

impl fmt::Debug for AttachmentVerifierConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttachmentVerifierConfig(<configured>)")
    }
}

/// The most URL hook destinations one runtime may bind.
pub const MAX_HOOK_DESTINATIONS: usize = 128;

/// The shortest one URL hook delivery attempt may be bounded to, in
/// milliseconds.
pub const MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS: u32 = 100;

/// The longest one URL hook delivery attempt may be bounded to, in
/// milliseconds.
pub const MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS: u32 = 10_000;

/// The attempt timeout a URL hook destination applies when
/// `attemptTimeoutMilliseconds` is omitted.
pub const DEFAULT_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS: u32 = 5_000;

/// The most delivery attempts a URL hook destination may allow one event.
pub const MAX_HOOK_ATTEMPTS: u8 = 20;

/// The attempt count a URL hook destination applies when `maximumAttempts`
/// is omitted.
pub const DEFAULT_HOOK_MAXIMUM_ATTEMPTS: u8 = 8;

/// One URL hook destination a runtime signs and sends hook deliveries to:
/// the URL, how it is reached, the HMAC-SHA256 key references, and the
/// delivery budget. `registry-platform-hooks` activates it under the
/// transport and private ranges it declares, with no client certificate. A
/// runtime whose destinations need a client certificate configures its own
/// full outbound policy instead.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UrlHookDestinationConfig {
    /// An https URL, or http on 127.0.0.1, localhost, or [::1], without a
    /// query or fragment. Plain http to any other host needs
    /// `transport: private-network-plaintext`.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^[^?#]*$")))]
    pub url: Url,
    /// How the destination is reached. Absent, https reads `verified-tls`
    /// and http to a loopback host reads `loopback-plaintext`.
    /// `private-network-plaintext` needs `allowedPrivateCidrs`, and is
    /// reported as an explicit production setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Stated<DestinationTransport>"))]
    pub transport: Option<Stated<DestinationTransport>>,
    /// The private ranges the destination's host may resolve to. Empty
    /// admits none.
    #[serde(default, skip_serializing_if = "PrivateRanges::is_empty")]
    pub allowed_private_cidrs: PrivateRanges,
    pub hmac_sha256_key_ref: SecretReference,
    /// Optional previous signing key for rotation, excluded from the
    /// destination binding digest.
    #[serde(
        default,
        deserialize_with = "present_hook_key_reference",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub previous_hmac_sha256_key_ref: Option<SecretReference>,
    /// How long one delivery attempt may take, from 100 through 10000
    /// milliseconds.
    #[serde(
        default = "default_hook_attempt_timeout_milliseconds",
        deserialize_with = "hook_attempt_timeout_milliseconds"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(
            min = MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS,
            max = MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS
        ))
    )]
    pub attempt_timeout_milliseconds: u32,
    /// How many delivery attempts one event gets, from 1 through 20.
    #[serde(
        default = "default_hook_maximum_attempts",
        deserialize_with = "hook_maximum_attempts"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = MAX_HOOK_ATTEMPTS)))]
    pub maximum_attempts: u8,
}

fn present_hook_key_reference<'de, D>(deserializer: D) -> Result<Option<SecretReference>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    SecretReference::deserialize(deserializer).map(Some)
}

impl UrlHookDestinationConfig {
    /// Whether the attempt timeout and attempt count stay inside the
    /// delivery budget: the bound the reader enforces at load and hook
    /// activation enforces again before it binds the destination.
    #[must_use]
    pub fn within_delivery_budget(&self) -> bool {
        (MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS..=MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS)
            .contains(&self.attempt_timeout_milliseconds)
            && (1..=MAX_HOOK_ATTEMPTS).contains(&self.maximum_attempts)
    }
}

impl fmt::Debug for UrlHookDestinationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UrlHookDestinationConfig(<configured>)")
    }
}

/// A URL hook destination map: at most [`MAX_HOOK_DESTINATIONS`] bindings,
/// each keyed by a local identifier (CFG-ID-1). A host field reads it with
/// `#[serde(deserialize_with = "url_hook_destinations")]` and describes it
/// with [`url_hook_destinations_schema`].
pub fn url_hook_destinations<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, UrlHookDestinationConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    let hooks = BTreeMap::<LocalId, UrlHookDestinationConfig>::deserialize(deserializer)?;
    if hooks.len() > MAX_HOOK_DESTINATIONS {
        return Err(Invalid::expected(
            "at most 128 hook destinations",
            "Remove hook destinations until at most 128 remain.",
        )
        .into_error());
    }
    Ok(hooks
        .into_iter()
        .map(|(id, destination)| (id.into_string(), destination))
        .collect())
}

/// The schema of a [`url_hook_destinations`] map.
#[cfg(feature = "schema")]
pub fn url_hook_destinations_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "maxProperties": MAX_HOOK_DESTINATIONS,
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<UrlHookDestinationConfig>()
    })
}

fn hook_attempt_timeout_milliseconds<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    BoundedU32::<MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS, MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS>::deserialize(
        deserializer,
    )
    .map(BoundedU32::get)
}

/// A URL hook destination's attempt count, from 1 through
/// [`MAX_HOOK_ATTEMPTS`].
fn hook_maximum_attempts<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    const MAX: u32 = MAX_HOOK_ATTEMPTS as u32;
    let attempts = BoundedU32::<1, MAX>::deserialize(deserializer)?.get();
    u8::try_from(attempts).map_err(|_| Invalid::out_of_range(1, MAX).into_error())
}

const fn default_database_pool_maximum_connections() -> u32 {
    DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS
}

fn database_pool_maximum_connections<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    BoundedU32::<MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS, MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS>::deserialize(deserializer)
        .map(BoundedU32::get)
}

const fn default_hook_attempt_timeout_milliseconds() -> u32 {
    DEFAULT_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS
}

const fn default_hook_maximum_attempts() -> u8 {
    DEFAULT_HOOK_MAXIMUM_ATTEMPTS
}

fn default_path_style() -> bool {
    true
}

fn default_attempt_timeout() -> AttemptTimeoutMilliseconds {
    AttemptTimeoutMilliseconds::new(DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS)
        .expect("the default attempt timeout is in bounds")
}

#[cfg(test)]
#[path = "blocks_tests.rs"]
mod tests;

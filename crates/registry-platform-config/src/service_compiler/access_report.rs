// SPDX-License-Identifier: Apache-2.0

//! The reviewable function authority declared in service.yaml.

use super::{
    compile_products, declaration_digest, decode_service, deployment_digest, host_name,
    manifest_connections, resolve_connections, resolve_functions, CompiledConnection,
    CompiledFunction, CompiledLimits, ConnectionKind, ManifestConnection, ProductRef, ServicePlan,
    ServiceRoles,
};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, Digest, Document, EnvelopeRule, Expect, FormatSpec, LocalId, Reader,
    Related, Report, Severity, Source, UniqueList, MAXIMUM_DOCUMENT_BYTES,
};
use rustix::fs::{open, Mode, OFlags};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::hash::Hash;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};

pub const REPORT_VERSION: u32 = 1;
pub const BUNDLE_FILE: &str = "access-report.json";
const API_VERSION: &str = "id.registrystack.org/formats/rstack/access-report/v1alpha1";
const KIND: &str = "RStackAccessReport";
pub const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
const KEPT_FILE: &str = "access-report.txt";
// The human report expands compact declarations with their effective defaults.
const MAXIMUM_KEPT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessReport {
    #[cfg_attr(feature = "schema", schemars(skip))]
    api_version: String,
    #[cfg_attr(feature = "schema", schemars(skip))]
    kind: String,
    #[cfg_attr(feature = "schema", schemars(extend("const" = REPORT_VERSION)))]
    report_version: u32,
    declaration_digest: Digest,
    /// Service identity summaries, with one row per role.
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    identities: Vec<ServiceIdentityAccess>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    functions: Vec<FunctionAccess>,
    /// Differences from the earlier report selected for the command, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<Vec<Change>>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceIdentityAccess {
    role: LocalId,
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    products: UniqueList<LocalId>,
    /// Access profiles this service role carries for each product its functions reach.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::service_roles::access_profiles_schema")
    )]
    access_profiles: BTreeMap<LocalId, UniqueList<LocalId>>,
    functions: UniqueList<LocalId>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionAccess {
    id: LocalId,
    callers: Callers,
    as_caller: UniqueList<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_service: Option<ServiceAuthority>,
    /// Whether a person can start a call that this function makes as the service, either from a signed-in page or from a public page without sign-in.
    person_can_start_service_call: bool,
    secrets: UniqueList<LocalId>,
    /// Connections declared for this function, with one row per name.
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    connections: Vec<ManifestConnection>,
    /// Store collections that this function receives. Absent when it receives none.
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    store: UniqueList<LocalId>,
    limits: CompiledLimits,
    outbound: Outbound,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Callers {
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<RoleCallers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine: Option<RoleCallers>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    public: bool,
    /// Whether the registry owner approved full-list browsing for this public function.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    public_browse: bool,
    /// Whether a webhook sender may call this function after Session verifies the delivery.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    webhook: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct RoleCallers {
    roles: UniqueList<LocalId>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceAuthority {
    role: LocalId,
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    products: UniqueList<LocalId>,
    /// Access profiles the selected service role carries for each listed product.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::service_roles::access_profiles_schema")
    )]
    access_profiles: BTreeMap<LocalId, UniqueList<LocalId>>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Outbound {
    #[cfg_attr(
        feature = "schema",
        schemars(extend("items" = {
            "type": "string",
            "maxLength": 253,
            "pattern": super::HOST_NAME_PATTERN
        }))
    )]
    hosts: UniqueList<String>,
    #[cfg_attr(feature = "schema", schemars(extend("const" = false)))]
    enforced: bool,
}

#[cfg(feature = "schema")]
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(AccessReport)
}

impl From<&ServicePlan> for AccessReport {
    fn from(plan: &ServicePlan) -> Self {
        Self::from_functions(
            plan.deployment_declaration_digest(),
            &plan.compiled_functions,
            &plan.connections,
            &plan.roles,
        )
    }
}

/// Native entries and resolved function references from a declaration alone.
/// These paths carry no authority. Resolve them only in an admitted inventory.
pub struct Declaration {
    pub projects: Vec<DeclaredProject>,
    pub roles: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    pub functions: Vec<DeclaredFunction>,
}

pub struct DeclaredProject {
    pub instance: LocalId,
    pub product: &'static str,
    /// The compiler-selected TypeScript member for a declared register.
    pub member: Option<String>,
    /// Native entry, relative to the declaration, without a filesystem check.
    pub entry: PathBuf,
    pub pointer: String,
}

/// The subset needed for navigation. No secret names, hosts, connection
/// details or webhook credentials are part of this projection.
pub struct DeclaredFunction {
    pub id: LocalId,
    pub entry: PathBuf,
    pub as_caller: Vec<ProductRef>,
    pub as_service: Option<super::CompiledServiceIdentity>,
    pub page: Option<super::PageCallers>,
    pub machine: Option<super::MachineCallers>,
    pub public: bool,
    pub public_browse: bool,
    pub webhook: bool,
}

/// The names visible on a Function's typed context. Only the trusted host
/// generating that context needs these bindings. Navigation omits them.
pub struct FunctionTypeBindings {
    pub secrets: Vec<LocalId>,
    pub connections: Vec<ManifestConnection>,
    pub store: Vec<LocalId>,
}

impl Declaration {
    pub fn read(source: &str, bytes: &[u8]) -> Result<Self, Report> {
        Ok(Self::navigation(ResolvedDeclaration::read(source, bytes)?))
    }

    /// Resolve the same declaration once for the host's declaration generator.
    /// Session-only webhook names and outbound or migration details stay private.
    pub fn read_for_generation(
        source: &str,
        bytes: &[u8],
    ) -> Result<(Self, BTreeMap<LocalId, FunctionTypeBindings>), Report> {
        let resolved = ResolvedDeclaration::read(source, bytes)?;
        let bindings = resolved
            .functions
            .iter()
            .map(|function| {
                let context = FunctionTypeBindings {
                    secrets: function.secrets.clone(),
                    connections: manifest_connections(&resolved.connections, function),
                    store: function.store.clone(),
                };
                (function.id.clone(), context)
            })
            .collect();
        Ok((Self::navigation(resolved), bindings))
    }

    fn navigation(resolved: ResolvedDeclaration) -> Self {
        Self {
            projects: resolved
                .products
                .into_iter()
                .map(|p| DeclaredProject {
                    instance: p.id,
                    product: p.product,
                    member: p.member,
                    entry: p.project,
                    pointer: p.source,
                })
                .collect(),
            roles: resolved
                .roles
                .into_iter()
                .map(|(id, role)| (id, role.access_profiles))
                .collect(),
            functions: resolved
                .functions
                .into_iter()
                .map(|f| DeclaredFunction {
                    id: f.id,
                    entry: f.entry,
                    as_caller: f.as_caller,
                    as_service: f.as_service,
                    page: f.callers.page,
                    machine: f.callers.machine,
                    public: f.callers.public,
                    public_browse: f.callers.public_browse,
                    webhook: f.callers.webhook.is_some(),
                })
                .collect(),
        }
    }
}

struct ResolvedDeclaration {
    document: Document,
    products: Vec<super::Product>,
    roles: ServiceRoles,
    functions: Vec<CompiledFunction>,
    connections: BTreeMap<LocalId, CompiledConnection>,
}

impl ResolvedDeclaration {
    fn read(source: &str, bytes: &[u8]) -> Result<Self, Report> {
        let (decoded, roles) = decode_service(source, bytes)?;
        let document = &decoded.document;
        let declaration = decoded.value;
        let products = declaration
            .products
            .map(|products| {
                compile_products(products, document, |path, _, manifest| {
                    Ok(path.join(manifest))
                })
            })
            .transpose()?
            .unwrap_or_default();
        let connections = resolve_connections(document, declaration.connections, None)?;
        let (functions, _) = resolve_functions(
            document,
            declaration.functions,
            declaration.service.is_some(),
            &products,
            &roles,
            &connections,
            declaration.store.as_ref(),
        )?;
        Ok(Self {
            document: decoded.document,
            products,
            roles,
            functions,
            connections,
        })
    }
}

impl AccessReport {
    /// Compile historical declarations without resolving paths in the current
    /// working tree. Product and role names are validated against that declaration.
    pub fn from_declaration(source: &str, bytes: &[u8]) -> Result<Self, Report> {
        let resolved = ResolvedDeclaration::read(source, bytes)?;
        let digest = deployment_digest(bytes, &resolved.document, &declaration_digest(bytes))?;
        Ok(Self::from_functions(
            &digest,
            &resolved.functions,
            &resolved.connections,
            &resolved.roles,
        ))
    }

    fn from_functions(
        declaration_digest: &str,
        compiled: &[CompiledFunction],
        connections: &BTreeMap<LocalId, CompiledConnection>,
        roles: &ServiceRoles,
    ) -> Self {
        #[derive(Default)]
        struct IdentitySummary {
            products: BTreeSet<LocalId>,
            access_profiles: BTreeMap<LocalId, BTreeSet<LocalId>>,
            functions: BTreeSet<LocalId>,
        }

        let mut identities = BTreeMap::<LocalId, IdentitySummary>::new();
        let mut functions = Vec::with_capacity(compiled.len());
        for function in compiled {
            let access = FunctionAccess::from_function(function, connections, roles);
            if let Some(authority) = &access.as_service {
                let entry = identities.entry(authority.role.clone()).or_default();
                entry.products.extend(authority.products.iter().cloned());
                for (product, profiles) in &authority.access_profiles {
                    entry
                        .access_profiles
                        .entry(product.clone())
                        .or_default()
                        .extend(profiles.iter().cloned());
                }
                entry.functions.insert(access.id.clone());
            }
            functions.push(access);
        }
        Self {
            api_version: API_VERSION.to_owned(),
            kind: KIND.to_owned(),
            report_version: REPORT_VERSION,
            declaration_digest: Digest::new(format!("sha256:{declaration_digest}"))
                .expect("the compiler returns a SHA-256 digest"),
            identities: identities
                .into_iter()
                .map(|(role, summary)| ServiceIdentityAccess {
                    role,
                    products: list_from_set(summary.products),
                    access_profiles: summary
                        .access_profiles
                        .into_iter()
                        .map(|(product, profiles)| (product, list_from_set(profiles)))
                        .collect(),
                    functions: list_from_set(summary.functions),
                })
                .collect(),
            functions,
            changes: None,
        }
    }

    pub fn functions(&self) -> &[FunctionAccess] {
        &self.functions
    }

    /// Keep a function's own facts and the shared service identity header.
    pub fn retain_function(&mut self, id: &str) {
        self.functions.retain(|function| function.id.as_str() == id);
    }

    /// Render a JSON report within the read-back limit, including its final newline.
    pub fn into_json(mut self, changes: Option<Vec<Change>>) -> io::Result<String> {
        self.changes = changes;
        let json = serde_json::to_string(&self)?;
        if json.len() >= MAXIMUM_DOCUMENT_BYTES {
            return Err(io::Error::other(
                "The JSON access report exceeds 1 MiB. Use --function to save a smaller comparison report.",
            ));
        }
        Ok(json)
    }

    pub fn read_baseline(path: &Path) -> Result<Self, Report> {
        let read = || {
            baseline_error(
                path,
                "The comparison report could not be read as a bounded regular JSON file.",
            )
        };
        let invalid = || {
            baseline_error(
                path,
                "The comparison report must contain a valid function access report of version 1.",
            )
        };
        let bytes = read_report(path, MAXIMUM_DOCUMENT_BYTES as u64).map_err(|_| read())?;
        let decoded = Reader::new(path.display().to_string())
            .with_hook(&mut crate::AuthoredExpressions)
            .decode::<Self>(&bytes, &Expect::one(&FORMAT))?;
        // The shared reader also understands YAML. Saved comparison reports
        // have a JSON contract, including JSON's quoting and punctuation.
        let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        serde_json::from_slice::<IgnoredAny>(json).map_err(|_| invalid())?;
        let report = decoded.value;
        check_unique_row_keys(
            &decoded.document,
            "/identities",
            "role",
            report.identities.iter().map(|identity| &identity.role),
        )?;
        for (index, function) in report.functions.iter().enumerate() {
            check_unique_row_keys(
                &decoded.document,
                &format!("/functions/{index}/connections"),
                "name",
                function
                    .connections
                    .iter()
                    .map(|connection| &connection.name),
            )?;
        }
        let ids = report.functions.iter().map(|function| &function.id);
        if report.report_version != REPORT_VERSION
            || ids.collect::<BTreeSet<_>>().len() != report.functions.len()
            || report.identities.iter().any(|identity| {
                !valid_service_profiles(&identity.products, &identity.access_profiles)
            })
            || report.functions.iter().any(|function| {
                let person_start = (function.callers.page.is_some() || function.callers.public)
                    && function.as_service.is_some();
                function.person_can_start_service_call != person_start
                    || (function.callers.public_browse && !function.callers.public)
                    || function.as_service.as_ref().is_some_and(|authority| {
                        !valid_service_profiles(&authority.products, &authority.access_profiles)
                    })
                    || function.outbound.enforced
                    || !function.outbound.hosts.iter().all(|host| host_name(host))
            })
        {
            return Err(invalid());
        }
        Ok(report)
    }

    pub fn check_kept(&self, service_file: &Path) -> Result<(), Report> {
        let path = service_file.with_file_name(KEPT_FILE);
        let kept = match read_report(&path, MAXIMUM_KEPT_BYTES) {
            Ok(bytes) if bytes.len() as u64 <= MAXIMUM_KEPT_BYTES => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(_) | Err(_) => return Err(file_error(
                &path,
                "rstack.service.access-report-read",
                "The kept access report could not be read as a bounded regular file.",
                "Restore access-report.txt or regenerate it with rstack service access-report --write.",
            )),
        };
        let current = self.to_string();
        if kept == current.as_bytes() {
            return Ok(());
        }
        let mut report = file_error(
            &path,
            "rstack.service.access-report-stale",
            "The kept function access report differs from the checked service declaration.",
            "Review the differences and run rstack service access-report with the service file and --write.",
        );
        let diagnostic = &mut report.diagnostics_mut()[0];
        let note = |line, message| Related {
            file: path.display().to_string(),
            line,
            column: None,
            path: String::new(),
            message,
        };
        // Name the lines that change and show only current, validated facts.
        // A manually edited kept file may contain arbitrary text.
        if let Ok(kept) = std::str::from_utf8(&kept) {
            let mut existing = kept.split_terminator('\n');
            for (index, line) in current.split_terminator('\n').enumerate() {
                let prior = existing.next();
                if prior != Some(line) {
                    let action = if prior.is_some() {
                        "Replace with"
                    } else {
                        "Add"
                    };
                    let replacement = if line.is_empty() {
                        "[blank line]"
                    } else {
                        line.trim_start()
                    };
                    diagnostic
                        .related
                        .push(note(Some(index + 1), format!("{action} {replacement}")));
                }
            }
            let trailing = existing.count();
            if trailing != 0 {
                diagnostic
                    .related
                    .push(note(None, format!("Remove {trailing} trailing line(s).")));
            }
            if diagnostic.related.is_empty() {
                diagnostic
                    .related
                    .push(note(None, "Restore the final newline.".into()));
            }
        } else {
            diagnostic
                .related
                .push(note(None, "The kept report is not UTF-8.".into()));
        }
        Err(report)
    }

    pub fn write_kept(&self, service_file: &Path) -> Result<(), Report> {
        let path = service_file.with_file_name(KEPT_FILE);
        let write = || -> io::Result<()> {
            let directory = path.parent().expect("checked service file has a parent");
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            write!(file, "{self}")?;
            file.persist(&path).map_err(|failure| failure.error)?;
            Ok(())
        };
        write().map_err(|_| file_error(
            &path,
            "rstack.service.access-report-write",
            "The kept function access report could not be written.",
            "Make the service directory writable, then run rstack service access-report with --write again.",
        ))
    }

    /// Project only this comparison's structured subjects and directions.
    /// The v1 human detail can include names of secrets and connections.
    pub fn access_evidence(&self, prior: &Self, limit: usize) -> AccessEvidence {
        let limit = limit.min(256);
        let changes = self.changes_from(prior);
        AccessEvidence {
            baseline: prior.declaration_digest.clone(),
            candidate: self.declaration_digest.clone(),
            truncated: changes.len() > limit,
            changes: changes
                .into_iter()
                .take(limit)
                .map(|change| AccessFinding {
                    subject: change.subject,
                    direction: change.direction,
                })
                .collect(),
        }
    }

    pub fn changes_from(&self, prior: &Self) -> Vec<Change> {
        let earlier: BTreeMap<_, _> = prior
            .functions
            .iter()
            .map(|entry| (&entry.id, entry))
            .collect();
        let current: BTreeMap<_, _> = self
            .functions
            .iter()
            .map(|entry| (&entry.id, entry))
            .collect();
        let ids: BTreeSet<_> = earlier.keys().chain(current.keys()).copied().collect();
        let mut changes = Vec::new();
        for id in ids {
            match (earlier.get(id), current.get(id)) {
                (Some(earlier), Some(current)) => current.compare(earlier, &mut changes),
                (Some(_), None) => changes.push(Change::narrowed(
                    id,
                    ChangeMember::Function,
                    format!("function {id} removed"),
                )),
                (None, Some(_)) => changes.push(Change::widened(
                    id,
                    ChangeMember::Function,
                    format!("function {id} added"),
                )),
                (None, None) => unreachable!("ID came from a report"),
            }
        }
        changes
    }
}

impl fmt::Display for AccessReport {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(output, "Function access report v{}", self.report_version)?;
        writeln!(
            output,
            "Declaration digest: {}",
            self.declaration_digest.hex()
        )?;
        if !self.identities.is_empty() {
            writeln!(output)?;
        }
        for identity in &self.identities {
            writeln!(
                output,
                "Service identity {} (products: {} | functions: {})",
                identity.role,
                service_products(&identity.products, &identity.access_profiles),
                list(&identity.functions)
            )?;
        }
        for function in &self.functions {
            writeln!(output, "\nFunction {}", function.id)?;
            for fact in function.facts() {
                writeln!(output, "  {fact}")?;
            }
        }
        Ok(())
    }
}

impl FunctionAccess {
    pub fn id(&self) -> &LocalId {
        &self.id
    }

    fn from_function(
        function: &CompiledFunction,
        inventory: &BTreeMap<LocalId, CompiledConnection>,
        roles: &ServiceRoles,
    ) -> Self {
        let mut connections = manifest_connections(inventory, function);
        connections.sort_by(|left, right| left.name.cmp(&right.name));
        let roles_list = |ids: &[LocalId]| RoleCallers {
            roles: list_from_set(ids.iter().cloned().collect()),
        };
        Self {
            id: function.id.clone(),
            callers: Callers {
                page: function
                    .callers
                    .page
                    .as_ref()
                    .map(|page| roles_list(&page.roles)),
                machine: function
                    .callers
                    .machine
                    .as_ref()
                    .map(|machine| roles_list(&machine.roles)),
                public: function.callers.public,
                public_browse: function.callers.public_browse,
                webhook: function.callers.webhook.is_some(),
            },
            as_caller: product_names(&function.as_caller),
            as_service: function
                .as_service
                .as_ref()
                .map(|service| ServiceAuthority {
                    role: service.role.clone(),
                    products: product_names(&service.products),
                    access_profiles: service_access_profiles(
                        &service.role,
                        &service.products,
                        roles,
                    ),
                }),
            person_can_start_service_call: (function.callers.page.is_some()
                || function.callers.public)
                && function.as_service.is_some(),
            secrets: list_from_set(function.secrets.iter().cloned().collect()),
            connections,
            store: list_from_set(function.store.iter().cloned().collect()),
            limits: function.limits.clone(),
            outbound: Outbound {
                hosts: list_from_set(function.outbound.iter().cloned().collect()),
                enforced: false,
            },
        }
    }

    fn facts(&self) -> Vec<String> {
        let person_call = if self.person_can_start_service_call {
            "yes"
        } else {
            "no"
        };
        let (page_callers, service_initiation, per_caller_limit) = if self.callers.public {
            (
                "Public callers: anyone without sign-in".into(),
                format!("An unsigned visitor can start a call made as the service: {person_call}"),
                format!(
                    "Concurrent public calls (all visitors share one caller): {}",
                    self.limits.per_caller
                ),
            )
        } else {
            let page = caller_names(self.callers.page.as_ref(), "any signed-in person");
            (
                format!("Page callers: {page}"),
                format!("A person can start a call made as the service: {person_call}"),
                format!("Concurrent calls per caller: {}", self.limits.per_caller),
            )
        };
        let machine = caller_names(
            self.callers.machine.as_ref(),
            "default service caller client",
        );
        let service = self.as_service.as_ref().map_or_else(
            || "none".into(),
            |service| {
                format!(
                    "{} ({})",
                    service.role,
                    service_products(&service.products, &service.access_profiles)
                )
            },
        );
        let connections = self.connections.iter().map(connection_name);
        let mut facts = Vec::with_capacity(16);
        facts.push(page_callers);
        if self.callers.public {
            facts.push(if self.callers.public_browse {
                "Public browse lists: approved by the owner".into()
            } else {
                "Public browse lists: not approved".into()
            });
        }
        facts.extend([format!("Machine callers: {machine}")]);
        if self.callers.webhook {
            facts.push("Webhook callers: a sender Session verifies".into());
        }
        facts.extend([
            format!("As the person: {}", list(&self.as_caller)),
            format!("As the service: {service}"),
            service_initiation,
            format!("Secrets: {}", list(&self.secrets)),
            format!("Connections: {}", list(connections)),
        ]);
        if !self.store.is_empty() {
            facts.push(format!("Store collections: {}", list(&self.store)));
        }
        facts.push(format!("Timeout: {} s", self.limits.timeout_seconds));
        if let Some(stream) = &self.limits.stream {
            facts.push(format!(
                "Stream: idle {} s, at most {} s",
                stream.idle_seconds, stream.maximum_seconds
            ));
            let calls = if stream.product_calls { "yes" } else { "no" };
            facts.push(format!("Product calls for the whole stream: {calls}"));
        }
        facts.extend([
            format!("Body limit: {} bytes", self.limits.body_bytes),
            per_caller_limit,
            format!("Concurrent calls in all: {}", self.limits.total),
            format!(
                "Outbound hosts (declared, not enforced): {}",
                list(&self.outbound.hosts)
            ),
        ]);
        facts
    }

    pub fn summary(&self) -> String {
        format!("Function {} | {}", self.id, self.facts().join(" | "))
    }

    fn compare(&self, earlier: &Self, changes: &mut Vec<Change>) {
        compare_callers(
            &self.id,
            "page",
            earlier.callers.page.as_ref(),
            self.callers.page.as_ref(),
            changes,
        );
        compare_callers(
            &self.id,
            "machine",
            earlier.callers.machine.as_ref(),
            self.callers.machine.as_ref(),
            changes,
        );
        compare_flag(
            &self.id,
            ChangeMember::PublicCallers,
            "public callers",
            earlier.callers.public,
            self.callers.public,
            changes,
        );
        compare_flag(
            &self.id,
            ChangeMember::PublicBrowse,
            "public browse lists",
            earlier.callers.public_browse,
            self.callers.public_browse,
            changes,
        );
        compare_flag(
            &self.id,
            ChangeMember::WebhookCallers,
            "webhook callers",
            earlier.callers.webhook,
            self.callers.webhook,
            changes,
        );

        compare_set(
            &self.id,
            |product| ChangeMember::CallerProduct {
                product: product.clone(),
            },
            "person product",
            &earlier.as_caller,
            &self.as_caller,
            changes,
        );
        let roles = |authority: &Option<ServiceAuthority>| {
            authority
                .iter()
                .map(|authority| authority.role.clone())
                .collect::<Vec<_>>()
        };
        compare_set(
            &self.id,
            |role| ChangeMember::ServiceRole { role: role.clone() },
            "service role",
            &roles(&earlier.as_service),
            &roles(&self.as_service),
            changes,
        );
        let old_products = earlier
            .as_service
            .as_ref()
            .map_or(&[][..], |authority| &authority.products);
        let new_products = self
            .as_service
            .as_ref()
            .map_or(&[][..], |authority| &authority.products);
        compare_set(
            &self.id,
            |product| ChangeMember::ServiceProduct {
                product: product.clone(),
            },
            "service product",
            old_products,
            new_products,
            changes,
        );
        let old_profiles = service_profiles(earlier.as_service.as_ref());
        let new_profiles = service_profiles(self.as_service.as_ref());
        for (product, profile) in new_profiles.difference(&old_profiles) {
            changes.push(Change::widened(
                &self.id,
                ChangeMember::ServiceProfile {
                    product: (*product).clone(),
                    profile: (*profile).clone(),
                },
                format!(
                    "{} adds service access profile {profile} for {product}",
                    self.id
                ),
            ));
        }
        for (product, profile) in old_profiles.difference(&new_profiles) {
            changes.push(Change::narrowed(
                &self.id,
                ChangeMember::ServiceProfile {
                    product: (*product).clone(),
                    profile: (*profile).clone(),
                },
                format!(
                    "{} removes service access profile {profile} for {product}",
                    self.id
                ),
            ));
        }
        compare_flag(
            &self.id,
            ChangeMember::PersonStartedServiceCalls,
            "person-started service calls",
            earlier.person_can_start_service_call,
            self.person_can_start_service_call,
            changes,
        );
        compare_set(
            &self.id,
            |_| ChangeMember::Secret,
            "secret",
            &earlier.secrets,
            &self.secrets,
            changes,
        );
        let old_connections: Vec<_> = earlier.connections.iter().map(connection_name).collect();
        let connections: Vec<_> = self.connections.iter().map(connection_name).collect();
        compare_set(
            &self.id,
            |_| ChangeMember::Connection,
            "connection",
            &old_connections,
            &connections,
            changes,
        );
        compare_set(
            &self.id,
            |_| ChangeMember::StoreCollection,
            "store collection",
            &earlier.store,
            &self.store,
            changes,
        );
        let mut compare_limit = |name: &'static str, old: u32, current: u32| {
            if old != current {
                let member = ChangeMember::Limit {
                    name,
                    before: old,
                    after: current,
                };
                let detail = format!("{} changes {name} from {old} to {current}", self.id);
                changes.push(if old < current {
                    Change::widened(&self.id, member, detail)
                } else {
                    Change::narrowed(&self.id, member, detail)
                });
            }
        };
        let old = &earlier.limits;
        let current = &self.limits;
        compare_limit(
            "timeoutSeconds",
            old.timeout_seconds,
            current.timeout_seconds,
        );
        compare_limit("bodyBytes", old.body_bytes, current.body_bytes);
        compare_limit("concurrency.perCaller", old.per_caller, current.per_caller);
        compare_limit("concurrency.total", old.total, current.total);
        match (&old.stream, &current.stream) {
            (None, Some(_)) => changes.push(Change::widened(
                &self.id,
                ChangeMember::Stream,
                format!("{} adds limits.stream", self.id),
            )),
            (Some(_), None) => changes.push(Change::narrowed(
                &self.id,
                ChangeMember::Stream,
                format!("{} removes limits.stream", self.id),
            )),
            (Some(before), Some(after)) => {
                compare_limit(
                    "stream.idleSeconds",
                    before.idle_seconds,
                    after.idle_seconds,
                );
                compare_limit(
                    "stream.maximumSeconds",
                    before.maximum_seconds,
                    after.maximum_seconds,
                );
                compare_flag(
                    &self.id,
                    ChangeMember::StreamProductCalls,
                    "product calls for the whole stream",
                    before.product_calls,
                    after.product_calls,
                    changes,
                );
            }
            (None, None) => {}
        }
    }
}

fn product_names(products: &[ProductRef]) -> UniqueList<LocalId> {
    list_from_set(
        products
            .iter()
            .map(|product| product.name.clone())
            .collect(),
    )
}

fn service_access_profiles(
    role: &LocalId,
    products: &[ProductRef],
    roles: &ServiceRoles,
) -> BTreeMap<LocalId, UniqueList<LocalId>> {
    let role_profiles = &roles
        .get(role.as_str())
        .expect("resolved service role exists in service roles")
        .access_profiles;
    products
        .iter()
        .map(|product| {
            let profiles = role_profiles
                .get(product.role_key())
                .expect("resolved service role declares access profiles for each product")
                .iter()
                .map(|profile| {
                    LocalId::new(profile)
                        .expect("validated service role access profile is a local identifier")
                })
                .collect();
            (product.name.clone(), list_from_set(profiles))
        })
        .collect()
}

fn valid_service_profiles(
    products: &UniqueList<LocalId>,
    access_profiles: &BTreeMap<LocalId, UniqueList<LocalId>>,
) -> bool {
    !products.is_empty()
        && products.len() == access_profiles.len()
        && products.iter().all(|product| {
            access_profiles
                .get(product)
                .is_some_and(|profiles| !profiles.is_empty())
        })
}

fn service_profiles(authority: Option<&ServiceAuthority>) -> BTreeSet<(&LocalId, &LocalId)> {
    authority
        .into_iter()
        .flat_map(|authority| {
            authority
                .access_profiles
                .iter()
                .flat_map(|(product, profiles)| {
                    profiles.iter().map(move |profile| (product, profile))
                })
        })
        .collect()
}

fn service_products(
    products: &UniqueList<LocalId>,
    access_profiles: &BTreeMap<LocalId, UniqueList<LocalId>>,
) -> String {
    list(
        products
            .iter()
            .map(|product| match access_profiles.get(product) {
                Some(profiles) => format!("{product} [{}]", list(profiles)),
                None => product.to_string(),
            }),
    )
}

fn list_from_set<T: Eq + Hash>(items: BTreeSet<T>) -> UniqueList<T> {
    UniqueList::new(items.into_iter().collect()).expect("a set has no repeated entries")
}

fn list(items: impl IntoIterator<Item = impl fmt::Display>) -> String {
    let list = items
        .into_iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if list.is_empty() {
        "(none)".into()
    } else {
        list
    }
}

fn caller_names(callers: Option<&RoleCallers>, default: &str) -> String {
    match callers {
        None => "(none)".into(),
        Some(callers) if callers.roles.is_empty() => default.into(),
        Some(callers) => list(&callers.roles),
    }
}

fn connection_name(connection: &ManifestConnection) -> String {
    let kind = match connection.kind {
        ConnectionKind::Postgres => "postgres",
        ConnectionKind::Tcp => "tcp",
    };
    format!("{} ({kind})", connection.name)
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Change {
    direction: Direction,
    detail: String,
    // Preserve the v1 saved report verbatim. A baseline may carry arbitrary
    // prose, so only fresh comparisons can supply a structured subject.
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    subject: Option<ChangeSubject>,
}

/// Bounded owner evidence for a trusted comparison, separate from the saved report.
#[derive(Debug, Serialize)]
pub struct AccessEvidence {
    pub baseline: Digest,
    pub candidate: Digest,
    pub changes: Vec<AccessFinding>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct AccessFinding {
    pub subject: Option<ChangeSubject>,
    pub direction: Direction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeSubject {
    pub function: LocalId,
    pub member: ChangeMember,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ChangeMember {
    Function,
    PageCallers,
    MachineCallers,
    PublicCallers,
    WebhookCallers,
    PublicBrowse,
    AnySignedInPerson,
    DefaultMachine,
    PageRole {
        role: LocalId,
    },
    MachineRole {
        role: LocalId,
    },
    CallerProduct {
        product: LocalId,
    },
    ServiceProduct {
        product: LocalId,
    },
    ServiceRole {
        role: LocalId,
    },
    ServiceProfile {
        product: LocalId,
        profile: LocalId,
    },
    PersonStartedServiceCalls,
    Secret,
    Connection,
    StoreCollection,
    Limit {
        name: &'static str,
        before: u32,
        after: u32,
    },
    Stream,
    StreamProductCalls,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Widened,
    Narrowed,
}

impl Change {
    pub fn subject(&self) -> Option<&ChangeSubject> {
        self.subject.as_ref()
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }

    fn widened(id: &LocalId, member: ChangeMember, detail: String) -> Self {
        Self {
            direction: Direction::Widened,
            detail,
            subject: Some(ChangeSubject {
                function: id.clone(),
                member,
            }),
        }
    }

    fn narrowed(id: &LocalId, member: ChangeMember, detail: String) -> Self {
        Self {
            direction: Direction::Narrowed,
            detail,
            subject: Some(ChangeSubject {
                function: id.clone(),
                member,
            }),
        }
    }
}

impl fmt::Display for Change {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let direction = match self.direction {
            Direction::Widened => "widened",
            Direction::Narrowed => "narrowed",
        };
        write!(output, "{direction}: {}", self.detail)
    }
}

fn compare_set<T: fmt::Display + Ord>(
    id: &LocalId,
    member: impl Fn(&T) -> ChangeMember,
    name: &str,
    earlier: &[T],
    current: &[T],
    changes: &mut Vec<Change>,
) {
    let earlier: BTreeSet<_> = earlier.iter().collect();
    let current: BTreeSet<_> = current.iter().collect();
    for added in current.difference(&earlier) {
        changes.push(Change::widened(
            id,
            member(added),
            format!("{id} adds {name} {added}"),
        ));
    }
    for removed in earlier.difference(&current) {
        changes.push(Change::narrowed(
            id,
            member(removed),
            format!("{id} removes {name} {removed}"),
        ));
    }
}

fn compare_flag(
    id: &LocalId,
    member: ChangeMember,
    name: &str,
    earlier: bool,
    current: bool,
    changes: &mut Vec<Change>,
) {
    if earlier != current {
        changes.push(if current {
            Change::widened(id, member, format!("{id} admits {name}"))
        } else {
            Change::narrowed(id, member, format!("{id} no longer admits {name}"))
        });
    }
}

fn compare_callers(
    id: &LocalId,
    kind: &str,
    earlier: Option<&RoleCallers>,
    current: Option<&RoleCallers>,
    changes: &mut Vec<Change>,
) {
    match (earlier, current) {
        (None, Some(_)) | (Some(_), None) => {
            compare_flag(
                id,
                if kind == "page" {
                    ChangeMember::PageCallers
                } else {
                    ChangeMember::MachineCallers
                },
                &format!("{kind} callers"),
                earlier.is_some(),
                current.is_some(),
                changes,
            );
        }
        (Some(earlier), Some(current)) => {
            if kind == "page" && (earlier.roles.is_empty() || current.roles.is_empty()) {
                compare_flag(
                    id,
                    ChangeMember::AnySignedInPerson,
                    "any signed-in person",
                    earlier.roles.is_empty(),
                    current.roles.is_empty(),
                    changes,
                );
            } else {
                if kind == "machine" {
                    compare_flag(
                        id,
                        ChangeMember::DefaultMachine,
                        "the default service caller client",
                        earlier.roles.is_empty(),
                        current.roles.is_empty(),
                        changes,
                    );
                }
                compare_set(
                    id,
                    |role| {
                        if kind == "page" {
                            ChangeMember::PageRole { role: role.clone() }
                        } else {
                            ChangeMember::MachineRole { role: role.clone() }
                        }
                    },
                    &format!("{kind} role"),
                    &earlier.roles,
                    &current.roles,
                    changes,
                );
            }
        }
        (None, None) => {}
    }
}

fn read_report(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn check_unique_row_keys<'a>(
    document: &Document,
    list: &str,
    member: &str,
    keys: impl Iterator<Item = &'a LocalId>,
) -> Result<(), Report> {
    let mut seen = BTreeMap::new();
    for (index, key) in keys.enumerate() {
        if let Some(first) = seen.insert(key, index) {
            let mut diagnostic = document.diagnostic_at_value(
                Severity::Error,
                "config.duplicate-id",
                &format!("{list}/{index}/{member}"),
                &format!("This row repeats the `{member}` of an earlier row."),
                "Regenerate the comparison report with rstack service access-report --format json.",
            );
            document.add_related_value(
                &mut diagnostic,
                &format!("{list}/{first}/{member}"),
                "The first occurrence is here.",
            );
            return Err(Report::new(vec![diagnostic]));
        }
    }
    Ok(())
}

fn baseline_error(path: &Path, message: &str) -> Report {
    file_error(
        path,
        "rstack.service.access-report-baseline",
        message,
        "Use JSON from rstack service access-report --format json.",
    )
}

fn file_error(path: &Path, code: &str, message: &str, remedy: &str) -> Report {
    let mut diagnostic = Diagnostic::error(code, "", message, remedy);
    diagnostic.source = Some(Source {
        file: path.display().to_string(),
        line: None,
        column: None,
    });
    Report::new(vec![diagnostic])
}

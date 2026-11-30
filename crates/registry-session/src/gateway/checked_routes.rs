// SPDX-License-Identifier: Apache-2.0

use std::{collections::BTreeSet, io::Write, path::Path};

use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, LocalId, Report, Severity, Source};
use serde::Serialize;

use super::{
    checked_transport, finish_gateway_load, read_runtime_file, verify, GatewayError, GatewayRuntime,
};
use crate::config::{prefix_holds, ModuleConfig, ModuleProduct, RUNTIME_KIND, SESSION_PREFIX};

pub(crate) const API_VERSION: &str =
    "id.registrystack.org/formats/platform/session-checked-routes/v1alpha1";
pub(crate) const KIND: &str = "PlatformSessionCheckedRoutes";
pub(crate) const MAXIMUM_ENTRIES: usize = 64;

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CheckedRoutes {
    api_version: &'static str,
    kind: &'static str,
    routes: Vec<CheckedRoute>,
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckedRoute {
    id: LocalId,
    product: ModuleProduct,
    prefix: String,
    sign_ins: Vec<LocalId>,
}

#[derive(Clone, Copy)]
pub(super) enum Finding {
    Usage,
    PostureUsage,
    RuntimeUnavailable,
    RuntimeRefused,
    UnknownKey,
    Incomplete,
    Posture,
    Deferred,
    AssemblyUnavailable,
    AssemblySyntax,
    AssemblyMismatch,
    AssemblyProfile,
    ClusterInventory,
    RuntimeInventory,
    ReservedClusters,
    PublicOrigin,
    SessionSocket,
    TransportSettings,
    RuntimeFilters,
    Selection,
    Product,
    SourceModuleWithheld,
    CaseworkWithheld,
    Prefix,
    Overlap,
    Rewrite,
    SignIns,
    Output,
    Internal,
}

impl Finding {
    fn details(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Usage => ("arguments", "usage", "invalid checked-route invocation", "Supply --runtime-config, --verify-assembled and one or more --checked-route IDs with --emit-checked-routes."),
            Self::PostureUsage => ("arguments", "posture-usage", "invalid or conflicting posture", "Declare one supported posture consistent with the process posture."),
            Self::RuntimeUnavailable => ("runtime", "runtime-unavailable", "runtime input is unavailable", "Supply a readable runtime file owned by a trusted account."),
            Self::RuntimeRefused => ("runtime", "runtime-refused", "runtime input was refused", "Correct the authored runtime member and rerun the check."),
            Self::UnknownKey => ("runtime", "unknown-key", "runtime member is not supported", "Remove the unknown key or use a member from the runtime schema."),
            Self::Incomplete => ("runtime", "check-incomplete", "offline checking stopped at a deferred member", "Use literal values for members needed by the exporter."),
            Self::Posture => ("runtime", "development-loopback", "the runtime declares development loopback", "Use development posture only for a loopback development deployment."),
            Self::Deferred => ("runtime", "deferred", "route input is deferred", "Write the member literally in the runtime file."),
            Self::AssemblyUnavailable => ("assembly", "assembly-unavailable", "assembled input cannot be read", "Supply a readable assembled Envoy file."),
            Self::AssemblySyntax => ("assembly", "assembly-syntax", "assembled input cannot be parsed", "Correct the assembled Envoy document at the marked position."),
            Self::AssemblyMismatch => ("assembly", "assembly-mismatch", "assembly does not match the Session gateway contract", "Assemble the fragments from this runtime and verify the full Envoy configuration."),
            Self::AssemblyProfile => ("assembly", "transport-profile", "assembly is outside the checked transport profile", "Use the dedicated single-listener HTTPS assembly with closed TLS, filter and route wrappers, or use ordinary --verify-assembled without checked export."),
            Self::ClusterInventory => ("assembly", "cluster-inventory", "cluster inventory or destination is outside the checked transport profile", "Give each declared module and page its own single-endpoint STATIC cluster with connect_timeout: 2s and a distinct numeric IPv4 loopback socket. Supply exactly the referenced inventory."),
            Self::RuntimeInventory => ("runtime", "cluster-inventory", "a declared route lacks an exclusive upstream cluster name", "Give each module and page its own upstream.cluster name distinct from both generated Session clusters."),
            Self::ReservedClusters => ("assembly", "reserved-clusters", "a generated Session cluster is missing, repeated or altered", "Splice both complete generated Session clusters from this runtime, once each."),
            Self::PublicOrigin => ("runtime", "public-origin", "browser origin or authority is outside the checked transport profile", "Write a canonical HTTPS numeric IPv4 loopback publicOrigin and match or omit gateway.authority, or use ordinary --verify-assembled without checked export."),
            Self::SessionSocket => ("runtime", "session-socket", "Session sockets are outside the checked transport profile", "Configure one canonical numeric IPv4 loopback gateway service host and two distinct ports. Write each matching Session bind literally in canonical host:port form."),
            Self::TransportSettings => ("runtime", "transport-settings", "transport settings must be literal and use the checked HTTPS layout", "Write the listener and issuer settings literally. Use an HTTPS browser origin and HTTPS issuer endpoints, with loopback-plaintext or operator-controlled-upstream and private-address exposure."),
            Self::RuntimeFilters => ("runtime", "host-filters", "checked export admits no host filters", "Omit hostFilters and keepHostFilters or supply empty lists in a dedicated checked deployment. Use ordinary --verify-assembled for deployments that require host filters."),
            Self::Selection => ("arguments", "selection", "invalid, unknown, or repeated module selection", "Select one to 64 distinct declared module IDs."),
            Self::Product => ("runtime", "product", "selected module has no declared product", "Declare the module's product or omit the selection."),
            Self::SourceModuleWithheld => ("runtime", "source-module-withheld", "Session paired source delivery is withheld", "Remove sourceModule from the runtime file."),
            Self::CaseworkWithheld => ("runtime", "casework-withheld", "checked Casework route publication is withheld", "Omit the Casework module from the selection."),
            Self::Prefix => ("runtime", "prefix", "selected module path is outside the checked grammar", "Use a trailing-slash public path with ordinary ASCII segments outside the Session tree."),
            Self::Overlap => ("runtime", "overlap", "selected module overlaps another Session route", "Give the module a disjoint prefix tree."),
            Self::Rewrite => ("runtime", "rewrite", "selected module does not rewrite to the product root", "Set upstream.prefixRewrite to / and reassemble Envoy."),
            Self::SignIns => ("runtime", "sign-ins", "effective sign-in kinds cannot be established", "Declare one to 64 admitted sign-in kinds literally."),
            Self::Output => ("output", "output", "could not publish the checked declaration", "Discard the staged output and retry with a writable sink."),
            Self::Internal => ("output", "internal", "checked declaration could not be produced", "Discard the staged output and rerun the checker."),
        }
    }

    fn diagnostic(
        self,
        path: &str,
        original: Option<&Diagnostic>,
        severity: Severity,
    ) -> Diagnostic {
        let (artifact, code, message, action) = self.details();
        let mut diagnostic = Diagnostic::error(
            format!("session.checked-routes.{code}"),
            path,
            message,
            action,
        );
        diagnostic.artifact = Some(artifact.to_owned());
        diagnostic.severity = severity;
        let source = original.and_then(|diagnostic| diagnostic.source.as_ref());
        diagnostic.source = Some(Source {
            file: artifact.to_owned(),
            line: source.and_then(|source| source.line),
            column: source.and_then(|source| source.column),
        });
        diagnostic
    }
}

fn write_diagnostics(out: &mut dyn Write, diagnostics: Vec<Diagnostic>) -> std::io::Result<()> {
    out.write_all(Report::new(diagnostics).render_human().as_bytes())
}

/// Failures before the offline export can run.
pub enum CheckedCommandFailure {
    Usage,
    Posture,
    Internal,
}

impl CheckedCommandFailure {
    /// Report the failure without showing any parsed arguments.
    pub fn report(self, out: &mut dyn Write) -> u8 {
        let (finding, exit) = match self {
            Self::Usage => (Finding::Usage, 2),
            Self::Posture => (Finding::PostureUsage, 2),
            Self::Internal => (Finding::Internal, 3),
        };
        write_failure(out, finding, "/flags", exit)
    }
}

fn write_failure(out: &mut dyn Write, finding: Finding, path: &str, exit: u8) -> u8 {
    match write_diagnostics(out, vec![finding.diagnostic(path, None, Severity::Error)]) {
        Ok(()) => exit,
        Err(_) => 3,
    }
}

fn structural_runtime_path(original: &Diagnostic) -> String {
    let path = if original.code == "config.unknown-key" {
        original
            .path
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent)
    } else {
        &original.path
    };
    let mut parts = path.split('/').skip(1);
    let Some(root) = parts.next() else {
        return String::new();
    };
    match root {
        "modules" | "pages" => {
            let Some(index) = parts.next().and_then(|part| part.parse::<usize>().ok()) else {
                return format!("/{root}");
            };
            let row = format!("/{root}/{index}");
            match parts.next() {
                Some(
                    field @ ("id" | "prefix" | "product" | "sourceModule" | "signIns" | "signIn"
                    | "audience"),
                ) => format!("{row}/{field}"),
                Some("upstream") => match parts.next() {
                    Some(
                        field
                        @ ("prefixRewrite" | "cluster" | "keepHostFilters" | "timeoutSeconds"),
                    ) => format!("{row}/upstream/{field}"),
                    _ => format!("{row}/upstream"),
                },
                _ => row,
            }
        }
        "listener" => match parts.next() {
            Some(field @ ("bind" | "tlsTermination" | "networkExposure")) => {
                format!("/listener/{field}")
            }
            _ => "/listener".to_owned(),
        },
        "issuer" => match parts.next() {
            Some(
                field @ ("id"
                | "authorization"
                | "endSession"
                | "token"
                | "revocation"
                | "jwks"
                | "attemptTimeoutMilliseconds"),
            ) => format!("/issuer/{field}"),
            _ => "/issuer".to_owned(),
        },
        "gateway" => match parts.next() {
            Some(field @ ("authority" | "hostFilters")) => format!("/gateway/{field}"),
            Some("service") => match parts.next() {
                Some(field @ ("host" | "publicPort" | "checkPort")) => {
                    format!("/gateway/service/{field}")
                }
                _ => "/gateway/service".to_owned(),
            },
            _ => "/gateway".to_owned(),
        },
        "apiVersion" | "kind" | "publicOrigin" | "signIns" | "personAudience" | "checkListener"
        | "secretProviders" | "audit" | "session" | "me" | "rateLimits" => format!("/{root}"),
        _ => String::new(),
    }
}

fn safe_runtime_diagnostic(original: &Diagnostic) -> Diagnostic {
    let finding = match original.code.as_str() {
        "config.unknown-key" => Finding::UnknownKey,
        crate::config::SOURCE_MODULE_WITHHELD => Finding::SourceModuleWithheld,
        "platform.session-runtime.public-origin-not-canonical"
        | "platform.session-runtime.public-origin-not-origin"
        | "platform.session-runtime.development-origin-not-loopback" => Finding::PublicOrigin,
        "platform.session-runtime.plain-http-endpoint" if original.path == "/publicOrigin" => {
            Finding::PublicOrigin
        }
        "platform.session-runtime.plain-http-endpoint" => Finding::TransportSettings,
        "platform.session-runtime.public-bind"
        | "platform.session-runtime.check-public-bind"
        | "platform.session-runtime.check-listener-not-distinct"
        | "platform.session-runtime.gateway-ports-equal" => Finding::SessionSocket,
        "platform.session-runtime.source-module-upstream-shared"
        | "platform.session-runtime.upstream-missing" => Finding::RuntimeInventory,
        "platform.session-runtime.reserved-host-filter"
        | "platform.session-runtime.unknown-host-filter"
        | "platform.session-runtime.source-module-host-filters" => Finding::RuntimeFilters,
        "config.invalid-value" | "config.invalid-type"
            if original.path == "/publicOrigin" || original.path == "/gateway/authority" =>
        {
            Finding::PublicOrigin
        }
        "config.invalid-value" | "config.invalid-type"
            if matches!(
                original.path.as_str(),
                "/listener/bind"
                    | "/checkListener"
                    | "/gateway/service/host"
                    | "/gateway/service/publicPort"
                    | "/gateway/service/checkPort"
            ) =>
        {
            Finding::SessionSocket
        }
        "config.substitution-not-allowed" => Finding::Deferred,
        registry_platform_config::INCOMPLETE_CODE => Finding::Incomplete,
        "platform.posture.session-development-loopback" => Finding::Posture,
        _ => Finding::RuntimeRefused,
    };
    finding.diagnostic(
        &structural_runtime_path(original),
        Some(original),
        original.severity,
    )
}

fn gateway_failure(out: &mut dyn Write, error: GatewayError) -> u8 {
    let (diagnostics, exit) = match error {
        GatewayError::Config(error) if error.unavailable => {
            return write_failure(out, Finding::RuntimeUnavailable, "", 3)
        }
        GatewayError::Config(error) => {
            let mut diagnostics: Vec<_> = error
                .diagnostics
                .iter()
                .map(safe_runtime_diagnostic)
                .collect();
            if !diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == Severity::Error)
            {
                diagnostics.push(Finding::RuntimeRefused.diagnostic("", None, Severity::Error));
            }
            (diagnostics, 1)
        }
        GatewayError::Deferred(original) => {
            (original.iter().map(safe_runtime_diagnostic).collect(), 1)
        }
        GatewayError::AssembledSyntax(report) => (
            report
                .diagnostics()
                .iter()
                .map(|original| {
                    Finding::AssemblySyntax.diagnostic("", Some(original), Severity::Error)
                })
                .collect(),
            1,
        ),
        GatewayError::NoGatewayBlock | GatewayError::Refused(_) => {
            return write_failure(out, Finding::RuntimeRefused, "/gateway", 1)
        }
        GatewayError::Assembled(_) => {
            return write_failure(out, Finding::AssemblyMismatch, "/static_resources", 1)
        }
        GatewayError::Io { .. } => return write_failure(out, Finding::AssemblyUnavailable, "", 3),
        GatewayError::Differs(_) => return write_failure(out, Finding::Internal, "", 3),
    };
    match write_diagnostics(out, diagnostics) {
        Ok(()) => exit,
        Err(_) => 3,
    }
}

pub(super) fn checked_prefix(prefix: &str) -> bool {
    prefix.len() <= 256
        && !overlaps(prefix, SESSION_PREFIX)
        && prefix
            .strip_prefix('/')
            .and_then(|path| path.strip_suffix('/'))
            .is_some_and(|path| {
                path.split('/').all(|segment| {
                    !matches!(segment, "" | "." | "..")
                        && segment
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
                })
            })
}

pub(super) fn overlaps(first: &str, second: &str) -> bool {
    prefix_holds(first, second)
        || prefix_holds(second, first)
        || verify::lies_under(first, second)
        || verify::lies_under(second, first)
}

fn selected_modules<'a>(
    config: &'a crate::config::RuntimeConfig,
    selections: &[String],
) -> Result<Vec<(usize, &'a ModuleConfig)>, Box<Diagnostic>> {
    if !(1..=MAXIMUM_ENTRIES).contains(&selections.len()) {
        return Err(Box::new(Finding::Selection.diagnostic(
            "/flags/checked-route",
            None,
            Severity::Error,
        )));
    }
    let mut seen = BTreeSet::new();
    selections
        .iter()
        .enumerate()
        .map(|(position, selection)| {
            let refusal = || {
                Box::new(Finding::Selection.diagnostic(
                    &format!("/flags/checked-route/{position}"),
                    None,
                    Severity::Error,
                ))
            };
            let id = LocalId::new(selection.as_str()).map_err(|_| refusal())?;
            if !seen.insert(id.clone()) {
                return Err(refusal());
            }
            config
                .modules
                .iter()
                .enumerate()
                .find(|(_, module)| module.id == id)
                .ok_or_else(refusal)
        })
        .collect()
}

fn checked_routes(
    runtime: &GatewayRuntime,
    selections: &[String],
) -> Result<CheckedRoutes, Box<Diagnostic>> {
    let config = &runtime.loaded.config;
    let selected = selected_modules(config, selections)?;
    let at = |finding: Finding, path: &str| {
        let source = runtime.file.error_at(RUNTIME_KIND, "", path, "", "");
        Box::new(finding.diagnostic(path, Some(&source), Severity::Error))
    };
    let authored = runtime.file.authored_keys("/signIns");
    if runtime.file.defers("/signIns") || authored.len() != config.sign_ins.len() {
        return Err(at(Finding::SignIns, "/signIns"));
    }
    for kind in authored {
        let path = format!(
            "/signIns/{}",
            registry_platform_yaml::escape_pointer_segment(kind)
        );
        if config.sign_in(kind).is_none() || runtime.file.defers(&path) {
            let source = runtime.file.error_at(RUNTIME_KIND, "", &path, "", "");
            return Err(Box::new(Finding::SignIns.diagnostic(
                "/signIns",
                Some(&source),
                Severity::Error,
            )));
        }
    }

    let mut routes = Vec::with_capacity(selected.len());
    for (index, module) in selected {
        let row = format!("/modules/{index}");
        let product = module
            .product
            .ok_or_else(|| at(Finding::Product, &format!("{row}/product")))?;
        if product == ModuleProduct::Casework {
            return Err(at(Finding::CaseworkWithheld, &format!("{row}/product")));
        }
        if !checked_prefix(&module.prefix) {
            return Err(at(Finding::Prefix, &format!("{row}/prefix")));
        }
        let module_overlap = config
            .modules
            .iter()
            .enumerate()
            .any(|(other, route)| other != index && overlaps(&module.prefix, &route.prefix));
        if module_overlap
            || config
                .pages
                .iter()
                .any(|page| overlaps(&module.prefix, &page.prefix))
        {
            return Err(at(Finding::Overlap, &format!("{row}/prefix")));
        }
        if module
            .upstream
            .as_ref()
            .and_then(|upstream| upstream.prefix_rewrite.as_ref())
            .map(|rewrite| rewrite.as_str())
            != Some("/")
        {
            return Err(at(
                Finding::Rewrite,
                &format!("{row}/upstream/prefixRewrite"),
            ));
        }
        let sign_ins_path = format!("{row}/signIns");
        if runtime.file.defers_within(&sign_ins_path) {
            return Err(at(Finding::Deferred, &sign_ins_path));
        }
        let mut sign_ins = config
            .sign_ins
            .iter()
            .filter(|kind| module.admits(kind.id.as_str()))
            .map(|kind| kind.id.clone())
            .collect::<Vec<_>>();
        if !(1..=MAXIMUM_ENTRIES).contains(&sign_ins.len()) {
            return Err(at(Finding::SignIns, &sign_ins_path));
        }
        sign_ins.sort_unstable();
        routes.push(CheckedRoute {
            id: module.id.clone(),
            product,
            prefix: module.prefix.clone(),
            sign_ins,
        });
    }
    routes.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    Ok(CheckedRoutes {
        api_version: API_VERSION,
        kind: KIND,
        routes,
    })
}

/// Emit public route metadata from a single offline read and a verified assembly.
/// A caller must discard any staged standard output on nonzero exit.
pub fn emit_checked_routes(
    runtime_config: &Path,
    assembled: &Path,
    posture: DeclaredPosture,
    selections: &[String],
    output: &mut dyn Write,
    diagnostics: &mut dyn Write,
) -> u8 {
    let (file, check) = read_runtime_file(runtime_config, false, posture);
    if let Some(path) = checked_transport::ineligible_authored_transport(&file) {
        let source = file.error_at(RUNTIME_KIND, "", path, "", "");
        let diagnostic =
            Finding::TransportSettings.diagnostic(path, Some(&source), Severity::Error);
        return if write_diagnostics(diagnostics, vec![diagnostic]).is_ok() {
            1
        } else {
            3
        };
    }
    let runtime = match finish_gateway_load(file, check) {
        Ok(runtime) => runtime,
        Err(error) => return gateway_failure(diagnostics, error),
    };
    let warnings = runtime
        .diagnostics
        .iter()
        .map(safe_runtime_diagnostic)
        .collect::<Vec<_>>();
    if !warnings.is_empty() && write_diagnostics(diagnostics, warnings).is_err() {
        return 3;
    }
    let sockets = match checked_transport::runtime_sockets(&runtime) {
        Ok(sockets) => sockets,
        Err((finding, path)) => return write_failure(diagnostics, finding, &path, 1),
    };
    let expected = match verify::Expected::new(&runtime.loaded.config) {
        Ok(expected) => expected,
        Err(error) => return gateway_failure(diagnostics, error),
    };
    let document = match verify::read_assembly(assembled) {
        Ok(document) => document,
        Err(GatewayError::Assembled(_)) => {
            return write_failure(diagnostics, Finding::AssemblyProfile, "", 1)
        }
        Err(error) => return gateway_failure(diagnostics, error),
    };
    let strip_matching_port = runtime
        .loaded
        .config
        .public_origin
        .to_url()
        .port()
        .is_none();
    if let Err((finding, path)) =
        checked_transport::verify_profile(&expected, &document, sockets, strip_matching_port)
    {
        return write_failure(diagnostics, finding, &path, 1);
    }
    if let Err(error) = verify::verify_document(&expected, &document) {
        return match error {
            GatewayError::Assembled(_) => write_failure(
                diagnostics,
                Finding::AssemblyProfile,
                "/static_resources",
                1,
            ),
            error => gateway_failure(diagnostics, error),
        };
    }
    let declaration = match checked_routes(&runtime, selections) {
        Ok(declaration) => declaration,
        Err(finding) => {
            return if write_diagnostics(diagnostics, vec![*finding]).is_ok() {
                1
            } else {
                3
            }
        }
    };
    let Ok(mut bytes) = serde_json::to_vec_pretty(&declaration) else {
        return write_failure(diagnostics, Finding::Internal, "", 3);
    };
    bytes.push(b'\n');
    if output
        .write_all(&bytes)
        .and_then(|()| output.flush())
        .is_err()
    {
        return write_failure(diagnostics, Finding::Output, "", 3);
    }
    0
}

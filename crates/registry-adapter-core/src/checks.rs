// SPDX-License-Identifier: Apache-2.0

//! The pure authoring checks over parsed artifacts. No I/O: every check takes parsed
//! values and returns [`registry_platform_yaml::Diagnostic`]s carrying
//! closed `adapter.*` codes. Accept and reject behavior is pinned by the
//! tests of this module.

use crate::auth::{is_reserved_header_name, EndpointAuthentication, RuntimeCredential};
use crate::diagnostics::{finding, CheckCode};
use crate::envelope::SlotForm;
use crate::fixture::{AdapterFixture, Intercept};
use crate::job::{job_finding, JobCode, MAXIMUM_POSTGRES_QUERY_PARAMETERS, POLL_DECODER_NAMES};
use crate::model::{ComponentKind, Expression, HttpMethod, SendComponent};
use crate::pack::{AdapterPack, GraphQlOperationKind, SourceRouteDecl};
use crate::profile::{
    resolve_problem, AdapterProfile, EnvelopeTemplate, ProfileOperation, MAX_PROBLEM_DATA_FIELDS,
    READ_REQUEST_SLOTS, SLOT_PROBLEM_CODE, SLOT_PROBLEM_DATA, SLOT_PROBLEM_ERRORS, SLOT_RECORD,
    SLOT_RECORDS, SLOT_STATUS_EXPIRES_AT, SLOT_STATUS_LINK,
};
use crate::project::{AdapterProject, BindingAsyncCompletion};
use crate::route::{
    effective_clause_redelivery_policy, IdempotentConsumerStep, Step, TemplateParameterType,
    ToParameters, RESUME_PROPERTY_PREFIX,
};
use crate::runtime::AdapterRuntimeConfig;
use jsonpath_rust::parser::model::{Segment, Selector};
use jsonpath_rust::parser::parse_json_path;
use registry_platform_httputil::destination::{
    is_script_visible_response_header_name, is_script_writable_request_header_name,
    MAX_DESTINATION_OPERATION_TIMEOUT, MAX_DESTINATION_REQUEST_HEADERS,
};
use registry_platform_httputil::select::{select_destination, TransportClass};
use registry_platform_yaml::{Diagnostic, Digest, ExternalId, UniqueList};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The deepest `direct:` call chain the graph may form.
pub const MAX_DIRECT_DEPTH: usize = 16;

/// The longest one facade or job outbound attempt may take, in milliseconds. Evidence uses its own finite
/// acquisition deadline and may select a longer or shorter attempt within the
/// remaining acquisition budget.
pub const MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 10_000;
/// The most source identifiers one successful write step may checkpoint.
pub const MAXIMUM_RESUME_BINDINGS_PER_STEP: usize = 16;
/// The longest RFC 9535 selector accepted for a resume binding.
pub const MAXIMUM_RESUME_SELECTOR_BYTES: usize = 4_096;
const _: () = assert!(
    MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS == MAX_DESTINATION_OPERATION_TIMEOUT.as_millis() as u64
);

/// The largest response body one outbound send may take in, in bytes: the
/// ceiling an endpoint's `maximumResponseBytes` may not exceed.
pub const MAXIMUM_RESPONSE_BYTES: u64 = 1_048_576;

/// The headers the rest consumer places on the exchange before a route
/// runs; a route reads them, never writes them. Lowercase; names
/// compare without case.
const FACADE_INPUT_HEADERS: &[&str] = &["idempotency-key", "pagesize", "recordid", "recordtype"];

/// The headers the engine itself places on the exchange; a route reads
/// them, never writes them. Lowercase; names compare without case.
const ENGINE_HEADERS: &[&str] = &[
    "camelduplicatemessage",
    "camelexceptioncaught",
    "camelfiltermatched",
    "camelhttpresponsecode",
];

/// Camel collection metadata is carried as exchange properties, not headers.
/// Names are case-sensitive because exchange property lookup is case-sensitive.
const ENGINE_EXCHANGE_PROPERTIES: &[&str] = &[
    "CamelLoopIndex",
    "CamelLoopSize",
    "CamelSplitComplete",
    "CamelSplitIndex",
    "CamelSplitResult",
    "CamelSplitSize",
];

/// Whether the name is collection metadata the engine places in exchange
/// properties. A route may read these values but may not manufacture or
/// remove them.
#[must_use]
pub fn is_engine_exchange_property_name(name: &str) -> bool {
    ENGINE_EXCHANGE_PROPERTIES.contains(&name)
}

/// Whether a route may write or remove the exchange property. The one
/// Adapter-prefixed output property remains writable by contract; Camel's
/// collection metadata never is.
#[must_use]
pub fn is_route_unwritable_property_name(name: &str) -> bool {
    is_engine_exchange_property_name(name)
        || (name.starts_with("Adapter") && name != "AdapterNextContinuation")
}

/// Whether a route may write (set or remove) the named header, the one
/// predicate over the reserved names (`RESERVED_HEADER_NAMES`, whose
/// `proxy-` prefix rule includes `Proxy-Authorization`), the
/// engine-owned header prefixes, and the facade inputs. The port table's
/// `setHeader` row is the write contract: a `Camel`- or
/// `Adapter`-prefixed engine header and every credential header refuse,
/// both prefixes compared without case, so a route cannot invent a name
/// either prefix owns even when the engine never places it.
#[must_use]
pub fn is_route_unwritable_header_name(name: &str) -> bool {
    crate::auth::is_reserved_header_name(name)
        || is_facade_input_header_name(name)
        || is_engine_header_name(name)
        || name
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("adapter"))
}

/// Whether a header name is one the engine places on the exchange, by
/// Camel's `Camel`/`camel` prefix rule (`DefaultHeaderFilterStrategy`'s
/// `CAMEL_FILTER_STARTS_WITH`, compared without case). The response
/// allowlist refuses these (an upstream never writes one) and the
/// route-write rule extends the refusal to the engine's own
/// `Adapter` prefix.
#[must_use]
pub fn is_engine_header_name(name: &str) -> bool {
    name.get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("camel"))
}

/// Whether a header name is a facade input the rest consumer places on
/// the exchange under a closed name, compared without
/// case. A route reads one; a route write and a `responseHeaders`
/// entry refuse.
#[must_use]
pub fn is_facade_input_header_name(name: &str) -> bool {
    FACADE_INPUT_HEADERS.contains(&name.to_ascii_lowercase().as_str())
}

/// Whether a route may read the named header: a facade input, an
/// engine-placed header, a response header some endpoint allowlist
/// declares, or a header an earlier step of the same body set.
fn is_header_read_known(name: &str, placed: &HashSet<String>, allowlist: &HashSet<String>) -> bool {
    let lower = name.to_ascii_lowercase();
    FACADE_INPUT_HEADERS.contains(&lower.as_str())
        || ENGINE_HEADERS.contains(&lower.as_str())
        || placed.contains(lower.as_str())
        || allowlist.contains(lower.as_str())
}

/// The valid placeholder references of a route or template text:
/// `(name, optional)` pairs for every `{{name}}` and `{{?name}}`. Any other
/// text passes through. The null form `{{??name}}` is an envelope form
/// only; here it is not a placeholder.
#[must_use]
pub fn placeholders(text: &str) -> Vec<(String, bool)> {
    scan_placeholders(text, false)
        .into_iter()
        .map(|(name, form)| (name, form == SlotForm::Optional))
        .collect()
}

/// The valid placeholder references of an envelope text, in all three
/// forms: required `{{name}}`, optional `{{?name}}`, and null
/// `{{??name}}`.
#[must_use]
pub fn envelope_placeholders(text: &str) -> Vec<(String, SlotForm)> {
    scan_placeholders(text, true)
}

fn scan_placeholders(text: &str, allow_null: bool) -> Vec<(String, SlotForm)> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] == b'{' && bytes[index + 1] == b'{' {
            if let Some(close) = text[index..].find("}}") {
                let (name, form) = split_slot_form(&text[index + 2..index + close], allow_null);
                if is_placeholder_name(name) {
                    found.push((name.to_string(), form));
                    index += close + 2;
                    continue;
                }
            }
        }
        index += 1;
    }
    found
}

/// Splits a placeholder's inner text into its name and form.
pub(crate) fn split_slot_form(inner: &str, allow_null: bool) -> (&str, SlotForm) {
    if allow_null {
        if let Some(name) = inner.strip_prefix("??") {
            return (name, SlotForm::Null);
        }
    }
    match inner.strip_prefix('?') {
        Some(name) => (name, SlotForm::Optional),
        None => (inner, SlotForm::Required),
    }
}

/// Whether a route or template text carries a `{{` that opens neither a
/// valid required nor a valid optional placeholder.
#[must_use]
pub fn has_malformed_placeholder(text: &str) -> bool {
    has_malformed(text, false)
}

/// Whether an envelope text carries a `{{` that opens none of the three
/// valid placeholder forms.
#[must_use]
pub fn has_malformed_envelope_placeholder(text: &str) -> bool {
    has_malformed(text, true)
}

fn has_malformed(text: &str, allow_null: bool) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] == b'{' && bytes[index + 1] == b'{' {
            if let Some(close) = text[index..].find("}}") {
                let (name, _) = split_slot_form(&text[index + 2..index + close], allow_null);
                if is_placeholder_name(name) {
                    index += close + 2;
                    continue;
                }
            }
            return true;
        }
        index += 1;
    }
    false
}

/// The character set a placeholder name may carry.
/// Whether a placeholder text is a valid `{{name}}` name: an ASCII
/// alphabetic lead and alphanumeric, `_`, or `-` thereafter. Public so the
/// envelope-template parse shares one name rule with the scanner.
pub fn is_placeholder_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|rest| rest.is_ascii_alphanumeric() || rest == '_' || rest == '-')
}

/// The artifacts one deployment composes, passed together to the
/// cross-artifact checks.
pub struct Workspace<'a> {
    pub profile: &'a AdapterProfile,
    pub pack: &'a AdapterPack,
    pub project: &'a AdapterProject,
    pub runtime: Option<&'a AdapterRuntimeConfig>,
    pub fixtures: &'a [AdapterFixture],
}

/// The route bodies a `direct:` name resolves to, keyed by the route's
/// `from` URI as Camel connects routes: a pack route by its from name, a
/// template by its id, and an instantiation by its route id (its from
/// becomes `direct:<routeId>`).
fn route_bodies<'a>(
    pack: &'a AdapterPack,
    project: &'a AdapterProject,
) -> HashMap<&'a str, &'a [Step]> {
    let mut bodies: HashMap<&str, &[Step]> = HashMap::new();
    for route in &pack.routes {
        bodies.insert(route.from.uri.id.as_str(), route.steps.as_slice());
    }
    for template in &pack.route_templates {
        bodies.insert(template.id.as_str(), template.steps.as_slice());
    }
    for instantiated in &project.templated_routes {
        if let Some(template) = pack
            .route_templates
            .get(instantiated.route_template.as_str())
        {
            bodies.insert(instantiated.route_id.as_str(), template.steps.as_slice());
        }
    }
    bodies
}

/// The route bodies a binding's route reference resolves to, keyed by the
/// declared id: a pack route by its id, a template by its id, and an
/// instantiation by its route id.
fn route_bodies_by_id<'a>(
    pack: &'a AdapterPack,
    project: &'a AdapterProject,
) -> HashMap<&'a str, &'a [Step]> {
    let mut bodies: HashMap<&str, &[Step]> = HashMap::new();
    for route in &pack.routes {
        bodies.insert(route.id.as_str(), route.steps.as_slice());
    }
    for template in &pack.route_templates {
        bodies.insert(template.id.as_str(), template.steps.as_slice());
    }
    for instantiated in &project.templated_routes {
        if let Some(template) = pack
            .route_templates
            .get(instantiated.route_template.as_str())
        {
            bodies.insert(instantiated.route_id.as_str(), template.steps.as_slice());
        }
    }
    bodies
}

/// The authored pointer prefix of every route body a `direct:` can
/// reach: a pack route carries `/routes/{from}`, the name Camel
/// connects it by, and a template and the instantiations whose body it
/// authors carry the template's own `/routeTemplates/{index}`, because
/// a template body is authored once and its defects report there.
fn authored_body_prefixes<'a>(
    pack: &'a AdapterPack,
    project: &'a AdapterProject,
) -> HashMap<&'a str, String> {
    let mut prefixes: HashMap<&str, String> = pack
        .routes
        .iter()
        .map(|route| {
            (
                route.from.uri.id.as_str(),
                format!("/routes/{}", route.from.uri.id.as_str()),
            )
        })
        .collect();
    for (index, template) in pack.route_templates.iter().enumerate() {
        prefixes.insert(template.id.as_str(), format!("/routeTemplates/{index}"));
    }
    for instantiated in &project.templated_routes {
        if let Some(index) = pack
            .route_templates
            .iter()
            .position(|template| template.id.as_str() == instantiated.route_template.as_str())
        {
            prefixes.insert(
                instantiated.route_id.as_str(),
                format!("/routeTemplates/{index}"),
            );
        }
    }
    prefixes
}

/// Run every check over one composed workspace.
#[must_use]
pub fn check_workspace(workspace: &Workspace<'_>) -> Vec<Diagnostic> {
    check_workspace_with_mappings(workspace, &[])
}

/// Count only references obtained by verifying the deployment's selected mappings.
#[must_use]
pub fn check_workspace_with_mappings(
    workspace: &Workspace<'_>,
    tables: &[&str],
) -> Vec<Diagnostic> {
    check_workspace_inner(workspace, Some(tables))
}

/// When a selected mapping could not be verified, defer only the unused-table
/// finding. A verified empty set of references still requires a full check.
#[must_use]
pub fn check_workspace_structure(workspace: &Workspace<'_>) -> Vec<Diagnostic> {
    check_workspace_inner(workspace, None)
}

fn check_workspace_inner(workspace: &Workspace<'_>, tables: Option<&[&str]>) -> Vec<Diagnostic> {
    let mut findings = check_profile(workspace.profile);
    findings.extend(check_pack_inner(workspace.pack, tables));
    findings.extend(check_routes(workspace.pack, workspace.project));
    findings.extend(check_job_boundaries(workspace.pack, workspace.project));
    findings.extend(problem_data_route_faults(
        workspace.profile,
        workspace.pack,
        workspace.project,
    ));
    findings.extend(check_project(workspace));
    findings.extend(crate::result_schema::check_envelope_derivation(
        workspace.profile,
        workspace.project,
    ));
    if let Some(runtime) = workspace.runtime {
        findings.extend(check_runtime(workspace, runtime));
    }
    findings.extend(check_fixtures(workspace));
    findings
}

/// Profile checks: envelope
/// grammar, the closed slot vocabulary, and the result, record, and code
/// slots.
#[must_use]
pub fn check_profile(profile: &AdapterProfile) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for (index, operation) in profile.operations.iter().enumerate() {
        let prefix = format!("/operations/{index}");
        if let Some(fault) = origin_relative_path_fault(&operation.path) {
            findings.push(finding(
                CheckCode::ProfileInvalidPath,
                &format!("{prefix}/path"),
                fault,
                "Author the path origin-relative: a leading slash, no scheme, authority, backslash, query, or fragment, and no `..` segment in any spelling.",
            ));
        }
        findings.extend(facade_path_parameter_checks(
            &prefix,
            &operation.path,
            &operation.path_parameters,
        ));
        findings.extend(record_parameter_checks(&prefix, operation));
        findings.extend(envelope_checks(&prefix, &operation.response_envelope));
        if let Some(item) = &operation.item_envelope {
            findings.extend(item_envelope_checks(
                &format!("{prefix}/itemEnvelope"),
                item,
            ));
        }
        if !(operation.response_envelope.mentions(SLOT_RECORD)
            || operation.response_envelope.mentions(SLOT_RECORDS))
        {
            findings.push(finding(
                CheckCode::ProfileResponseEnvelopeMissingResultSlot,
                &prefix,
                "the response envelope names no result slot",
                "Place the record or records slot where the route result lands.",
            ));
        }
        if operation.read_only && !matches!(operation.method, HttpMethod::Get | HttpMethod::Post) {
            findings.push(finding(
                CheckCode::ProfileReadOnlyMethod,
                &format!("{prefix}/readOnly"),
                "readOnly names a method other than GET or POST",
                "Declare readOnly only on a GET or POST operation; a read over POST carries its request in a body.",
            ));
        }
        if operation.is_read() {
            findings.extend(read_request_checks(&prefix, operation));
        } else {
            findings.extend(request_envelope_checks(&prefix, operation));
        }
        if let Some(pagination) = &operation.pagination {
            if let Some(default) = pagination.page_size_default {
                if !(pagination.page_size_minimum.get()..=pagination.page_size_maximum.get())
                    .contains(&default.get())
                {
                    findings.push(finding(
                        CheckCode::ProfilePageSizeDefaultOutOfBounds,
                        &format!("{prefix}/pagination/pageSizeDefault"),
                        "the default page size lies outside the declared bounds",
                        "Declare a pageSizeDefault between pageSizeMinimum and pageSizeMaximum.",
                    ));
                }
            }
        }
    }
    findings.extend(envelope_checks(
        "/problemEnvelope",
        &profile.problem_envelope,
    ));
    if !profile.problem_envelope.mentions(SLOT_PROBLEM_CODE) {
        findings.push(finding(
            CheckCode::ProfileProblemEnvelopeMissingCodeSlot,
            "/problemEnvelope",
            "the problem envelope carries no {{problemCode}} slot",
            "Place the problemCode slot in the problem envelope.",
        ));
    }
    let data_slots: Vec<SlotForm> = envelope_placeholders(profile.problem_envelope.text())
        .into_iter()
        .filter_map(|(name, form)| (name == SLOT_PROBLEM_DATA).then_some(form))
        .collect();
    let declares_data = profile
        .problems
        .iter()
        .any(|problem| problem.data_fields.is_some());
    match (declares_data, data_slots.as_slice()) {
        (true, []) => findings.push(finding(
            CheckCode::ProfileProblemDataSlotMissing,
            "/problemEnvelope",
            "a problem declares data fields but the problem envelope carries no problemData slot",
            "Place one optional {{?problemData}} whole-value slot in the problem envelope.",
        )),
        (false, []) => {}
        (false, _) => findings.push(finding(
            CheckCode::ProfileProblemDataSlotUnused,
            "/problemEnvelope",
            "the problem envelope carries problemData but no problem declares data fields",
            "Remove the problemData slot, or declare the closed fields a problem may disclose.",
        )),
        (true, [SlotForm::Optional]) => {}
        (true, _) => findings.push(finding(
            CheckCode::ProfileProblemDataSlotForm,
            "/problemEnvelope",
            "problemData is not one optional whole-value slot",
            "Place problemData once as {{?problemData}} so unrelated failures may omit it.",
        )),
    }
    let error_slots: Vec<SlotForm> = envelope_placeholders(profile.problem_envelope.text())
        .into_iter()
        .filter_map(|(name, form)| (name == SLOT_PROBLEM_ERRORS).then_some(form))
        .collect();
    if !matches!(error_slots.as_slice(), [] | [SlotForm::Optional]) {
        findings.push(finding(
            CheckCode::ProfileProblemErrorsSlotForm,
            "/problemEnvelope",
            "problemErrors is not one optional whole-value slot",
            "Place problemErrors once as {{?problemErrors}} so only field-validation failures carry it.",
        ));
    }
    findings.extend(problems_faults(profile));
    findings
}

/// The problems-list faults: a class listed by two entries refuses at the later entry, and
/// a class of the closed hierarchy resolving to no entry refuses at the
/// list. Closest match resolves a class to the entry whose declared class
/// is nearest, so declaring a root covers its whole branch, and a
/// narrower entry overrides a declared parent; uncatchable and facade
/// classes resolve like every other class.
fn problems_faults(profile: &AdapterProfile) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let mut listed: HashMap<&str, usize> = HashMap::new();
    for (index, problem) in profile.problems.iter().enumerate() {
        if let Some(fields) = &problem.data_fields {
            if fields.is_empty() {
                findings.push(finding(
                    CheckCode::ProfileProblemDataFieldsEmpty,
                    &format!("/problems/{index}/dataFields"),
                    "the problem data field declaration is empty",
                    "Remove dataFields, or declare every field the optional problem data object carries.",
                ));
            }
            if fields.len() > MAX_PROBLEM_DATA_FIELDS {
                findings.push(finding(
                    CheckCode::ProfileProblemDataFieldsTooMany,
                    &format!("/problems/{index}/dataFields"),
                    "the problem declares more data fields than the bound",
                    "Keep at most 16 required scalar fields.",
                ));
            }
            let mut names = HashSet::new();
            for (field_index, field) in fields.iter().enumerate() {
                if !names.insert(field.name.as_str()) {
                    findings.push(finding(
                        CheckCode::ProfileProblemDataFieldDuplicate,
                        &format!("/problems/{index}/dataFields/{field_index}/name"),
                        "a problem data field repeats a name",
                        "Declare each problem data field name once.",
                    ));
                }
                if !field.required {
                    findings.push(finding(
                        CheckCode::ProfileProblemDataFieldOptional,
                        &format!("/problems/{index}/dataFields/{field_index}/required"),
                        "a problem data field is not required",
                        "Set required to true; the whole problemData object is optional, but every emitted field is required.",
                    ));
                }
            }
        }
        for class in problem.classes.iter() {
            if listed.insert(class.class(), index).is_some() {
                findings.push(finding(
                    CheckCode::ProfileProblemClassDuplicate,
                    &format!("/problems/{index}/classes"),
                    "a problem lists a class another problem already answers",
                    "Answer each error class with exactly one problem; a narrower class overrides a declared parent.",
                ));
            }
        }
    }
    if crate::model::ErrorClass::ALL.iter().any(|class| {
        !profile.problems.iter().any(|problem| {
            problem
                .classes
                .iter()
                .any(|declared| class.is_within(*declared))
        })
    }) {
        findings.push(finding(
            CheckCode::ProfileProblemClassUnresolved,
            "/problems",
            "an error class of the closed hierarchy resolves to no problem",
            "Declare the class, or a parent of it, in exactly one problem's classes; uncatchable and facade classes map like every other class.",
        ));
    }
    findings
}

/// A throwException data expression reachable from a project binding may
/// only target a problem that declares its exact closed data fields. Pack
/// templates are reusable across profiles, so an unbound template does not
/// constrain a project that cannot dispatch to it.
fn problem_data_route_faults(
    profile: &AdapterProfile,
    pack: &AdapterPack,
    project: &AdapterProject,
) -> Vec<Diagnostic> {
    type AuthoredBody<'a> = (&'a [Step], String);

    // A binding resolves pack routes by route id and instantiated routes by
    // their concrete id. Raw templates deliberately stay absent: binding one
    // has its own project finding and must not cascade into route semantics.
    let mut binding_bodies: HashMap<&str, AuthoredBody<'_>> = HashMap::new();
    for (index, route) in pack.routes.iter().enumerate() {
        binding_bodies.insert(
            route.id.as_str(),
            (route.steps.as_slice(), format!("/routes/{index}")),
        );
    }

    // Direct sends resolve by a route's from id, a raw template id, or an
    // instantiated route id. Each resolved body retains the list index where
    // its steps were authored so diagnostics are exact RFC 6901 pointers.
    let mut direct_bodies: HashMap<&str, AuthoredBody<'_>> = HashMap::new();
    for (index, route) in pack.routes.iter().enumerate() {
        direct_bodies.insert(
            route.from.uri.id.as_str(),
            (route.steps.as_slice(), format!("/routes/{index}")),
        );
    }
    for (index, template) in pack.route_templates.iter().enumerate() {
        direct_bodies.insert(
            template.id.as_str(),
            (
                template.steps.as_slice(),
                format!("/routeTemplates/{index}"),
            ),
        );
    }
    for instantiated in &project.templated_routes {
        if let Some((index, template)) = pack
            .route_templates
            .iter()
            .enumerate()
            .find(|(_, template)| template.id.as_str() == instantiated.route_template.as_str())
        {
            let authored = (
                template.steps.as_slice(),
                format!("/routeTemplates/{index}"),
            );
            binding_bodies.insert(instantiated.route_id.as_str(), authored.clone());
            direct_bodies.insert(instantiated.route_id.as_str(), authored);
        }
    }

    fn inspect(
        profile: &AdapterProfile,
        steps: &[Step],
        prefix: &str,
        direct_bodies: &HashMap<&str, AuthoredBody<'_>>,
        visited: &mut HashSet<String>,
        findings: &mut Vec<Diagnostic>,
    ) {
        if !visited.insert(prefix.to_string()) {
            return;
        }
        inspect_throw_data(profile, steps, &format!("{prefix}/steps"), findings);

        let mut targets = Vec::new();
        collect_direct_targets(steps, &mut targets);
        for target in targets {
            if let Some((target_steps, target_prefix)) = direct_bodies.get(target) {
                inspect(
                    profile,
                    target_steps,
                    target_prefix,
                    direct_bodies,
                    visited,
                    findings,
                );
            }
        }
    }

    /// Inspect throw sites with paths over the externally tagged `Step`
    /// wire shape. The general step walker intentionally exposes relative
    /// authoring paths, whereas a diagnostic path must name every enum tag.
    fn inspect_throw_data(
        profile: &AdapterProfile,
        steps: &[Step],
        steps_prefix: &str,
        findings: &mut Vec<Diagnostic>,
    ) {
        for (index, step) in steps.iter().enumerate() {
            let at = format!("{steps_prefix}/{index}");
            match step {
                Step::ThrowException(throw)
                    if throw.data.is_some()
                        && resolve_problem(profile, throw.exception_type)
                            .is_none_or(|problem| problem.data_fields.is_none()) =>
                {
                    findings.push(finding(
                        CheckCode::RouteThrowExceptionDataUndeclared,
                        &format!("{at}/throwException/data"),
                        "throwException emits data for a problem with no declared data fields",
                        "Declare the selected problem's required scalar dataFields, or remove the data expression.",
                    ));
                }
                Step::Choice(choice) => {
                    for (when_index, when) in choice.when.iter().enumerate() {
                        inspect_throw_data(
                            profile,
                            &when.steps,
                            &format!("{at}/choice/when/{when_index}/steps"),
                            findings,
                        );
                    }
                    if let Some(otherwise) = &choice.otherwise {
                        inspect_throw_data(
                            profile,
                            &otherwise.steps,
                            &format!("{at}/choice/otherwise/steps"),
                            findings,
                        );
                    }
                }
                Step::Filter(filter) => inspect_throw_data(
                    profile,
                    &filter.steps,
                    &format!("{at}/filter/steps"),
                    findings,
                ),
                Step::Split(split) => inspect_throw_data(
                    profile,
                    &split.steps,
                    &format!("{at}/split/steps"),
                    findings,
                ),
                Step::Loop(loop_step) => inspect_throw_data(
                    profile,
                    &loop_step.steps,
                    &format!("{at}/loop/steps"),
                    findings,
                ),
                Step::CircuitBreaker(breaker) => {
                    inspect_throw_data(
                        profile,
                        &breaker.steps,
                        &format!("{at}/circuitBreaker/steps"),
                        findings,
                    );
                    if let Some(fallback) = &breaker.on_fallback {
                        inspect_throw_data(
                            profile,
                            &fallback.steps,
                            &format!("{at}/circuitBreaker/onFallback/steps"),
                            findings,
                        );
                    }
                }
                Step::Throttle(throttle) => inspect_throw_data(
                    profile,
                    &throttle.steps,
                    &format!("{at}/throttle/steps"),
                    findings,
                ),
                Step::IdempotentConsumer(idempotent) => inspect_throw_data(
                    profile,
                    &idempotent.steps,
                    &format!("{at}/idempotentConsumer/steps"),
                    findings,
                ),
                Step::OnException(clause) => inspect_throw_data(
                    profile,
                    &clause.steps,
                    &format!("{at}/onException/steps"),
                    findings,
                ),
                Step::DoTry(do_try) => {
                    inspect_throw_data(
                        profile,
                        &do_try.steps,
                        &format!("{at}/doTry/steps"),
                        findings,
                    );
                    for (catch_index, catch) in do_try.do_catch.iter().enumerate() {
                        inspect_throw_data(
                            profile,
                            &catch.steps,
                            &format!("{at}/doTry/doCatch/{catch_index}/steps"),
                            findings,
                        );
                    }
                    if let Some(do_finally) = &do_try.do_finally {
                        inspect_throw_data(
                            profile,
                            &do_finally.steps,
                            &format!("{at}/doTry/doFinally/steps"),
                            findings,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    let mut findings = Vec::new();
    let mut visited = HashSet::new();
    for binding in &project.bindings {
        if let Some((steps, prefix)) = binding_bodies.get(binding.route.as_str()) {
            inspect(
                profile,
                steps,
                prefix,
                &direct_bodies,
                &mut visited,
                &mut findings,
            );
        }
    }
    findings
}

/// The path-parameter correspondence faults of a send's static path,
/// each with the parameters member it points at: a facade-style
/// single-brace `{name}` placeholder refuses at the path member alone
/// (the pack layer binds `{{name}}` only, so no correspondence exists to
/// judge), a `{{name}}` placeholder no `pathParameters` entry binds
/// (pointed at `path`), and an entry naming no placeholder the path
/// carries (pointed at `pathParameters`). A `{{?name}}` optional
/// placeholder may stay unbound. Public so every engine host reuses the
/// authoring grammar before it admits a route.
#[must_use]
pub fn path_parameter_faults(
    path: &str,
    bindings: &std::collections::BTreeMap<String, Expression>,
) -> Vec<(&'static str, &'static str)> {
    let mut faults: Vec<(&'static str, &'static str)> = Vec::new();
    if !facade_path_placeholders(path).is_empty() {
        faults.push((
            "path",
            "the path carries a facade-style {name} placeholder the pack layer never binds",
        ));
        return faults;
    }
    let mut seen: HashSet<&'static str> = HashSet::new();
    let mut placed: HashSet<String> = HashSet::new();
    for (name, optional) in placeholders(path) {
        if optional {
            continue;
        }
        placed.insert(name.clone());
        if !bindings.contains_key(&name)
            && seen.insert("the path carries a placeholder no pathParameters entry binds")
        {
            faults.push((
                "path",
                "the path carries a placeholder no pathParameters entry binds",
            ));
        }
    }
    if bindings.keys().any(|key| !placed.contains(key))
        && seen.insert("a pathParameters entry names no placeholder in the path")
    {
        faults.push((
            "pathParameters",
            "a pathParameters entry names no placeholder in the path",
        ));
    }
    faults
}

/// Parse one Camel status or inclusive range without quoting authored text.
pub(crate) fn status_bounds(token: &str) -> Result<std::ops::RangeInclusive<u16>, &'static str> {
    let code = |value: &str| {
        value
            .trim()
            .parse::<u16>()
            .map_err(|_| "a list token is neither a status code nor an inclusive range")
    };
    let (low, high) = match token.split_once('-') {
        Some((low, high)) => (code(low)?, code(high)?),
        None => {
            let single = code(token)?;
            (single, single)
        }
    };
    if !(100..=599).contains(&low) || !(100..=599).contains(&high) {
        return Err("a list token sits outside 100 to 599");
    }
    if low > high {
        return Err("a range's start sits above its end");
    }
    Ok(low..=high)
}

/// The fault of an authored `okStatusCodeRange`, if any: Camel's syntax,
/// a comma-separated list of single codes and inclusive ranges, every
/// code inside 100 to 599 and no range running backwards. The fault text
/// never quotes the range.
fn ok_status_code_range_fault(text: &str) -> Option<&'static str> {
    text.split(',').find_map(|token| status_bounds(token).err())
}

/// The status code the engine answers a failed credential with: it
/// refreshes the credential and retries the send once itself, so a route may never
/// call this code a success on an endpoint an authentication kind
/// protects.
const UNAUTHORIZED_STATUS_CODE: u16 = 401;

/// Whether an authored `okStatusCodeRange` covers 401: a single code
/// equals it, or an inclusive range spans it. Malformed text answers
/// false; the grammar check owns that refusal.
fn ok_status_code_range_covers_unauthorized(text: &str) -> bool {
    text.split(',').any(|token| {
        status_bounds(token).is_ok_and(|range| range.contains(&UNAUTHORIZED_STATUS_CODE))
    })
}

/// Whether an endpoint's declared authentication sends a credential: a
/// `none` endpoint has no credential the engine could refresh, so its
/// ok range keeps whatever contract its source declares.
fn endpoint_carries_authentication(authentication: &EndpointAuthentication) -> bool {
    !matches!(authentication, EndpointAuthentication::None {})
}

/// The origin-relative fault of an authored static path, if any: no
/// scheme or authority, a leading slash, no backslash, no query or
/// fragment delimiter, and no `..` segment in any spelling a URL parser
/// resolves, plain or percent-encoded, all judged on the static skeleton
/// with `{{name}}` placeholders removed. The fault text never quotes the
/// path. Public so route compilation cannot diverge from authoring checks.
#[must_use]
pub fn origin_relative_path_fault(path: &str) -> Option<&'static str> {
    if path.contains("://") {
        return Some("the path carries a scheme");
    }
    if path.starts_with("//") {
        return Some("the path carries an authority");
    }
    if !path.starts_with('/') {
        return Some("the path lacks a leading slash");
    }
    let skeleton = static_path_skeleton(path);
    if skeleton.contains('\\') {
        return Some("the path carries a backslash");
    }
    if skeleton.contains(['?', '#']) {
        return Some("the path carries a query or fragment delimiter");
    }
    if skeleton.split('/').any(|segment| segment == "..") {
        return Some("the path escapes the origin with a `..` segment");
    }
    if skeleton.split('/').any(percent_decodes_to_dot_dot) {
        return Some("a path segment percent-decodes to a `..` segment");
    }
    None
}

/// The static skeleton of an authored path: every `{{name}}` and
/// `{{?name}}` placeholder token removed, leaving the literal text the
/// engine sends around the substituted values. The origin-relative
/// delimiters and dot segments are judged on this skeleton because the
/// optional form carries a `?` inside its token while a bound value
/// arrives percent-encoded, so neither can put a delimiter or a dot
/// segment on the wire.
fn static_path_skeleton(path: &str) -> String {
    let mut skeleton = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(open) = rest.find("{{") {
        let Some(close) = rest[open..].find("}}") else {
            break;
        };
        let inner = &rest[open + 2..open + close];
        let name = inner.strip_prefix('?').unwrap_or(inner);
        if is_placeholder_name(name) {
            skeleton.push_str(&rest[..open]);
            rest = &rest[open + close + 2..];
        } else {
            skeleton.push_str(&rest[..open + 2]);
            rest = &rest[open + 2..];
        }
    }
    skeleton.push_str(rest);
    skeleton
}

/// Whether a path segment percent-decodes to the double-dot segment: the
/// URL parser resolves `%2e`, any case, exactly as a dot, so every spelling
/// of `..` through percent encoding (`%2e%2e`, `.%2e`, `%2e.`) escapes the
/// origin the way a plain `..` does. A malformed escape decodes to nothing
/// here; the dot comparison is what matters.
fn percent_decodes_to_dot_dot(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            let high = (bytes[index + 1] as char).to_digit(16).expect("hex digit");
            let low = (bytes[index + 2] as char).to_digit(16).expect("hex digit");
            decoded.push((high * 16 + low) as u8);
            index += 3;
            continue;
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    decoded == b".."
}

/// The single-brace `{name}` placeholders of a facade path template
/// (Camel REST DSL / OpenAPI path templating), in order, duplicates
/// included. Double-brace tokens are the pack layer's substitution
/// syntax and never facade placeholders.
fn facade_path_placeholders(path: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) => {
                let name = &after[..close];
                if !name.starts_with('{') && !name.is_empty() {
                    names.push(name);
                }
                rest = &after[close + 1..];
            }
            None => break,
        }
    }
    names
}

/// Whether a facade path carries pack-layer `{{name}}` substitution
/// syntax, which never resolves in a facade path template.
fn carries_pack_layer_placeholder(path: &str) -> bool {
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        if rest[open..].starts_with("{{") {
            return true;
        }
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) => rest = &after[close + 1..],
            None => return false,
        }
    }
    false
}

/// Every `{name}` in a facade operation path resolves against the
/// operation's declared path parameters, and every declared parameter
/// appears in the path.
fn facade_path_parameter_checks(
    prefix: &str,
    path: &str,
    declared: &[registry_platform_yaml::LocalId],
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if carries_pack_layer_placeholder(path) {
        findings.push(finding(
            CheckCode::ProfileUnresolvedPathParameter,
            &format!("{prefix}/path"),
            "the facade path carries a pack-layer {{name}} placeholder; facade paths use single-brace {name} path templating",
            "Write the placeholder as a single-brace {name} template and declare the parameter in pathParameters.",
        ));
        return findings;
    }
    let known: std::collections::HashSet<&str> = declared
        .iter()
        .map(|parameter| parameter.as_str())
        .collect();
    let mut refused: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for name in facade_path_placeholders(path) {
        if !known.contains(name) && refused.insert(name) {
            findings.push(finding(
                CheckCode::ProfileUnresolvedPathParameter,
                &format!("{prefix}/path"),
                "the facade path carries a placeholder no declared path parameter provides",
                "Declare the parameter in the operation's pathParameters, or remove the placeholder from the path.",
            ));
        }
    }
    for (index, parameter) in declared.iter().enumerate() {
        let needle = format!("{{{}}}", parameter.as_str());
        if !path.contains(&needle) {
            findings.push(finding(
                CheckCode::ProfileUnresolvedPathParameter,
                &format!("{prefix}/pathParameters/{index}"),
                "the declared path parameter appears nowhere in the operation path",
                "Use the parameter in the path template, or drop it from pathParameters.",
            ));
        }
    }
    findings
}

/// The record-parameter faults of a facade operation: the record-type
/// parameter must name a declared path parameter, a declared
/// `recordIdParameter` must name one too, and an operation whose declared
/// path parameters include a record identifier, meaning a parameter
/// beyond the record type that the get, update, and patch operations
/// fill, must name its `recordIdParameter`. A search or create whose only
/// declared parameter is the record type fills none. The check keys on
/// the declared pathParameters member, never the raw template or the
/// method; the requiredness arm stays off while the record-type parameter
/// itself is unknown, so one fault reports at a time.
fn record_parameter_checks(prefix: &str, operation: &ProfileOperation) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let declared: std::collections::HashSet<&str> = operation
        .path_parameters
        .iter()
        .map(|parameter| parameter.as_str())
        .collect();
    let type_parameter_resolves = declared.contains(operation.record_type_parameter.as_str());
    if !type_parameter_resolves {
        findings.push(finding(
            CheckCode::ProfileUnknownRecordTypeParameter,
            &format!("{prefix}/recordTypeParameter"),
            "the record type parameter names no declared path parameter",
            "Name one of the operation's pathParameters; the bound record type substitutes into it.",
        ));
    }
    if let Some(record_id) = &operation.record_id_parameter {
        if !declared.contains(record_id.as_str()) {
            findings.push(finding(
                CheckCode::ProfileUnknownRecordIdParameter,
                &format!("{prefix}/recordIdParameter"),
                "the record id parameter names no declared path parameter",
                "Name one of the operation's pathParameters; the caller's recordId header fills it.",
            ));
        }
    } else if type_parameter_resolves
        && operation
            .path_parameters
            .iter()
            .any(|parameter| parameter.as_str() != operation.record_type_parameter.as_str())
    {
        findings.push(finding(
            CheckCode::ProfileRecordIdParameterMissing,
            prefix,
            "the operation declares a path parameter beyond the record type and names no recordIdParameter",
            "Name the parameter the caller's recordId header fills in recordIdParameter.",
        ));
    }
    findings
}

/// The header allowlist checks (`https://docs.registrystack.org/configure/adapter/#headers-on-the-wire`) over one endpoint header allowlist,
/// mirroring the refusals the runtime repeats at filter construction so
/// a pack that passes check never fails at load: every name is an RFC 9110 token; the
/// never-allowlistable set refuses (the reserved header names, this
/// endpoint's own api-key header name, and, in `responseHeaders` only,
/// the facade inputs and every `Camel`-prefixed engine header); on
/// both sides a name the platform transport never carries on that side
/// refuses, decided by the same predicates the runtime calls; a repeat
/// compared without case refuses; and a list holds at most the
/// transport's `MAX_DESTINATION_REQUEST_HEADERS` names, refused at the
/// first entry past the bound, where the runtime's build refuses too.
fn header_allowlist_checks(
    prefix: &str,
    member: &str,
    response: bool,
    headers: &UniqueList<ExternalId>,
    api_key_header: Option<&str>,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let mut seen: HashSet<String> = HashSet::with_capacity(headers.len());
    for (index, header) in headers.iter().enumerate() {
        let name = header.as_str();
        let pointer = &format!("{prefix}/{member}/{index}");
        if index == MAX_DESTINATION_REQUEST_HEADERS {
            findings.push(finding(
                CheckCode::PackTooManyHeaders,
                pointer,
                "the allowlist holds more headers than the transport's bound",
                &format!(
                    "List at most {MAX_DESTINATION_REQUEST_HEADERS} headers on this endpoint."
                ),
            ));
            break;
        }
        if !is_header_token(name) {
            findings.push(finding(
                CheckCode::PackInvalidHeaderName,
                pointer,
                "the header name is not an RFC 9110 header-name token",
                "Write the header name as an RFC 9110 token.",
            ));
            continue;
        }
        if is_reserved_header_name(name)
            || api_key_header.is_some_and(|key| key == name.to_ascii_lowercase())
            || (response && (is_facade_input_header_name(name) || is_engine_header_name(name)))
        {
            findings.push(finding(
                CheckCode::PackReservedHeaderName,
                pointer,
                "the header name is reserved by the engine or the facade",
                "Declare a header the engine and the facade do not own.",
            ));
            continue;
        }
        let carried = if response {
            is_script_visible_response_header_name(name)
        } else {
            is_script_writable_request_header_name(name)
        };
        if !carried {
            findings.push(finding(
                CheckCode::PackTransportRefusedHeader,
                pointer,
                "the platform transport never carries this header on this side",
                "Declare a header the transport carries on this side, or drop the entry.",
            ));
        }
        let lower = name.to_ascii_lowercase();
        if !seen.insert(lower) {
            findings.push(finding(
                CheckCode::PackDuplicateHeaderName,
                pointer,
                "the header name repeats an earlier entry of this list, compared without case",
                "Declare the header once per list.",
            ));
        }
    }
    findings
}

fn request_envelope_checks(prefix: &str, operation: &ProfileOperation) -> Vec<Diagnostic> {
    let Some(request_envelope) = &operation.request_envelope else {
        return vec![finding(
            CheckCode::ProfileRequestEnvelopeMissingRecordSlot,
            &format!("{prefix}/requestEnvelope"),
            "a write operation declares no request envelope",
            "Declare where the writable record sits in an incoming body.",
        )];
    };
    let mut findings = envelope_checks(&format!("{prefix}/requestEnvelope"), request_envelope);
    if !request_envelope.mentions(SLOT_RECORD) {
        findings.push(finding(
            CheckCode::ProfileRequestEnvelopeMissingRecordSlot,
            &format!("{prefix}/requestEnvelope"),
            "the request envelope of a write operation names no {{record}} slot",
            "Place the record slot where the writable record sits in the body.",
        ));
    }
    let path = format!("{prefix}/requestEnvelope");
    let mut record_slots = 0_u8;
    let mut record_id_slots = 0_u8;
    for (name, form) in envelope_placeholders(request_envelope.text()) {
        match name.as_str() {
            SLOT_RECORD => {
                record_slots = record_slots.saturating_add(1);
                if form != crate::envelope::SlotForm::Required {
                    findings.push(finding(
                        CheckCode::ProfileUnknownSlot,
                        &path,
                        "the write request record slot is optional or nullable",
                        "Declare one required {{record}} slot in the write request envelope.",
                    ));
                }
            }
            "recordId" => {
                record_id_slots = record_id_slots.saturating_add(1);
                if form == crate::envelope::SlotForm::Null {
                    findings.push(finding(
                        CheckCode::ProfileUnknownSlot,
                        &path,
                        "the write request recordId slot is nullable",
                        "Declare recordId as {{recordId}} or {{?recordId}}.",
                    ));
                }
            }
            _ => findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                &path,
                "the request envelope of a write names a slot the caller's body does not fill",
                "Use one record slot and, when the body carries identity, one recordId slot.",
            )),
        }
    }
    if record_slots > 1 || record_id_slots > 1 {
        findings.push(finding(
            CheckCode::ProfileUnknownSlot,
            &path,
            "the write request envelope repeats a caller-filled slot",
            "Declare record and recordId at most once each.",
        ));
    }
    findings
}

/// The request envelope of a read operation: a closed template over the
/// caller's JSON body whose slots are the request slots. A GET declares
/// none, and a read over POST declares one.
fn read_request_checks(prefix: &str, operation: &ProfileOperation) -> Vec<Diagnostic> {
    let Some(request_envelope) = &operation.request_envelope else {
        return Vec::new();
    };
    let path = format!("{prefix}/requestEnvelope");
    let mut findings = Vec::new();
    if has_malformed_envelope_placeholder(request_envelope.text()) {
        findings.push(finding(
            CheckCode::EnvelopeInvalidPlaceholder,
            &path,
            "the envelope carries a malformed placeholder",
            "Write placeholders as {{name}}, {{?name}}, or {{??name}}.",
        ));
    }
    for (name, _) in envelope_placeholders(request_envelope.text()) {
        if !READ_REQUEST_SLOTS.contains(&name.as_str()) {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                &path,
                "the request envelope of a read names a slot the caller's body does not fill",
                "Use cursor, filters, pageSize, or recordId in a read's request envelope.",
            ));
        } else if matches!(name.as_str(), "cursor" | "pageSize") && operation.pagination.is_none() {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                &path,
                "the request envelope names a pagination slot on an operation with no pagination",
                "Declare pagination on the operation, or drop the slot.",
            ));
        }
    }
    findings
}

/// The slots a per-record template may name.
pub const ITEM_ENVELOPE_SLOTS: &[&str] = &["record", "recordId", "recordType", "requestId"];

fn item_envelope_checks(path: &str, envelope: &EnvelopeTemplate) -> Vec<Diagnostic> {
    let mut findings = envelope_checks(path, envelope);
    for (name, _) in envelope_placeholders(envelope.text()) {
        if crate::profile::ENVELOPE_SLOTS.contains(&name.as_str())
            && !ITEM_ENVELOPE_SLOTS.contains(&name.as_str())
        {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                path,
                "the item envelope names a slot a single record does not fill",
                "Use record, recordId, recordType, or requestId in an item envelope.",
            ));
        }
    }
    if !envelope.mentions(SLOT_RECORD) {
        findings.push(finding(
            CheckCode::ProfileResponseEnvelopeMissingResultSlot,
            path,
            "the item envelope names no {{record}} slot",
            "Place the record slot where the record's domain fields land.",
        ));
    }
    findings
}

fn envelope_checks(path: &str, envelope: &EnvelopeTemplate) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if has_malformed_envelope_placeholder(envelope.text()) {
        findings.push(finding(
            CheckCode::EnvelopeInvalidPlaceholder,
            path,
            "the envelope carries a malformed placeholder",
            "Write placeholders as {{name}}, {{?name}}, or {{??name}}.",
        ));
    }
    for (name, _) in envelope_placeholders(envelope.text()) {
        if !crate::profile::ENVELOPE_SLOTS.contains(&name.as_str()) {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                path,
                "the envelope names a slot outside the closed vocabulary",
                "Use a slot of the closed vocabulary: https://docs.registrystack.org/configure/adapter/#envelopes",
            ));
        } else if matches!(name.as_str(), "cursor" | "filters" | "pageSize") {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                path,
                "the envelope names a slot only a read's request body fills",
                "Use cursor, filters, and pageSize only in a read operation's request envelope.",
            ));
        } else if matches!(name.as_str(), SLOT_STATUS_LINK | SLOT_STATUS_EXPIRES_AT) {
            findings.push(finding(
                CheckCode::ProfileUnknownSlot,
                path,
                "the envelope names a slot reserved for an asynchronous accepted response",
                "Use statusLink and statusExpiresAt only in asyncCompletion.acceptedEnvelope.",
            ));
        }
    }
    findings
}

/// Pack checks:
/// endpoint components, GraphQL query files, the script inventory, and
/// reserved header names.
#[must_use]
pub fn check_pack(pack: &AdapterPack) -> Vec<Diagnostic> {
    check_pack_with_mappings(pack, &[])
}

/// Author one model before all project or job consumers are known.
/// Only the unused-table finding is deferred.
#[must_use]
pub fn check_pack_structure(pack: &AdapterPack) -> Vec<Diagnostic> {
    check_pack_inner(pack, None)
}

/// Check a composed pack with table references from verified, selected models.
#[must_use]
pub fn check_pack_with_mappings(pack: &AdapterPack, tables: &[&str]) -> Vec<Diagnostic> {
    check_pack_inner(pack, Some(tables))
}

fn check_pack_inner(pack: &AdapterPack, tables: Option<&[&str]>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let evidence_only_endpoints = evidence_only_endpoint_ids(pack);
    for (index, endpoint) in pack.endpoints.iter().enumerate() {
        let prefix = format!("/endpoints/{index}");
        if !evidence_only_endpoints.contains(endpoint.id.as_str()) {
            if let Some(finding) = ordinary_attempt_timeout_finding(endpoint, index) {
                findings.push(finding);
            }
        }
        // A producer component (http, graphql, or the read-only postgres
        // source) names an upstream endpoint; the job-only file and sftp
        // sources are read through pollEnrich. `direct`
        // names routes and `rest` is the facade consumer; neither is an
        // endpoint component.
        if !endpoint.component.is_producer() && !endpoint.component.is_job_component() {
            findings.push(finding(
                CheckCode::PackEndpointComponentInvalid,
                &format!("{prefix}/component"),
                "an endpoint declares a non-producer component",
                "Declare http, graphql, postgres, or a job source component on an endpoint; direct names routes and rest is the facade consumer.",
            ));
        }
        let sqlite_kind = endpoint.component == crate::model::ComponentKind::SqliteExtract;
        let sqlite_valid = endpoint.sqlite_extract.as_ref().is_some_and(|contract| {
            let path = &contract.statement.path;
            let columns = contract
                .columns
                .iter()
                .map(|column| column.name.as_str())
                .collect::<HashSet<_>>();
            let parameters = contract
                .parameters
                .iter()
                .map(|parameter| parameter.name.as_str())
                .collect::<HashSet<_>>();
            path.starts_with("queries/")
                && path.ends_with(".sql")
                && !path.contains('\\')
                && std::path::Path::new(path)
                    .components()
                    .all(|component| matches!(component, std::path::Component::Normal(_)))
                && !columns.is_empty()
                && columns.len() == contract.columns.len()
                && parameters.len() == contract.parameters.len()
                && !parameters.contains("evidence_now")
                && matches!(endpoint.authentication, EndpointAuthentication::None {})
                && endpoint.request_headers.is_empty()
                && endpoint.response_headers.is_empty()
                && endpoint.operations.is_empty()
                && endpoint.query_file.is_none()
                && endpoint.operation_name.is_none()
                && endpoint.variables.is_none()
        });
        if (sqlite_kind && !sqlite_valid) || (!sqlite_kind && endpoint.sqlite_extract.is_some()) {
            findings.push(finding(
                CheckCode::PackSqliteExtractInvalid,
                &format!("{prefix}/sqliteExtract"),
                "the SQLite extract producer declaration is missing, misplaced or invalid",
                "Use sqliteExtract only on a sqlite-extract endpoint, with pinned queries/*.sql, unique typed columns and named parameters, and no HTTP authority members.",
            ));
        }
        if endpoint.component == crate::model::ComponentKind::GraphQl
            && endpoint.query_file.is_none()
        {
            findings.push(finding(
                CheckCode::PackGraphQlQueryRequired,
                &format!("{prefix}/queryFile"),
                "a graphql endpoint names no query file",
                "Reference a digest-pinned query file from the pack inventory.",
            ));
        }
        if endpoint.component == crate::model::ComponentKind::Postgres
            && endpoint.query_file.is_none()
        {
            findings.push(job_finding(
                JobCode::PostgresQueryUnpinned,
                &format!("{prefix}/queryFile"),
                "a postgres endpoint names no query file",
                "Reference a digest-pinned query file from the pack inventory; user-supplied SQL never enters a send.",
            ));
        }
        if endpoint.component == crate::model::ComponentKind::Postgres
            && endpoint.key_column.is_none()
        {
            findings.push(job_finding(
                JobCode::PostgresKeyRequired,
                &format!("{prefix}/keyColumn"),
                "a postgres endpoint names no stable key column",
                "Declare the scalar result column whose value remains stable across source-row edits.",
            ));
        }
        if endpoint.component != crate::model::ComponentKind::Postgres
            && endpoint.key_column.is_some()
        {
            findings.push(job_finding(
                JobCode::PostgresKeyRequired,
                &format!("{prefix}/keyColumn"),
                "a non-postgres endpoint carries a postgres key column",
                "Remove keyColumn; only a postgres source declares its stable result column.",
            ));
        }
        if endpoint.component != crate::model::ComponentKind::Postgres
            && endpoint.parameter_order.is_some()
        {
            findings.push(job_finding(
                JobCode::PostgresParametersRequired,
                &format!("{prefix}/parameterOrder"),
                "a non-postgres endpoint carries a postgres parameter order",
                "Remove parameterOrder; only a postgres source maps names to SQL parameter positions.",
            ));
        }
        if endpoint
            .parameter_order
            .as_ref()
            .is_some_and(|parameters| parameters.len() > 16)
        {
            findings.push(job_finding(
                JobCode::PostgresParametersUnbounded,
                &format!("{prefix}/parameterOrder"),
                "the postgres endpoint declares more named parameters than the bound",
                "Keep parameterOrder at sixteen names or fewer.",
            ));
        }
        if endpoint.component == crate::model::ComponentKind::GraphQl
            && endpoint.operation_name.is_none()
        {
            findings.push(finding(
                CheckCode::PackGraphQlOperationRequired,
                &format!("{prefix}/operationName"),
                "a graphql endpoint names no operation",
                "Name the operation the endpoint's digest-pinned query file declares.",
            ));
        }
        if let EndpointAuthentication::StaticApiKey { header_name } = &endpoint.authentication {
            if !is_header_token(header_name) {
                findings.push(finding(
                    CheckCode::PackInvalidHeaderName,
                    &format!("{prefix}/authentication/headerName"),
                    "the api-key header name is not an RFC 9110 header-name token",
                    "Write the header name as an RFC 9110 token.",
                ));
            }
            if is_reserved_header_name(header_name) {
                findings.push(finding(
                    CheckCode::PackReservedHeaderName,
                    &format!("{prefix}/authentication/headerName"),
                    "the api-key header name is reserved by the engine",
                    "Declare a header the engine does not own.",
                ));
            }
        }
        if let Some(query_file) = &endpoint.query_file {
            if pack.pinned_file(query_file).is_none() {
                findings.push(finding(
                    CheckCode::PackUnknownScript,
                    &format!("{prefix}/queryFile"),
                    "the query file is not in the pack's digest-pinned inventory",
                    "List the query file in queryFiles with its sha256 digest.",
                ));
            }
        }
        let api_key_header = match &endpoint.authentication {
            EndpointAuthentication::StaticApiKey { header_name } => {
                Some(header_name.to_ascii_lowercase())
            }
            _ => None,
        };
        findings.extend(header_allowlist_checks(
            &prefix,
            "responseHeaders",
            true,
            &endpoint.response_headers,
            api_key_header.as_deref(),
        ));
        findings.extend(header_allowlist_checks(
            &prefix,
            "requestHeaders",
            false,
            &endpoint.request_headers,
            api_key_header.as_deref(),
        ));
        if let Some(crate::model::Expression::Rhai(rhai)) = &endpoint.variables {
            if pack.pinned_file(&rhai.file).is_none() {
                findings.push(finding(
                    CheckCode::PackUnknownScript,
                    &format!("{prefix}/variables"),
                    "the variables script is not in the pack's digest-pinned inventory",
                    "List the script in scripts with its sha256 digest.",
                ));
            }
        }
    }
    findings.extend(script_reference_checks(pack));
    findings.extend(template_parameter_checks(pack));
    findings.extend(code_map_checks(pack, tables));
    findings.extend(source_route_checks(pack));
    let mut check_transfer = |prefix: String, steps: &[Step], evidence: bool| {
        if let Err(reason) = crate::check_handoff_steps(pack, steps, evidence) {
            findings.push(finding(
                CheckCode::PackHandoffInvalid, &format!("{prefix}/steps"), reason,
                "Use one handoff between two schema-checked Evidence reads. Bind its input directly to the follow-up.",
            ));
        }
    };
    for (i, route) in pack.routes.iter().enumerate() {
        check_transfer(format!("/routes/{i}"), &route.steps, false);
    }
    for (i, route) in pack.route_templates.iter().enumerate() {
        check_transfer(format!("/routeTemplates/{i}"), &route.steps, false);
    }
    for (i, source) in pack.source_routes.iter().enumerate() {
        check_transfer(
            format!("/sourceRoutes/{i}"),
            &source.steps,
            source.evidence.is_some(),
        );
    }
    findings.extend(read_support_checks(pack));
    findings.extend(write_support_checks(pack));
    findings
}

fn write_support_checks(pack: &AdapterPack) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for (index, template) in pack.route_templates.iter().enumerate() {
        if template.write_support.is_some() && template.steps.is_empty() {
            findings.push(finding(
                CheckCode::PackWriteSupportInvalid,
                &format!("/routeTemplates/{index}/writeSupport"),
                "a source write declaration has no route steps that can perform its mutation",
                "Add the bounded source mutation steps, or remove writeSupport.",
            ));
        }
        if template.write_support.is_some() && template.read_support.is_some() {
            findings.push(finding(
                CheckCode::PackWriteSupportInvalid,
                &format!("/routeTemplates/{index}/writeSupport"),
                "one route template declares both source read and source write semantics",
                "Keep the mutation and read paths in separate route templates.",
            ));
        }
    }
    findings
}

fn read_support_checks(pack: &AdapterPack) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let supports = pack
        .route_templates
        .iter()
        .enumerate()
        .filter_map(|(index, template)| {
            template
                .read_support
                .as_ref()
                .map(|support| (format!("/routeTemplates/{index}/readSupport"), support))
        })
        .chain(
            pack.source_routes
                .iter()
                .enumerate()
                .filter_map(|(index, route)| {
                    route
                        .read_support
                        .as_ref()
                        .map(|support| (format!("/sourceRoutes/{index}/readSupport"), support))
                }),
        );
    for (path, support) in supports {
        match support {
            crate::SourceReadSupport::ReadOne { inputs } => {
                if inputs.is_empty() {
                    findings.push(finding(
                        CheckCode::PackReadSupportInvalid,
                        &format!("{path}/inputs"),
                        "an exact source read declares no native identity input",
                        "Declare the complete native identity key the route accepts.",
                    ));
                }
            }
            crate::SourceReadSupport::ReadPage {
                inputs,
                order,
                unique_tie_breaker,
            } => {
                if order.is_empty()
                    || !order
                        .iter()
                        .any(|term| term.name.as_str() == unique_tie_breaker.as_str())
                {
                    findings.push(finding(
                        CheckCode::PackReadSupportInvalid,
                        &format!("{path}/uniqueTieBreaker"),
                        "a paged source read does not include its unique tie-breaker in the declared order",
                        "Declare a non-empty deterministic order containing the unique tie-breaker and its direction.",
                    ));
                }
                for (index, input) in inputs.iter().enumerate() {
                    if input.comparisons.is_empty() {
                        findings.push(finding(
                            CheckCode::PackReadSupportInvalid,
                            &format!("{path}/inputs/{index}/comparisons"),
                            "a native page input declares no supported comparison",
                            "Declare at least one comparison the source route implements.",
                        ));
                    }
                }
            }
        }
    }
    findings
}

/// The source-route declaration checks of the governed-ingestion mode: every source
/// route declares its scan and its `next` recovery semantics, its
/// edit-finding mode with a well-formed rescan delay beside it, and no
/// source route id collides with an internal route or template id.
fn source_route_checks(pack: &AdapterPack) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let internal_ids: HashSet<&str> = pack
        .routes
        .iter()
        .map(|route| route.id.as_str())
        .chain(
            pack.route_templates
                .iter()
                .map(|template| template.id.as_str()),
        )
        .collect();
    for (index, source) in pack.source_routes.iter().enumerate() {
        let prefix = format!("/sourceRoutes/{index}");
        let job_declared = source.scan.is_some()
            || source.next_recovery.is_some()
            || source.edits.is_some()
            || source.rescan_delay_seconds.is_some();
        let ingestion = (source.evidence.is_none() && source.projection.is_none()) || job_declared;
        if source.projection.as_ref().is_some_and(|projection| {
            source.evidence.is_some()
                || job_declared
                || source.read_support.is_some()
                || !projection.identifiers_valid()
        }) {
            findings.push(finding(
                CheckCode::PackProjectionInvalid,
                &format!("{prefix}/projection"),
                "the projection contract has incompatible route roles or identifiers",
                "Use a separate projection route with valid authority and scheme identifiers.",
            ));
        }
        if ingestion && source.scan.is_none() {
            findings.push(job_finding(
                JobCode::SourceScanRequired,
                &format!("{prefix}/scan"),
                "the source route declares no scan",
                "Declare scan as finite or ongoing; the item contract requires the declaration.",
            ));
        }
        if ingestion && source.next_recovery.is_none() {
            findings.push(job_finding(
                JobCode::SourceRecoveryRequired,
                &format!("{prefix}/nextRecovery"),
                "the source route declares no recovery semantics for next",
                "Declare nextRecovery as exact-replay or key-deduplicated; the item contract requires the declaration.",
            ));
        }
        if ingestion {
            findings.extend(edit_declaration_checks(&prefix, source));
        }
        if internal_ids.contains(source.id.as_str()) {
            findings.push(job_finding(
                JobCode::SourceIdCollision,
                &format!("{prefix}/id"),
                "the source route id collides with an internal route or template id",
                "Give the source route an id no internal route or template carries.",
            ));
        }
    }
    findings
}

/// The edit-finding declaration of one source route: `edits` is
/// mandatory and spelled in the closed set beside `scan` and
/// `nextRecovery`; a `rescan` route names its
/// `rescanDelaySeconds`, an `ordered` route names no delay, and the
/// delay stays inside its one-minute-to-one-day range.
fn edit_declaration_checks(prefix: &str, source: &SourceRouteDecl) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    match source.edits.as_deref() {
        None => findings.push(job_finding(
            JobCode::SourceEditsRequired,
            &format!("{prefix}/edits"),
            "the source route declares no edit-finding mode",
            "Declare edits as ordered or rescan; the item contract requires the declaration.",
        )),
        Some(edits) if crate::pack::SOURCE_EDIT_VALUES.contains(&edits) => {
            match (edits, source.rescan_delay_seconds) {
                ("rescan", None) => findings.push(job_finding(
                    JobCode::SourceRescanDelay,
                    &format!("{prefix}/rescanDelaySeconds"),
                    "a rescan source route declares no rescan delay",
                    "Declare rescanDelaySeconds beside edits: rescan, from 60 to 86400 seconds.",
                )),
                ("rescan", Some(delay))
                    if !(crate::pack::MINIMUM_SOURCE_RESCAN_DELAY_SECONDS
                        ..=crate::pack::MAXIMUM_SOURCE_RESCAN_DELAY_SECONDS)
                        .contains(&delay.get()) =>
                {
                    findings.push(job_finding(
                        JobCode::SourceRescanDelay,
                        &format!("{prefix}/rescanDelaySeconds"),
                        "the rescan delay lies outside its 60-to-86400-second range",
                        "Declare the rescan delay inside its 60 to 86400 range.",
                    ));
                }
                ("ordered", Some(_)) => findings.push(job_finding(
                    JobCode::SourceRescanDelay,
                    &format!("{prefix}/rescanDelaySeconds"),
                    "an ordered source route declares a rescan delay",
                    "Drop rescanDelaySeconds, or declare edits as rescan.",
                )),
                _ => {}
            }
        }
        Some(_) => findings.push(job_finding(
            JobCode::SourceEditsUnknown,
            &format!("{prefix}/edits"),
            "the source route declares an edit-finding mode outside the closed ordered-and-rescan set",
            "Declare edits as ordered or rescan.",
        )),
    }
    findings
}

/// Every placeholder a template body uses must name a declared template
/// parameter (CFG-VAL-9): a body reference with no declaration can never
/// resolve at instantiation.
fn template_parameter_checks(pack: &AdapterPack) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for (index, template) in pack.route_templates.iter().enumerate() {
        let mut refused: HashSet<(String, String)> = HashSet::new();
        let is_map = |name: &str| {
            template.parameters.iter().any(|parameter| {
                parameter.name.as_str() == name && parameter.r#type == TemplateParameterType::Map
            })
        };
        let misplaced = |index: usize, path: &str, name: &str| {
            finding(
                CheckCode::PackMapParameterMisplaced,
                &format!("/routeTemplates/{index}/steps{path}"),
                &format!("the map parameter {{{{{name}}}}} is used where only text fits"),
                "Use a map parameter only as the whole value of a constant in setProperty or setBody.",
            )
        };
        walk_steps(&template.steps, &mut |step, path| {
            // The only slots a map's object value lands in whole.
            let map_home = matches!(step, Step::SetBody(_) | Step::SetProperty(_));
            // A send's path carries placeholders like any expression slot.
            let path_text = match step {
                Step::To(to) => to.parameters.as_ref().and_then(|p| p.path.clone()),
                Step::Enrich(enrich) => enrich.parameters.as_ref().and_then(|p| p.path.clone()),
                _ => None,
            };
            if let Some(text) = path_text {
                for (name, _) in placeholders(&text) {
                    if is_map(&name) && refused.insert((name.clone(), path.to_string())) {
                        findings.push(misplaced(index, path, &name));
                    }
                    let declared = template
                        .parameters
                        .iter()
                        .any(|parameter| parameter.name.as_str() == name);
                    if !declared && refused.insert((name.clone(), path.to_string())) {
                        findings.push(finding(
                            CheckCode::PackUnknownTemplateParameter,
                            &format!("/routeTemplates/{index}/steps{path}"),
                            &format!(
                                "the template body references {{{{{name}}}}}, which no declared parameter provides"
                            ),
                            "Declare the parameter in the template's parameters or remove the placeholder.",
                        ));
                    }
                }
            }
            for expression in step_expressions(step) {
                if let Expression::Constant(value) = expression {
                    let Some(text) = value.as_str() else {
                        continue;
                    };
                    for (name, _) in placeholders(text) {
                        let whole = [format!("{{{{{name}}}}}"), format!("{{{{?{name}}}}}")]
                            .iter()
                            .any(|placeholder| placeholder == text);
                        if is_map(&name)
                            && !(whole && map_home)
                            && refused.insert((name.clone(), path.to_string()))
                        {
                            findings.push(misplaced(index, path, &name));
                        }
                        let declared = template
                            .parameters
                            .iter()
                            .any(|parameter| parameter.name.as_str() == name);
                        if !declared && refused.insert((name.clone(), path.to_string())) {
                            findings.push(finding(
                                CheckCode::PackUnknownTemplateParameter,
                                &format!("/routeTemplates/{index}/steps{path}"),
                                &format!(
                                    "the template body references {{{{{name}}}}}, which no declared parameter provides"
                                ),
                                "Declare the parameter in the template's parameters or remove the placeholder.",
                            ));
                        }
                    }
                }
            }
        });
    }
    findings
}

/// Whether a supplied parameter value matches the declared parameter type
/// (CFG-VAL-9): `string` accepts JSON strings, `integer` accepts integral
/// JSON numbers, `number` accepts any JSON number, and `boolean` accepts
/// JSON booleans, and `map` accepts a flat, bounded string-to-string object.
fn value_matches_type(value: &serde_json::Value, expected: TemplateParameterType) -> bool {
    match expected {
        TemplateParameterType::String => value.is_string(),
        TemplateParameterType::Integer => value.is_i64() || value.is_u64(),
        TemplateParameterType::Number => value.is_number(),
        TemplateParameterType::Boolean => value.is_boolean(),
        TemplateParameterType::Map => is_bounded_string_map(value),
    }
}

/// The most entries a map parameter may carry.
const MAP_PARAMETER_MAXIMUM_ENTRIES: usize = 64;
/// The most bytes one map parameter key or value may carry.
const MAP_PARAMETER_MAXIMUM_TEXT_BYTES: usize = 256;

/// Whether a value is a flat JSON object of at most
/// [`MAP_PARAMETER_MAXIMUM_ENTRIES`] entries whose keys and values are
/// non-empty strings of at most [`MAP_PARAMETER_MAXIMUM_TEXT_BYTES`] bytes.
fn is_bounded_string_map(value: &serde_json::Value) -> bool {
    let Some(members) = value.as_object() else {
        return false;
    };
    let sound = |text: &str| !text.is_empty() && text.len() <= MAP_PARAMETER_MAXIMUM_TEXT_BYTES;
    members.len() <= MAP_PARAMETER_MAXIMUM_ENTRIES
        && members
            .iter()
            .all(|(key, member)| sound(key) && member.as_str().is_some_and(sound))
}

/// Every Rhai reference in every route body, route template body, and
/// endpoint variables must resolve to a digest-pinned inventory entry
/// (CFG-EMBED-1: `rhai` always names a digest-pinned file). Findings carry
/// the site's full document position from [`script_references`].
fn script_reference_checks(pack: &AdapterPack) -> Vec<Diagnostic> {
    script_references(pack)
        .iter()
        .filter(|site| pack.pinned_file(&site.file).is_none())
        .map(|site| {
            finding(
                CheckCode::PackUnknownScript,
                &site.path,
                "the script file is not in the pack's digest-pinned inventory",
                "List the script in scripts with its sha256 digest.",
            )
        })
        .collect()
}

/// Route checks over one pack and the project that instantiates it: the direct
/// graph shape, the two mandatory bounds, endpoint and route references,
/// uncatchable clauses, redelivery over non-safe sends, and the split
/// confinement of non-safe sends.
#[must_use]
pub fn check_routes(pack: &AdapterPack, project: &AdapterProject) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let bodies = route_bodies(pack, project);
    let known_ids: HashSet<&str> = bodies.keys().copied().collect();
    let endpoint_ids: HashSet<&str> = pack
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    // The declared code maps a conversion step's `type` may name.
    let code_map_ids: HashSet<&str> = pack.code_maps.iter().map(|map| map.id.as_str()).collect();
    // The endpoints an authentication kind protects: an ok range over
    // one of these may never cover 401.
    let authenticated_endpoints: HashSet<&str> = pack
        .endpoints
        .iter()
        .filter(|endpoint| endpoint_carries_authentication(&endpoint.authentication))
        .map(|endpoint| endpoint.id.as_str())
        .collect();

    // Findings iterate route ids in sorted order so snapshots and CI
    // diffs stay stable however the body map hashes.
    let mut ordered_bodies: Vec<(&str, &[Step])> =
        bodies.iter().map(|(id, steps)| (*id, *steps)).collect();
    ordered_bodies.sort_by_key(|(id, _)| *id);

    let allowlist: HashSet<String> = pack
        .endpoints
        .iter()
        .flat_map(|endpoint| {
            endpoint
                .response_headers
                .iter()
                .map(|header| header.as_str().to_ascii_lowercase())
        })
        .collect();

    // A route never writes an endpoint's credential name: the
    // static-api-key header the injector owns after the filter.
    let api_key_headers: HashSet<String> = pack
        .endpoints
        .iter()
        .filter_map(|endpoint| match &endpoint.authentication {
            EndpointAuthentication::StaticApiKey { header_name } => {
                Some(header_name.to_ascii_lowercase())
            }
            _ => None,
        })
        .collect();

    // Graph shape over direct: edges.
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    // A template body is authored once: its defects report at the
    // template's own /routeTemplates/N position, never again under each
    // instantiation id, whose body is the same authored steps.
    let body_prefixes = authored_body_prefixes(pack, project);
    let instantiated_ids: HashSet<&str> = project
        .templated_routes
        .iter()
        .map(|instantiated| instantiated.route_id.as_str())
        .collect();

    for (id, steps) in &ordered_bodies {
        let mut targets = Vec::new();
        collect_direct_targets(steps, &mut targets);
        edges.insert(id, targets);
    }
    if let Some(cycle_node) = find_cycle(&edges) {
        findings.push(finding(
            CheckCode::RouteDirectCycle,
            &format!("/routes/{cycle_node}"),
            "the direct call graph carries a cycle",
            "Break the cycle; the direct call graph is acyclic.",
        ));
    } else {
        let deepest = longest_chain(&edges);
        if deepest > MAX_DIRECT_DEPTH {
            findings.push(finding(
                CheckCode::RouteDirectDepthExceeded,
                "/routes",
                "the direct call graph is deeper than the bounded depth",
                "Flatten the direct chain to the bounded depth.",
            ));
        }
    }

    // Source routes share the authored route language, but not the direct
    // consumer namespace. Add their bodies only to the validation walk: the
    // graph and `known_ids` above remain internal routes and instantiated
    // templates, so a source id never becomes directly callable. Carry each
    // prefix beside its body so a source/internal id collision cannot
    // overwrite either diagnostic location.
    let mut authored_bodies: Vec<(&str, &[Step], String, bool)> = ordered_bodies
        .iter()
        .map(|(id, steps)| {
            let prefix = body_prefixes
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("/routes/{id}"));
            (*id, *steps, prefix, false)
        })
        .collect();
    authored_bodies.extend(
        pack.source_routes
            .iter()
            .enumerate()
            .map(|(index, source)| {
                (
                    source.id.as_str(),
                    source.steps.as_slice(),
                    format!("/sourceRoutes/{index}"),
                    true,
                )
            }),
    );
    authored_bodies.sort_by(|left, right| {
        left.0
            .cmp(right.0)
            .then_with(|| left.2.as_str().cmp(right.2.as_str()))
    });

    for (id, steps, prefix, source_route) in &authored_bodies {
        if !source_route && instantiated_ids.contains(id) {
            // The instantiation's body is its template's authored steps;
            // the template's defects already report at /routeTemplates/N.
            continue;
        }
        let steps: &[Step] = steps;
        let mut route_findings = Vec::new();
        let handler_policy = steps.iter().find_map(|step| match step {
            Step::ErrorHandler(handler) => handler
                .default_error_handler
                .as_ref()
                .and_then(|handler| handler.redelivery_policy.as_ref()),
            _ => None,
        });
        let sends = collect_non_safe_sends(steps, &bodies, &body_prefixes, prefix, pack);
        walk_steps(steps, &mut |step, path| match step {
            Step::To(to) => {
                let target = &to.uri;
                if let Some(parameters) = to.parameters.as_ref() {
                    if let Some(send_path) = parameters.path.as_deref() {
                        if let Some(fault) = origin_relative_path_fault(send_path) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidPath,
                                &format!("{prefix}/steps{path}/parameters/path"),
                                fault,
                                "Author the path origin-relative: a leading slash, no scheme, authority, backslash, query, or fragment, and no `..` segment in any spelling.",
                            ));
                        }
                        for (member, fault) in
                            path_parameter_faults(send_path, &parameters.path_parameters)
                        {
                            route_findings.push(finding(
                                CheckCode::RoutePathParameterMismatch,
                                &format!("{prefix}/steps{path}/parameters/{member}"),
                                fault,
                                "Bind every {{name}} placeholder of the path in pathParameters, keep no entry the path does not name, and never write a facade-style single-brace {name} form.",
                            ));
                        }
                    }
                    if let Some(range) = parameters.ok_status_code_range.as_deref() {
                        if let Some(fault) = ok_status_code_range_fault(range) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidStatusCodeRange,
                                &format!("{prefix}/steps{path}/parameters/okStatusCodeRange"),
                                fault,
                                "Write the range as Camel does: a comma-separated list of single codes and inclusive ranges inside 100 to 599.",
                            ));
                        } else if target.component == SendComponent::Http
                            && authenticated_endpoints.contains(target.id.as_str())
                            && ok_status_code_range_covers_unauthorized(range)
                        {
                            route_findings.push(finding(
                                CheckCode::RouteOkRangeCoversUnauthorized,
                                &format!("{prefix}/steps{path}/parameters/okStatusCodeRange"),
                                "the ok range covers 401 on an endpoint an authentication kind protects",
                                "Keep 401 out of the ok range: the engine refreshes the credential and retries once itself, and a send that calls a refusal a success reports data it never received.",
                            ));
                        }
                    }
                    for key in parameters.query.keys() {
                        if let Some(fault) = query_key_fault(key.as_str()) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidQueryKey,
                                &format!("{prefix}/steps{path}/parameters/query"),
                                fault,
                                "Write query keys as upstream wire names: non-empty, at most 128 bytes, no control characters, and no unescaped `=` or `&`.",
                            ));
                        }
                    }
                }
                push_http_uri_member_findings(
                    &mut route_findings,
                    &format!("{prefix}/steps{path}"),
                    target.component,
                    to.parameters.as_ref(),
                );
                if target.component == SendComponent::GraphQl {
                    if let Some(parameters) = to.parameters.as_ref() {
                        for member in graphql_send_member_faults(parameters) {
                            route_findings.push(finding(
                                CheckCode::RouteGraphQlSendMembers,
                                &format!("{prefix}/steps{path}/parameters/{member}"),
                                "the graphql send carries an HTTP-send member",
                                "Remove the HTTP-send members (httpMethod, path, pathParameters, query, okStatusCodeRange); a graphql send carries operation and body only.",
                            ));
                        }
                    }
                }
                match target.component {
                    SendComponent::Http
                    | SendComponent::GraphQl
                    | SendComponent::Postgres
                    | SendComponent::SqliteExtract
                    | SendComponent::File
                    | SendComponent::RabbitMq
                    | SendComponent::Sftp => {
                        if !endpoint_ids.contains(target.id.as_str()) {
                            route_findings.push(finding(
                                CheckCode::RouteUnknownEndpoint,
                                &format!("{prefix}/steps{path}"),
                                "the send names no declared endpoint",
                                "Name an endpoint the pack declares.",
                            ));
                        }
                    }
                    SendComponent::Direct => {
                        if !known_ids.contains(target.id.as_str()) {
                            route_findings.push(finding(
                                    CheckCode::RouteUnknownDirectTarget,
                                    &format!("{prefix}/steps{path}"),
                                    "the direct send names no route or template",
                                    "Name a route or template the pack declares or the project instantiates.",
                                ));
                        }
                    }
                }
            }
            Step::Enrich(enrich) => {
                if let Some(parameters) = enrich.parameters.as_ref() {
                    if let Some(send_path) = parameters.path.as_deref() {
                        if let Some(fault) = origin_relative_path_fault(send_path) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidPath,
                                &format!("{prefix}/steps{path}/parameters/path"),
                                fault,
                                "Author the path origin-relative: a leading slash, no scheme, authority, backslash, query, or fragment, and no `..` segment in any spelling.",
                            ));
                        }
                        for (member, fault) in
                            path_parameter_faults(send_path, &parameters.path_parameters)
                        {
                            route_findings.push(finding(
                                CheckCode::RoutePathParameterMismatch,
                                &format!("{prefix}/steps{path}/parameters/{member}"),
                                fault,
                                "Bind every {{name}} placeholder of the path in pathParameters, keep no entry the path does not name, and never write a facade-style single-brace {name} form.",
                            ));
                        }
                    }
                    if let Some(range) = parameters.ok_status_code_range.as_deref() {
                        if let Some(fault) = ok_status_code_range_fault(range) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidStatusCodeRange,
                                &format!("{prefix}/steps{path}/parameters/okStatusCodeRange"),
                                fault,
                                "Write the range as Camel does: a comma-separated list of single codes and inclusive ranges inside 100 to 599.",
                            ));
                        } else if enrich.uri.component == SendComponent::Http
                            && authenticated_endpoints.contains(enrich.uri.id.as_str())
                            && ok_status_code_range_covers_unauthorized(range)
                        {
                            route_findings.push(finding(
                                CheckCode::RouteOkRangeCoversUnauthorized,
                                &format!("{prefix}/steps{path}/parameters/okStatusCodeRange"),
                                "the ok range covers 401 on an endpoint an authentication kind protects",
                                "Keep 401 out of the ok range: the engine refreshes the credential and retries once itself, and a send that calls a refusal a success reports data it never received.",
                            ));
                        }
                    }
                    for key in parameters.query.keys() {
                        if let Some(fault) = query_key_fault(key.as_str()) {
                            route_findings.push(finding(
                                CheckCode::RouteInvalidQueryKey,
                                &format!("{prefix}/steps{path}/parameters/query"),
                                fault,
                                "Write query keys as upstream wire names: non-empty, at most 128 bytes, no control characters, and no unescaped `=` or `&`.",
                            ));
                        }
                    }
                }
                push_http_uri_member_findings(
                    &mut route_findings,
                    &format!("{prefix}/steps{path}"),
                    enrich.uri.component,
                    enrich.parameters.as_ref(),
                );
                if enrich.uri.component == SendComponent::GraphQl {
                    if let Some(parameters) = enrich.parameters.as_ref() {
                        for member in graphql_send_member_faults(parameters) {
                            route_findings.push(finding(
                                CheckCode::RouteGraphQlSendMembers,
                                &format!("{prefix}/steps{path}/parameters/{member}"),
                                "the graphql enrichment carries an HTTP-send member",
                                "Remove the HTTP-send members (httpMethod, path, pathParameters, query, okStatusCodeRange); a graphql enrichment carries operation and body only.",
                            ));
                        }
                    }
                }
                match enrich.uri.component {
                    SendComponent::Http
                    | SendComponent::GraphQl
                    | SendComponent::Postgres
                    | SendComponent::SqliteExtract
                    | SendComponent::File
                    | SendComponent::RabbitMq
                    | SendComponent::Sftp => {
                        if !endpoint_ids.contains(enrich.uri.id.as_str()) {
                            route_findings.push(finding(
                                CheckCode::RouteUnknownEndpoint,
                                &format!("{prefix}/steps{path}"),
                                "the enrichment names no declared endpoint",
                                "Name an endpoint the pack declares.",
                            ));
                        }
                    }
                    SendComponent::Direct => {
                        if !known_ids.contains(enrich.uri.id.as_str()) {
                            route_findings.push(finding(
                                CheckCode::RouteUnknownDirectTarget,
                                &format!("{prefix}/steps{path}"),
                                "the direct enrichment names no route or template",
                                "Name a route or template the pack declares or the project instantiates.",
                            ));
                        }
                    }
                }
            }
            Step::ThrowException(step) => {
                if step.exception_type.is_uncatchable() || step.exception_type.is_facade() {
                    route_findings.push(finding(
                        CheckCode::RouteThrowExceptionClass,
                        &format!("{prefix}/steps{path}/parameters/exceptionType"),
                        "throwException names a class no route may raise",
                        "Name a catchable class; the boundary and facade classes never enter a route.",
                    ));
                }
                if let Some(message) = step.message.as_deref() {
                    if message.len() > crate::route::THROW_EXCEPTION_MESSAGE_MAXIMUM_BYTES {
                        route_findings.push(finding(
                            CheckCode::RouteThrowExceptionMessage,
                            &format!("{prefix}/steps{path}/parameters/message"),
                            &format!(
                                "the throwException message is longer than {} bytes",
                                crate::route::THROW_EXCEPTION_MESSAGE_MAXIMUM_BYTES
                            ),
                            "Shorten the constant message; the profile's problemDetail slot carries it to the caller.",
                        ));
                    }
                }
            }
            Step::ConvertBodyTo(convert) => {
                push_convert_findings(
                    &mut route_findings,
                    &format!("{prefix}/steps{path}"),
                    "convertBodyTo",
                    convert,
                    &code_map_ids,
                    &api_key_headers,
                );
            }
            Step::ConvertHeaderTo(convert) => {
                push_convert_findings(
                    &mut route_findings,
                    &format!("{prefix}/steps{path}"),
                    "convertHeaderTo",
                    convert,
                    &code_map_ids,
                    &api_key_headers,
                );
            }
            Step::ConvertPropertyTo(convert) => {
                push_convert_findings(
                    &mut route_findings,
                    &format!("{prefix}/steps{path}"),
                    "convertPropertyTo",
                    convert,
                    &code_map_ids,
                    &api_key_headers,
                );
            }
            Step::Split(split) => {
                if split.maximum_items.is_none() {
                    route_findings.push(finding(
                        CheckCode::RouteMaximumItemsRequired,
                        &format!("{prefix}/steps{path}"),
                        "the split declares no maximumItems bound",
                        "Declare maximumItems on every split.",
                    ));
                }
                if !split.stop_on_exception {
                    walk_steps(&split.steps, &mut |inner, inner_path| {
                        if let Step::To(to) = inner {
                            if is_non_safe_to(to, pack) {
                                route_findings.push(finding(
                                    CheckCode::RouteNonSafeSendInSplit,
                                    &format!("{prefix}/steps{path}/steps{inner_path}"),
                                    "a non-safe send sits inside a split without stopOnException",
                                    "Set stopOnException on the split, or move the send out.",
                                ));
                            }
                        }
                    });
                }
                // Camel makes stopOnException exclusive with the failure
                // accounting: stopping at the first failure leaves no
                // threshold to reach.
                if split.stop_on_exception
                    && (split.error_threshold.is_some() || split.maximum_failed_records.is_some())
                {
                    route_findings.push(finding(
                        CheckCode::RouteStopOnExceptionExclusive,
                        &format!("{prefix}/steps{path}"),
                        "the split sets stopOnException beside its failure accounting",
                        "Keep stopOnException or the failure accounting, not both.",
                    ));
                }
            }
            Step::Choice(choice) => {
                for (when_index, when) in choice.when.iter().enumerate() {
                    let pointer = &format!("{prefix}/steps{path}/when/{when_index}");
                    match when.language_members() {
                        0 => route_findings.push(finding(
                            CheckCode::RoutePredicateLanguageRequired,
                            pointer,
                            "the when clause carries no predicate language key",
                            "Add exactly one language key (constant, header, exchangeProperty, jsonpath, or rhai).",
                        )),
                        1 => {}
                        _ => route_findings.push(finding(
                            CheckCode::RoutePredicateAmbiguous,
                            pointer,
                            "the when clause carries more than one predicate language key",
                            "Keep exactly one language key beside steps.",
                        )),
                    }
                }
            }
            Step::Filter(filter) => {
                let pointer = &format!("{prefix}/steps{path}");
                match filter.language_members() {
                    0 => route_findings.push(finding(
                        CheckCode::RoutePredicateLanguageRequired,
                        pointer,
                        "the filter carries no predicate language key",
                        "Add exactly one language key (constant, header, exchangeProperty, jsonpath, or rhai).",
                    )),
                    1 => {}
                    _ => route_findings.push(finding(
                        CheckCode::RoutePredicateAmbiguous,
                        pointer,
                        "the filter carries more than one predicate language key",
                        "Keep exactly one language key beside steps.",
                    )),
                }
            }
            Step::Loop(loop_step) => {
                let pointer = &format!("{prefix}/steps{path}");
                match loop_step.language_members() {
                    0 => route_findings.push(finding(
                        CheckCode::RoutePredicateLanguageRequired,
                        pointer,
                        "the loop carries no count or predicate language key",
                        "Add exactly one language key (constant, header, exchangeProperty, jsonpath, or rhai).",
                    )),
                    1 => {}
                    _ => route_findings.push(finding(
                        CheckCode::RoutePredicateAmbiguous,
                        pointer,
                        "the loop carries more than one count or predicate language key",
                        "Keep exactly one language key beside maximumIterations and steps.",
                    )),
                }
                if loop_step.maximum_iterations.is_none() {
                    route_findings.push(finding(
                        CheckCode::RouteMaximumIterationsRequired,
                        pointer,
                        "the loop declares no maximumIterations bound",
                        "Declare maximumIterations on every loop.",
                    ));
                }
                // A counted loop above its own bound can never finish by
                // counting; refuse it here instead of failing at runtime.
                if !loop_step.do_while {
                    if let (Some(count), Some(bound)) =
                        (loop_step.constant.as_ref(), loop_step.maximum_iterations)
                    {
                        if count.as_u64().is_some_and(|count| count > bound.get()) {
                            route_findings.push(finding(
                                CheckCode::RouteLoopCountAboveBound,
                                pointer,
                                "the loop's constant count exceeds maximumIterations",
                                "Raise maximumIterations above the count, or lower the count.",
                            ));
                        }
                    }
                }
            }
            Step::CircuitBreaker(breaker) => {
                for (member, classes) in [
                    ("recordException", breaker.record_exception.as_ref()),
                    ("ignoreException", breaker.ignore_exception.as_ref()),
                ] {
                    let Some(classes) = classes else { continue };
                    let pointer = format!("{prefix}/steps{path}/{member}");
                    if classes.is_empty() {
                        route_findings.push(finding(
                            CheckCode::RouteEmptyExceptionList,
                            &pointer,
                            "a circuit-breaker exception filter is empty",
                            "Remove the filter, or name at least one catchable route error class.",
                        ));
                    }
                    if classes
                        .iter()
                        .any(|class| class.is_uncatchable() || class.is_facade())
                    {
                        route_findings.push(finding(
                            CheckCode::RouteCircuitBreakerExceptionClass,
                            &pointer,
                            "a circuit-breaker exception filter names a boundary or facade class",
                            "Name only catchable classes that can arise inside the guarded route steps.",
                        ));
                    }
                }
            }
            Step::ErrorHandler(handler) => {
                let members = handler.default_error_handler.is_some() as usize
                    + handler.no_error_handler.is_some() as usize;
                if members != 1 {
                    route_findings.push(finding(
                        CheckCode::RouteErrorHandlerShape,
                        &format!("{prefix}/steps{path}"),
                        "the errorHandler carries none or both handlers",
                        "Carry exactly one of defaultErrorHandler or noErrorHandler.",
                    ));
                }
                if let Some(handler) = handler.default_error_handler.as_ref() {
                    // A retryWhile only stops redelivery earlier; with no
                    // redeliveries behind it, it could never fire.
                    if handler.retry_while.is_some()
                        && handler
                            .redelivery_policy
                            .as_ref()
                            .map(|policy| policy.maximum_redeliveries.get())
                            .unwrap_or(0)
                            == 0
                    {
                        route_findings.push(finding(
                            CheckCode::RouteRetryWhileWithoutRedeliveries,
                            &format!("{prefix}/steps{path}"),
                            "a retryWhile predicate sits on a defaultErrorHandler with maximumRedeliveries 0",
                            "Set maximumRedeliveries above zero, or drop the retryWhile.",
                        ));
                    }
                }
            }
            Step::OnException(clause)
                if clause
                    .exception
                    .iter()
                    .any(|class| class.is_uncatchable() || class.is_facade()) =>
            {
                route_findings.push(finding(
                    CheckCode::RouteUncatchableClause,
                    &format!("{prefix}/steps{path}"),
                    "an onException clause names a class no clause may name",
                    "Remove the clause; the boundary and facade classes cannot be handled.",
                ));
            }
            Step::DoTry(do_try)
                if do_try.do_catch.iter().any(|catch| {
                    catch
                        .exception
                        .iter()
                        .any(|class| class.is_uncatchable() || class.is_facade())
                }) =>
            {
                route_findings.push(finding(
                    CheckCode::RouteUncatchableClause,
                    &format!("{prefix}/steps{path}"),
                    "a doCatch clause names a class no clause may name",
                    "Remove the clause; the boundary and facade classes cannot be handled.",
                ));
            }
            // A retryWhile only stops redelivery earlier; with no
            // redeliveries behind it, it could never fire. The effective
            // policy is the clause's own, or the handler's only when a
            // clause with no policy also has no output steps.
            Step::OnException(clause)
                if clause.retry_while.is_some()
                    && effective_clause_redelivery_policy(clause, handler_policy)
                        .map(|policy| policy.maximum_redeliveries.get())
                        .unwrap_or(0)
                        == 0 =>
            {
                route_findings.push(finding(
                    CheckCode::RouteRetryWhileWithoutRedeliveries,
                    &format!("{prefix}/steps{path}"),
                    "a retryWhile predicate sits on an onException clause with maximumRedeliveries 0",
                    "Set maximumRedeliveries above zero, or drop the retryWhile.",
                ));
            }
            Step::OnException(clause) => {
                if clause.exception.is_empty() {
                    route_findings.push(finding(
                        CheckCode::RouteEmptyExceptionList,
                        &format!("{prefix}/steps{path}"),
                        "the onException clause names no error class",
                        "Name at least one error class the clause matches.",
                    ));
                }
                if clause.handled == Some(true) && clause.continued == Some(true) {
                    route_findings.push(finding(
                        CheckCode::RouteHandledAndContinued,
                        &format!("{prefix}/steps{path}"),
                        "the onException clause sets handled and continued together",
                        "Keep handled or continued, not both.",
                    ));
                }
            }
            Step::DoTry(do_try) => {
                if do_try.do_catch.is_empty() && do_try.do_finally.is_none() {
                    route_findings.push(finding(
                        CheckCode::RouteDoTryClauseRequired,
                        &format!("{prefix}/steps{path}"),
                        "doTry declares neither doCatch nor doFinally",
                        "Declare at least one doCatch clause or a doFinally clause.",
                    ));
                }
                for (catch_index, catch) in do_try.do_catch.iter().enumerate() {
                    if catch.exception.is_empty() {
                        route_findings.push(finding(
                            CheckCode::RouteEmptyExceptionList,
                            &format!("{prefix}/steps{path}/doCatch/{catch_index}"),
                            "the doCatch clause names no error class",
                            "Name at least one error class the clause matches.",
                        ));
                    }
                }
            }
            _ => {}
        });

        // Header writes and reads stay bounded.
        check_route_headers(
            prefix,
            steps,
            &allowlist,
            &api_key_headers,
            &mut route_findings,
        );

        // A non-safe send naming an operation the endpoint does not
        // declare is a reference defect on its own (CFG-ID-4).
        for send in &sends {
            let declared = send.operation.as_ref().is_none_or(|operation| {
                pack.endpoints
                    .get(send.endpoint.as_str())
                    .is_some_and(|endpoint| {
                        endpoint
                            .operations
                            .iter()
                            .any(|op| op.id.as_str() == operation.as_str())
                    })
            });
            if !declared {
                findings.push(finding(
                    CheckCode::RouteUnknownOperation,
                    prefix,
                    "the send names no operation its endpoint declares",
                    "Name an operation the send's endpoint declares.",
                ));
            }
        }
        // Redelivery over a non-safe send needs every non-safe send the
        // route makes to carry an idempotentUpstream claim.
        if declares_redelivery(steps)
            && !sends
                .iter()
                .all(|send| send_claims_idempotent(pack, &send.endpoint, send.operation.as_ref()))
        {
            findings.push(finding(
                CheckCode::RouteRedeliveryOverNonSafeSend,
                prefix,
                "redelivery is declared over a non-safe send without an idempotentUpstream claim",
                "Declare idempotentUpstream on the endpoint operation, or drop the redelivery.",
            ));
        }
        // Redelivery applies only to upstream component sends; a
        // declaration whose reachable sends are all `direct:` could never
        // take effect, and no send is multiplied twice.
        if declares_redelivery(steps) && !reaches_component_send(steps, &bodies, 0) {
            findings.push(finding(
                CheckCode::RouteRedeliveryWithoutUpstreamSend,
                prefix,
                "redelivery is declared but the route reaches no http:, graphql: or postgres: send",
                "Send to an http: or graphql: endpoint, or drop the redelivery.",
            ));
        }
        findings.extend(route_findings);
    }

    for (index, route) in pack.routes.iter().enumerate() {
        if route.from.uri.component != SendComponent::Direct {
            findings.push(finding(
                CheckCode::RouteFromNotDirect,
                &format!("/routes/{index}/from/uri"),
                "a route consumes outside the direct: scheme",
                "Declare a direct: from; the rest consumer dispatches to direct routes.",
            ));
        }
    }
    findings
}

/// The governed-ingestion boundary checks over one pack and project: source routes
/// stay entry points (no facade binding reaches one, no `direct:` send
/// calls one), the job-only components and the `pollEnrich` step stay out
/// of every facade-reachable route, a `file:` or `sftp:` URI is never a
/// send destination, a poll names a declared endpoint of its scheme under
/// a mandatory timeout and a closed decoder, a `postgres:` send stays
/// within its shape and parameter bound, and a facade-reachable endpoint
/// keeps the facade response ceiling.
#[must_use]
pub fn check_job_boundaries(pack: &AdapterPack, project: &AdapterProject) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let source_ids: HashSet<&str> = pack
        .source_routes
        .iter()
        .map(|source| source.id.as_str())
        .collect();
    // A source route is a job entry point: no facade binding may reach it.
    for (index, binding) in project.bindings.iter().enumerate() {
        if source_ids.contains(binding.route.as_str()) {
            findings.push(job_finding(
                JobCode::SourceBoundRefused,
                &format!("/bindings/{index}/route"),
                "a facade binding names a source route",
                "Bind a facade operation to an internal route; a source route is a job entry point only.",
            ));
        }
    }
    // The bodies the boundary checks walk: the internal bodies by from
    // name, at their authored positions, plus the source routes.
    let bodies = route_bodies(pack, project);
    let body_prefixes = authored_body_prefixes(pack, project);
    let instantiated_ids: HashSet<&str> = project
        .templated_routes
        .iter()
        .map(|instantiated| instantiated.route_id.as_str())
        .collect();
    let mut ordered: Vec<(&str, &[Step], String)> = bodies
        .iter()
        .filter(|(id, _)| !instantiated_ids.contains(*id))
        .map(|(id, steps)| {
            let prefix = body_prefixes
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("/routes/{id}"));
            (*id, *steps, prefix)
        })
        .collect();
    ordered.sort_by_key(|(id, _, _)| *id);
    for (index, source) in pack.source_routes.iter().enumerate() {
        ordered.push((
            source.id.as_str(),
            source.steps.as_slice(),
            format!("/sourceRoutes/{index}"),
        ));
    }
    let facade = facade_reachable_bodies(pack, project);
    let mut facade_endpoints: HashSet<&str> = HashSet::new();
    for (_, steps, prefix) in &ordered {
        let reachable = facade.contains(steps);
        walk_steps(steps, &mut |step, path| {
            let pointer = format!("{prefix}/steps{path}");
            match step {
                Step::To(to) => {
                    if reachable {
                        if to.uri.component == SendComponent::Postgres {
                            findings.push(job_finding(
                                JobCode::ComponentFacadeRefused,
                                &pointer,
                                "a job component send sits in a facade-reachable route",
                                "Move the postgres send into a source route or an internal route no facade binding reaches.",
                            ));
                        }
                        if matches!(
                            to.uri.component,
                            SendComponent::Http
                                | SendComponent::GraphQl
                                | SendComponent::Postgres
                                | SendComponent::SqliteExtract
                        ) {
                            facade_endpoints.insert(to.uri.id.as_str());
                        }
                    }
                    job_send_checks(
                        &mut findings,
                        &pointer,
                        &to.uri,
                        to.parameters.as_ref(),
                        &source_ids,
                    );
                }
                Step::Enrich(enrich) => {
                    if reachable {
                        if enrich.uri.component == SendComponent::Postgres {
                            findings.push(job_finding(
                                JobCode::ComponentFacadeRefused,
                                &pointer,
                                "a job component enrichment sits in a facade-reachable route",
                                "Move the postgres enrichment into a source route or an internal route no facade binding reaches.",
                            ));
                        }
                        if matches!(
                            enrich.uri.component,
                            SendComponent::Http
                                | SendComponent::GraphQl
                                | SendComponent::Postgres
                                | SendComponent::SqliteExtract
                        ) {
                            facade_endpoints.insert(enrich.uri.id.as_str());
                        }
                    }
                    job_send_checks(
                        &mut findings,
                        &pointer,
                        &enrich.uri,
                        enrich.parameters.as_ref(),
                        &source_ids,
                    );
                }
                Step::PollEnrich(poll) => {
                    if reachable {
                        findings.push(job_finding(
                            JobCode::PollFacadeRefused,
                            &pointer,
                            "a pollEnrich step sits in a facade-reachable route",
                            "Move the poll into a source route or an internal route no facade binding reaches; the facade never polls.",
                        ));
                    }
                    poll_enrich_checks(&mut findings, &pointer, poll, pack);
                }
                _ => {}
            }
        });
    }
    // A facade-reachable endpoint keeps the facade response ceiling; only
    // an endpoint the facade can never reach may declare up to the
    // platform cap.
    let evidence_only_endpoints = evidence_only_endpoint_ids(pack);
    for (index, endpoint) in pack.endpoints.iter().enumerate() {
        if facade_endpoints.contains(endpoint.id.as_str())
            && evidence_only_endpoints.contains(endpoint.id.as_str())
        {
            if let Some(finding) = ordinary_attempt_timeout_finding(endpoint, index) {
                findings.push(finding);
            }
        }
        if facade_endpoints.contains(endpoint.id.as_str())
            && endpoint.maximum_response_bytes.get() > MAXIMUM_RESPONSE_BYTES
        {
            findings.push(job_finding(
                JobCode::EndpointResponseBound,
                &format!("/endpoints/{index}/maximumResponseBytes"),
                "a facade-reachable endpoint declares a response bound above the facade ceiling",
                "Keep the endpoint within the facade ceiling; only an endpoint no facade route reaches may declare up to the platform cap.",
            ));
        }
    }
    findings
}

/// Endpoint ids whose complete authored reachability is Evidence-only. An
/// undeclared endpoint is ordinary by default: the exemption is granted only
/// when at least one Evidence source reaches it and no governed-ingestion
/// source does. Facade reachability is composed with the project later in
/// [`check_job_boundaries`].
fn evidence_only_endpoint_ids(pack: &AdapterPack) -> HashSet<String> {
    let bodies: HashMap<&str, &[Step]> = pack
        .routes
        .iter()
        .map(|route| (route.from.uri.id.as_str(), route.steps.as_slice()))
        .collect();
    let mut evidence = HashSet::new();
    let mut ordinary = HashSet::new();
    for source in &pack.source_routes {
        if source.evidence.is_some() {
            collect_source_endpoint_ids(&source.steps, &bodies, &mut evidence);
        }
        let job_declared = source.scan.is_some()
            || source.next_recovery.is_some()
            || source.edits.is_some()
            || source.rescan_delay_seconds.is_some();
        let ingestion = (source.evidence.is_none() && source.projection.is_none()) || job_declared;
        if ingestion {
            collect_source_endpoint_ids(&source.steps, &bodies, &mut ordinary);
        }
    }
    evidence.retain(|endpoint| !ordinary.contains(endpoint));
    evidence
}

/// Collect every endpoint a source can reach through bounded, acyclic
/// `direct:` expansion. Route graph diagnostics report a cycle or excessive
/// depth separately; this policy walk stops revisiting a named body.
pub fn collect_source_endpoint_ids(
    root: &[Step],
    bodies: &HashMap<&str, &[Step]>,
    endpoints: &mut HashSet<String>,
) {
    let mut queue = std::collections::VecDeque::from([root]);
    let mut visited_direct = HashSet::new();
    while let Some(steps) = queue.pop_front() {
        walk_steps(steps, &mut |step, _| match step {
            Step::To(to) => {
                if to.uri.component == SendComponent::Direct {
                    if visited_direct.insert(to.uri.id.as_str()) {
                        if let Some(target) = bodies.get(to.uri.id.as_str()) {
                            queue.push_back(*target);
                        }
                    }
                } else {
                    endpoints.insert(to.uri.id.clone());
                }
            }
            Step::Enrich(enrich) => {
                if enrich.uri.component == SendComponent::Direct {
                    if visited_direct.insert(enrich.uri.id.as_str()) {
                        if let Some(target) = bodies.get(enrich.uri.id.as_str()) {
                            queue.push_back(*target);
                        }
                    }
                } else {
                    endpoints.insert(enrich.uri.id.clone());
                }
            }
            Step::PollEnrich(poll) => {
                if let Some((_, endpoint)) = poll.uri.split_once(':') {
                    if !endpoint.is_empty() {
                        endpoints.insert(endpoint.to_string());
                    }
                }
            }
            _ => {}
        });
    }
}

fn ordinary_attempt_timeout_finding(
    endpoint: &crate::pack::Endpoint,
    index: usize,
) -> Option<Diagnostic> {
    let path = format!("/endpoints/{index}/attemptTimeoutMilliseconds");
    match endpoint.attempt_timeout_milliseconds {
        None => Some(finding(
            CheckCode::PackAttemptTimeoutMissing,
            &path,
            "an endpoint reachable outside Evidence declares no attempt timeout",
            "Declare attemptTimeoutMilliseconds from 1 through 10000 for every facade or job endpoint; only an Evidence-only endpoint may omit it.",
        )),
        Some(timeout) if timeout.get() > MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS => Some(finding(
            CheckCode::PackAttemptTimeoutAboveOrdinaryMaximum,
            &path,
            "an endpoint reachable outside Evidence declares an attempt timeout above the ordinary maximum",
            "Keep attemptTimeoutMilliseconds at or below 10000 for every facade or job endpoint; only an Evidence-only endpoint may declare a longer finite attempt.",
        )),
        Some(_) => None,
    }
}

/// The bodies the facade bindings reach, transitively through `direct:`
/// sends, as sets of body steps. Two names aliasing one body (a pack
/// route's id and its from name) collapse, because the set keys on the
/// steps themselves.
fn facade_reachable_bodies<'a>(
    pack: &'a AdapterPack,
    project: &'a AdapterProject,
) -> HashSet<&'a [Step]> {
    let bodies = route_bodies(pack, project);
    let by_id = route_bodies_by_id(pack, project);
    facade_reachable_route_names(pack, project)
        .into_iter()
        .filter_map(|name| {
            bodies
                .get(name.as_str())
                .copied()
                .or_else(|| by_id.get(name.as_str()).copied())
        })
        .collect()
}

/// Every internal route name a facade binding can reach, retaining names
/// rather than body equality so two distinct routes with identical steps do
/// not gain each other's authority.
fn facade_reachable_route_names(pack: &AdapterPack, project: &AdapterProject) -> HashSet<String> {
    let bodies = route_bodies(pack, project);
    let by_id = route_bodies_by_id(pack, project);
    let mut queue: std::collections::VecDeque<String> = project
        .bindings
        .iter()
        .map(|binding| binding.route.as_str().to_string())
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(steps) = bodies
            .get(name.as_str())
            .copied()
            .or_else(|| by_id.get(name.as_str()).copied())
        {
            let mut targets = Vec::new();
            collect_direct_targets(steps, &mut targets);
            for target in targets {
                queue.push_back(target.to_string());
            }
        }
    }
    seen
}

/// The send checks of the job boundary, applied over every body: a
/// `file:`, `rabbitmq:`, or `sftp:` URI is never a send destination, a `direct:` send
/// never targets a source route, and a `postgres:` send stays within its
/// shape and its named-parameter bound.
fn job_send_checks(
    findings: &mut Vec<Diagnostic>,
    pointer: &str,
    uri: &crate::model::SendUri,
    parameters: Option<&crate::route::ToParameters>,
    source_ids: &HashSet<&str>,
) {
    if let Some(parameters) = parameters {
        if !matches!(
            uri.component,
            SendComponent::Postgres | SendComponent::SqliteExtract
        ) && !parameters.query_parameters.is_empty()
        {
            findings.push(finding(
                CheckCode::RouteGraphQlSendMembers,
                &format!("{pointer}/parameters/queryParameters"),
                "the send carries queryParameters, which only a postgres send takes",
                "Remove queryParameters; a postgres send's named parameters ride queryParameters.",
            ));
        }
    }
    match uri.component {
        SendComponent::File | SendComponent::RabbitMq | SendComponent::Sftp => {
            findings.push(job_finding(
                JobCode::SendComponentRefused,
                pointer,
                "a send targets a job source",
                "Read a file, RabbitMQ, or SFTP source through a pollEnrich step; no send targets a job source.",
            ));
        }
        SendComponent::Direct => {
            if source_ids.contains(uri.id.as_str()) {
                findings.push(job_finding(
                    JobCode::SourceCalledRefused,
                    pointer,
                    "a direct send targets a source route",
                    "Call an internal route; a source route is a job entry point, not a subroutine.",
                ));
            }
        }
        SendComponent::Postgres | SendComponent::SqliteExtract => {
            if let Some(parameters) = parameters {
                if parameters.query_parameters.len() > MAXIMUM_POSTGRES_QUERY_PARAMETERS {
                    findings.push(job_finding(
                        JobCode::PostgresParametersUnbounded,
                        &format!("{pointer}/parameters/queryParameters"),
                        "the postgres send carries more named parameters than the bound",
                        "Keep the named parameters within the 16-parameter bound.",
                    ));
                }
                for member in postgres_send_member_faults(parameters) {
                    findings.push(job_finding(
                        JobCode::PostgresSendMembers,
                        &format!("{pointer}/parameters/{member}"),
                        "the postgres send carries a member its component does not take",
                        "A postgres send carries queryParameters only; the HTTP request members ride an http send.",
                    ));
                }
            }
        }
        SendComponent::Http | SendComponent::GraphQl => {}
    }
}

/// The members a `postgres:` send must not carry: it shapes no HTTP
/// request and takes no URL query; its named parameters ride
/// `queryParameters`.
fn postgres_send_member_faults(parameters: &crate::route::ToParameters) -> Vec<&'static str> {
    let mut members = Vec::new();
    if parameters.http_method.is_some() {
        members.push("httpMethod");
    }
    if parameters.path.is_some() {
        members.push("path");
    }
    if !parameters.path_parameters.is_empty() {
        members.push("pathParameters");
    }
    if !parameters.query.is_empty() {
        members.push("query");
    }
    if parameters.ok_status_code_range.is_some() {
        members.push("okStatusCodeRange");
    }
    members
}

/// One `pollEnrich` step's own checks, applied wherever the step appears:
/// the mandatory timeout, the closed decoder set, and a static URI naming
/// a declared endpoint whose component matches the scheme.
fn poll_enrich_checks(
    findings: &mut Vec<Diagnostic>,
    pointer: &str,
    poll: &crate::route::PollEnrichStep,
    pack: &AdapterPack,
) {
    if poll.timeout_milliseconds.is_none() {
        findings.push(job_finding(
            JobCode::PollTimeout,
            &format!("{pointer}/timeoutMilliseconds"),
            "the pollEnrich declares no timeoutMilliseconds",
            "Declare timeoutMilliseconds within 1 to 10000; one read is bounded.",
        ));
    }
    if let Some(decoder) = &poll.decoder {
        if !POLL_DECODER_NAMES.contains(&decoder.name()) {
            findings.push(job_finding(
                JobCode::DecoderUnknown,
                &format!("{pointer}/decoder"),
                "the pollEnrich names no decoder the engine carries",
                "Name csv, jsonl, rabbitmq-json, or raw; an absent decoder reads raw for file-shaped sources.",
            ));
        }
        if let crate::route::PollDecoder::Csv(csv) = decoder {
            for (member, character) in [
                ("delimiter", Some(csv.delimiter)),
                ("quote", Some(csv.quote)),
                ("commentMarker", csv.comment_marker),
            ] {
                if character.is_some_and(|character| !character.is_ascii()) {
                    findings.push(job_finding(
                        JobCode::DecoderUnknown,
                        &format!("{pointer}/decoder/{member}"),
                        "the CSV decoder declares a syntax character outside ASCII",
                        "Declare one ASCII character for CSV syntax.",
                    ));
                }
            }
        }
    }
    if !poll.valid_key_pointer() {
        findings.push(job_finding(JobCode::PollKeyPointer,
            &format!("{pointer}/keyPointer"),
            "the row identity selector is missing, malformed, overbound, or selected for a non-row decoder",
            "Declare one RFC 6901 keyPointer of at most 512 bytes for csv or jsonl only; the selected row key must be a non-empty string."));
    }
    let named = match poll.uri.split_once(':') {
        Some(("file", id)) if !id.is_empty() => Some((ComponentKind::File, id)),
        Some(("rabbitmq", id)) if !id.is_empty() => Some((ComponentKind::RabbitMq, id)),
        Some(("sftp", id)) if !id.is_empty() => Some((ComponentKind::Sftp, id)),
        _ => None,
    };
    let decoder_name = poll.decoder.as_ref().map(crate::route::PollDecoder::name);
    if matches!(named, Some((ComponentKind::RabbitMq, _))) && decoder_name != Some("rabbitmq-json")
    {
        findings.push(job_finding(
            JobCode::DecoderUnknown,
            &format!("{pointer}/decoder"),
            "the rabbitmq pollEnrich does not select its one-message JSON profile",
            "Set decoder to rabbitmq-json; RabbitMQ payload syntax is never guessed.",
        ));
    }
    if decoder_name == Some("rabbitmq-json") && !matches!(named, Some((ComponentKind::RabbitMq, _)))
    {
        findings.push(job_finding(
            JobCode::DecoderUnknown,
            &format!("{pointer}/decoder"),
            "the rabbitmq-json profile is selected for a different source component",
            "Use rabbitmq-json only with a declared rabbitmq: endpoint.",
        ));
    }
    match named.and_then(|(kind, id)| pack.endpoints.get(id).map(|endpoint| (kind, endpoint))) {
        Some((kind, endpoint)) if endpoint.component != kind => {
            findings.push(job_finding(
                JobCode::PollEndpointKind,
                &format!("{pointer}/uri"),
                "the pollEnrich uri names an endpoint whose component does not match the scheme",
                "Name a file:, rabbitmq:, or sftp: endpoint whose component matches the uri scheme.",
            ));
        }
        Some(_) => {}
        None => {
            findings.push(job_finding(
                JobCode::PollEndpointUnknown,
                &format!("{pointer}/uri"),
                "the pollEnrich uri names no declared job source endpoint",
                "Name an endpoint the pack declares with the file, rabbitmq, or sftp component.",
            ));
        }
    }
}

/// A route's header writes and reads stay bounded: no `setHeader` or
/// `removeHeader` names a credential, cookie, host, hop-by-hop, engine, or
/// facade-input header, and every `header` expression reads a facade
/// input, an engine-placed header, a response header some endpoint
/// allowlist declares, or a header an earlier step of the same body set.
/// Findings sit at the step.
fn check_route_headers(
    prefix: &str,
    steps: &[Step],
    allowlist: &HashSet<String>,
    api_key_headers: &HashSet<String>,
    findings: &mut Vec<Diagnostic>,
) {
    let mut placed: HashSet<String> = HashSet::new();
    walk_steps(steps, &mut |step, path| {
        let pointer = format!("{prefix}/steps{path}");
        // Reads answer before the step runs, so a step's own setHeader
        // does not authorize its own value.
        for expression in step_expressions(step) {
            if let Expression::Header(name) = expression {
                if !is_header_read_known(&name, &placed, allowlist) {
                    findings.push(finding(
                        CheckCode::RouteUnknownHeader,
                        &pointer,
                        "the route reads a header nothing places",
                        "Read only a facade input, an engine-placed header, a header an endpoint response allowlist declares, or a header an earlier step of this route sets.",
                    ));
                }
            }
        }
        match step {
            Step::SetHeader(header) if !is_header_token(&header.name) => {
                findings.push(finding(
                    CheckCode::RouteInvalidHeaderName,
                    &pointer,
                    "the setHeader name is not an RFC 9110 header-name token",
                    "Write the header name as an RFC 9110 token.",
                ));
            }
            Step::SetHeader(header)
                if is_route_unwritable_header_name(&header.name)
                    || api_key_headers.contains(&header.name.to_ascii_lowercase()) =>
            {
                findings.push(finding(
                    CheckCode::RouteReservedHeaderName,
                    &pointer,
                    "the route sets a header reserved to the consumer, the engine, the HTTP hop, or an endpoint credential",
                    "Set only headers the route owns; credential, api-key, cookie, host, hop-by-hop, engine, and facade-input headers are never written by a route.",
                ));
            }
            // A setHeader the route owns places its name for the reads
            // after it.
            Step::SetHeader(header) => {
                placed.insert(header.name.to_ascii_lowercase());
            }
            Step::RemoveHeader(name)
                if is_route_unwritable_header_name(name)
                    || api_key_headers.contains(&name.to_ascii_lowercase()) =>
            {
                findings.push(finding(
                    CheckCode::RouteReservedHeaderName,
                    &pointer,
                    "the route removes a header reserved to the consumer, the engine, the HTTP hop, or an endpoint credential",
                    "Remove only headers the route owns; credential, api-key, cookie, host, hop-by-hop, engine, and facade-input headers are never written by a route.",
                ));
            }
            Step::SetProperty(property) if is_route_unwritable_property_name(&property.name) => {
                findings.push(finding(
                    CheckCode::RouteReservedPropertyName,
                    &pointer,
                    "the route sets a property reserved to the engine",
                    "Set only route-owned properties; Camel collection metadata and Adapter input properties are engine-owned.",
                ));
            }
            Step::RemoveProperty(name) if is_route_unwritable_property_name(name) => {
                findings.push(finding(
                    CheckCode::RouteReservedPropertyName,
                    &pointer,
                    "the route removes a property reserved to the engine",
                    "Remove only route-owned properties; Camel collection metadata and Adapter input properties are engine-owned.",
                ));
            }
            _ => {}
        }
    });
}

/// Whether a `to` send is a non-safe upstream send.
fn is_non_safe_to(to: &crate::route::ToStep, pack: &AdapterPack) -> bool {
    is_non_safe_upstream(
        to.uri.component,
        to.uri.id.as_str(),
        to.parameters.as_ref(),
        pack,
    )
}

/// Whether a send or enrichment to the component is a non-safe upstream
/// send: an `http:` destination whose effective method is unsafe, or a
/// `graphql:` destination whose operation the pack does not declare a
/// query. An `http:` send
/// that declares no method sends a POST body, Camel's default, so it
/// counts as one; a POST escapes only when the operation it names is
/// declared `safeUpstream` on its endpoint, the reviewed claim that the
/// upstream serves that POST as its safe search form. The claim never
/// rescues a PUT or PATCH, and a graphql send's safety comes from its
/// declared query kind alone. A `postgres:` send is a read-only query
/// so it counts as safe; the `file:` and
/// `sftp:` job sources are refused as sends outright.
pub fn is_non_safe_upstream(
    component: SendComponent,
    endpoint: &str,
    parameters: Option<&crate::route::ToParameters>,
    pack: &AdapterPack,
) -> bool {
    match component {
        SendComponent::Direct => false,
        SendComponent::Http => {
            let method = parameters
                .and_then(|parameters| parameters.http_method)
                .unwrap_or(HttpMethod::Post);
            // Unsafe unless the method itself is safe, or the POST names
            // an operation carrying the reviewed `safeUpstream` claim.
            !(method.is_safe()
                || method == HttpMethod::Post
                    && operation_claims_safe_upstream(endpoint, parameters, pack))
        }
        SendComponent::GraphQl => !is_declared_graphql_query(endpoint, parameters, pack),
        SendComponent::SqliteExtract
        | SendComponent::Postgres
        | SendComponent::File
        | SendComponent::RabbitMq
        | SendComponent::Sftp => false,
    }
}

/// Whether the send names an operation the pack declares on that
/// endpoint with `safeUpstream`, the reviewed claim that the upstream
/// serves the operation's POST as its safe search form. A send naming no
/// operation claims nothing.
fn operation_claims_safe_upstream(
    endpoint: &str,
    parameters: Option<&crate::route::ToParameters>,
    pack: &AdapterPack,
) -> bool {
    let Some(operation) = parameters.and_then(|parameters| parameters.operation.as_ref()) else {
        return false;
    };
    let Some(endpoint) = pack.endpoints.get(endpoint) else {
        return false;
    };
    endpoint
        .operations
        .iter()
        .any(|declared| declared.id.as_str() == operation.as_str() && declared.safe_upstream)
}

/// Whether the send names an operation the pack declares on that endpoint
/// as a GraphQL query, the only safe graphql send.
fn is_declared_graphql_query(
    endpoint: &str,
    parameters: Option<&crate::route::ToParameters>,
    pack: &AdapterPack,
) -> bool {
    let Some(operation) = parameters.and_then(|parameters| parameters.operation.as_ref()) else {
        return false;
    };
    let Some(endpoint) = pack.endpoints.get(endpoint) else {
        return false;
    };
    endpoint.operations.iter().any(|declared| {
        declared.id.as_str() == operation.as_str()
            && declared.graphql == Some(GraphQlOperationKind::Query)
    })
}

/// The conversion-step findings: `type` names a declared code map, the body form carries no
/// `name` or `toName` because the body is both source and target, the
/// named forms require `name`, and `toName` never stands alone.
fn push_convert_findings(
    route_findings: &mut Vec<Diagnostic>,
    pointer: &str,
    form: &str,
    convert: &crate::route::ConvertStep,
    code_map_ids: &HashSet<&str>,
    api_key_headers: &HashSet<String>,
) {
    let body_form = form == "convertBodyTo";
    if body_form && (convert.name.is_some() || convert.to_name.is_some()) {
        route_findings.push(finding(
            CheckCode::RouteConvertShape,
            pointer,
            "a convertBodyTo declares no name or toName; it converts the body",
            "Drop name and toName; the body is both the source and the target.",
        ));
    }
    if !body_form && convert.name.is_none() {
        route_findings.push(finding(
            CheckCode::RouteConvertShape,
            &format!("{pointer}/name"),
            &format!("a {form} names no header or property to convert"),
            "Name the header or property the step converts.",
        ));
    }
    if convert.name.is_none() && convert.to_name.is_some() {
        route_findings.push(finding(
            CheckCode::RouteConvertShape,
            &format!("{pointer}/toName"),
            "a conversion with toName and no name names no source",
            "Name the source with name; toName only redirects the result.",
        ));
    }
    // Apply the setHeader/setProperty reserved-name boundary to both the
    // source and redirected target. A conversion may neither read nor write
    // consumer, engine, transport, or credential state through those names.
    for (member, name) in [
        ("name", convert.name.as_deref()),
        ("toName", convert.to_name.as_deref()),
    ] {
        let Some(name) = name else { continue };
        if form == "convertHeaderTo"
            && (is_route_unwritable_header_name(name)
                || api_key_headers.contains(&name.to_ascii_lowercase()))
        {
            route_findings.push(finding(
                CheckCode::RouteReservedHeaderName,
                &format!("{pointer}/{member}"),
                "the conversion uses a header reserved to the consumer, the engine, the HTTP hop, or an endpoint credential",
                "Use only route-owned headers as conversion sources and targets.",
            ));
        }
        if form == "convertPropertyTo" && is_route_unwritable_property_name(name) {
            route_findings.push(finding(
                CheckCode::RouteReservedPropertyName,
                &format!("{pointer}/{member}"),
                "the conversion uses a property reserved to the engine",
                "Use only route-owned properties as conversion sources and targets; AdapterNextContinuation is the one reserved property a route may use.",
            ));
        }
    }
    match convert.code_map_id() {
        Some(id) if code_map_ids.contains(id) => {}
        _ => route_findings.push(finding(
            CheckCode::RouteCodeMapUnknown,
            &format!("{pointer}/type"),
            "the conversion names no declared code map",
            "Write type as codeMap:<id> naming a code map the pack declares.",
        )),
    }
}

/// The code-map checks: every
/// entry is a JSON scalar, and every declared map is referenced by at
/// least one verified mapping or conversion in a route or template. A
/// Rhai `code_map` call also references a map, but a script's references
/// are not statically countable; this check counts authored steps only.
fn code_map_checks(pack: &AdapterPack, tables: Option<&[&str]>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let mut referenced: HashSet<&str> = tables.unwrap_or_default().iter().copied().collect();
    let mut bodies: Vec<&[Step]> = pack
        .routes
        .iter()
        .map(|route| route.steps.as_slice())
        .collect();
    bodies.extend(
        pack.route_templates
            .iter()
            .map(|template| template.steps.as_slice()),
    );
    for steps in bodies {
        walk_steps(steps, &mut |step, _| {
            let convert = match step {
                Step::ConvertBodyTo(convert)
                | Step::ConvertHeaderTo(convert)
                | Step::ConvertPropertyTo(convert) => convert,
                _ => return,
            };
            if let Some(id) = convert.code_map_id() {
                referenced.insert(id);
            }
        });
    }
    for (index, map) in pack.code_maps.iter().enumerate() {
        for (key, value) in &map.entries {
            if value.is_array() || value.is_object() {
                findings.push(finding(
                    CheckCode::PackCodeMapEntryNotScalar,
                    &format!("/codeMaps/{index}/entries/{}", key.as_str()),
                    "the code map entry is not a JSON scalar",
                    "Map each key to a string, number, boolean, or null; a conversion writes the value whole.",
                ));
            }
        }
        if tables.is_some() && !referenced.contains(map.id.as_str()) {
            findings.push(finding(
                CheckCode::PackCodeMapUnreferenced,
                &format!("/codeMaps/{index}"),
                "no conversion step or bound mapping references the declared code map",
                "Reference the map from a conversion step or a selected mapping assignment, or remove it.",
            ));
        }
    }
    findings
}

/// The HTTP-send members a graphql send must not carry: the graphql shape
/// carries `operation` and the body only.
fn graphql_send_member_faults(parameters: &crate::route::ToParameters) -> Vec<&'static str> {
    let mut members = Vec::new();
    if parameters.http_method.is_some() {
        members.push("httpMethod");
    }
    if parameters.path.is_some() {
        members.push("path");
    }
    if !parameters.path_parameters.is_empty() {
        members.push("pathParameters");
    }
    if !parameters.query.is_empty() {
        members.push("query");
    }
    if parameters.ok_status_code_range.is_some() {
        members.push("okStatusCodeRange");
    }
    members
}

/// The `httpUri` member faults of a send or enrichment: an `http` send carries
/// exactly one of `path` and `httpUri`, with no `pathParameters` or `query`
/// beside an `httpUri` (the source-provided link is the complete request
/// target), and no other component carries the member at all. Each fault
/// names the missing or incompatible member.
fn http_uri_member_faults(
    component: SendComponent,
    parameters: Option<&crate::route::ToParameters>,
) -> Vec<&'static str> {
    match component {
        SendComponent::Http => {
            let Some(parameters) = parameters else {
                return vec!["path"];
            };
            let mut members = Vec::new();
            if parameters.http_uri.is_none() {
                if parameters.path.is_none() {
                    members.push("path");
                }
                return members;
            }
            if parameters.path.is_some() {
                members.push("path");
            }
            if !parameters.path_parameters.is_empty() {
                members.push("pathParameters");
            }
            if !parameters.query.is_empty() {
                members.push("query");
            }
            members
        }
        SendComponent::GraphQl
        | SendComponent::Direct
        | SendComponent::Postgres
        | SendComponent::SqliteExtract
        | SendComponent::File
        | SendComponent::RabbitMq
        | SendComponent::Sftp => parameters
            .and_then(|parameters| parameters.http_uri.as_ref())
            .map(|_| vec!["httpUri"])
            .unwrap_or_default(),
    }
}

/// The findings for one send's or enrichment's `httpUri` member faults,
/// emitted at the pointers of the members that carry them.
fn push_http_uri_member_findings(
    route_findings: &mut Vec<Diagnostic>,
    code_prefix: &str,
    component: SendComponent,
    parameters: Option<&crate::route::ToParameters>,
) {
    for member in http_uri_member_faults(component, parameters) {
        let has_http_uri = parameters.is_some_and(|parameters| parameters.http_uri.is_some());
        let (message, action) = match (member, has_http_uri) {
            ("path", false) => (
                "the HTTP send carries neither path nor httpUri",
                "Declare exactly one of path and httpUri on every HTTP send.",
            ),
            ("path", true) => (
                "the send carries path beside httpUri",
                "Declare exactly one of path and httpUri; a send cannot carry both.",
            ),
            ("pathParameters", true) => (
                "the send carries pathParameters beside httpUri",
                "Remove pathParameters; the source-provided link is sent as one origin-pinned address.",
            ),
            ("query", true) => (
                "the send carries a query beside httpUri",
                "Move the query parameters into the link; the query string a source wrote is sent as written.",
            ),
            _ => (
                "the send carries httpUri outside an http send",
                "Declare httpUri on an http send only; it pins a link to the endpoint origin.",
            ),
        };
        route_findings.push(finding(
            CheckCode::RouteHttpUriMembers,
            &format!("{code_prefix}/parameters/{member}"),
            message,
            action,
        ));
    }
}

/// Whether a header name is an RFC 9110 token: one or more `tchar`
/// octets, compared without case. Public so the runtime header filter
/// consumes the one shared predicate instead of forking it.
#[must_use]
pub fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
            )
        })
}

/// Whether a query key is a valid upstream wire name: non-empty, at most
/// 128 bytes, no ASCII control characters, and no `=` or `&` (their
/// unescaped meaning; the engine percent-encodes names and values on
/// send). Returns the value-free fault text.
fn query_key_fault(key: &str) -> Option<&'static str> {
    if key.is_empty() {
        return Some("the query key is empty");
    }
    if key.len() > 128 {
        return Some("the query key is longer than 128 bytes");
    }
    if key
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'=' || byte == b'&')
    {
        return Some("the query key carries an ASCII control character or an unescaped `=` or `&`");
    }
    None
}

/// Whether any step in the body declares redelivery beyond the first
/// attempt, or a `retryWhile`.
fn declares_redelivery(steps: &[Step]) -> bool {
    let mut declared = false;
    walk_steps(steps, &mut |step, _| match step {
        Step::ErrorHandler(handler)
            if handler
                .default_error_handler
                .as_ref()
                .is_some_and(|handler| {
                    handler
                        .redelivery_policy
                        .as_ref()
                        .is_some_and(|policy| policy.maximum_redeliveries.get() > 0)
                        || handler.retry_while.is_some()
                }) =>
        {
            declared = true;
        }
        Step::OnException(clause)
            if clause
                .redelivery_policy
                .as_ref()
                .is_some_and(|policy| policy.maximum_redeliveries.get() > 0)
                || clause.retry_while.is_some() =>
        {
            declared = true;
        }
        _ => {}
    });
    declared
}

/// Whether the send's endpoint operation declares `idempotentUpstream`. A
/// send naming no operation is never idempotent, and an operation id the
/// endpoint does not declare is refused on its own under
/// `adapter.route.unknown-operation`, never silently false.
pub fn send_claims_idempotent(
    pack: &AdapterPack,
    endpoint_id: &str,
    operation: Option<&ExternalId>,
) -> bool {
    let Some(endpoint) = pack.endpoints.get(endpoint_id) else {
        return false;
    };
    let Some(operation_id) = operation else {
        return false;
    };
    endpoint
        .operations
        .iter()
        .any(|op| op.id.as_str() == operation_id.as_str() && op.idempotent_upstream)
}

/// Whether any upstream component send (`http:`, `graphql:`, or a
/// `postgres:` source send) is reachable from the body, through
/// composite steps and `direct:` expansion. Redelivery applies only to component sends, so a
/// declaration whose reachable sends are all `direct:` has no effect.
/// The depth bound counts `direct:` hops only: composite nesting is
/// unbounded here and the cycle check guards the graph.
fn reaches_component_send(steps: &[Step], bodies: &HashMap<&str, &[Step]>, depth: usize) -> bool {
    if depth > MAX_DIRECT_DEPTH {
        return false;
    }
    steps.iter().any(|step| match step {
        Step::To(to) => match to.uri.component {
            SendComponent::Http | SendComponent::GraphQl | SendComponent::Postgres => true,
            SendComponent::SqliteExtract
            | SendComponent::File
            | SendComponent::RabbitMq
            | SendComponent::Sftp => false,
            SendComponent::Direct => bodies
                .get(to.uri.id.as_str())
                .is_some_and(|target| reaches_component_send(target, bodies, depth + 1)),
        },
        Step::Enrich(enrich) => match enrich.uri.component {
            SendComponent::Http | SendComponent::GraphQl => true,
            SendComponent::SqliteExtract
            | SendComponent::Postgres
            | SendComponent::File
            | SendComponent::RabbitMq
            | SendComponent::Sftp => false,
            SendComponent::Direct => bodies
                .get(enrich.uri.id.as_str())
                .is_some_and(|target| reaches_component_send(target, bodies, depth + 1)),
        },
        Step::Filter(filter) => reaches_component_send(&filter.steps, bodies, depth),
        Step::Split(split) => reaches_component_send(&split.steps, bodies, depth),
        Step::Loop(loop_step) => reaches_component_send(&loop_step.steps, bodies, depth),
        Step::Choice(choice) => {
            choice
                .when
                .iter()
                .any(|when| reaches_component_send(&when.steps, bodies, depth))
                || choice.otherwise.as_ref().is_some_and(|otherwise| {
                    reaches_component_send(&otherwise.steps, bodies, depth)
                })
        }
        Step::CircuitBreaker(breaker) => {
            reaches_component_send(&breaker.steps, bodies, depth)
                || breaker
                    .on_fallback
                    .as_ref()
                    .is_some_and(|fallback| reaches_component_send(&fallback.steps, bodies, depth))
        }
        Step::Throttle(throttle) => reaches_component_send(&throttle.steps, bodies, depth),
        Step::IdempotentConsumer(idempotent) => {
            reaches_component_send(&idempotent.steps, bodies, depth)
        }
        Step::OnException(clause) => reaches_component_send(&clause.steps, bodies, depth),
        Step::DoTry(do_try) => {
            reaches_component_send(&do_try.steps, bodies, depth)
                || do_try
                    .do_catch
                    .iter()
                    .any(|catch| reaches_component_send(&catch.steps, bodies, depth))
                || do_try.do_finally.as_ref().is_some_and(|do_finally| {
                    reaches_component_send(&do_finally.steps, bodies, depth)
                })
        }
        _ => false,
    })
}

/// One non-safe upstream send a route body can make.
struct NonSafeSend {
    /// The endpoint id the send names.
    endpoint: String,
    /// The endpoint operation the send names, when declared.
    operation: Option<ExternalId>,
    /// Whether the send sits inside an `idempotentConsumer`.
    inside_idempotency: bool,
    /// Whether the send runs per item or iteration (inside a `split` or
    /// `loop`).
    repeated: bool,
    /// The pointer of the send step inside its authored body, in the
    /// `/routes/{from}` and `/routeTemplates/{index}` space the route
    /// checks report.
    at: String,
}

/// Every non-safe upstream send a body can reach, with its enclosing
/// `idempotentConsumer` context and each send's pointer inside its
/// authored body. `prefixes` maps every direct-reachable body id to its
/// authored prefix; `prefix` is the starting body's own.
fn collect_non_safe_sends(
    steps: &[Step],
    bodies: &HashMap<&str, &[Step]>,
    prefixes: &HashMap<&str, String>,
    prefix: &str,
    pack: &AdapterPack,
) -> Vec<NonSafeSend> {
    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(
        steps: &'a [Step],
        prefix: &str,
        inside_idempotency: bool,
        repeated: bool,
        bodies: &HashMap<&'a str, &'a [Step]>,
        prefixes: &HashMap<&str, String>,
        pack: &AdapterPack,
        visiting: &mut Vec<&'a str>,
        depth: usize,
        sends: &mut Vec<NonSafeSend>,
    ) {
        // Direct expansion follows Camel's connection by from URI; a
        // cycle or a chain past the bounded depth stops here (the graph
        // checks report the cycle and depth separately).
        if depth > MAX_DIRECT_DEPTH {
            return;
        }
        for (index, step) in steps.iter().enumerate() {
            match step {
                Step::To(to) if is_non_safe_to(to, pack) => sends.push(NonSafeSend {
                    endpoint: to.uri.id.clone(),
                    operation: to.parameters.as_ref().and_then(|p| p.operation.clone()),
                    inside_idempotency,
                    repeated,
                    at: format!("{prefix}/{index}"),
                }),
                Step::Enrich(enrich)
                    if is_non_safe_upstream(
                        enrich.uri.component,
                        enrich.uri.id.as_str(),
                        enrich.parameters.as_ref(),
                        pack,
                    ) =>
                {
                    sends.push(NonSafeSend {
                        endpoint: enrich.uri.id.clone(),
                        operation: enrich
                            .parameters
                            .as_ref()
                            .and_then(|parameters| parameters.operation.clone()),
                        inside_idempotency,
                        repeated,
                        at: format!("{prefix}/{index}"),
                    });
                }
                Step::To(to) if to.uri.component == SendComponent::Direct => {
                    expand_direct(
                        &to.uri,
                        bodies,
                        prefixes,
                        pack,
                        visiting,
                        depth,
                        inside_idempotency,
                        repeated,
                        sends,
                    );
                }
                Step::Enrich(enrich) if enrich.uri.component == SendComponent::Direct => {
                    expand_direct(
                        &enrich.uri,
                        bodies,
                        prefixes,
                        pack,
                        visiting,
                        depth,
                        inside_idempotency,
                        repeated,
                        sends,
                    );
                }
                Step::IdempotentConsumer(idempotent) => {
                    walk(
                        &idempotent.steps,
                        &format!("{prefix}/{index}/steps"),
                        true,
                        repeated,
                        bodies,
                        prefixes,
                        pack,
                        visiting,
                        depth,
                        sends,
                    );
                }
                Step::Choice(choice) => {
                    for (when_index, when) in choice.when.iter().enumerate() {
                        walk(
                            &when.steps,
                            &format!("{prefix}/{index}/when/{when_index}/steps"),
                            inside_idempotency,
                            repeated,
                            bodies,
                            prefixes,
                            pack,
                            visiting,
                            depth,
                            sends,
                        );
                    }
                    if let Some(otherwise) = &choice.otherwise {
                        walk(
                            &otherwise.steps,
                            &format!("{prefix}/{index}/otherwise/steps"),
                            inside_idempotency,
                            repeated,
                            bodies,
                            prefixes,
                            pack,
                            visiting,
                            depth,
                            sends,
                        );
                    }
                }
                Step::Filter(filter) => walk(
                    &filter.steps,
                    &format!("{prefix}/{index}/steps"),
                    inside_idempotency,
                    repeated,
                    bodies,
                    prefixes,
                    pack,
                    visiting,
                    depth,
                    sends,
                ),
                Step::Split(split) => walk(
                    &split.steps,
                    &format!("{prefix}/{index}/steps"),
                    inside_idempotency,
                    true,
                    bodies,
                    prefixes,
                    pack,
                    visiting,
                    depth,
                    sends,
                ),
                Step::Loop(loop_step) => walk(
                    &loop_step.steps,
                    &format!("{prefix}/{index}/steps"),
                    inside_idempotency,
                    true,
                    bodies,
                    prefixes,
                    pack,
                    visiting,
                    depth,
                    sends,
                ),
                Step::CircuitBreaker(breaker) => {
                    walk(
                        &breaker.steps,
                        &format!("{prefix}/{index}/steps"),
                        inside_idempotency,
                        repeated,
                        bodies,
                        prefixes,
                        pack,
                        visiting,
                        depth,
                        sends,
                    );
                    if let Some(fallback) = &breaker.on_fallback {
                        walk(
                            &fallback.steps,
                            &format!("{prefix}/{index}/onFallback/steps"),
                            inside_idempotency,
                            repeated,
                            bodies,
                            prefixes,
                            pack,
                            visiting,
                            depth,
                            sends,
                        );
                    }
                }
                Step::Throttle(throttle) => walk(
                    &throttle.steps,
                    &format!("{prefix}/{index}/steps"),
                    inside_idempotency,
                    repeated,
                    bodies,
                    prefixes,
                    pack,
                    visiting,
                    depth,
                    sends,
                ),
                Step::DoTry(do_try) => {
                    walk(
                        &do_try.steps,
                        &format!("{prefix}/{index}/steps"),
                        inside_idempotency,
                        repeated,
                        bodies,
                        prefixes,
                        pack,
                        visiting,
                        depth,
                        sends,
                    );
                    for (catch_index, catch) in do_try.do_catch.iter().enumerate() {
                        walk(
                            &catch.steps,
                            &format!("{prefix}/{index}/doCatch/{catch_index}/steps"),
                            inside_idempotency,
                            repeated,
                            bodies,
                            prefixes,
                            pack,
                            visiting,
                            depth,
                            sends,
                        );
                    }
                    if let Some(do_finally) = &do_try.do_finally {
                        walk(
                            &do_finally.steps,
                            &format!("{prefix}/{index}/doFinally/steps"),
                            inside_idempotency,
                            repeated,
                            bodies,
                            prefixes,
                            pack,
                            visiting,
                            depth,
                            sends,
                        );
                    }
                }
                Step::OnException(clause) => walk(
                    &clause.steps,
                    &format!("{prefix}/{index}/steps"),
                    inside_idempotency,
                    repeated,
                    bodies,
                    prefixes,
                    pack,
                    visiting,
                    depth,
                    sends,
                ),
                _ => {}
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn expand_direct<'a>(
        uri: &'a crate::model::SendUri,
        bodies: &HashMap<&'a str, &'a [Step]>,
        prefixes: &HashMap<&str, String>,
        pack: &AdapterPack,
        visiting: &mut Vec<&'a str>,
        depth: usize,
        inside_idempotency: bool,
        repeated: bool,
        sends: &mut Vec<NonSafeSend>,
    ) {
        if visiting.contains(&uri.id.as_str()) {
            return;
        }
        if let Some(target) = bodies.get(uri.id.as_str()) {
            let prefix = prefixes
                .get(uri.id.as_str())
                .map(|at| format!("{at}/steps"))
                .unwrap_or_else(|| format!("/routes/{}/steps", uri.id.as_str()));
            visiting.push(uri.id.as_str());
            walk(
                target,
                &prefix,
                inside_idempotency,
                repeated,
                bodies,
                prefixes,
                pack,
                visiting,
                depth + 1,
                sends,
            );
            visiting.pop();
        }
    }
    let mut sends = Vec::new();
    let top = format!("{prefix}/steps");
    walk(
        steps,
        &top,
        false,
        false,
        bodies,
        prefixes,
        pack,
        &mut Vec::new(),
        0,
        &mut sends,
    );
    sends
}

/// Depth-first visit of every step, with the relative step path inside the
/// visited body. Public so adopter tooling reuses one exhaustive walk
/// over `Step` instead of duplicating it.
pub fn walk_steps<'a>(steps: &'a [Step], visit: &mut dyn FnMut(&'a Step, &str)) {
    fn walk<'a>(steps: &'a [Step], prefix: &str, visit: &mut dyn FnMut(&'a Step, &str)) {
        for (index, step) in steps.iter().enumerate() {
            let path = format!("{prefix}/{index}");
            visit(step, &path);
            match step {
                Step::Choice(choice) => {
                    for (when_index, when) in choice.when.iter().enumerate() {
                        walk(
                            &when.steps,
                            &format!("{path}/when/{when_index}/steps"),
                            visit,
                        );
                    }
                    if let Some(otherwise) = &choice.otherwise {
                        walk(&otherwise.steps, &format!("{path}/otherwise/steps"), visit);
                    }
                }
                Step::Filter(filter) => walk(&filter.steps, &format!("{path}/steps"), visit),
                Step::Split(split) => walk(&split.steps, &format!("{path}/steps"), visit),
                Step::Loop(loop_step) => walk(&loop_step.steps, &format!("{path}/steps"), visit),
                Step::CircuitBreaker(breaker) => {
                    walk(&breaker.steps, &format!("{path}/steps"), visit);
                    if let Some(fallback) = &breaker.on_fallback {
                        walk(&fallback.steps, &format!("{path}/onFallback/steps"), visit);
                    }
                }
                Step::Throttle(throttle) => walk(&throttle.steps, &format!("{path}/steps"), visit),
                Step::IdempotentConsumer(idempotent) => {
                    walk(&idempotent.steps, &format!("{path}/steps"), visit)
                }
                Step::OnException(clause) => walk(&clause.steps, &format!("{path}/steps"), visit),
                Step::DoTry(do_try) => {
                    walk(&do_try.steps, &format!("{path}/steps"), visit);
                    for (catch_index, catch) in do_try.do_catch.iter().enumerate() {
                        walk(
                            &catch.steps,
                            &format!("{path}/doCatch/{catch_index}/steps"),
                            visit,
                        );
                    }
                    if let Some(do_finally) = &do_try.do_finally {
                        walk(&do_finally.steps, &format!("{path}/doFinally/steps"), visit);
                    }
                }
                _ => {}
            }
        }
    }
    walk(steps, "", visit);
}

/// The Rhai expression of an aggregation strategy, when it carries one.
fn aggregation_expressions(
    strategy: &Option<crate::model::AggregationStrategy>,
) -> Vec<Expression> {
    strategy
        .as_ref()
        .and_then(|strategy| match strategy {
            crate::model::AggregationStrategy::Rhai { expression } => {
                Some(Expression::Rhai(expression.clone()))
            }
            _ => None,
        })
        .into_iter()
        .collect()
}

/// Every expression a step carries directly, including the optional ones
/// (`onWhen`, `retryWhile`, a send's `body`, `pathParameters`, `query`,
/// Rhai aggregation strategies) and the language members of `split`,
/// `throttle`, and `idempotentConsumer`. Public so
/// adopter tooling reuses one exhaustive extraction instead of
/// duplicating it; pair it with [`walk_steps`] and [`script_references`]
/// to reach every expression and script in a route body.
pub fn step_expressions(step: &Step) -> Vec<Expression> {
    match step {
        Step::Handoff(binding) => vec![Expression::Rhai(binding.helper.clone())],
        Step::SetBody(expression) | Step::Transform(expression) | Step::Script(expression) => {
            vec![expression.clone()]
        }
        Step::SetHeader(header) => vec![header.value.clone()],
        Step::SetProperty(property) => vec![property.value.clone()],
        Step::Validate(validate) => vec![validate.expression.clone()],
        Step::ThrowException(throw) => throw.data.iter().cloned().collect(),
        Step::Throttle(throttle) => vec![throttle.limit.clone()],
        Step::IdempotentConsumer(idempotent) => vec![idempotent.expression.clone()],
        Step::Loop(loop_step) => loop_step.expression().into_iter().collect(),
        Step::Split(split) => {
            let mut expressions = vec![split.expression.clone()];
            expressions.extend(aggregation_expressions(&split.aggregation_strategy));
            expressions
        }
        Step::Enrich(enrich) => {
            let mut expressions = aggregation_expressions(&enrich.aggregation_strategy);
            if let Some(parameters) = enrich.parameters.as_ref() {
                expressions.extend(
                    parameters
                        .path_parameters
                        .values()
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                expressions.extend(parameters.query.values().cloned());
                if let Some(body) = &parameters.body {
                    expressions.push(body.clone());
                }
            }
            expressions
        }
        Step::PollEnrich(poll) => aggregation_expressions(&poll.aggregation_strategy),
        Step::To(to) => {
            let Some(parameters) = to.parameters.as_ref() else {
                return Vec::new();
            };
            let mut expressions = parameters
                .path_parameters
                .values()
                .cloned()
                .collect::<Vec<_>>();
            expressions.extend(parameters.query.values().cloned());
            if let Some(body) = &parameters.body {
                expressions.push(body.clone());
            }
            expressions
        }
        Step::OnException(clause) => clause
            .on_when
            .iter()
            .chain(clause.retry_while.iter())
            .cloned()
            .collect(),
        Step::DoTry(do_try) => do_try
            .do_catch
            .iter()
            .flat_map(|catch| catch.on_when.iter().cloned())
            .collect(),
        Step::ErrorHandler(handler) => handler
            .default_error_handler
            .as_ref()
            .and_then(|handler| handler.retry_while.clone())
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Verifies a project's profile and pack pins (CFG-ID-4) against
/// caller-computed values: adapterctl reads the artifact bytes, computes
/// their version and digest, and passes them here; core stays no-I/O.
/// Each mismatch is refused at the pin it concerns.
#[must_use]
pub fn check_project_pins(
    project: &AdapterProject,
    computed_profile_version: &str,
    computed_profile_digest: &Digest,
    computed_pack_version: &str,
    computed_pack_digest: &Digest,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if let Some(profile) = &project.profile {
        if profile.version != computed_profile_version {
            findings.push(finding(
                CheckCode::ProjectPinVersionMismatch,
                "/profile/version",
                "the pinned profile version does not match the profile bytes",
                "Pin the version the profile artifact's bytes carry.",
            ));
        }
        if &profile.digest != computed_profile_digest {
            findings.push(finding(
                CheckCode::ProjectPinDigestMismatch,
                "/profile/digest",
                &format!(
                    "the pinned profile digest {} does not match the profile bytes, which hash to {}",
                    profile.digest.as_str(),
                    computed_profile_digest.as_str()
                ),
                &format!(
                    "Pin {}, the sha256 digest of the profile artifact's bytes, after reviewing the change.",
                    computed_profile_digest.as_str()
                ),
            ));
        }
    }
    if project.pack.version != computed_pack_version {
        findings.push(finding(
            CheckCode::ProjectPinVersionMismatch,
            "/pack/version",
            "the pinned pack version does not match the pack bytes",
            "Pin the version the pack artifact's bytes carry.",
        ));
    }
    if &project.pack.digest != computed_pack_digest {
        findings.push(finding(
            CheckCode::ProjectPinDigestMismatch,
            "/pack/digest",
            &format!(
                "the pinned pack digest {} does not match the pack bytes, which hash to {}",
                project.pack.digest.as_str(),
                computed_pack_digest.as_str()
            ),
            &format!(
                "Pin {}, the sha256 digest of the pack artifact's bytes, after reviewing the change.",
                computed_pack_digest.as_str()
            ),
        ));
    }
    findings
}

/// The role a Rhai script site plays: the role fixes the script's return contract and,
/// derived from it, how many exchange arguments the runtime passes the
/// entrypoint.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ScriptRole {
    /// A value expression slot: receives the current exchange, returns
    /// the slot value.
    Expression,
    /// A predicate (choice `when`, filter, validate, loop `doWhile`):
    /// receives the current exchange, returns a boolean.
    Predicate,
    /// A split aggregation strategy: `fn(old, new)`; `old` is `()` on the
    /// first call.
    Aggregation,
    /// An enrich aggregation strategy: `fn(original, resource)`, returns
    /// `#{body, properties}`.
    EnrichAggregation,
    /// A `script` step run for effect: receives the current exchange and
    /// returns the property map.
    Processor,
}

impl ScriptRole {
    /// How many exchange arguments the runtime passes the entrypoint.
    #[must_use]
    pub const fn arity(self) -> usize {
        match self {
            Self::Expression | Self::Predicate | Self::Processor => 1,
            Self::Aggregation | Self::EnrichAggregation => 2,
        }
    }
}

/// One Rhai script site reachable in a pack: a route or route-template
/// body slot, or an endpoint's `variables` script.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptSite {
    /// The full RFC 6901 pointer to the script slot in the pack document,
    /// e.g. `/routes/fetch-case/steps/2/when/0` or `/endpoints/1/variables`.
    pub path: String,
    /// The role the script plays; [`ScriptRole::arity`] derives from it.
    pub role: ScriptRole,
    /// The pack inventory file the script runs.
    pub file: String,
    /// The function the script calls.
    pub entrypoint: String,
}

/// Every Rhai script site in a pack, covering the language members of
/// predicates (`when`, `filter`, `validate`, loop `doWhile`), every
/// expression [`step_expressions`] reaches, the split and enrich
/// aggregation strategies, the `script` EIP, and each endpoint's
/// `variables` script. Public so adopter tooling compiles exactly what
/// core enumerates instead of duplicating the walk.
pub fn script_references(pack: &AdapterPack) -> Vec<ScriptSite> {
    fn push(
        rhai: Option<&crate::model::RhaiExpression>,
        role: ScriptRole,
        path: String,
        refs: &mut Vec<ScriptSite>,
    ) {
        if let Some(rhai) = rhai {
            refs.push(ScriptSite {
                path,
                role,
                file: rhai.file.clone(),
                entrypoint: rhai.entrypoint.clone(),
            });
        }
    }

    let mut refs = Vec::new();
    let mut bodies: Vec<(String, &[Step])> = pack
        .routes
        .iter()
        .map(|route| {
            (
                format!("/routes/{}", route.id.as_str()),
                route.steps.as_slice(),
            )
        })
        .collect();
    bodies.extend(
        pack.route_templates
            .iter()
            .enumerate()
            .map(|(index, t)| (format!("/routeTemplates/{index}"), t.steps.as_slice())),
    );
    bodies.extend(
        pack.source_routes
            .iter()
            .enumerate()
            .map(|(index, source)| (format!("/sourceRoutes/{index}"), source.steps.as_slice())),
    );
    for (prefix, steps) in bodies {
        walk_steps(steps, &mut |step, path| {
            let base = format!("{prefix}/steps{path}");
            match step {
                // The script EIP runs for effect; its slot is the step.
                Step::Script(Expression::Rhai(rhai)) => {
                    push(Some(rhai), ScriptRole::Processor, base, &mut refs);
                }
                Step::Split(split) => {
                    if let Expression::Rhai(rhai) = &split.expression {
                        push(Some(rhai), ScriptRole::Expression, base.clone(), &mut refs);
                    }
                    if let Some(crate::model::AggregationStrategy::Rhai { expression }) =
                        &split.aggregation_strategy
                    {
                        push(
                            Some(expression),
                            ScriptRole::Aggregation,
                            format!("{base}/aggregationStrategy"),
                            &mut refs,
                        );
                    }
                }
                Step::Enrich(enrich) => {
                    if let Some(crate::model::AggregationStrategy::Rhai { expression }) =
                        &enrich.aggregation_strategy
                    {
                        push(
                            Some(expression),
                            ScriptRole::EnrichAggregation,
                            format!("{base}/aggregationStrategy"),
                            &mut refs,
                        );
                    }
                    if let Some(parameters) = enrich.parameters.as_ref() {
                        for (name, expression) in &parameters.path_parameters {
                            if let Expression::Rhai(rhai) = expression {
                                push(
                                    Some(rhai),
                                    ScriptRole::Expression,
                                    format!("{base}/parameters/pathParameters/{name}"),
                                    &mut refs,
                                );
                            }
                        }
                        for (name, expression) in &parameters.query {
                            if let Expression::Rhai(rhai) = expression {
                                push(
                                    Some(rhai),
                                    ScriptRole::Expression,
                                    format!("{base}/parameters/query/{name}"),
                                    &mut refs,
                                );
                            }
                        }
                        if let Some(Expression::Rhai(rhai)) = &parameters.body {
                            push(
                                Some(rhai),
                                ScriptRole::Expression,
                                format!("{base}/parameters/body"),
                                &mut refs,
                            );
                        }
                    }
                }
                Step::PollEnrich(poll) => {
                    if let Some(crate::model::AggregationStrategy::Rhai { expression }) =
                        &poll.aggregation_strategy
                    {
                        push(
                            Some(expression),
                            ScriptRole::EnrichAggregation,
                            format!("{base}/aggregationStrategy"),
                            &mut refs,
                        );
                    }
                }
                Step::Choice(choice) => {
                    for (index, when) in choice.when.iter().enumerate() {
                        push(
                            when.rhai.as_ref(),
                            ScriptRole::Predicate,
                            format!("{base}/when/{index}"),
                            &mut refs,
                        );
                    }
                }
                Step::Filter(filter) => {
                    push(filter.rhai.as_ref(), ScriptRole::Predicate, base, &mut refs);
                }
                Step::Validate(validate) => {
                    if let Expression::Rhai(rhai) = &validate.expression {
                        push(Some(rhai), ScriptRole::Predicate, base, &mut refs);
                    }
                }
                Step::Loop(loop_step) => {
                    // A `doWhile` loop's script is evaluated after each
                    // iteration as a predicate; otherwise it is the count.
                    let role = if loop_step.do_while {
                        ScriptRole::Predicate
                    } else {
                        ScriptRole::Expression
                    };
                    push(loop_step.rhai.as_ref(), role, base, &mut refs);
                }
                Step::To(to) => {
                    if let Some(parameters) = to.parameters.as_ref() {
                        for (name, expression) in &parameters.path_parameters {
                            if let Expression::Rhai(rhai) = expression {
                                push(
                                    Some(rhai),
                                    ScriptRole::Expression,
                                    format!("{base}/parameters/pathParameters/{name}"),
                                    &mut refs,
                                );
                            }
                        }
                        for (name, expression) in &parameters.query {
                            if let Expression::Rhai(rhai) = expression {
                                push(
                                    Some(rhai),
                                    ScriptRole::Expression,
                                    format!("{base}/parameters/query/{name}"),
                                    &mut refs,
                                );
                            }
                        }
                        if let Some(Expression::Rhai(rhai)) = &parameters.body {
                            push(
                                Some(rhai),
                                ScriptRole::Expression,
                                format!("{base}/parameters/body"),
                                &mut refs,
                            );
                        }
                    }
                }
                // Whole-step expression slots: setBody, transform,
                // setHeader/setProperty values, throttle limit,
                // idempotentConsumer key.
                _ => {
                    for expression in step_expressions(step) {
                        if let Expression::Rhai(rhai) = &expression {
                            push(Some(rhai), ScriptRole::Expression, base.clone(), &mut refs);
                        }
                    }
                }
            }
        });
    }
    for (index, endpoint) in pack.endpoints.iter().enumerate() {
        if let Some(crate::model::Expression::Rhai(rhai)) = &endpoint.variables {
            push(
                Some(rhai),
                ScriptRole::Expression,
                format!("/endpoints/{index}/variables"),
                &mut refs,
            );
        }
    }
    refs
}

/// The direct: targets a body sends to.
fn collect_direct_targets<'a>(steps: &'a [Step], targets: &mut Vec<&'a str>) {
    walk_steps(steps, &mut |step, _| match step {
        Step::To(to) if to.uri.component == SendComponent::Direct => targets.push(&to.uri.id),
        Step::Enrich(enrich) if enrich.uri.component == SendComponent::Direct => {
            targets.push(&enrich.uri.id)
        }
        _ => {}
    });
}

/// A cycle in the direct graph, if one exists: the node where the back
/// edge lands.
fn find_cycle<'a>(edges: &HashMap<&'a str, Vec<&'a str>>) -> Option<&'a str> {
    fn visit<'a>(
        node: &'a str,
        edges: &HashMap<&'a str, Vec<&'a str>>,
        visiting: &mut HashSet<&'a str>,
        done: &mut HashSet<&'a str>,
    ) -> Option<&'a str> {
        if visiting.contains(&node) {
            return Some(node);
        }
        if done.contains(&node) {
            return None;
        }
        visiting.insert(node);
        if let Some(targets) = edges.get(node) {
            for &target in targets {
                if let Some(cycle) = visit(target, edges, visiting, done) {
                    return Some(cycle);
                }
            }
        }
        visiting.remove(&node);
        done.insert(node);
        None
    }

    let mut visiting = HashSet::new();
    let mut done = HashSet::new();
    let mut nodes: Vec<&str> = edges.keys().copied().collect();
    nodes.sort_unstable();
    for node in nodes {
        if let Some(cycle) = visit(node, edges, &mut visiting, &mut done) {
            return Some(cycle);
        }
    }
    None
}

/// The longest `direct:` chain in the graph; call only on an acyclic
/// graph.
fn longest_chain(edges: &HashMap<&str, Vec<&str>>) -> usize {
    fn chain_from(
        node: &str,
        edges: &HashMap<&str, Vec<&str>>,
        memo: &mut HashMap<String, usize>,
    ) -> usize {
        if let Some(depth) = memo.get(node) {
            return *depth;
        }
        let depth = edges
            .get(node)
            .map(|targets| {
                targets
                    .iter()
                    .map(|target| 1 + chain_from(target, edges, memo))
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        memo.insert(node.to_string(), depth);
        depth
    }

    let mut memo = HashMap::new();
    edges
        .keys()
        .map(|node| chain_from(node, edges, &mut memo))
        .max()
        .unwrap_or(0)
}

/// Project checks over the composed workspace: reference resolution, the
/// duplicated instantiated route ids, the write-route rules, and the
/// static worst-case upstream call count against each binding's budget.
#[must_use]
pub fn check_project(workspace: &Workspace<'_>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let project = workspace.project;
    let pack = workspace.pack;
    let bodies = route_bodies(pack, project);
    let bodies_by_id = route_bodies_by_id(pack, project);
    let body_prefixes = authored_body_prefixes(pack, project);

    findings.extend(check_project_transform_artifacts(project));
    findings.extend(check_write_project(project, pack));

    for (index, instantiated) in project.templated_routes.iter().enumerate() {
        let prefix = format!("/templatedRoutes/{index}");
        if pack
            .route_templates
            .get(instantiated.route_template.as_str())
            .is_none()
        {
            findings.push(finding(
                CheckCode::ProjectUnknownTemplate,
                &format!("{prefix}/routeTemplate"),
                "the instantiation references no declared template",
                "Name a template the pinned pack declares.",
            ));
        }
        // Collisions are judged against pack routes and templates only.
        // An instantiation never collides with its own resolved body,
        // which is also in the map for binding resolution; two
        // instantiations cannot share a route id at all, because the
        // unique-list reader refuses duplicates by id.
        if pack.routes.get(instantiated.route_id.as_str()).is_some()
            || pack
                .route_templates
                .get(instantiated.route_id.as_str())
                .is_some()
        {
            findings.push(finding(
                CheckCode::ProjectDuplicateRouteId,
                &format!("{prefix}/routeId"),
                "the instantiated route id collides with a pack route or template",
                "Choose a route id no pack route, template, or other instantiation uses.",
            ));
        }
        if let Some(template) = pack
            .route_templates
            .get(instantiated.route_template.as_str())
        {
            for (name, value) in &instantiated.parameters {
                let Some(parameter) = template
                    .parameters
                    .iter()
                    .find(|parameter| parameter.name.as_str() == name.as_str())
                else {
                    findings.push(finding(
                        CheckCode::ProjectUnknownTemplateParameter,
                        &format!("{prefix}/parameters/{name}"),
                        "the instantiation supplies a parameter the template does not declare",
                        "Supply only parameters the template declares.",
                    ));
                    continue;
                };
                if !value_matches_type(value, parameter.r#type) {
                    findings.push(finding(
                        CheckCode::ProjectParameterTypeMismatch,
                        &format!("{prefix}/parameters/{name}"),
                        "the supplied value does not match the declared parameter type",
                        "Supply a value of the declared type.",
                    ));
                }
            }
            // A default_value fills an omitted optional parameter; a
            // required parameter must be supplied explicitly.
            for parameter in &template.parameters {
                if parameter.required
                    && !instantiated
                        .parameters
                        .contains_key(parameter.name.as_str())
                {
                    findings.push(finding(
                        CheckCode::ProjectRequiredParameterUnbound,
                        &format!("{prefix}/parameters/{}", parameter.name.as_str()),
                        "a required parameter is not bound by the instantiation",
                        "Supply the parameter in the instantiation's parameters.",
                    ));
                }
            }
        }
    }

    // Two bindings of one body report once: the finding belongs to the
    // authored send, not to a binding.
    let mut reported: HashSet<String> = HashSet::new();
    for (index, binding) in project.bindings.iter().enumerate() {
        let prefix = format!("/bindings/{index}");
        let operation = workspace.profile.operations.get(binding.operation.as_str());
        if operation.is_none() {
            findings.push(finding(
                CheckCode::ProjectUnknownOperation,
                &format!("{prefix}/operation"),
                "the binding references no declared profile operation",
                "Name an operation the pinned profile declares.",
            ));
        }
        if workspace
            .project
            .record_types
            .get(binding.record_type.as_str())
            .is_none()
        {
            findings.push(finding(
                CheckCode::ProjectUnknownRecordType,
                &format!("{prefix}/recordType"),
                "the binding references no declared record type",
                "Name a record type the project declares.",
            ));
        }
        // The listener answers the effective-contract, health and ready routes
        // itself, so a binding whose concrete path is one of them would be
        // advertised and never served.
        if let Some(operation) = operation {
            let concrete = crate::concrete_facade_path(
                &operation.path,
                operation.record_type_parameter.as_str(),
                binding.record_type.as_str(),
            );
            if [
                WELL_KNOWN_PATH,
                registry_platform_httputil::probe::HEALTH_PATH,
                registry_platform_httputil::probe::READY_PATH,
            ]
            .contains(&concrete.as_str())
            {
                findings.push(finding(
                    CheckCode::ProjectReservedFacadePath,
                    &format!("{prefix}/recordType"),
                    "the binding's concrete facade path is reserved for the effective-contract, health or ready route",
                    "Rename the record type, or change the operation path, so the concrete path is not the effective-contract, health or ready path.",
                ));
            }
        }
        // A search binding filters on declared fields of its bound record
        // type: the facade
        // offers exactly the declared list as typed equality query
        // parameters, so a filter naming no declared field refuses at the
        // entry. Duplicates are the reader's concern (CFG-ID-6). The check
        // stays off while the record type itself is unknown.
        if let Some(record_type) = workspace
            .project
            .record_types
            .get(binding.record_type.as_str())
        {
            let declared: HashSet<&str> = record_type
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect();
            for (filter_index, filter) in binding.filters.iter().enumerate() {
                if !declared.contains(filter.as_str()) {
                    findings.push(finding(
                        CheckCode::ProjectUnknownFilterField,
                        &format!("{prefix}/filters/{filter_index}"),
                        "the filter names no field the bound record type declares",
                        "Name a declared field of the binding's record type, or drop the filter.",
                    ));
                }
            }
        }
        // A filter never reuses a caller-facing parameter name the bound
        // operation already fills: the cursor, the page size, and the declared path
        // parameters are taken, and one name must not mean two things at
        // the facade, a filter beside a same-named pagination or path
        // parameter. The check stays off while the operation itself is
        // unknown.
        if let Some(operation) = operation {
            let taken: Vec<&str> = operation
                .pagination
                .iter()
                .flat_map(|pagination| {
                    [
                        pagination.cursor_parameter.as_str(),
                        pagination.page_size_parameter.as_str(),
                    ]
                })
                .chain(operation.path_parameters.iter().map(|name| name.as_str()))
                .collect();
            for (filter_index, filter) in binding.filters.iter().enumerate() {
                if taken.contains(&filter.as_str()) {
                    findings.push(finding(
                        CheckCode::ProjectFilterParameterCollision,
                        &format!("{prefix}/filters/{filter_index}"),
                        "the filter reuses a parameter name the operation already fills",
                        "Rename the filter or the operation's parameter, so one caller-facing name means one thing.",
                    ));
                }
            }
        }
        // A raw template never instantiated has no concrete send shape:
        // the runtime would interpolate nothing and send the placeholder
        // text, so a binding may only name a pack route or an
        // instantiated route.
        let instantiated = project
            .templated_routes
            .iter()
            .any(|instantiated| instantiated.route_id.as_str() == binding.route.as_str());
        if pack.routes.get(binding.route.as_str()).is_none() && !instantiated {
            findings.push(finding(
                CheckCode::ProjectTemplateNotInstantiated,
                &format!("{prefix}/route"),
                "the binding names a raw template that is never instantiated",
                "Name a pack route, or instantiate the template in templatedRoutes and bind its route id.",
            ));
        }
        let route_steps = bodies_by_id.get(binding.route.as_str()).copied();
        if route_steps.is_none() {
            findings.push(finding(
                CheckCode::ProjectUnknownRoute,
                &format!("{prefix}/route"),
                "the binding references no route the pack or project declares",
                "Name an internal route, template, or instantiated route id.",
            ));
        }
        if let (Some(operation), Some(route_steps)) = (operation, route_steps) {
            let oauth_endpoints: HashSet<&str> = pack
                .endpoints
                .iter()
                .filter(|endpoint| {
                    matches!(
                        endpoint.authentication,
                        EndpointAuthentication::Oauth2ClientCredentials { .. }
                            | EndpointAuthentication::Oauth2PrivateKeyJwt { .. }
                    )
                })
                .map(|endpoint| endpoint.id.as_str())
                .collect();
            let worst = route_worst_case(
                route_steps,
                &bodies,
                &oauth_endpoints,
                WorstCaseSendProfile::AdapterUpstream,
            );
            if worst.depth_exceeded {
                findings.push(finding(
                    CheckCode::RouteNestingDepthExceeded,
                    &format!("{prefix}/route"),
                    "the route nests past the reader's depth bound, so its worst case is uncountable",
                    "Flatten the nesting; the reader refuses documents deeper than the bound.",
                ));
            }
            if worst.operations > binding.maximum_upstream_calls.get() {
                findings.push(finding(
                    CheckCode::ProjectUpstreamBudgetExceeded,
                    &format!("{prefix}/maximumUpstreamCalls"),
                    "the route's static worst-case upstream call count exceeds the binding's budget",
                    "Raise maximumUpstreamCalls, or bound the sends the route can make.",
                ));
            }
            let body_prefix = body_prefixes
                .get(binding.route.as_str())
                .map(String::as_str)
                .unwrap_or_default();
            if !operation.is_read() {
                findings.extend(write_route_checks(
                    &prefix,
                    body_prefix,
                    route_steps,
                    &bodies,
                    &body_prefixes,
                    pack,
                ));
            } else {
                if closure_has_resume_bindings(route_steps, &bodies) {
                    findings.push(finding(
                        CheckCode::RouteResumeInvalid,
                        &format!("{prefix}/route"),
                        "a read route declares resumeBindings outside a resumable write plan",
                        "Remove resumeBindings; they are served only by the closed linear multi-effect write form.",
                    ));
                }
                // A read operation reaches only safe sends: every
                // non-safe send its route can reach refuses at the send.
                for send in
                    collect_non_safe_sends(route_steps, &bodies, &body_prefixes, body_prefix, pack)
                {
                    if reported.insert(send.at.clone()) {
                        findings.push(finding(
                            CheckCode::RouteReadUnsafeSend,
                            &send.at,
                            "the read operation's route reaches a non-safe upstream send",
                            "Read operations reach only safe sends: an http send declares GET, a graphql send names a declared query, and a POST names an operation whose endpoint declares safeUpstream. Move the send to a write operation's route, or claim the search form.",
                        ));
                    }
                }
            }
        }
    }

    findings.extend(async_contract_checks(
        workspace,
        &bodies,
        &bodies_by_id,
        &body_prefixes,
    ));

    for part in workspace.profile.parameterized_parts.iter() {
        if project
            .parameterized_parts
            .get(&part.name)
            .is_none_or(|value| value.is_empty())
        {
            findings.push(finding(
                CheckCode::ProjectParameterizedPartUnbound,
                &format!("/parameterizedParts/{}", part.name.as_str()),
                "the profile declares this parameterized part and the project gives it no value",
                "Set a non-empty value for the part under parameterizedParts.",
            ));
        }
    }
    for name in project.parameterized_parts.keys() {
        if !workspace
            .profile
            .parameterized_parts
            .iter()
            .any(|part| &part.name == name)
        {
            findings.push(finding(
                CheckCode::ProjectParameterizedPartUnbound,
                &format!("/parameterizedParts/{}", name.as_str()),
                "the project gives a value to a part the profile does not declare",
                "Remove the value, or declare the part in the profile's parameterizedParts.",
            ));
        }
    }

    for (index, access) in project.access_profiles.iter().enumerate() {
        let prefix = format!("/accessProfiles/{index}");
        if access.scopes.is_empty() {
            findings.push(finding(
                CheckCode::ProjectAccessProfileScopesEmpty,
                &format!("{prefix}/scopes"),
                "the access profile requires no scope, so any verified caller would pass it",
                "Name the scope a caller's token must hold; an access profile with no scopes admits nobody.",
            ));
        }
        for (operation_index, operation) in access.operations.iter().enumerate() {
            if workspace
                .profile
                .operations
                .get(operation.as_str())
                .is_none()
            {
                findings.push(finding(
                    CheckCode::ProjectUnknownOperation,
                    &format!("{prefix}/operations/{operation_index}"),
                    "the access profile references no declared profile operation",
                    "Name an operation the pinned profile declares.",
                ));
            }
        }
        for (type_index, record_type) in access.record_types.iter().enumerate() {
            if workspace
                .project
                .record_types
                .get(record_type.as_str())
                .is_none()
            {
                findings.push(finding(
                    CheckCode::ProjectUnknownRecordType,
                    &format!("{prefix}/recordTypes/{type_index}"),
                    "the access profile references no declared record type",
                    "Name a record type the project declares.",
                ));
            }
        }
    }
    findings
}

/// Pure checks over the project-owned transformation closure. Schema bytes and
/// script bytes are checked by the engine loader; this layer checks only
/// authored references and clean relative locations.
#[must_use]
pub fn check_project_transform_artifacts(project: &AdapterProject) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let built_in_selected = project.consultation.is_some() || project.write.is_some();
    if project.profile.is_some() == built_in_selected {
        findings.push(finding(
            CheckCode::ProjectFacadeSelection,
            "",
            "the project must select an authored profile or at least one built-in target, but not both",
            "Set profile alone, or omit profile and set consultation, write, or both built-in targets.",
        ));
    }
    if let Some(consultation) = &project.consultation {
        if !versioned_bounded_https_uri(&consultation.contract) {
            findings.push(finding(
                CheckCode::ProjectConsultationContractInvalid,
                "/consultation/contract",
                "the Consultation contract is not one bounded version-specific HTTPS URI",
                "Use an HTTPS OpenAPI URI with a version path segment and no credentials, query, fragment, whitespace, or control characters.",
            ));
        }
        let mut operation_suffixes = BTreeMap::new();
        for (index, collection) in consultation.collections.iter().enumerate() {
            if !bounded_registry_uri(&collection.registry) {
                findings.push(finding(
                    CheckCode::ProjectConsultationRegistryInvalid,
                    &format!("/consultation/collections/{index}/registry"),
                    "the Consultation Registry identifier is not one bounded URN or HTTPS URI",
                    "Use a non-secret URN or HTTPS Registry identifier without credentials, query, fragment, whitespace, or control characters.",
                ));
            }
            let suffix = collection
                .record_type
                .as_str()
                .split(['-', '_'])
                .filter(|part| !part.is_empty())
                .map(|part| {
                    let mut characters = part.chars();
                    characters
                        .next()
                        .into_iter()
                        .flat_map(char::to_uppercase)
                        .chain(characters)
                        .collect::<String>()
                })
                .collect::<String>();
            if operation_suffixes.insert(suffix, index).is_some() {
                findings.push(finding(
                    CheckCode::ProjectConsultationOperationCollision,
                    &format!("/consultation/collections/{index}/recordType"),
                    "two Consultation collection ids produce the same public operation ids",
                    "Choose collection ids that remain distinct when hyphens and underscores become operation-id word boundaries.",
                ));
            }
        }
        for binding in project.bindings.iter() {
            if !project.binding_transforms.contains_key(&binding.id) {
                findings.push(finding(
                    CheckCode::ProjectTransformMissing,
                    &format!("/bindingTransforms/{}", binding.id.as_str()),
                    "a Consultation binding has no project transformation",
                    "Add a bindingTransforms entry keyed by this binding id.",
                ));
            }
        }
    }
    for (index, script) in project.artifacts.scripts.iter().enumerate() {
        if script
            .mapping
            .as_ref()
            .is_some_and(|pin| !clean_project_artifact_path(&pin.file))
        {
            findings.push(finding(
                CheckCode::ProjectArtifactPath,
                &format!("/artifacts/scripts/{index}/mapping/file"),
                "a mapping model path is not a clean bounded relative path",
                "Keep the reviewed model under the project directory.",
            ));
        }
        if !clean_project_artifact_path(&script.file) {
            findings.push(finding(
                CheckCode::ProjectArtifactPath,
                &format!("/artifacts/scripts/{index}/file"),
                "a project script path is not a clean bounded relative path",
                "Use a project-relative path without empty, dot, parent, drive, or backslash segments.",
            ));
        }
    }
    for (index, schema) in project.artifacts.schemas.iter().enumerate() {
        if !clean_project_artifact_path(&schema.file) {
            findings.push(finding(
                CheckCode::ProjectArtifactPath,
                &format!("/artifacts/schemas/{index}/file"),
                "a project schema path is not a clean bounded relative path",
                "Use a project-relative path without empty, dot, parent, drive, or backslash segments.",
            ));
        }
    }
    for (binding, transform) in &project.binding_transforms {
        let prefix = format!("/bindingTransforms/{binding}");
        if project.bindings.get(binding.as_str()).is_none() {
            findings.push(finding(
                CheckCode::ProjectTransformBindingUnknown,
                &prefix,
                "a project transformation names no declared binding",
                "Key the transformation by a binding id the project declares.",
            ));
        }
        if project
            .artifacts
            .scripts
            .get(transform.script.as_str())
            .is_none()
        {
            findings.push(finding(
                CheckCode::ProjectTransformScriptUnknown,
                &format!("{prefix}/script"),
                "a project transformation names no inventoried script",
                "Name a script id from artifacts.scripts.",
            ));
        }
        if !crate::is_placeholder_name(&transform.entrypoint) || transform.entrypoint.len() > 128 {
            findings.push(finding(
                CheckCode::ProjectTransformEntrypoint,
                &format!("{prefix}/entrypoint"),
                "a project transformation entrypoint is not a bounded function name",
                "Use an ASCII function name of at most 128 characters.",
            ));
        }
    }
    findings
}

/// Pure direct-Write checks over one composed project and its reusable source
/// pack. The public contract, collection metadata, binding/route guarantees,
/// project schemas, and transformations must all agree before a host exposes
/// a mutation.
#[must_use]
pub fn check_write_project(project: &AdapterProject, pack: &AdapterPack) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if project.profile.is_none() {
        let companions = project
            .write
            .iter()
            .flat_map(|write| write.collections.iter())
            .filter_map(|collection| collection.update.as_ref()?.companion_read.as_ref())
            .collect::<Vec<_>>();
        for (index, binding) in project.bindings.iter().enumerate() {
            if binding.operation.as_str() == "writable-read" && !companions.contains(&&binding.id) {
                findings.push(finding(
                    CheckCode::ProjectWriteBindingInvalid,
                    &format!("/bindings/{index}"),
                    &format!(
                        "the writable-read binding `{}` is the companion read of no Write Update",
                        binding.id
                    ),
                    "Remove the binding, or name it in the update.companionRead of its Write collection.",
                ));
            }
        }
    }
    let Some(write) = &project.write else {
        return findings;
    };

    if !versioned_bounded_https_uri(&write.contract) {
        findings.push(finding(
            CheckCode::ProjectWriteContractInvalid,
            "/write/contract",
            "the Write contract is not one bounded version-specific HTTPS URI",
            "Use an HTTPS OpenAPI URI with a version path segment and no credentials, query, fragment, whitespace, or control characters.",
        ));
    }

    for (index, collection) in write.collections.iter().enumerate() {
        let prefix = format!("/write/collections/{index}");
        let consultation = project.consultation.as_ref().and_then(|consultation| {
            consultation
                .collections
                .get(collection.record_type.as_str())
        });

        match (collection.registry.as_deref(), consultation) {
            (Some(registry), _) if !bounded_registry_uri(registry) => findings.push(finding(
                CheckCode::ProjectWriteCollectionInvalid,
                &format!("{prefix}/registry"),
                "the Write Registry identifier is not one bounded URN or HTTPS URI",
                "Use a non-secret URN or HTTPS Registry identifier without credentials, query, fragment, whitespace, or control characters.",
            )),
            (Some(registry), Some(read)) if registry != read.registry => findings.push(finding(
                CheckCode::ProjectWriteCollectionInvalid,
                &format!("{prefix}/registry"),
                "the Write collection repeats a different Registry identifier from its matching Consultation collection",
                "Omit registry to inherit it, or write the exact matching Consultation Registry identifier.",
            )),
            (None, None) => findings.push(finding(
                CheckCode::ProjectWriteCollectionInvalid,
                &format!("{prefix}/registry"),
                "a Write-only collection declares no Registry identifier",
                "Set registry, or add a matching Consultation collection from which it can be inherited.",
            )),
            _ => {}
        }

        if let Some(read) = consultation {
            if collection
                .view
                .as_ref()
                .is_some_and(|view| view != &read.view)
            {
                findings.push(finding(
                    CheckCode::ProjectWriteCollectionInvalid,
                    &format!("{prefix}/view"),
                    "the Write collection repeats a different view from its matching Consultation collection",
                    "Omit view to inherit it, or name the exact matching Consultation view.",
                ));
            }
            if collection
                .read_data_schema
                .as_ref()
                .is_some_and(|schema| schema != &read.data_schema)
            {
                findings.push(finding(
                    CheckCode::ProjectWriteCollectionInvalid,
                    &format!("{prefix}/readDataSchema"),
                    "the Write collection repeats a different read schema from its matching Consultation collection",
                    "Omit readDataSchema to inherit it, or name the exact matching Consultation dataSchema.",
                ));
            }
        } else if collection.update.is_some() {
            if collection.view.is_none() {
                findings.push(finding(
                    CheckCode::ProjectWriteCollectionInvalid,
                    &format!("{prefix}/view"),
                    "a Write-only Update collection declares no writable view",
                    "Set view for the supporting writable-read operation.",
                ));
            }
            if collection.read_data_schema.is_none() {
                findings.push(finding(
                    CheckCode::ProjectWriteCollectionInvalid,
                    &format!("{prefix}/readDataSchema"),
                    "a Write-only Update collection declares no read data schema",
                    "Set readDataSchema to a project schema for the supporting writable-read operation.",
                ));
            }
        }

        let effective_read_schema = collection
            .read_data_schema
            .as_ref()
            .or_else(|| consultation.map(|read| &read.data_schema));
        if let Some(schema) = effective_read_schema {
            if project.artifacts.schemas.get(schema.as_str()).is_none() {
                findings.push(finding(
                    CheckCode::ProjectWriteCollectionInvalid,
                    &format!("{prefix}/readDataSchema"),
                    "the Write collection's read schema is not in the project artifact inventory",
                    "Name a schema id declared under artifacts.schemas.",
                ));
            }
        }

        if let Some(create) = &collection.create {
            check_write_operation(
                project,
                pack,
                collection.record_type.as_str(),
                &create.input_schema,
                SourceWriteKind::Create,
                &format!("{prefix}/create"),
                &mut findings,
            );
        }
        if let Some(update) = &collection.update {
            check_write_operation(
                project,
                pack,
                collection.record_type.as_str(),
                &update.input_schema,
                SourceWriteKind::ConditionalUpdate,
                &format!("{prefix}/update"),
                &mut findings,
            );

            let Some(companion_read) = &update.companion_read else {
                let candidates = project
                    .bindings
                    .iter()
                    .filter(|binding| {
                        binding.record_type == collection.record_type
                            && matches!(binding.operation.as_str(), "retrieve" | "writable-read")
                    })
                    .count();
                let (message, action) = if candidates > 1 {
                    (
                        format!(
                            "the Write collection `{}` has more than one same-recordType read binding, so its Update companion read is ambiguous",
                            collection.record_type
                        ),
                        "Name one in update.companionRead: the matching Consultation retrieve binding when present, otherwise a writable-read binding.",
                    )
                } else {
                    (
                        format!(
                            "the Write collection `{}` has no same-recordType read binding to serve as its Update companion read",
                            collection.record_type
                        ),
                        "Bind a retrieve or writable-read operation for this record type.",
                    )
                };
                findings.push(finding(
                    CheckCode::ProjectWriteBindingInvalid,
                    &format!("{prefix}/update/companionRead"),
                    &message,
                    action,
                ));
                continue;
            };
            let companion = project.bindings.get(companion_read.as_str());
            let consultation_retrieve = consultation.and_then(|_| {
                project.bindings.iter().find(|binding| {
                    binding.record_type == collection.record_type
                        && binding.operation.as_str() == "retrieve"
                })
            });
            let expected_operation = if consultation_retrieve.is_some() {
                "retrieve"
            } else {
                "writable-read"
            };
            if companion.is_none_or(|binding| {
                binding.record_type != collection.record_type
                    || binding.operation.as_str() != expected_operation
            }) || consultation_retrieve.is_some_and(|retrieve| &retrieve.id != companion_read)
            {
                findings.push(finding(
                    CheckCode::ProjectWriteBindingInvalid,
                    &format!("{prefix}/update/companionRead"),
                    "the Update companion read is not the same-collection supporting read binding",
                    "Name the matching Consultation retrieve binding when present; otherwise name a same-recordType writable-read binding.",
                ));
            }
            if let Some(binding) = companion {
                check_read_one_binding(
                    project,
                    pack,
                    binding,
                    &format!("{prefix}/update/companionRead"),
                    &mut findings,
                );
            }
        }
    }
    findings
}

#[derive(Clone, Copy)]
enum SourceWriteKind {
    Create,
    ConditionalUpdate,
}

fn check_write_operation(
    project: &AdapterProject,
    pack: &AdapterPack,
    record_type: &str,
    input_schema: &registry_platform_yaml::LocalId,
    expected: SourceWriteKind,
    prefix: &str,
    findings: &mut Vec<Diagnostic>,
) {
    if project
        .artifacts
        .schemas
        .get(input_schema.as_str())
        .is_none()
    {
        findings.push(finding(
            CheckCode::ProjectWriteCollectionInvalid,
            &format!("{prefix}/inputSchema"),
            "the direct-write domain input schema is not in the project artifact inventory",
            "Name a schema id declared under artifacts.schemas.",
        ));
    }

    let operation = match expected {
        SourceWriteKind::Create => "create",
        SourceWriteKind::ConditionalUpdate => "update",
    };
    let bindings: Vec<&crate::Binding> = project
        .bindings
        .iter()
        .filter(|binding| {
            binding.record_type.as_str() == record_type && binding.operation.as_str() == operation
        })
        .collect();
    if bindings.len() != 1 {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            prefix,
            "the direct-write operation does not have exactly one same-collection binding",
            "Declare exactly one binding for this recordType and operation.",
        ));
        return;
    }
    let binding = bindings[0];
    if binding.async_completion.is_some() {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            prefix,
            "the bounded direct-write operation declares asynchronous completion",
            "Remove asyncCompletion; this target serves synchronous Create and Update only.",
        ));
    }
    if !project.binding_transforms.contains_key(&binding.id) {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            &format!("/bindingTransforms/{}", binding.id.as_str()),
            "the direct-write binding has no project-owned ingress transformation",
            "Add a bindingTransforms entry that maps admitted domain data to the source data object.",
        ));
    }
    let support = write_support_for_binding(project, pack, binding);
    let matches = matches!(
        (expected, support),
        (
            SourceWriteKind::Create,
            Some(crate::SourceWriteSupport::CreateOne { .. })
        ) | (
            SourceWriteKind::ConditionalUpdate,
            Some(crate::SourceWriteSupport::ConditionalUpdateOne { .. })
        )
    );
    if !matches {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            prefix,
            "the direct-write binding's source route does not declare the required write guarantee",
            "Bind Create to a create-one template and Update to a conditional-update-one template.",
        ));
    }
}

fn write_support_for_binding<'a>(
    project: &'a AdapterProject,
    pack: &'a AdapterPack,
    binding: &crate::Binding,
) -> Option<&'a crate::SourceWriteSupport> {
    let instantiated = project
        .templated_routes
        .iter()
        .find(|route| route.route_id.as_str() == binding.route.as_str())?;
    pack.route_templates
        .get(instantiated.route_template.as_str())?
        .write_support
        .as_ref()
}

fn check_read_one_binding(
    project: &AdapterProject,
    pack: &AdapterPack,
    binding: &crate::Binding,
    path: &str,
    findings: &mut Vec<Diagnostic>,
) {
    let read_one = project
        .templated_routes
        .iter()
        .find(|route| route.route_id.as_str() == binding.route.as_str())
        .and_then(|route| pack.route_templates.get(route.route_template.as_str()))
        .and_then(|template| template.read_support.as_ref())
        .is_some_and(|support| matches!(support, crate::SourceReadSupport::ReadOne { .. }));
    if !read_one {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            path,
            "the Update companion binding is not backed by an exact one-record source read",
            "Bind companionRead to an instantiated template declaring readSupport type read-one.",
        ));
    }
    if !project.binding_transforms.contains_key(&binding.id) {
        findings.push(finding(
            CheckCode::ProjectWriteBindingInvalid,
            &format!("/bindingTransforms/{}", binding.id.as_str()),
            "the Update companion read has no project-owned outward transformation",
            "Add a bindingTransforms entry for the companion read; do not infer an inverse from the write transform.",
        ));
    }
}

fn bounded_uri_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 2_048
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        && !value
            .chars()
            .any(|character| matches!(character, '?' | '#' | '\\'))
}

fn bounded_https_uri(value: &str) -> bool {
    if !bounded_uri_text(value) {
        return false;
    }
    let Ok(url) = registry_platform_yaml::Url::new(value) else {
        return false;
    };
    let parsed = url.to_url();
    url.is_https() && parsed.query().is_none() && parsed.fragment().is_none()
}

fn versioned_bounded_https_uri(value: &str) -> bool {
    bounded_https_uri(value)
        && value
            .strip_prefix("https://")
            .and_then(|rest| rest.split_once('/').map(|(_, path)| path))
            .is_some_and(|path| {
                path.split('/').any(|segment| {
                    let version = segment.strip_prefix('v').unwrap_or(segment);
                    version.starts_with(|character: char| character.is_ascii_digit())
                })
            })
}

fn bounded_registry_uri(value: &str) -> bool {
    bounded_https_uri(value)
        || (bounded_uri_text(value)
            && value.strip_prefix("urn:").is_some_and(|rest| {
                let mut parts = rest.split(':');
                parts.next().is_some_and(|part| !part.is_empty())
                    && parts.next().is_some_and(|part| !part.is_empty())
            }))
}

pub(crate) fn clean_project_artifact_path(path: &str) -> bool {
    registry_adapter_transform::is_clean_mapping_path(path)
}

fn async_contract_checks(
    workspace: &Workspace<'_>,
    bodies: &HashMap<&str, &[Step]>,
    bodies_by_id: &HashMap<&str, &[Step]>,
    body_prefixes: &HashMap<&str, String>,
) -> Vec<Diagnostic> {
    let mut findings = async_status_path_collision_checks(workspace);
    let pack = workspace.pack;
    let facade_reachable = facade_reachable_route_names(pack, workspace.project);
    let oauth_endpoints: HashSet<&str> = pack
        .endpoints
        .iter()
        .filter(|endpoint| {
            matches!(
                endpoint.authentication,
                EndpointAuthentication::Oauth2ClientCredentials { .. }
                    | EndpointAuthentication::Oauth2PrivateKeyJwt { .. }
            )
        })
        .map(|endpoint| endpoint.id.as_str())
        .collect();

    let has_async_binding = workspace
        .project
        .bindings
        .iter()
        .any(|binding| binding.async_completion.is_some());
    if has_async_binding
        && workspace
            .runtime
            .is_some_and(|runtime| runtime.idempotency.is_none())
    {
        findings.push(finding(
            CheckCode::RuntimeAsyncIdempotencyRequired,
            "/idempotency",
            "an asynchronous binding has no exact-response custody retention",
            "Configure idempotency.responseRetentionSeconds before serving an asynchronous write.",
        ));
    }

    for (binding_index, binding) in workspace.project.bindings.iter().enumerate() {
        let Some(profile_operation) = workspace.profile.operations.get(binding.operation.as_str())
        else {
            continue;
        };
        let Some(initial_steps) = bodies_by_id.get(binding.route.as_str()).copied() else {
            continue;
        };
        let initial_prefix = body_prefixes
            .get(binding.route.as_str())
            .map(String::as_str)
            .unwrap_or_default();
        let sends =
            collect_non_safe_sends(initial_steps, bodies, body_prefixes, initial_prefix, pack);
        let source = match sends.as_slice() {
            [send] => pack
                .endpoints
                .iter()
                .enumerate()
                .find(|(_, endpoint)| endpoint.id.as_str() == send.endpoint)
                .and_then(|(endpoint_index, endpoint)| {
                    let operation = send.operation.as_ref()?;
                    endpoint
                        .operations
                        .iter()
                        .enumerate()
                        .find(|(_, declared)| declared.id.as_str() == operation.as_str())
                        .map(|(operation_index, declared)| {
                            (endpoint_index, operation_index, declared)
                        })
                }),
            _ => None,
        };
        let profile_async = profile_operation.async_completion.is_some();
        let binding_async = binding.async_completion.is_some();
        let source_async = source
            .and_then(|(_, _, operation)| operation.async_completion.as_ref())
            .is_some();
        if !(profile_async == binding_async
            && binding_async == source_async
            && (!profile_async || sends.len() == 1))
        {
            findings.push(finding(
                CheckCode::ProjectAsyncDeclarationMismatch,
                &format!("/bindings/{binding_index}/asyncCompletion"),
                "the profile, binding, and bound source operation do not declare one asynchronous contract together",
                "Declare asyncCompletion on all three artifacts for exactly one non-safe source send, or omit it from all three.",
            ));
        }
        let Some((endpoint_index, operation_index, source_operation)) = source else {
            continue;
        };
        let Some(source_completion) = source_operation.async_completion.as_ref() else {
            continue;
        };
        let Some(binding_completion) = binding.async_completion.as_ref() else {
            continue;
        };
        if !profile_async {
            continue;
        }

        let source_prefix =
            format!("/endpoints/{endpoint_index}/operations/{operation_index}/asyncCompletion");
        if let Some(recovery) = source_completion.uncertainty_recovery.as_ref() {
            let endpoint = &pack.endpoints[endpoint_index];
            if endpoint.request_headers.iter().any(|header| {
                header
                    .as_str()
                    .eq_ignore_ascii_case(recovery.request_header.as_str())
            }) {
                findings.push(finding(
                    CheckCode::PackAsyncStatusRouteUnsafe,
                    &format!("{source_prefix}/uncertaintyRecovery/requestHeader"),
                    "the source recovery header also appears in the endpoint's authored request-header allowlist",
                    "Remove the recovery header from requestHeaders; only the host may install its correlation value.",
                ));
            }
        }
        let status = async_status_route_facts(
            source_completion.status_route.as_str(),
            &format!("{source_prefix}/statusRoute"),
            pack,
            bodies,
            &facade_reachable,
            &oauth_endpoints,
            &mut findings,
        );
        let recovery = source_completion
            .uncertainty_recovery
            .as_ref()
            .and_then(|recovery| {
                async_status_route_facts(
                    recovery.status_route.as_str(),
                    &format!("{source_prefix}/uncertaintyRecovery/statusRoute"),
                    pack,
                    bodies,
                    &facade_reachable,
                    &oauth_endpoints,
                    &mut findings,
                )
            });
        let initial = route_worst_case(
            initial_steps,
            bodies,
            &oauth_endpoints,
            WorstCaseSendProfile::AdapterUpstream,
        );
        let mut overflow = initial.arithmetic_overflow;
        let asynchronous_worst = match (binding_completion, status.as_ref()) {
            (BindingAsyncCompletion::BoundedWait { maximum_polls, .. }, Some(status)) => {
                let polls = worst_case_mul(status.operations, maximum_polls.get(), &mut overflow);
                worst_case_add(initial.operations, polls, &mut overflow)
            }
            _ => initial.operations,
        };
        let recovery_exceeds = recovery
            .as_ref()
            .is_some_and(|recovery| recovery.operations > binding.maximum_upstream_calls.get());
        let status_exceeds = status
            .as_ref()
            .is_some_and(|status| status.operations > binding.maximum_upstream_calls.get());
        if overflow
            || asynchronous_worst > binding.maximum_upstream_calls.get()
            || status_exceeds
            || recovery_exceeds
        {
            findings.push(finding(
                CheckCode::ProjectUpstreamBudgetExceeded,
                &format!("/bindings/{binding_index}/maximumUpstreamCalls"),
                "the asynchronous initial and status-route call bound exceeds the binding budget",
                "Raise maximumUpstreamCalls, lower maximumPolls, or reduce the status-route worst case.",
            ));
        }

        if let (
            BindingAsyncCompletion::BoundedWait {
                wait_timeout_milliseconds,
                ..
            },
            Some(runtime),
        ) = (binding_completion, workspace.runtime)
        {
            if let Some(retention) = runtime.idempotency {
                let retention_milliseconds = retention
                    .response_retention_seconds
                    .get()
                    .saturating_mul(1_000);
                if wait_timeout_milliseconds.get() >= retention_milliseconds {
                    findings.push(finding(
                        CheckCode::RuntimeAsyncWaitExceedsRetention,
                        "/idempotency/responseRetentionSeconds",
                        "a bounded wait reaches or exceeds the accepted-response retention window",
                        "Keep every waitTimeoutMilliseconds strictly below responseRetentionSeconds converted to milliseconds.",
                    ));
                }
            }
        }
    }
    findings
}

struct AsyncStatusRouteFacts {
    operations: u64,
}

#[allow(clippy::too_many_arguments)]
fn async_status_route_facts(
    route_id: &str,
    pointer: &str,
    pack: &AdapterPack,
    bodies: &HashMap<&str, &[Step]>,
    facade_reachable: &HashSet<String>,
    oauth_endpoints: &HashSet<&str>,
    findings: &mut Vec<Diagnostic>,
) -> Option<AsyncStatusRouteFacts> {
    let Some(route) = pack.routes.get(route_id) else {
        findings.push(finding(
            CheckCode::PackAsyncStatusRouteInvalid,
            pointer,
            "the asynchronous status reference names no internal pack route",
            "Name a declared pack route with a complete safe source-send closure.",
        ));
        return None;
    };
    if facade_reachable.contains(route.id.as_str())
        || facade_reachable.contains(route.from.uri.id.as_str())
    {
        findings.push(finding(
            CheckCode::PackAsyncStatusRouteReachable,
            pointer,
            "the asynchronous status route is independently facade-reachable",
            "Keep the status route private to host-owned asynchronous recovery.",
        ));
    }

    let (closure, unresolved) = direct_route_closure(route.steps.as_slice(), bodies);
    let mut unsafe_step = unresolved;
    let mut endpoints = HashSet::new();
    for steps in &closure {
        walk_steps(steps, &mut |step, _| match step {
            Step::To(to) if to.uri.component != SendComponent::Direct => {
                if matches!(
                    to.uri.component,
                    SendComponent::Http | SendComponent::GraphQl
                ) {
                    endpoints.insert(to.uri.id.clone());
                }
                unsafe_step |= !matches!(
                    to.uri.component,
                    SendComponent::Http | SendComponent::GraphQl
                ) || is_non_safe_upstream(
                    to.uri.component,
                    to.uri.id.as_str(),
                    to.parameters.as_ref(),
                    pack,
                ) || to
                    .parameters
                    .as_ref()
                    .is_some_and(|parameters| parameters.http_uri.is_some());
            }
            Step::Enrich(enrich) if enrich.uri.component != SendComponent::Direct => {
                if matches!(
                    enrich.uri.component,
                    SendComponent::Http | SendComponent::GraphQl
                ) {
                    endpoints.insert(enrich.uri.id.clone());
                }
                unsafe_step |= !matches!(
                    enrich.uri.component,
                    SendComponent::Http | SendComponent::GraphQl
                ) || is_non_safe_upstream(
                    enrich.uri.component,
                    enrich.uri.id.as_str(),
                    enrich.parameters.as_ref(),
                    pack,
                ) || enrich
                    .parameters
                    .as_ref()
                    .is_some_and(|parameters| parameters.http_uri.is_some());
            }
            Step::IdempotentConsumer(_) | Step::PollEnrich(_) => unsafe_step = true,
            _ => {}
        });
    }
    if unsafe_step {
        findings.push(finding(
            CheckCode::PackAsyncStatusRouteUnsafe,
            pointer,
            "the asynchronous status route closure contains an unsafe, dynamic-target, job-only, or idempotent step",
            "Use only safe HTTP or GraphQL source sends and bounded ordinary processors in the complete direct closure.",
        ));
    }
    let worst = route_worst_case(
        route.steps.as_slice(),
        bodies,
        oauth_endpoints,
        WorstCaseSendProfile::AdapterUpstream,
    );
    if worst.depth_exceeded
        || worst.arithmetic_overflow
        || worst.operations == 0
        || endpoints.is_empty()
    {
        findings.push(finding(
            CheckCode::PackAsyncStatusRouteInvalid,
            pointer,
            "the asynchronous status route has no bounded source send",
            "Declare at least one safe HTTP or GraphQL send inside the existing nesting and arithmetic bounds.",
        ));
        return None;
    }
    if unsafe_step {
        return None;
    }
    Some(AsyncStatusRouteFacts {
        operations: worst.operations,
    })
}

fn direct_route_closure<'a>(
    root: &'a [Step],
    bodies: &HashMap<&'a str, &'a [Step]>,
) -> (Vec<&'a [Step]>, bool) {
    let mut closure = vec![root];
    let mut queue = std::collections::VecDeque::from([root]);
    let mut visited = HashSet::new();
    let mut unresolved = false;
    while let Some(steps) = queue.pop_front() {
        let mut targets = Vec::new();
        collect_direct_targets(steps, &mut targets);
        for target in targets {
            if !visited.insert(target) {
                continue;
            }
            match bodies.get(target).copied() {
                Some(target_steps) => {
                    closure.push(target_steps);
                    queue.push_back(target_steps);
                }
                None => unresolved = true,
            }
        }
    }
    (closure, unresolved)
}

/// The effective-contract route the Adapter serves on the facade listener.
const WELL_KNOWN_PATH: &str = "/.well-known/registry-adapter/effective-contract";

fn async_status_path_collision_checks(workspace: &Workspace<'_>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let statuses: Vec<(usize, &str, String)> = workspace
        .profile
        .operations
        .iter()
        .enumerate()
        .filter_map(|(index, operation)| {
            operation.async_completion.as_ref().map(|completion| {
                (
                    index,
                    operation.id.as_str(),
                    facade_path_shape(completion.status_path.as_str()),
                )
            })
        })
        .collect();
    let mut refused = HashSet::new();
    for (position, (index, operation_id, shape)) in statuses.iter().enumerate() {
        if shape == WELL_KNOWN_PATH && refused.insert(*index) {
            findings.push(async_status_path_collision(*index));
        }
        if statuses[..position]
            .iter()
            .any(|(_, other_operation, other_shape)| {
                other_operation != operation_id && other_shape == shape
            })
            && refused.insert(*index)
        {
            findings.push(async_status_path_collision(*index));
        }
    }
    for binding in &workspace.project.bindings {
        let Some(operation) = workspace.profile.operations.get(binding.operation.as_str()) else {
            continue;
        };
        if operation.method != HttpMethod::Get {
            continue;
        }
        let concrete = crate::concrete_facade_path(
            &operation.path,
            operation.record_type_parameter.as_str(),
            binding.record_type.as_str(),
        );
        let ordinary_shape = facade_path_shape(&concrete);
        for (index, _, status_shape) in &statuses {
            if ordinary_shape == *status_shape && refused.insert(*index) {
                findings.push(async_status_path_collision(*index));
            }
        }
    }
    findings
}

fn async_status_path_collision(index: usize) -> Diagnostic {
    finding(
        CheckCode::ProfileAsyncStatusPathCollision,
        &format!("/operations/{index}/asyncCompletion/statusPath"),
        "the asynchronous status path collides with another served GET path shape",
        "Choose a distinct profile-owned status path; one profile operation may share its path across record-type bindings.",
    )
}

/// A facade path with every parameter name erased, including a parameter
/// embedded inside one segment. The router, checks, and generated contract
/// use this one shape rule when deciding whether two paths collide.
#[must_use]
pub fn facade_path_shape(path: &str) -> String {
    let mut shaped = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        shaped.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            shaped.push_str(&rest[open..]);
            return shaped;
        };
        shaped.push_str("{}");
        rest = &after[close + 1..];
    }
    shaped.push_str(rest);
    shaped
}

/// The write-route rules: every
/// non-safe send sits inside an `idempotentConsumer`. More than one is served
/// only by the closed resumable form: one outer consumer whose body is a flat
/// sequence of HTTP sends, each backed by the source's reviewed
/// `idempotentUpstream` semantic assumption.
fn write_route_checks(
    prefix: &str,
    body_prefix: &str,
    steps: &[Step],
    bodies: &HashMap<&str, &[Step]>,
    prefixes: &HashMap<&str, String>,
    pack: &AdapterPack,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let sends = collect_non_safe_sends(steps, bodies, prefixes, body_prefix, pack);
    if sends.iter().any(|send| !send.inside_idempotency) {
        findings.push(finding(
            CheckCode::RouteWriteWithoutIdempotency,
            &format!("{prefix}/route"),
            "a write route sends outside an idempotentConsumer wrapper",
            "Wrap the write route's sends in idempotentConsumer.",
        ));
    }
    let resumable_linear = match steps {
        [Step::IdempotentConsumer(consumer)]
            if consumer.steps.len() == sends.len()
                && sends.len() > 1
                && consumer.steps.iter().all(|step| match step {
                    Step::To(to)
                        if to.uri.component == SendComponent::Http && is_non_safe_to(to, pack) =>
                    {
                        send_claims_idempotent(
                            pack,
                            to.uri.id.as_str(),
                            to.parameters
                                .as_ref()
                                .and_then(|parameters| parameters.operation.as_ref()),
                        )
                    }
                    _ => false,
                }) =>
        {
            Some(consumer)
        }
        _ => None,
    };
    // A send repeated per item or iteration is never the closed linear form.
    if (sends.len() > 1 && resumable_linear.is_none()) || sends.iter().any(|send| send.repeated) {
        findings.push(finding(
            CheckCode::RouteMultipleNonSafeSends,
            &format!("{prefix}/route"),
            "the write route carries non-safe sends outside the supported linear resume form",
            "Use one outer idempotentConsumer with a flat sequence of HTTP operations that each declare idempotentUpstream.",
        ));
    }
    if let Some(consumer) = resumable_linear {
        findings.extend(linear_resume_checks(prefix, consumer, pack));
    } else if closure_has_resume_bindings(steps, bodies) {
        findings.push(finding(
            CheckCode::RouteResumeInvalid,
            &format!("{prefix}/route"),
            "the route declares resumeBindings outside the supported linear resume form",
            "Remove resumeBindings, or use one outer idempotentConsumer with a flat sequence of provider-idempotent HTTP writes.",
        ));
    }
    findings
}

fn closure_has_resume_bindings(steps: &[Step], bodies: &HashMap<&str, &[Step]>) -> bool {
    let (closure, _) = direct_route_closure(steps, bodies);
    closure.into_iter().any(|body| {
        let mut found = false;
        walk_steps(body, &mut |step, _| {
            let parameters = match step {
                Step::To(to) => to.parameters.as_ref(),
                Step::Enrich(enrich) => enrich.parameters.as_ref(),
                _ => None,
            };
            found |= parameters.is_some_and(|parameters| !parameters.resume_bindings.is_empty());
        });
        found
    })
}

/// Checks the reconstructible portion of the closed linear resume form. A
/// later send has no skipped source response body on retry, so it may read
/// constants and previously checkpointed identifiers only.
fn linear_resume_checks(
    prefix: &str,
    consumer: &IdempotentConsumerStep,
    pack: &AdapterPack,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if !matches!(
        &consumer.expression,
        Expression::Header(name) if name.eq_ignore_ascii_case("Idempotency-Key")
    ) {
        findings.push(finding(
            CheckCode::RouteResumeInvalid,
            &format!("{prefix}/route/0/expression"),
            "a resumable write does not use the facade's Idempotency-Key",
            "Use the Idempotency-Key header as the outer idempotentConsumer expression.",
        ));
    }
    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let last = consumer.steps.len().saturating_sub(1);
    for (step_index, step) in consumer.steps.iter().enumerate() {
        let Step::To(to) = step else {
            continue;
        };
        let Some(parameters) = &to.parameters else {
            continue;
        };
        let step_path = format!("{prefix}/route/0/steps/{step_index}");
        if !parameters.throw_exception_on_failure || parameters.ok_status_code_range.is_some() {
            findings.push(finding(
                CheckCode::RouteResumeInvalid,
                &format!("{step_path}/parameters"),
                "a resumable send changes the default HTTP failure classification",
                "Keep throwExceptionOnFailure true and omit okStatusCodeRange so a generic non-2xx reply remains resumable.",
            ));
        }
        if pack
            .endpoints
            .get(to.uri.id.as_str())
            .is_some_and(|endpoint| !endpoint.request_headers.is_empty())
        {
            findings.push(finding(
                CheckCode::RouteResumeInvalid,
                &format!("{step_path}/uri"),
                "a resumable send targets an endpoint with requestHeaders",
                "Use an endpoint with no requestHeaders so a retry never depends on unstored headers from an earlier response.",
            ));
        }
        if step_index > 0 {
            for (expression_path, expression) in resume_send_expressions(parameters) {
                match expression {
                    Expression::Constant(_) => {}
                    Expression::ExchangeProperty(property) => {
                        let Some(name) = property.strip_prefix(RESUME_PROPERTY_PREFIX) else {
                            findings.push(finding(
                                CheckCode::RouteResumeInvalid,
                                &format!("{step_path}/{expression_path}"),
                                "a resumed send reads an exchange property outside the reserved resume namespace",
                                "Use a constant or a previously declared AdapterResume.<binding> property.",
                            ));
                            continue;
                        };
                        if declared.contains_key(name) {
                            used.insert(name.to_owned());
                        } else {
                            findings.push(finding(
                                CheckCode::RouteResumeInvalid,
                                &format!("{step_path}/{expression_path}"),
                                "a resumed send reads an unknown or forward resume binding",
                                "Reference only a resume binding declared by an earlier send.",
                            ));
                        }
                    }
                    _ => findings.push(finding(
                        CheckCode::RouteResumeInvalid,
                        &format!("{step_path}/{expression_path}"),
                        "a resumed send depends on message state that is not checkpointed",
                        "Use a constant or a previously declared AdapterResume.<binding> property.",
                    )),
                }
            }
        }
        if step_index == last && !parameters.resume_bindings.is_empty() {
            findings.push(finding(
                CheckCode::RouteResumeInvalid,
                &format!("{step_path}/parameters/resumeBindings"),
                "the final send declares resume bindings that no later send can use",
                "Remove final-step resumeBindings; terminal response custody closes the final step.",
            ));
        }
        if parameters.resume_bindings.len() > MAXIMUM_RESUME_BINDINGS_PER_STEP {
            findings.push(finding(
                CheckCode::RouteResumeInvalid,
                &format!("{step_path}/parameters/resumeBindings"),
                "one send declares too many resume bindings",
                "Keep at most 16 source identifier bindings on one send.",
            ));
        }
        for (binding_index, binding) in parameters.resume_bindings.iter().enumerate() {
            let binding_path = format!("{step_path}/parameters/resumeBindings/{binding_index}");
            if binding.path.len() > MAXIMUM_RESUME_SELECTOR_BYTES
                || !resume_selector_is_singular(&binding.path)
            {
                findings.push(finding(
                    CheckCode::RouteResumeInvalid,
                    &format!("{binding_path}/path"),
                    "a resume binding path is not a bounded singular RFC 9535 selector",
                    "Use one name-or-index path that selects at most one identifier.",
                ));
            }
            let name = binding.name.as_str().to_owned();
            if declared.insert(name, binding_path.clone()).is_some() {
                findings.push(finding(
                    CheckCode::RouteResumeInvalid,
                    &format!("{binding_path}/name"),
                    "a resume binding name is declared more than once in the route",
                    "Give each resume binding one route-wide unique name.",
                ));
            }
        }
    }
    for (name, path) in declared {
        if !used.contains(&name) {
            findings.push(finding(
                CheckCode::RouteResumeInvalid,
                &format!("{path}/name"),
                "a resume binding is stored but no later send reads it",
                "Remove the unused binding or reference AdapterResume.<binding> from a later send.",
            ));
        }
    }
    findings
}

fn resume_send_expressions(parameters: &ToParameters) -> Vec<(&'static str, &Expression)> {
    let mut expressions = Vec::new();
    if let Some(expression) = &parameters.body {
        expressions.push(("parameters/body", expression));
    }
    if let Some(expression) = &parameters.http_uri {
        expressions.push(("parameters/httpUri", expression));
    }
    expressions.extend(
        parameters
            .path_parameters
            .values()
            .map(|expression| ("parameters/pathParameters", expression)),
    );
    expressions.extend(
        parameters
            .query
            .values()
            .map(|expression| ("parameters/query", expression)),
    );
    expressions
}

fn resume_selector_is_singular(selector: &str) -> bool {
    parse_json_path(selector).is_ok_and(|query| {
        query.segments.iter().all(|segment| {
            matches!(
                segment,
                Segment::Selector(Selector::Name(_)) | Segment::Selector(Selector::Index(_))
            )
        })
    })
}

/// The static worst-case upstream call count of a route: the route body
/// plus the widest exception-clause body, where a `continued` clause
/// counts its body once per route-body worst-case send because it
/// resumes after the failure point; every send counts one plus the
/// declared `maximumRedeliveries` attempts; and each OAuth endpoint the
/// route touches adds the single resend after a refreshed 401. Token
/// requests themselves sit outside `maximumUpstreamCalls`; the runtime
/// caps them separately.
fn route_worst_case(
    steps: &[Step],
    bodies: &HashMap<&str, &[Step]>,
    oauth_endpoints: &HashSet<&str>,
    profile: WorstCaseSendProfile,
) -> RouteWorstCase {
    let mut walk = WorstCaseWalk {
        bodies,
        oauth_endpoints,
        profile,
        used_oauth: &mut HashSet::new(),
        clauses: Vec::new(),
        depth_exceeded: false,
        arithmetic_overflow: false,
    };
    let main = worst_body(
        steps,
        &mut walk,
        0,
        declared_redeliveries(steps),
        false,
        WorstCaseMultiplier::ONE,
    );
    let resends = match u64::try_from(walk.used_oauth.len()) {
        Ok(resends) => resends,
        Err(_) => {
            walk.arithmetic_overflow = true;
            u64::MAX
        }
    };
    // A `continued` clause resumes after the failure point and can fire
    // once per body failure, so its candidate is the clause worst-case
    // once per route-body send, plus the clause worst-case when the body
    // itself cannot fail; handled and propagated clauses run once.
    let mut clause_worst = 0;
    for (worst, continued) in &walk.clauses {
        let candidate = if *continued && *worst != 0 {
            let resumes = worst_case_add(main, 1, &mut walk.arithmetic_overflow);
            worst_case_mul(*worst, resumes, &mut walk.arithmetic_overflow)
        } else {
            *worst
        };
        clause_worst = clause_worst.max(candidate);
    }
    let operations = worst_case_add(main, clause_worst, &mut walk.arithmetic_overflow);
    let operations = worst_case_add(operations, resends, &mut walk.arithmetic_overflow);
    RouteWorstCase {
        operations,
        depth_exceeded: walk.depth_exceeded,
        arithmetic_overflow: walk.arithmetic_overflow,
    }
}

/// One bounded walk result. `operations == u64::MAX` may be an exact count;
/// `arithmetic_overflow` distinguishes that valid boundary from an
/// unrepresentable larger count.
struct RouteWorstCase {
    operations: u64,
    depth_exceeded: bool,
    arithmetic_overflow: bool,
}

#[derive(Clone, Copy)]
struct WorstCaseMultiplier {
    value: u64,
    overflowed: bool,
}

impl WorstCaseMultiplier {
    const ONE: Self = Self {
        value: 1,
        overflowed: false,
    };

    fn multiply(self, factor: u64) -> Self {
        match self.value.checked_mul(factor) {
            Some(value) if !self.overflowed => Self {
                value,
                overflowed: false,
            },
            Some(value) => Self {
                value,
                overflowed: true,
            },
            None => Self {
                value: u64::MAX,
                overflowed: true,
            },
        }
    }
}

fn worst_case_add(left: u64, right: u64, arithmetic_overflow: &mut bool) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        *arithmetic_overflow = true;
        u64::MAX
    })
}

fn worst_case_mul(left: u64, right: u64, arithmetic_overflow: &mut bool) -> u64 {
    left.checked_mul(right).unwrap_or_else(|| {
        *arithmetic_overflow = true;
        u64::MAX
    })
}

/// The static worst-case upstream call count of one source route over
/// the pack's own route graph: the same walk [`route_worst_case`]
/// performs for the facade binding budget, with the `direct:`-expansion
/// bodies drawn from the pack's internal routes and templates alone,
/// because a job runs beside no project. A source route `direct:` target
/// that names another source route resolves to nothing, so it counts no
/// send. The returned flag reports the walk saturating past the reader's
/// depth bound, where the count is uncountable and the caller must
/// refuse rather than pass.
pub(crate) fn source_route_worst_case(pack: &AdapterPack, steps: &[Step]) -> (u64, bool) {
    let mut bodies: HashMap<&str, &[Step]> = HashMap::new();
    for route in pack.routes.iter() {
        bodies.insert(route.id.as_str(), route.steps.as_slice());
    }
    for template in pack.route_templates.iter() {
        bodies.insert(template.id.as_str(), template.steps.as_slice());
    }
    let oauth_endpoints: HashSet<&str> = pack
        .endpoints
        .iter()
        .filter(|endpoint| {
            matches!(
                endpoint.authentication,
                EndpointAuthentication::Oauth2ClientCredentials { .. }
                    | EndpointAuthentication::Oauth2PrivateKeyJwt { .. }
            )
        })
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    let worst = route_worst_case(
        steps,
        &bodies,
        &oauth_endpoints,
        WorstCaseSendProfile::AdapterUpstream,
    );
    (worst.operations, worst.depth_exceeded)
}

/// The static data-operation cost of one reviewed Evidence source route.
///
/// Evidence resolves `direct:` names through a pack route's `from` URI and
/// charges HTTP, GraphQL, and SQLite-extract attempts to one acquisition
/// budget. A retried data request after an OAuth 401 is another operation;
/// the token request itself is separately bounded and is not an Evidence data
/// operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceRouteWorstCase {
    /// Maximum Evidence data operations the reviewed route can attempt.
    pub data_operations: u64,
    /// The route exceeded the nesting or numeric count bound.
    pub uncountable: bool,
}

/// Derive the checked Evidence route's worst-case data-operation count with
/// the same bounded control-flow walk facade and job checking use.
#[must_use]
pub fn evidence_route_worst_case(pack: &AdapterPack, steps: &[Step]) -> EvidenceRouteWorstCase {
    let bodies: HashMap<&str, &[Step]> = pack
        .routes
        .iter()
        .map(|route| (route.from.uri.id.as_str(), route.steps.as_slice()))
        .collect();
    let oauth_endpoints: HashSet<&str> = pack
        .endpoints
        .iter()
        .filter(|endpoint| {
            matches!(
                endpoint.authentication,
                EndpointAuthentication::Oauth2ClientCredentials { .. }
                    | EndpointAuthentication::Oauth2PrivateKeyJwt { .. }
            )
        })
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    let worst = route_worst_case(
        steps,
        &bodies,
        &oauth_endpoints,
        WorstCaseSendProfile::EvidenceData,
    );
    EvidenceRouteWorstCase {
        data_operations: worst.operations,
        uncountable: worst.depth_exceeded || worst.arithmetic_overflow,
    }
}

/// Which effects one shared worst-case walk charges. Facade and job charge
/// HTTP/GraphQL upstream calls, and a job's `to` a postgres source send too
/// (the facade refuses that component). Evidence additionally charges each
/// SQLite statement as one data operation.
#[derive(Clone, Copy)]
enum WorstCaseSendProfile {
    AdapterUpstream,
    EvidenceData,
}

impl WorstCaseSendProfile {
    const fn counts(self, component: SendComponent) -> bool {
        match self {
            Self::AdapterUpstream => {
                matches!(component, SendComponent::Http | SendComponent::GraphQl)
            }
            Self::EvidenceData => matches!(
                component,
                SendComponent::Http | SendComponent::GraphQl | SendComponent::SqliteExtract
            ),
        }
    }
}

/// The redeliveries a body declares: the widest `maximumRedeliveries`
/// across its error handler and `onException` clauses. A `retryWhile`
/// predicate only stops redelivery earlier; `maximumRedeliveries` remains
/// the hard cap, so every send counts one plus the cap. This diverges
/// from Camel, where `retryWhile` overrides `maximumRedeliveries`;
/// `maximumUpstreamCalls` is a check-time guarantee and stays one.
fn declared_redeliveries(steps: &[Step]) -> u32 {
    let mut maximum = 0u32;
    walk_steps(steps, &mut |step, _| match step {
        Step::ErrorHandler(handler) => {
            if let Some(policy) = handler
                .default_error_handler
                .as_ref()
                .and_then(|handler| handler.redelivery_policy.as_ref())
            {
                maximum = maximum.max(policy.maximum_redeliveries.get());
            }
        }
        Step::OnException(clause) => {
            if let Some(policy) = &clause.redelivery_policy {
                maximum = maximum.max(policy.maximum_redeliveries.get());
            }
        }
        _ => {}
    });
    maximum
}

/// The shared state of one worst-case walk: the direct-expansion bodies,
/// the pack endpoints needing the 401 resend, and the accumulators.
struct WorstCaseWalk<'a> {
    bodies: &'a HashMap<&'a str, &'a [Step]>,
    oauth_endpoints: &'a HashSet<&'a str>,
    profile: WorstCaseSendProfile,
    used_oauth: &'a mut HashSet<String>,
    /// Top-level exception-clause bodies seen so far, as (worst-case
    /// sends, whether the clause resumes with `continued`).
    clauses: Vec<(u64, bool)>,
    /// The walk nested past the reader's depth bound: the count is
    /// uncountable and the caller must refuse.
    depth_exceeded: bool,
    /// The exact worst-case count exceeded `u64`, so the saturated count is
    /// not itself a representable bound.
    arithmetic_overflow: bool,
}

/// The worst-case upstream send count of one body: `to` and `enrich`
/// count one send times the redelivery attempts in force, `direct:`
/// expands the target (its own redelivery declarations join the widest in
/// force), `split`, `loop`, and an `onException` clause inside them
/// multiply by their bounds, and `choice` takes the widest branch. A
/// `circuitBreaker` adds its body and its fallback, and a `doTry` adds
/// its body, the widest catch, and `doFinally`: the failures the clause
/// and fallback answer are separate worst cases layered on the body's.
/// Exception-clause bodies do not add to the running total; each
/// top-level clause body becomes a separate candidate (multiplied by the
/// route body in [`route_worst_case`] when the clause resumes with
/// `continued`), and a clause nested inside another clause adds to its
/// enclosing clause's body (the runtime can run both). A `filter`
/// wrapper is transparent: its contents count. Past the reader's
/// nesting or numeric count bound the count is uncountable: the walk
/// saturates at `u64::MAX` and reports the cause, never a silent zero. The
/// `multiplier` carries the enclosing splits' and loops' bounds so a
/// deferred clause candidate carries them too.
fn worst_body(
    steps: &[Step],
    walk: &mut WorstCaseWalk<'_>,
    depth: usize,
    redeliveries: u32,
    in_clause: bool,
    multiplier: WorstCaseMultiplier,
) -> u64 {
    if depth > registry_platform_yaml::MAXIMUM_DEPTH {
        walk.depth_exceeded = true;
        return u64::MAX;
    }
    let attempts = worst_case_add(1, u64::from(redeliveries), &mut walk.arithmetic_overflow);
    let mut total = 0u64;
    for step in steps {
        match step {
            Step::To(to) => match to.uri.component {
                component if walk.profile.counts(component) => {
                    if matches!(component, SendComponent::Http | SendComponent::GraphQl)
                        && walk.oauth_endpoints.contains(to.uri.id.as_str())
                    {
                        walk.used_oauth.insert(to.uri.id.to_string());
                    }
                    walk.arithmetic_overflow |= multiplier.overflowed;
                    let sends =
                        worst_case_mul(attempts, multiplier.value, &mut walk.arithmetic_overflow);
                    total = worst_case_add(total, sends, &mut walk.arithmetic_overflow);
                }
                // The read-only postgres source send counts against the
                // job run's upstream-call budget at run time, and a failing
                // one is redelivered like any other component send, so it
                // counts here the same way. It names no OAuth endpoint.
                SendComponent::Postgres
                    if matches!(walk.profile, WorstCaseSendProfile::AdapterUpstream) =>
                {
                    walk.arithmetic_overflow |= multiplier.overflowed;
                    let sends =
                        worst_case_mul(attempts, multiplier.value, &mut walk.arithmetic_overflow);
                    total = worst_case_add(total, sends, &mut walk.arithmetic_overflow);
                }
                SendComponent::Postgres
                | SendComponent::File
                | SendComponent::RabbitMq
                | SendComponent::Sftp
                | SendComponent::SqliteExtract
                | SendComponent::Http
                | SendComponent::GraphQl => {}
                SendComponent::Direct => {
                    if let Some(target) = walk.bodies.get(to.uri.id.as_str()) {
                        let target_redeliveries = redeliveries.max(declared_redeliveries(target));
                        let direct = worst_body(
                            target,
                            walk,
                            depth + 1,
                            target_redeliveries,
                            in_clause,
                            multiplier,
                        );
                        total = worst_case_add(total, direct, &mut walk.arithmetic_overflow);
                    }
                }
            },
            Step::Enrich(enrich) => match enrich.uri.component {
                component if walk.profile.counts(component) => {
                    if matches!(component, SendComponent::Http | SendComponent::GraphQl)
                        && walk.oauth_endpoints.contains(enrich.uri.id.as_str())
                    {
                        walk.used_oauth.insert(enrich.uri.id.to_string());
                    }
                    walk.arithmetic_overflow |= multiplier.overflowed;
                    let sends =
                        worst_case_mul(attempts, multiplier.value, &mut walk.arithmetic_overflow);
                    total = worst_case_add(total, sends, &mut walk.arithmetic_overflow);
                }
                // The engine refuses a job component as an enrich resource
                // before any send, so none of them makes a call.
                SendComponent::Postgres
                | SendComponent::File
                | SendComponent::RabbitMq
                | SendComponent::Sftp
                | SendComponent::SqliteExtract
                | SendComponent::Http
                | SendComponent::GraphQl => {}
                SendComponent::Direct => {
                    if let Some(target) = walk.bodies.get(enrich.uri.id.as_str()) {
                        let target_redeliveries = redeliveries.max(declared_redeliveries(target));
                        let direct = worst_body(
                            target,
                            walk,
                            depth + 1,
                            target_redeliveries,
                            in_clause,
                            multiplier,
                        );
                        total = worst_case_add(total, direct, &mut walk.arithmetic_overflow);
                    }
                }
            },
            Step::Split(split) => {
                let items = split.maximum_items.map_or(1u64, |bound| bound.get());
                let multiplier = multiplier.multiply(items);
                let split_worst = worst_body(
                    &split.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, split_worst, &mut walk.arithmetic_overflow);
            }
            Step::Loop(loop_step) => {
                let iterations = loop_step
                    .maximum_iterations
                    .map_or(1u64, |bound| bound.get());
                let multiplier = multiplier.multiply(iterations);
                let loop_worst = worst_body(
                    &loop_step.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, loop_worst, &mut walk.arithmetic_overflow);
            }
            Step::Choice(choice) => {
                let mut widest = 0u64;
                for when in &choice.when {
                    widest = widest.max(worst_body(
                        &when.steps,
                        walk,
                        depth + 1,
                        redeliveries,
                        in_clause,
                        multiplier,
                    ));
                }
                if let Some(otherwise) = &choice.otherwise {
                    widest = widest.max(worst_body(
                        &otherwise.steps,
                        walk,
                        depth + 1,
                        redeliveries,
                        in_clause,
                        multiplier,
                    ));
                }
                total = worst_case_add(total, widest, &mut walk.arithmetic_overflow);
            }
            Step::CircuitBreaker(breaker) => {
                let body_worst = worst_body(
                    &breaker.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, body_worst, &mut walk.arithmetic_overflow);
                if let Some(fallback) = &breaker.on_fallback {
                    let fallback_worst = worst_body(
                        &fallback.steps,
                        walk,
                        depth + 1,
                        redeliveries,
                        in_clause,
                        multiplier,
                    );
                    total = worst_case_add(total, fallback_worst, &mut walk.arithmetic_overflow);
                }
            }
            Step::Throttle(throttle) => {
                let throttle_worst = worst_body(
                    &throttle.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, throttle_worst, &mut walk.arithmetic_overflow);
            }
            Step::IdempotentConsumer(idempotent) => {
                let idempotent_worst = worst_body(
                    &idempotent.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, idempotent_worst, &mut walk.arithmetic_overflow);
            }
            Step::DoTry(do_try) => {
                let try_worst = worst_body(
                    &do_try.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, try_worst, &mut walk.arithmetic_overflow);
                let mut widest = 0u64;
                for catch in &do_try.do_catch {
                    widest = widest.max(worst_body(
                        &catch.steps,
                        walk,
                        depth + 1,
                        redeliveries,
                        in_clause,
                        multiplier,
                    ));
                }
                total = worst_case_add(total, widest, &mut walk.arithmetic_overflow);
                if let Some(do_finally) = &do_try.do_finally {
                    let finally_worst = worst_body(
                        &do_finally.steps,
                        walk,
                        depth + 1,
                        redeliveries,
                        in_clause,
                        multiplier,
                    );
                    total = worst_case_add(total, finally_worst, &mut walk.arithmetic_overflow);
                }
            }
            Step::Filter(filter) => {
                let filter_worst = worst_body(
                    &filter.steps,
                    walk,
                    depth + 1,
                    redeliveries,
                    in_clause,
                    multiplier,
                );
                total = worst_case_add(total, filter_worst, &mut walk.arithmetic_overflow);
            }
            Step::OnException(clause) => {
                let clause_redeliveries = clause
                    .redelivery_policy
                    .as_ref()
                    .map_or(redeliveries, |policy| {
                        redeliveries.max(policy.maximum_redeliveries.get())
                    });
                let worst = worst_body(
                    &clause.steps,
                    walk,
                    depth + 1,
                    clause_redeliveries,
                    true,
                    multiplier,
                );
                if in_clause {
                    total = worst_case_add(total, worst, &mut walk.arithmetic_overflow);
                } else {
                    walk.clauses.push((worst, clause.continued == Some(true)));
                }
            }
            _ => {}
        }
    }
    total
}

/// The endpoint-binding checks every mode runs: endpoint
/// coverage, credential-kind match, `none` confined to the numeric
/// loopback or `https` with an mTLS identity, and plain HTTP confined to
/// the loopback exception, the rule load's own credential policy enforces.
/// The facade's runtime check adds its own members to these findings.
#[must_use]
pub fn check_endpoint_bindings(
    workspace: &Workspace<'_>,
    bindings: &crate::runtime::AdapterEndpointBindings,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let pack = workspace.pack;

    for (index, binding) in bindings.endpoints.iter().enumerate() {
        let prefix = format!("/endpoints/{index}");
        let endpoint = pack.endpoints.get(binding.endpoint.as_str());
        if endpoint.is_none() {
            findings.push(finding(
                CheckCode::RuntimeUnknownEndpoint,
                &format!("{prefix}/endpoint"),
                "the runtime binds no endpoint the pack declares",
                "Name an endpoint the pinned pack declares.",
            ));
            continue;
        }
        let endpoint = endpoint.expect("checked");
        // One finding per refused origin: the credential refusal already
        // names the plain-HTTP origin.
        let mut origin_reported = false;
        if let Err(fault) =
            crate::auth::endpoint_authentication_policy(&endpoint.authentication, binding)
        {
            let (code, member, message, action) = match fault {
                crate::auth::EndpointAuthenticationPolicyFault::AnonymousHttpsConflict => (
                    CheckCode::AuthAnonymousHttpsConflict,
                    "anonymousHttps",
                    "anonymousHttps is present without matching none authentication and an explicit none credential".to_owned(),
                    "Remove anonymousHttps, or set the pack authentication and runtime credential types to none.",
                ),
                crate::auth::EndpointAuthenticationPolicyFault::AnonymousHttpsRequiresTls => (
                    CheckCode::AuthAnonymousHttpsRequiresTls,
                    "anonymousHttps",
                    "anonymousHttps is present on a plain-HTTP source origin".to_owned(),
                    "Serve the source over verified HTTPS, or remove anonymousHttps; numeric loopback remains available without it.",
                ),
                crate::auth::EndpointAuthenticationPolicyFault::KindMismatch => (
                    CheckCode::AuthKindMismatch,
                    "credential",
                    // Both kinds are fixed tags, never secret values.
                    format!(
                        "the runtime credential's kind ({}) does not match the endpoint's declared kind (`{}`)",
                        binding
                            .credential
                            .as_ref()
                            .map_or_else(|| "no credential".to_owned(), |credential| format!("`{}`", credential.kind())),
                        endpoint.authentication.kind()
                    ),
                    "Bind an explicit credential whose type equals the endpoint's authentication kind.",
                ),
                crate::auth::EndpointAuthenticationPolicyFault::NoneNotAdmitted => (
                    CheckCode::AuthNoneNotLoopback,
                    "credential",
                    "a none credential reaches an origin without numeric-loopback, mTLS, or acknowledged HTTPS admission".to_owned(),
                    "Add an mTLS client identity over TLS, use numeric loopback, or set anonymousHttps to operator-approved for a reviewed HTTPS source.",
                ),
                crate::auth::EndpointAuthenticationPolicyFault::CredentialRequiresProtectedTransport => {
                    origin_reported = true;
                    (
                        CheckCode::RuntimeInsecureOrigin,
                        "baseUrl",
                        "the endpoint's credential would travel over plain HTTP to a host that is not loopback".to_owned(),
                        SOURCE_ORIGIN_FIX,
                    )
                }
            };
            findings.push(finding(
                code,
                &format!("{prefix}/{member}"),
                &message,
                action,
            ));
        }
        let has_configured_tls =
            binding.tls_trust_profile.is_some() || binding.mtls_identity.is_some();
        if let Some(credential) = &binding.credential {
            if credential.kind() == endpoint.authentication.kind() {
                check_token_endpoint(&prefix, credential, has_configured_tls, &mut findings);
            }
        }
        if !origin_reported {
            let path = format!("{prefix}/baseUrl");
            if !plain_http_origin_admitted(&binding.base_url) {
                findings.push(finding(
                    CheckCode::RuntimeInsecureOrigin,
                    &path,
                    "the endpoint's origin is plain HTTP to a host that is not loopback",
                    SOURCE_ORIGIN_FIX,
                ));
            } else if has_configured_tls {
                check_source_tls_transport(&binding.base_url, &path, &mut findings);
            }
        }
        if carries_query_or_fragment(&binding.base_url) {
            findings.push(finding(
                CheckCode::RuntimeInvalidOrigin,
                &format!("{prefix}/baseUrl"),
                "the endpoint's origin carries a query or fragment",
                "Bind the origin as scheme, host, port, and optional path prefix, with no query or fragment.",
            ));
        }
        if let Some(profile) = &binding.tls_trust_profile {
            if !bindings
                .outbound_tls
                .as_ref()
                .is_some_and(|tls| tls.trust_profiles.contains_key(profile.as_str()))
            {
                findings.push(finding(
                    CheckCode::RuntimeUnknownTrustProfile,
                    &format!("{prefix}/tlsTrustProfile"),
                    "the binding names no trust profile the runtime config declares",
                    "Name a profile declared under outboundTls.trustProfiles, or remove the member to trust the system roots.",
                ));
            }
        }
    }
    for endpoint in pack.endpoints.iter() {
        if bindings.endpoints.get(endpoint.id.as_str()).is_none() {
            findings.push(finding(
                CheckCode::RuntimeMissingEndpoint,
                "/endpoints",
                "a pack endpoint has no runtime binding",
                "Bind a base URL for every endpoint the pack declares.",
            ));
        }
    }
    if bindings.allowed_private_cidrs.len() > crate::naming::MAX_ALLOWED_PRIVATE_CIDRS {
        findings.push(finding(
            CheckCode::RuntimeInsecureOrigin,
            "/allowedPrivateCidrs",
            "the private allowlist carries more entries than the platform bound",
            "Reduce the allowlist to the platform bound.",
        ));
    }
    check_outbound_tls(bindings, &mut findings);
    findings
}

/// Runtime checks: the endpoint-binding checks every mode runs, plus the OIDC
/// issuer block that authenticates facade callers, which the facade
/// alone configures.
#[must_use]
pub fn check_runtime(workspace: &Workspace<'_>, runtime: &AdapterRuntimeConfig) -> Vec<Diagnostic> {
    let mut findings = check_endpoint_bindings(workspace, &runtime.endpoint_bindings());
    for (id, entry) in runtime.oidc.set.iter() {
        let field = format!("oidc.issuers.{id}");
        if let Err(error) = entry.core.provider.check(&field) {
            findings.push(finding(
                CheckCode::RuntimeInvalidOrigin,
                &format!("/{}", error.field().replace('.', "/")),
                &format!("the OIDC issuer block was refused: {error}"),
                "Declare an https issuer without credentials, query, or fragment, a bounded audience, and a key source the platform accepts.",
            ));
        }
    }
    if let Err(error) = runtime.audit.destination() {
        findings.push(audit_destination_finding(&error));
    }
    findings
}

/// The refusal of the runtime's `audit` block, at the member to fix and under
/// the member names the runtime file uses. `adapter serve` refuses startup
/// with the same message.
#[must_use]
pub fn audit_destination_finding(
    error: &registry_platform_audit::AuditDestinationError,
) -> Diagnostic {
    use registry_platform_audit::AuditDestinationError as Refused;
    // The shared writer names the retention member `retainDays`; the runtime
    // file writes it `retentionDays`.
    let message = error
        .to_string()
        .replace("audit.retainDays", "audit.retentionDays");
    let (member, action) = match error {
        Refused::FileOnlyField { field } => (
            match *field {
                "retainDays" => "retentionDays",
                other => other,
            },
            "Remove the member, or write the audit to a file.",
        ),
        Refused::RotateBytesOutOfRange { .. } => {
            ("rotateBytes", "Write a size within the bounds.")
        }
        Refused::MissingRetainDays => (
            "retentionDays",
            "Write a positive retention period (1 to 36500 days), or write the audit to stdout.",
        ),
        Refused::RetainDaysOutOfRange { .. } => {
            ("retentionDays", "Write a number of days within the bounds.")
        }
        Refused::MissingPath => (
            "path",
            "Add audit.path, the absolute path of the active audit file, or set audit.destination to stdout.",
        ),
        _ => (
            "path",
            "Write audit.path as an absolute file path with no . or .. segment, ending in a portable file name.",
        ),
    };
    finding(
        CheckCode::RuntimeInvalidAudit,
        &format!("/audit/{member}"),
        &message,
        action,
    )
}

/// The outbound TLS block answers the same rules Evidence puts on its
/// own (`registry-evidence` `OutboundTlsConfig`): at most the shared
/// bound of named profiles, and each profile's `caBundleFile` an
/// absolute operator path the runtime may read.
fn check_outbound_tls(
    bindings: &crate::runtime::AdapterEndpointBindings,
    findings: &mut Vec<Diagnostic>,
) {
    let Some(tls) = &bindings.outbound_tls else {
        return;
    };
    if tls.trust_profiles.len() > crate::naming::MAX_TLS_TRUST_PROFILES {
        findings.push(finding(
            CheckCode::RuntimeInvalidOutboundTls,
            "/outboundTls/trustProfiles",
            "the trust profiles carry more entries than the bound",
            "Bind at most 64 trust profiles.",
        ));
    }
    for (name, profile) in &tls.trust_profiles {
        if !is_absolute_operator_path(&profile.ca_bundle_file) {
            findings.push(finding(
                CheckCode::RuntimeInvalidOutboundTls,
                &format!("/outboundTls/trustProfiles/{name}/caBundleFile"),
                "the trust profile's CA bundle is not an absolute operator path",
                "Write an absolute path of at most 512 bytes, without . or .. segments.",
            ));
        }
    }
}

/// Whether the text is an absolute operator path the runtime may read:
/// `/`-rooted, at most 512 bytes, with no backslash and no `.` or `..`
/// segment.
fn is_absolute_operator_path(path: &str) -> bool {
    if path.len() > 512 || !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
        return false;
    }
    let path = std::path::Path::new(path);
    path.is_absolute()
        && !path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
}

fn check_token_endpoint(
    prefix: &str,
    credential: &RuntimeCredential,
    has_configured_tls: bool,
    findings: &mut Vec<Diagnostic>,
) {
    // The token endpoint is a fixed destination the engine dials with the
    // shared secret in hand, so it answers to the same origin rule as the
    // binding's base URL.
    let token_endpoint = match credential {
        RuntimeCredential::Oauth2ClientCredentials { token_endpoint, .. } => token_endpoint,
        RuntimeCredential::Oauth2PrivateKeyJwt { token_endpoint, .. } => token_endpoint,
        _ => return,
    };
    if is_plain_http(token_endpoint) {
        findings.push(finding(
            CheckCode::RuntimeInsecureOrigin,
            &format!("{prefix}/credential/tokenEndpoint"),
            "the token endpoint's origin is plain HTTP outside the loopback exception",
            "Serve the token endpoint over TLS.",
        ));
    } else if has_configured_tls {
        check_source_tls_transport(
            token_endpoint,
            &format!("{prefix}/credential/tokenEndpoint"),
            findings,
        );
    }
    if !registry_platform_httputil::valid_resource_uri(token_endpoint.as_str())
        || carries_query_or_fragment(token_endpoint)
    {
        findings.push(finding(
            CheckCode::RuntimeInvalidOrigin,
            &format!("{prefix}/credential/tokenEndpoint"),
            "the token endpoint is not an ASCII URI without query or fragment",
            "Bind scheme, host, port, and path using complete percent escapes for encoded characters and no query or fragment; the engine adds the grant parameters itself.",
        ));
    }
}

/// Validate the scheme before the live verifier or engine opens configured
/// trust or identity material. Private range admission stays with egress.
fn check_source_tls_transport(
    url: &registry_platform_yaml::Url,
    path: &str,
    findings: &mut Vec<Diagnostic>,
) {
    if select_destination(&url.to_url(), Some(TransportClass::VerifiedTls), &[]).is_err() {
        findings.push(finding(
            CheckCode::RuntimeInvalidOutboundTls,
            path,
            "the endpoint declares outbound TLS material for a plain-HTTP destination",
            "Use HTTPS for the destination, or remove the binding's TLS material.",
        ));
    }
}

/// Whether a bound origin's host is a numeric loopback address. The
/// bracket strip is what makes `[::1]` count: `host_str` carries the
/// brackets for IPv6 literals, and a bracketed host never parses as an
/// address, so the parse below would read every IPv6 loopback as
/// non-loopback.
fn is_loopback_origin(url: &registry_platform_yaml::Url) -> bool {
    literal_origin_address(url).is_some_and(registry_platform_httputil::loopback::loopback_address)
}

/// The address literal a bound origin's host carries, when it carries
/// one: IPv4 and IPv6 literals, with the IPv6 brackets stripped.
fn literal_origin_address(url: &registry_platform_yaml::Url) -> Option<std::net::IpAddr> {
    let parsed = url.to_url();
    let host = parsed.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<std::net::IpAddr>().ok()
}

/// The one fix for a source origin the Adapter refuses.
const SOURCE_ORIGIN_FIX: &str =
    "Serve the source over https, or reach it on loopback through a sidecar that carries the connection over TLS.";

/// The one plain-HTTP rule: Adapter sources are https or loopback only.
/// The shared outbound selector decides it without a declared transport:
/// https is admitted, and plain HTTP only to an origin that explicitly
/// denotes loopback (the name `localhost` or a loopback literal), for
/// every authentication kind; a declared private range admits an https
/// answer, never plain HTTP. A source a deployment reaches only over a
/// private network is reached through a loopback sidecar that holds the
/// TLS or the tunnel.
#[must_use]
pub fn plain_http_origin_admitted(url: &registry_platform_yaml::Url) -> bool {
    select_destination(&url.to_url(), None, &[]).is_ok()
}

/// Whether a bound origin is plain HTTP on a non-loopback host.
fn is_plain_http(url: &registry_platform_yaml::Url) -> bool {
    if url.is_https() {
        return false;
    }
    !is_loopback_origin(url)
}

/// Whether a bound origin carries a query or fragment, which the pinned
/// origin the engine dials never accepts: an origin is scheme, host,
/// port, and an optional path prefix, and the token request's grant
/// parameters are the engine's to add, never the configuration's.
fn carries_query_or_fragment(url: &registry_platform_yaml::Url) -> bool {
    let parsed = url.to_url();
    parsed.query().is_some() || parsed.fragment().is_some()
}

/// The problem an entry expects is checked against the profile's declared
/// problems: the expectation names a class and a code, and it resolves
/// when a declared problem carries the code and one of its classes covers
/// the expected class, by the same segment rule the profile's own
/// totality check applies (`ErrorClass::is_within`: a declared root covers
/// its branch). An expectation no declared problem can answer can never
/// pass a run. The check sits at the expectation; a recorded response
/// expectation's body shape is the response-schema check's concern.
fn problem_expectation_check(
    entry_pointer: &str,
    expected: &crate::fixture::ExpectedFacade,
    profile: &AdapterProfile,
) -> Vec<Diagnostic> {
    let crate::fixture::ExpectedFacade::Problem { class, code } = expected else {
        return Vec::new();
    };
    let resolved = profile.problems.iter().any(|declared| {
        declared.code.as_str() == code.as_str()
            && declared
                .classes
                .iter()
                .any(|declared_class| class.is_within(*declared_class))
    });
    if resolved {
        Vec::new()
    } else {
        vec![finding(
            CheckCode::FixtureUnknownProblemCode,
            entry_pointer,
            "the entry expects a problem no declared problem of the bound profile answers by class and code",
            "Expect the class and code of a problem the pinned profile declares, or declare the problem in the profile.",
        )]
    }
}

/// Fixture checks:
/// intercepts and recorded requests name declared endpoints; a route never
/// declares its own test intercepts, so there is nothing else to refuse.
#[must_use]
pub fn check_fixtures(workspace: &Workspace<'_>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let endpoint_ids: HashSet<&str> = workspace
        .pack
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    for (fixture_index, fixture) in workspace.fixtures.iter().enumerate() {
        let prefix = format!("/fixtures/{fixture_index}");
        for (intercept_index, intercept) in fixture.intercepts.iter().enumerate() {
            let named = match intercept {
                Intercept::Endpoint { endpoint } => endpoint,
                Intercept::TokenEndpoint { endpoint } => endpoint,
            };
            if !endpoint_ids.contains(named.as_str()) {
                findings.push(finding(
                    CheckCode::FixtureUnknownIntercept,
                    &format!("{prefix}/intercepts/{intercept_index}"),
                    "the intercept names no endpoint the pack declares",
                    "Name an endpoint the pinned pack declares.",
                ));
            }
        }
        for (entry_index, entry) in fixture.entries.iter().enumerate() {
            // An entry with no recorded exchange replays nothing: the
            // facade expectation would hang on a send nothing answers.
            if entry.upstream.is_empty() {
                findings.push(finding(
                    CheckCode::FixtureEmptyUpstream,
                    &format!("{prefix}/entries/{entry_index}/upstream"),
                    "the entry records no upstream exchange to replay",
                    "Record at least the one exchange the route makes, or drop the entry.",
                ));
            }
            // Every recorded exchange names a declared endpoint, and one
            // of the suite's intercepts answers a send of its kind to
            // that endpoint: a recording nothing intercepts can never be
            // produced by a replay.
            for (exchange_index, exchange) in entry.upstream.iter().enumerate() {
                let request_pointer =
                    &format!("{prefix}/entries/{entry_index}/upstream/{exchange_index}/request");
                let declared = endpoint_ids.contains(exchange.request.endpoint.as_str());
                let intercepted = crate::fixture::intercepts_send(
                    &fixture.intercepts,
                    &crate::fixture::Send {
                        endpoint: exchange.request.endpoint.as_str(),
                        token_request: exchange.request.token_request,
                        method: exchange.request.method,
                        path: &exchange.request.path,
                        query: exchange.request.query.as_deref(),
                        body: exchange.request.body.as_ref().map(|body| body.as_value()),
                    },
                );
                match (declared, intercepted) {
                    (false, _) => findings.push(finding(
                        CheckCode::FixtureUnknownEndpoint,
                        &format!("{request_pointer}/endpoint"),
                        "the recorded request names no endpoint the pack declares",
                        "Record the exchange against an endpoint the pinned pack declares.",
                    )),
                    (true, false) => findings.push(finding(
                        CheckCode::FixtureUncoveredExchange,
                        &format!("{request_pointer}/endpoint"),
                        "no intercept the suite declares answers a send of this kind to the recorded endpoint",
                        "Declare the endpoint's intercept, or the token intercept for a token request.",
                    )),
                    (true, true) => {}
                }
                // Credential material never travels in a recording
                // (fixtures never see tokens or secrets, and
                // replay runs without a credential). Reserved header names
                // and the endpoint's own api-key header are refused on
                // either side of the exchange; a recorded token response
                // may still carry a synthetic token, the reply replay
                // answers with.
                let response_pointer =
                    format!("{prefix}/entries/{entry_index}/upstream/{exchange_index}/response");
                let api_key_header = workspace
                    .pack
                    .endpoints
                    .get(exchange.request.endpoint.as_str())
                    .and_then(|endpoint| match &endpoint.authentication {
                        EndpointAuthentication::StaticApiKey { header_name } => {
                            Some(header_name.as_str())
                        }
                        _ => None,
                    });
                for (side, headers, pointer) in [
                    ("request", &exchange.request.headers, request_pointer),
                    ("response", &exchange.response.headers, &response_pointer),
                ] {
                    for name in headers.keys() {
                        if crate::auth::is_reserved_header_name(name)
                            || api_key_header
                                .is_some_and(|header| name.eq_ignore_ascii_case(header))
                        {
                            findings.push(finding(
                                CheckCode::FixtureCredentialRecorded,
                                &format!("{pointer}/headers/{name}"),
                                &format!(
                                    "the recorded {side} carries the credential header `{name}`, and a fixture never sees credentials"
                                ),
                                "Drop the recorded header; replay supplies credentials from the runtime configuration, never from a recording.",
                            ));
                        }
                    }
                }
                if exchange.request.token_request && exchange.request.body.is_some() {
                    findings.push(finding(
                        CheckCode::FixtureCredentialRecorded,
                        &format!("{request_pointer}/body"),
                        "the token request records a body, which replay could only fill from a credential",
                        "Record the token exchange without a request body; replay runs without a credential.",
                    ));
                }
            }
            // The entry's facade-request operation is the facade-side
            // primary key: the deployment must be able to exercise it, so
            // it must be a profile operation the project binds to a route.
            let operation_pointer =
                &format!("{prefix}/entries/{entry_index}/facadeRequest/operation");
            let declared = workspace
                .profile
                .operations
                .get(entry.facade_request.operation.as_str());
            let bound = workspace.project.bindings.iter().any(|binding| {
                binding.operation.as_str() == entry.facade_request.operation.as_str()
            });
            match (declared, bound) {
                (None, _) => findings.push(finding(
                    CheckCode::FixtureUnknownOperation,
                    operation_pointer,
                    "the entry names no operation the bound profile declares",
                    "Name an operation id the pinned profile declares.",
                )),
                (Some(_), false) => findings.push(finding(
                    CheckCode::FixtureUnknownOperation,
                    operation_pointer,
                    "the entry names a profile operation the project binds to no route",
                    "Name an operation a binding of the project binds to a route.",
                )),
                (Some(_), true) => {
                    findings.extend(problem_expectation_check(
                        &format!("{prefix}/entries/{entry_index}/expected"),
                        &entry.expected,
                        workspace.profile,
                    ));
                }
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{CredentialPlacement, MtlsIdentity};
    use crate::fixture::{
        AdapterFixture, ExpectedFacade, FixtureEntry, FixtureProvenance, Intercept,
        RecordedExchange, RecordedHeaders, RecordedRequest, RecordedResponse,
    };
    use crate::model::{ComponentKind, ErrorClass, HttpMethod, RhaiExpression, SendUri};
    use crate::pack::{AdapterPack, Capabilities, CodeMap, Endpoint, EndpointOperation};
    use crate::profile::{
        AsyncStatusPath, PaginationParameters, ParameterizedPart, ProfileAsyncCompletion,
        ProfileOperation,
    };
    use crate::project::{
        AccessProfile, Binding, BindingAsyncCompletion, PinnedRef, ProjectIdentity, RecordField,
        RecordFieldType, RecordType,
    };
    use crate::route::{
        ChoiceStep, CircuitBreakerStep, ConvertStep, DefaultErrorHandler, DoCatch, DoFinally,
        DoTryStep, EnrichStep, ErrorHandlerStep, FilterStep, IdempotentConsumerStep, LoopStep,
        OnExceptionStep, OnFallback, Percentage, PositiveU32, RedeliveryOptions, ResumeBinding,
        RouteDefinition, RouteFrom, RouteTemplate, SetHeaderStep, SetPropertyStep, SplitStep,
        TemplateParameter, TemplateParameterType, TemplatedRoute, ThrottleStep, ThrowExceptionStep,
        ToParameters, ToStep, ValidateStep, When,
    };
    use crate::runtime::{
        AdapterRuntimeConfig, Cidr, EndpointBinding, IdempotencyRetention, OutboundTls,
        TrustProfile,
    };
    use registry_platform_yaml::Url;
    use registry_platform_yaml::{
        BoundedU32, BoundedU64, Digest, LocalId, SecretReference, UniqueIdList, UniqueList,
    };
    use std::collections::BTreeMap;

    /// The plain-HTTP rule: HTTPS anywhere, and plain HTTP only to an
    /// origin that explicitly denotes loopback, the name `localhost` or a
    /// loopback literal. A private range never admits plain HTTP.
    #[test]
    fn plain_http_is_admitted_only_for_explicit_loopback() {
        for (spelled, admitted) in [
            ("https://records.example.invalid/", true),
            ("https://10.0.0.7:8443/", true),
            ("https://127.0.0.1:8443/", true),
            ("http://127.0.0.1:8080/", true),
            ("http://127.0.0.2/", true),
            ("http://[::1]:8080/", true),
            ("http://[::ffff:127.0.0.1]/", true),
            ("http://localhost:8080/", true),
            ("http://LOCALHOST/", true),
            ("http://10.0.0.7:8080/", false),
            ("http://[::ffff:10.0.0.7]/", false),
            ("http://169.254.169.254/", false),
            ("http://[fe80::1]/", false),
            ("http://[fd00:ec2::254]/", false),
            ("http://records.example.invalid/", false),
            ("http://a.localhost/", false),
            ("http://localhost./", false),
        ] {
            let url = Url::new(spelled).expect("url");
            assert_eq!(plain_http_origin_admitted(&url), admitted, "{spelled}");
        }
    }

    fn digest() -> Digest {
        Digest::new("sha256:678260a56715cba21db1f0687e5a2c5e5efb2ea0b8eea687b5f3ee8723c5f6c9")
            .expect("digest")
    }

    fn id(text: &str) -> ExternalId {
        ExternalId::new(text).expect("id")
    }

    fn local(text: &str) -> LocalId {
        LocalId::new(text).expect("local id")
    }

    fn send(endpoint: &str) -> SendUri {
        SendUri::parse(&format!("http:{endpoint}")).expect("uri")
    }

    fn direct(route: &str) -> SendUri {
        SendUri::parse(&format!("direct:{route}")).expect("uri")
    }

    fn to_get(endpoint: &str) -> Step {
        Step::To(ToStep {
            uri: send(endpoint),
            parameters: Some(ToParameters {
                http_method: Some(HttpMethod::Get),
                path: Some("/".to_string()),
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation: None,
                throw_exception_on_failure: true,
                ok_status_code_range: None,
                http_uri: None,
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        })
    }

    fn to_post(endpoint: &str, operation: &str) -> Step {
        Step::To(ToStep {
            uri: send(endpoint),
            parameters: Some(ToParameters {
                http_method: Some(HttpMethod::Post),
                path: Some("/".to_string()),
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation: Some(id(operation)),
                throw_exception_on_failure: true,
                ok_status_code_range: None,
                http_uri: None,
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        })
    }

    fn rhai_expr(file: &str) -> RhaiExpression {
        RhaiExpression {
            file: file.to_string(),
            entrypoint: "main".to_string(),
        }
    }

    fn rhai(file: &str) -> Expression {
        Expression::Rhai(RhaiExpression {
            file: file.to_string(),
            entrypoint: "main".to_string(),
        })
    }

    fn code_map(map_id: &str, entries: &[(&str, serde_json::Value)]) -> CodeMap {
        CodeMap {
            id: local(map_id),
            entries: entries
                .iter()
                .map(|(key, value)| (id(key), value.clone()))
                .collect(),
        }
    }

    fn convert_body(map_id: &str) -> Step {
        Step::ConvertBodyTo(ConvertStep {
            r#type: format!("codeMap:{map_id}"),
            name: None,
            to_name: None,
            mandatory: None,
        })
    }

    fn one_direct_route(steps: Vec<Step>) -> RouteDefinition {
        RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        }
    }

    fn pack_builder(endpoints: Vec<Endpoint>, routes: Vec<RouteDefinition>) -> AdapterPack {
        AdapterPack {
            version: "1.0.0".to_string(),
            id: local("case-api-pack"),
            tested_versions: vec!["2.7".to_string()],
            endpoints: UniqueIdList::new(endpoints).expect("unique"),
            route_templates: UniqueIdList::<RouteTemplate>::new(Vec::new()).expect("empty"),
            routes: UniqueIdList::new(routes).expect("unique"),
            source_routes: UniqueIdList::new(Vec::new()).expect("empty"),
            code_maps: UniqueIdList::new(Vec::new()).expect("empty"),
            scripts: UniqueList::new(vec![crate::model::ScriptReference {
                path: "scripts/map.rhai".to_string(),
                digest: digest(),
            }])
            .expect("unique"),
            query_files: UniqueList::new(Vec::new()).expect("empty"),
            open_api: None,
            capabilities: Capabilities::default(),
        }
    }

    fn oauth_endpoint() -> Endpoint {
        Endpoint {
            id: local("case-api"),
            component: ComponentKind::Http,
            authentication: EndpointAuthentication::Oauth2ClientCredentials {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("cases-create"),
                idempotent_upstream: true,
                safe_upstream: false,
                graphql: None,
            }],
            tested_versions: vec!["2.7".to_string()],
            query_file: None,
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        }
    }

    fn basic_endpoint() -> Endpoint {
        Endpoint {
            id: local("case-api"),
            component: ComponentKind::Http,
            authentication: EndpointAuthentication::Basic {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("cases-find"),
                idempotent_upstream: true,
                safe_upstream: false,
                graphql: None,
            }],
            tested_versions: vec!["2.7".to_string()],
            query_file: None,
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        }
    }

    fn open_endpoint() -> Endpoint {
        Endpoint {
            id: local("case-api"),
            component: ComponentKind::Http,
            authentication: EndpointAuthentication::None {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("cases-find"),
                idempotent_upstream: true,
                safe_upstream: false,
                graphql: None,
            }],
            tested_versions: vec!["2.7".to_string()],
            query_file: None,
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        }
    }

    fn profile_builder(operations: Vec<ProfileOperation>) -> AdapterProfile {
        AdapterProfile {
            version: "1.0.0".to_string(),
            id: local("case-api"),
            operations: UniqueIdList::new(operations).expect("unique"),
            problems: total_problems(),
            problem_envelope: EnvelopeTemplate(r#"{"code": "{{problemCode}}"}"#.to_string()),
            parameterized_parts: UniqueList::<ParameterizedPart>::new(Vec::new()).expect("empty"),
            origin: Default::default(),
        }
    }

    /// The problems list every other test composes from: one entry per
    /// root of the closed hierarchy, so every class resolves.
    fn total_problems() -> UniqueIdList<crate::profile::Problem> {
        let class = |name: &str| {
            crate::model::ErrorClass::from_class(name).expect("a class of the hierarchy")
        };
        let problem = |code: &str, status: u32, classes: &[crate::model::ErrorClass]| {
            crate::profile::Problem {
                code: id(code),
                status: registry_platform_yaml::BoundedU32::<400, 599>::new(status)
                    .expect("status"),
                title: "the request could not be served".to_string(),
                classes: UniqueList::new(classes.to_vec()).expect("unique"),
                data_fields: None,
            }
        };
        UniqueIdList::new(vec![
            problem("cases.upstream", 502, &[class("upstream")]),
            problem("cases.breaker", 503, &[class("breaker.open")]),
            problem("cases.throttle", 429, &[class("throttle.rejected")]),
            problem(
                "cases.loop-bound",
                500,
                &[class("loop.maximum-iterations-reached")],
            ),
            problem("cases.validation", 422, &[class("validation")]),
            problem("cases.conversion", 500, &[class("conversion.unmapped")]),
            problem("cases.aggregation", 500, &[class("aggregation.duplicate")]),
            problem("cases.script", 500, &[class("script")]),
            problem("cases.budget", 500, &[class("budget.exhausted")]),
            problem("cases.credential", 500, &[class("credential.rejected")]),
            problem("cases.disclosure", 500, &[class("disclosure.violation")]),
            problem("cases.egress", 500, &[class("egress.refused")]),
            problem("cases.outcome", 422, &[class("outcome")]),
            problem("cases.facade", 400, &[class("facade")]),
        ])
        .expect("unique")
    }

    fn operation(id_text: &str, method: HttpMethod) -> ProfileOperation {
        ProfileOperation {
            async_completion: None,
            id: local(id_text),
            method,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: Some(local("type")),
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: None,
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }
    }

    fn project_builder(pack: &AdapterPack) -> AdapterProject {
        AdapterProject {
            consultation: None,
            write: None,
            artifacts: Default::default(),
            binding_transforms: Default::default(),
            project: ProjectIdentity::new(local("case-deployment"), "1.0.0".to_string()),
            profile: Some(PinnedRef {
                id: local("case-api"),
                version: "1.0.0".to_string(),
                digest: digest(),
            }),
            pack: PinnedRef {
                id: pack.id.clone(),
                version: "1.0.0".to_string(),
                digest: digest(),
            },
            record_types: UniqueIdList::new(vec![RecordType {
                name: local("case"),
                fields: UniqueList::new(vec![RecordField {
                    name: local("national_id"),
                    r#type: RecordFieldType::String,
                    required: true,
                }])
                .expect("unique"),
            }])
            .expect("unique"),
            templated_routes: UniqueIdList::<TemplatedRoute>::new(Vec::new()).expect("empty"),
            bindings: UniqueIdList::<Binding>::new(Vec::new()).expect("empty"),
            access_profiles: UniqueIdList::new(vec![AccessProfile {
                id: local("registry-clerk"),
                scopes: UniqueList::new(vec![id("cases:read")]).expect("unique"),
                operations: UniqueList::new(vec![id("cases-find")]).expect("unique"),
                record_types: UniqueList::new(vec![local("case")]).expect("unique"),
            }])
            .expect("unique"),
            parameterized_parts: Default::default(),
        }
    }

    #[test]
    fn consultation_collection_ids_must_remain_distinct_as_operation_ids() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.consultation = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/1.0.0/openapi.yaml",
                "collections": [
                    {"recordType":"people-summary","registry":"urn:registry:people","view":"public","dataSchema":"people"},
                    {"recordType":"people_summary","registry":"urn:registry:people","view":"summary","dataSchema":"people"}
                ]
            }))
            .expect("consultation"),
        );
        let findings = check_project_transform_artifacts(&project);
        assert!(findings.iter().any(|finding| {
            finding.code == CheckCode::ProjectConsultationOperationCollision.code()
        }));
    }

    #[test]
    fn consultation_public_identifiers_refuse_credentials_and_unversioned_contracts() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.consultation = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://user:password@registry.example/contracts/openapi.yaml",
                "collections": [
                    {"recordType":"people","registry":"https://user@registry.example/people#private","view":"public","dataSchema":"people"}
                ]
            }))
            .expect("consultation"),
        );
        let findings = check_project_transform_artifacts(&project);
        assert!(findings.iter().any(|finding| {
            finding.code == CheckCode::ProjectConsultationContractInvalid.code()
        }));
        assert!(findings.iter().any(|finding| {
            finding.code == CheckCode::ProjectConsultationRegistryInvalid.code()
        }));
    }

    #[test]
    fn consultation_contract_requires_a_parsed_https_authority() {
        assert!(versioned_bounded_https_uri(
            "https://registry.example/contracts/1.0.0/openapi.yaml"
        ));
        for malformed in [
            "https://:/contracts/1.0.0/openapi.yaml",
            "https://registry.example:bad/contracts/1.0.0/openapi.yaml",
        ] {
            assert!(!versioned_bounded_https_uri(malformed));
        }
    }

    #[test]
    fn built_in_consultation_and_write_may_coexist_but_profile_stays_exclusive() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "create": {"inputSchema": "case-create"}
                }]
            }))
            .expect("write"),
        );
        project.artifacts.schemas = UniqueIdList::new(vec![
            crate::ProjectSchema {
                id: local("case-create"),
                file: "schemas/case-create.json".to_owned(),
                digest: digest(),
            },
            crate::ProjectSchema {
                id: local("case-readable"),
                file: "schemas/case-readable.json".to_owned(),
                digest: digest(),
            },
        ])
        .expect("schemas");
        assert_has(
            &check_project_transform_artifacts(&project),
            CheckCode::ProjectFacadeSelection,
        );

        project.profile = None;
        assert!(
            !codes(&check_project_transform_artifacts(&project))
                .contains(&CheckCode::ProjectFacadeSelection.code()),
            "write-only is a built-in facade selection"
        );
        project.consultation = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/read/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "view": "case-public",
                    "dataSchema": "case-readable"
                }]
            }))
            .expect("consultation"),
        );
        assert!(
            !codes(&check_project_transform_artifacts(&project))
                .contains(&CheckCode::ProjectFacadeSelection.code()),
            "the two built-in targets may coexist"
        );
    }

    #[test]
    fn write_only_update_requires_explicit_read_metadata_and_same_collection_companion() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "update": {"inputSchema": "case-update", "companionRead": "other-read"}
                }]
            }))
            .expect("write"),
        );
        project.bindings = UniqueIdList::new(vec![Binding {
            id: local("other-read"),
            operation: id("writable-read"),
            record_type: local("other"),
            route: id("read-other"),
            filters: UniqueList::new(Vec::new()).expect("filters"),
            maximum_upstream_calls: BoundedU64::new(1).expect("bound"),
            async_completion: None,
        }])
        .expect("bindings");

        let findings = check_write_project(&project, &pack);
        assert_has(&findings, CheckCode::ProjectWriteCollectionInvalid);
        assert_has(&findings, CheckCode::ProjectWriteBindingInvalid);
    }

    fn read_binding(binding: &str, operation: &str) -> Binding {
        Binding {
            id: local(binding),
            operation: id(operation),
            record_type: local("case"),
            route: id("read-case"),
            filters: UniqueList::new(Vec::new()).expect("filters"),
            maximum_upstream_calls: BoundedU64::new(1).expect("bound"),
            async_completion: None,
        }
    }

    #[test]
    fn an_ambiguous_companion_read_is_refused_naming_its_collection() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "view": "case-public",
                    "readDataSchema": "case-readable",
                    "update": {"inputSchema": "case-update"}
                }]
            }))
            .expect("write"),
        );
        project.bindings = UniqueIdList::new(vec![
            read_binding("case-read", "writable-read"),
            read_binding("case-read-again", "writable-read"),
        ])
        .expect("bindings");

        let findings = check_write_project(&project, &pack);
        let ambiguous = findings
            .iter()
            .find(|finding| finding.path == "/write/collections/0/update/companionRead")
            .expect("companion finding");
        assert_eq!(ambiguous.code, CheckCode::ProjectWriteBindingInvalid.code());
        assert!(
            ambiguous.message.contains("`case`") && ambiguous.message.contains("more than one"),
            "{}",
            ambiguous.message
        );

        project.bindings =
            UniqueIdList::new(vec![read_binding("case-read", "writable-read")]).expect("bindings");
        let write = project.write.take().expect("write");
        let mut value = serde_json::to_value(write).expect("write");
        value["collections"][0]["update"]["companionRead"] = serde_json::json!("case-read");
        project.write = Some(serde_json::from_value(value).expect("named write"));
        assert!(
            !check_write_project(&project, &pack)
                .iter()
                .any(
                    |finding| finding.path == "/write/collections/0/update/companionRead"
                        && finding.message.contains("more than one")
                ),
            "an explicit companion read resolves the ambiguity"
        );
    }

    #[test]
    fn a_writable_read_binding_no_update_uses_is_refused_naming_the_binding() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "create": {"inputSchema": "case-create"}
                }]
            }))
            .expect("write"),
        );
        project.bindings =
            UniqueIdList::new(vec![read_binding("case-read", "writable-read")]).expect("bindings");

        let findings = check_write_project(&project, &pack);
        let orphan = findings
            .iter()
            .find(|finding| finding.path == "/bindings/0")
            .expect("orphan writable-read finding");
        assert_eq!(orphan.code, CheckCode::ProjectWriteBindingInvalid.code());
        assert!(orphan.message.contains("`case-read`"), "{}", orphan.message);
    }

    #[test]
    fn matching_consultation_metadata_is_inherited_and_mismatches_refuse() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut project = project_builder(&pack);
        project.profile = None;
        project.consultation = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/read/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:cases",
                    "view": "case-public",
                    "dataSchema": "case-readable"
                }]
            }))
            .expect("consultation"),
        );
        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "create": {"inputSchema": "case-create"}
                }]
            }))
            .expect("write"),
        );
        project.artifacts.schemas = UniqueIdList::new(vec![
            crate::ProjectSchema {
                id: local("case-create"),
                file: "schemas/case-create.json".to_owned(),
                digest: digest(),
            },
            crate::ProjectSchema {
                id: local("case-readable"),
                file: "schemas/case-readable.json".to_owned(),
                digest: digest(),
            },
        ])
        .expect("schemas");
        assert!(
            !codes(&check_write_project(&project, &pack))
                .contains(&CheckCode::ProjectWriteCollectionInvalid.code()),
            "omitted metadata inherits from Consultation"
        );

        project.write = Some(
            serde_json::from_value(serde_json::json!({
                "contract": "https://registry.example/contracts/write/1.0.0/openapi.yaml",
                "collections": [{
                    "recordType": "case",
                    "registry": "urn:registry:another",
                    "view": "another-view",
                    "readDataSchema": "another-schema",
                    "create": {"inputSchema": "case-create"}
                }]
            }))
            .expect("mismatched write"),
        );
        assert_has(
            &check_write_project(&project, &pack),
            CheckCode::ProjectWriteCollectionInvalid,
        );
    }

    fn workspace<'a>(
        profile: &'a AdapterProfile,
        pack: &'a AdapterPack,
        project: &'a AdapterProject,
    ) -> Workspace<'a> {
        Workspace {
            profile,
            pack,
            project,
            runtime: None,
            fixtures: &[],
        }
    }

    fn async_workspace_parts() -> (AdapterProfile, AdapterPack, AdapterProject) {
        let mut profile_operation = operation("cases-create", HttpMethod::Post);
        profile_operation.record_id_parameter = None;
        profile_operation.success_status = BoundedU32::new(202).expect("status");
        profile_operation.request_envelope =
            Some(EnvelopeTemplate(r#"{"record": {{record}}}"#.to_string()));
        profile_operation.async_completion = Some(ProfileAsyncCompletion {
            completed_status: BoundedU32::new(200).expect("status"),
            status_path: AsyncStatusPath::new("/v2/status/{statusId}".to_string())
                .expect("status path"),
            accepted_envelope: EnvelopeTemplate(
                r#"{"link":"{{statusLink}}","expires":"{{statusExpiresAt}}","requestId":"{{requestId}}"}"#.to_string(),
            ),
        });
        let profile = profile_builder(vec![profile_operation]);

        let source_operation: EndpointOperation = serde_json::from_value(serde_json::json!({
            "id": "cases-create",
            "asyncCompletion": {
                "acceptedId": {"jsonpath": "$.operationId"},
                "statusRoute": "case-status",
                "uncertaintyRecovery": {
                    "requestHeader": "X-Source-Recovery-Id",
                    "statusRoute": "case-recovery-status"
                }
            }
        }))
        .expect("source operation");
        let mut endpoint = basic_endpoint();
        endpoint.operations = vec![source_operation];
        let write = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: Expression::Header("Idempotency-Key".to_string()),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![to_post("case-api", "cases-create")],
            })],
        };
        let status = |id_text: &str| RouteDefinition {
            id: local(id_text),
            from: RouteFrom {
                uri: direct(id_text),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(
            vec![endpoint],
            vec![write, status("case-status"), status("case-recovery-status")],
        );

        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: Some(BindingAsyncCompletion::BoundedWait {
                wait_timeout_milliseconds: BoundedU64::new(900).expect("wait"),
                poll_interval_milliseconds: BoundedU64::new(10).expect("interval"),
                maximum_polls: BoundedU64::new(2).expect("polls"),
            }),
            id: local("create-case"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(3).expect("budget"),
        }])
        .expect("unique");
        (profile, pack, project)
    }

    fn codes(findings: &[Diagnostic]) -> Vec<&str> {
        findings
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect()
    }

    fn assert_has(findings: &[Diagnostic], code: CheckCode) {
        assert!(
            codes(findings).contains(&code.code()),
            "expected {} in {:?}",
            code.code(),
            codes(findings)
        );
    }

    fn assert_count(findings: &[Diagnostic], code: CheckCode, expected: usize) {
        let seen = findings
            .iter()
            .filter(|finding| finding.code == code.code())
            .count();
        assert_eq!(seen, expected, "the code {code:?} fires {seen} times");
    }

    fn assert_clean(findings: Vec<Diagnostic>) {
        assert!(
            findings.is_empty(),
            "expected no findings, got {:?}",
            findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>()
        );
    }

    /// The script-uncompilable code exists for the ctl's precompile walk,
    /// and the public walkers expose every expression so the ctl reuses
    /// core's exhaustive walk instead of duplicating it.
    #[test]
    fn script_uncompilable_code_resolves_and_walkers_expose_expressions() {
        assert_eq!(
            CheckCode::from_code("adapter.pack.script-uncompilable"),
            Some(CheckCode::PackScriptUncompilable)
        );
        let steps = vec![
            Step::SetBody(rhai("scripts/map.rhai")),
            Step::Filter(crate::route::FilterStep {
                constant: None,
                header: None,
                exchange_property: None,
                jsonpath: None,
                rhai: Some(RhaiExpression {
                    file: "scripts/guard.rhai".to_string(),
                    entrypoint: "admits".to_string(),
                }),
                status_property_name: None,
                steps: vec![],
            }),
        ];
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        };
        let pack = pack_builder(vec![], vec![route]);
        let sites = script_references(&pack);
        let files: Vec<String> = sites.iter().map(|site| site.file.clone()).collect();
        assert_eq!(files, ["scripts/map.rhai", "scripts/guard.rhai"]);
        assert_eq!(sites[0].path, "/routes/fetch-case/steps/0");
        assert_eq!(sites[0].role, ScriptRole::Expression);
        assert_eq!(sites[1].path, "/routes/fetch-case/steps/1");
        assert_eq!(sites[1].role, ScriptRole::Predicate);
        // The expression walk stays public for the ctl's own consumers.
        assert_eq!(
            step_expressions(&pack.routes[0].steps[0]),
            vec![rhai("scripts/map.rhai")]
        );
    }

    /// Script sites carry their role, and the runtime arity derives from
    /// it: aggregation slots over split and enrich, the script EIP as
    /// Processor, predicates where a boolean is the contract, and each
    /// endpoint's `variables` script as an Expression site.
    #[test]
    fn script_sites_carry_roles_and_derived_arities() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::Script(rhai("scripts/effect.rhai")),
                Step::Split(SplitStep {
                    expression: Expression::JsonPath("$.items".to_string()),
                    maximum_items: None,
                    aggregation_strategy: Some(crate::model::AggregationStrategy::Rhai {
                        expression: RhaiExpression {
                            file: "scripts/aggregate.rhai".to_string(),
                            entrypoint: "merge".to_string(),
                        },
                    }),
                    stop_on_exception: false,
                    error_threshold: None,
                    maximum_failed_records: None,
                    steps: vec![],
                }),
                Step::Enrich(EnrichStep {
                    uri: send("case-api"),
                    aggregation_strategy: Some(crate::model::AggregationStrategy::Rhai {
                        expression: RhaiExpression {
                            file: "scripts/enrich-merge.rhai".to_string(),
                            entrypoint: "merge".to_string(),
                        },
                    }),
                    aggregate_on_exception: false,
                    parameters: None,
                }),
                Step::Validate(ValidateStep {
                    expression: rhai("scripts/admits.rhai"),
                }),
                Step::Loop(LoopStep {
                    maximum_iterations: None,
                    constant: None,
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: Some(RhaiExpression {
                        file: "scripts/more.rhai".to_string(),
                        entrypoint: "main".to_string(),
                    }),
                    do_while: true,
                    copy: false,
                    steps: vec![],
                }),
                Step::To(ToStep {
                    uri: send("case-api"),
                    parameters: Some(ToParameters {
                        http_method: Some(HttpMethod::Get),
                        path: None,
                        path_parameters: BTreeMap::from([(
                            "caseId".to_string(),
                            rhai("scripts/id.rhai"),
                        )]),
                        query: BTreeMap::new(),
                        body: None,
                        operation: None,
                        throw_exception_on_failure: false,
                        ok_status_code_range: None,
                        http_uri: None,
                        resume_bindings: Vec::new(),
                        query_parameters: BTreeMap::new(),
                    }),
                }),
            ],
        };
        let mut endpoint = basic_endpoint();
        endpoint.variables = Some(rhai("scripts/vars.rhai"));
        let mut pack = pack_builder(vec![endpoint], vec![route]);
        pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("pager"),
            parameters: Vec::new(),
            steps: vec![Step::SetBody(rhai("scripts/tpl.rhai"))],
        }])
        .expect("unique");
        let sites = script_references(&pack);
        let by_path = |path: &str| {
            sites
                .iter()
                .find(|site| site.path == path)
                .unwrap_or_else(|| panic!("no site at {path}; have {:?}", sites))
        };
        assert_eq!(
            by_path("/routes/fetch-case/steps/0").role,
            ScriptRole::Processor
        );
        assert_eq!(
            by_path("/routes/fetch-case/steps/1/aggregationStrategy").role,
            ScriptRole::Aggregation
        );
        assert_eq!(
            by_path("/routes/fetch-case/steps/2/aggregationStrategy").role,
            ScriptRole::EnrichAggregation
        );
        assert_eq!(
            by_path("/routes/fetch-case/steps/3").role,
            ScriptRole::Predicate
        );
        assert_eq!(
            by_path("/routes/fetch-case/steps/4").role,
            ScriptRole::Predicate
        );
        assert_eq!(
            by_path("/routes/fetch-case/steps/5/parameters/pathParameters/caseId").role,
            ScriptRole::Expression
        );
        assert_eq!(
            by_path("/endpoints/0/variables").role,
            ScriptRole::Expression
        );
        assert_eq!(
            by_path("/routeTemplates/0/steps/0").role,
            ScriptRole::Expression
        );
        // Arity is derived from the role, never stored per site.
        assert_eq!(ScriptRole::Expression.arity(), 1);
        assert_eq!(ScriptRole::Predicate.arity(), 1);
        assert_eq!(ScriptRole::Processor.arity(), 1);
        assert_eq!(ScriptRole::Aggregation.arity(), 2);
        assert_eq!(ScriptRole::EnrichAggregation.arity(), 2);
        // No site is emitted twice.
        let mut paths: Vec<&str> = sites.iter().map(|site| site.path.as_str()).collect();
        paths.sort_unstable();
        let count = paths.len();
        paths.dedup();
        assert_eq!(paths.len(), count, "duplicate site paths: {paths:?}");
    }

    // ----- envelope and profile checks -----

    #[test]
    fn profile_accepts_a_closed_envelope_set() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        assert_clean(check_profile(&profile));
    }

    #[test]
    fn profile_refuses_an_unknown_slot() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-find"),
            method: HttpMethod::Get,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: Some(local("type")),
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: None,
            response_envelope: EnvelopeTemplate(r#"{{mysterySlot}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        assert_has(&check_profile(&profile), CheckCode::ProfileUnknownSlot);
    }

    /// Every `{name}` in a facade operation path resolves against the
    /// operation's declared path parameters, and every declared parameter
    /// appears in the path; pack-layer `{{name}}`
    /// placeholders refuse as the wrong syntax for a facade path.
    #[test]
    fn profile_resolves_facade_path_placeholders_against_declared_parameters() {
        // Declared parameters resolve: the BReg read surface is clean.
        let mut resolved = operation("records-get", HttpMethod::Get);
        resolved.path = "/v1/records/{type}/{record_id}".to_string();
        resolved.path_parameters =
            UniqueList::new(vec![local("type"), local("record_id")]).expect("unique");
        assert_clean(check_profile(&profile_builder(vec![resolved])));

        // An undeclared placeholder refuses at the path member.
        let mut undeclared = operation("records-get", HttpMethod::Get);
        undeclared.path = "/v1/records/{type}/{record_id}".to_string();
        undeclared.path_parameters = UniqueList::new(vec![local("type")]).expect("unique");
        let findings = check_profile(&profile_builder(vec![undeclared]));
        assert_has(&findings, CheckCode::ProfileUnresolvedPathParameter);
        assert_eq!(
            findings
                .iter()
                .find(|f| f.code == CheckCode::ProfileUnresolvedPathParameter.code())
                .map(|f| f.path.as_str()),
            Some("/operations/0/path")
        );

        // A declared parameter the path never uses refuses too.
        let mut unused = operation("records-get", HttpMethod::Get);
        unused.path = "/v1/records".to_string();
        unused.path_parameters = UniqueList::new(vec![local("type")]).expect("unique");
        let findings = check_profile(&profile_builder(vec![unused]));
        assert_eq!(
            findings
                .iter()
                .find(|f| f.code == CheckCode::ProfileUnresolvedPathParameter.code())
                .map(|f| f.path.as_str()),
            Some("/operations/0/pathParameters/0")
        );

        // Pack-layer substitution syntax is not facade path templating.
        let mut pack_layer = operation("records-get", HttpMethod::Get);
        pack_layer.path = "/v1/records/{{type}}".to_string();
        pack_layer.path_parameters = UniqueList::new(vec![local("type")]).expect("unique");
        assert_has(
            &check_profile(&profile_builder(vec![pack_layer])),
            CheckCode::ProfileUnresolvedPathParameter,
        );

        // An empty placeholder name cannot resolve.
        let mut empty = operation("records-get", HttpMethod::Get);
        empty.path = "/v1/records/{}".to_string();
        assert_has(
            &check_profile(&profile_builder(vec![empty])),
            CheckCode::ProfileUnresolvedPathParameter,
        );
    }

    #[test]
    fn profile_refuses_a_response_envelope_without_its_result_slot() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-find"),
            method: HttpMethod::Get,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: Some(local("type")),
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: None,
            response_envelope: EnvelopeTemplate(r#"{"empty": true}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileResponseEnvelopeMissingResultSlot,
        );
    }

    #[test]
    fn profile_refuses_an_item_envelope_with_a_foreign_slot_or_no_record() {
        let mut operation = operation("records-get", HttpMethod::Get);
        operation.item_envelope = Some(EnvelopeTemplate(
            r#"{"data": {{record}}, "next": "{{?nextCursor}}"}"#.to_string(),
        ));
        assert_has(
            &check_profile(&profile_builder(vec![operation.clone()])),
            CheckCode::ProfileUnknownSlot,
        );
        operation.item_envelope = Some(EnvelopeTemplate(r#"{"id": "{{recordId}}"}"#.to_string()));
        assert_has(
            &check_profile(&profile_builder(vec![operation.clone()])),
            CheckCode::ProfileResponseEnvelopeMissingResultSlot,
        );
        operation.item_envelope = Some(EnvelopeTemplate(
            r#"{"id": "{{recordId}}", "data": {{record}}}"#.to_string(),
        ));
        let findings = check_profile(&profile_builder(vec![operation]));
        assert!(
            findings
                .iter()
                .all(|finding| !finding.path.contains("itemEnvelope")),
            "{findings:?}"
        );
    }

    #[test]
    fn profile_refuses_a_problem_envelope_without_its_code_slot() {
        let mut profile = profile_builder(vec![]);
        profile.problem_envelope = EnvelopeTemplate(r#"{"title": "{{problemTitle}}"}"#.to_string());
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemEnvelopeMissingCodeSlot,
        );
    }

    #[test]
    fn problem_data_fields_are_closed_required_unique_and_bounded() {
        let fields = |count: usize| {
            UniqueList::new(
                (0..count)
                    .map(|index| RecordField {
                        name: local(&format!("count-{index}")),
                        r#type: RecordFieldType::Integer,
                        required: true,
                    })
                    .collect(),
            )
            .expect("unique")
        };
        let set = |profile: &mut AdapterProfile, data_fields| {
            let mut problems: Vec<crate::profile::Problem> =
                profile.problems.iter().cloned().collect();
            problems[0].data_fields = Some(data_fields);
            profile.problems = UniqueIdList::new(problems).expect("unique");
            profile.problem_envelope = EnvelopeTemplate(
                r#"{"code":"{{problemCode}}","data":{{?problemData}}}"#.to_string(),
            );
        };

        let mut profile = profile_builder(vec![]);
        set(&mut profile, fields(16));
        assert_clean(check_profile(&profile));

        let mut profile = profile_builder(vec![]);
        set(&mut profile, fields(17));
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemDataFieldsTooMany,
        );

        let mut profile = profile_builder(vec![]);
        set(
            &mut profile,
            UniqueList::new(vec![
                RecordField {
                    name: local("accepted"),
                    r#type: RecordFieldType::Integer,
                    required: true,
                },
                RecordField {
                    name: local("accepted"),
                    r#type: RecordFieldType::Decimal,
                    required: false,
                },
            ])
            .expect("different items"),
        );
        let findings = check_profile(&profile);
        assert_has(&findings, CheckCode::ProfileProblemDataFieldDuplicate);
        assert_has(&findings, CheckCode::ProfileProblemDataFieldOptional);

        let mut profile = profile_builder(vec![]);
        set(
            &mut profile,
            UniqueList::new(Vec::<RecordField>::new()).expect("empty"),
        );
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemDataFieldsEmpty,
        );
    }

    #[test]
    fn problem_data_uses_one_optional_envelope_slot_only_when_declared() {
        let mut profile = profile_builder(vec![]);
        profile.problem_envelope =
            EnvelopeTemplate(r#"{"code":"{{problemCode}}","data":{{?problemData}}}"#.to_string());
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemDataSlotUnused,
        );

        let mut problems: Vec<crate::profile::Problem> = profile.problems.iter().cloned().collect();
        problems[0].data_fields = Some(
            UniqueList::new(vec![RecordField {
                name: local("accepted"),
                r#type: RecordFieldType::Integer,
                required: true,
            }])
            .expect("unique"),
        );
        profile.problems = UniqueIdList::new(problems).expect("unique");
        profile.problem_envelope = EnvelopeTemplate(r#"{"code":"{{problemCode}}"}"#.to_string());
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemDataSlotMissing,
        );
        profile.problem_envelope =
            EnvelopeTemplate(r#"{"code":"{{problemCode}}","data":{{problemData}}}"#.to_string());
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemDataSlotForm,
        );
    }

    #[test]
    fn unused_problem_data_slot_reports_only_its_primary_diagnostic() {
        let mut profile = profile_builder(vec![]);
        profile.problem_envelope =
            EnvelopeTemplate(r#"{"code":"{{problemCode}}","data":{{?problemData}}}"#.to_string());
        let pack = pack_builder(vec![], vec![]);
        let project = project_builder(&pack);
        let mut findings = check_profile(&profile);
        findings.extend(crate::result_schema::check_envelope_derivation(
            &profile, &project,
        ));
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.code.as_str())
                .collect::<Vec<_>>(),
            vec![CheckCode::ProfileProblemDataSlotUnused.code()]
        );
    }

    #[test]
    fn throw_exception_data_requires_the_resolved_problem_declaration() {
        let route = |data| RouteDefinition {
            id: local("raise-partial"),
            from: RouteFrom {
                uri: direct("raise-partial"),
            },
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data,
            })],
        };
        let data = Some(Expression::ExchangeProperty("partialCounts".to_string()));
        let pack = pack_builder(vec![], vec![route(data.clone())]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("raise-partial"),
            operation: id("cases-write"),
            record_type: local("case"),
            route: id("raise-partial"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        }])
        .expect("unique");
        let mut profile = profile_builder(vec![]);
        assert_has(
            &check_workspace(&workspace(&profile, &pack, &project)),
            CheckCode::RouteThrowExceptionDataUndeclared,
        );

        let mut problems: Vec<crate::profile::Problem> = profile.problems.iter().cloned().collect();
        let outcome = problems
            .iter_mut()
            .find(|problem| problem.code.as_str() == "cases.outcome")
            .expect("outcome problem");
        outcome.data_fields = Some(
            UniqueList::new(vec![RecordField {
                name: local("accepted"),
                r#type: RecordFieldType::Integer,
                required: true,
            }])
            .expect("unique"),
        );
        profile.problems = UniqueIdList::new(problems).expect("unique");
        assert_clean(problem_data_route_faults(&profile, &pack, &project));
        let pack = pack_builder(vec![], vec![route(None)]);
        assert_clean(problem_data_route_faults(
            &profile,
            &pack,
            &project_builder(&pack),
        ));
    }

    #[test]
    fn unbound_problem_data_template_does_not_constrain_a_read_only_project() {
        let template = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("write-partial"),
            parameters: Vec::new(),
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data: Some(Expression::ExchangeProperty("partialCounts".to_string())),
            })],
        };
        let read = one_direct_route(vec![]);
        let mut pack = pack_builder(vec![], vec![read]);
        pack.route_templates = UniqueIdList::new(vec![template]).expect("unique");
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("read-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        }])
        .expect("unique");

        let findings = problem_data_route_faults(&profile_builder(vec![]), &pack, &project);
        assert!(
            !codes(&findings).contains(&CheckCode::RouteThrowExceptionDataUndeclared.code()),
            "an unbound write template is outside this project's route closure: {findings:?}"
        );
    }

    #[test]
    fn problem_data_fault_uses_the_standalone_route_list_index() {
        let bad = RouteDefinition {
            id: local("raise-partial"),
            from: RouteFrom {
                uri: direct("raise-partial"),
            },
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data: Some(Expression::ExchangeProperty("partialCounts".to_string())),
            })],
        };
        let pack = pack_builder(vec![], vec![one_direct_route(vec![]), bad]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("raise-partial"),
            operation: id("cases-write"),
            record_type: local("case"),
            route: id("raise-partial"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        }])
        .expect("unique");

        let findings = problem_data_route_faults(&profile_builder(vec![]), &pack, &project);
        let fault = findings
            .iter()
            .find(|finding| finding.code == CheckCode::RouteThrowExceptionDataUndeclared.code())
            .expect("bound throw data fault");
        assert_eq!(fault.path, "/routes/1/steps/0/throwException/data");
    }

    #[test]
    fn problem_data_fault_uses_the_instantiated_template_source_index() {
        let harmless = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("read-template"),
            parameters: Vec::new(),
            steps: vec![],
        };
        let bad = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("write-partial"),
            parameters: Vec::new(),
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data: Some(Expression::ExchangeProperty("partialCounts".to_string())),
            })],
        };
        let mut pack = pack_builder(vec![], vec![]);
        pack.route_templates = UniqueIdList::new(vec![harmless, bad]).expect("unique");
        let mut project = project_builder(&pack);
        project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
            route_template: id("write-partial"),
            route_id: id("write-partial-v1"),
            parameters: BTreeMap::new(),
        }])
        .expect("unique");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("raise-partial"),
            operation: id("cases-write"),
            record_type: local("case"),
            route: id("write-partial-v1"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        }])
        .expect("unique");

        let findings = problem_data_route_faults(&profile_builder(vec![]), &pack, &project);
        let fault = findings
            .iter()
            .find(|finding| finding.code == CheckCode::RouteThrowExceptionDataUndeclared.code())
            .expect("bound template throw data fault");
        assert_eq!(fault.path, "/routeTemplates/1/steps/0/throwException/data");
    }

    #[test]
    fn problem_data_check_follows_direct_enrich_from_a_catch_path() {
        let entry = one_direct_route(vec![Step::DoTry(DoTryStep {
            steps: vec![],
            do_catch: vec![DoCatch {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                steps: vec![Step::Enrich(EnrichStep {
                    uri: direct("raise-partial"),
                    aggregation_strategy: None,
                    aggregate_on_exception: false,
                    parameters: None,
                })],
            }],
            do_finally: None,
        })]);
        let target = RouteDefinition {
            id: local("raise-partial"),
            from: RouteFrom {
                uri: direct("raise-partial"),
            },
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data: Some(Expression::ExchangeProperty("partialCounts".to_string())),
            })],
        };
        let pack = pack_builder(vec![], vec![entry, target]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("read-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        }])
        .expect("unique");

        let findings = problem_data_route_faults(&profile_builder(vec![]), &pack, &project);
        let fault = findings
            .iter()
            .find(|finding| finding.code == CheckCode::RouteThrowExceptionDataUndeclared.code())
            .expect("direct target from the catch is reachable");
        assert_eq!(fault.path, "/routes/1/steps/0/throwException/data");
    }

    /// The problems list covers the whole closed hierarchy: one entry
    /// per root resolves every class, uncatchable and facade classes
    /// included, with no problem-class finding.
    #[test]
    fn profile_problems_cover_the_closed_hierarchy() {
        let profile = profile_builder(vec![]);
        let problem_findings: Vec<Diagnostic> = check_profile(&profile)
            .into_iter()
            .filter(|finding| {
                finding.code == CheckCode::ProfileProblemClassDuplicate.code()
                    || finding.code == CheckCode::ProfileProblemClassUnresolved.code()
            })
            .collect();
        assert!(
            problem_findings.is_empty(),
            "the root entries resolve every class: {:?}",
            problem_findings
                .iter()
                .map(|f| f.code.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// A class no entry answers refuses at the list: dropping the entry
    /// that answers the facade branch leaves facade.unauthenticated and
    /// its siblings unmapped.
    #[test]
    fn profile_refuses_a_class_no_problem_answers() {
        let mut profile = profile_builder(vec![]);
        profile.problems = UniqueIdList::new(
            profile
                .problems
                .iter()
                .filter(|problem| problem.code.as_str() != "cases.facade")
                .cloned()
                .collect(),
        )
        .expect("unique");
        let findings = check_profile(&profile);
        assert_has(&findings, CheckCode::ProfileProblemClassUnresolved);
        let unresolved = findings
            .iter()
            .find(|finding| finding.code == CheckCode::ProfileProblemClassUnresolved.code())
            .expect("the unresolved finding");
        assert_eq!(unresolved.path, "/problems");
        assert!(
            !unresolved.message.contains("facade"),
            "the message stays value-free about which class failed"
        );
        // The boundary classes resolve like every other class: dropping
        // the budget entry refuses the same way.
        let mut profile = profile_builder(vec![]);
        profile.problems = UniqueIdList::new(
            profile
                .problems
                .iter()
                .filter(|problem| problem.code.as_str() != "cases.budget")
                .cloned()
                .collect(),
        )
        .expect("unique");
        assert_has(
            &check_profile(&profile),
            CheckCode::ProfileProblemClassUnresolved,
        );
    }

    /// A class two entries answer refuses at the later entry
    /// (a class listed
    /// twice), while a narrower entry overriding a declared parent stays
    /// clean, the closest match winning.
    #[test]
    fn profile_refuses_a_class_listed_twice_but_a_narrower_override_passes() {
        let class = |name: &str| crate::model::ErrorClass::from_class(name).expect("a known class");
        let mut profile = profile_builder(vec![]);
        let mut entries: Vec<crate::profile::Problem> = profile.problems.iter().cloned().collect();
        entries.push(crate::profile::Problem {
            code: id("cases.upstream-again"),
            status: registry_platform_yaml::BoundedU32::<400, 599>::new(504).expect("status"),
            title: "the upstream answered again".to_string(),
            classes: UniqueList::new(vec![class("upstream")]).expect("unique"),
            data_fields: None,
        });
        profile.problems = UniqueIdList::new(entries).expect("unique");
        let findings = check_profile(&profile);
        assert_has(&findings, CheckCode::ProfileProblemClassDuplicate);
        let duplicate = findings
            .iter()
            .find(|finding| finding.code == CheckCode::ProfileProblemClassDuplicate.code())
            .expect("the duplicate finding");
        assert_eq!(duplicate.path, "/problems/14/classes");

        // A narrower entry overriding a declared parent is the intended
        // shape: outcome.not-found resolves to it, everything else to the
        // outcome root.
        let mut profile = profile_builder(vec![]);
        let mut entries: Vec<crate::profile::Problem> = profile.problems.iter().cloned().collect();
        entries.push(crate::profile::Problem {
            code: id("cases.not-found"),
            status: registry_platform_yaml::BoundedU32::<400, 599>::new(404).expect("status"),
            title: "the record was not found".to_string(),
            classes: UniqueList::new(vec![class("outcome.not-found")]).expect("unique"),
            data_fields: None,
        });
        profile.problems = UniqueIdList::new(entries).expect("unique");
        let problem_findings: Vec<Diagnostic> = check_profile(&profile)
            .into_iter()
            .filter(|finding| {
                finding.code == CheckCode::ProfileProblemClassDuplicate.code()
                    || finding.code == CheckCode::ProfileProblemClassUnresolved.code()
            })
            .collect();
        assert!(
            problem_findings.is_empty(),
            "a narrower override is the closest match: {:?}",
            problem_findings
                .iter()
                .map(|f| f.code.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// A clause naming a facade class refuses under the uncatchable-clause
    /// code: the facade classes are raised outside any route, so no clause
    /// may name them. Every facade class refuses, in both clause forms.
    #[test]
    fn a_clause_naming_a_facade_class_refuses() {
        for class in crate::model::ErrorClass::ALL
            .iter()
            .copied()
            .filter(|class| class.is_facade())
        {
            let on_exception = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::OnException(OnExceptionStep {
                    exception: UniqueList::new(vec![class]).expect("unique"),
                    on_when: None,
                    handled: Some(true),
                    continued: None,
                    retry_while: None,
                    redelivery_policy: None,
                    steps: vec![],
                })],
            };
            let pack = pack_builder(vec![], vec![on_exception]);
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteUncatchableClause,
            );
            let do_try = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::DoTry(DoTryStep {
                    steps: vec![],
                    do_catch: vec![DoCatch {
                        exception: UniqueList::new(vec![class]).expect("unique"),
                        on_when: None,
                        steps: vec![],
                    }],
                    do_finally: Some(DoFinally { steps: vec![] }),
                })],
            };
            let pack = pack_builder(vec![], vec![do_try]);
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteUncatchableClause,
            );
        }
    }

    #[test]
    fn profile_refuses_a_malformed_placeholder() {
        let mut profile = profile_builder(vec![]);
        profile.problem_envelope = EnvelopeTemplate(r#"{{not a slot!}}"#.to_string());
        assert_has(
            &check_profile(&profile),
            CheckCode::EnvelopeInvalidPlaceholder,
        );
    }

    #[test]
    fn async_slots_are_confined_to_the_accepted_envelope() {
        let mut terminal = operation("cases-find", HttpMethod::Get);
        terminal.response_envelope =
            EnvelopeTemplate(r#"{"cases": {{records}}, "link": "{{statusLink}}"}"#.to_string());
        assert_has(
            &check_profile(&profile_builder(vec![terminal])),
            CheckCode::ProfileUnknownSlot,
        );

        let mut request = operation("cases-create", HttpMethod::Post);
        request.request_envelope = Some(EnvelopeTemplate(
            r#"{"record": {{record}}, "expiry": "{{statusExpiresAt}}"}"#.to_string(),
        ));
        assert_has(
            &check_profile(&profile_builder(vec![request])),
            CheckCode::ProfileUnknownSlot,
        );

        let mut item = operation("cases-find", HttpMethod::Get);
        item.item_envelope = Some(EnvelopeTemplate(
            r#"{"case": {{record}}, "link": "{{statusLink}}"}"#.to_string(),
        ));
        assert_has(
            &check_profile(&profile_builder(vec![item])),
            CheckCode::ProfileUnknownSlot,
        );

        let mut problem = profile_builder(vec![]);
        problem.problem_envelope = EnvelopeTemplate(
            r#"{"code": "{{problemCode}}", "expiry": "{{statusExpiresAt}}"}"#.to_string(),
        );
        assert_has(&check_profile(&problem), CheckCode::ProfileUnknownSlot);
    }

    #[test]
    fn async_declarations_correspond_across_the_bound_source_send() {
        let (profile, pack, project) = async_workspace_parts();
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert!(
            !codes(&findings).contains(&CheckCode::ProjectAsyncDeclarationMismatch.code()),
            "the complete declaration is admitted: {findings:?}"
        );

        let mut missing_binding = project.clone();
        let mut bindings = missing_binding.bindings.into_vec();
        bindings[0].async_completion = None;
        missing_binding.bindings = UniqueIdList::new(bindings).expect("bindings");
        assert_has(
            &check_project(&workspace(&profile, &pack, &missing_binding)),
            CheckCode::ProjectAsyncDeclarationMismatch,
        );

        let mut missing_profile = profile.clone();
        let mut operations = missing_profile.operations.into_vec();
        operations[0].async_completion = None;
        missing_profile.operations = UniqueIdList::new(operations).expect("operations");
        assert_has(
            &check_project(&workspace(&missing_profile, &pack, &project)),
            CheckCode::ProjectAsyncDeclarationMismatch,
        );

        let mut missing_source = pack.clone();
        let mut endpoints = missing_source.endpoints.into_vec();
        endpoints[0].operations[0].async_completion = None;
        missing_source.endpoints = UniqueIdList::new(endpoints).expect("endpoints");
        assert_has(
            &check_project(&workspace(&profile, &missing_source, &project)),
            CheckCode::ProjectAsyncDeclarationMismatch,
        );
    }

    #[test]
    fn async_status_routes_resolve_to_a_safe_private_source_closure() {
        let (profile, pack, project) = async_workspace_parts();
        let clean = check_project(&workspace(&profile, &pack, &project));
        assert!(
            !codes(&clean).contains(&CheckCode::PackAsyncStatusRouteInvalid.code())
                && !codes(&clean).contains(&CheckCode::PackAsyncStatusRouteUnsafe.code())
                && !codes(&clean).contains(&CheckCode::PackAsyncStatusRouteReachable.code()),
            "the safe private status routes are admitted: {clean:?}"
        );

        let mut missing = pack.clone();
        let mut endpoints = missing.endpoints.into_vec();
        endpoints[0].operations[0]
            .async_completion
            .as_mut()
            .expect("async")
            .status_route = id("missing-status");
        missing.endpoints = UniqueIdList::new(endpoints).expect("endpoints");
        assert_has(
            &check_project(&workspace(&profile, &missing, &project)),
            CheckCode::PackAsyncStatusRouteInvalid,
        );

        let mut empty = pack.clone();
        let mut routes = empty.routes.into_vec();
        routes
            .iter_mut()
            .find(|route| route.id.as_str() == "case-status")
            .expect("status route")
            .steps
            .clear();
        empty.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &empty, &project)),
            CheckCode::PackAsyncStatusRouteInvalid,
        );

        let mut unsafe_send = pack.clone();
        let mut routes = unsafe_send.routes.into_vec();
        routes
            .iter_mut()
            .find(|route| route.id.as_str() == "case-status")
            .expect("status route")
            .steps = vec![to_post("case-api", "cases-create")];
        unsafe_send.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &unsafe_send, &project)),
            CheckCode::PackAsyncStatusRouteUnsafe,
        );

        let mut dynamic_target = pack.clone();
        let mut routes = dynamic_target.routes.into_vec();
        routes
            .iter_mut()
            .find(|route| route.id.as_str() == "case-status")
            .expect("status route")
            .steps = vec![Step::To(ToStep {
            uri: send("case-api"),
            parameters: Some(ToParameters {
                http_method: Some(HttpMethod::Get),
                path: None,
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation: None,
                throw_exception_on_failure: true,
                ok_status_code_range: None,
                http_uri: Some(Expression::Constant(serde_json::json!(
                    "https://source.example/status"
                ))),
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        })];
        dynamic_target.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &dynamic_target, &project)),
            CheckCode::PackAsyncStatusRouteUnsafe,
        );

        let mut idempotent_status = pack.clone();
        let mut routes = idempotent_status.routes.into_vec();
        routes
            .iter_mut()
            .find(|route| route.id.as_str() == "case-status")
            .expect("status route")
            .steps = vec![Step::IdempotentConsumer(IdempotentConsumerStep {
            expression: Expression::Constant(serde_json::json!("status")),
            eager: true,
            remove_on_failure: true,
            completion_eager: false,
            steps: vec![to_get("case-api")],
        })];
        idempotent_status.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &idempotent_status, &project)),
            CheckCode::PackAsyncStatusRouteUnsafe,
        );

        let mut job_component = pack.clone();
        let mut routes = job_component.routes.into_vec();
        routes
            .iter_mut()
            .find(|route| route.id.as_str() == "case-status")
            .expect("status route")
            .steps = vec![Step::To(ToStep {
            uri: SendUri::parse("postgres:case-api").expect("uri"),
            parameters: None,
        })];
        job_component.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &job_component, &project)),
            CheckCode::PackAsyncStatusRouteUnsafe,
        );

        let mut facade_reachable = pack.clone();
        let mut routes = facade_reachable.routes.into_vec();
        let write = routes
            .iter_mut()
            .find(|route| route.id.as_str() == "create-case")
            .expect("write route");
        let Step::IdempotentConsumer(consumer) = &mut write.steps[0] else {
            panic!("idempotent write");
        };
        consumer.steps.push(Step::To(ToStep {
            uri: direct("case-status"),
            parameters: None,
        }));
        facade_reachable.routes = UniqueIdList::new(routes).expect("routes");
        assert_has(
            &check_project(&workspace(&profile, &facade_reachable, &project)),
            CheckCode::PackAsyncStatusRouteReachable,
        );
    }

    #[test]
    fn async_wait_budget_and_runtime_retention_are_strictly_bounded() {
        let (profile, pack, mut project) = async_workspace_parts();
        let mut bindings = project.bindings.into_vec();
        bindings[0].maximum_upstream_calls = BoundedU64::new(2).expect("budget");
        project.bindings = UniqueIdList::new(bindings).expect("bindings");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        let mut bindings = project.bindings.into_vec();
        bindings[0].maximum_upstream_calls = BoundedU64::new(3).expect("budget");
        project.bindings = UniqueIdList::new(bindings).expect("bindings");

        let mut runtime = runtime_builder(vec![]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        assert_has(
            &check_project(&ws),
            CheckCode::RuntimeAsyncIdempotencyRequired,
        );

        runtime.idempotency = Some(IdempotencyRetention {
            response_retention_seconds: BoundedU64::new(1).expect("retention"),
        });
        let mut bindings = project.bindings.into_vec();
        let BindingAsyncCompletion::BoundedWait {
            wait_timeout_milliseconds,
            ..
        } = bindings[0].async_completion.as_mut().expect("async")
        else {
            panic!("bounded wait");
        };
        *wait_timeout_milliseconds = BoundedU64::new(1_000).expect("wait");
        project.bindings = UniqueIdList::new(bindings).expect("bindings");
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        assert_has(
            &check_project(&ws),
            CheckCode::RuntimeAsyncWaitExceedsRetention,
        );

        let mut bindings = project.bindings.into_vec();
        let BindingAsyncCompletion::BoundedWait {
            wait_timeout_milliseconds,
            ..
        } = bindings[0].async_completion.as_mut().expect("async")
        else {
            panic!("bounded wait");
        };
        *wait_timeout_milliseconds = BoundedU64::new(999).expect("wait");
        project.bindings = UniqueIdList::new(bindings).expect("bindings");
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_project(&ws);
        assert!(
            !codes(&findings).contains(&CheckCode::RuntimeAsyncWaitExceedsRetention.code()),
            "a wait strictly below retention is admitted: {findings:?}"
        );
    }

    #[test]
    fn async_recovery_correlation_header_is_never_an_authored_request_header() {
        let (profile, mut pack, project) = async_workspace_parts();
        let mut endpoints = pack.endpoints.into_vec();
        endpoints[0].request_headers =
            UniqueList::new(vec![id("x-source-recovery-id")]).expect("unique header");
        pack.endpoints = UniqueIdList::new(endpoints).expect("unique endpoints");

        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::PackAsyncStatusRouteUnsafe);
        assert!(findings.iter().any(|finding| {
            finding.path
                == "/endpoints/0/operations/0/asyncCompletion/uncertaintyRecovery/requestHeader"
        }));
    }

    #[test]
    fn async_status_paths_refuse_other_served_path_shapes() {
        assert_eq!(
            facade_path_shape("/v2/{type}/case-{case-id}"),
            "/v2/{}/case-{}"
        );
        let (mut profile, mut pack, mut project) = async_workspace_parts();
        let mut read = operation("cases-find", HttpMethod::Get);
        read.path = "/v2/status/{type}/{case-id}".to_string();
        read.path_parameters =
            UniqueList::new(vec![local("type"), local("case-id")]).expect("parameters");
        read.record_type_parameter = local("type");
        read.record_id_parameter = Some(local("case-id"));
        profile.operations =
            UniqueIdList::new(vec![profile.operations[0].clone(), read]).expect("operations");
        let mut operations = profile.operations.into_vec();
        operations[0]
            .async_completion
            .as_mut()
            .expect("async")
            .status_path =
            AsyncStatusPath::new("/v2/status/case/{statusId}".to_string()).expect("status path");
        profile.operations = UniqueIdList::new(operations).expect("operations");
        let mut routes = pack.routes.into_vec();
        routes.push(RouteDefinition {
            id: local("find-case"),
            from: RouteFrom {
                uri: direct("find-case"),
            },
            steps: vec![to_get("case-api")],
        });
        pack.routes = UniqueIdList::new(routes).expect("routes");
        let mut bindings = project.bindings.into_vec();
        bindings.push(Binding {
            async_completion: None,
            id: local("find-case"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("find-case"),
            filters: UniqueList::new(Vec::new()).expect("empty"),
            maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
        });
        project.bindings = UniqueIdList::new(bindings).expect("bindings");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::ProfileAsyncStatusPathCollision,
        );

        let mut second_async = profile.operations[0].clone();
        second_async.id = local("cases-create-again");
        profile.operations = UniqueIdList::new(vec![profile.operations[0].clone(), second_async])
            .expect("operations");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::ProfileAsyncStatusPathCollision,
        );
    }

    /// A binding whose concrete path is the effective-contract, health or
    /// ready route is refused, because the listener answers those routes
    /// itself and never serves the binding.
    #[test]
    fn a_binding_on_a_reserved_facade_path_is_refused() {
        for (path, record_type, reserved) in [
            ("/{type}", "health", true),
            ("/{type}", "ready", true),
            (
                "/.well-known/registry-adapter/{type}",
                "effective-contract",
                true,
            ),
            ("/{type}", "cases", false),
            ("/health/{type}", "health", false),
        ] {
            let (mut profile, mut pack, mut project) = async_workspace_parts();
            let mut read = operation("cases-find", HttpMethod::Get);
            read.path = path.to_string();
            read.path_parameters = UniqueList::new(vec![local("type")]).expect("parameters");
            read.record_type_parameter = local("type");
            read.record_id_parameter = None;
            profile.operations =
                UniqueIdList::new(vec![profile.operations[0].clone(), read]).expect("operations");
            let mut routes = pack.routes.into_vec();
            routes.push(RouteDefinition {
                id: local("find-case"),
                from: RouteFrom {
                    uri: direct("find-case"),
                },
                steps: vec![to_get("case-api")],
            });
            pack.routes = UniqueIdList::new(routes).expect("routes");
            let mut record_types = project.record_types.into_vec();
            record_types.push(RecordType {
                name: local(record_type),
                fields: record_types[0].fields.clone(),
            });
            project.record_types = UniqueIdList::new(record_types).expect("record types");
            let mut bindings = project.bindings.into_vec();
            bindings.push(Binding {
                async_completion: None,
                id: local("find-case"),
                operation: id("cases-find"),
                record_type: local(record_type),
                route: id("find-case"),
                filters: UniqueList::new(Vec::new()).expect("empty"),
                maximum_upstream_calls: BoundedU64::new(1).expect("budget"),
            });
            project.bindings = UniqueIdList::new(bindings).expect("bindings");
            let findings = check_project(&workspace(&profile, &pack, &project));
            let reported = findings
                .iter()
                .any(|finding| finding.code == CheckCode::ProjectReservedFacadePath.code());
            assert_eq!(
                reported, reserved,
                "{path} with {record_type}: {findings:?}"
            );
        }
    }

    /// A write operation needs a request envelope naming the record slot;
    /// a read operation needs none.
    #[test]
    fn profile_refuses_a_write_operation_without_a_record_request_envelope() {
        let without_envelope = profile_builder(vec![operation("cases-create", HttpMethod::Post)]);
        assert_has(
            &check_profile(&without_envelope),
            CheckCode::ProfileRequestEnvelopeMissingRecordSlot,
        );
        let wrong_slot = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(r#"{{records}}"#.to_string())),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        assert_has(
            &check_profile(&wrong_slot),
            CheckCode::ProfileRequestEnvelopeMissingRecordSlot,
        );
        let good = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(
                r#"{"target": "{{?recordId}}", "input": {{record}}}"#.to_string(),
            )),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        assert_clean(check_profile(&good));

        let mut unsupported = good.operations[0].clone();
        unsupported.request_envelope = Some(EnvelopeTemplate(
            r#"{"trace": "{{requestId}}", "input": {{record}}}"#.to_string(),
        ));
        assert_has(
            &check_profile(&profile_builder(vec![unsupported])),
            CheckCode::ProfileUnknownSlot,
        );
    }

    #[test]
    fn placeholder_scanner_covers_both_forms_and_refuses_malformed() {
        assert_eq!(
            placeholders("{{record}} {{?nextCursor}}"),
            vec![
                ("record".to_string(), false),
                ("nextCursor".to_string(), true)
            ]
        );
        assert!(has_malformed_placeholder("before {{oops"));
        assert!(has_malformed_envelope_placeholder("{{???x}}"));
        assert!(!has_malformed_envelope_placeholder("{{??x}}"));
        assert!(
            has_malformed_placeholder("{{??x}}"),
            "the null form is an envelope form only"
        );
        assert_eq!(
            envelope_placeholders("{{a}} {{?b}} {{??c}}"),
            vec![
                ("a".to_string(), SlotForm::Required),
                ("b".to_string(), SlotForm::Optional),
                ("c".to_string(), SlotForm::Null)
            ]
        );
        assert!(!has_malformed_placeholder("plain text"));
    }

    /// An optional pagination block round-trips through the profile checks
    /// untouched.
    #[test]
    fn pagination_parameters_are_accepted() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-find"),
            method: HttpMethod::Get,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: None,
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: Some(PaginationParameters {
                cursor_parameter: id("cursor"),
                page_size_parameter: id("limit"),
                page_size_minimum: BoundedU64::<1, 10_000>::new(1).expect("min"),
                page_size_maximum: BoundedU64::<1, 100_000>::new(500).expect("max"),
                page_size_default: None,
            }),
        }]);
        assert_clean(check_profile(&profile));
    }

    fn read_over_post() -> ProfileOperation {
        let mut op = operation("records-lookup", HttpMethod::Post);
        op.read_only = true;
        op.request_envelope = Some(EnvelopeTemplate(
            r#"{"selector": "byId", "values": {"id": "{{recordId}}"}}"#.to_string(),
        ));
        op.response_envelope = EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string());
        op
    }

    fn paginated(default: u64) -> PaginationParameters {
        PaginationParameters {
            cursor_parameter: id("cursor"),
            page_size_parameter: id("limit"),
            page_size_minimum: BoundedU64::<1, 10_000>::new(5).expect("min"),
            page_size_maximum: BoundedU64::<1, 100_000>::new(50).expect("max"),
            page_size_default: Some(BoundedU64::<1, 100_000>::new(default).expect("default")),
        }
    }

    #[test]
    fn a_read_over_post_declares_a_closed_request_template() {
        assert_clean(check_profile(&profile_builder(vec![read_over_post()])));
        let mut unknown = read_over_post();
        unknown.request_envelope = Some(EnvelopeTemplate(r#"{"x": {{record}}}"#.to_string()));
        assert_has(
            &check_profile(&profile_builder(vec![unknown])),
            CheckCode::ProfileUnknownSlot,
        );
        let mut pagination_slot = read_over_post();
        pagination_slot.request_envelope =
            Some(EnvelopeTemplate(r#"{"n": {{?pageSize}}}"#.to_string()));
        assert_has(
            &check_profile(&profile_builder(vec![pagination_slot])),
            CheckCode::ProfileUnknownSlot,
        );
        let mut malformed = read_over_post();
        malformed.request_envelope = Some(EnvelopeTemplate(r#"{"n": {{???x}}}"#.to_string()));
        assert_has(
            &check_profile(&profile_builder(vec![malformed])),
            CheckCode::EnvelopeInvalidPlaceholder,
        );
    }

    #[test]
    fn read_only_is_refused_on_a_method_that_is_neither_get_nor_post() {
        let mut put = operation("records-put", HttpMethod::Put);
        put.read_only = true;
        assert_has(
            &check_profile(&profile_builder(vec![put])),
            CheckCode::ProfileReadOnlyMethod,
        );
    }

    #[test]
    fn a_request_only_slot_in_a_response_envelope_is_refused() {
        let mut op = operation("records-find", HttpMethod::Get);
        op.response_envelope =
            EnvelopeTemplate(r#"{"cases": {{records}}, "f": {{filters}}}"#.to_string());
        assert_has(
            &check_profile(&profile_builder(vec![op])),
            CheckCode::ProfileUnknownSlot,
        );
    }

    #[test]
    fn a_default_page_size_lies_within_the_declared_bounds() {
        let mut inside = operation("records-find", HttpMethod::Get);
        inside.pagination = Some(paginated(20));
        assert_clean(check_profile(&profile_builder(vec![inside])));
        for out in [4, 51] {
            let mut op = operation("records-find", HttpMethod::Get);
            op.pagination = Some(paginated(out));
            assert_has(
                &check_profile(&profile_builder(vec![op])),
                CheckCode::ProfilePageSizeDefaultOutOfBounds,
            );
        }
    }

    /// The record-type parameter names a declared path parameter: an unknown name refuses
    /// at the member, the bound record type substitutes into a declared
    /// parameter, and a correct operation stays clean.
    #[test]
    fn the_record_type_parameter_names_a_declared_path_parameter() {
        let mut unknown = operation("records-get", HttpMethod::Get);
        unknown.record_type_parameter = local("ghost");
        assert_has(
            &check_profile(&profile_builder(vec![unknown])),
            CheckCode::ProfileUnknownRecordTypeParameter,
        );
        let declared = operation("records-get", HttpMethod::Get);
        assert_clean(check_profile(&profile_builder(vec![declared])));
    }

    /// `recordIdParameter` is required exactly where the declared path
    /// parameters include a record identifier: the get, update, and patch
    /// operations declare the parameter their `recordId` header fills,
    /// while a search or create whose only declared parameter is the
    /// record type fills none. The check keys on the declared
    /// pathParameters member, never the raw template or the method.
    #[test]
    fn the_record_id_parameter_is_required_where_a_record_identifier_is_declared() {
        let two_parameters = |record_id_parameter: Option<LocalId>| {
            let mut point_operation = operation("records-get", HttpMethod::Get);
            point_operation.path = "/v2/cases/{type}/{record_id}".to_string();
            point_operation.path_parameters =
                UniqueList::new(vec![local("type"), local("record_id")]).expect("unique");
            point_operation.record_id_parameter = record_id_parameter;
            point_operation
        };
        assert_has(
            &check_profile(&profile_builder(vec![two_parameters(None)])),
            CheckCode::ProfileRecordIdParameterMissing,
        );
        assert_clean(check_profile(&profile_builder(vec![two_parameters(Some(
            local("record_id"),
        ))])));

        let mut search = operation("records-search", HttpMethod::Get);
        search.record_id_parameter = None;
        search.pagination = Some(PaginationParameters {
            cursor_parameter: id("cursor"),
            page_size_parameter: id("limit"),
            page_size_minimum: BoundedU64::<1, 10_000>::new(1).expect("min"),
            page_size_maximum: BoundedU64::<1, 100_000>::new(500).expect("max"),
            page_size_default: None,
        });
        assert_clean(check_profile(&profile_builder(vec![search])));

        let mut create = operation("records-create", HttpMethod::Post);
        create.record_id_parameter = None;
        create.request_envelope = Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string()));
        assert_clean(check_profile(&profile_builder(vec![create])));

        let mut type_only_update = operation("records-update", HttpMethod::Put);
        type_only_update.record_id_parameter = None;
        type_only_update.request_envelope =
            Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string()));
        assert_clean(check_profile(&profile_builder(vec![type_only_update])));
    }

    /// A `recordIdParameter` naming no declared path parameter refuses at
    /// the member.
    #[test]
    fn the_record_id_parameter_names_a_declared_path_parameter() {
        let mut ghost = operation("records-get", HttpMethod::Get);
        ghost.record_id_parameter = Some(local("ghost"));
        assert_has(
            &check_profile(&profile_builder(vec![ghost])),
            CheckCode::ProfileUnknownRecordIdParameter,
        );
    }

    // ----- pack checks -----

    #[test]
    fn pack_accepts_producer_endpoints_with_pinned_scripts() {
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        assert_clean(check_pack(&pack));
    }

    #[test]
    fn pack_refuses_a_non_producer_endpoint_component() {
        let mut endpoint = oauth_endpoint();
        endpoint.component = ComponentKind::Direct;
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_has(&findings, CheckCode::PackEndpointComponentInvalid);
    }

    #[test]
    fn pack_refuses_a_reserved_api_key_header_name() {
        let mut endpoint = oauth_endpoint();
        endpoint.authentication = EndpointAuthentication::StaticApiKey {
            header_name: "Authorization".to_string(),
        };
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_has(&findings, CheckCode::PackReservedHeaderName);
        let mut fine = oauth_endpoint();
        fine.authentication = EndpointAuthentication::StaticApiKey {
            header_name: "X-Api-Key".to_string(),
        };
        assert!(!codes(&check_pack(&pack_builder(vec![fine], vec![])))
            .contains(&CheckCode::PackReservedHeaderName.code()));
    }

    #[test]
    fn pack_refuses_a_graphql_endpoint_without_a_query_file() {
        let mut endpoint = oauth_endpoint();
        endpoint.component = ComponentKind::GraphQl;
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_has(&findings, CheckCode::PackGraphQlQueryRequired);
        let mut with_query = oauth_endpoint();
        with_query.component = ComponentKind::GraphQl;
        with_query.query_file = Some("queries/missing.graphql".to_string());
        let findings = check_pack(&pack_builder(vec![with_query], vec![]));
        assert_has(&findings, CheckCode::PackUnknownScript);
    }

    #[test]
    fn pack_refuses_a_graphql_endpoint_without_an_operation_name() {
        let mut endpoint = oauth_endpoint();
        endpoint.component = ComponentKind::GraphQl;
        endpoint.query_file = Some("queries/missing.graphql".to_string());
        endpoint.operation_name = None;
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_has(&findings, CheckCode::PackGraphQlOperationRequired);
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.code == CheckCode::PackGraphQlOperationRequired.code())
                .expect("the missing operation is reported")
                .path,
            "/endpoints/0/operationName"
        );
    }

    #[test]
    fn pack_refuses_an_unpinned_rhai_reference() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::SetBody(rhai("scripts/unpinned.rhai"))],
        };
        let pack = pack_builder(vec![], vec![route]);
        assert_has(&check_pack(&pack), CheckCode::PackUnknownScript);
        let pinned_route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::SetBody(rhai("scripts/map.rhai"))],
        };
        let pinned_pack = pack_builder(vec![], vec![pinned_route]);
        assert!(!codes(&check_pack(&pinned_pack)).contains(&CheckCode::PackUnknownScript.code()));
    }

    /// A script finding carries the owning body's full document position:
    /// /routes/{id} for pack routes, /routeTemplates/{index} for template
    /// bodies.
    #[test]
    fn script_findings_carry_the_owning_body_position() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::SetBody(rhai("scripts/unpinned.rhai"))],
        };
        let template = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("pager"),
            parameters: Vec::new(),
            steps: vec![Step::SetBody(rhai("scripts/unpinned.rhai"))],
        };
        let mut pack = pack_builder(vec![], vec![route]);
        pack.route_templates = UniqueIdList::new(vec![template]).expect("unique");
        let pointers: Vec<String> = check_pack(&pack)
            .iter()
            .filter(|f| f.code == CheckCode::PackUnknownScript.code())
            .map(|f| f.path.clone())
            .collect();
        assert!(
            pointers.contains(&"/routes/fetch-case/steps/0".to_string()),
            "route script pointer: {pointers:?}"
        );
        assert!(
            pointers.contains(&"/routeTemplates/0/steps/0".to_string()),
            "template script pointer: {pointers:?}"
        );
    }

    // ----- route checks -----

    #[test]
    fn routes_accept_a_well_formed_direct_call() {
        let caller = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::Enrich(EnrichStep {
                uri: direct("shared-lookup"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: None,
            })],
        };
        let shared = RouteDefinition {
            id: local("shared-lookup"),
            from: RouteFrom {
                uri: direct("shared-lookup"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![caller, shared]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    #[test]
    fn routes_accept_a_well_formed_conversion() {
        let route = one_direct_route(vec![convert_body("statuses")]);
        let mut pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        pack.code_maps = UniqueIdList::new(vec![code_map(
            "statuses",
            &[("active", serde_json::json!("ACTIVE"))],
        )])
        .expect("unique");
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        assert_clean(check_pack(&pack));
    }

    #[test]
    fn routes_refuse_a_conversion_naming_no_declared_code_map() {
        // No map declared at all.
        let pack = pack_builder(
            vec![],
            vec![one_direct_route(vec![convert_body("statuses")])],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteCodeMapUnknown,
        );
        // A `type` that is not the codeMap form, and the empty form.
        for spelling in ["string", "codeMap:"] {
            let pack = pack_builder(
                vec![],
                vec![one_direct_route(vec![Step::ConvertBodyTo(ConvertStep {
                    r#type: spelling.to_string(),
                    name: None,
                    to_name: None,
                    mandatory: None,
                })])],
            );
            let findings = check_routes(&pack, &project_builder(&pack));
            assert_has(&findings, CheckCode::RouteCodeMapUnknown);
        }
        // A named form over an undeclared map is refused the same way.
        let pack = pack_builder(
            vec![],
            vec![one_direct_route(vec![Step::ConvertHeaderTo(ConvertStep {
                r#type: "codeMap:statuses".to_string(),
                name: Some("state".to_string()),
                to_name: None,
                mandatory: None,
            })])],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteCodeMapUnknown,
        );
    }

    #[test]
    fn routes_refuse_the_conversion_shapes() {
        // The body form carries no name or toName.
        for (name, to_name) in [
            (Some("state".to_owned()), None),
            (None, Some("stateCode".to_owned())),
        ] {
            let pack = pack_builder(
                vec![],
                vec![one_direct_route(vec![Step::ConvertBodyTo(ConvertStep {
                    r#type: "codeMap:statuses".to_string(),
                    name,
                    to_name,
                    mandatory: None,
                })])],
            );
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteConvertShape,
            );
        }
        // The named forms require name; toName never stands alone.
        for (name, to_name) in [(None, None), (None, Some("stateCode".to_owned()))] {
            let pack = pack_builder(
                vec![],
                vec![one_direct_route(vec![Step::ConvertPropertyTo(
                    ConvertStep {
                        r#type: "codeMap:statuses".to_string(),
                        name,
                        to_name,
                        mandatory: None,
                    },
                )])],
            );
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteConvertShape,
            );
        }
    }

    #[test]
    fn named_conversions_refuse_reserved_sources_and_targets() {
        let check = |step: Step| {
            let route = one_direct_route(vec![step]);
            let mut pack = pack_builder(vec![oauth_endpoint()], vec![route]);
            pack.code_maps = UniqueIdList::new(vec![code_map(
                "statuses",
                &[("active", serde_json::json!("ACTIVE"))],
            )])
            .expect("unique");
            check_routes(&pack, &project_builder(&pack))
        };
        let convert_header = |name: &str, to_name: Option<&str>| {
            Step::ConvertHeaderTo(ConvertStep {
                r#type: "codeMap:statuses".to_owned(),
                name: Some(name.to_owned()),
                to_name: to_name.map(str::to_owned),
                mandatory: None,
            })
        };
        let convert_property = |name: &str, to_name: Option<&str>| {
            Step::ConvertPropertyTo(ConvertStep {
                r#type: "codeMap:statuses".to_owned(),
                name: Some(name.to_owned()),
                to_name: to_name.map(str::to_owned),
                mandatory: None,
            })
        };

        assert_has(
            &check(convert_header("recordId", None)),
            CheckCode::RouteReservedHeaderName,
        );
        assert_has(
            &check(convert_header("scratch", Some("CamelHttpResponseCode"))),
            CheckCode::RouteReservedHeaderName,
        );
        assert_has(
            &check(convert_header("recordId", Some("scratch"))),
            CheckCode::RouteReservedHeaderName,
        );

        assert_has(
            &check(convert_property("AdapterFilters", None)),
            CheckCode::RouteReservedPropertyName,
        );
        assert_has(
            &check(convert_property("scratch", Some("AdapterContinuation"))),
            CheckCode::RouteReservedPropertyName,
        );
        assert_has(
            &check(convert_property("AdapterFilters", Some("scratch"))),
            CheckCode::RouteReservedPropertyName,
        );
        assert_has(
            &check(convert_property("CamelSplitIndex", None)),
            CheckCode::RouteReservedPropertyName,
        );
        assert!(
            !codes(&check(convert_property(
                "scratch",
                Some("AdapterNextContinuation")
            )))
            .contains(&CheckCode::RouteReservedPropertyName.code()),
            "AdapterNextContinuation is the one writable reserved property"
        );
    }

    #[test]
    fn pack_refuses_a_code_map_entry_that_is_not_a_scalar() {
        let route = one_direct_route(vec![convert_body("statuses")]);
        let mut pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        pack.code_maps = UniqueIdList::new(vec![code_map(
            "statuses",
            &[
                ("active", serde_json::json!("ACTIVE")),
                ("nested", serde_json::json!({"inner": 1})),
                ("listed", serde_json::json!([1, 2])),
            ],
        )])
        .expect("unique");
        let findings = check_pack(&pack);
        assert_count(&findings, CheckCode::PackCodeMapEntryNotScalar, 2);
        assert_count(
            &check_pack_structure(&pack),
            CheckCode::PackCodeMapEntryNotScalar,
            2,
        );
    }

    #[test]
    fn workspace_defers_only_usage_when_mapping_references_are_unknown() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let mut pack = pack_builder(vec![oauth_endpoint()], vec![]);
        pack.code_maps = UniqueIdList::new(vec![code_map(
            "statuses",
            &[("active", serde_json::json!(["ACTIVE"]))],
        )])
        .expect("unique");
        let project = project_builder(&pack);
        let ws = workspace(&profile, &pack, &project);
        let checked = check_workspace(&ws);
        assert_has(&checked, CheckCode::PackCodeMapEntryNotScalar);
        assert_has(&checked, CheckCode::PackCodeMapUnreferenced);
        let deferred = check_workspace_structure(&ws);
        assert_has(&deferred, CheckCode::PackCodeMapEntryNotScalar);
        assert_count(&deferred, CheckCode::PackCodeMapUnreferenced, 0);
    }

    #[test]
    fn pack_refuses_a_code_map_no_conversion_references() {
        let mut pack = pack_builder(vec![oauth_endpoint()], vec![]);
        pack.code_maps = UniqueIdList::new(vec![code_map(
            "statuses",
            &[("active", serde_json::json!("ACTIVE"))],
        )])
        .expect("unique");
        assert_has(&check_pack(&pack), CheckCode::PackCodeMapUnreferenced);
        assert_clean(check_pack_structure(&pack));
        assert_clean(check_pack_with_mappings(&pack, &["statuses"]));
        assert_has(
            &check_pack_with_mappings(&pack, &["other"]),
            CheckCode::PackCodeMapUnreferenced,
        );

        // A conversion in a route template references the map too: a
        // Rhai `code_map` call is not statically countable and does not.
        let mut pack = pack_builder(vec![oauth_endpoint()], vec![]);
        pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("by-status"),
            parameters: Vec::new(),
            steps: vec![convert_body("statuses")],
        }])
        .expect("unique");
        pack.code_maps = UniqueIdList::new(vec![code_map(
            "statuses",
            &[("active", serde_json::json!("ACTIVE"))],
        )])
        .expect("unique");
        assert_clean(check_pack(&pack));
    }

    #[test]
    fn routes_refuse_a_direct_cycle() {
        let first = RouteDefinition {
            id: local("first"),
            from: RouteFrom {
                uri: direct("first"),
            },
            steps: vec![Step::Enrich(EnrichStep {
                uri: direct("second"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: None,
            })],
        };
        let second = RouteDefinition {
            id: local("second"),
            from: RouteFrom {
                uri: direct("second"),
            },
            steps: vec![Step::Enrich(EnrichStep {
                uri: direct("first"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: None,
            })],
        };
        let pack = pack_builder(vec![], vec![first, second]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteDirectCycle,
        );
    }

    #[test]
    fn routes_refuse_an_unknown_direct_target_and_endpoint() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::Enrich(EnrichStep {
                    uri: direct("nowhere"),
                    aggregation_strategy: None,
                    aggregate_on_exception: false,
                    parameters: None,
                }),
                to_get("undeclared-endpoint"),
            ],
        };
        let pack = pack_builder(vec![], vec![route]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteUnknownDirectTarget);
        assert_has(&findings, CheckCode::RouteUnknownEndpoint);
    }

    #[test]
    fn routes_refuse_a_from_outside_direct() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: send("case-api"),
            },
            steps: vec![],
        };
        let pack = pack_builder(vec![], vec![route]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteFromNotDirect,
        );
    }

    #[test]
    fn routes_refuse_split_and_loop_without_their_mandatory_bounds() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::Split(SplitStep {
                    expression: Expression::JsonPath("$.items".to_string()),
                    maximum_items: None,
                    aggregation_strategy: None,
                    stop_on_exception: false,
                    error_threshold: None,
                    maximum_failed_records: None,
                    steps: vec![],
                }),
                Step::Loop(LoopStep {
                    maximum_iterations: None,
                    constant: None,
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: None,
                    do_while: false,
                    copy: false,
                    steps: vec![],
                }),
            ],
        };
        let pack = pack_builder(vec![], vec![route]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteMaximumItemsRequired);
        assert_has(&findings, CheckCode::RouteMaximumIterationsRequired);
        let bounded = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::Split(SplitStep {
                    expression: Expression::JsonPath("$.items".to_string()),
                    maximum_items: Some(BoundedU64::<1, 100_000>::new(10).expect("bound")),
                    aggregation_strategy: None,
                    stop_on_exception: false,
                    error_threshold: None,
                    maximum_failed_records: None,
                    steps: vec![],
                }),
                Step::Loop(LoopStep {
                    constant: Some(serde_json::json!(3)),
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: None,
                    do_while: false,
                    maximum_iterations: Some(BoundedU64::<1, 100_000>::new(5).expect("bound")),
                    copy: false,
                    steps: vec![],
                }),
            ],
        };
        let bounded_pack = pack_builder(vec![], vec![bounded]);
        assert_clean(check_routes(&bounded_pack, &project_builder(&bounded_pack)));
    }

    /// A `direct:` send resolves by the target route's `from` URI, as
    /// Camel connects routes, not by the route id: a route whose id and
    /// from differ is reachable by its from name, and an unknown name is
    /// still refused.
    #[test]
    fn direct_sends_resolve_by_the_from_uri() {
        let target = || RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-cases"),
            },
            steps: vec![to_get("case-api")],
        };
        let caller = |target_name: &str| RouteDefinition {
            id: local("other"),
            from: RouteFrom {
                uri: direct("other"),
            },
            steps: vec![Step::To(ToStep {
                uri: direct(target_name),
                parameters: None,
            })],
        };
        let pack = pack_builder(vec![], vec![target(), caller("fetch-cases")]);
        assert!(!codes(&check_routes(&pack, &project_builder(&pack)))
            .contains(&CheckCode::RouteUnknownDirectTarget.code()));
        let pack = pack_builder(vec![], vec![target(), caller("fetch-case")]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteUnknownDirectTarget,
        );
    }

    /// The errorHandler carries exactly one handler: none or both refuse.
    #[test]
    fn routes_refuse_an_error_handler_without_exactly_one_handler() {
        let route = |handler: ErrorHandlerStep| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::ErrorHandler(handler)],
        };
        let empty = pack_builder(
            vec![basic_endpoint()],
            vec![route(ErrorHandlerStep {
                default_error_handler: None,
                no_error_handler: None,
            })],
        );
        assert_has(
            &check_routes(&empty, &project_builder(&empty)),
            CheckCode::RouteErrorHandlerShape,
        );
        let both = pack_builder(
            vec![basic_endpoint()],
            vec![route(ErrorHandlerStep {
                default_error_handler: Some(DefaultErrorHandler {
                    redelivery_policy: None,
                    retry_while: None,
                }),
                no_error_handler: Some(crate::route::NoErrorHandler {}),
            })],
        );
        assert_has(
            &check_routes(&both, &project_builder(&both)),
            CheckCode::RouteErrorHandlerShape,
        );
        let one = pack_builder(
            vec![basic_endpoint()],
            vec![route(ErrorHandlerStep {
                default_error_handler: Some(DefaultErrorHandler {
                    redelivery_policy: None,
                    retry_while: None,
                }),
                no_error_handler: None,
            })],
        );
        assert!(!codes(&check_routes(&one, &project_builder(&one)))
            .contains(&CheckCode::RouteErrorHandlerShape.code()));
    }

    /// A binding may not name a raw template: only a pack route or an
    /// instantiated route id carries a concrete send shape.
    #[test]
    fn project_refuses_a_binding_of_a_never_instantiated_template() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let template = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("pager"),
            parameters: Vec::new(),
            steps: vec![to_get("case-api")],
        };
        let mut pack = pack_builder(vec![basic_endpoint()], vec![]);
        pack.route_templates = UniqueIdList::new(vec![template]).expect("unique");
        let binding = |route: registry_platform_yaml::ExternalId| Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route,
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        };
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![binding(id("pager"))]).expect("unique");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::ProjectTemplateNotInstantiated,
        );
        // Instantiating the template gives the binding a concrete route.
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
            route_template: id("pager"),
            route_id: id("pager-1"),
            parameters: BTreeMap::new(),
        }])
        .expect("unique");
        project.bindings = UniqueIdList::new(vec![binding(id("pager-1"))]).expect("unique");
        assert!(
            !codes(&check_project(&workspace(&profile, &pack, &project)))
                .contains(&CheckCode::ProjectTemplateNotInstantiated.code())
        );
    }

    /// A template body's defect reports once at the authored
    /// /routeTemplates/N position, never again under each instantiation id
    /// whose body is the same steps.
    #[test]
    fn template_defects_report_once_at_the_authored_position() {
        let bad_send = Step::To(ToStep {
            uri: send("case-api"),
            parameters: Some(ToParameters {
                http_method: Some(HttpMethod::Get),
                path: Some("missing-leading-slash".to_string()),
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation: None,
                throw_exception_on_failure: false,
                ok_status_code_range: None,
                http_uri: None,
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        });
        let template = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("pager"),
            parameters: Vec::new(),
            steps: vec![bad_send],
        };
        let mut pack = pack_builder(vec![basic_endpoint()], vec![]);
        pack.route_templates = UniqueIdList::new(vec![template]).expect("unique");
        let mut project = project_builder(&pack);
        project.templated_routes = UniqueIdList::new(vec![
            TemplatedRoute {
                route_template: id("pager"),
                route_id: id("pager-1"),
                parameters: BTreeMap::new(),
            },
            TemplatedRoute {
                route_template: id("pager"),
                route_id: id("pager-2"),
                parameters: BTreeMap::new(),
            },
        ])
        .expect("unique");
        let findings = check_routes(&pack, &project);
        let path_faults: Vec<&Diagnostic> = findings
            .iter()
            .filter(|f| f.code == CheckCode::RouteInvalidPath.code())
            .collect();
        assert_eq!(path_faults.len(), 1, "one authored defect, reported once");
        assert_eq!(
            path_faults[0].path,
            "/routeTemplates/0/steps/0/parameters/path"
        );
        assert!(
            findings
                .iter()
                .all(|f| !f.path.starts_with("/routes/pager-")),
            "no finding repeats under an instantiation id"
        );
    }

    /// A send naming no operation is never idempotent by inheritance:
    /// caller redelivery over such a POST refuses.
    #[test]
    fn redelivery_refuses_a_post_that_names_no_operation() {
        let post = Step::To(ToStep {
            uri: send("case-api"),
            parameters: Some(ToParameters {
                http_method: Some(HttpMethod::Post),
                path: None,
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation: None,
                throw_exception_on_failure: true,
                ok_status_code_range: None,
                http_uri: None,
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        });
        let route = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                post,
            ],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
    }

    /// The expression walk covers a send's path parameters and query, an
    /// exception policy's retryWhile, and Rhai aggregation strategies.
    #[test]
    fn step_expressions_cover_the_send_and_policy_slots() {
        let steps = [
            Step::To(ToStep {
                uri: send("case-api"),
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Get),
                    path: Some("/v2/cases/{{caseId}}".to_string()),
                    path_parameters: BTreeMap::from([(
                        "caseId".to_string(),
                        rhai("scripts/id.rhai"),
                    )]),
                    query: BTreeMap::from([(id("cursor"), rhai("scripts/page.rhai"))]),
                    body: None,
                    operation: None,
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            }),
            Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: None,
                continued: None,
                retry_while: Some(rhai("scripts/again.rhai")),
                redelivery_policy: Some(RedeliveryOptions::default()),
                steps: vec![],
            }),
            Step::Split(SplitStep {
                expression: rhai("scripts/pieces.rhai"),
                maximum_items: None,
                aggregation_strategy: Some(crate::model::AggregationStrategy::Rhai {
                    expression: rhai_expr("scripts/group.rhai"),
                }),
                stop_on_exception: false,
                error_threshold: None,
                maximum_failed_records: None,
                steps: vec![],
            }),
            Step::Enrich(EnrichStep {
                uri: send("case-api"),
                aggregation_strategy: Some(crate::model::AggregationStrategy::Rhai {
                    expression: rhai_expr("scripts/merge.rhai"),
                }),
                aggregate_on_exception: false,
                parameters: None,
            }),
            Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeConflict,
                message: None,
                data: Some(rhai("scripts/problem-data.rhai")),
            }),
        ];
        let files: Vec<String> = steps
            .iter()
            .flat_map(|step| {
                crate::checks::step_expressions(step)
                    .into_iter()
                    .filter_map(|expression| match expression {
                        Expression::Rhai(rhai) => Some(rhai.file),
                        _ => None,
                    })
            })
            .collect();
        for file in [
            "scripts/id.rhai",
            "scripts/page.rhai",
            "scripts/again.rhai",
            "scripts/pieces.rhai",
            "scripts/group.rhai",
            "scripts/merge.rhai",
            "scripts/problem-data.rhai",
        ] {
            assert!(files.contains(&file.to_string()), "missing {file}");
        }
    }

    /// A Rhai aggregation strategy names a digest-pinned script like any
    /// other reference.
    #[test]
    fn aggregation_rhai_scripts_resolve_to_the_inventory() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::Split(SplitStep {
                expression: rhai("scripts/pieces.rhai"),
                maximum_items: None,
                aggregation_strategy: Some(crate::model::AggregationStrategy::Rhai {
                    expression: rhai_expr("scripts/unpinned.rhai"),
                }),
                stop_on_exception: false,
                error_threshold: None,
                maximum_failed_records: None,
                steps: vec![to_get("case-api")],
            })],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        assert_has(&check_pack(&pack), CheckCode::PackUnknownScript);
    }

    /// An enrichment classifies like a send once it carries the send
    /// parameters: a GET stays out of the non-safe set, a POST needs the
    /// idempotent claim, a POST naming an undeclared operation refuses,
    /// and its query scripts join the inventory.
    #[test]
    fn enrichment_writes_classify_like_sends() {
        let enrich = |http_method: HttpMethod, operation: Option<&str>| {
            Step::Enrich(EnrichStep {
                uri: send("case-api"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: Some(ToParameters {
                    http_method: Some(http_method),
                    path: Some("/".to_string()),
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: operation.map(id),
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })
        };
        let route = |step: Step| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                step,
            ],
        };
        // A GET enrichment is not a write; redelivery over it stays clean.
        let read = route(enrich(HttpMethod::Get, Some("cases-find")));
        let pack = pack_builder(vec![oauth_endpoint()], vec![read]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        // A POST enrichment needs the idempotentUpstream claim; the
        // endpoint's declared claim covers only the named operation.
        let write = route(enrich(HttpMethod::Post, None));
        let pack = pack_builder(vec![oauth_endpoint()], vec![write]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
        // A POST enrichment naming an operation the endpoint does not
        // declare refuses like any send.
        let ghost = route(enrich(HttpMethod::Post, Some("ghost")));
        let pack = pack_builder(vec![oauth_endpoint()], vec![ghost]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteUnknownOperation,
        );
        // Query scripts of an enrichment join the script inventory.
        let unscripted = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::Enrich(EnrichStep {
                uri: send("case-api"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Get),
                    path: None,
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::from([(
                        id("filter"),
                        crate::model::Expression::Rhai(crate::model::RhaiExpression {
                            file: "scripts/unpinned.rhai".to_string(),
                            entrypoint: "main".to_string(),
                        }),
                    )]),
                    body: None,
                    operation: None,
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![unscripted]);
        assert_has(&check_pack(&pack), CheckCode::PackUnknownScript);
    }

    /// A template send's path references declared parameters like any
    /// other slot: an undeclared `{{placeholder}}` in the path refuses.
    #[test]
    fn template_paths_reference_declared_parameters() {
        let template = |path: Option<String>| RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("pager"),
            parameters: vec![TemplateParameter {
                name: local("cursor"),
                r#type: TemplateParameterType::String,
                required: true,
                default_value: None,
                description: None,
            }],
            steps: vec![Step::To(ToStep {
                uri: send("case-api"),
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Get),
                    path,
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: None,
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })],
        };
        let mut pack = pack_builder(vec![], vec![]);
        pack.route_templates =
            UniqueIdList::new(vec![template(Some("/v2/cases/{{cursor}}".to_string()))])
                .expect("unique");
        assert!(
            !codes(&check_pack(&pack)).contains(&CheckCode::PackUnknownTemplateParameter.code())
        );
        let mut undeclared = pack_builder(vec![], vec![]);
        undeclared.route_templates =
            UniqueIdList::new(vec![template(Some("/v2/cases/{{page}}".to_string()))])
                .expect("unique");
        assert_has(
            &check_pack(&undeclared),
            CheckCode::PackUnknownTemplateParameter,
        );
    }

    /// Composite nesting does not consume the direct depth bound: a
    /// redelivery over a send nested many composites and one direct hop
    /// deep still reaches its send, while a direct target that resolves
    /// to nothing stays dead config.
    #[test]
    fn redelivery_reaches_a_send_past_deep_composite_nesting() {
        let route = |target: Step| {
            let mut steps = vec![target];
            for _ in 0..17 {
                steps = vec![Step::Filter(FilterStep {
                    constant: None,
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: None,
                    status_property_name: None,
                    steps,
                })];
            }
            let mut route_steps = vec![Step::ErrorHandler(ErrorHandlerStep {
                default_error_handler: Some(DefaultErrorHandler {
                    redelivery_policy: Some(RedeliveryOptions {
                        maximum_redeliveries: BoundedU32::<0, 100>::new(2).expect("redeliveries"),
                        ..Default::default()
                    }),
                    retry_while: None,
                }),
                no_error_handler: None,
            })];
            route_steps.extend(steps);
            RouteDefinition {
                id: local("create-case"),
                from: RouteFrom {
                    uri: direct("create-case"),
                },
                steps: route_steps,
            }
        };
        let writer = RouteDefinition {
            id: local("writer"),
            from: RouteFrom {
                uri: direct("writer"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(
            vec![basic_endpoint()],
            vec![
                writer.clone(),
                route(Step::To(ToStep {
                    uri: direct("writer"),
                    parameters: None,
                })),
            ],
        );
        assert!(!codes(&check_routes(&pack, &project_builder(&pack)))
            .contains(&CheckCode::RouteRedeliveryWithoutUpstreamSend.code()));
        // A direct hop to nothing is still dead config.
        let pack = pack_builder(
            vec![basic_endpoint()],
            vec![
                writer,
                route(Step::To(ToStep {
                    uri: direct("nowhere"),
                    parameters: None,
                })),
            ],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryWithoutUpstreamSend,
        );
    }

    /// A send naming an operation the endpoint does not declare is a
    /// reference defect refused on its own, redelivery or not (staff
    /// review P1-3).
    #[test]
    fn routes_refuse_a_send_naming_an_undeclared_operation() {
        let pack = |operation: Option<&str>| {
            let post = Step::To(ToStep {
                uri: send("case-api"),
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Post),
                    path: None,
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: operation.map(id),
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            });
            let route = RouteDefinition {
                id: local("create-case"),
                from: RouteFrom {
                    uri: direct("create-case"),
                },
                steps: vec![post],
            };
            pack_builder(vec![oauth_endpoint()], vec![route])
        };
        assert_has(
            &check_routes(&pack(Some("ghost")), &project_builder(&pack(Some("ghost")))),
            CheckCode::RouteUnknownOperation,
        );
        // The declared operation passes.
        assert!(!codes(&check_routes(
            &pack(Some("cases-create")),
            &project_builder(&pack(Some("cases-create")))
        ))
        .contains(&CheckCode::RouteUnknownOperation.code()));
    }

    /// Write safety looks through `direct:`: two wrapped POSTs reached
    /// through a direct target refuse the one-non-safe-send rule (staff
    /// review P1-2).
    #[test]
    fn write_refuses_two_posts_through_direct() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string())),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        let writer = RouteDefinition {
            id: local("writer"),
            from: RouteFrom {
                uri: direct("writer"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: rhai("scripts/key.rhai"),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![
                    to_post("case-api", "cases-create"),
                    to_post("case-api", "cases-create"),
                ],
            })],
        };
        let caller = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::To(ToStep {
                uri: direct("writer"),
                parameters: None,
            })],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![writer, caller]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::RouteMultipleNonSafeSends,
        );
    }

    /// Caller-level redelivery over a POST inside a `direct:` target
    /// needs the target send's `idempotentUpstream` claim.
    #[test]
    fn write_refuses_caller_redelivery_over_a_post_inside_direct() {
        let writer = RouteDefinition {
            id: local("writer"),
            from: RouteFrom {
                uri: direct("writer"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: rhai("scripts/key.rhai"),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![to_post("case-api", "cases-create")],
            })],
        };
        let caller = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                Step::To(ToStep {
                    uri: direct("writer"),
                    parameters: None,
                }),
            ],
        };
        let mut unclaimed = oauth_endpoint();
        unclaimed.operations = vec![EndpointOperation {
            async_completion: None,
            id: local("cases-create"),
            idempotent_upstream: false,
            safe_upstream: false,
            graphql: None,
        }];
        let pack = pack_builder(vec![unclaimed], vec![writer.clone(), caller.clone()]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
        // With the claim, the same shape is admitted.
        let claimed = pack_builder(vec![oauth_endpoint()], vec![writer, caller]);
        assert!(!codes(&check_routes(&claimed, &project_builder(&claimed)))
            .contains(&CheckCode::RouteRedeliveryOverNonSafeSend.code()));
    }

    /// A write `split` of POSTs runs the send per item, so it refuses the
    /// one-non-safe-send rule even wrapped and with `stopOnException`; a split of reads stays admitted.
    #[test]
    fn write_refuses_a_split_of_posts() {
        let route = |inner: Vec<Step>| RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: rhai("scripts/key.rhai"),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![Step::Split(SplitStep {
                    expression: rhai("scripts/pieces.rhai"),
                    maximum_items: Some(BoundedU64::<1, 100_000>::new(100).expect("items")),
                    aggregation_strategy: None,
                    stop_on_exception: true,
                    error_threshold: None,
                    maximum_failed_records: None,
                    steps: inner,
                })],
            })],
        };
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string())),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        let pack = pack_builder(
            vec![oauth_endpoint()],
            vec![route(vec![to_post("case-api", "cases-create")])],
        );
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10_000).expect("budget"),
        }])
        .expect("unique");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::RouteMultipleNonSafeSends,
        );
    }

    /// Findings come out in one order for the same input however the
    /// internal maps happen to hash: two runs over a pack whose routes
    /// each carry a finding agree element for element.
    #[test]
    fn findings_come_out_in_a_deterministic_order() {
        let routes: Vec<RouteDefinition> = (0..24)
            .map(|index| RouteDefinition {
                id: local(&format!("route-{index:02}")),
                from: RouteFrom {
                    uri: direct(&format!("route-{index:02}")),
                },
                steps: vec![to_get("not-an-endpoint")],
            })
            .collect();
        let pack = pack_builder(vec![], routes);
        let project = project_builder(&pack);
        let first = check_routes(&pack, &project);
        let second = check_routes(&pack, &project);
        assert_eq!(codes(&first).len(), 24);
        assert_eq!(codes(&first), codes(&second));
        // The pointers name the routes in id order, not hash order.
        let pointers: Vec<&str> = first.iter().map(|f| f.path.as_str()).collect();
        let mut sorted = pointers.clone();
        sorted.sort_unstable();
        assert_eq!(pointers, sorted);
    }

    /// The loop carries the flat single-language-key count or predicate
    /// form: zero keys or several are refused like a `filter` (staff
    /// review P0-3).
    #[test]
    fn loop_requires_exactly_one_language_key() {
        let loop_step =
            |constant: Option<serde_json::Value>, rhai: Option<Expression>| RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::Loop(LoopStep {
                    constant,
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: rhai.and_then(|expression| match expression {
                        Expression::Rhai(inner) => Some(inner),
                        _ => None,
                    }),
                    do_while: true,
                    maximum_iterations: Some(BoundedU64::<1, 100_000>::new(20).expect("bound")),
                    copy: false,
                    steps: vec![],
                })],
            };
        let pack = pack_builder(vec![], vec![loop_step(None, None)]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RoutePredicateLanguageRequired,
        );
        let pack = pack_builder(
            vec![],
            vec![loop_step(
                Some(serde_json::json!(3)),
                Some(rhai("scripts/next.rhai")),
            )],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RoutePredicateAmbiguous,
        );
        let pack = pack_builder(
            vec![],
            vec![loop_step(None, Some(rhai("scripts/next.rhai")))],
        );
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// A counted loop whose constant count exceeds its own
    /// `maximumIterations` bound is refused at check; at the bound it
    /// passes, and a `doWhile` predicate form is never a count (staff
    /// review P0-3).
    #[test]
    fn loop_refuses_a_constant_count_above_its_bound() {
        let loop_step = |constant: serde_json::Value, do_while: bool| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::Loop(LoopStep {
                constant: Some(constant),
                header: None,
                exchange_property: None,
                jsonpath: None,
                rhai: None,
                do_while,
                maximum_iterations: Some(BoundedU64::<1, 100_000>::new(3).expect("bound")),
                copy: false,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![loop_step(serde_json::json!(5), false)]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteLoopCountAboveBound,
        );
        let pack = pack_builder(vec![], vec![loop_step(serde_json::json!(3), false)]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        // A `doWhile` constant is a predicate, not a count: no refusal.
        let pack = pack_builder(vec![], vec![loop_step(serde_json::json!(5), true)]);
        assert!(!codes(&check_routes(&pack, &project_builder(&pack)))
            .contains(&CheckCode::RouteLoopCountAboveBound.code()));
    }

    /// A non-safe send inside a split without `stopOnException` is
    /// refused; the same send with it set passes.
    #[test]
    fn routes_refuse_a_non_safe_send_in_a_split_without_stop_on_exception() {
        let split_steps = |stop: bool| -> Vec<Step> {
            vec![Step::Split(SplitStep {
                expression: Expression::JsonPath("$.items".to_string()),
                maximum_items: Some(BoundedU64::<1, 100_000>::new(10).expect("bound")),
                aggregation_strategy: None,
                stop_on_exception: stop,
                error_threshold: None,
                maximum_failed_records: None,
                steps: vec![to_post("case-api", "cases-create")],
            })]
        };
        let without = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: split_steps(false),
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![without]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteNonSafeSendInSplit,
        );
        let with = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: split_steps(true),
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![with]);
        assert!(!codes(&check_routes(&pack, &project_builder(&pack)))
            .contains(&CheckCode::RouteNonSafeSendInSplit.code()));
    }

    /// All five uncatchable classes are refused in a clause; a catchable
    /// class passes.
    #[test]
    fn routes_refuse_clauses_naming_any_uncatchable_class() {
        for class in crate::model::ErrorClass::ALL
            .iter()
            .copied()
            .filter(|class| class.is_uncatchable())
        {
            let on_exception = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::OnException(OnExceptionStep {
                    exception: UniqueList::new(vec![class]).expect("unique"),
                    on_when: None,
                    handled: Some(true),
                    continued: None,
                    retry_while: None,
                    redelivery_policy: None,
                    steps: vec![],
                })],
            };
            let pack = pack_builder(vec![], vec![on_exception]);
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteUncatchableClause,
            );
            let do_try = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::DoTry(DoTryStep {
                    steps: vec![],
                    do_catch: vec![DoCatch {
                        exception: UniqueList::new(vec![class]).expect("unique"),
                        on_when: None,
                        steps: vec![],
                    }],
                    do_finally: Some(DoFinally { steps: vec![] }),
                })],
            };
            let pack = pack_builder(vec![], vec![do_try]);
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteUncatchableClause,
            );
        }
        let catchable = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamHttp])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: None,
                redelivery_policy: None,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![catchable]);
        assert!(!codes(&check_routes(&pack, &project_builder(&pack)))
            .contains(&CheckCode::RouteUncatchableClause.code()));
    }

    /// `credential.rejected` joins the other four uncatchable classes in
    /// the clause refusal (coordinator ruling); this pins the kind by
    /// name alongside `budget.exhausted`, `disclosure.violation`,
    /// `egress.refused`, and `script.budget-exceeded` above.
    #[test]
    fn credential_rejected_is_refused_in_a_clause() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::CredentialRejected])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: None,
                redelivery_policy: None,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![route]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteUncatchableClause,
        );
    }

    /// A predicate carries exactly one language key; zero keys and two
    /// keys are refused under adapter codes naming the clause (the
    /// reader-level unknown-key refusal is `config.unknown-key` per
    /// CFG-SCHEMA-8, so it is pinned in `route.rs` instead).
    #[test]
    fn routes_refuse_predicates_without_exactly_one_language_key() {
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::Choice(ChoiceStep {
                    when: vec![
                        When {
                            constant: None,
                            header: None,
                            exchange_property: None,
                            jsonpath: None,
                            rhai: None,
                            steps: vec![],
                        },
                        When {
                            constant: Some(serde_json::Value::Bool(true)),
                            header: Some("recordId".to_string()),
                            exchange_property: None,
                            jsonpath: None,
                            rhai: None,
                            steps: vec![],
                        },
                    ],
                    otherwise: None,
                }),
                Step::Filter(FilterStep {
                    constant: None,
                    header: None,
                    exchange_property: None,
                    jsonpath: None,
                    rhai: None,
                    status_property_name: None,
                    steps: vec![],
                }),
            ],
        };
        let pack = pack_builder(vec![], vec![route]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RoutePredicateLanguageRequired);
        assert_has(&findings, CheckCode::RoutePredicateAmbiguous);
    }

    /// A `retryWhile` predicate without redeliveries behind it could
    /// never fire (it only stops redelivery early; `maximumRedeliveries`
    /// stays the hard cap), so it is refused on both the error handler
    /// and an `onException` clause; with redeliveries it passes.
    #[test]
    fn routes_refuse_a_retry_while_without_redeliveries() {
        let clause = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: Some(rhai("scripts/map.rhai")),
                redelivery_policy: Some(RedeliveryOptions::default()),
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![clause]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRetryWhileWithoutRedeliveries,
        );
        let handler = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::ErrorHandler(ErrorHandlerStep {
                default_error_handler: Some(DefaultErrorHandler {
                    redelivery_policy: Some(RedeliveryOptions::default()),
                    retry_while: Some(rhai("scripts/map.rhai")),
                }),
                no_error_handler: None,
            })],
        };
        let pack = pack_builder(vec![], vec![handler]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRetryWhileWithoutRedeliveries,
        );
        // With redeliveries behind it and an upstream send to act on, the
        // predicate is admitted.
        let admitted = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::OnException(OnExceptionStep {
                    exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                        .expect("unique"),
                    on_when: None,
                    handled: Some(true),
                    continued: None,
                    retry_while: Some(rhai("scripts/map.rhai")),
                    redelivery_policy: Some(RedeliveryOptions {
                        maximum_redeliveries: BoundedU32::<0, 100>::new(2).expect("redeliveries"),
                        ..Default::default()
                    }),
                    steps: vec![],
                }),
                to_get("case-api"),
            ],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![admitted]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    #[test]
    fn clause_retry_while_inherits_only_for_an_outputless_clause() {
        let policy = || RedeliveryOptions {
            maximum_redeliveries: BoundedU32::<0, 100>::new(2).expect("redeliveries"),
            ..Default::default()
        };
        let route =
            |clause_steps: Vec<Step>, clause_policy: Option<RedeliveryOptions>| RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![
                    Step::ErrorHandler(ErrorHandlerStep {
                        default_error_handler: Some(DefaultErrorHandler {
                            redelivery_policy: Some(policy()),
                            retry_while: None,
                        }),
                        no_error_handler: None,
                    }),
                    Step::OnException(OnExceptionStep {
                        exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                            .expect("unique"),
                        on_when: None,
                        handled: Some(true),
                        continued: None,
                        retry_while: Some(rhai("scripts/map.rhai")),
                        redelivery_policy: clause_policy,
                        steps: clause_steps,
                    }),
                    to_get("case-api"),
                ],
            };
        let output = vec![Step::SetBody(Expression::ExchangeProperty(
            "fallbackResult".to_string(),
        ))];

        let pack = pack_builder(vec![basic_endpoint()], vec![route(output.clone(), None)]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRetryWhileWithoutRedeliveries,
        );

        let pack = pack_builder(vec![basic_endpoint()], vec![route(vec![], None)]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));

        let pack = pack_builder(vec![basic_endpoint()], vec![route(output, Some(policy()))]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// `stopOnException` and Camel's failure accounting are exclusive: a
    /// split that stops on the first failure carries no threshold.
    #[test]
    fn split_refuses_stop_on_exception_with_a_failure_threshold() {
        let split = |stop_on_exception: bool,
                     error_threshold: Option<f64>,
                     maximum_failed_records: Option<u64>| {
            RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![Step::Split(SplitStep {
                    expression: rhai("scripts/pieces.rhai"),
                    maximum_items: Some(BoundedU64::<1, 100_000>::new(10).expect("items")),
                    aggregation_strategy: None,
                    stop_on_exception,
                    error_threshold,
                    maximum_failed_records: maximum_failed_records
                        .map(|records| BoundedU64::<1, 100_000>::new(records).expect("records")),
                    steps: vec![],
                })],
            }
        };
        let both = split(true, Some(0.5), None);
        let pack = pack_builder(vec![], vec![both]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteStopOnExceptionExclusive,
        );
        let records = split(true, None, Some(5));
        let pack = pack_builder(vec![], vec![records]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteStopOnExceptionExclusive,
        );
        let accounted = split(false, Some(0.5), None);
        let pack = pack_builder(vec![], vec![accounted]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// An exception clause naming no class can never match, and `handled`
    /// with `continued` contradicts itself: the clause both consumes the
    /// error and resumes past it.
    #[test]
    fn routes_refuse_an_exception_clause_without_classes_or_with_both_outcomes() {
        let classless = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![]).expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: None,
                redelivery_policy: None,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![classless]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteEmptyExceptionList,
        );
        let contradictory = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: Some(true),
                retry_while: None,
                redelivery_policy: None,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![contradictory]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteHandledAndContinued,
        );
        let unanchored = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::DoTry(crate::route::DoTryStep {
                steps: vec![],
                do_catch: vec![crate::route::DoCatch {
                    exception: UniqueList::new(vec![]).expect("unique"),
                    on_when: None,
                    steps: vec![],
                }],
                do_finally: None,
            })],
        };
        let pack = pack_builder(vec![], vec![unanchored]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteEmptyExceptionList,
        );
        // One class and one outcome stays clean.
        let admitted = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: None,
                redelivery_policy: None,
                steps: vec![],
            })],
        };
        let pack = pack_builder(vec![], vec![admitted]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// Camel 4.23 refuses a doTry with neither doCatch nor doFinally when
    /// the route starts (`TryReifier.createProcessor`, lines 45 to 49;
    /// `DoTryEdgeCasesTest.testDoTryWithoutCatchOrFinally`). Presence of an
    /// empty doFinally is still a configured finally clause.
    #[test]
    fn routes_refuse_a_do_try_without_a_catch_or_finally_clause() {
        let route = |do_finally| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::DoTry(DoTryStep {
                steps: vec![Step::SetBody(Expression::Constant(serde_json::Value::Null))],
                do_catch: vec![],
                do_finally,
            })],
        };
        let pack = pack_builder(vec![], vec![route(None)]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteDoTryClauseRequired);
        let finding = findings
            .iter()
            .find(|finding| finding.code == CheckCode::RouteDoTryClauseRequired.code())
            .expect("doTry finding");
        assert_eq!(finding.path, "/routes/fetch-case/steps/0");
        assert_eq!(
            finding.message,
            "doTry declares neither doCatch nor doFinally"
        );

        let pack = pack_builder(vec![], vec![route(Some(DoFinally { steps: vec![] }))]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    #[test]
    fn routes_refuse_redelivery_over_a_non_safe_send_without_the_claim() {
        let route = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                to_post("case-api", "cases-create"),
            ],
        };
        let mut unclaimed = oauth_endpoint();
        unclaimed.operations = vec![EndpointOperation {
            async_completion: None,
            id: local("cases-create"),
            idempotent_upstream: false,
            safe_upstream: false,
            graphql: None,
        }];
        let pack = pack_builder(vec![unclaimed], vec![route.clone()]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
        // With the claim on the named operation, redelivery is admitted.
        let claimed_pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        assert!(!codes(&check_routes(
            &claimed_pack,
            &project_builder(&claimed_pack)
        ))
        .contains(&CheckCode::RouteRedeliveryOverNonSafeSend.code()));
    }

    // ----- worst-case walk: one regression per composite step -----

    /// One composite step per
    /// test: every addition and multiplication in the walk must show up
    /// in the binding's budget judgment.
    fn budgeted(steps: Vec<Step>, budget: u64) -> Vec<Diagnostic> {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(budget).expect("budget"),
        }])
        .expect("unique");
        check_project(&workspace(&profile, &pack, &project))
    }

    fn nested_filters(depth: usize, inner: Vec<Step>) -> Vec<Step> {
        let mut steps = inner;
        for _ in 0..depth {
            steps = vec![Step::Filter(FilterStep {
                constant: None,
                header: None,
                exchange_property: None,
                jsonpath: None,
                rhai: None,
                status_property_name: None,
                steps,
            })];
        }
        steps
    }

    fn split_of(maximum: u64, steps: Vec<Step>) -> Step {
        Step::Split(SplitStep {
            expression: rhai("scripts/pieces.rhai"),
            maximum_items: Some(BoundedU64::<1, 100_000>::new(maximum).expect("items")),
            aggregation_strategy: None,
            stop_on_exception: false,
            error_threshold: None,
            maximum_failed_records: None,
            steps,
        })
    }

    fn breaker_of(steps: Vec<Step>, fallback: Option<Vec<Step>>) -> Step {
        Step::CircuitBreaker(CircuitBreakerStep {
            failure_rate_threshold: Percentage::new(50).expect("a percentage"),
            sliding_window_calls: PositiveU32::new(100).expect("a count"),
            minimum_number_of_calls: PositiveU32::new(100).expect("a count"),
            open_state_wait_seconds: PositiveU32::new(60).expect("a count"),
            maximum_half_open_calls: PositiveU32::new(10).expect("a count"),
            automatic_transition_from_open_to_half_open_enabled: false,
            slow_call_rate_threshold: Percentage::new(100).expect("a percentage"),
            slow_call_duration_threshold_seconds: PositiveU32::new(60).expect("a count"),
            record_exception: None,
            ignore_exception: None,
            steps,
            on_fallback: fallback.map(|steps| OnFallback { steps }),
        })
    }

    #[test]
    fn breaker_filters_refuse_empty_and_boundary_class_lists() {
        let check = |record: Option<Vec<ErrorClass>>, ignore: Option<Vec<ErrorClass>>| {
            let mut step = breaker_of(Vec::new(), None);
            let Step::CircuitBreaker(breaker) = &mut step else {
                unreachable!("breaker helper returns a breaker")
            };
            breaker.record_exception =
                record.map(|classes| UniqueList::new(classes).expect("unique classes"));
            breaker.ignore_exception =
                ignore.map(|classes| UniqueList::new(classes).expect("unique classes"));
            let route = one_direct_route(vec![step]);
            let pack = pack_builder(vec![], vec![route]);
            check_routes(&pack, &project_builder(&pack))
        };

        assert_has(
            &check(Some(Vec::new()), None),
            CheckCode::RouteEmptyExceptionList,
        );
        assert_has(
            &check(None, Some(Vec::new())),
            CheckCode::RouteEmptyExceptionList,
        );
        assert_has(
            &check(Some(vec![ErrorClass::BudgetExhausted]), None),
            CheckCode::RouteCircuitBreakerExceptionClass,
        );
        assert_has(
            &check(None, Some(vec![ErrorClass::FacadeForbidden])),
            CheckCode::RouteCircuitBreakerExceptionClass,
        );

        let overlap = check(
            Some(vec![ErrorClass::Upstream]),
            Some(vec![ErrorClass::UpstreamHttp]),
        );
        assert!(
            !codes(&overlap).contains(&CheckCode::RouteCircuitBreakerExceptionClass.code()),
            "overlap is valid because ignoreException has defined precedence"
        );
    }

    /// A breaker adds its body and its fallback to the running total:
    /// `[GET, GET, circuitBreaker{GET} onFallback{GET}]` sends 4, so a
    /// budget of 3 is refused.
    #[test]
    fn breaker_adds_its_fallback_to_the_running_total() {
        let steps = vec![
            to_get("case-api"),
            to_get("case-api"),
            breaker_of(vec![to_get("case-api")], Some(vec![to_get("case-api")])),
        ];
        assert_has(
            &budgeted(steps.clone(), 3),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 4));
    }

    /// doTry adds its body, the widest catch, and doFinally: `[GET,
    /// doTry{GET} doCatch{GET, GET}]` sends 4, so a budget of 2 is
    /// refused.
    #[test]
    fn do_try_adds_its_widest_catch_and_finally_to_the_running_total() {
        let steps = vec![
            to_get("case-api"),
            Step::DoTry(DoTryStep {
                steps: vec![to_get("case-api")],
                do_catch: vec![DoCatch {
                    exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamHttp])
                        .expect("unique"),
                    on_when: None,
                    steps: vec![to_get("case-api"), to_get("case-api")],
                }],
                do_finally: None,
            }),
        ];
        assert_has(
            &budgeted(steps.clone(), 2),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 4));
    }

    /// A finally clause adds to the total on top of the widest catch.
    #[test]
    fn do_finally_adds_to_the_running_total() {
        let steps = vec![Step::DoTry(DoTryStep {
            steps: vec![to_get("case-api")],
            do_catch: vec![DoCatch {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamHttp])
                    .expect("unique"),
                on_when: None,
                steps: vec![to_get("case-api")],
            }],
            do_finally: Some(DoFinally {
                steps: vec![to_get("case-api")],
            }),
        })];
        assert_has(
            &budgeted(steps.clone(), 2),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 3));
    }

    /// Choice takes the widest branch, not the sum.
    #[test]
    fn choice_takes_the_widest_branch() {
        let steps = vec![Step::Choice(ChoiceStep {
            when: vec![When {
                rhai: None,
                constant: None,
                header: None,
                exchange_property: None,
                jsonpath: None,
                steps: vec![to_get("case-api"), to_get("case-api")],
            }],
            otherwise: Some(crate::route::Otherwise {
                steps: vec![to_get("case-api")],
            }),
        })];
        assert_has(
            &budgeted(steps.clone(), 1),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 2));
    }

    /// Split multiplies by its mandatory bound.
    #[test]
    fn split_multiplies_by_maximum_items() {
        let steps = vec![split_of(1000, vec![to_get("case-api")])];
        assert_has(
            &budgeted(steps.clone(), 999),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 1000));
    }

    /// Loop multiplies by its mandatory bound.
    #[test]
    fn loop_multiplies_by_maximum_iterations() {
        let steps = vec![Step::Loop(LoopStep {
            maximum_iterations: Some(BoundedU64::<1, 100_000>::new(50).expect("bound")),
            constant: None,
            header: None,
            exchange_property: None,
            jsonpath: None,
            rhai: None,
            do_while: false,
            copy: false,
            steps: vec![to_get("case-api")],
        })];
        assert_has(
            &budgeted(steps.clone(), 49),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 50));
    }

    /// An onException clause inside a split can run once per item, so its
    /// candidate is multiplied by the split's bound.
    #[test]
    fn on_exception_inside_split_multiplies_by_maximum_items() {
        let clause = Step::OnException(OnExceptionStep {
            exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamHttp])
                .expect("unique"),
            on_when: None,
            handled: None,
            continued: Some(true),
            retry_while: None,
            redelivery_policy: None,
            steps: vec![to_get("case-api")],
        });
        let steps = vec![split_of(1000, vec![clause])];
        assert_has(
            &budgeted(steps.clone(), 1),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 1000));
    }

    /// A `filter` wrapper is transparent: its inner sends count, at any
    /// depth.
    #[test]
    fn filter_is_transparent_to_the_walk() {
        let steps = nested_filters(3, vec![to_get("case-api"), to_get("case-api")]);
        assert_has(
            &budgeted(steps.clone(), 1),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 2));
    }

    /// A `throttle` does not change its body's worst case: the inner
    /// sends count once.
    #[test]
    fn throttle_counts_its_body() {
        let steps = vec![Step::Throttle(ThrottleStep {
            limit: Expression::Constant(serde_json::json!(10)),
            mode: None,
            time_period_milliseconds: PositiveU32::new(1_000).expect("a period"),
            reject_execution: false,
            steps: vec![to_get("case-api"), to_get("case-api")],
        })];
        assert_has(
            &budgeted(steps.clone(), 1),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 2));
    }

    /// An `idempotentConsumer` does not change its body's worst case: the
    /// inner sends count once.
    #[test]
    fn idempotent_consumer_counts_its_body() {
        let steps = vec![Step::IdempotentConsumer(IdempotentConsumerStep {
            expression: rhai("scripts/pieces.rhai"),
            eager: true,
            remove_on_failure: true,
            completion_eager: false,
            steps: vec![to_get("case-api"), to_get("case-api")],
        })];
        assert_has(
            &budgeted(steps.clone(), 1),
            CheckCode::ProjectUpstreamBudgetExceeded,
        );
        assert_clean(budgeted(steps, 2));
    }

    /// A walk that runs past the reader's depth bound refuses rather than
    /// silently counting zero: 17 nested filters around a split of 1000
    /// must not pass a budget of 1, and nesting past
    /// the bound itself carries the depth finding.
    #[test]
    fn walk_beyond_the_reader_depth_refuses_rather_than_passing() {
        let deep = nested_filters(17, vec![split_of(1000, vec![to_get("case-api")])]);
        let findings = budgeted(deep, 1);
        assert_has(&findings, CheckCode::ProjectUpstreamBudgetExceeded);

        let past = nested_filters(
            registry_platform_yaml::MAXIMUM_DEPTH + 1,
            vec![to_get("case-api")],
        );
        let findings = budgeted(past, 100_000);
        assert_has(&findings, CheckCode::RouteNestingDepthExceeded);
        assert_has(&findings, CheckCode::ProjectUpstreamBudgetExceeded);
    }

    // ----- project checks -----

    #[test]
    fn project_accepts_resolved_references_within_budget() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(vec![AccessProfile {
            id: local("registry-clerk"),
            scopes: UniqueList::new(vec![id("cases:read")]).expect("unique"),
            operations: UniqueList::new(vec![id("cases-find")]).expect("unique"),
            record_types: UniqueList::new(vec![local("case")]).expect("unique"),
        }])
        .expect("unique");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(5).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    #[test]
    fn project_refuses_unknown_operation_record_type_route_and_template() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
            route_template: id("no-such-template"),
            route_id: id("fresh-route"),
            parameters: BTreeMap::new(),
        }])
        .expect("unique");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("binding"),
            operation: id("cases-missing"),
            record_type: local("ghost"),
            route: id("nowhere"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectUnknownTemplate);
        assert_has(&findings, CheckCode::ProjectUnknownOperation);
        assert_has(&findings, CheckCode::ProjectUnknownRecordType);
        assert_has(&findings, CheckCode::ProjectUnknownRoute);
    }

    /// A valid instantiation resolves into the body map and must be
    /// admitted; its own route id is not a collision. Regression: every
    /// valid instantiation was refused as a duplicate of itself.
    #[test]
    fn project_admits_a_resolved_instantiation_within_budget() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let template = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("fetch-page"),
            parameters: Vec::new(),
            steps: vec![to_get("case-api")],
        };
        let mut pack = pack_builder(vec![basic_endpoint()], vec![]);
        pack.route_templates = UniqueIdList::new(vec![template]).expect("unique");
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
            route_template: id("fetch-page"),
            route_id: id("fetch-cases"),
            parameters: BTreeMap::new(),
        }])
        .expect("unique");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-cases"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    /// Two instantiations cannot share one route id at all: the
    /// unique-list reader refuses duplicates by id (CFG-ID-6), so the
    /// check judges a single instantiation against pack ids only.
    #[test]
    fn project_reader_refuses_two_instantiations_with_one_route_id() {
        let a = TemplatedRoute {
            route_template: id("fetch-page"),
            route_id: id("fetch-cases"),
            parameters: BTreeMap::new(),
        };
        let b = TemplatedRoute {
            route_template: id("fetch-page"),
            route_id: id("fetch-cases"),
            parameters: BTreeMap::new(),
        };
        assert!(
            UniqueIdList::new(vec![a, b]).is_err(),
            "two instantiations with one route id are refused at the reader"
        );
    }

    /// A template body placeholder must name a declared parameter: a
    /// body reference with no declaration can never resolve at
    /// instantiation.
    #[test]
    fn pack_refuses_a_template_body_placeholder_without_a_declared_parameter() {
        let body = || {
            Step::SetBody(crate::model::Expression::Constant(serde_json::json!(
                "/v2/cases?region={{region}}"
            )))
        };
        let mut pack = pack_builder(vec![], vec![]);
        pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("fetch-page"),
            parameters: Vec::new(),
            steps: vec![body()],
        }])
        .expect("unique");
        assert_has(&check_pack(&pack), CheckCode::PackUnknownTemplateParameter);

        pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("fetch-page"),
            parameters: vec![TemplateParameter {
                name: local("region"),
                r#type: TemplateParameterType::String,
                required: true,
                default_value: None,
                description: None,
            }],
            steps: vec![body()],
        }])
        .expect("unique");
        assert_clean(check_pack(&pack));
    }

    /// A map parameter is a flat, bounded string-to-string map; the
    /// instantiation refuses a non-object, a nested value, an empty key or
    /// value, and more entries than the bound.
    #[test]
    fn project_checks_a_map_parameter_is_a_flat_bounded_string_map() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let instantiate = |value: serde_json::Value| {
            let mut pack = pack_builder(vec![basic_endpoint()], vec![]);
            pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
                read_support: None,
                write_support: None,
                id: local("fetch-page"),
                parameters: vec![TemplateParameter {
                    name: local("labels"),
                    r#type: TemplateParameterType::Map,
                    required: false,
                    default_value: None,
                    description: None,
                }],
                steps: vec![to_get("case-api")],
            }])
            .expect("unique");
            let mut project = project_builder(&pack);
            project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
            project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
                route_template: id("fetch-page"),
                route_id: id("fetch-cases"),
                parameters: BTreeMap::from([("labels".to_string(), value)]),
            }])
            .expect("unique");
            check_project(&workspace(&profile, &pack, &project))
        };

        assert_clean(instantiate(serde_json::json!({
            "mother_reference": "mother.personReference"
        })));
        assert_clean(instantiate(serde_json::json!({})));
        for refused in [
            serde_json::json!("mother.personReference"),
            serde_json::json!(["a"]),
            serde_json::json!({"a": 1}),
            serde_json::json!({"a": {"b": "c"}}),
            serde_json::json!({"a": ""}),
            serde_json::json!({"": "b"}),
            serde_json::json!({"a": "x".repeat(257)}),
            serde_json::Value::Object(
                (0..65)
                    .map(|index| (format!("k{index}"), serde_json::json!("v")))
                    .collect(),
            ),
        ] {
            assert_has(
                &instantiate(refused.clone()),
                CheckCode::ProjectParameterTypeMismatch,
            );
        }
    }

    /// A map parameter's only home is a whole-value `constant` in a
    /// `setProperty` or `setBody`; inside longer text, in a path, or in any
    /// other slot it refuses, because the engine cannot render an object
    /// as text.
    #[test]
    fn pack_refuses_a_map_parameter_used_anywhere_but_a_whole_value_constant() {
        let template = |steps: Vec<Step>| {
            let mut pack = pack_builder(vec![], vec![]);
            pack.route_templates = UniqueIdList::new(vec![RouteTemplate {
                read_support: None,
                write_support: None,
                id: local("fetch-page"),
                parameters: vec![TemplateParameter {
                    name: local("labels"),
                    r#type: TemplateParameterType::Map,
                    required: false,
                    default_value: None,
                    description: None,
                }],
                steps,
            }])
            .expect("unique");
            check_pack(&pack)
        };
        let constant = |text: &str| crate::model::Expression::Constant(serde_json::json!(text));

        assert_clean(template(vec![Step::SetBody(constant("{{labels}}"))]));
        assert_has(
            &template(vec![Step::SetBody(constant("labels: {{labels}}"))]),
            CheckCode::PackMapParameterMisplaced,
        );
        let mut path = to_get("case-api");
        if let Step::To(to) = &mut path {
            to.parameters.as_mut().expect("parameters").path = Some("/v2/{{labels}}".to_owned());
        }
        assert_has(&template(vec![path]), CheckCode::PackMapParameterMisplaced);
    }

    /// Typed instantiation checking: an unknown supplied name, a value
    /// whose JSON type does not match the declared parameter type, and a
    /// required parameter left unbound are each refused; a well-typed
    /// instantiation is admitted.
    #[test]
    fn project_checks_templated_parameter_names_types_and_bindings() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let template = || RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("fetch-page"),
            parameters: vec![
                TemplateParameter {
                    name: local("page"),
                    r#type: TemplateParameterType::Integer,
                    required: true,
                    default_value: None,
                    description: None,
                },
                TemplateParameter {
                    name: local("label"),
                    r#type: TemplateParameterType::String,
                    required: false,
                    default_value: None,
                    description: None,
                },
            ],
            steps: vec![to_get("case-api")],
        };
        let instantiate = |parameters: BTreeMap<String, serde_json::Value>| {
            let mut pack = pack_builder(vec![basic_endpoint()], vec![]);
            pack.route_templates = UniqueIdList::new(vec![template()]).expect("unique");
            let mut project = project_builder(&pack);
            project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
            project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
                route_template: id("fetch-page"),
                route_id: id("fetch-cases"),
                parameters,
            }])
            .expect("unique");
            check_project(&workspace(&profile, &pack, &project))
        };

        let unknown_name = BTreeMap::from([("pag".to_string(), serde_json::json!(3))]);
        assert_has(
            &instantiate(unknown_name),
            CheckCode::ProjectUnknownTemplateParameter,
        );

        let wrong_type = BTreeMap::from([
            ("page".to_string(), serde_json::json!("3")),
            ("label".to_string(), serde_json::json!("weekly")),
        ]);
        assert_has(
            &instantiate(wrong_type),
            CheckCode::ProjectParameterTypeMismatch,
        );

        let unbound_required = BTreeMap::from([("label".to_string(), serde_json::json!("weekly"))]);
        assert_has(
            &instantiate(unbound_required),
            CheckCode::ProjectRequiredParameterUnbound,
        );

        let well_typed = BTreeMap::from([
            ("page".to_string(), serde_json::json!(3)),
            ("label".to_string(), serde_json::json!("weekly")),
        ]);
        assert_clean(instantiate(well_typed));
    }

    /// Pin verification (CFG-ID-4): each declared reference's version and
    /// digest must equal the caller-computed values of the artifact
    /// bytes. Version and digest carry distinct codes; no digest-wins
    /// shortcut. Core stays no-I/O: adapterctl hashes the files and
    /// passes the results in.
    #[test]
    fn project_pins_accept_an_exact_version_and_digest() {
        let pack = pack_builder(vec![], vec![]);
        let project = project_builder(&pack);
        assert_clean(check_project_pins(
            &project,
            "1.0.0",
            &digest(),
            "1.0.0",
            &digest(),
        ));
    }

    /// A version mismatch is refused even when the digest equals the
    /// artifact's real digest; no digest-wins shortcut.
    #[test]
    fn project_pins_refuse_a_version_mismatch_even_when_the_digest_matches() {
        let pack = pack_builder(vec![], vec![]);
        let project = project_builder(&pack);
        let findings = check_project_pins(&project, "2.0.0", &digest(), "1.0.0", &digest());
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::ProjectPinVersionMismatch.code()
        );
        assert_eq!(findings[0].path, "/profile/version");

        let findings = check_project_pins(&project, "1.0.0", &digest(), "2.0.0", &digest());
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::ProjectPinVersionMismatch.code()
        );
        assert_eq!(findings[0].path, "/pack/version");
    }

    /// A digest mismatch is refused even when the version matches.
    #[test]
    fn project_pins_refuse_a_digest_mismatch_even_when_the_version_matches() {
        let other_digest =
            Digest::new("sha256:1111111111111111111111111111111111111111111111111111111111111111")
                .expect("digest");
        let pack = pack_builder(vec![], vec![]);
        let project = project_builder(&pack);
        let findings = check_project_pins(&project, "1.0.0", &other_digest, "1.0.0", &digest());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::ProjectPinDigestMismatch.code());
        assert_eq!(findings[0].path, "/profile/digest");
        assert_names_digest_to_pin(&findings[0], &digest(), &other_digest);

        assert!(
            findings[0].suggested_action.contains(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            ),
            "the refusal names the computed digest: {}",
            findings[0].suggested_action
        );

        let findings = check_project_pins(&project, "1.0.0", &digest(), "1.0.0", &other_digest);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::ProjectPinDigestMismatch.code());
        assert_eq!(findings[0].path, "/pack/digest");
        assert_names_digest_to_pin(&findings[0], &digest(), &other_digest);
    }

    /// The refusal prints the pinned digest and the digest the bytes have,
    /// so an author copies the new pin after review instead of hashing.
    fn assert_names_digest_to_pin(finding: &Diagnostic, pinned: &Digest, actual: &Digest) {
        assert!(
            finding.message.contains(pinned.as_str()) && finding.message.contains(actual.as_str()),
            "{}",
            finding.message
        );
        assert!(
            finding.suggested_action.contains(actual.as_str())
                && finding
                    .suggested_action
                    .contains("after reviewing the change"),
            "{}",
            finding.suggested_action
        );
    }

    #[test]
    fn project_refuses_an_instantiated_route_id_that_collides() {
        let profile = profile_builder(vec![]);
        let template_route = RouteTemplate {
            read_support: None,
            write_support: None,
            id: local("paged-fetch"),
            parameters: Vec::new(),
            steps: vec![],
        };
        let mut pack = pack_builder(vec![], vec![]);
        pack.route_templates = UniqueIdList::new(vec![template_route]).expect("unique");
        let mut project = project_builder(&pack);
        project.templated_routes = UniqueIdList::new(vec![TemplatedRoute {
            route_template: id("paged-fetch"),
            route_id: id("paged-fetch"),
            parameters: BTreeMap::new(),
        }])
        .expect("unique");
        assert_has(
            &check_project(&workspace(&profile, &pack, &project)),
            CheckCode::ProjectDuplicateRouteId,
        );
    }

    #[test]
    fn project_refuses_a_budget_the_route_cannot_meet() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        // A loop of 10 iterations, each fetching one endpoint: worst case 10.
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::Loop(LoopStep {
                maximum_iterations: Some(BoundedU64::<1, 100_000>::new(10).expect("bound")),
                constant: None,
                header: None,
                exchange_property: None,
                jsonpath: None,
                rhai: None,
                do_while: false,
                copy: false,
                steps: vec![to_get("case-api")],
            })],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        // Ten looped sends plus the single resend after a refreshed 401
        // for the one OAuth endpoint: eleven; token
        // requests sit outside the budget.
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(3).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectUpstreamBudgetExceeded);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(11).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    /// Evidence counts source-data operations, not OAuth token requests. The
    /// same shared walk also has to follow `direct:` by the route's `from`
    /// URI, count SQLite statements, and retain authored redelivery bounds.
    #[test]
    fn evidence_worst_case_uses_data_operation_semantics() {
        let pack: AdapterPack = serde_json::from_value(serde_json::json!({
            "id": "evidence-costs",
            "version": "1",
            "testedVersions": [],
            "endpoints": [
                {
                    "id": "oauth-register",
                    "component": "http",
                    "authentication": {"type": "oauth2-client-credentials"},
                    "attemptTimeoutMilliseconds": 1000,
                    "maximumResponseBytes": 4096
                },
                {
                    "id": "plain-register",
                    "component": "http",
                    "authentication": {"type": "none"},
                    "attemptTimeoutMilliseconds": 1000,
                    "maximumResponseBytes": 4096
                },
                {
                    "id": "extract",
                    "component": "sqlite-extract",
                    "authentication": {"type": "none"},
                    "maximumResponseBytes": 4096
                }
            ],
            "routes": [
                {
                    "id": "decoy-id",
                    "from": {"uri": "direct:oauth-read"},
                    "steps": [{"to": {"uri": "http:oauth-register"}}]
                },
                {
                    "id": "oauth-read",
                    "from": {"uri": "direct:decoy-id"},
                    "steps": [
                        {"loop": {"constant": 9, "maximumIterations": 9,
                            "steps": [{"to": {"uri": "sqlite-extract:extract"}}]}}
                    ]
                }
            ],
            "sourceRoutes": [
                {"id": "oauth", "steps": [{"to": {"uri": "direct:oauth-read"}}]},
                {"id": "sqlite-loop", "steps": [
                    {"loop": {"constant": 2, "maximumIterations": 2,
                        "steps": [{"to": {"uri": "sqlite-extract:extract"}}]}}
                ]},
                {"id": "redelivery", "steps": [
                    {"errorHandler": {"defaultErrorHandler": {
                        "redeliveryPolicy": {"maximumRedeliveries": 1}
                    }}},
                    {"to": {"uri": "http:plain-register"}}
                ]}
            ]
        }))
        .expect("pack");

        let cost = |id: &str| {
            let source = pack.source_routes.get(id).expect("source route");
            evidence_route_worst_case(&pack, source.steps.as_slice())
        };
        assert_eq!(
            cost("oauth"),
            EvidenceRouteWorstCase {
                data_operations: 2,
                uncountable: false,
            },
            "one OAuth data send plus its possible refreshed resend costs two; the token request is not a third operation"
        );
        assert_eq!(
            cost("sqlite-loop"),
            EvidenceRouteWorstCase {
                data_operations: 2,
                uncountable: false,
            },
            "each bounded SQLite statement is one Evidence data operation"
        );
        assert_eq!(
            cost("redelivery"),
            EvidenceRouteWorstCase {
                data_operations: 2,
                uncountable: false,
            },
            "the declared redelivery remains part of the static worst case"
        );
    }

    /// A route nested past the reader's bound is uncountable and must never
    /// be admitted merely because the saturating count happens to fit.
    #[test]
    fn evidence_worst_case_reports_excessive_depth() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let steps = nested_filters(
            registry_platform_yaml::MAXIMUM_DEPTH + 1,
            vec![to_get("case-api")],
        );
        let cost = evidence_route_worst_case(&pack, &steps);
        assert_eq!(cost.data_operations, u64::MAX);
        assert!(cost.uncountable);

        let mut empty_steps = serde_json::json!([]);
        for _ in 0..4 {
            empty_steps = serde_json::json!([
                {"loop": {
                    "constant": 100_000,
                    "maximumIterations": 100_000,
                    "steps": empty_steps
                }}
            ]);
        }
        let empty_steps: Vec<Step> =
            serde_json::from_value(empty_steps).expect("empty nested loop steps");
        assert_eq!(
            evidence_route_worst_case(&pack, &empty_steps),
            EvidenceRouteWorstCase {
                data_operations: 0,
                uncountable: false,
            },
            "an unrepresentable multiplier with no data operation still has an exact zero cost"
        );
    }

    /// A finite route whose exact count exceeds `u64` is uncountable even
    /// though saturating arithmetic would otherwise equal the largest budget.
    #[test]
    fn evidence_worst_case_reports_arithmetic_overflow() {
        let pack = pack_builder(Vec::new(), Vec::new());
        let mut steps = serde_json::json!([
            {"to": {"uri": "http:case-api"}}
        ]);
        for _ in 0..4 {
            steps = serde_json::json!([
                {"loop": {
                    "constant": 100_000,
                    "maximumIterations": 100_000,
                    "steps": steps
                }}
            ]);
        }
        let steps: Vec<Step> = serde_json::from_value(steps).expect("nested loop steps");
        let cost = evidence_route_worst_case(&pack, &steps);
        assert_eq!(cost.data_operations, u64::MAX);
        assert!(cost.uncountable);
    }

    /// A zero-cost continued clause adds nothing even when the route body's
    /// exact operation count is `u64::MAX`; deriving the unused resume
    /// multiplier must not turn that representable boundary into overflow.
    #[test]
    fn evidence_worst_case_keeps_exact_max_with_an_empty_continued_clause() {
        let term = |coefficient: u64, powers_of_hundred_thousand: usize| {
            let mut step = serde_json::json!({"to": {"uri": "http:case-api"}});
            for maximum in
                std::iter::once(coefficient).chain((0..powers_of_hundred_thousand).map(|_| 100_000))
            {
                step = serde_json::json!({
                    "loop": {
                        "constant": maximum,
                        "maximumIterations": maximum,
                        "steps": [step]
                    }
                });
            }
            step
        };
        let steps: Vec<Step> = serde_json::from_value(serde_json::Value::Array(vec![
            term(18_446, 3),
            term(74_407, 2),
            term(37_095, 1),
            term(51_615, 0),
            serde_json::json!({
                "onException": {
                    "exception": ["upstream.timeout"],
                    "continued": true,
                    "steps": []
                }
            }),
        ]))
        .expect("exact maximum route steps");
        let pack = pack_builder(Vec::new(), Vec::new());

        assert_eq!(
            evidence_route_worst_case(&pack, &steps),
            EvidenceRouteWorstCase {
                data_operations: u64::MAX,
                uncountable: false,
            }
        );
    }

    /// A binding filters on declared record fields only: an undeclared field
    /// name refuses at its own list entry, two undeclared names refuse at
    /// both entries, and declared names pass.
    #[test]
    fn a_binding_filters_on_declared_fields_only() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        let binding = |filters: Vec<LocalId>| Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(filters).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        };
        project.bindings =
            UniqueIdList::new(vec![binding(vec![local("national_id")])]).expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));

        project.bindings = UniqueIdList::new(vec![binding(vec![local("ghost"), local("specter")])])
            .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings[0].code,
            CheckCode::ProjectUnknownFilterField.code()
        );
        assert_eq!(findings[0].path, "/bindings/0/filters/0");
        assert_eq!(findings[1].path, "/bindings/0/filters/1");
    }

    /// A filter never reuses a caller-facing parameter name the operation
    /// already fills: the
    /// cursor, the page size, and the declared path parameters are taken,
    /// so one caller-facing name never means two things at the facade. A
    /// filter equal to any of them refuses at its own list entry.
    #[test]
    fn a_filter_never_reuses_a_parameter_name_the_operation_fills() {
        let mut search = operation("cases-find", HttpMethod::Get);
        search.pagination = Some(PaginationParameters {
            cursor_parameter: id("cursor"),
            page_size_parameter: id("limit"),
            page_size_minimum: BoundedU64::<1, 10_000>::new(1).expect("minimum"),
            page_size_maximum: BoundedU64::<1, 100_000>::new(100).expect("maximum"),
            page_size_default: None,
        });
        let profile = profile_builder(vec![search]);
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        // Every colliding name is also a declared field, so the collision
        // refuses alone and the unknown-field check stays out of the way.
        project.record_types = UniqueIdList::new(vec![RecordType {
            name: local("case"),
            fields: UniqueList::new(vec![
                RecordField {
                    name: local("national_id"),
                    r#type: RecordFieldType::String,
                    required: true,
                },
                RecordField {
                    name: local("limit"),
                    r#type: RecordFieldType::Integer,
                    required: false,
                },
                RecordField {
                    name: local("cursor"),
                    r#type: RecordFieldType::String,
                    required: false,
                },
                RecordField {
                    name: local("type"),
                    r#type: RecordFieldType::String,
                    required: false,
                },
            ])
            .expect("unique"),
        }])
        .expect("unique");
        let binding = |filters: Vec<LocalId>| Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(filters).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        };

        for filter in ["limit", "cursor", "type"] {
            project.bindings =
                UniqueIdList::new(vec![binding(vec![local(filter)])]).expect("unique");
            let findings = check_project(&workspace(&profile, &pack, &project));
            assert_eq!(findings.len(), 1, "filter {filter}");
            assert_eq!(
                findings[0].code,
                CheckCode::ProjectFilterParameterCollision.code()
            );
            assert_eq!(findings[0].path, "/bindings/0/filters/0");
        }

        project.bindings =
            UniqueIdList::new(vec![binding(vec![local("national_id")])]).expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    /// Redelivery never applies to a `to: direct:` send, so a
    /// declaration whose reachable sends are all `direct:` is refused;
    /// through direct expansion to an `http:` send it stays valid.
    #[test]
    fn routes_refuse_redelivery_that_reaches_only_direct_sends() {
        let to_direct = |route: &str| {
            Step::To(ToStep {
                uri: direct(route),
                parameters: None,
            })
        };
        let dead = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                to_direct("load-case"),
            ],
        };
        let leaf = RouteDefinition {
            id: local("load-case"),
            from: RouteFrom {
                uri: direct("load-case"),
            },
            steps: vec![Step::SetBody(Expression::Constant(serde_json::Value::Null))],
        };
        let pack = pack_builder(vec![], vec![dead, leaf]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryWithoutUpstreamSend,
        );
        // The same declaration over a body that itself sends upstream is
        // the ordinary shape.
        let ordinary = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                to_get("case-api"),
            ],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![ordinary]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        // Expansion counts: the declaration reaches an http: send through
        // the direct target.
        let expanding = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(2)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                to_direct("load-case"),
            ],
        };
        let live_leaf = RouteDefinition {
            id: local("load-case"),
            from: RouteFrom {
                uri: direct("load-case"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![expanding, live_leaf]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// A `continued` clause resumes after the failure point and can fire
    /// once per body failure, so over three body sends its one send
    /// counts four times (once standalone, once per body send), pushing
    /// the route past `maximumUpstreamCalls`; the same route passes with
    /// an adequate budget. A clause that does not continue counts once.
    #[test]
    fn project_counts_a_continued_clause_once_per_route_body_send() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let clause = |continued: bool| {
            Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: Some(continued),
                retry_while: None,
                redelivery_policy: None,
                steps: vec![to_get("case-api")],
            })
        };
        let route = |continued: bool| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![
                clause(continued),
                to_get("case-api"),
                to_get("case-api"),
                to_get("case-api"),
            ],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route(true)]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        // Three body sends plus the continued-clause send standalone and
        // once per body send: 3 + 1 * (1 + 3) = 7.
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(6).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectUpstreamBudgetExceeded);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(7).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
        // Without `continued`, the clause body counts once: 3 + 1 = 4.
        let pack = pack_builder(vec![basic_endpoint()], vec![route(false)]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(4).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    /// The budget walk counts exception-clause bodies: a clause body
    /// alone pushes the route past `maximumUpstreamCalls` (Wave 2
    /// ruling). The clause's redeliveries multiply its sends the same
    /// way.
    #[test]
    fn project_refuses_a_budget_exceeded_by_an_exception_clause_body() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        // The route body sends nothing; the clause body sends three times,
        // each with two redeliveries: 3 * (1 + 2) = 9 upstream calls.
        let route = RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps: vec![Step::OnException(OnExceptionStep {
                exception: UniqueList::new(vec![crate::model::ErrorClass::UpstreamTimeout])
                    .expect("unique"),
                on_when: None,
                handled: Some(true),
                continued: None,
                retry_while: None,
                redelivery_policy: Some(RedeliveryOptions {
                    maximum_redeliveries: BoundedU32::<0, 100>::new(2).expect("redeliveries"),
                    ..Default::default()
                }),
                steps: vec![to_get("case-api"), to_get("case-api"), to_get("case-api")],
            })],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(8).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectUpstreamBudgetExceeded);
        // The exact worst case fits: 9 sends + 1 resend.
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(&profile, &pack, &project)));
    }

    /// A write route must wrap its sends in `idempotentConsumer`. A flat
    /// sequence of reviewed idempotent source operations is the resumable
    /// multi-effect form; ordinary nested multi-effect routes remain refused.
    #[test]
    fn project_refuses_a_write_route_without_idempotency_and_two_non_safe_sends() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string())),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        let bare = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![to_post("case-api", "cases-create")],
        };
        let pack = pack_builder(vec![oauth_endpoint()], vec![bare]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::RouteWriteWithoutIdempotency);

        let wrapped = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: Expression::Header("Idempotency-Key".to_string()),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![to_post("case-api", "cases-create")],
            })],
        };
        let wrapped_pack = pack_builder(vec![oauth_endpoint()], vec![wrapped]);
        let mut wrapped_project = project_builder(&wrapped_pack);
        wrapped_project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        wrapped_project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &wrapped_pack, &wrapped_project));
        assert!(
            !codes(&findings).contains(&CheckCode::RouteWriteWithoutIdempotency.code()),
            "a wrapped send passes: {findings:?}"
        );

        let doubled = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: Expression::Header("Idempotency-Key".to_string()),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![
                    to_post("case-api", "cases-create"),
                    to_post("case-api", "cases-create"),
                ],
            })],
        };
        let doubled_pack = pack_builder(vec![oauth_endpoint()], vec![doubled]);
        let mut doubled_project = project_builder(&doubled_pack);
        doubled_project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        doubled_project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        assert_clean(check_project(&workspace(
            &profile,
            &doubled_pack,
            &doubled_project,
        )));

        let mut non_idempotent_endpoint = oauth_endpoint();
        non_idempotent_endpoint.operations[0].idempotent_upstream = false;
        let non_idempotent_pack = pack_builder(
            vec![non_idempotent_endpoint],
            vec![RouteDefinition {
                id: local("create-case"),
                from: RouteFrom {
                    uri: direct("create-case"),
                },
                steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                    expression: Expression::Header("Idempotency-Key".to_string()),
                    eager: true,
                    remove_on_failure: true,
                    completion_eager: false,
                    steps: vec![
                        to_post("case-api", "cases-create"),
                        to_post("case-api", "cases-create"),
                    ],
                })],
            }],
        );
        let mut non_idempotent_project = project_builder(&non_idempotent_pack);
        non_idempotent_project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        non_idempotent_project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("create-cases"),
            operation: id("cases-create"),
            record_type: local("case"),
            route: id("create-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        assert_has(
            &check_project(&workspace(
                &profile,
                &non_idempotent_pack,
                &non_idempotent_project,
            )),
            CheckCode::RouteMultipleNonSafeSends,
        );
    }

    #[test]
    fn linear_resume_bindings_are_singular_ordered_used_and_reconstructible() {
        let profile = profile_builder(vec![operation("cases-create", HttpMethod::Post)]);
        let route =
            |first_path: &str, second_body: Expression, use_binding: bool, final_binding: bool| {
                let mut second_path_parameters = BTreeMap::new();
                second_path_parameters.insert(
                    "id".to_string(),
                    if use_binding {
                        Expression::ExchangeProperty("AdapterResume.case_id".to_string())
                    } else {
                        Expression::Constant(serde_json::json!("fixed"))
                    },
                );
                let binding = ResumeBinding {
                    name: local("case_id"),
                    path: first_path.to_string(),
                };
                RouteDefinition {
                    id: local("create-case"),
                    from: RouteFrom {
                        uri: direct("create-case"),
                    },
                    steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                        expression: Expression::Header("Idempotency-Key".to_string()),
                        eager: true,
                        remove_on_failure: true,
                        completion_eager: false,
                        steps: vec![
                            Step::To(ToStep {
                                uri: send("case-api"),
                                parameters: Some(ToParameters {
                                    http_method: Some(HttpMethod::Post),
                                    path: Some("/cases".to_string()),
                                    path_parameters: BTreeMap::new(),
                                    query: BTreeMap::new(),
                                    query_parameters: BTreeMap::new(),
                                    http_uri: None,
                                    body: Some(Expression::JsonPath("$.record".to_string())),
                                    operation: Some(id("cases-create")),
                                    throw_exception_on_failure: true,
                                    ok_status_code_range: None,
                                    resume_bindings: vec![binding.clone()],
                                }),
                            }),
                            Step::To(ToStep {
                                uri: send("case-api"),
                                parameters: Some(ToParameters {
                                    http_method: Some(HttpMethod::Post),
                                    path: Some("/cases/{id}/submit".to_string()),
                                    path_parameters: second_path_parameters,
                                    query: BTreeMap::new(),
                                    query_parameters: BTreeMap::new(),
                                    http_uri: None,
                                    body: Some(second_body),
                                    operation: Some(id("cases-create")),
                                    throw_exception_on_failure: true,
                                    ok_status_code_range: None,
                                    resume_bindings: if final_binding {
                                        vec![binding]
                                    } else {
                                        Vec::new()
                                    },
                                }),
                            }),
                        ],
                    })],
                }
            };
        let project_for = |pack: &AdapterPack| {
            let mut project = project_builder(pack);
            project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
            project.bindings = UniqueIdList::new(vec![Binding {
                async_completion: None,
                id: local("create-cases"),
                operation: id("cases-create"),
                record_type: local("case"),
                route: id("create-case"),
                filters: UniqueList::new(Vec::new()).expect("unique"),
                maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
            }])
            .expect("unique");
            project
        };
        let findings_for = |route| {
            let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
            let project = project_for(&pack);
            check_project(&workspace(&profile, &pack, &project))
        };

        assert_clean(findings_for(route(
            "$.id",
            Expression::Constant(serde_json::json!({"command":"submit"})),
            true,
            false,
        )));
        let mut non_host_key = route(
            "$.id",
            Expression::Constant(serde_json::json!({"command":"submit"})),
            true,
            false,
        );
        let Step::IdempotentConsumer(consumer) = &mut non_host_key.steps[0] else {
            panic!("the route has one idempotent consumer");
        };
        consumer.expression = Expression::Constant(serde_json::json!("shared"));
        assert_has(&findings_for(non_host_key), CheckCode::RouteResumeInvalid);

        let mut permissive_status = route(
            "$.id",
            Expression::Constant(serde_json::json!({"command":"submit"})),
            true,
            false,
        );
        let Step::IdempotentConsumer(consumer) = &mut permissive_status.steps[0] else {
            panic!("the route has one idempotent consumer");
        };
        let Step::To(second) = &mut consumer.steps[1] else {
            panic!("the second step is a send");
        };
        second
            .parameters
            .as_mut()
            .expect("the send has parameters")
            .throw_exception_on_failure = false;
        assert_has(
            &findings_for(permissive_status),
            CheckCode::RouteResumeInvalid,
        );

        let mut custom_success = route(
            "$.id",
            Expression::Constant(serde_json::json!({"command":"submit"})),
            true,
            false,
        );
        let Step::IdempotentConsumer(consumer) = &mut custom_success.steps[0] else {
            panic!("the route has one idempotent consumer");
        };
        let Step::To(second) = &mut consumer.steps[1] else {
            panic!("the second step is a send");
        };
        second
            .parameters
            .as_mut()
            .expect("the send has parameters")
            .ok_status_code_range = Some("200-499".to_owned());
        assert_has(&findings_for(custom_success), CheckCode::RouteResumeInvalid);

        let header_route = route(
            "$.id",
            Expression::Constant(serde_json::json!({"command":"submit"})),
            true,
            false,
        );
        let mut header_endpoint = oauth_endpoint();
        header_endpoint.request_headers =
            UniqueList::new(vec![id("X-Source-Context")]).expect("unique");
        let header_pack = pack_builder(vec![header_endpoint], vec![header_route]);
        let header_project = project_for(&header_pack);
        assert_has(
            &check_project(&workspace(&profile, &header_pack, &header_project)),
            CheckCode::RouteResumeInvalid,
        );

        assert_has(
            &findings_for(route(
                "$.items[*].id",
                Expression::Constant(serde_json::json!({"command":"submit"})),
                true,
                false,
            )),
            CheckCode::RouteResumeInvalid,
        );
        assert_has(
            &findings_for(route(
                "$.id",
                Expression::Constant(serde_json::json!({"command":"submit"})),
                false,
                false,
            )),
            CheckCode::RouteResumeInvalid,
        );
        assert_has(
            &findings_for(route(
                "$.id",
                Expression::JsonPath("$.command".to_string()),
                true,
                false,
            )),
            CheckCode::RouteResumeInvalid,
        );
        assert_has(
            &findings_for(route(
                "$.id",
                Expression::Constant(serde_json::json!({"command":"submit"})),
                true,
                true,
            )),
            CheckCode::RouteResumeInvalid,
        );

        let mut single_send = to_post("case-api", "cases-create");
        let Step::To(single_to) = &mut single_send else {
            panic!("the helper returns a send");
        };
        single_to
            .parameters
            .as_mut()
            .expect("the send has parameters")
            .resume_bindings = vec![ResumeBinding {
            name: local("ignored_id"),
            path: "$.id".to_owned(),
        }];
        let single_route = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![Step::IdempotentConsumer(IdempotentConsumerStep {
                expression: Expression::Header("Idempotency-Key".to_owned()),
                eager: true,
                remove_on_failure: true,
                completion_eager: false,
                steps: vec![single_send],
            })],
        };
        assert_has(&findings_for(single_route), CheckCode::RouteResumeInvalid);

        let mut read_send = to_get("case-api");
        let Step::To(read_to) = &mut read_send else {
            panic!("the helper returns a send");
        };
        read_to
            .parameters
            .as_mut()
            .expect("the send has parameters")
            .resume_bindings = vec![ResumeBinding {
            name: local("ignored_id"),
            path: "$.id".to_owned(),
        }];
        let read_profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let read_pack = pack_builder(
            vec![oauth_endpoint()],
            vec![RouteDefinition {
                id: local("find-cases"),
                from: RouteFrom {
                    uri: direct("find-cases"),
                },
                steps: vec![read_send],
            }],
        );
        let read_project = read_binding_project(&read_pack);
        assert_has(
            &check_project(&workspace(&read_profile, &read_pack, &read_project)),
            CheckCode::RouteResumeInvalid,
        );
    }

    /// A project binding the `cases-find` read operation to the
    /// `find-cases` route, the shape every read-rule test composes on.
    fn read_binding_project(pack: &AdapterPack) -> AdapterProject {
        let mut project = project_builder(pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("find-cases"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
        }])
        .expect("unique");
        project
    }

    /// An `http:` send to the case endpoint with the method and operation
    /// given; a send declaring no method is its own case, because the
    /// runtime sends a POST body for it (Camel's default).
    fn read_send(method: Option<HttpMethod>, operation: Option<ExternalId>) -> Step {
        Step::To(ToStep {
            uri: send("case-api"),
            parameters: Some(ToParameters {
                http_method: method,
                path: None,
                path_parameters: BTreeMap::new(),
                query: BTreeMap::new(),
                body: None,
                operation,
                throw_exception_on_failure: true,
                ok_status_code_range: None,
                http_uri: None,
                resume_bindings: Vec::new(),
                query_parameters: BTreeMap::new(),
            }),
        })
    }

    fn read_send_path(findings: &[Diagnostic]) -> Option<&str> {
        findings
            .iter()
            .find(|finding| finding.code.as_str() == CheckCode::RouteReadUnsafeSend.code())
            .map(|finding| finding.path.as_str())
    }

    /// A read operation's route reaches only safe sends: a POST send refuses
    /// at the send itself.
    #[test]
    fn project_refuses_a_read_route_reaching_a_post_send_at_the_send() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
        assert_eq!(
            read_send_path(&findings),
            Some("/routes/find-cases/steps/0"),
            "the finding points at the send: {findings:?}"
        );
    }

    /// Two read bindings over one defective route report the send once:
    /// the finding belongs to the authored send, not to a binding.
    #[test]
    fn project_reports_a_defective_send_once_across_two_read_bindings() {
        let profile = profile_builder(vec![
            operation("cases-find", HttpMethod::Get),
            operation("cases-search", HttpMethod::Get),
        ]);
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![
            Binding {
                async_completion: None,
                id: local("find-cases"),
                operation: id("cases-find"),
                record_type: local("case"),
                route: id("find-cases"),
                filters: UniqueList::new(Vec::new()).expect("unique"),
                maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
            },
            Binding {
                async_completion: None,
                id: local("search-cases"),
                operation: id("cases-search"),
                record_type: local("case"),
                route: id("find-cases"),
                filters: UniqueList::new(Vec::new()).expect("unique"),
                maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
            },
        ])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        let read_refusals = findings
            .iter()
            .filter(|finding| finding.code.as_str() == CheckCode::RouteReadUnsafeSend.code())
            .count();
        assert_eq!(
            read_refusals, 1,
            "two bindings of one defective route report the send once: {findings:?}"
        );
    }

    /// The read rule walks past a `direct:` hop: the send refuses at its
    /// own body's position.
    #[test]
    fn project_refuses_a_read_route_reaching_a_post_send_through_a_direct_hop() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let outer = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![Step::To(ToStep {
                uri: direct("inner"),
                parameters: None,
            })],
        };
        let inner = RouteDefinition {
            id: local("inner"),
            from: RouteFrom {
                uri: direct("inner"),
            },
            steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![outer, inner]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
        assert_eq!(
            read_send_path(&findings),
            Some("/routes/inner/steps/0"),
            "the finding points at the send's own body: {findings:?}"
        );
    }

    /// An enrichment POST classifies like a send on a read route.
    #[test]
    fn project_refuses_a_read_route_reaching_a_post_enrichment() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![Step::Enrich(EnrichStep {
                uri: send("case-api"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Post),
                    path: None,
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: Some(id("cases-find")),
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
        assert_eq!(
            read_send_path(&findings),
            Some("/routes/find-cases/steps/0"),
            "the finding points at the enrichment: {findings:?}"
        );
    }

    /// The read rule reaches a send inside a `doTry` catch clause, and
    /// the pointer carries the step-kind segments.
    #[test]
    fn project_refuses_a_read_send_inside_a_do_try_catch() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![Step::DoTry(DoTryStep {
                steps: vec![to_get("case-api")],
                do_catch: vec![DoCatch {
                    exception: UniqueList::new(vec![crate::model::ErrorClass::from_class(
                        "validation",
                    )
                    .expect("class")])
                    .expect("unique"),
                    on_when: None,
                    steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-find")))],
                }],
                do_finally: None,
            })],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
        assert_eq!(
            read_send_path(&findings),
            Some("/routes/find-cases/steps/0/doCatch/0/steps/0"),
            "the finding points through the catch clause: {findings:?}"
        );
    }

    /// A send declaring no method sends a POST body (Camel's default),
    /// so the read rule judges the wire, not the absent member.
    #[test]
    fn project_refuses_a_read_send_that_declares_no_method_as_a_post() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(None, Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
        assert_eq!(
            read_send_path(&findings),
            Some("/routes/find-cases/steps/0"),
            "the finding points at the send: {findings:?}"
        );
    }

    /// The claim is the reviewed exception: a POST send to an operation
    /// whose endpoint declares `safeUpstream` sits on a read route,
    /// declared or defaulted, and a GET-only route stays clean.
    #[test]
    fn project_accepts_a_read_route_whose_post_claims_safe_upstream() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let mut claimed = basic_endpoint();
        claimed.operations[0].safe_upstream = true;
        let declared = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![claimed.clone()], vec![declared]);
        assert_clean(check_project(&workspace(
            &profile,
            &pack,
            &read_binding_project(&pack),
        )));

        let defaulted = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(None, Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![claimed], vec![defaulted]);
        assert_clean(check_project(&workspace(
            &profile,
            &pack,
            &read_binding_project(&pack),
        )));

        let safe_only = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![to_get("case-api")],
        };
        let pack = pack_builder(vec![basic_endpoint()], vec![safe_only]);
        assert_clean(check_project(&workspace(
            &profile,
            &pack,
            &read_binding_project(&pack),
        )));
    }

    /// The claim names POST only: a PUT send to the claimed operation
    /// refuses, and so does a graphql mutation to a claimed operation,
    /// whose safety comes from its declared query kind alone.
    #[test]
    fn project_refuses_a_read_route_whose_put_and_mutation_ignore_the_claim() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let mut claimed = basic_endpoint();
        claimed.operations[0].safe_upstream = true;
        let route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![read_send(Some(HttpMethod::Put), Some(id("cases-find")))],
        };
        let pack = pack_builder(vec![claimed], vec![route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);

        let mutation_endpoint = Endpoint {
            id: local("graph-api"),
            component: ComponentKind::GraphQl,
            authentication: EndpointAuthentication::None {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("person-find"),
                idempotent_upstream: false,
                safe_upstream: true,
                graphql: Some(GraphQlOperationKind::Mutation),
            }],
            tested_versions: vec!["1.0".to_string()],
            query_file: Some("queries/person.graphql".to_string()),
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        };
        let mutation_route = RouteDefinition {
            id: local("find-cases"),
            from: RouteFrom {
                uri: direct("find-cases"),
            },
            steps: vec![Step::To(ToStep {
                uri: SendUri::parse("graphql:graph-api").expect("uri"),
                parameters: Some(ToParameters {
                    http_method: None,
                    path: None,
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: Some(id("person-find")),
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })],
        };
        // The graphql send carries no method; the mutation refuses
        // because its declared kind is not a query, claim or no claim.
        let pack = pack_builder(vec![mutation_endpoint], vec![mutation_route]);
        let findings = check_project(&workspace(&profile, &pack, &read_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteReadUnsafeSend);
    }

    /// One predicate serves both consumers: with `safeUpstream` on the
    /// endpoint operation, the claimed POST is no longer a non-safe
    /// send, so a write route whose only send it is no longer demands
    /// the idempotentConsumer wrapper; without the claim the write rules
    /// hold as before.
    #[test]
    fn a_claimed_safe_upstream_post_no_longer_counts_as_a_non_safe_send_on_a_write_route() {
        let profile = profile_builder(vec![ProfileOperation {
            async_completion: None,
            id: local("cases-create"),
            method: HttpMethod::Post,
            path: "/v2/cases/{type}".to_string(),
            path_parameters: UniqueList::new(vec![local("type")]).expect("unique"),
            record_type_parameter: local("type"),
            record_id_parameter: None,
            success_status: BoundedU32::new(200).expect("status"),
            request_envelope: Some(EnvelopeTemplate(r#"{"input": {{record}}}"#.to_string())),
            response_envelope: EnvelopeTemplate(r#"{"cases": {{records}}}"#.to_string()),
            item_envelope: None,
            read_only: false,
            request_maximum_bytes: None,
            pagination: None,
        }]);
        let bare = RouteDefinition {
            id: local("create-case"),
            from: RouteFrom {
                uri: direct("create-case"),
            },
            steps: vec![read_send(Some(HttpMethod::Post), Some(id("cases-create")))],
        };
        let write_binding_project = |pack: &AdapterPack| {
            let mut project = project_builder(pack);
            project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
            project.bindings = UniqueIdList::new(vec![Binding {
                async_completion: None,
                id: local("create-cases"),
                operation: id("cases-create"),
                record_type: local("case"),
                route: id("create-case"),
                filters: UniqueList::new(Vec::new()).expect("unique"),
                maximum_upstream_calls: BoundedU64::<1, 100_000>::new(10).expect("budget"),
            }])
            .expect("unique");
            project
        };
        let unclaimed = oauth_endpoint();
        let pack = pack_builder(vec![unclaimed], vec![bare.clone()]);
        let findings = check_project(&workspace(&profile, &pack, &write_binding_project(&pack)));
        assert_has(&findings, CheckCode::RouteWriteWithoutIdempotency);

        let mut claimed = oauth_endpoint();
        claimed.operations[0].safe_upstream = true;
        let pack = pack_builder(vec![claimed], vec![bare]);
        let findings = check_project(&workspace(&profile, &pack, &write_binding_project(&pack)));
        assert!(
            !codes(&findings).contains(&CheckCode::RouteWriteWithoutIdempotency.code()),
            "a claimed safeUpstream POST is not a non-safe send: {findings:?}"
        );
        assert!(
            !codes(&findings).contains(&CheckCode::RouteMultipleNonSafeSends.code()),
            "the claimed POST is the route's one send and it is safe: {findings:?}"
        );
    }

    #[test]
    fn project_refuses_access_profiles_beyond_the_declared_model() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![], vec![]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(vec![AccessProfile {
            id: local("registry-clerk"),
            scopes: UniqueList::new(vec![]).expect("unique"),
            operations: UniqueList::new(vec![id("cases-missing")]).expect("unique"),
            record_types: UniqueList::new(vec![local("ghost")]).expect("unique"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectUnknownOperation);
        assert_has(&findings, CheckCode::ProjectUnknownRecordType);
    }

    #[test]
    fn project_refuses_an_access_profile_with_no_scopes() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![], vec![]);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(vec![AccessProfile {
            id: local("registry-clerk"),
            scopes: UniqueList::new(vec![]).expect("unique"),
            operations: UniqueList::new(vec![id("cases-find")]).expect("unique"),
            record_types: UniqueList::new(vec![]).expect("unique"),
        }])
        .expect("unique");
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectAccessProfileScopesEmpty);
    }

    #[test]
    fn project_refuses_a_parameterized_part_without_a_value() {
        let mut profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        profile.parameterized_parts = UniqueList::new(vec![ParameterizedPart {
            name: id("registryIdentifier"),
            description: "the registry".to_string(),
        }])
        .expect("unique");
        let pack = pack_builder(vec![], vec![]);
        let mut project = project_builder(&pack);
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectParameterizedPartUnbound);

        project
            .parameterized_parts
            .insert(id("registryIdentifier"), "civil-registry".to_string());
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert!(
            !codes(&findings).contains(&CheckCode::ProjectParameterizedPartUnbound.code()),
            "{:?}",
            codes(&findings)
        );

        project
            .parameterized_parts
            .insert(id("stray"), "x".to_string());
        let findings = check_project(&workspace(&profile, &pack, &project));
        assert_has(&findings, CheckCode::ProjectParameterizedPartUnbound);
    }

    // ----- runtime checks -----

    fn runtime_builder(endpoints: Vec<EndpointBinding>) -> AdapterRuntimeConfig {
        AdapterRuntimeConfig {
            id: local("case-deployment"),
            endpoints: UniqueIdList::new(endpoints).expect("unique"),
            secret_providers: None,
            outbound_tls: None,
            allowed_private_cidrs: UniqueList::new(Vec::new()).expect("empty"),
            listener: serde_json::from_str(r#"{ "bind": "127.0.0.1:8080" }"#).expect("listener"),
            metrics_listener: None,
            database: serde_json::from_str(
                r#"{
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                }"#,
            )
            .expect("database"),
            oidc: crate::runtime::test_oidc("https://issuer.example.invalid"),
            authentication: None,
            audit: crate::runtime::test_audit(),
            cursor_key_ref: None,
            previous_cursor_key_ref: None,
            cursor_ttl_seconds: None,
            idempotency: None,
        }
    }

    #[test]
    fn a_second_issuer_error_is_located_at_its_issuer_member() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![], vec![]);
        let project = project_builder(&pack);
        let mut runtime = runtime_builder(vec![]);
        let entry = |issuer: &str, client: &str| {
            serde_json::json!({
                "registry-platform-yaml/shared-block/oidc-issuer-core": {
                    "registry-platform-yaml/shared-block/oidc-issuer": {
                        "issuer": issuer, "audience": "case-api"
                    },
                    "allowedClients": [client]
                }
            })
        };
        runtime.oidc = serde_json::from_value(serde_json::json!({
            "registry-platform-yaml/shared-block/oidc-issuers": {
                "issuers": {
                    "first": entry("https://first.example.invalid", "first-client"),
                    "second": entry("https://second.example.invalid?query", "second-client")
                }
            }
        }))
        .unwrap();
        let findings = check_runtime(&workspace(&profile, &pack, &project), &runtime);
        let paths: Vec<_> = findings
            .iter()
            .filter(|finding| finding.code == CheckCode::RuntimeInvalidOrigin.code())
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(paths, ["/oidc/issuers/second/issuer"]);
    }

    fn oauth_binding(base: &str) -> EndpointBinding {
        EndpointBinding {
            endpoint: id("case-api"),
            base_url: Url::new(base).expect("url"),
            credential: Some(RuntimeCredential::Oauth2ClientCredentials {
                token_endpoint: Url::new("https://token.example.invalid/token").expect("url"),
                client_id_ref: SecretReference::new("secret:env/CLIENT_ID").expect("secret"),
                client_secret_ref: SecretReference::new("secret:env/CLIENT_SECRET")
                    .expect("secret"),
                scope: None,
                audience: None,
                resource: None,
                credential_placement: CredentialPlacement::BasicHeader,
                maximum_cache_seconds: BoundedU64::<0, 86_400>::new(3600).expect("cache"),
                assumed_lifetime_seconds: None,
            }),
            anonymous_https: None,
            tls_trust_profile: None,
            mtls_identity: None,
            attempt_timeout_milliseconds: None,
            maximum_response_bytes: None,
            maximum_concurrency: BoundedU64::new(8).expect("concurrency"),
        }
    }

    #[test]
    fn runtime_accepts_a_matching_oauth_binding() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let runtime = runtime_builder(vec![oauth_binding("https://cases.example.invalid")]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        assert_clean(check_runtime(&ws, &runtime));
    }

    /// The audit destination `adapter serve` would refuse at startup is
    /// refused by the check, at the member to fix.
    #[test]
    fn runtime_refuses_an_audit_destination_serve_would_refuse() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let audited = |audit: serde_json::Value| {
            let mut runtime = runtime_builder(vec![oauth_binding("https://cases.example.invalid")]);
            runtime.audit = serde_json::from_value(audit).expect("audit");
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            check_runtime(&ws, &runtime)
        };
        let key = serde_json::json!({ "hashKeyRef": "secret:env/AUDIT_KEY" });
        let block = |members: serde_json::Value| {
            let mut block =
                serde_json::json!({ "registry-platform-yaml/shared-block/audit-key": key });
            block
                .as_object_mut()
                .unwrap()
                .extend(members.as_object().unwrap().clone());
            block
        };
        for (members, path) in [
            (serde_json::json!({}), "/audit/path"),
            (
                serde_json::json!({ "path": "relative/audit.jsonl" }),
                "/audit/path",
            ),
            (
                serde_json::json!({ "destination": "stdout", "retentionDays": 30 }),
                "/audit/retentionDays",
            ),
        ] {
            let findings = audited(block(members.clone()));
            assert_eq!(findings.len(), 1, "{members}: {findings:?}");
            assert_eq!(findings[0].code, CheckCode::RuntimeInvalidAudit.code());
            assert_eq!(findings[0].path, path, "{members}");
            assert!(findings[0].message.contains("audit."), "{findings:?}");
        }
        assert_clean(audited(block(
            serde_json::json!({ "destination": "stdout" }),
        )));
        assert_clean(audited(block(
            serde_json::json!({ "path": "/var/lib/registry-adapter/audit/audit.jsonl", "retentionDays": 90 }),
        )));
    }

    #[test]
    fn runtime_refuses_a_mismatched_credential_kind_and_a_missing_credential() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let mut binding = oauth_binding("https://cases.example.invalid");
        binding.credential = Some(RuntimeCredential::None {});
        let runtime = runtime_builder(vec![binding]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        assert_has(&check_runtime(&ws, &runtime), CheckCode::AuthKindMismatch);
        let mut unbound = oauth_binding("https://cases.example.invalid");
        unbound.credential = None;
        let runtime = runtime_builder(vec![unbound]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_runtime(&ws, &runtime);
        assert_has(&findings, CheckCode::AuthKindMismatch);
    }

    /// The mismatch names the endpoint's declared kind and the bound kind,
    /// both fixed tags that carry no value, so an operator can see which
    /// side to change; an unbound credential reads as such.
    #[test]
    fn runtime_kind_mismatch_names_the_declared_and_the_bound_kind() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let mut mismatched = oauth_binding("https://cases.example.invalid");
        mismatched.credential = Some(RuntimeCredential::None {});
        let mut unbound = oauth_binding("https://cases.example.invalid");
        unbound.credential = None;
        for (binding, bound) in [(mismatched, "`none`"), (unbound, "no credential")] {
            let runtime = runtime_builder(vec![binding]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            let findings = check_runtime(&ws, &runtime);
            let finding = findings
                .iter()
                .find(|finding| finding.code == CheckCode::AuthKindMismatch.code())
                .expect("the mismatch is reported");
            assert!(
                finding.message.contains("`oauth2-client-credentials`")
                    && finding.message.contains(bound),
                "{}",
                finding.message
            );
        }
    }

    /// A `none` credential leans on the transport alone. The named
    /// acknowledgement admits a fixed HTTPS source, while its absence keeps
    /// the existing numeric-loopback and mTLS-only admissions unchanged.
    #[test]
    fn runtime_refuses_none_outside_loopback_without_mtls() {
        let profile = profile_builder(vec![]);
        let mut endpoint = oauth_endpoint();
        endpoint.authentication = EndpointAuthentication::None {};
        let pack = pack_builder(vec![endpoint], vec![]);
        let project = project_builder(&pack);
        let none_binding = |base: &str, mtls: bool, anonymous_https: bool| EndpointBinding {
            endpoint: id("case-api"),
            base_url: Url::new(base).expect("url"),
            credential: Some(RuntimeCredential::None {}),
            anonymous_https: anonymous_https
                .then_some(crate::AnonymousHttpsAcknowledgement::OperatorApproved),
            tls_trust_profile: None,
            mtls_identity: mtls.then(|| MtlsIdentity {
                certificate_ref: SecretReference::new("secret:env/CERT").expect("secret"),
                key_ref: SecretReference::new("secret:env/KEY").expect("secret"),
            }),
            attempt_timeout_milliseconds: None,
            maximum_response_bytes: None,
            maximum_concurrency: BoundedU64::new(8).expect("concurrency"),
        };
        let none_finds = |binding: EndpointBinding, expected: CheckCode| {
            let runtime = runtime_builder(vec![binding]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            codes(&check_runtime(&ws, &runtime)).contains(&expected.code())
        };
        assert!(none_finds(
            none_binding("https://cases.example.invalid", false, false),
            CheckCode::AuthNoneNotLoopback
        ));
        assert!(none_finds(
            none_binding("http://cases.example.invalid", true, false),
            CheckCode::AuthNoneNotLoopback
        ));
        assert!(!none_finds(
            none_binding("https://cases.example.invalid", true, false),
            CheckCode::AuthNoneNotLoopback
        ));
        assert!(!none_finds(
            none_binding("http://127.0.0.1:8081", false, false),
            CheckCode::AuthNoneNotLoopback
        ));
        assert!(!none_finds(
            none_binding("http://127.0.0.1:8081", true, false),
            CheckCode::AuthNoneNotLoopback
        ));
        // An IPv6 literal carries its brackets through `host_str`, so
        // the loopback read must strip them before parsing: `[::1]` is
        // loopback, `[::2]` never is, whatever the spelling.
        assert!(!none_finds(
            none_binding("http://[::1]:8081", false, false),
            CheckCode::AuthNoneNotLoopback
        ));
        assert!(none_finds(
            none_binding("http://[::2]:8081", false, false),
            CheckCode::AuthNoneNotLoopback
        ));

        let approved = none_binding("https://cases.example.invalid", false, true);
        assert!(!none_finds(
            approved.clone(),
            CheckCode::AuthNoneNotLoopback
        ));
        let approved_mtls = none_binding("https://cases.example.invalid", true, true);
        assert!(!none_finds(
            approved_mtls,
            CheckCode::AuthAnonymousHttpsConflict
        ));
        assert!(none_finds(
            none_binding("http://127.0.0.1:8081", false, true),
            CheckCode::AuthAnonymousHttpsRequiresTls
        ));

        let mut conflicting = oauth_binding("https://cases.example.invalid");
        conflicting.anonymous_https = Some(crate::AnonymousHttpsAcknowledgement::OperatorApproved);
        let runtime = runtime_builder(vec![conflicting]);
        let oauth_pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let oauth_project = project_builder(&oauth_pack);
        let mut oauth_ws = workspace(&profile, &oauth_pack, &oauth_project);
        oauth_ws.runtime = Some(&runtime);
        assert_has(
            &check_runtime(&oauth_ws, &runtime),
            CheckCode::AuthAnonymousHttpsConflict,
        );
    }

    /// The one plain-HTTP rule: Adapter sources are https or loopback
    /// only. A plain-HTTP origin beyond loopback refuses whether or not a
    /// declared CIDR covers it, once, at `baseUrl`, and a binding with a
    /// credential is refused because the credential would travel in clear.
    #[test]
    fn runtime_plain_http_is_refused_beyond_loopback() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let runtime_with_cidrs = |bindings| {
            let mut runtime = runtime_builder(bindings);
            runtime.allowed_private_cidrs =
                UniqueList::new(vec![Cidr::new("10.0.0.0/8").expect("cidr")]).expect("unique");
            runtime
        };
        // Outside the declared CIDR, inside it, a named host with a
        // declared CIDR and a named host without one: each refuses once at
        // `baseUrl`, as the credential refusal the load makes too.
        for runtime in [
            runtime_with_cidrs(vec![oauth_binding("http://192.0.2.9:8081")]),
            runtime_with_cidrs(vec![oauth_binding("http://10.0.0.7:8081")]),
            runtime_with_cidrs(vec![oauth_binding("http://cases.example.invalid")]),
            runtime_builder(vec![oauth_binding("http://internal-api:8080")]),
        ] {
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            let findings = check_runtime(&ws, &runtime);
            let origin = findings
                .iter()
                .filter(|finding| finding.code == CheckCode::RuntimeInsecureOrigin.code())
                .collect::<Vec<_>>();
            assert_eq!(origin.len(), 1, "{findings:?}");
            assert_eq!(origin[0].path, "/endpoints/0/baseUrl");
            assert!(
                origin[0].message.contains("credential"),
                "{}",
                origin[0].message
            );
            assert_eq!(
                origin[0].suggested_action,
                "Serve the source over https, or reach it on loopback through a sidecar that carries the connection over TLS."
            );
        }
        // A credential-free binding beyond loopback is refused at `baseUrl`
        // too, inside a declared CIDR, beside its own admission finding.
        let mut none_endpoint = oauth_endpoint();
        none_endpoint.authentication = EndpointAuthentication::None {};
        let none_pack = pack_builder(vec![none_endpoint], vec![]);
        let none_project = project_builder(&none_pack);
        let mut none_binding = oauth_binding("http://10.0.0.7:8081");
        none_binding.credential = Some(RuntimeCredential::None {});
        let none_runtime = runtime_with_cidrs(vec![none_binding]);
        let mut ws = workspace(&profile, &none_pack, &none_project);
        ws.runtime = Some(&none_runtime);
        let findings = check_runtime(&ws, &none_runtime);
        assert_has(&findings, CheckCode::AuthNoneNotLoopback);
        assert_has(&findings, CheckCode::RuntimeInsecureOrigin);
        // The loopback exception holds without any declared CIDR.
        let loopback = runtime_builder(vec![oauth_binding("http://127.0.0.1:8081")]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&loopback);
        assert!(!codes(&check_runtime(&ws, &loopback))
            .contains(&CheckCode::RuntimeInsecureOrigin.code()));
        // Every loopback spelling is the loopback exception; a name that only
        // looks like it is a named host.
        for origin in [
            "http://localhost:8081",
            "http://127.0.0.2:8081",
            "http://[::1]:8081",
            "http://[::ffff:127.0.0.1]:8081",
        ] {
            let spelled = runtime_builder(vec![oauth_binding(origin)]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&spelled);
            assert!(
                !codes(&check_runtime(&ws, &spelled))
                    .contains(&CheckCode::RuntimeInsecureOrigin.code()),
                "{origin}"
            );
        }
        for origin in ["http://a.localhost:8081", "http://localhost.:8081"] {
            let spelled = runtime_builder(vec![oauth_binding(origin)]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&spelled);
            assert_has(
                &check_runtime(&ws, &spelled),
                CheckCode::RuntimeInsecureOrigin,
            );
        }
    }

    #[test]
    fn runtime_refuses_an_oidc_issuer_with_a_query_or_plain_http_beyond_loopback() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        for issuer in [
            "https://issuer.example.invalid/?x=1",
            "http://issuer.example.invalid",
        ] {
            let mut runtime = runtime_builder(vec![oauth_binding("https://cases.example.invalid")]);
            runtime.oidc = crate::runtime::test_oidc(issuer);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            assert_has(
                &check_runtime(&ws, &runtime),
                CheckCode::RuntimeInvalidOrigin,
            );
        }
    }

    #[test]
    fn production_runtime_accepts_a_loopback_http_issuer() {
        use registry_platform_config::{
            DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
        };

        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let envelope = RuntimeEnvelope {
            api_version: "id.registrystack.org/formats/adapter/runtime/v1alpha1",
            kind: "AdapterRuntimeConfig",
        };
        let binding =
            serde_json::to_string(&oauth_binding("https://cases.example.invalid")).unwrap();
        let document = format!(
            "apiVersion: {}
kind: {}
id: case-deployment
endpoints: [{binding}]
listener: {{bind: '127.0.0.1:8080'}}
database: {{runtimeUrlRef: 'secret:env/DB_RUNTIME', migrationUrlRef: 'secret:env/DB_MIGRATION'}}
oidc:
  issuers:
    primary: {{issuer: 'http://127.0.0.1:8082', audience: case-api, allowedClients: [portal]}}
allowedPrivateCidrs: [10.0.0.0/8]
audit: {{hashKeyRef: 'secret:env/AUDIT_KEY', path: /var/lib/registry-adapter/audit/audit.jsonl, retentionDays: 90}}
",
            envelope.api_version, envelope.kind
        );
        let loaded = RuntimeConfigLoader::new(
            envelope,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<AdapterRuntimeConfig>(&document, |_| None)
        .expect("production reads the runtime with a loopback issuer");
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&loaded.config);
        let findings = check_runtime(&ws, &loaded.config);
        assert!(findings.is_empty(), "{findings:?}");
    }

    /// A binding naming a trust profile the runtime config does not declare
    /// is refused at the binding's `tlsTrustProfile` member.
    #[test]
    fn runtime_refuses_a_binding_whose_trust_profile_is_not_declared() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let mut binding = oauth_binding("https://cases.example.invalid");
        binding.tls_trust_profile = Some(local("private-ca"));
        let runtime = runtime_builder(vec![binding]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_runtime(&ws, &runtime);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RuntimeUnknownTrustProfile.code()
        );
        assert_eq!(findings[0].path, "/endpoints/0/tlsTrustProfile");
    }

    #[test]
    fn runtime_requires_https_for_configured_source_tls() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let ws = workspace(&profile, &pack, &project);
        for (data, token, expected) in [
            (
                "http://127.0.0.1:8080",
                "https://token.example.invalid/token",
                Some("/endpoints/0/baseUrl"),
            ),
            (
                "https://cases.example.invalid",
                "http://127.0.0.1:8081/token",
                Some("/endpoints/0/credential/tokenEndpoint"),
            ),
            (
                "https://cases.example.invalid",
                "https://token.example.invalid/token",
                None,
            ),
        ] {
            for use_ca in [true, false] {
                let mut binding = oauth_binding(data);
                let Some(RuntimeCredential::Oauth2ClientCredentials { token_endpoint, .. }) =
                    &mut binding.credential
                else {
                    panic!("expected the fixture's OAuth credential");
                };
                *token_endpoint = Url::new(token).unwrap();
                if use_ca {
                    binding.tls_trust_profile = Some(local("fixture-ca"));
                } else {
                    binding.mtls_identity = Some(MtlsIdentity {
                        certificate_ref: SecretReference::new("secret:env/FIXTURE_CERT").unwrap(),
                        key_ref: SecretReference::new("secret:env/FIXTURE_KEY").unwrap(),
                    });
                }
                let mut runtime = runtime_builder(vec![binding]);
                runtime.outbound_tls = Some(OutboundTls {
                    trust_profiles: BTreeMap::from([(
                        "fixture-ca".to_owned(),
                        TrustProfile {
                            ca_bundle_file: "/fixture/not-read.pem".to_owned(),
                        },
                    )]),
                });
                let findings = check_runtime(&ws, &runtime);
                if let Some(expected) = expected {
                    assert_eq!(findings.len(), 1, "{findings:?}");
                    assert_eq!(
                        findings[0].code,
                        CheckCode::RuntimeInvalidOutboundTls.code()
                    );
                    assert_eq!(findings[0].path, expected);
                } else {
                    assert_clean(findings);
                }
            }
        }
    }

    /// A trust profile's `caBundleFile` is an absolute operator path: a
    /// relative path and a path with a `..` segment are both refused.
    #[test]
    fn runtime_refuses_an_outbound_tls_bundle_path_that_is_not_absolute() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let runtime = runtime_builder(vec![oauth_binding("https://cases.example.invalid")]);
        let mut runtime = runtime;
        runtime.outbound_tls = Some(OutboundTls {
            trust_profiles: BTreeMap::from([
                (
                    "private-ca".to_owned(),
                    TrustProfile {
                        ca_bundle_file: "private-ca.pem".to_owned(),
                    },
                ),
                (
                    "escape".to_owned(),
                    TrustProfile {
                        ca_bundle_file: "/etc/trust/../secrets/ca.pem".to_owned(),
                    },
                ),
            ]),
        });
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_runtime(&ws, &runtime);
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|finding| { finding.code == CheckCode::RuntimeInvalidOutboundTls.code() }));
        assert_eq!(
            findings[0].path,
            "/outboundTls/trustProfiles/escape/caBundleFile"
        );
        assert_eq!(
            findings[1].path,
            "/outboundTls/trustProfiles/private-ca/caBundleFile"
        );
    }

    /// The trust-profile mapping carries the shared bound of 64 named
    /// profiles (CFG-BOUND-2); more are refused with one finding.
    #[test]
    fn runtime_refuses_more_trust_profiles_than_the_bound() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let profiles: BTreeMap<String, TrustProfile> = (0..65)
            .map(|index| {
                (
                    format!("profile-{index}"),
                    TrustProfile {
                        ca_bundle_file: format!("/etc/registry-adapter/trust/ca-{index}.pem"),
                    },
                )
            })
            .collect();
        let mut runtime = runtime_builder(vec![oauth_binding("https://cases.example.invalid")]);
        runtime.outbound_tls = Some(OutboundTls {
            trust_profiles: profiles,
        });
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_runtime(&ws, &runtime);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RuntimeInvalidOutboundTls.code()
        );
        assert_eq!(findings[0].path, "/outboundTls/trustProfiles");
    }

    /// A binding naming a declared trust profile with an absolute bundle
    /// path passes the runtime checks.
    #[test]
    fn runtime_accepts_a_declared_trust_profile() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let mut binding = oauth_binding("https://cases.example.invalid");
        binding.tls_trust_profile = Some(local("private-ca"));
        let mut runtime = runtime_builder(vec![binding]);
        runtime.outbound_tls = Some(OutboundTls {
            trust_profiles: BTreeMap::from([(
                "private-ca".to_owned(),
                TrustProfile {
                    ca_bundle_file: "/etc/registry-adapter/trust/private-ca.pem".to_owned(),
                },
            )]),
        });
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        assert_clean(check_runtime(&ws, &runtime));
    }

    /// A token endpoint answers to the same origin rule as a binding's
    /// base URL: `https` anywhere, plain HTTP on a numeric loopback only.
    #[test]
    fn runtime_refuses_a_plain_http_token_endpoint() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let with_token = |base: &str, token: &str| {
            let mut binding = oauth_binding(base);
            if let Some(RuntimeCredential::Oauth2ClientCredentials { token_endpoint, .. }) =
                &mut binding.credential
            {
                *token_endpoint = Url::new(token).expect("url");
            }
            let runtime = runtime_builder(vec![binding]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            check_runtime(&ws, &runtime)
        };
        let findings = with_token(
            "https://cases.example.invalid",
            "http://token.example.invalid/token",
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::RuntimeInsecureOrigin.code());
        assert_eq!(findings[0].path, "/endpoints/0/credential/tokenEndpoint");
        assert_clean(with_token(
            "https://cases.example.invalid",
            "http://127.0.0.1:8081/token",
        ));
        // An IPv6 loopback token endpoint carries its brackets through
        // `host_str`, so the same bracket strip decides it: `[::1]` is
        // the loopback exception, `[::2]` is plain HTTP outside it.
        assert_clean(with_token(
            "https://cases.example.invalid",
            "http://[::1]:8081/token",
        ));
        let findings = with_token("https://cases.example.invalid", "http://[::2]:8081/token");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::RuntimeInsecureOrigin.code());
    }

    /// A bound origin is scheme, authority, and base path only: a query or
    /// fragment on a `baseUrl` or a `tokenEndpoint` refuses, the same rule
    /// the runtime's origin pinning and token-endpoint validation apply
    /// when the plan is built, so a checked config never fails at load.
    #[test]
    fn runtime_refuses_a_query_or_fragment_on_a_bound_origin() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let findings_of = |base: &str, token: &str| {
            let mut binding = oauth_binding(base);
            if let Some(RuntimeCredential::Oauth2ClientCredentials { token_endpoint, .. }) =
                &mut binding.credential
            {
                *token_endpoint = Url::new(token).expect("url");
            }
            let runtime = runtime_builder(vec![binding]);
            let mut ws = workspace(&profile, &pack, &project);
            ws.runtime = Some(&runtime);
            check_runtime(&ws, &runtime)
        };
        for base in [
            "https://cases.example.invalid/base?tenant=records",
            "https://cases.example.invalid/base#records",
        ] {
            let findings = findings_of(base, "https://token.example.invalid/token");
            assert_eq!(findings.len(), 1, "at {base}: {:?}", codes(&findings));
            assert_eq!(findings[0].code, CheckCode::RuntimeInvalidOrigin.code());
            assert_eq!(findings[0].path, "/endpoints/0/baseUrl");
        }
        for token in [
            "https://token.example.invalid/token?grant=records",
            "https://token.example.invalid/token#records",
        ] {
            let findings = findings_of("https://cases.example.invalid", token);
            assert_eq!(findings.len(), 1, "at {token}: {:?}", codes(&findings));
            assert_eq!(findings[0].code, CheckCode::RuntimeInvalidOrigin.code());
            assert_eq!(findings[0].path, "/endpoints/0/credential/tokenEndpoint");
        }
        assert_clean(findings_of(
            "https://cases.example.invalid/base",
            "https://token.example.invalid/token",
        ));
    }

    #[test]
    fn runtime_checks_token_endpoint_uri_bytes_for_both_oauth_kinds() {
        for private_key in [false, true] {
            let profile = profile_builder(vec![]);
            let mut endpoint = oauth_endpoint();
            if private_key {
                endpoint.authentication = EndpointAuthentication::Oauth2PrivateKeyJwt {};
            }
            let pack = pack_builder(vec![endpoint], vec![]);
            let project = project_builder(&pack);
            for (token_endpoint, accepted) in [
                ("https://token.example.invalid/tokén", false),
                ("https://token.example.invalid/token{raw}", false),
                ("https://token.example.invalid/token%GG", false),
                ("https://token.example.invalid/token%", false),
                ("https://token.example.invalid/tok%C3%A9n", true),
                ("https://token.example.invalid/token%7Braw%7D", true),
            ] {
                let mut binding = oauth_binding("https://cases.example.invalid");
                let mut credential = serde_json::json!({
                    "type":"oauth2-client-credentials",
                    "tokenEndpoint":token_endpoint,
                    "clientIdRef":"secret:env/CLIENT_ID",
                    "clientSecretRef":"secret:env/CLIENT_SECRET",
                    "credentialPlacement":"form-body",
                    "maximumCacheSeconds":60
                });
                if private_key {
                    credential["type"] = "oauth2-private-key-jwt".into();
                    credential
                        .as_object_mut()
                        .unwrap()
                        .remove("clientSecretRef");
                    credential
                        .as_object_mut()
                        .unwrap()
                        .remove("credentialPlacement");
                    credential["clientAssertionKeyRef"] = "secret:env/ASSERTION_KEY".into();
                    credential["clientAssertionAudience"] = "https://token.example.invalid".into();
                }
                binding.credential = Some(serde_json::from_value(credential).unwrap());
                let runtime = runtime_builder(vec![binding]);
                let mut ws = workspace(&profile, &pack, &project);
                ws.runtime = Some(&runtime);
                let findings = check_runtime(&ws, &runtime);
                if accepted {
                    assert_clean(findings);
                } else {
                    assert_eq!(
                        findings.len(),
                        1,
                        "invalid URI bytes must be refused offline"
                    );
                    assert_eq!(findings[0].code, CheckCode::RuntimeInvalidOrigin.code());
                    assert_eq!(findings[0].path, "/endpoints/0/credential/tokenEndpoint");
                }
            }
        }
    }

    #[test]
    fn runtime_refuses_unknown_and_missing_endpoint_bindings() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let mut stray = oauth_binding("https://cases.example.invalid");
        stray.endpoint = id("not-in-pack");
        let runtime = runtime_builder(vec![stray]);
        let mut ws = workspace(&profile, &pack, &project);
        ws.runtime = Some(&runtime);
        let findings = check_runtime(&ws, &runtime);
        assert_has(&findings, CheckCode::RuntimeUnknownEndpoint);
        assert_has(&findings, CheckCode::RuntimeMissingEndpoint);
    }

    // ----- origin-relative paths -----

    /// An authored operation path is origin-relative: no scheme or
    /// authority, no `..` segment in any spelling a URL parser resolves,
    /// no backslash, no query or fragment delimiter, and a leading slash.
    #[test]
    fn profile_refuses_paths_that_leave_the_origin() {
        for path in [
            "https://cases.example.invalid/v2/{type}",
            "//cases.example.invalid/v2/{type}",
            "v2/cases/{type}",
            "/v2/../admin/{type}",
            "/v2/%2e%2e/admin/{type}",
            "/v2/.%2e/admin/{type}",
            "/v2/%2E./admin/{type}",
            "/v2/cases/{type}?filter=x",
            "/v2/cases/{type}#section",
            "/v2\\cases/{type}",
        ] {
            let mut bad = operation("cases-find", HttpMethod::Get);
            bad.path = path.to_string();
            let profile = profile_builder(vec![bad]);
            let findings = check_profile(&profile);
            assert_eq!(findings.len(), 1, "at {path}");
            assert_eq!(findings[0].code, CheckCode::ProfileInvalidPath.code());
            assert_eq!(findings[0].path, "/operations/0/path");
        }
        assert_clean(check_profile(&profile_builder(vec![operation(
            "cases-find",
            HttpMethod::Get,
        )])));
    }

    /// A send's static path answers to the same origin-relative rule,
    /// refused at the step's parameters. The percent-encoded forms are
    /// refused because the URL parser resolves them as dot segments when
    /// the target is built, which the assertion beside this test pins.
    #[test]
    fn routes_refuse_send_paths_that_leave_the_origin() {
        let to_with_path = |path: &str| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(parameters) = &mut to.parameters {
                    parameters.path = Some(path.to_string());
                }
            }
            step
        };
        for path in [
            "https://cases.example.invalid/v2",
            "//cases.example.invalid/v2",
            "v2/cases",
            "/v2/../admin",
            "/v2/%2e%2e/admin",
            "/v2/%2E%2e/admin",
            "/v2/.%2e/admin",
            "/v2/cases?filter=x",
            "/v2/cases#section",
            "/v2\\cases",
            "/v2/cases/{{?filter}}?x",
            "/v2/{{?caseId}}/../admin",
        ] {
            let route = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![to_with_path(path)],
            };
            let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
            let findings = check_routes(&pack, &project_builder(&pack));
            assert_eq!(findings.len(), 1, "at {path}: {:?}", codes(&findings));
            assert_eq!(findings[0].code, CheckCode::RouteInvalidPath.code());
            assert_eq!(
                findings[0].path,
                "/routes/fetch-case/steps/0/parameters/path"
            );
        }
        // Why the percent-encoded forms refuse: the URL parser resolves a
        // `%2e%2e` segment as a double-dot segment, so the encoded path
        // escapes the origin the same way a plain `..` does.
        let parsed = Url::new("https://cases.example.invalid/v2/%2e%2e/admin")
            .expect("url")
            .to_url();
        assert_eq!(parsed.path(), "/admin");
    }

    // ----- graphql send safety -----

    /// A graphql send is non-safe unless its endpoint declares the named
    /// operation a query: a mutation, or an undeclared kind, sits under
    /// every write-safety rule, so redelivery without the idempotent
    /// claim refuses; declaring the operation a query keeps it safe.
    #[test]
    fn graphql_sends_are_safe_only_when_their_operation_is_a_query() {
        let graphql_endpoint = |graphql: Option<GraphQlOperationKind>| Endpoint {
            id: local("graph-api"),
            component: ComponentKind::GraphQl,
            authentication: EndpointAuthentication::None {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("person-find"),
                idempotent_upstream: false,
                safe_upstream: false,
                graphql,
            }],
            tested_versions: vec!["1.0".to_string()],
            query_file: Some("queries/person.graphql".to_string()),
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        };
        let redelivered_send = |operation: &str| RouteDefinition {
            id: local("fetch-person"),
            from: RouteFrom {
                uri: direct("fetch-person"),
            },
            steps: vec![
                Step::ErrorHandler(ErrorHandlerStep {
                    default_error_handler: Some(DefaultErrorHandler {
                        redelivery_policy: Some(RedeliveryOptions {
                            maximum_redeliveries: BoundedU32::<0, 100>::new(3)
                                .expect("redeliveries"),
                            ..Default::default()
                        }),
                        retry_while: None,
                    }),
                    no_error_handler: None,
                }),
                Step::To(ToStep {
                    uri: SendUri::parse("graphql:graph-api").expect("uri"),
                    parameters: Some(ToParameters {
                        http_method: None,
                        path: None,
                        path_parameters: BTreeMap::new(),
                        query: BTreeMap::new(),
                        body: None,
                        operation: Some(id(operation)),
                        throw_exception_on_failure: true,
                        ok_status_code_range: None,
                        http_uri: None,
                        resume_bindings: Vec::new(),
                        query_parameters: BTreeMap::new(),
                    }),
                }),
            ],
        };
        // An undeclared kind refuses, as does a declared mutation.
        let pack = pack_builder(
            vec![graphql_endpoint(None)],
            vec![redelivered_send("person-find")],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
        let pack = pack_builder(
            vec![graphql_endpoint(Some(GraphQlOperationKind::Mutation))],
            vec![redelivered_send("person-find")],
        );
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteRedeliveryOverNonSafeSend,
        );
        // A declared query keeps the send safe.
        let pack = pack_builder(
            vec![graphql_endpoint(Some(GraphQlOperationKind::Query))],
            vec![redelivered_send("person-find")],
        );
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    // ----- graphql send members -----

    /// A graphql send carries only the graphql members: the HTTP-send
    /// members `httpMethod`, `path`, `pathParameters`, and `query` each
    /// refuse.
    #[test]
    fn graphql_sends_refuse_the_http_send_members() {
        let graphql_endpoint = || Endpoint {
            id: local("graph-api"),
            component: ComponentKind::GraphQl,
            authentication: EndpointAuthentication::None {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("person-find"),
                idempotent_upstream: false,
                safe_upstream: false,
                graphql: Some(GraphQlOperationKind::Query),
            }],
            tested_versions: vec!["1.0".to_string()],
            query_file: Some("queries/person.graphql".to_string()),
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        };
        let send_route = |parameters: ToParameters| RouteDefinition {
            id: local("fetch-person"),
            from: RouteFrom {
                uri: direct("fetch-person"),
            },
            steps: vec![Step::To(ToStep {
                uri: SendUri::parse("graphql:graph-api").expect("uri"),
                parameters: Some(parameters),
            })],
        };
        let clean = || ToParameters {
            http_method: None,
            path: None,
            path_parameters: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            operation: Some(id("person-find")),
            throw_exception_on_failure: true,
            ok_status_code_range: None,
            http_uri: None,
            resume_bindings: Vec::new(),
            query_parameters: BTreeMap::new(),
        };
        let cases: Vec<(&str, ToParameters)> = vec![
            (
                "httpMethod",
                ToParameters {
                    http_method: Some(HttpMethod::Get),
                    ..clean()
                },
            ),
            (
                "path",
                ToParameters {
                    path: Some("/v1/person".to_string()),
                    ..clean()
                },
            ),
            (
                "pathParameters",
                ToParameters {
                    path_parameters: BTreeMap::from([(
                        "id".to_string(),
                        Expression::Constant(serde_json::json!("x")),
                    )]),
                    ..clean()
                },
            ),
            (
                "query",
                ToParameters {
                    query: BTreeMap::from([(
                        id("type"),
                        Expression::Constant(serde_json::json!("case")),
                    )]),
                    ..clean()
                },
            ),
            (
                "okStatusCodeRange",
                ToParameters {
                    ok_status_code_range: Some("200-299".to_string()),
                    ..clean()
                },
            ),
        ];
        for (member, parameters) in cases {
            let pack = pack_builder(vec![graphql_endpoint()], vec![send_route(parameters)]);
            assert!(
                codes(&check_routes(&pack, &project_builder(&pack)))
                    .contains(&CheckCode::RouteGraphQlSendMembers.code()),
                "the {member} member refuses on a graphql send",
            );
        }
        // Without the HTTP-send members, the graphql send passes.
        let pack = pack_builder(vec![graphql_endpoint()], vec![send_route(clean())]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        // The same range stays admitted on an http send, where the
        // grammar and 401 rules own it.
        let mut http_step = to_get("case-api");
        if let Step::To(to) = &mut http_step {
            if let Some(parameters) = &mut to.parameters {
                parameters.ok_status_code_range = Some("200-299".to_string());
            }
        }
        let pack = pack_builder(
            vec![open_endpoint()],
            vec![RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![http_step],
            }],
        );
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    // ----- throwException -----

    /// `throwException` names a catchable class: a boundary class and a
    /// facade class each refuse, and a catchable class passes.
    #[test]
    fn a_throw_exception_refuses_a_class_no_route_may_raise() {
        let raise = |class| RouteDefinition {
            id: local("raise-rejected"),
            from: RouteFrom {
                uri: direct("raise-rejected"),
            },
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: class,
                message: Some("the record is not admissible".to_string()),
                data: None,
            })],
        };
        for class in crate::model::ErrorClass::ALL
            .iter()
            .copied()
            .filter(|class| class.is_uncatchable() || class.is_facade())
        {
            let pack = pack_builder(vec![], vec![raise(class)]);
            assert_has(
                &check_routes(&pack, &project_builder(&pack)),
                CheckCode::RouteThrowExceptionClass,
            );
        }
        let pack = pack_builder(
            vec![],
            vec![raise(crate::model::ErrorClass::OutcomeRejected)],
        );
        assert_clean(check_routes(&pack, &project_builder(&pack)));
    }

    /// The `throwException` message is a bounded constant: 512 bytes fit,
    /// 513 refuse.
    #[test]
    fn a_throw_exception_message_over_the_bound_refuses() {
        let raise = |message: String| RouteDefinition {
            id: local("raise-rejected"),
            from: RouteFrom {
                uri: direct("raise-rejected"),
            },
            steps: vec![Step::ThrowException(ThrowExceptionStep {
                exception_type: crate::model::ErrorClass::OutcomeRejected,
                message: Some(message),
                data: None,
            })],
        };
        let pack = pack_builder(vec![], vec![raise("x".repeat(512))]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));
        let pack = pack_builder(vec![], vec![raise("x".repeat(513))]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteThrowExceptionMessage,
        );
    }

    // ----- httpUri -----

    /// An `http` send carries exactly one of `path` and `httpUri`, with no
    /// `query` beside an `httpUri`, and a graphql send carries no
    /// `httpUri` at all.
    #[test]
    fn sends_refuse_the_http_uri_member_faults() {
        let link = |mutate: fn(&mut ToParameters)| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(parameters) = &mut to.parameters {
                    parameters.path = None;
                    parameters.http_uri =
                        Some(Expression::ExchangeProperty("nextLink".to_string()));
                    mutate(parameters);
                }
            }
            RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![step],
            }
        };
        // `path` beside `httpUri` refuses at the `path` member.
        let pack = pack_builder(
            vec![oauth_endpoint()],
            vec![link(|parameters| {
                parameters.path = Some("/v2/cases".to_string())
            })],
        );
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteHttpUriMembers);
        assert!(
            findings
                .iter()
                .any(|fault| fault.path == "/routes/fetch-case/steps/0/parameters/path"),
            "the path fault points at the path member"
        );
        // A `query` beside `httpUri` refuses at the `query` member.
        let pack = pack_builder(
            vec![oauth_endpoint()],
            vec![link(|parameters| {
                parameters.query =
                    BTreeMap::from([(id("limit"), Expression::Constant(serde_json::json!(10)))]);
            })],
        );
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteHttpUriMembers);
        assert!(
            findings
                .iter()
                .any(|fault| fault.path == "/routes/fetch-case/steps/0/parameters/query"),
            "the query fault points at the query member"
        );
        // An `http` send with `httpUri` alone passes.
        let pack = pack_builder(vec![oauth_endpoint()], vec![link(|_| {})]);
        assert_clean(check_routes(&pack, &project_builder(&pack)));

        // A graphql send carries no `httpUri` at all.
        let graphql = || Endpoint {
            id: local("graph-api"),
            component: ComponentKind::GraphQl,
            authentication: EndpointAuthentication::None {},
            attempt_timeout_milliseconds: Some(
                registry_platform_yaml::BoundedU64::new(10_000).expect("attempt timeout"),
            ),
            maximum_response_bytes: registry_platform_yaml::BoundedU64::new(1_048_576)
                .expect("response bound"),
            response_headers: UniqueList::new(Vec::new()).expect("empty"),
            request_headers: UniqueList::new(Vec::new()).expect("unique"),
            operations: vec![EndpointOperation {
                async_completion: None,
                id: local("person-find"),
                idempotent_upstream: false,
                safe_upstream: false,
                graphql: Some(GraphQlOperationKind::Query),
            }],
            tested_versions: vec!["1.0".to_string()],
            query_file: Some("queries/person.graphql".to_string()),
            key_column: None,
            parameter_order: None,
            operation_name: None,
            variables: None,
            sqlite_extract: None,
            host_protocol: None,
        };
        let graphql_link = RouteDefinition {
            id: local("fetch-person"),
            from: RouteFrom {
                uri: direct("fetch-person"),
            },
            steps: vec![Step::To(ToStep {
                uri: SendUri::parse("graphql:graph-api").expect("uri"),
                parameters: Some(ToParameters {
                    http_uri: Some(Expression::ExchangeProperty("nextLink".to_string())),
                    ..graphql_send_clean()
                }),
            })],
        };
        let pack = pack_builder(vec![graphql()], vec![graphql_link]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteHttpUriMembers);
        assert!(
            findings
                .iter()
                .any(|fault| fault.path == "/routes/fetch-person/steps/0/parameters/httpUri"),
            "the graphql fault points at the httpUri member"
        );

        // A direct send carries no `httpUri` either: only an `http` send
        // pins a link to an endpoint origin.
        let direct_link = RouteDefinition {
            id: local("fetch-person"),
            from: RouteFrom {
                uri: direct("fetch-person"),
            },
            steps: vec![Step::To(ToStep {
                uri: direct("fetch-case"),
                parameters: Some(ToParameters {
                    http_uri: Some(Expression::ExchangeProperty("nextLink".to_string())),
                    ..graphql_send_clean()
                }),
            })],
        };
        let pack = pack_builder(vec![], vec![direct_link]);
        let findings = check_routes(&pack, &project_builder(&pack));
        assert_has(&findings, CheckCode::RouteHttpUriMembers);
        assert!(
            findings
                .iter()
                .any(|fault| fault.path == "/routes/fetch-person/steps/0/parameters/httpUri"),
            "the direct fault points at the httpUri member"
        );
        assert!(!codes(&findings).contains(&CheckCode::RouteUnknownOperation.code()));
    }

    /// The graphql send parameters with no HTTP-send member: the shape the
    /// graphql member tests build.
    fn graphql_send_clean() -> ToParameters {
        ToParameters {
            http_method: None,
            path: None,
            path_parameters: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            operation: Some(id("person-find")),
            throw_exception_on_failure: true,
            ok_status_code_range: None,
            http_uri: None,
            resume_bindings: Vec::new(),
            query_parameters: BTreeMap::new(),
        }
    }

    // ----- okStatusCodeRange -----

    /// `okStatusCodeRange` is Camel's comma-separated list of single
    /// codes and inclusive ranges, every code inside 100 to 599 and no
    /// range running backwards. Proven on an unauthenticated endpoint so
    /// the grammar verdict stays independent of the 401 rule below.
    #[test]
    fn routes_refuse_an_ok_status_code_range_outside_camel_syntax() {
        let send_with_range = |range: &str| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(parameters) = &mut to.parameters {
                    parameters.ok_status_code_range = Some(range.to_string());
                }
            }
            step
        };
        let route_with = |step: Step| {
            let route = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![step],
            };
            let pack = pack_builder(vec![open_endpoint()], vec![route]);
            check_routes(&pack, &project_builder(&pack))
        };
        for range in ["200", "200-299", "200-299,404", "100", "599", "100-599"] {
            assert_clean(route_with(send_with_range(range)));
        }
        for range in [
            "99", "600", "abc", "299-200", "200,,404", "", "200-", "-200",
        ] {
            let findings = route_with(send_with_range(range));
            assert_eq!(findings.len(), 1, "at {range:?}");
            assert_eq!(
                findings[0].code,
                CheckCode::RouteInvalidStatusCodeRange.code()
            );
            assert_eq!(
                findings[0].path,
                "/routes/fetch-case/steps/0/parameters/okStatusCodeRange"
            );
        }
    }

    /// An `okStatusCodeRange` may never cover 401 on an endpoint an
    /// authentication kind protects: the engine answers a failed credential with 401
    /// and refreshes and retries once itself, so a route that calls 401
    /// a success parses a refusal body as data. A `none` endpoint has
    /// no credential to refresh, so its ok range keeps the source
    /// contract; a graphql send is never judged by the HTTP rule.
    #[test]
    fn routes_refuse_an_ok_range_that_covers_401_on_an_authenticated_endpoint() {
        let to_with_range = |range: &str| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(parameters) = &mut to.parameters {
                    parameters.ok_status_code_range = Some(range.to_string());
                }
            }
            step
        };
        let enrich_with_range = |range: &str| {
            Step::Enrich(EnrichStep {
                uri: send("case-api"),
                aggregation_strategy: None,
                aggregate_on_exception: false,
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Get),
                    path: Some("/".to_string()),
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: None,
                    throw_exception_on_failure: true,
                    ok_status_code_range: Some(range.to_string()),
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })
        };
        let route_with = |step: Step, endpoints: Vec<Endpoint>| {
            let route = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![step],
            };
            let pack = pack_builder(endpoints, vec![route]);
            check_routes(&pack, &project_builder(&pack))
        };
        // Both send kinds refuse a range that covers 401, as a single
        // code, inside an inclusive range, or as one list token, on an
        // endpoint an authentication kind protects.
        for range in ["401", "400-404", "100-599", "200-299,401"] {
            for endpoints in [vec![oauth_endpoint()], vec![basic_endpoint()]] {
                let findings = route_with(to_with_range(range), endpoints.clone());
                assert_eq!(
                    findings.len(),
                    1,
                    "at {range} on {}: {:?}",
                    endpoints[0].authentication.kind(),
                    codes(&findings)
                );
                assert_eq!(
                    findings[0].code,
                    CheckCode::RouteOkRangeCoversUnauthorized.code()
                );
                assert_eq!(
                    findings[0].path,
                    "/routes/fetch-case/steps/0/parameters/okStatusCodeRange"
                );
            }
        }
        let findings = route_with(enrich_with_range("400-404"), vec![oauth_endpoint()]);
        assert_eq!(findings.len(), 1, "{:?}", codes(&findings));
        assert_eq!(
            findings[0].code,
            CheckCode::RouteOkRangeCoversUnauthorized.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/okStatusCodeRange"
        );
        // A range that leaves 401 out stays admitted on an
        // authenticated endpoint, and a grammar fault still reports
        // under the grammar code alone.
        assert_clean(route_with(to_with_range("200-299"), vec![oauth_endpoint()]));
        let findings = route_with(to_with_range("299-200"), vec![oauth_endpoint()]);
        assert_eq!(findings.len(), 1, "{:?}", codes(&findings));
        assert_eq!(
            findings[0].code,
            CheckCode::RouteInvalidStatusCodeRange.code()
        );
        // A `none` endpoint keeps the source contract, and a graphql
        // send is out of the HTTP rule's reach.
        assert_clean(route_with(to_with_range("100-599"), vec![open_endpoint()]));
        let mut graphql = oauth_endpoint();
        graphql.component = ComponentKind::GraphQl;
        let mut graphql_send = to_with_range("100-599");
        if let Step::To(to) = &mut graphql_send {
            to.uri = SendUri::parse("graphql:case-api").expect("uri");
        }
        let findings = route_with(graphql_send, vec![graphql]);
        assert!(
            !codes(&findings).contains(&CheckCode::RouteOkRangeCoversUnauthorized.code()),
            "{:?}",
            codes(&findings)
        );
    }

    // ----- path parameter correspondence -----

    /// Every `{{name}}` placeholder of a send's static path is bound in
    /// `pathParameters`, and every entry binds a placeholder the path
    /// carries; both directions refuse under one code.
    #[test]
    fn routes_refuse_send_paths_and_path_parameters_that_disagree() {
        let send_with = |path: Option<&str>, parameters: &[(&str, &str)]| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(to_parameters) = &mut to.parameters {
                    to_parameters.path = path.map(str::to_string);
                    to_parameters.path_parameters = parameters
                        .iter()
                        .map(|(name, language)| {
                            (
                                name.to_string(),
                                Expression::Constant(serde_json::json!(language)),
                            )
                        })
                        .collect();
                }
            }
            step
        };
        let route_with = |step: Step| {
            let route = RouteDefinition {
                id: local("fetch-case"),
                from: RouteFrom {
                    uri: direct("fetch-case"),
                },
                steps: vec![step],
            };
            let pack = pack_builder(vec![oauth_endpoint()], vec![route]);
            check_routes(&pack, &project_builder(&pack))
        };
        // A placeholder with no binding refuses at the path member.
        let findings = route_with(send_with(Some("/v2/cases/{{caseId}}"), &[]));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RoutePathParameterMismatch.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/path"
        );
        // A binding with no placeholder refuses at the map member.
        let findings = route_with(send_with(Some("/v2/cases"), &[("ghost", "x")]));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RoutePathParameterMismatch.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/pathParameters"
        );
        // A matched pair is clean, and an optional placeholder may stay
        // unbound.
        assert_clean(route_with(send_with(
            Some("/v2/cases/{{caseId}}"),
            &[("caseId", "x")],
        )));
        assert_clean(route_with(send_with(Some("/v2/cases/{{?filter}}"), &[])));
        // A facade-style single-brace placeholder never binds in the pack
        // layer, bound or not: `pathParameters` answers the `{{name}}`
        // form only, so the path member refuses.
        let findings = route_with(send_with(Some("/v2/cases/{caseId}"), &[]));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RoutePathParameterMismatch.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/path"
        );
        let findings = route_with(send_with(Some("/v2/cases/{caseId}"), &[("caseId", "x")]));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RoutePathParameterMismatch.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/path"
        );
        // A single-brace token refuses wherever it sits, whole segment or
        // not: the pack layer binds `{{name}}` only, and a brace on the
        // wire is never what the author meant.
        let findings = route_with(send_with(Some("/v2/cases/a{b}c"), &[]));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::RoutePathParameterMismatch.code()
        );
        assert_eq!(
            findings[0].path,
            "/routes/fetch-case/steps/0/parameters/path"
        );
    }

    // ----- header hygiene -----

    /// `is_route_unwritable_header_name` is the one predicate over the
    /// reserved names, the engine-owned prefixes, and the facade inputs:
    /// every name a route may neither set nor remove refuses, compared
    /// without case, by the reserved `proxy-` prefix rule, and by the
    /// port table's write rule over both engine prefixes (`Camel` and
    /// `Adapter`); a route-owned header stays writable.
    #[test]
    fn route_unwritable_header_names() {
        for name in [
            "Authorization",
            "Expect",
            "Proxy-Authorization",
            "Proxy-Session",
            "Set-Cookie",
            "CamelSplitIndex",
            "CamelHttpResponseCode",
            "camelcreatedexception",
            "AdapterFoo",
            "adapternextcontinuation",
            "ADAPTER-SUMMARY",
            "recordId",
            "pageSize",
            "Idempotency-Key",
        ] {
            assert!(
                is_route_unwritable_header_name(name),
                "{name} is route-unwritable"
            );
        }
        for name in [
            "X-Custom-Trace",
            "scratch",
            "ETag",
            "Accept",
            "adapt",
            "adaptation",
            "adaptable",
        ] {
            assert!(
                !is_route_unwritable_header_name(name),
                "{name} stays writable"
            );
        }
    }

    #[test]
    fn collection_metadata_is_exchange_property_only() {
        for name in [
            "CamelSplitIndex",
            "CamelSplitSize",
            "CamelSplitComplete",
            "CamelSplitResult",
            "CamelLoopIndex",
            "CamelLoopSize",
        ] {
            assert!(is_engine_exchange_property_name(name), "{name}");
            assert!(is_route_unwritable_property_name(name), "{name}");
            assert!(
                !ENGINE_HEADERS.contains(&name.to_ascii_lowercase().as_str()),
                "{name} is not a known header"
            );
        }
        assert!(
            !is_engine_exchange_property_name("camelsplitindex"),
            "exchange properties have no case-folded alias"
        );
    }

    /// A `setHeader` names no credential, cookie, host, hop-by-hop,
    /// engine, or facade-input header, and a `header` expression reads
    /// only a facade input, an engine-placed header, a response header an
    /// endpoint allowlist declares, or a header an earlier step of the
    /// same body set.
    #[test]
    fn header_writes_and_reads_stay_bounded() {
        let route = |steps: Vec<Step>| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        };
        let set = |name: &str, value: Expression| {
            Step::SetHeader(SetHeaderStep {
                name: name.to_string(),
                value,
            })
        };
        let read = |name: &str| Expression::Header(name.to_string());
        let check = |steps: Vec<Step>, endpoint_headers: &[&str]| {
            let mut endpoint = oauth_endpoint();
            endpoint.response_headers = UniqueList::new(
                endpoint_headers
                    .iter()
                    .map(|header| id(header))
                    .collect::<Vec<_>>(),
            )
            .expect("unique");
            let pack = pack_builder(vec![endpoint], vec![route(steps)]);
            check_routes(&pack, &project_builder(&pack))
        };

        // Credential, cookie, host, hop-by-hop, engine, and facade
        // headers refuse as writes, under one code. `Expect` joins them
        // through the single RESERVED_HEADER_NAMES list; both engine
        // prefixes refuse whole, not by the known names.
        for name in [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Host",
            "Transfer-Encoding",
            "Connection",
            "Expect",
            "CamelHttpResponseCode",
            "AdapterFoo",
            "recordId",
        ] {
            let findings = check(vec![set(name, read("recordType"))], &[]);
            assert_has(&findings, CheckCode::RouteReservedHeaderName);
        }
        // Removals answer to the same rule.
        let findings = check(vec![Step::RemoveHeader("Expect".to_string())], &[]);
        assert_has(&findings, CheckCode::RouteReservedHeaderName);
        let findings = check(vec![Step::RemoveHeader("scratch".to_string())], &[]);
        assert!(
            !codes(&findings).contains(&CheckCode::RouteReservedHeaderName.code()),
            "a route-owned header removes cleanly: {:?}",
            codes(&findings)
        );
        // A step may set a header the pack defines.
        let findings = check(
            vec![
                set("scratch", read("recordType")),
                Step::SetBody(read("scratch")),
            ],
            &[],
        );
        assert!(
            !codes(&findings).contains(&CheckCode::RouteReservedHeaderName.code()),
            "a pack-defined header sets cleanly: {:?}",
            codes(&findings)
        );

        // A read answers to the facade inputs and the engine headers.
        let findings = check(vec![set("scratch", read("recordId"))], &[]);
        assert_clean(findings);
        let findings = check(vec![set("scratch", read("CamelSplitIndex"))], &[]);
        assert_has(&findings, CheckCode::RouteUnknownHeader);
        let findings = check(
            vec![Step::SetBody(Expression::ExchangeProperty(
                "CamelSplitIndex".to_string(),
            ))],
            &[],
        );
        assert_clean(findings);

        for step in [
            Step::SetProperty(SetPropertyStep {
                name: "CamelSplitIndex".to_string(),
                value: Expression::Constant(serde_json::json!(0)),
            }),
            Step::RemoveProperty("CamelLoopIndex".to_string()),
        ] {
            assert_has(
                &check(vec![step], &[]),
                CheckCode::RouteReservedPropertyName,
            );
        }

        // A read answers to a response allowlist any endpoint declares.
        let findings = check(vec![set("scratch", read("etag"))], &["ETag"]);
        assert_clean(findings);

        // A read of a header nothing places refuses, at the step, and a
        // read before the step that sets it refuses too.
        let findings = check(vec![set("scratch", read("ghost"))], &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::RouteUnknownHeader.code());
        assert_eq!(findings[0].path, "/routes/fetch-case/steps/0");

        let findings = check(
            vec![
                Step::SetBody(read("scratch")),
                set("scratch", read("recordType")),
            ],
            &[],
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::RouteUnknownHeader.code());
    }

    // ----- header names and query keys -----

    /// A header name is an RFC 9110 token at every position: a
    /// `setHeader` name and an endpoint `responseHeaders` entry refuse
    /// anything else.
    #[test]
    fn header_names_are_rfc_9110_tokens() {
        let route = |steps: Vec<Step>| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        };
        let set = |name: &str| {
            Step::SetHeader(SetHeaderStep {
                name: name.to_string(),
                value: Expression::Header("recordId".to_string()),
            })
        };
        let check = |steps: Vec<Step>| {
            let pack = pack_builder(vec![oauth_endpoint()], vec![route(steps)]);
            check_routes(&pack, &project_builder(&pack))
        };
        // A space, an equals sign, and an empty name are not tokens.
        for name in ["Content Type", "a=b", ""] {
            let findings = check(vec![set(name)]);
            assert_has(&findings, CheckCode::RouteInvalidHeaderName);
        }
        // A valid token that nothing reserves sets cleanly.
        assert_clean(check(vec![set("X-Custom-Trace")]));

        // The same rule holds for the endpoint response allowlist.
        let mut endpoint = oauth_endpoint();
        endpoint.response_headers = UniqueList::new(vec![id("not a token")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_has(&findings, CheckCode::PackInvalidHeaderName);
        let mut endpoint = oauth_endpoint();
        endpoint.response_headers = UniqueList::new(vec![id("ETag")]).expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));
    }

    /// A `static-api-key` endpoint keeps custom Authorization-like header
    /// names but refuses the reserved names, Cookie and Host among them,
    /// and its header name is an RFC 9110 token.
    #[test]
    fn api_key_header_names_refuse_the_reserved_names() {
        let check = |header_name: &str| {
            let mut endpoint = oauth_endpoint();
            endpoint.authentication = EndpointAuthentication::StaticApiKey {
                header_name: header_name.to_string(),
            };
            check_pack(&pack_builder(vec![endpoint], vec![]))
        };
        for name in ["Cookie", "Host", "Authorization", "Proxy-Session"] {
            assert_has(&check(name), CheckCode::PackReservedHeaderName);
        }
        assert_has(&check("not a token"), CheckCode::PackInvalidHeaderName);
        // A custom Authorization-like name passes cleanly.
        assert_clean(check("X-Authorization"));
    }

    /// The `requestHeaders` allowlist follows the same header allowlist rules as the
    /// response list: RFC 9110 token names, the never-allowlistable
    /// reserved set, and the endpoint's own api-key header name refused
    /// in either list.
    #[test]
    fn request_header_allowlists_follow_the_header_rules() {
        // Ordinary request headers a send may want upstream.
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers =
            UniqueList::new(vec![id("Accept"), id("Prefer"), id("If-None-Exist")]).expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));

        // A non-token name refuses at the requestHeaders member.
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers = UniqueList::new(vec![id("not a token")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(findings[0].code, CheckCode::PackInvalidHeaderName.code());
        assert_eq!(findings[0].path, "/endpoints/0/requestHeaders/0");

        // Reserved names, including the hop-by-hop Proxy-* prefix,
        // refuse at the requestHeaders member.
        for name in ["Cookie", "Set-Cookie", "Host", "Proxy-Session"] {
            let mut endpoint = oauth_endpoint();
            endpoint.request_headers = UniqueList::new(vec![id(name)]).expect("unique");
            let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
            assert_eq!(findings[0].code, CheckCode::PackReservedHeaderName.code());
            assert_eq!(findings[0].path, "/endpoints/0/requestHeaders/0");
        }

        // The endpoint's own api-key header name is never allowlistable,
        // compared without case, in either list.
        let api_key_endpoint = || {
            let mut endpoint = oauth_endpoint();
            endpoint.authentication = EndpointAuthentication::StaticApiKey {
                header_name: "X-Api-Key".to_string(),
            };
            endpoint
        };
        let mut endpoint = api_key_endpoint();
        endpoint.request_headers = UniqueList::new(vec![id("x-api-key")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(findings[0].code, CheckCode::PackReservedHeaderName.code());
        assert_eq!(findings[0].path, "/endpoints/0/requestHeaders/0");
        let mut endpoint = api_key_endpoint();
        endpoint.response_headers = UniqueList::new(vec![id("X-Api-Key")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(findings[0].code, CheckCode::PackReservedHeaderName.code());
        assert_eq!(findings[0].path, "/endpoints/0/responseHeaders/0");
        // A different endpoint listing the same name is fine.
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers = UniqueList::new(vec![id("X-Api-Key")]).expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));
    }

    /// The allowlists refuse what the runtime's filter build refuses, so
    /// a pack that passes check never fails at load: in
    /// `responseHeaders` the facade inputs and every `Camel`-prefixed
    /// engine header join the reserved names, and on both sides the
    /// names the platform transport never carries on that side refuse
    /// under their own code.
    #[test]
    fn allowlists_refuse_the_engine_and_transport_names() {
        // responseHeaders: a facade input and the engine prefix refuse
        // under the reserved code.
        for name in [
            "recordId",
            "pageSize",
            "CamelDuplicateMessage",
            "camelIPAddress",
        ] {
            let mut endpoint = oauth_endpoint();
            endpoint.response_headers = UniqueList::new(vec![id(name)]).expect("unique");
            let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
            assert_eq!(
                findings[0].code,
                CheckCode::PackReservedHeaderName.code(),
                "at {name}"
            );
            assert_eq!(findings[0].path, "/endpoints/0/responseHeaders/0");
        }
        // responseHeaders: names the transport never copies refuse.
        for name in ["WWW-Authenticate", "Via", "Server", "X-Api-Key"] {
            let mut endpoint = oauth_endpoint();
            endpoint.response_headers = UniqueList::new(vec![id(name)]).expect("unique");
            let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
            assert_eq!(
                findings[0].code,
                CheckCode::PackTransportRefusedHeader.code(),
                "at {name}"
            );
            assert_eq!(findings[0].path, "/endpoints/0/responseHeaders/0");
        }
        // requestHeaders: names the transport never sends refuse.
        for name in [
            "Content-Type",
            "Accept-Encoding",
            "Forwarded",
            "X-Forwarded-For",
        ] {
            let mut endpoint = oauth_endpoint();
            endpoint.request_headers = UniqueList::new(vec![id(name)]).expect("unique");
            let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
            assert_eq!(
                findings[0].code,
                CheckCode::PackTransportRefusedHeader.code(),
                "at {name}"
            );
            assert_eq!(findings[0].path, "/endpoints/0/requestHeaders/0");
        }
        // The names each side carries stay clean: `Content-Type` on the
        // response and the facade inputs on the request included.
        let mut endpoint = oauth_endpoint();
        endpoint.response_headers =
            UniqueList::new(vec![id("ETag"), id("Content-Type")]).expect("unique");
        endpoint.request_headers =
            UniqueList::new(vec![id("Accept"), id("Idempotency-Key")]).expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));
    }

    /// A repeat the reader cannot see, compared without case, refuses
    /// under its own code at the repeat's position, on either side: the
    /// reader's `uniqueItems` compares exactly, the wire compares
    /// without case.
    #[test]
    fn allowlists_refuse_a_case_only_repeat() {
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers = UniqueList::new(vec![id("ETag"), id("etag")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(
            findings[0].code,
            CheckCode::PackDuplicateHeaderName.code(),
            "{:?}",
            findings
        );
        assert_eq!(findings[0].path, "/endpoints/0/requestHeaders/1");

        let mut endpoint = oauth_endpoint();
        endpoint.response_headers =
            UniqueList::new(vec![id("ETag"), id("If-None-Match"), id("etag")]).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(
            findings[0].code,
            CheckCode::PackDuplicateHeaderName.code(),
            "{:?}",
            findings
        );
        assert_eq!(findings[0].path, "/endpoints/0/responseHeaders/2");
        assert_eq!(findings.len(), 1, "one repeat, one finding: {:?}", findings);

        // Distinct names, whatever their case, stay clean.
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers =
            UniqueList::new(vec![id("ETag"), id("If-None-Match")]).expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));
    }

    /// An allowlist over the transport's 32-name bound refuses at the
    /// first entry past it, under its own code, where the runtime's
    /// filter build refuses too; the bound is the platform constant, not a copy.
    #[test]
    fn allowlists_refuse_the_transport_header_bound() {
        let names = || {
            (0..MAX_DESTINATION_REQUEST_HEADERS + 1)
                .map(|number| id(&format!("x-case-header-{number}")))
                .collect::<Vec<_>>()
        };
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers = UniqueList::new(names()).expect("unique");
        let findings = check_pack(&pack_builder(vec![endpoint], vec![]));
        assert_eq!(findings.len(), 1, "{:?}", findings);
        assert_eq!(findings[0].code, CheckCode::PackTooManyHeaders.code());
        assert_eq!(
            findings[0].path,
            format!("/endpoints/0/requestHeaders/{MAX_DESTINATION_REQUEST_HEADERS}")
        );

        // The bound is per list: 32 entries on each side stay clean.
        let mut endpoint = oauth_endpoint();
        endpoint.request_headers = UniqueList::new(
            (0..MAX_DESTINATION_REQUEST_HEADERS)
                .map(|number| id(&format!("x-case-header-{number}")))
                .collect::<Vec<_>>(),
        )
        .expect("unique");
        endpoint.response_headers = UniqueList::new(
            (0..MAX_DESTINATION_REQUEST_HEADERS)
                .map(|number| id(&format!("x-case-echo-{number}")))
                .collect::<Vec<_>>(),
        )
        .expect("unique");
        assert_clean(check_pack(&pack_builder(vec![endpoint], vec![])));
    }

    /// A route never reads or writes an endpoint's `static-api-key` header name:
    /// the credential injector owns it after the filter, so a
    /// `setHeader` or `removeHeader` naming it refuses under
    /// `RouteReservedHeaderName`, compared without case.
    #[test]
    fn routes_refuse_using_an_api_key_header_name() {
        let route = |steps: Vec<Step>| RouteDefinition {
            id: local("fetch-case"),
            from: RouteFrom {
                uri: direct("fetch-case"),
            },
            steps,
        };
        let api_key_pack = |steps: Vec<Step>| {
            let mut endpoint = oauth_endpoint();
            endpoint.authentication = EndpointAuthentication::StaticApiKey {
                header_name: "X-Api-Key".to_string(),
            };
            pack_builder(vec![endpoint], vec![route(steps)])
        };
        let pack = api_key_pack(vec![Step::SetHeader(SetHeaderStep {
            name: "x-api-key".to_string(),
            value: Expression::Header("recordType".to_string()),
        })]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteReservedHeaderName,
        );
        let pack = api_key_pack(vec![Step::RemoveHeader("X-Api-Key".to_string())]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteReservedHeaderName,
        );
        let convert = |name: &str, to_name: Option<&str>| {
            Step::ConvertHeaderTo(ConvertStep {
                r#type: "codeMap:statuses".to_owned(),
                name: Some(name.to_owned()),
                to_name: to_name.map(str::to_owned),
                mandatory: None,
            })
        };
        let pack = api_key_pack(vec![convert("x-api-key", Some("scratch"))]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteReservedHeaderName,
        );
        let pack = api_key_pack(vec![convert("scratch", Some("X-Api-Key"))]);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteReservedHeaderName,
        );
        // Without a static-api-key endpoint the name stays route-owned.
        let pack = pack_builder(
            vec![oauth_endpoint()],
            vec![route(vec![Step::RemoveHeader("X-Api-Key".to_string())])],
        );
        assert!(
            !codes(&check_routes(&pack, &project_builder(&pack)))
                .contains(&CheckCode::RouteReservedHeaderName.code()),
            "a pack without an api-key endpoint leaves the name writable: {:?}",
            codes(&check_routes(&pack, &project_builder(&pack)))
        );
    }

    /// A query key is the upstream's wire name: `_format` and
    /// `filter[region]` pass; a key with an unescaped `=` or `&`, or one
    /// longer than 128 bytes, refuses.
    #[test]
    fn query_keys_are_upstream_wire_names() {
        let send = |query: std::collections::BTreeMap<String, Expression>| {
            let mut step = to_get("case-api");
            if let Step::To(to) = &mut step {
                if let Some(parameters) = &mut to.parameters {
                    parameters.query = query
                        .into_iter()
                        .map(|(key, value)| (id(&key), value))
                        .collect();
                }
            }
            step
        };
        let check = |query: std::collections::BTreeMap<String, Expression>| {
            let pack = pack_builder(
                vec![oauth_endpoint()],
                vec![RouteDefinition {
                    id: local("fetch-page"),
                    from: RouteFrom {
                        uri: direct("fetch-page"),
                    },
                    steps: vec![send(query)],
                }],
            );
            check_routes(&pack, &project_builder(&pack))
        };
        // Upstream wire names pass.
        assert_clean(check(BTreeMap::from([
            (
                "_format".to_string(),
                Expression::Constant(serde_json::json!("json")),
            ),
            (
                "filter[region]".to_string(),
                Expression::Constant(serde_json::json!("north")),
            ),
        ])));
        // An unescaped `=` or `&` refuses.
        for key in ["a=b", "a&b"] {
            let findings = check(BTreeMap::from([(
                key.to_string(),
                Expression::Constant(serde_json::json!("x")),
            )]));
            assert_has(&findings, CheckCode::RouteInvalidQueryKey);
        }
        // A key longer than 128 bytes refuses.
        let long = "k".repeat(129);
        let findings = check(BTreeMap::from([(
            long,
            Expression::Constant(serde_json::json!("x")),
        )]));
        assert_has(&findings, CheckCode::RouteInvalidQueryKey);
    }

    // ----- fixture checks -----

    /// One recorded exchange against the pack endpoint, and the facade
    /// request entry shape every fixture test composes from.
    fn recorded_exchange(endpoint: &str, token_request: bool) -> RecordedExchange {
        RecordedExchange {
            request: RecordedRequest {
                endpoint: id(endpoint),
                token_request,
                method: HttpMethod::Get,
                path: "/v2/cases/person/123".to_string(),
                query: None,
                headers: RecordedHeaders::new(),
                body: None,
            },
            response: RecordedResponse {
                status: BoundedU32::new(200).expect("a status"),
                headers: RecordedHeaders::new(),
                body: None,
                raw_body_base64: None,
            },
        }
    }

    fn recorded_entry(operation: &str, expected: ExpectedFacade) -> FixtureEntry {
        FixtureEntry {
            facade_request: crate::fixture::RecordedFacadeRequest {
                operation: id(operation),
                path: "/cases/person/123".to_string(),
                query: None,
                headers: RecordedHeaders::new(),
                body: None,
            },
            upstream: vec![recorded_exchange("case-api", false)],
            expected,
        }
    }

    fn success_expectation() -> ExpectedFacade {
        ExpectedFacade::Response {
            status: BoundedU32::new(200).expect("a status"),
            headers: RecordedHeaders::new(),
            body: None,
        }
    }

    #[test]
    fn fixtures_accept_declared_intercepts_and_entries() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let fixture = AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts: vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            entries: vec![recorded_entry("cases-find", success_expectation())],
        };
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&fixture);
        assert_clean(check_fixtures(&ws));
    }

    /// An entry's operation is the facade-side primary key: it
    /// must be a profile operation the project binds to a route. Unknown
    /// and known-but-unbound operations are each refused, with distinct
    /// value-free messages under one code.
    #[test]
    fn fixtures_refuse_entries_whose_operation_the_deployment_cannot_exercise() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        let fixture = |op: &str| AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts: vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            entries: vec![recorded_entry(op, success_expectation())],
        };

        // Known to the profile but bound by no route: refused.
        let unbound = fixture("cases-find");
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&unbound);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::FixtureUnknownOperation.code());
        assert_eq!(
            findings[0].path,
            "/fixtures/0/entries/0/facadeRequest/operation"
        );

        // Unknown to the profile: refused with the same code.
        let unknown = fixture("cases-missing");
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&unknown);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::FixtureUnknownOperation.code());

        // A binding to a route makes the operation exercisable: passes.
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let bound = fixture("cases-find");
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&bound);
        assert_clean(check_fixtures(&ws));
    }

    /// A problem expectation resolves against the profile's declared
    /// problems by class and code: a declared root covers its branch
    /// (the same `is_within` rule the totality check applies), a code no
    /// declared problem carries refuses, and a class no problem carrying
    /// the code covers refuses (addendum C, G-FIXTURES).
    #[test]
    fn fixtures_resolve_the_expected_problem_against_the_profile() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let class = |name: &str| {
            crate::model::ErrorClass::from_class(name).expect("a class of the hierarchy")
        };
        let fixture = |class: crate::model::ErrorClass, code: &str| AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts: vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            entries: vec![recorded_entry(
                "cases-find",
                ExpectedFacade::Problem {
                    class,
                    code: id(code),
                },
            )],
        };
        let findings_of = |fixture: &AdapterFixture| {
            let mut ws = workspace(&profile, &pack, &project);
            ws.fixtures = std::slice::from_ref(fixture);
            check_fixtures(&ws)
        };

        // A code no declared problem carries refuses, at the expectation.
        let undeclared = fixture(class("upstream"), "cases.smashed");
        let findings = findings_of(&undeclared);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::FixtureUnknownProblemCode.code()
        );
        assert_eq!(findings[0].path, "/fixtures/0/entries/0/expected");

        // A declared code whose classes do not cover the expected class
        // refuses with the same code.
        let uncovered = fixture(class("validation"), "cases.upstream");
        let findings = findings_of(&uncovered);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            CheckCode::FixtureUnknownProblemCode.code()
        );

        // A class a declared root covers resolves; so does the exact
        // class, and a response expectation is not the check's concern.
        let branch = fixture(class("upstream.connection"), "cases.upstream");
        assert!(findings_of(&branch).is_empty());
        let root = fixture(class("upstream"), "cases.upstream");
        assert!(findings_of(&root).is_empty());
        let response = AdapterFixture {
            entries: vec![recorded_entry("cases-find", success_expectation())],
            ..root
        };
        assert!(findings_of(&response).is_empty());
    }

    /// An entry that records no upstream exchange replays nothing: it is
    /// refused at its upstream list (G-FIXTURES: several exchanges per
    /// entry, at least one).
    #[test]
    fn fixtures_refuse_entries_without_upstream_exchanges() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let mut entry = recorded_entry("cases-find", success_expectation());
        entry.upstream = Vec::new();
        let fixture = AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts: vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            entries: vec![entry],
        };
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&fixture);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::FixtureEmptyUpstream.code());
        assert_eq!(findings[0].path, "/fixtures/0/entries/0/upstream");
    }

    /// Every recorded exchange must be answerable by an intercept the
    /// suite declares: an endpoint intercept answers ordinary sends, a
    /// token intercept answers token requests, and neither answers the
    /// other kind.
    #[test]
    fn fixtures_refuse_exchanges_no_intercept_answers() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let fixture = |intercepts: Vec<Intercept>, exchange: RecordedExchange| AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts,
            entries: vec![FixtureEntry {
                upstream: vec![exchange],
                ..recorded_entry("cases-find", success_expectation())
            }],
        };
        let mut ws = workspace(&profile, &pack, &project);

        // An ordinary send with no endpoint intercept: refused.
        let token_only = fixture(
            vec![Intercept::TokenEndpoint {
                endpoint: id("case-api"),
            }],
            recorded_exchange("case-api", false),
        );
        ws.fixtures = std::slice::from_ref(&token_only);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::FixtureUncoveredExchange.code());
        assert_eq!(
            findings[0].path,
            "/fixtures/0/entries/0/upstream/0/request/endpoint"
        );

        // A token request with no token intercept: refused.
        let endpoint_only = fixture(
            vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            recorded_exchange("case-api", true),
        );
        ws.fixtures = std::slice::from_ref(&endpoint_only);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, CheckCode::FixtureUncoveredExchange.code());

        // The matching intercept kind answers each: clean.
        let ordinary = fixture(
            vec![Intercept::Endpoint {
                endpoint: id("case-api"),
            }],
            recorded_exchange("case-api", false),
        );
        ws.fixtures = std::slice::from_ref(&ordinary);
        assert_clean(check_fixtures(&ws));
        let token = fixture(
            vec![Intercept::TokenEndpoint {
                endpoint: id("case-api"),
            }],
            recorded_exchange("case-api", true),
        );
        ws.fixtures = std::slice::from_ref(&token);
        assert_clean(check_fixtures(&ws));
    }

    /// Credential material never travels in a recording (fixtures never see tokens or secrets, and replay runs without a
    /// credential): reserved header names and the endpoint's own api-key
    /// header are refused on recorded requests and responses both, and a
    /// token request records no body, because replay has no secret to put
    /// in one. A synthetic token in a recorded token RESPONSE stays
    /// allowed: it is the reply replay answers with, never a credential
    /// the engine presents.
    #[test]
    fn fixtures_refuse_recorded_credential_material() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let mut api_key_endpoint = oauth_endpoint();
        api_key_endpoint.authentication = EndpointAuthentication::StaticApiKey {
            header_name: "X-Api-Key".to_string(),
        };
        let pack = pack_builder(vec![api_key_endpoint], vec![]);
        let mut project = project_builder(&pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("fetch-case"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(1).expect("budget"),
        }])
        .expect("unique");
        let base = || AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Captured {
                reference: "staging".to_string(),
            },
            intercepts: vec![
                Intercept::Endpoint {
                    endpoint: id("case-api"),
                },
                Intercept::TokenEndpoint {
                    endpoint: id("case-api"),
                },
            ],
            entries: vec![recorded_entry("cases-find", success_expectation())],
        };
        // A reserved request header, the endpoint's own api-key header
        // (case-insensitively), and a reserved response header each
        // refuse at the recorded header that carries them.
        for (header, value, on_response, pointer) in [
            (
                "authorization",
                "Bearer recorded",
                false,
                "/fixtures/0/entries/0/upstream/0/request/headers/authorization",
            ),
            (
                "x-api-key",
                "recorded-key",
                false,
                "/fixtures/0/entries/0/upstream/0/request/headers/x-api-key",
            ),
            (
                "set-cookie",
                "sid=recorded",
                true,
                "/fixtures/0/entries/0/upstream/0/response/headers/set-cookie",
            ),
        ] {
            let mut fixture = base();
            let exchange = &mut fixture.entries[0].upstream[0];
            let headers = if on_response {
                &mut exchange.response.headers
            } else {
                &mut exchange.request.headers
            };
            headers.insert(header.to_string(), value.to_string());
            let mut ws = workspace(&profile, &pack, &project);
            ws.fixtures = std::slice::from_ref(&fixture);
            let findings = check_fixtures(&ws);
            assert_eq!(findings.len(), 1, "{header}: {findings:?}");
            assert_eq!(
                findings[0].code,
                CheckCode::FixtureCredentialRecorded.code(),
                "{header}"
            );
            assert_eq!(findings[0].path, pointer, "{header}");
        }

        // A body on a token request records credential material by
        // construction: replay runs without a credential, so there is no
        // secret to fill it from.
        let mut fixture = base();
        fixture.entries[0].upstream[0].request.token_request = true;
        fixture.entries[0].upstream[0].request.body = Some(crate::fixture::RecordedBody(
            serde_json::json!({"grant_type": "client_credentials"}),
        ));
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&fixture);
        let findings = check_fixtures(&ws);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].code,
            CheckCode::FixtureCredentialRecorded.code()
        );
        assert_eq!(
            findings[0].path,
            "/fixtures/0/entries/0/upstream/0/request/body"
        );

        // A synthetic token in the recorded token response stays allowed.
        let mut fixture = base();
        fixture.entries[0].upstream[0].request.token_request = true;
        fixture.entries[0].upstream[0].response.body =
            Some(crate::fixture::RecordedBody(serde_json::json!({
                "access_token": "synthetic-replay-token"
            })));
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&fixture);
        assert!(check_fixtures(&ws).is_empty());
    }

    /// The workspace check derives every envelope once, independent of
    /// fixtures: a zero-fixture workspace with a malformed problem
    /// envelope refuses under the profile-level code (addendum D), and a
    /// well-formed one adds no derivation finding.
    #[test]
    fn the_workspace_check_derives_envelopes_without_fixtures() {
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);

        let mut broken = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        broken.problem_envelope = EnvelopeTemplate(r#"{"code": "{{problemCode}}""#.to_string());
        let ws = workspace(&broken, &pack, &project);
        let findings = check_workspace(&ws);
        assert_has(&findings, CheckCode::ProfileProblemEnvelopeUncompilable);

        // The envelope is a JSON template, never another syntax: an XML
        // problem envelope refuses under the same code.
        let mut xml = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        xml.problem_envelope = EnvelopeTemplate(r#"<code>{{problemCode}}</code>"#.to_string());
        let ws = workspace(&xml, &pack, &project);
        assert_has(
            &check_workspace(&ws),
            CheckCode::ProfileProblemEnvelopeUncompilable,
        );
        assert_eq!(
            codes(&findings)
                .iter()
                .filter(|code| **code == CheckCode::ProfileProblemEnvelopeUncompilable.code())
                .count(),
            1
        );

        let ws = workspace(&profile, &pack, &project);
        let findings = check_workspace(&ws);
        assert!(!codes(&findings).contains(&CheckCode::ProfileProblemEnvelopeUncompilable.code()));
        assert!(!codes(&findings).contains(&CheckCode::ProfileResponseEnvelopeUncompilable.code()));
    }

    #[test]
    fn fixtures_refuse_unknown_intercepts_and_entries() {
        let profile = profile_builder(vec![]);
        let pack = pack_builder(vec![oauth_endpoint()], vec![]);
        let project = project_builder(&pack);
        let fixture = AdapterFixture {
            id: local("case-api-fixtures"),
            pack: id("case-api-pack"),
            upstream_version: "2.7".to_string(),
            provenance: FixtureProvenance::Documented {
                reference: "handbook".to_string(),
            },
            intercepts: vec![
                Intercept::Endpoint {
                    endpoint: id("not-in-pack"),
                },
                Intercept::TokenEndpoint {
                    endpoint: id("case-api"),
                },
            ],
            entries: vec![FixtureEntry {
                upstream: vec![recorded_exchange("also-missing", false)],
                ..recorded_entry("cases-find", success_expectation())
            }],
        };
        let mut ws = workspace(&profile, &pack, &project);
        ws.fixtures = std::slice::from_ref(&fixture);
        let findings = check_fixtures(&ws);
        assert_has(&findings, CheckCode::FixtureUnknownIntercept);
        assert_has(&findings, CheckCode::FixtureUnknownEndpoint);
        // The token-endpoint intercept of a declared endpoint passes.
        assert_eq!(
            codes(&findings)
                .iter()
                .filter(|code| **code == CheckCode::FixtureUnknownIntercept.code())
                .count(),
            1
        );
    }

    // ----- direct graph depth -----

    #[test]
    fn routes_refuse_a_direct_chain_past_the_bounded_depth() {
        let hops = MAX_DIRECT_DEPTH + 2;
        let mut routes = Vec::new();
        for index in 0..hops {
            let id_text = format!("hop{index}");
            let steps = if index + 1 < hops {
                vec![Step::Enrich(EnrichStep {
                    uri: direct(&format!("hop{}", index + 1)),
                    aggregation_strategy: None,
                    aggregate_on_exception: false,
                    parameters: None,
                })]
            } else {
                vec![]
            };
            routes.push(RouteDefinition {
                id: local(&id_text),
                from: RouteFrom {
                    uri: direct(&id_text),
                },
                steps,
            });
        }
        let pack = pack_builder(vec![], routes);
        assert_has(
            &check_routes(&pack, &project_builder(&pack)),
            CheckCode::RouteDirectDepthExceeded,
        );
    }

    /// A chain within the bounded depth passes; the composed workspace
    /// check runs every check at once.
    #[test]
    fn a_chain_within_depth_passes_the_whole_workspace() {
        let hops = 3;
        let mut routes = Vec::new();
        for index in 0..hops {
            let id_text = format!("hop{index}");
            let steps = if index + 1 < hops {
                vec![Step::Enrich(EnrichStep {
                    uri: direct(&format!("hop{}", index + 1)),
                    aggregation_strategy: None,
                    aggregate_on_exception: false,
                    parameters: None,
                })]
            } else {
                vec![to_get("case-api")]
            };
            routes.push(RouteDefinition {
                id: local(&id_text),
                from: RouteFrom {
                    uri: direct(&id_text),
                },
                steps,
            });
        }
        let profile = profile_builder(vec![operation("cases-find", HttpMethod::Get)]);
        let pack = pack_builder(vec![oauth_endpoint()], routes);
        let mut project = project_builder(&pack);
        project.access_profiles = UniqueIdList::new(Vec::new()).expect("empty");
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: id("hop2"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(5).expect("budget"),
        }])
        .expect("unique");
        let ws = workspace(&profile, &pack, &project);
        assert_clean(check_workspace(&ws));
    }

    /// A pack built from its wire form, so job-surface fixtures stay
    /// readable.
    fn job_pack(json: &str) -> AdapterPack {
        serde_json::from_str(json).expect("pack")
    }

    fn bound_project(pack: &AdapterPack, route: &str) -> AdapterProject {
        let mut project = project_builder(pack);
        project.bindings = UniqueIdList::new(vec![Binding {
            async_completion: None,
            id: local("find-cases"),
            operation: id("cases-find"),
            record_type: local("case"),
            route: ExternalId::new(route).expect("route"),
            filters: UniqueList::new(Vec::new()).expect("unique"),
            maximum_upstream_calls: BoundedU64::<1, 100_000>::new(5).expect("budget"),
        }])
        .expect("unique");
        project
    }

    fn has_job_code(findings: &[Diagnostic], code: JobCode) -> bool {
        findings.iter().any(|finding| finding.code == code.code())
    }

    /// One ordinary source route over HTTP, built from its wire form so the
    /// source-route admission tests exercise the same authored shape that a
    /// pack reader supplies to the public checks.
    fn source_route_http_pack(steps: serde_json::Value) -> AdapterPack {
        serde_json::from_value(serde_json::json!({
            "id": "source-pack",
            "version": "1",
            "testedVersions": [],
            "endpoints": [{
                "id": "provider",
                "component": "http",
                "authentication": { "type": "none" },
                "attemptTimeoutMilliseconds": 10000,
                "maximumResponseBytes": 1048576,
                "operations": [{ "id": "lookup", "safeUpstream": true }]
            }],
            "sourceRoutes": [{
                "id": "source-lookup",
                "scan": "finite",
                "nextRecovery": "exact-replay",
                "edits": "ordered",
                "steps": steps
            }]
        }))
        .expect("source pack")
    }

    /// A source route is a public route entry point, so an HTTP send nested
    /// under an EIP still declares exactly one destination form. The public
    /// workspace admission must surface the same value-free route finding as
    /// a facade-authored body.
    #[test]
    fn nested_source_http_send_requires_a_path_or_http_uri() {
        let pack = source_route_http_pack(serde_json::json!([{
            "filter": {
                "constant": true,
                "steps": [{
                    "to": {
                        "uri": "http:provider",
                        "parameters": { "httpMethod": "GET", "operation": "lookup" }
                    }
                }]
            }
        }]));
        let project = project_builder(&pack);
        let findings = check_routes(&pack, &project);
        assert_has(&findings, CheckCode::RouteHttpUriMembers);
        assert!(
            findings.iter().any(|finding| {
                finding.path == "/sourceRoutes/0/steps/0/steps/0/parameters/path"
            }),
            "the missing destination points at the nested source send: {findings:?}"
        );

        let profile = profile_builder(Vec::new());
        assert_has(
            &check_workspace(&workspace(&profile, &pack, &project)),
            CheckCode::RouteHttpUriMembers,
        );
    }

    /// Omitting the whole parameters object does not exempt an HTTP `to` or
    /// `enrich` from naming exactly one destination form. Source-route
    /// admission reports both nested shapes before a host tries to run them.
    #[test]
    fn nested_source_parameter_free_http_sends_require_a_destination() {
        let pack = source_route_http_pack(serde_json::json!([{
            "filter": {
                "constant": true,
                "steps": [
                    { "to": { "uri": "http:provider" } },
                    { "enrich": { "uri": "http:provider" } }
                ]
            }
        }]));
        let findings = check_routes(&pack, &project_builder(&pack));
        let destination_paths = findings
            .iter()
            .filter(|finding| finding.code == CheckCode::RouteHttpUriMembers.code())
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            destination_paths,
            [
                "/sourceRoutes/0/steps/0/steps/0/parameters/path",
                "/sourceRoutes/0/steps/0/steps/1/parameters/path",
            ],
            "both parameter-free HTTP forms require a destination: {findings:?}"
        );
    }

    /// Source-route `to` and `enrich` steps reuse the common path-template
    /// correspondence rule even when nested. This is the authored admission
    /// boundary, before either the job host or Evidence executes a route.
    #[test]
    fn nested_source_sends_check_path_parameter_correspondence() {
        let pack = source_route_http_pack(serde_json::json!([{
            "filter": {
                "constant": true,
                "steps": [
                    {
                        "to": {
                            "uri": "http:provider",
                            "parameters": {
                                "httpMethod": "GET",
                                "path": "/v1/facts/{{given_name}}",
                                "operation": "lookup"
                            }
                        }
                    },
                    {
                        "enrich": {
                            "uri": "http:provider",
                            "parameters": {
                                "httpMethod": "GET",
                                "path": "/v1/facts",
                                "pathParameters": {
                                    "given_name": { "constant": "Ada" }
                                },
                                "operation": "lookup"
                            }
                        }
                    }
                ]
            }
        }]));
        let project = project_builder(&pack);
        let findings = check_routes(&pack, &project);
        let mismatch_paths = findings
            .iter()
            .filter(|finding| finding.code == CheckCode::RoutePathParameterMismatch.code())
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            mismatch_paths,
            [
                "/sourceRoutes/0/steps/0/steps/0/parameters/path",
                "/sourceRoutes/0/steps/0/steps/1/parameters/pathParameters",
            ],
            "both nested source sends use the common path rule: {findings:?}"
        );
    }

    /// Source and internal route ids remain separate namespaces even when an
    /// invalid pack collides them: validation reports each authored body at
    /// its own location instead of overwriting a prefix or making the source
    /// entry point a direct consumer.
    #[test]
    fn colliding_source_and_internal_ids_keep_their_authored_locations() {
        let mut pack = source_route_http_pack(serde_json::json!([{
            "to": {"uri": "http:provider", "parameters": {
                "httpMethod": "GET",
                "path": "/v1/facts/{{given_name}}",
                "operation": "lookup"
            }}
        }]));
        pack.routes = UniqueIdList::new(vec![RouteDefinition {
            id: local("source-lookup"),
            from: RouteFrom {
                uri: direct("source-lookup"),
            },
            steps: vec![Step::To(ToStep {
                uri: send("provider"),
                parameters: Some(ToParameters {
                    http_method: Some(HttpMethod::Get),
                    path: Some("not-origin-relative".to_string()),
                    path_parameters: BTreeMap::new(),
                    query: BTreeMap::new(),
                    body: None,
                    operation: Some(id("lookup")),
                    throw_exception_on_failure: true,
                    ok_status_code_range: None,
                    http_uri: None,
                    resume_bindings: Vec::new(),
                    query_parameters: BTreeMap::new(),
                }),
            })],
        }])
        .expect("unique route");

        let findings = check_routes(&pack, &project_builder(&pack));
        assert!(findings.iter().any(|finding| {
            finding.code == CheckCode::RouteInvalidPath.code()
                && finding.path == "/routes/source-lookup/steps/0/parameters/path"
        }));
        assert!(findings.iter().any(|finding| {
            finding.code == CheckCode::RoutePathParameterMismatch.code()
                && finding.path == "/sourceRoutes/0/steps/0/parameters/path"
        }));
    }

    /// Extending the shared route admission to source entry points must keep
    /// non-HTTP route rules active and must not apply HTTP address rules to a
    /// static direct send.
    #[test]
    fn source_routes_keep_non_http_route_rules() {
        let pack = source_route_http_pack(serde_json::json!([{
            "filter": {
                "constant": true,
                "steps": [{
                    "loop": { "constant": 1, "steps": [] }
                }]
            }
        }]));
        let project = project_builder(&pack);
        assert_has(
            &check_routes(&pack, &project),
            CheckCode::RouteMaximumIterationsRequired,
        );

        let mut direct_pack = source_route_http_pack(serde_json::json!([
            { "to": { "uri": "direct:normalize" } },
            { "enrich": { "uri": "direct:normalize" } }
        ]));
        direct_pack.routes = UniqueIdList::new(vec![RouteDefinition {
            id: local("normalize"),
            from: RouteFrom {
                uri: direct("normalize"),
            },
            steps: Vec::new(),
        }])
        .expect("unique route");
        let findings = check_routes(&direct_pack, &project_builder(&direct_pack));
        assert!(
            !codes(&findings).contains(&CheckCode::RouteHttpUriMembers.code()),
            "a direct source send carries no HTTP destination finding: {findings:?}"
        );
    }

    fn evidence_timeout_pack(
        attempt_timeout_milliseconds: Option<u64>,
        ordinary_source: bool,
    ) -> AdapterPack {
        let mut endpoint = serde_json::json!({
            "id": "register",
            "component": "http",
            "authentication": { "type": "none" },
            "maximumResponseBytes": 1048576
        });
        if let Some(timeout) = attempt_timeout_milliseconds {
            endpoint["attemptTimeoutMilliseconds"] = serde_json::json!(timeout);
        }
        let mut source_routes = vec![serde_json::json!({
            "id": "evidence-register",
            "evidence": {
                "inputsSchema": {
                    "path": "schemas/inputs.json",
                    "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                "factsSchema": {
                    "path": "schemas/facts.json",
                    "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                }
            },
            "steps": [{ "to": { "uri": "direct:shared-read" } }]
        })];
        if ordinary_source {
            source_routes.push(serde_json::json!({
                "id": "job-register",
                "scan": "finite",
                "nextRecovery": "exact-replay",
                "edits": "ordered",
                "steps": [{ "to": { "uri": "direct:shared-read" } }]
            }));
        }
        serde_json::from_value(serde_json::json!({
            "id": "register-pack",
            "version": "1",
            "testedVersions": [],
            "endpoints": [endpoint],
            "routes": [{
                "id": "shared-read",
                "from": { "uri": "direct:shared-read" },
                "steps": [{ "to": { "uri": "http:register" } }]
            }],
            "sourceRoutes": source_routes
        }))
        .expect("pack")
    }

    /// Evidence owns a longer, configurable acquisition deadline. Only an
    /// endpoint proven reachable exclusively from Evidence may omit the
    /// ordinary ten-second attempt policy or declare a longer attempt.
    #[test]
    fn attempt_timeout_policy_follows_endpoint_reachability() {
        for timeout in [None, Some(45_000)] {
            let evidence_only = evidence_timeout_pack(timeout, false);
            let findings = check_pack(&evidence_only);
            assert!(
                !codes(&findings).contains(&CheckCode::PackAttemptTimeoutMissing.code())
                    && !codes(&findings)
                        .contains(&CheckCode::PackAttemptTimeoutAboveOrdinaryMaximum.code()),
                "an Evidence-only endpoint keeps the Evidence attempt policy: {findings:?}"
            );
        }

        let missing = evidence_timeout_pack(None, true);
        assert_has(&check_pack(&missing), CheckCode::PackAttemptTimeoutMissing);

        let too_long = evidence_timeout_pack(Some(10_001), true);
        assert_has(
            &check_pack(&too_long),
            CheckCode::PackAttemptTimeoutAboveOrdinaryMaximum,
        );

        let facade_reachable = evidence_timeout_pack(Some(45_000), false);
        let project = bound_project(&facade_reachable, "shared-read");
        assert_has(
            &check_job_boundaries(&facade_reachable, &project),
            CheckCode::PackAttemptTimeoutAboveOrdinaryMaximum,
        );
    }

    /// The job-source and postgres endpoint components pass the pack
    /// checks; a non-producer, non-job component still refuses; a postgres
    /// endpoint without a query file refuses under its own job code.
    #[test]
    fn job_endpoints_check_through_the_pack_checks() {
        let clean = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "submissions", "component": "file", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 16777216 },
                    { "id": "dropbox", "component": "sftp", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 },
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "queryFile": "queries/ledger.sql", "keyColumn": "id" }
                ],
                "queryFiles": [
                    { "path": "queries/ledger.sql", "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111" }
                ]
            }"#,
        );
        assert_clean(check_pack(&clean));

        let unpinned = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 }
                ]
            }"#,
        );
        let findings = check_pack(&unpinned);
        assert!(
            has_job_code(&findings, JobCode::PostgresQueryUnpinned),
            "a postgres endpoint without a query file refuses: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::PostgresKeyRequired),
            "a postgres endpoint without a key column refuses: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.code == JobCode::PostgresQueryUnpinned.code())
                .and_then(|finding| finding.artifact.as_deref()),
            Some("AdapterPack")
        );

        let misplaced = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "cases", "component": "http", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "keyColumn": "id", "parameterOrder": ["cursor"] }
                ]
            }"#,
        );
        let misplaced = check_pack(&misplaced);
        assert!(has_job_code(&misplaced, JobCode::PostgresKeyRequired));
        assert!(has_job_code(
            &misplaced,
            JobCode::PostgresParametersRequired
        ));

        let direct = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "loop", "component": "direct", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 }
                ]
            }"#,
        );
        let findings = check_pack(&direct);
        assert!(
            codes(&findings).contains(&CheckCode::PackEndpointComponentInvalid.code()),
            "a direct endpoint component still refuses: {findings:?}"
        );
    }

    /// A source route declares its scan, recovery, and edit-finding
    /// mode, spells its edits in the closed set, pairs a rescan delay
    /// with rescan alone, keeps the delay in range, and never collides
    /// with an internal route or template id.
    #[test]
    fn source_route_declarations_check_through_the_pack_checks() {
        let clean = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "ordered" }
                ]
            }"#,
        );
        assert_clean(check_pack(&clean));

        let undeclared = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [ { "id": "kobo-submissions" } ]
            }"#,
        );
        let findings = check_pack(&undeclared);
        assert!(
            has_job_code(&findings, JobCode::SourceScanRequired)
                && has_job_code(&findings, JobCode::SourceRecoveryRequired)
                && has_job_code(&findings, JobCode::SourceEditsRequired),
            "every mandatory declaration refuses by name: {findings:?}"
        );

        let unknown_edits = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "sweeping" }
                ]
            }"#,
        );
        let findings = check_pack(&unknown_edits);
        assert!(
            has_job_code(&findings, JobCode::SourceEditsUnknown),
            "an edit mode outside the closed set refuses: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.code == JobCode::SourceEditsUnknown.code())
                .map(|finding| finding.path.as_str()),
            Some("/sourceRoutes/0/edits"),
            "the finding points at the edits declaration"
        );

        let rescan_without_delay = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "rescan" }
                ]
            }"#,
        );
        let findings = check_pack(&rescan_without_delay);
        assert!(
            has_job_code(&findings, JobCode::SourceRescanDelay),
            "a rescan route without its delay refuses: {findings:?}"
        );

        // The reader holds the range itself: a delay below it refuses at
        // the pack's own reader, before any check runs, the same
        // refusal the check arm carries for a pack that bypassed the
        // reader.
        assert!(
            serde_json::from_str::<AdapterPack>(
                r#"{
                    "id": "kobo-pack",
                    "version": "1",
                    "testedVersions": [],
                    "sourceRoutes": [
                        { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "rescan", "rescanDelaySeconds": 59 }
                    ]
                }"#,
            )
            .is_err(),
            "a delay below its range refuses at the reader"
        );

        let delay_beside_ordered = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "ordered", "rescanDelaySeconds": 3600 }
                ]
            }"#,
        );
        let findings = check_pack(&delay_beside_ordered);
        assert!(
            has_job_code(&findings, JobCode::SourceRescanDelay),
            "a delay beside an ordered route refuses: {findings:?}"
        );

        let rescan_at_bounds = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "sourceRoutes": [
                    { "id": "a", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "rescan", "rescanDelaySeconds": 60 },
                    { "id": "b", "scan": "ongoing", "nextRecovery": "exact-replay", "edits": "rescan", "rescanDelaySeconds": 86400 }
                ]
            }"#,
        );
        assert_clean(check_pack(&rescan_at_bounds));

        let collision = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "routes": [
                    { "id": "shared", "from": { "uri": "direct:shared" }, "steps": [] }
                ],
                "sourceRoutes": [
                    { "id": "shared", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered" }
                ]
            }"#,
        );
        let findings = check_pack(&collision);
        assert!(
            has_job_code(&findings, JobCode::SourceIdCollision),
            "a colliding source id refuses: {findings:?}"
        );
    }

    /// The job constructs stay inside the source route: a bound facade
    /// route sharing an internal route with the source route stays clean
    /// when the shared route carries no job construct, and the source
    /// route's poll and postgres send stay unrefused.
    #[test]
    fn a_source_route_with_shared_protocol_logic_stays_clean() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "submissions", "component": "file", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 16777216 },
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "queryFile": "queries/ledger.sql" }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" }, "steps": [] },
                    { "id": "normalize", "from": { "uri": "direct:normalize" },
                      "steps": [ { "setBody": { "jsonpath": "$.items" } } ] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "ongoing", "nextRecovery": "key-deduplicated", "edits": "ordered",
                      "steps": [
                        { "pollEnrich": { "uri": "file:submissions", "timeoutMilliseconds": 5000, "decoder": { "delimiter": ";" }, "keyPointer": "/id" } },
                        { "to": { "uri": "direct:normalize" } },
                        { "to": { "uri": "postgres:ledger" } }
                      ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            findings.is_empty(),
            "the shared normalize route and the source route stay clean: {findings:?}"
        );
    }

    /// The engine redelivers a failing `postgres:` send like any other
    /// non-direct send, so a redelivery declared over a route whose only
    /// send is `postgres:` takes effect and is not refused as reaching no
    /// upstream send.
    #[test]
    fn redelivery_over_a_postgres_send_reaches_an_upstream_send() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "queryFile": "queries/ledger.sql" }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" }, "steps": [] },
                    { "id": "lookup", "from": { "uri": "direct:lookup" },
                      "steps": [
                        { "onException": { "exception": ["upstream.timeout"],
                                           "redeliveryPolicy": { "maximumRedeliveries": 1 } } },
                        { "to": { "uri": "postgres:ledger" } }
                      ] }
                ],
                "sourceRoutes": [
                    { "id": "ledger-rows", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered",
                      "steps": [ { "to": { "uri": "direct:lookup" } } ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_routes(&pack, &project);
        assert!(
            !codes(&findings).contains(&CheckCode::RouteRedeliveryWithoutUpstreamSend.code()),
            "a postgres send is an upstream send redelivery reaches: {:?}",
            codes(&findings)
        );
    }

    /// A job construct inside a facade-reachable route refuses under its
    /// own code: a pollEnrich under the poll code, a postgres send under
    /// the component code, a file send under the send code.
    #[test]
    fn job_constructs_refuse_in_facade_reachable_routes() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "submissions", "component": "file", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 },
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "queryFile": "queries/ledger.sql" }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" },
                      "steps": [
                        { "pollEnrich": { "uri": "file:submissions", "timeoutMilliseconds": 5000 } },
                        { "to": { "uri": "postgres:ledger" } },
                        { "to": { "uri": "file:submissions" } }
                      ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            has_job_code(&findings, JobCode::PollFacadeRefused),
            "the poll refuses in a bound route: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::ComponentFacadeRefused),
            "the postgres send refuses in a bound route: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::SendComponentRefused),
            "the file send refuses wherever it sits: {findings:?}"
        );
    }

    /// A source route stays an entry point: a binding naming one refuses,
    /// and a direct send targeting one refuses, both with their own codes.
    #[test]
    fn source_routes_refuse_bindings_and_direct_calls() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "routes": [
                    { "id": "caller", "from": { "uri": "direct:caller" },
                      "steps": [ { "to": { "uri": "direct:kobo-submissions" } } ] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered" }
                ]
            }"#,
        );
        let project = bound_project(&pack, "kobo-submissions");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            has_job_code(&findings, JobCode::SourceBoundRefused),
            "a binding naming a source route refuses: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::SourceCalledRefused),
            "a direct send into a source route refuses: {findings:?}"
        );
        assert_has(
            &check_routes(&pack, &project),
            CheckCode::RouteUnknownDirectTarget,
        );
    }

    /// A poll names a declared endpoint of its scheme under a mandatory
    /// timeout and a closed decoder name; the sound polls stay unrefused.
    #[test]
    fn poll_steps_check_their_uri_timeout_and_decoder() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "submissions", "component": "file", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 },
                    { "id": "dropbox", "component": "sftp", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576 }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" }, "steps": [] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered",
                      "steps": [
                        { "pollEnrich": { "uri": "file:nope", "timeoutMilliseconds": 5 } },
                        { "pollEnrich": { "uri": "file:dropbox", "timeoutMilliseconds": 5 } },
                        { "pollEnrich": { "uri": "sftp:submissions", "timeoutMilliseconds": 5 } },
                        { "pollEnrich": { "uri": "sftp:dropbox" } },
                        { "pollEnrich": { "uri": "sftp:dropbox", "timeoutMilliseconds": 5, "decoder": "parquet" } },
                        { "pollEnrich": { "uri": "file:submissions", "timeoutMilliseconds": 5, "decoder": "jsonl", "keyPointer": "/id" } }
                      ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            has_job_code(&findings, JobCode::PollEndpointUnknown),
            "an unknown poll endpoint refuses: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::PollEndpointKind),
            "a scheme and component mismatch refuses: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::PollTimeout),
            "a poll without its timeout refuses: {findings:?}"
        );
        assert!(
            has_job_code(&findings, JobCode::DecoderUnknown),
            "an unknown decoder name refuses: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.code.starts_with("adapter.job."))
                .count(),
            5,
            "the sound polls stay unrefused: {findings:?}"
        );
    }

    #[test]
    fn row_decoders_require_one_valid_business_key_pointer() {
        let pack = job_pack(
            r#"{"id":"file-pack","version":"1","testedVersions":[],
            "endpoints":[{"id":"rows","component":"file","authentication":{"type":"none"},"attemptTimeoutMilliseconds":1000,"maximumResponseBytes":1024}],
            "routes":[]}"#,
        );
        for (decoder, pointer, accepted) in [
            ("csv", Some("/householdId"), true),
            ("csv", Some("/0"), true),
            ("jsonl", Some("/submission/id"), true),
            ("jsonl", Some("/escaped~1slash/~0tilde"), true),
            ("jsonl", Some(""), true),
            ("csv", Some(""), false),
            ("csv", Some("/nested/id"), false),
            ("csv", None, false),
            ("jsonl", None, false),
            ("csv", Some("relative"), false),
            ("jsonl", Some("/bad~2escape"), false),
            ("jsonl", Some("/bad~"), false),
            ("raw", Some("/id"), false),
        ] {
            let mut value =
                serde_json::json!({"uri":"file:rows","timeoutMilliseconds":1000,"decoder":decoder});
            if let Some(pointer) = pointer {
                value["keyPointer"] = serde_json::json!(pointer);
            }
            let poll = serde_json::from_value(value).expect("supported row selector member");
            let mut findings = Vec::new();
            poll_enrich_checks(&mut findings, "/pollEnrich", &poll, &pack);
            assert_eq!(
                findings.is_empty(),
                accepted,
                "decoder {decoder}: {findings:?}"
            );
            if !accepted {
                assert!(
                    findings.iter().all(|f| f.path == "/pollEnrich/keyPointer"
                        && f.code == JobCode::PollKeyPointer.code()),
                    "{findings:?}"
                );
            }
        }
    }

    /// A postgres send stays within its shape: the named parameters ride
    /// queryParameters within the bound, and the HTTP request members
    /// refuse.
    #[test]
    fn postgres_sends_check_their_shape_and_parameter_bound() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "ledger", "component": "postgres", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 1048576,
                      "queryFile": "queries/ledger.sql" }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" }, "steps": [] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered",
                      "steps": [
                        { "to": { "uri": "postgres:ledger", "parameters": { "httpMethod": "GET", "query": { "limit": { "constant": 10 } } } } },
                        { "to": { "uri": "postgres:ledger", "parameters": { "queryParameters": { "p00": { "constant": 0 }, "p01": { "constant": 1 }, "p02": { "constant": 2 }, "p03": { "constant": 3 }, "p04": { "constant": 4 }, "p05": { "constant": 5 }, "p06": { "constant": 6 }, "p07": { "constant": 7 }, "p08": { "constant": 8 }, "p09": { "constant": 9 }, "p10": { "constant": 10 }, "p11": { "constant": 11 }, "p12": { "constant": 12 }, "p13": { "constant": 13 }, "p14": { "constant": 14 }, "p15": { "constant": 15 }, "p16": { "constant": 16 } } } } }
                      ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            has_job_code(&findings, JobCode::PostgresParametersUnbounded),
            "seventeen named parameters refuse: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.code == JobCode::PostgresSendMembers.code())
                .count(),
            2,
            "the httpMethod member and the url query refuse on a postgres send: {findings:?}"
        );
    }

    /// A facade-reachable endpoint keeps the facade response ceiling; an
    /// endpoint only a source route reaches may carry the platform cap.
    #[test]
    fn the_response_ceiling_follows_facade_reachability() {
        let pack = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "submissions", "component": "file", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 16777216 },
                    { "id": "big", "component": "http", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 16777216 }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" },
                      "steps": [ { "to": { "uri": "http:big" } } ] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered",
                      "steps": [
                        { "pollEnrich": { "uri": "file:submissions", "timeoutMilliseconds": 5 } }
                      ] }
                ]
            }"#,
        );
        let project = bound_project(&pack, "facade-route");
        let findings = check_job_boundaries(&pack, &project);
        assert!(
            has_job_code(&findings, JobCode::EndpointResponseBound),
            "the facade-reachable endpoint above the facade ceiling refuses: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.code == JobCode::EndpointResponseBound.code())
                .map(|finding| finding.path.as_str()),
            Some("/endpoints/1/maximumResponseBytes"),
            "the source-only endpoint's platform cap stays unrefused"
        );
        // The same shape with the big endpoint reachable only from the
        // source route carries the cap cleanly.
        let source_only = job_pack(
            r#"{
                "id": "kobo-pack",
                "version": "1",
                "testedVersions": [],
                "endpoints": [
                    { "id": "big", "component": "http", "authentication": { "type": "none" },
                      "attemptTimeoutMilliseconds": 10000, "maximumResponseBytes": 16777216 }
                ],
                "routes": [
                    { "id": "facade-route", "from": { "uri": "direct:facadeRoute" }, "steps": [] }
                ],
                "sourceRoutes": [
                    { "id": "kobo-submissions", "scan": "finite", "nextRecovery": "exact-replay", "edits": "ordered",
                      "steps": [ { "to": { "uri": "http:big" } } ] }
                ]
            }"#,
        );
        let project = bound_project(&source_only, "facade-route");
        let findings = check_job_boundaries(&source_only, &project);
        assert!(
            !has_job_code(&findings, JobCode::EndpointResponseBound),
            "a source-route-only endpoint carries the platform cap: {findings:?}"
        );
    }
}

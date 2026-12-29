// SPDX-License-Identifier: Apache-2.0

//! Declaration-only service navigation over an admitted snapshot. Product
//! readers own names and grants. The syntax tree supplies token ranges only.

use super::{Failure, Identity, Location, Operation, Request, Response, Role, Snapshot, Status};
use crate::yaml::{parse_yaml, YamlValue};
use registry_breg::contract::{self, BoundaryOperator, EntityPermissionSource, RegistryProject};
use registry_platform_config::service_compiler::access_report::{Declaration, DeclaredFunction};
use registry_platform_yaml::LocalId;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use tower_lsp_server::ls_types::{Position, Range};

const MAX_BINDINGS: usize = 32;
const MAX_LINKS: usize = 512;
const MAX_FACTS: usize = 64;

#[derive(Clone, Debug)]
pub(super) struct Binding {
    pub product: String,
    pub instance: String,
    pub project: String,
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && !name.starts_with('.')
        && name != "secrets"
}

// A path is a lookup key, never permission to open a file. Parent components
// can name a sibling of the declaring service inside the same selection.
fn relative(entry: &str, reference: &Path) -> Result<String, Failure> {
    if !entry.split('/').all(safe_name) {
        return Err(Failure::Unavailable);
    }
    let mut path = Path::new(entry)
        .parent()
        .ok_or(Failure::Unavailable)?
        .to_path_buf();
    for part in reference.components() {
        match part {
            Component::Normal(name) => {
                let name = name.to_str().ok_or(Failure::Unavailable)?;
                if !safe_name(name) {
                    return Err(Failure::Unavailable);
                }
                path.push(name);
            }
            Component::CurDir => (),
            Component::ParentDir if path.pop() => (),
            _ => return Err(Failure::Unavailable),
        }
    }
    path.into_os_string()
        .into_string()
        .map_err(|_private_path_bytes| Failure::Unavailable)
}

pub(super) fn read(selection: &str, source: &str) -> Result<Declaration, Failure> {
    let declaration = Declaration::read(selection, source.as_bytes())
        .map_err(|_may_quote_service| Failure::Unavailable)?;
    check_limits(&declaration)?;
    Ok(declaration)
}

pub(super) fn check_limits(declaration: &Declaration) -> Result<(), Failure> {
    if declaration.projects.len() > MAX_BINDINGS
        || declaration.functions.len() > MAX_LINKS
        || declaration.roles.len() > MAX_LINKS
    {
        return Err(Failure::Limit);
    }
    Ok(())
}

pub(super) fn projects(
    selection: &str,
    declaration: &Declaration,
) -> Result<Vec<Binding>, Failure> {
    declaration
        .projects
        .iter()
        .map(|project| {
            Ok(Binding {
                product: project.product.into(),
                instance: project.instance.to_string(),
                project: relative(selection, &project.entry)?,
            })
        })
        .collect()
}

pub(super) fn bindings(selection: &str, source: &str) -> Result<Vec<Binding>, Failure> {
    projects(selection, &read(selection, source)?)
}

pub(super) fn functions(selection: &str, source: &str) -> Result<Vec<String>, Failure> {
    read(selection, source)?
        .functions
        .iter()
        .map(|function| relative(selection, &function.entry))
        .collect()
}

fn source(snapshot: &Snapshot, path: &str) -> Result<Option<String>, Failure> {
    snapshot
        .files
        .iter()
        .find(|file| file.path == path && matches!(file.role, Role::Source))
        .map(|file| file.text())
        .transpose()
}

fn syntax(text: &str) -> Result<YamlValue, Failure> {
    let parsed = parse_yaml(text).map_err(|_may_quote_source| Failure::Unavailable)?;
    if parsed.syntax_error.is_some() {
        return Err(Failure::Unavailable);
    }
    Ok(parsed.value)
}

fn key(mapping: &YamlValue, name: &str) -> Option<Range> {
    mapping
        .as_mapping()?
        .iter()
        .find(|p| p.key.value == name)
        .map(|p| p.key.range)
}

fn list<'a>(mapping: &'a YamlValue, name: &str) -> &'a [YamlValue] {
    mapping
        .get(name)
        .and_then(YamlValue::as_sequence)
        .unwrap_or_default()
}

fn item(mapping: &YamlValue, name: &str, id: &str) -> Option<Range> {
    list(mapping, name)
        .iter()
        .filter_map(YamlValue::as_scalar)
        .find(|s| s.value == id)
        .map(|s| s.range)
}

fn service_id(selection: &str, kind: &str, id: &str) -> Identity {
    Identity {
        product: "service".into(),
        service: Some(selection.into()),
        project: selection.into(),
        instance: None,
        module: None,
        container: None,
        kind: kind.into(),
        key: id.into(),
    }
}

impl Binding {
    fn identity(&self, selection: &str, kind: &str, id: &str) -> Identity {
        let linked = !self.instance.is_empty();
        Identity {
            product: self.product.clone(),
            project: self.project.clone(),
            service: linked.then(|| selection.into()),
            instance: linked.then(|| self.instance.clone()),
            module: None,
            container: None,
            kind: kind.into(),
            key: id.into(),
        }
    }
}

fn gap(response: &mut Response, reason: &str) {
    if matches!(response.coverage.status, Status::Complete) {
        response.coverage.status = Status::Partial;
    }
    if !response.coverage.reasons.iter().any(|s| s == reason) {
        response.coverage.reasons.push(reason.into());
    }
}

fn location(
    response: &mut Response,
    file: &str,
    range: Option<Range>,
    relationship: &str,
    target: &Identity,
) {
    let Some(range) = range else {
        gap(response, "source-location-unavailable");
        return;
    };
    if response.locations.iter().any(|l| {
        l.file == file && l.range == range && l.relationship == relationship && l.target == *target
    }) {
        return;
    }
    if response.locations.len() >= MAX_LINKS {
        gap(response, "result-limit");
        return;
    }
    if !response
        .coverage
        .relationships
        .iter()
        .any(|s| s == relationship)
    {
        response.coverage.relationships.push(relationship.into());
    }
    response.locations.push(Location {
        file: file.into(),
        range,
        relationship: relationship.into(),
        target: target.clone(),
        provider: if file == target.service.as_deref().unwrap_or("") {
            "service-compiler"
        } else {
            "breg-declaration"
        }
        .into(),
    });
}

struct Site {
    id: Identity,
    range: Range,
    definition: bool,
}

struct Route<'a> {
    function: &'a DeclaredFunction,
    caller_sites: Vec<Range>,
    role: &'a str,
    profile: &'a str,
    as_service: bool,
    binding: &'a Binding,
}

struct Service<'a> {
    selection: &'a str,
    sites: Vec<Site>,
    routes: Vec<Route<'a>>,
}

impl<'a> Service<'a> {
    fn new(
        selection: &'a str,
        declaration: &'a Declaration,
        bindings: &'a [Binding],
        root: &YamlValue,
    ) -> Result<Self, Failure> {
        let mut result = Self {
            selection,
            sites: vec![],
            routes: vec![],
        };
        for role in declaration.roles.keys() {
            result.site(
                service_id(selection, "role", role),
                root.get("roles").and_then(|m| key(m, role)),
                true,
            )?;
        }
        for (binding, project) in bindings.iter().zip(&declaration.projects) {
            let parent = project
                .pointer
                .trim_start_matches('/')
                .trim_end_matches("/path");
            let mut node = root;
            let mut range = None;
            for segment in parent.split('/') {
                range = key(node, segment);
                node = node.get(segment).ok_or(Failure::Unavailable)?;
            }
            let id = service_id(selection, "binding", &binding.instance);
            result.site(id.clone(), range, true)?;
            result.site(id, node.get_scalar("path").map(|s| s.range), false)?;
        }
        for function in &declaration.functions {
            let name = function.id.as_str();
            let functions = root.get("functions").ok_or(Failure::Unavailable)?;
            let node = functions.get(name).ok_or(Failure::Unavailable)?;
            result.site(
                service_id(selection, "function", name),
                key(functions, name),
                true,
            )?;
            let page = function
                .page
                .as_ref()
                .map(|p| p.roles.as_slice())
                .unwrap_or_default();
            let machine = function
                .machine
                .as_ref()
                .map(|p| p.roles.as_slice())
                .unwrap_or_default();
            for (caller, roles) in [("page", page), ("machine", machine)] {
                for role in roles {
                    let range = node
                        .get("callers")
                        .and_then(|c| c.get(caller))
                        .and_then(|c| item(c, "roles", role.as_str()));
                    result.site(service_id(selection, "role", role.as_str()), range, false)?;
                }
            }
            if let Some(authority) = &function.as_service {
                let service = node.get("asService").ok_or(Failure::Unavailable)?;
                result.site(
                    service_id(selection, "role", authority.role.as_str()),
                    service.get_scalar("role").map(|s| s.range),
                    false,
                )?;
            }
            let service_products = function
                .as_service
                .as_ref()
                .map(|a| a.products.as_slice())
                .unwrap_or_default();
            for (as_service, products) in
                [(false, &function.as_caller[..]), (true, service_products)]
            {
                for product in products {
                    let project = product.project.as_ref().unwrap_or(&product.name);
                    let binding = bindings
                        .iter()
                        .find(|p| {
                            p.product == product.kind.as_str() && p.instance == project.as_str()
                        })
                        .ok_or(Failure::Unavailable)?;
                    let range = if as_service {
                        node.get("asService")
                            .and_then(|s| item(s, "products", product.name.as_str()))
                    } else {
                        item(node, "asCaller", product.name.as_str())
                    };
                    result.site(
                        service_id(selection, "binding", &binding.instance),
                        range,
                        false,
                    )?;
                    if binding.product != "breg" {
                        continue;
                    }
                    let roles = if as_service {
                        function
                            .as_service
                            .as_ref()
                            .map(|s| std::slice::from_ref(&s.role))
                            .unwrap_or_default()
                    } else {
                        page
                    };
                    for role in roles {
                        let role = role.as_str();
                        let Some(profiles) = declaration
                            .roles
                            .get(role)
                            .and_then(|r| r.get(&binding.product))
                        else {
                            continue;
                        };
                        let profile_list = root
                            .get("roles")
                            .and_then(|m| m.get(role))
                            .and_then(|m| m.get("accessProfiles"));
                        for profile in profiles {
                            if result.routes.len() >= MAX_LINKS {
                                return Err(Failure::Limit);
                            }
                            result.site(
                                binding.identity(selection, "access-profile", profile),
                                profile_list.and_then(|p| item(p, "breg", profile)),
                                false,
                            )?;
                            let caller_sites = callers(function, as_service)
                                .into_iter()
                                .filter_map(|name| key(node.get("callers")?, name))
                                .collect();
                            result.routes.push(Route {
                                function,
                                caller_sites,
                                role,
                                profile,
                                as_service,
                                binding,
                            });
                        }
                    }
                }
            }
        }
        Ok(result)
    }

    fn site(
        &mut self,
        id: Identity,
        range: Option<Range>,
        definition: bool,
    ) -> Result<(), Failure> {
        if let Some(range) = range {
            if self.sites.len() >= MAX_LINKS {
                return Err(Failure::Limit);
            }
            self.sites.push(Site {
                id,
                range,
                definition,
            });
        }
        Ok(())
    }

    fn resolve(
        &self,
        request: &Request,
        snapshot: &Snapshot,
        response: &mut Response,
    ) -> Option<Identity> {
        if let Some(position) = &request.position {
            let cursor = Position::new(position.line, position.character);
            let hits = self
                .sites
                .iter()
                .filter(|s| s.range.start <= cursor && cursor < s.range.end);
            // A missing or withheld project cannot become an ambiguity oracle,
            // or silently turn a different project into a unique destination.
            if hits.clone().any(|s| {
                s.id.product != "service"
                    && !snapshot
                        .files
                        .iter()
                        .any(|f| f.path == s.id.project && matches!(f.role, Role::Source))
            }) {
                return None;
            }
            let mut hits = hits;
            let id = &hits.next()?.id;
            if hits.any(|s| s.id != *id) {
                response.coverage.status = Status::Ambiguous;
                gap(response, "ambiguous-binding");
                return None;
            }
            Some(id.clone())
        } else {
            let requested = request.target.as_ref()?;
            self.sites
                .iter()
                .find(|site| site.id == *requested)
                .map(|site| site.id.clone())
        }
    }

    fn locations(
        &self,
        response: &mut Response,
        id: &Identity,
        declarations: bool,
        relationship: &str,
    ) {
        for site in &self.sites {
            if site.definition == declarations && site.id == *id {
                location(response, self.selection, Some(site.range), relationship, id);
            }
        }
    }
}

struct Field {
    file: String,
    module: Option<String>,
    range: Range,
}

struct Register {
    project: RegistryProject,
    root: YamlValue,
    fields: BTreeMap<(String, String), Field>,
    records: BTreeMap<String, Field>,
}

impl Register {
    fn read(snapshot: &Snapshot, binding: &Binding) -> Result<Option<Self>, Failure> {
        let path = &binding.project;
        let Some(text) = source(snapshot, path)? else {
            return Ok(None);
        };
        let Ok(decoded) = contract::read_project_yaml(path, text.as_bytes()) else {
            return Ok(None);
        };
        let root = syntax(&text)?;
        let mut fields = BTreeMap::new();
        let mut records = BTreeMap::new();
        let mut collect =
            |tree: &YamlValue, file: &str, module: Option<&str>| -> Result<(), Failure> {
                for section in ["recordTypes", "extendRecordTypes"] {
                    let Some(types) = tree.get(section).and_then(YamlValue::as_mapping) else {
                        continue;
                    };
                    for record in types {
                        if LocalId::new(&record.key.value).is_err() {
                            return Err(Failure::Unavailable);
                        }
                        let declaration = |range| Field {
                            file: file.into(),
                            module: module.map(str::to_owned),
                            range,
                        };
                        if section == "recordTypes"
                            && records
                                .insert(record.key.value.clone(), declaration(record.key.range))
                                .is_some()
                        {
                            return Err(Failure::Unavailable);
                        }
                        let derived = list(&record.value, "derived")
                            .iter()
                            .flat_map(|part| list(part, "fields"));
                        for field in list(&record.value, "fields").iter().chain(derived) {
                            let Some(id) = field.get_scalar("id") else {
                                continue;
                            };
                            if LocalId::new(&id.value).is_err() {
                                return Err(Failure::Unavailable);
                            }
                            let entry = declaration(id.range);
                            if fields
                                .insert((record.key.value.clone(), id.value.clone()), entry)
                                .is_some()
                            {
                                return Err(Failure::Unavailable);
                            }
                        }
                    }
                }
                Ok(())
            };
        collect(&root, path, None)?;
        if decoded.value.modules.len() > MAX_LINKS {
            return Err(Failure::Limit);
        }
        for lock in &decoded.value.modules {
            let path = relative(path, Path::new(&format!("modules/{}/module.yaml", lock.id)))?;
            let Some(module) = source(snapshot, &path)? else {
                return Ok(None);
            };
            let Ok(parsed) = contract::read_module_yaml(&path, module.as_bytes()) else {
                return Ok(None);
            };
            if !registry_breg::rhai_planner::authoring::module_matches(
                &parsed.value,
                lock,
                |_, asset| {
                    let name = relative(&path, Path::new(asset)).ok()?;
                    snapshot
                        .source(&name)
                        .ok()?
                        .text()
                        .ok()
                        .map(String::into_bytes)
                },
            ) {
                return Ok(None);
            }
            collect(&syntax(&module)?, &path, Some(&lock.id))?;
        }
        Ok(Some(Self {
            project: decoded.value,
            root,
            fields,
            records,
        }))
    }

    fn profile(
        &self,
        name: &str,
    ) -> Option<(&contract::ProjectAccessProfileSource, &YamlValue, Range)> {
        let profile = self.project.access_profiles.iter().find(|p| p.id == name)?;
        let nodes = self.root.get("accessProfiles")?;
        Some((profile, nodes.get(name)?, key(nodes, name)?))
    }

    fn field(&self, record: &str, name: &str, allow_implicit_id: bool) -> Option<&Field> {
        // The native index anchors an implicit id at the record type key.
        // Only row boundaries may use it among the grant fields reported here.
        match self.fields.get(&(record.into(), name.into())) {
            None if allow_implicit_id && name == "id" => self.records.get(record),
            declared => declared,
        }
    }

    fn matches(&self, selection: &str, binding: &Binding, target: &Identity) -> bool {
        let mut id = binding.identity(selection, &target.kind, &target.key);
        match target.kind.as_str() {
            "access-profile" if self.profile(&target.key).is_some() => (),
            "field" => {
                let Some(record) = target.container.as_deref() else {
                    return false;
                };
                let Some(field) = self.field(record, &target.key, true) else {
                    return false;
                };
                id.container = Some(record.into());
                id.module = field.module.clone();
            }
            _ => return false,
        }
        id == *target
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessDeclaration<'a> {
    kind: &'static str,
    provider: &'static str,
    checked: bool,
    function: Option<&'a str>,
    callers: Vec<&'static str>,
    public_browse: Option<bool>,
    conditions: Conditions,
    identity: Option<&'static str>,
    role: Option<&'a str>,
    handler: Option<&'static str>,
    instance: Option<&'a str>,
    project: &'a str,
    profile: &'a str,
    record_type: &'a str,
    operations: &'a contract::UniqueSet<contract::Operation>,
    readable_fields: Vec<&'a str>,
    filterable_fields: Vec<&'a str>,
    required_filters: &'a [contract::RequiredFilterSource],
    row_boundaries: Vec<RowCondition<'a>>,
    requires_consent: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    impact_path: Vec<Identity>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suggested_tests: Vec<BoundaryTest<'a>>,
}

/// State which guards exist, without copying claim names, scope strings,
/// client identifiers, role descriptions or other authored text.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Conditions {
    actor_kind: Option<contract::ActorKindSource>,
    requires_scopes: bool,
    requires_purpose: bool,
    requires_access_reason: bool,
    restricted_clients: bool,
    requires_task_grant: bool,
}

#[derive(Serialize)]
struct BoundaryTest<'a> {
    fields: &'a contract::UniqueSet<String>,
    lengths: [u32; 3],
    executed: bool,
}

#[derive(Serialize)]
struct RowCondition<'a> {
    field: &'a str,
    operator: BoundaryOperator,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    condition: Option<&'static str>,
}

fn row_condition(row: &contract::RowBoundarySource) -> RowCondition<'_> {
    // This is a closed set of state labels and booleans. Never echo an arbitrary
    // literal, an unreviewed claim name, or a value supplied in a request.
    let value = row.fixed_value().filter(|value| {
        row.operator == BoundaryOperator::Equals
            && (value.is_boolean() || value == "active" || value == "inactive")
    });
    let condition = if row.claim().is_some() {
        Some("claim")
    } else if value.is_none() {
        Some("fixed")
    } else {
        None
    };
    RowCondition {
        field: &row.field,
        operator: row.operator,
        value,
        condition,
    }
}

fn field_list<'a>(
    node: &'a YamlValue,
    name: &str,
    fields: &contract::UniqueSet<String>,
) -> Option<Vec<&'a str>> {
    // Preserve source order, while requiring the exact set read by BReg.
    let values = list(node, name);
    if values.len() != fields.len() || node.get(name).is_some_and(|v| v.as_sequence().is_none()) {
        return None;
    }
    values
        .iter()
        .map(|item| {
            let id = item.as_scalar()?.value.as_str();
            fields.contains(id).then_some(id)
        })
        .collect()
}

fn callers(function: &DeclaredFunction, as_service: bool) -> Vec<&'static str> {
    if !as_service {
        // Only a signed-in person can be the identity of an asCaller route.
        return vec!["page"];
    }
    [
        (function.public, "public"),
        (function.page.is_some(), "page"),
        (function.machine.is_some(), "machine"),
        (function.webhook, "webhook"),
    ]
    .into_iter()
    .filter_map(|(allowed, kind)| allowed.then_some(kind))
    .collect()
}

/// A blank file, or only `export {}`, which marks a file as a module.
fn exports_nothing(source: &str) -> bool {
    let text = source.trim();
    let body = text.strip_suffix(';').unwrap_or(text).trim_end();
    text.is_empty()
        || body
            .strip_prefix("export")
            .map(str::trim)
            .and_then(|s| s.strip_prefix('{'))
            .and_then(|s| s.strip_suffix('}'))
            .is_some_and(|s| s.trim().is_empty())
}

fn handler(snapshot: &Snapshot, function: &DeclaredFunction) -> Result<&'static str, Failure> {
    let path = relative(&snapshot.selection, &function.entry)?;
    Ok(match source(snapshot, &path)? {
        None => "unavailable",
        Some(text) if exports_nothing(&text) => "empty",
        Some(_) => "unanalysed",
    })
}

fn uses_field(grant: &EntityPermissionSource, field: &str) -> bool {
    grant.readable_fields.contains(field)
        || grant.filterable_fields.contains(field)
        || grant.row_boundaries.iter().any(|row| row.field == field)
        || grant
            .required_filters
            .iter()
            .any(|f| f.fields.contains(field))
}

struct Evidence<'a> {
    snapshot: &'a Snapshot,
    service: Option<&'a Service<'a>>,
    register: &'a Register,
    binding: &'a Binding,
    target: &'a Identity,
    operation: Operation,
}

impl Evidence<'_> {
    fn profile(
        &self,
        response: &mut Response,
        name: &str,
        route: Option<&Route<'_>>,
    ) -> Result<(), Failure> {
        let Some((profile, node, range)) = self.register.profile(name) else {
            gap(response, "profile-unavailable");
            return Ok(());
        };
        if let (Some(route), Some(kind)) = (route, profile.actor_kind) {
            let actor = if route.as_service {
                contract::ActorKindSource::Service
            } else {
                contract::ActorKindSource::Human
            };
            if kind != actor {
                gap(response, "profile-identity-incompatible");
                return Ok(());
            }
        }
        let id = self
            .binding
            .identity(&self.snapshot.selection, "access-profile", name);
        let Some(permissions) = node.get("permissions") else {
            return Ok(());
        };
        let mut records = BTreeSet::new();
        if profile.permissions.entities.len() > MAX_LINKS {
            gap(response, "result-limit");
            return Ok(());
        }
        for (i, grant) in profile.permissions.entities.iter().enumerate() {
            if !records.insert(&grant.entity) || !self.register.records.contains_key(&grant.entity)
            {
                gap(response, "record-unavailable");
                continue;
            }
            if self.target.kind == "field"
                && (self.target.container.as_deref() != Some(&grant.entity)
                    || !uses_field(grant, &self.target.key))
            {
                continue;
            }
            if response.facts.len() >= MAX_FACTS {
                gap(response, "result-limit");
                return Ok(());
            }
            let Some(record) = list(permissions, "records").get(i) else {
                gap(response, "source-location-unavailable");
                continue;
            };
            if record.get_scalar("recordType").map(|s| &s.value) != Some(&grant.entity) {
                gap(response, "record-unavailable");
                continue;
            }
            location(response, &self.binding.project, Some(range), "profile", &id);
            let conditions = Conditions {
                actor_kind: profile.actor_kind,
                requires_scopes: !profile.required_scopes.is_empty(),
                requires_purpose: !profile.required_purposes.is_empty(),
                requires_access_reason: profile.require_access_reason,
                restricted_clients: !profile.requester_clients.is_empty(),
                requires_task_grant: profile.task_grant.is_some(),
            };
            self.grant(response, &id, grant, record, route, conditions)?;
        }
        Ok(())
    }

    fn grant(
        &self,
        response: &mut Response,
        profile: &Identity,
        grant: &EntityPermissionSource,
        node: &YamlValue,
        route: Option<&Route<'_>>,
        conditions: Conditions,
    ) -> Result<(), Failure> {
        let selection = &self.snapshot.selection;
        let (Some(readable_fields), Some(filterable_fields)) = (
            field_list(node, "readableFields", &grant.readable_fields),
            field_list(node, "filterableFields", &grant.filterable_fields),
        ) else {
            gap(response, "field-selection-unsupported");
            return Ok(());
        };
        let mut uses = Vec::new();
        for (key, relationship) in [
            ("readableFields", "readable"),
            ("filterableFields", "filterable"),
        ] {
            uses.extend(
                list(node, key)
                    .iter()
                    .filter_map(YamlValue::as_scalar)
                    .map(|s| (s, relationship)),
            );
        }
        let alternatives = list(node, "requiredFilters");
        if alternatives.len() != grant.required_filters.len() {
            gap(response, "filter-condition-unsupported");
            return Ok(());
        }
        let mut suggested_tests = vec![];
        for (alternative, filter) in alternatives.iter().zip(&grant.required_filters) {
            if field_list(alternative, "fields", &filter.fields).is_none() {
                gap(response, "filter-condition-unsupported");
                return Ok(());
            }
            if let (Operation::Access | Operation::Impact, Some(min)) =
                (self.operation, filter.minimum_length)
            {
                suggested_tests.push(BoundaryTest {
                    fields: &filter.fields,
                    lengths: [min.saturating_sub(1), min, min.saturating_add(1)],
                    executed: false,
                });
            }
            uses.extend(
                list(alternative, "fields")
                    .iter()
                    .filter_map(YamlValue::as_scalar)
                    .map(|s| (s, "required-filter")),
            );
            if let Some(minimum) = alternative.get_scalar("minimumLength") {
                location(
                    response,
                    &self.binding.project,
                    Some(minimum.range),
                    "minimum-length",
                    profile,
                );
            }
        }
        let mut row_boundaries = Vec::new();
        let rows = list(node, "rowBoundaries");
        if !grant.membership_row_boundaries.is_empty() || rows.len() != grant.row_boundaries.len() {
            gap(response, "row-condition-unsupported");
        }
        for (i, row) in grant.row_boundaries.iter().enumerate() {
            if LocalId::new(&row.field).is_err() {
                gap(response, "row-condition-unsupported");
                return Ok(());
            }
            let entry = rows.get(i).filter(|entry| {
                entry
                    .get_scalar("field")
                    .is_some_and(|s| s.value == row.field)
            });
            let Some(field) = entry.and_then(|n| n.get_scalar("field")) else {
                gap(response, "row-condition-unsupported");
                return Ok(());
            };
            uses.push((field, "row-boundary"));
            let condition = row_condition(row);
            if condition.value.is_none() {
                gap(response, "row-condition-withheld");
            }
            row_boundaries.push(condition);
        }
        if uses.len() > MAX_LINKS {
            gap(response, "result-limit");
            return Ok(());
        }
        for (field, relationship) in uses {
            let Some(declaration) =
                self.register
                    .field(&grant.entity, &field.value, relationship == "row-boundary")
            else {
                gap(response, "field-unavailable");
                return Ok(());
            };
            let mut id = self.binding.identity(selection, "field", &field.value);
            id.module = declaration.module.clone();
            id.container = Some(grant.entity.clone());
            location(
                response,
                &declaration.file,
                Some(declaration.range),
                "field",
                &id,
            );
            location(
                response,
                &self.binding.project,
                Some(field.range),
                relationship,
                &id,
            );
        }
        let mut path = vec![];
        if self.target.kind == "field" {
            path.push(self.target.clone());
        }
        path.push(profile.clone());
        let mut state = None;
        if let (Some(route), Some(service)) = (route, self.service) {
            state = Some(handler(self.snapshot, route.function)?);
            if state == Some("unavailable") {
                gap(response, "handler-unavailable");
            }
            if state == Some("unanalysed") {
                gap(response, "code-not-analysed");
            }
            let role = service_id(selection, "role", route.role);
            let binding = service_id(selection, "binding", &self.binding.instance);
            let function = service_id(selection, "function", route.function.id.as_str());
            for id in [&role, &binding, &function] {
                service.locations(response, id, true, &id.kind);
            }
            for range in &route.caller_sites {
                location(response, selection, Some(*range), "caller", &function);
            }
            // These are direct declaration edges. The named binding qualifies
            // the profile. There is no separate role-to-binding edge.
            path = match self.target.kind.as_str() {
                "function" => vec![function, role, profile.clone()],
                "binding" => vec![binding, function],
                "role" => vec![role, function],
                _ => {
                    path.extend([role, function]);
                    path
                }
            };
        }
        let fact = AccessDeclaration {
            kind: "accessDeclaration",
            checked: false,
            provider: if route.is_some() {
                "service-compiler"
            } else {
                "breg-declaration"
            },
            function: route.map(|r| r.function.id.as_str()),
            callers: route
                .map(|r| callers(r.function, r.as_service))
                .unwrap_or_default(),
            public_browse: route
                .filter(|r| r.function.public)
                .map(|r| r.function.public_browse),
            conditions,
            role: route.map(|r| r.role),
            identity: route.map(|r| {
                if r.as_service {
                    "asService"
                } else {
                    "asCaller"
                }
            }),
            handler: state,
            instance: profile.instance.as_deref(),
            project: &self.binding.project,
            profile: &profile.key,
            record_type: &grant.entity,
            operations: &grant.operations,
            readable_fields,
            filterable_fields,
            required_filters: &grant.required_filters,
            row_boundaries,
            requires_consent: !grant.require_consent.is_empty(),
            impact_path: if matches!(self.operation, Operation::Impact) {
                path
            } else {
                vec![]
            },
            suggested_tests,
        };
        response
            .facts
            .push(serde_json::to_value(fact).map_err(|_may_quote_fact| Failure::Unavailable)?);
        Ok(())
    }
}

fn relevant(route: &Route<'_>, target: &Identity) -> bool {
    match (target.product.as_str(), target.kind.as_str()) {
        ("service", "function") => target.key == route.function.id.as_str(),
        ("service", "role") => target.key == route.role,
        ("service", "binding") => target.key == route.binding.instance,
        ("breg", "access-profile") => target.key == route.profile,
        ("breg", "field") => true,
        _ => false,
    }
}

/// Include the service's own references irrespective of whether the caller
/// started from a role, a native token, or an already resolved identity.
pub(super) fn references(snapshot: &Snapshot, response: &mut Response) -> Result<(), Failure> {
    let Some(target) = response.target.clone() else {
        return Ok(());
    };
    let entry = &snapshot.selection;
    let text = snapshot.source(entry)?.text()?;
    let declaration = read(entry, &text)?;
    if target.product == "breg" && target.kind == "access-profile" {
        let bindings = projects(entry, &declaration)?;
        let service = Service::new(entry, &declaration, &bindings, &syntax(&text)?)?;
        for site in service
            .sites
            .iter()
            .filter(|s| !s.definition && s.id == target)
        {
            if service
                .sites
                .iter()
                .any(|other| other.range == site.range && other.id != target)
            {
                gap(response, "ambiguous-binding");
                continue;
            }
            location(response, entry, Some(site.range), "reference", &target);
        }
    }
    // A declared binding allows a Function to reach this project. It does
    // not prove a particular call or make the native reference list complete.
    for function in &declaration.functions {
        let delegated = function.as_service.iter().flat_map(|s| &s.products);
        let reaches = function.as_caller.iter().chain(delegated).any(|p| {
            p.kind.as_str() == target.product
                && Some(p.project.as_ref().unwrap_or(&p.name).as_str())
                    == target.instance.as_deref()
        });
        if reaches {
            match handler(snapshot, function)? {
                "unavailable" => gap(response, "handler-unavailable"),
                "unanalysed" => gap(response, "code-not-analysed"),
                _ => (),
            }
        }
    }
    Ok(())
}

pub(super) fn query(
    request: &Request,
    snapshot: &Snapshot,
    response: &mut Response,
) -> Result<(), Failure> {
    if matches!(
        response.coverage.status,
        Status::Ambiguous | Status::Stale | Status::Unavailable
    ) {
        return Ok(());
    }
    let selection = &snapshot.selection;
    let declaration;
    let bindings;
    let service = if Path::new(selection)
        .file_name()
        .is_some_and(|s| s == "service.yaml")
    {
        let text = source(snapshot, selection)?.ok_or(Failure::Unavailable)?;
        declaration = read(selection, &text)?;
        bindings = projects(selection, &declaration)?;
        Some(Service::new(
            selection,
            &declaration,
            &bindings,
            &syntax(&text)?,
        )?)
    } else if Path::new(selection)
        .file_name()
        .is_some_and(|s| s == contract::PROJECT_FILE)
    {
        bindings = vec![Binding {
            product: "breg".into(),
            instance: String::new(),
            project: selection.clone(),
        }];
        None
    } else {
        return Ok(());
    };
    let service_selector = service.as_ref().filter(|_| {
        (matches!(request.operation, Operation::Symbols) && request.position.is_none())
            || request
                .position
                .as_ref()
                .is_some_and(|p| p.file == *selection)
            || request
                .target
                .as_ref()
                .is_some_and(|id| id.product == "service")
    });
    let target = if let Some(service) = service_selector {
        if matches!(request.operation, Operation::Symbols) {
            for site in service.sites.iter().filter(|site| site.definition) {
                location(
                    response,
                    selection,
                    Some(site.range),
                    "definition",
                    &site.id,
                );
            }
            return Ok(());
        }
        let Some(target) = service.resolve(request, snapshot, response) else {
            if !matches!(response.coverage.status, Status::Ambiguous) {
                response.coverage.status = Status::Unavailable;
                gap(response, "service-reference-unavailable");
            }
            return Ok(());
        };
        if target.product == "service" {
            match request.operation {
                Operation::References => service.locations(response, &target, false, "reference"),
                Operation::Definition | Operation::Hover => {
                    service.locations(response, &target, true, "definition")
                }
                Operation::Access | Operation::Impact => (),
                _ => {
                    response.coverage.status = Status::Unavailable;
                    gap(response, "service-operation-unsupported");
                    return Ok(());
                }
            }
            response.target = Some(target.clone());
            if matches!(
                request.operation,
                Operation::Definition | Operation::References
            ) {
                return Ok(());
            }
        }
        target
    } else {
        if !matches!(request.operation, Operation::Access | Operation::Impact) {
            return Ok(());
        }
        let Some(target) = response.target.as_ref().or(request.target.as_ref()) else {
            gap(response, "access-target-unavailable");
            return Ok(());
        };
        target.clone()
    };
    if target.product != "service" && target.product != "breg" {
        return Ok(());
    }
    if matches!(request.operation, Operation::Impact) {
        gap(response, "declarations-only");
        gap(response, "owner-comparison-unavailable");
    }
    for binding in bindings.iter().filter(|b| b.product == "breg") {
        if target.product == "breg"
            && (target.project != binding.project
                || target.instance.as_deref().unwrap_or_default() != binding.instance)
        {
            continue;
        }
        let routes: Vec<_> = service
            .iter()
            .flat_map(|s| &s.routes)
            .filter(|route| route.binding.instance == binding.instance && relevant(route, &target))
            .collect();
        if service.is_some() && routes.is_empty() {
            continue;
        }
        let Some(register) = Register::read(snapshot, binding)? else {
            gap(response, "register-unavailable");
            continue;
        };
        if target.product == "breg" && !register.matches(selection, binding, &target) {
            gap(response, "target-unavailable");
            continue;
        }
        response.target = Some(target.clone());
        if target.kind == "access-profile" {
            match request.operation {
                Operation::References => {
                    return super::index::references_to(request, snapshot, response, &target);
                }
                Operation::Definition | Operation::Hover => {
                    let range = register.profile(&target.key).map(|(_, _, range)| range);
                    location(response, &binding.project, range, "definition", &target);
                    if matches!(request.operation, Operation::Definition) {
                        return Ok(());
                    }
                }
                Operation::Access | Operation::Impact => (),
                _ => {
                    response.coverage.status = Status::Unavailable;
                    gap(response, "service-operation-unsupported");
                    return Ok(());
                }
            }
        }
        let evidence = Evidence {
            snapshot,
            service: service.as_ref(),
            register: &register,
            binding,
            target: &target,
            operation: request.operation,
        };
        if service.is_none() {
            for profile in &register.project.access_profiles {
                if target.kind != "access-profile" || target.key == profile.id {
                    evidence.profile(response, &profile.id, None)?;
                }
            }
        } else {
            for route in routes {
                evidence.profile(response, route.profile, Some(route))?;
            }
        }
    }
    if response.facts.is_empty() {
        gap(response, "access-declaration-unavailable");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  breg: {projects: {breg: {path: ../records}}}
";

    #[test]
    fn a_module_lock_cannot_be_verified_from_a_name_only_plan() {
        use registry_breg::contract::{parse_module_yaml, ModuleLockSource};
        let module = parse_module_yaml(
            b"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: permits
version: 0.1.0
actionPlans:
  issue:
    runtime: rhai
    source: plans/issue.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
    capabilities: []
    limits: {maximumOperations: 10000, maximumOutputBytes: 8192}
",
        )
        .unwrap();
        let lock = ModuleLockSource {
            id: module.id.clone(),
            version: module.version.clone(),
            digest: Some(registry_breg::compiler::module_digest(&module)),
        };
        assert!(!registry_breg::rhai_planner::authoring::module_matches(
            &module,
            &lock,
            |_, _| None
        ));
    }

    #[test]
    fn a_module_digest_cannot_leave_out_its_derived_sql() {
        use registry_breg::contract::{parse_module_yaml, ModuleLockSource};
        let module = parse_module_yaml(include_bytes!(concat!(
            "../../../../products/breg/acceptance/business-establishments/",
            "modules/business-establishment-summary/module.yaml"
        )))
        .unwrap();
        let lock = ModuleLockSource {
            id: module.id.clone(),
            version: module.version.clone(),
            digest: Some(registry_breg::compiler::module_digest(&module)),
        };
        assert!(!registry_breg::rhai_planner::authoring::module_matches(
            &module,
            &lock,
            |_, _| None
        ));
    }

    #[test]
    fn native_paths_are_scoped_to_the_selected_tree() {
        let binding = bindings("app/service.yaml", ROOT).unwrap().pop().unwrap();
        assert_eq!(binding.instance, "breg");
        assert_eq!(binding.project, "records/registry.yaml");
        for selection in [
            "service.yaml",
            "/app/service.yaml",
            "../app/service.yaml",
            "secrets/app/service.yaml",
        ] {
            assert!(bindings(selection, ROOT).is_err(), "{selection}");
        }
        assert!(bindings(
            "app/service.yaml",
            &ROOT.replace("../records", "../.private")
        )
        .is_err());
    }

    #[test]
    fn a_function_requires_service_identity_and_duplicate_roles_are_invalid() {
        let service = format!("{ROOT}functions:\n  lookup: {{}}\n");
        assert!(functions("app/service.yaml", &service).is_err());
        let service =
            format!("{service}service: {{manifest: manifest.yaml, publicService: directory}}\n");
        assert_eq!(
            functions("app/service.yaml", &service).unwrap(),
            ["app/functions/lookup/index.ts"]
        );
        let role = "  reader: {actorKind: service, accessProfiles: {breg: [reader]}}\n";
        assert!(bindings(
            "app/service.yaml",
            &format!("{service}roles:\n{role}{role}")
        )
        .is_err());
    }
}

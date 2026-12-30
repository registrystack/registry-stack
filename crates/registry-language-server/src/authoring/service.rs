// SPDX-License-Identifier: Apache-2.0

//! Declaration-only service navigation over an admitted snapshot. Product
//! readers own names and grants. The syntax tree supplies token ranges only.

use super::{
    Failure, Identity, Location, Operation, Request, Response, Role, Snapshot, Status, MAX_RESULTS,
};
use crate::yaml::{parse_yaml, YamlValue};
use registry_breg::contract::{self, BoundaryOperator, EntityPermissionSource, RegistryProject};
use registry_platform_config::service_compiler::{
    access_report::{Declaration, DeclaredFunction, DeclaredProject},
    ProductRef,
};
use registry_platform_yaml::LocalId;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use tower_lsp_server::ls_types::{Position, Range};

// The declaration itself needs no count of its functions, roles or projects.
// Its reader accepts 1 MiB, and the walks below keep only what a question names.

/// The function, role and profile combinations examined for one question. Many
/// functions can share a role with many profiles, so these can multiply far past
/// the size of the declaration. One for each file a selection can hold covers a
/// question about a field that every function reaches through one profile.
const MAX_ROUTES: usize = super::MAX_FILES;

/// The YAML grammar that supplies token ranges counts rows in 16 signed bits.
const MAX_ROWS: usize = i16::MAX as usize;

/// Access facts in one answer. Each repeats the conditions and the field lists
/// of its grant, and adds a location for each. A person can review 64. A wider
/// question gets the first 64 and a partial answer.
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
    Declaration::read(selection, source.as_bytes())
        .map_err(|_may_quote_service| Failure::Unavailable)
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

/// The declared project a Function's product names. A product of which the
/// service has one project can be named by its kind alone, whatever ID that
/// project has.
pub(super) fn declared_project<'a>(
    declaration: &'a Declaration,
    product: &ProductRef,
) -> Option<&'a DeclaredProject> {
    declaration.projects.iter().find(|project| {
        project.product == product.kind.as_str()
            && product
                .project
                .as_ref()
                .is_none_or(|id| project.instance == *id)
    })
}

pub(super) fn functions(
    selection: &str,
    declaration: &Declaration,
) -> Result<Vec<String>, Failure> {
    declaration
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
        // The product reader has accepted this text, so past the last row the
        // grammar can count the length is at fault, not the author's YAML.
        if text.split('\n').count() > MAX_ROWS {
            return Err(Failure::Limit);
        }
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
        l.range == range && l.file == file && l.relationship == relationship && l.target == *target
    }) {
        return;
    }
    if response.locations.len() >= MAX_RESULTS {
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

/// One name written in the service declaration.
struct Site<'a> {
    kind: &'static str,
    key: &'a str,
    /// The project that owns an access profile. The service owns other names.
    owner: Option<&'a Binding>,
    range: Range,
    definition: bool,
}

impl Site<'_> {
    fn identity(&self, selection: &str) -> Identity {
        match self.owner {
            Some(binding) => binding.identity(selection, self.kind, self.key),
            None => service_id(selection, self.kind, self.key),
        }
    }

    fn is(&self, selection: &str, id: &Identity) -> bool {
        self.key == id.key && self.kind == id.kind && self.identity(selection) == *id
    }
}

/// One product a Function names, with the roles it can carry there.
struct Reach<'a> {
    product: &'a ProductRef,
    binding: &'a Binding,
    range: Option<Range>,
    roles: &'a [LocalId],
    as_service: bool,
}

struct Route<'a> {
    function: &'a DeclaredFunction,
    node: &'a YamlValue,
    role: &'a str,
    profile: &'a str,
    as_service: bool,
    binding: &'a Binding,
}

/// The declared names, indexed once. Names and routes are walked for each
/// question and only the matching ones are kept. The size of the declaration
/// then costs time to read, and never decides whether one name has an answer.
struct Service<'a> {
    selection: &'a str,
    declaration: &'a Declaration,
    projects: BTreeMap<(&'a str, &'a str), &'a Binding>,
    bindings: Vec<Site<'a>>,
    roles: BTreeMap<&'a str, (Range, &'a YamlValue)>,
    functions: BTreeMap<&'a str, (Range, &'a YamlValue)>,
}

fn entries<'a>(root: &'a YamlValue, name: &str) -> BTreeMap<&'a str, (Range, &'a YamlValue)> {
    root.get(name)
        .and_then(YamlValue::as_mapping)
        .unwrap_or_default()
        .iter()
        .map(|p| (p.key.value.as_str(), (p.key.range, &p.value)))
        .collect()
}

impl<'a> Service<'a> {
    fn new(
        selection: &'a str,
        declaration: &'a Declaration,
        bindings: &'a [Binding],
        root: &'a YamlValue,
    ) -> Result<Self, Failure> {
        let mut result = Self {
            selection,
            declaration,
            projects: bindings
                .iter()
                .map(|b| ((b.product.as_str(), b.instance.as_str()), b))
                .collect(),
            bindings: vec![],
            roles: entries(root, "roles"),
            functions: entries(root, "functions"),
        };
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
            for (range, definition) in [
                (range, true),
                (node.get_scalar("path").map(|s| s.range), false),
            ] {
                result.bindings.extend(range.map(|range| Site {
                    kind: "binding",
                    key: &binding.instance,
                    owner: None,
                    range,
                    definition,
                }));
            }
        }
        Ok(result)
    }

    fn reaches(
        &self,
        function: &'a DeclaredFunction,
        node: &'a YamlValue,
    ) -> Result<Vec<Reach<'a>>, Failure> {
        let page = function
            .page
            .as_ref()
            .map(|p| p.roles.as_slice())
            .unwrap_or_default();
        let mut reaches = vec![];
        for product in &function.as_caller {
            reaches.push(Reach {
                product,
                binding: self.binding(product)?,
                range: item(node, "asCaller", product.name.as_str()),
                roles: page,
                as_service: false,
            });
        }
        if let Some(authority) = &function.as_service {
            let service = node.get("asService").ok_or(Failure::Unavailable)?;
            for product in &authority.products {
                reaches.push(Reach {
                    product,
                    binding: self.binding(product)?,
                    range: item(service, "products", product.name.as_str()),
                    roles: std::slice::from_ref(&authority.role),
                    as_service: true,
                });
            }
        }
        Ok(reaches)
    }

    fn binding(&self, product: &ProductRef) -> Result<&'a Binding, Failure> {
        declared_project(self.declaration, product)
            .and_then(|project| {
                self.projects
                    .get(&(project.product, project.instance.as_str()))
            })
            .copied()
            .ok_or(Failure::Unavailable)
    }

    /// The access profiles a role carries at a product it reaches.
    fn profiles(&self, role: &str, product: &ProductRef) -> &'a [String] {
        self.declaration
            .roles
            .get(role)
            .and_then(|r| r.get(product.role_key()))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// The products other than BReg that a service name reaches. Only BReg
    /// grants are read here, so an answer about access has to name the rest.
    fn other_products(&self, target: &Identity) -> Result<BTreeSet<&'a str>, Failure> {
        let mut products = BTreeSet::new();
        for function in &self.declaration.functions {
            let name = function.id.as_str();
            if target.kind == "function" && target.key != name {
                continue;
            }
            let (_, node) = *self.functions.get(name).ok_or(Failure::Unavailable)?;
            for reach in self.reaches(function, node)? {
                let concerned = match target.kind.as_str() {
                    "role" => reach.roles.iter().any(|role| role.as_str() == target.key),
                    "binding" => reach.binding.instance == target.key,
                    _ => true,
                };
                if concerned && reach.binding.product != "breg" {
                    products.insert(reach.binding.product.as_str());
                }
            }
        }
        Ok(products)
    }

    /// Visit each declared name in a fixed order: roles, products, then each
    /// Function with the names it uses. Functions that share a role share the
    /// tokens of its profiles, so those are visited once for each project.
    fn sites(&self, mut visit: impl FnMut(Site<'a>)) -> Result<(), Failure> {
        let mut site = |kind, key, owner, range: Option<Range>, definition| {
            if let Some(range) = range {
                visit(Site {
                    kind,
                    key,
                    owner,
                    range,
                    definition,
                });
            }
        };
        for role in self.declaration.roles.keys() {
            let range = self.roles.get(role.as_str()).map(|(range, _)| *range);
            site("role", role.as_str(), None, range, true);
        }
        for binding in &self.bindings {
            site(
                "binding",
                binding.key,
                None,
                Some(binding.range),
                binding.definition,
            );
        }
        let mut carried = BTreeSet::new();
        for function in &self.declaration.functions {
            let name = function.id.as_str();
            let (range, node) = *self.functions.get(name).ok_or(Failure::Unavailable)?;
            site("function", name, None, Some(range), true);
            let page = function.page.iter().flat_map(|p| &p.roles);
            let machine = function.machine.iter().flat_map(|p| &p.roles);
            for (caller, role) in page
                .map(|role| ("page", role))
                .chain(machine.map(|role| ("machine", role)))
            {
                let range = node
                    .get("callers")
                    .and_then(|c| c.get(caller))
                    .and_then(|c| item(c, "roles", role.as_str()));
                site("role", role.as_str(), None, range, false);
            }
            if let Some(authority) = &function.as_service {
                let service = node.get("asService").ok_or(Failure::Unavailable)?;
                let range = service.get_scalar("role").map(|s| s.range);
                site("role", authority.role.as_str(), None, range, false);
            }
            for reach in self.reaches(function, node)? {
                site("binding", &reach.binding.instance, None, reach.range, false);
                for role in reach.roles {
                    let role = role.as_str();
                    if !carried.insert((role, reach.binding.instance.as_str())) {
                        continue;
                    }
                    let profiles = self.profiles(role, reach.product);
                    let tokens = self
                        .roles
                        .get(role)
                        .and_then(|(_, node)| node.get("accessProfiles"))
                        .map(|p| list(p, reach.product.role_key()))
                        .unwrap_or_default();
                    let tokens = tokens
                        .iter()
                        .filter_map(YamlValue::as_scalar)
                        .map(|s| (s.value.as_str(), s.range))
                        .collect::<BTreeMap<_, _>>();
                    for profile in profiles {
                        let range = tokens.get(profile.as_str()).copied();
                        site("access-profile", profile, Some(reach.binding), range, false);
                    }
                }
            }
        }
        Ok(())
    }

    /// The declared paths from a Function to a profile of this register that
    /// concern the target. False means that some were left out.
    fn routes(
        &self,
        binding: &Binding,
        target: &Identity,
    ) -> Result<(Vec<Route<'a>>, bool), Failure> {
        let mut routes = vec![];
        for function in &self.declaration.functions {
            let name = function.id.as_str();
            if target.kind == "function" && target.key != name {
                continue;
            }
            let (_, node) = *self.functions.get(name).ok_or(Failure::Unavailable)?;
            for reach in self.reaches(function, node)? {
                if reach.binding.instance != binding.instance {
                    continue;
                }
                for role in reach.roles {
                    for profile in self.profiles(role.as_str(), reach.product) {
                        let route = Route {
                            function,
                            node,
                            role: role.as_str(),
                            profile,
                            as_service: reach.as_service,
                            binding: reach.binding,
                        };
                        if !relevant(&route, target) {
                            continue;
                        }
                        if routes.len() == MAX_ROUTES {
                            return Ok((routes, false));
                        }
                        routes.push(route);
                    }
                }
            }
        }
        Ok((routes, true))
    }

    fn resolve(
        &self,
        request: &Request,
        snapshot: &Snapshot,
        response: &mut Response,
    ) -> Result<Option<Identity>, Failure> {
        if let Some(position) = &request.position {
            let cursor = Position::new(position.line, position.character);
            let mut hits = vec![];
            self.sites(|s| {
                if s.range.start <= cursor && cursor < s.range.end {
                    hits.push(s.identity(self.selection));
                }
            })?;
            // A missing or withheld project cannot become an ambiguity oracle,
            // or silently turn a different project into a unique destination.
            if hits.iter().any(|id| {
                id.product != "service"
                    && !snapshot
                        .files
                        .iter()
                        .any(|f| f.path == id.project && matches!(f.role, Role::Source))
            }) {
                return Ok(None);
            }
            if hits.iter().any(|id| *id != hits[0]) {
                response.coverage.status = Status::Ambiguous;
                gap(response, "ambiguous-binding");
                return Ok(None);
            }
            Ok(hits.into_iter().next())
        } else {
            let Some(requested) = &request.target else {
                return Ok(None);
            };
            let mut found = false;
            self.sites(|s| found = found || s.is(self.selection, requested))?;
            Ok(found.then(|| requested.clone()))
        }
    }

    /// Every use of a name, except where the service declares it.
    fn uses(&self, response: &mut Response, id: &Identity) -> Result<(), Failure> {
        self.sites(|site| {
            if !site.definition && site.is(self.selection, id) {
                location(response, self.selection, Some(site.range), "reference", id);
            }
        })
    }

    /// Where the service declares one of its own names.
    fn declared(&self, response: &mut Response, id: &Identity, relationship: &str) {
        let named = match id.kind.as_str() {
            "role" => self.roles.get(id.key.as_str()),
            "function" => self.functions.get(id.key.as_str()),
            _ => None,
        };
        let binding = self
            .bindings
            .iter()
            .filter(|s| s.definition && s.is(self.selection, id))
            .map(|s| s.range);
        for range in named.map(|(range, _)| *range).into_iter().chain(binding) {
            location(response, self.selection, Some(range), relationship, id);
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
        if uses.len() > MAX_RESULTS {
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
                service.declared(response, id, &id.kind);
            }
            for name in callers(route.function, route.as_service) {
                let caller = route.node.get("callers").and_then(|c| key(c, name));
                if caller.is_some() {
                    location(response, selection, caller, "caller", &function);
                }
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
    if target.kind == "access-profile" {
        let bindings = projects(entry, &declaration)?;
        let root = syntax(&text)?;
        let service = Service::new(entry, &declaration, &bindings, &root)?;
        let mut ranges = vec![];
        service.sites(|site| {
            if !site.definition && site.is(entry, &target) {
                ranges.push(site.range);
            }
        })?;
        let span = |range: &Range| (range.start, range.end);
        let used = ranges.iter().map(span).collect::<BTreeSet<_>>();
        let mut shared = BTreeSet::new();
        service.sites(|site| {
            if used.contains(&span(&site.range)) && !site.is(entry, &target) {
                shared.insert(span(&site.range));
            }
        })?;
        for range in ranges {
            if shared.contains(&span(&range)) {
                gap(response, "ambiguous-binding");
                continue;
            }
            location(response, entry, Some(range), "reference", &target);
        }
    }
    // A declared binding allows a Function to reach this project. It does
    // not prove a particular call or make the native reference list complete.
    for function in &declaration.functions {
        let delegated = function.as_service.iter().flat_map(|s| &s.products);
        let reaches = function.as_caller.iter().chain(delegated).any(|p| {
            declared_project(&declaration, p).is_some_and(|project| {
                project.product == target.product
                    && Some(project.instance.as_str()) == target.instance.as_deref()
            })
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
    let root;
    let service = if Path::new(selection)
        .file_name()
        .is_some_and(|s| s == "service.yaml")
    {
        let text = source(snapshot, selection)?.ok_or(Failure::Unavailable)?;
        declaration = read(selection, &text)?;
        bindings = projects(selection, &declaration)?;
        root = syntax(&text)?;
        Some(Service::new(selection, &declaration, &bindings, &root)?)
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
            return service.sites(|site| {
                if site.definition {
                    let id = site.identity(selection);
                    location(response, selection, Some(site.range), "definition", &id);
                }
            });
        }
        let Some(target) = service.resolve(request, snapshot, response)? else {
            if !matches!(response.coverage.status, Status::Ambiguous) {
                response.coverage.status = Status::Unavailable;
                gap(response, "service-reference-unavailable");
            }
            return Ok(());
        };
        if target.product == "service" {
            match request.operation {
                Operation::References => service.uses(response, &target)?,
                Operation::Definition | Operation::Hover => {
                    service.declared(response, &target, "definition")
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
        } else if target.product != "breg" {
            // The native index of the owning project holds this profile. Its
            // grants are not read here, so no answer about access is given.
            let reason = match request.operation {
                Operation::Definition | Operation::Hover | Operation::References => {
                    return super::index::query_target(request, snapshot, response, &target);
                }
                Operation::Access | Operation::Impact => {
                    format!("{}-access-not-analysed", target.product)
                }
                _ => "service-operation-unsupported".into(),
            };
            response.coverage.status = Status::Unavailable;
            gap(response, &reason);
            return Ok(());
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
    if let Some(service) = service.as_ref().filter(|_| target.product == "service") {
        for product in service.other_products(&target)? {
            gap(response, &format!("{product}-access-not-analysed"));
        }
    }
    for binding in bindings.iter().filter(|b| b.product == "breg") {
        if target.product == "breg"
            && (target.project != binding.project
                || target.instance.as_deref().unwrap_or_default() != binding.instance)
        {
            continue;
        }
        let (routes, all) = match &service {
            Some(service) => service.routes(binding, &target)?,
            None => (vec![], true),
        };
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
                    return super::index::query_target(request, snapshot, response, &target);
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
            for route in &routes {
                evidence.profile(response, route.profile, Some(route))?;
                // The answer is full and says so. More routes add nothing.
                if response.facts.len() >= MAX_FACTS
                    && response
                        .coverage
                        .reasons
                        .iter()
                        .any(|s| s == "result-limit")
                {
                    break;
                }
            }
            if !all {
                gap(response, "result-limit");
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
        assert!(read("app/service.yaml", &service).is_err());
        let service =
            format!("{service}service: {{manifest: manifest.yaml, publicService: directory}}\n");
        assert_eq!(
            functions(
                "app/service.yaml",
                &read("app/service.yaml", &service).unwrap()
            )
            .unwrap(),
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

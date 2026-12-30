// SPDX-License-Identifier: Apache-2.0
//! Explicit host actions over admitted bytes. They are deliberately absent
//! from cursor queries, stdio, and disk queries exposed to an agent.
use super::{service, Basis, Failure, Snapshot, BUILD, PROTOCOL};
use registry_breg::{
    access_comparison::{compare_consent, compare_profile, AccessChangeDirection},
    compile_project_with_assets, contract, CompileProfile, CompiledRegistry,
};
use registry_platform_config::service_compiler::{
    access_report::{AccessReport, ChangeMember, Declaration, Direction},
    ProductKind, ProductRef,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    protocol: String,
    snapshot: Snapshot,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    protocol: String,
    before: Snapshot,
    after: Snapshot,
}

fn registry(
    snapshot: &Snapshot,
    name: &str,
) -> Result<(CompiledRegistry, BTreeSet<String>), Failure> {
    let dir = name
        .strip_suffix("registry.yaml")
        .filter(|p| p.is_empty() || p.ends_with('/'))
        .ok_or(Failure::Invalid)?;
    let project = contract::read_project_yaml(name, snapshot.source(name)?.text()?.as_bytes())
        .map_err(|_may_quote_project| Failure::Unavailable)?
        .value;
    let mut dependencies = BTreeSet::from([name.to_owned()]);
    let mut modules = vec![];
    for lock in &project.modules {
        let path = format!("{dir}modules/{}/module.yaml", lock.id);
        let module = contract::read_module_yaml(&path, snapshot.source(&path)?.text()?.as_bytes())
            .map_err(|_may_quote_module| Failure::Unavailable)?
            .value;
        dependencies.insert(path);
        modules.push(module);
    }
    // Use only the references selected by the owner and the exact bytes in
    // the capture. Script compilation never invokes an entry point.
    let mut assets = vec![];
    for function in &project.functions {
        let path = format!("{dir}{}", function.source);
        if dependencies.insert(path.clone()) {
            assets.push(contract::ModuleAssetSource {
                module: None,
                path: function.source.clone(),
                bytes: snapshot.source(&path)?.text()?.into_bytes(),
            });
        }
    }
    for module in &modules {
        let root = format!("{dir}modules/{}/", module.id);
        let declared = registry_breg::rhai_planner::authoring::module_assets(module, |_, name| {
            snapshot
                .source(&format!("{root}{name}"))
                .ok()?
                .text()
                .ok()
                .map(String::into_bytes)
        })
        .ok_or(Failure::Unavailable)?;
        dependencies.extend(declared.iter().map(|asset| format!("{root}{}", asset.path)));
        assets.extend(declared);
    }
    let compiled =
        compile_project_with_assets(&project, &modules, &assets, CompileProfile::Authoring)
            .map_err(|_may_quote_source| Failure::Unavailable)?;
    Ok((compiled, dependencies))
}

fn products(items: &[ProductRef]) -> BTreeMap<&str, &str> {
    items
        .iter()
        .map(|p| (p.name.as_str(), p.kind.as_str()))
        .collect()
}

/// Prepare the declared register clients independently of each Function's grants.
/// The TypeScript compiler and its libraries remain in the host's trusted package.
pub(super) fn prepare(data: &[u8]) -> Result<Value, Failure> {
    let Prepare {
        protocol,
        mut snapshot,
    } = serde_json::from_slice(data).map_err(|_may_quote_request| Failure::Invalid)?;
    if protocol != PROTOCOL || snapshot.basis == Basis::Review {
        return Err(Failure::Invalid);
    }
    let revision = snapshot.revision()?;
    let path = &snapshot.selection;
    let source = snapshot.source(path)?.text()?;
    let (service, contexts) = Declaration::read_for_generation(path, source.as_bytes())
        .map_err(|_may_quote_service| Failure::Unavailable)?;
    let bindings = service::projects(path, &service)?;
    let mut dependencies = BTreeSet::from([path.clone()]);
    let mut registers = BTreeMap::new();
    for binding in bindings.iter().filter(|binding| binding.product == "breg") {
        if registers.len() >= 8 {
            return Err(Failure::Limit);
        }
        let member = service
            .projects
            .iter()
            .find(|p| p.product == "breg" && p.instance.as_str() == binding.instance)
            .and_then(|p| p.member.as_deref())
            .ok_or(Failure::Unavailable)?;
        let (compiled, sources) = registry(&snapshot, &binding.project)?;
        dependencies.extend(sources);
        let api = compiled
            .artifacts()
            .get("generated/openapi.json")
            .ok_or(Failure::Unavailable)?;
        let openapi = std::str::from_utf8(&api.bytes)
            .map_err(|_invalid_generated_utf8| Failure::Unavailable)?;
        registers.insert(
            &binding.instance,
            json!({"member":member,"project":binding.project,"openapi":openapi}),
        );
    }
    let mut functions = BTreeMap::new();
    let mut others = BTreeSet::new();
    let mut members = BTreeMap::new();
    for function in &service.functions {
        let context = contexts.get(&function.id).ok_or(Failure::Unavailable)?;
        let caller = &function.as_caller;
        let delegated = function
            .as_service
            .as_ref()
            .map_or(&[][..], |s| &s.products[..]);
        functions.insert(
            function.id.as_str(),
            json!({
                "page":function.page.is_some(), "public":function.public,
                "products":products(caller),"serviceProducts":products(delegated),
                "secrets":context.secrets,"connections":context.connections,"store":context.store
            }),
        );
        for reference in caller.iter().chain(delegated) {
            members.insert(reference.name.as_str(), reference.member.as_str());
            if reference.kind != ProductKind::Breg {
                others.insert(reference.kind.as_str());
            }
        }
    }
    Ok(
        json!({"protocol":PROTOCOL,"build":BUILD,"revision":revision,"service":path,"registers":registers,
        "functions":functions,"members":members,"products":others,"dependencies":dependencies}),
    )
}

const MAX_CHANGES: usize = 256;

struct Comparison {
    changes: Vec<Value>,
    possible: Vec<Value>,
    readable: &'static str,
    partial: bool,
}

// Query identities come from each compiled inventory. A changed operation
// identifies a contract a caller might rely on, never proof of a call.
fn affected_queries(before: &CompiledRegistry, after: &CompiledRegistry) -> Vec<Value> {
    let mut pairs = BTreeMap::new();
    for operation in &before.queries().operations {
        let key = (&operation.profile_id, &operation.entity_id, &operation.id);
        pairs.insert(key, (Some(operation), None));
    }
    for operation in &after.queries().operations {
        let key = (&operation.profile_id, &operation.entity_id, &operation.id);
        pairs.entry(key).or_default().1 = Some(operation);
    }
    pairs
        .into_iter()
        .filter(|(_, (old, new))| old != new)
        .take(MAX_CHANGES + 1)
        .map(|((profile, record, id), (old, new))| {
            // Read-path operation IDs embed the authored grant path.
            let label = if new.or(old).is_some_and(|op| op.read_path.is_some()) {
                "Read path"
            } else {
                id.as_str()
            };
            json!({"label":label,"via":[profile,record]})
        })
        .collect()
}

fn register_changes(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
) -> Result<Comparison, Failure> {
    if before.registry_id() != after.registry_id() {
        return Err(Failure::Unavailable);
    }
    let mut changes = vec![];
    let mut possible = affected_queries(before, after);
    // The owner classifies record profiles and consent only. Every other
    // difference, such as an Action, a statistical dataset, a hook or a rule
    // that withholds a record, is a gap that the answer has to state.
    let elsewhere = before.differs_outside_access(after);
    let mut incomplete = elsewhere || possible.len() > MAX_CHANGES;
    possible.truncate(MAX_CHANGES);
    let mut readable = "unchanged";
    for detail in compare_consent(before, after) {
        // We can show the owner's guard, but cannot infer which existing
        // consents or callers are affected from the two declarations.
        incomplete = true;
        if changes.len() == MAX_CHANGES {
            return Ok(Comparison {
                changes,
                possible,
                readable: "unknown",
                partial: true,
            });
        }
        let label = match detail.field.as_str() {
            "clients" => "Organization clients",
            "members" => "Group members",
            "maximumDurationDays" => "Maximum consent duration",
            _ => "Consent policy",
        };
        let mut change = json!({"label":label,"owner":"register","subject":"consent",
            "direction":detail.direction});
        if let Some(reason) = detail.reason {
            change["reason"] = json!(reason.replace("; ", ". "));
        }
        changes.push(change);
    }
    let profiles = |registry: &CompiledRegistry| {
        registry
            .entities()
            .iter()
            .flat_map(|(record, entity)| {
                entity
                    .access_profiles
                    .keys()
                    .map(|profile| (record.clone(), profile.clone()))
            })
            .collect::<BTreeSet<_>>()
    };
    let mut keys = profiles(before);
    keys.extend(profiles(after));
    for (record, profile) in keys {
        let old = before
            .entities()
            .get(&record)
            .and_then(|e| e.access_profiles.get(&profile));
        let new = after
            .entities()
            .get(&record)
            .and_then(|e| e.access_profiles.get(&profile));
        if old.is_none() || new.is_none() {
            readable = "unknown";
        }
        for detail in compare_profile(old, new) {
            let subject = match detail.field.as_str() {
                "readableFields" => {
                    if readable != "unknown" {
                        readable = "changed";
                    }
                    "read"
                }
                "filterableFields" => "filter",
                "requiredFilters" => "minimum",
                "operations" => "operation",
                "requireConsent" => "consent",
                "rowBoundaries" => "rows",
                // BReg also guards consent on purpose, lookup, path and other
                // changes. Preserve its fixed review reason without projecting
                // the unrecognised field or any of its authored values.
                _ if detail.direction == AccessChangeDirection::ReviewRequired
                    && detail.reason.is_some() =>
                {
                    incomplete = true;
                    "consent"
                }
                _ => {
                    incomplete = true;
                    continue;
                }
            };
            if changes.len() == MAX_CHANGES {
                return Ok(Comparison {
                    changes,
                    possible,
                    readable: "unknown",
                    partial: true,
                });
            }
            let mut change = json!({"label":format!("{profile} / {record}"),"owner":"register",
                "direction":detail.direction,"subject":subject});
            if let Some(reason) = detail.reason {
                change["reason"] = json!(reason.replace("; ", ". "));
            }
            // Only field and operation names cross this boundary. A filter
            // addition does not remove the existing required search terms.
            if matches!(subject, "filter" | "read" | "operation") {
                for (field, value) in [("before", detail.before), ("after", detail.after)] {
                    if let Some(values) = value.as_array() {
                        let names = values
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<BTreeSet<_>>();
                        if names.len() == values.len() {
                            change[field] = json!(names);
                        }
                    }
                }
            }
            if matches!(subject, "filter" | "minimum") {
                if let Some([filter]) = new.map(|p| p.required_filters.as_slice()) {
                    change["required"] = json!(filter.fields);
                    if let Some(n) = filter.minimum_length {
                        change["minimum"] = json!(n);
                    }
                }
            }
            changes.push(change);
        }
    }
    // Rules outside the profiles can withhold or release a value as well.
    if elsewhere && readable == "unchanged" {
        readable = "unknown";
    }
    Ok(Comparison {
        changes,
        possible,
        readable,
        partial: incomplete,
    })
}

/// The compiler's Function report compares product and caller names, and
/// the profiles of delegated identities. An unchanged name can still point
/// to a different project or a different set of caller profiles.
fn unclassified_routes(pair: &Pair, possible: &mut Vec<Value>) -> Result<bool, Failure> {
    let read = |s: &Snapshot| service::read(&s.selection, &s.source(&s.selection)?.text()?);
    let before = read(&pair.before)?;
    let after = read(&pair.after)?;
    let changed_roles = before
        .roles
        .keys()
        .chain(after.roles.keys())
        .filter(|r| before.roles.get(*r) != after.roles.get(*r))
        .collect::<BTreeSet<_>>();
    let mut changed = false;
    for function in &after.functions {
        let Some(old) = before.functions.iter().find(|f| f.id == function.id) else {
            continue;
        };
        let mut affected = |via: Value| {
            changed = true;
            if possible.len() < MAX_CHANGES {
                possible.push(json!({"label":function.id, "via":via}));
            }
        };
        for (kind, products, prior) in [
            (
                "asCaller",
                function.as_caller.as_slice(),
                old.as_caller.as_slice(),
            ),
            (
                "asService",
                function
                    .as_service
                    .as_ref()
                    .map_or(&[][..], |s| &s.products),
                old.as_service.as_ref().map_or(&[][..], |s| &s.products),
            ),
        ] {
            for product in products {
                let Some(previous) = prior.iter().find(|p| p.name == product.name) else {
                    continue;
                };
                let rebound = service::declared_project(&before, previous)
                    .zip(service::declared_project(&after, product))
                    .is_some_and(|(old, new)| old.entry != new.entry);
                if previous != product || rebound {
                    affected(json!([kind, product.name]));
                }
                if kind != "asCaller" || changed_roles.is_empty() {
                    continue;
                }
                let Some((page, old_page)) = function.page.as_ref().zip(old.page.as_ref()) else {
                    continue;
                };
                for &role in &changed_roles {
                    let admits =
                        |page: &registry_platform_config::service_compiler::PageCallers| {
                            page.roles.is_empty() || page.roles.iter().any(|id| id.as_str() == role)
                        };
                    // The key of the same product can differ between the two sides.
                    let profiles = |service: &Declaration, product: &ProductRef| {
                        service
                            .roles
                            .get(role)
                            .and_then(|p| p.get(product.role_key()))
                            .into_iter()
                            .flatten()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                    };
                    if admits(page)
                        && admits(old_page)
                        && profiles(&before, previous) != profiles(&after, product)
                    {
                        affected(json!([kind, product.name, role]));
                    }
                }
            }
        }
    }
    Ok(changed)
}

fn service_changes(pair: &Pair) -> Result<Comparison, Failure> {
    let read = |s: &Snapshot| {
        AccessReport::from_declaration(&s.selection, s.source(&s.selection)?.text()?.as_bytes())
            .map_err(|_may_quote_service| Failure::Unavailable)
    };
    let evidence = read(&pair.after)?.access_evidence(&read(&pair.before)?, MAX_CHANGES);
    let mut changes = vec![];
    let mut incomplete = evidence.truncated;
    let mut possible = vec![];
    for finding in evidence.changes {
        let Some(scope) = finding.subject else {
            incomplete = true;
            continue;
        };
        let via = match &scope.member {
            ChangeMember::CallerProduct { product } => Some(json!(["asCaller", product])),
            ChangeMember::ServiceProduct { product } => Some(json!(["asService", product])),
            ChangeMember::ServiceProfile { product, profile } => {
                Some(json!(["asService", product, profile]))
            }
            ChangeMember::ServiceRole { role } => Some(json!(["asService", role])),
            ChangeMember::PageRole { role } => Some(json!(["page", role])),
            ChangeMember::MachineRole { role } => Some(json!(["machine", role])),
            _ => None,
        };
        if let Some(via) = via {
            possible.push(json!({"label":scope.function,"via":via}));
        }
        let subject = match scope.member {
            ChangeMember::ServiceRole { .. } | ChangeMember::ServiceProfile { .. } => "role",
            ChangeMember::PageRole { .. }
            | ChangeMember::MachineRole { .. }
            | ChangeMember::PageCallers
            | ChangeMember::MachineCallers
            | ChangeMember::PublicCallers
            | ChangeMember::WebhookCallers
            | ChangeMember::AnySignedInPerson
            | ChangeMember::DefaultMachine => "caller",
            ChangeMember::CallerProduct { .. }
            | ChangeMember::ServiceProduct { .. }
            | ChangeMember::Function
            | ChangeMember::PublicBrowse => "operation",
            _ => {
                incomplete = true;
                continue;
            }
        };
        let direction = match finding.direction {
            Direction::Widened => "widening",
            Direction::Narrowed => "narrowing",
        };
        changes.push(json!({"label":scope.function,"owner":"service","direction":direction,"subject":subject}));
    }
    incomplete |= unclassified_routes(pair, &mut possible)?;
    Ok(Comparison {
        changes,
        possible,
        readable: "unknown",
        partial: incomplete,
    })
}

pub(super) fn review(data: &[u8]) -> Result<Value, Failure> {
    let mut pair: Pair =
        serde_json::from_slice(data).map_err(|_may_quote_request| Failure::Invalid)?;
    if pair.protocol != PROTOCOL
        || pair.before.selection != pair.after.selection
        || pair.before.basis != Basis::Saved
        || pair.after.basis != Basis::Review
    {
        return Err(Failure::Invalid);
    }
    let before = pair.before.revision()?;
    let after = pair.after.revision()?;
    let path = &pair.before.selection;
    let Comparison {
        changes,
        possible,
        readable,
        partial,
    } = match path.rsplit('/').next() {
        Some("service.yaml") => service_changes(&pair)?,
        Some("registry.yaml") => register_changes(
            &registry(&pair.before, path)?.0,
            &registry(&pair.after, path)?.0,
        )?,
        _ => return Err(Failure::Unavailable),
    };
    Ok(
        json!({"protocol":PROTOCOL,"build":BUILD,"beforeRevision":before,"afterRevision":after,
        "changes":changes,"possible":possible,"readable":readable,"partial":partial}),
    )
}

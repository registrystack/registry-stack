//! Offline owner review of the selected route. Compare raw configuration in
//! memory, then publish only structural differences and reviewed public text.
//! No target or assessment is recorded in the source-import baseline.

use super::{digest, export::decode_adapter_pack, Candidate, Contents};
use anyhow::{bail, Context as _, Result};
use registry_adapter_core::{AdapterPack, Expression, HandoffSlot, Step, ToStep};
use registry_evidence_authoring::{
    project::{read_project, EvidenceProject, Source, PROJECT_FILE},
    target::{read_authority, read_target, EvidenceTarget, EvidenceTargetAuthority},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

// Exact public request templates from the shipped examples. Review every
// literal before adding a template. A field name alone cannot tell us whether
// a constant, or even a fixed path segment, contains a private identifier.
// These pins permit display only. They confer no execution or recipient rights.
const PUBLIC_REQUESTS: &[&str] = &[
    "43a78956e7706fed3591fb55cef134e3c9d776d0f8a0d148477ca854ed8a8a82",
    "98fb9629e305b149aaebb01e90f7a8f3e57bcd0c26ee299acf614730ba7ee800",
    "9694271c32ca97cfaf0196258d7433e8394be73fcaddf8e37a52c4a44f9eb46f",
    "fef85fb5f4714666d06d7fecc60b245a32fd43209717b85b2b17f684108c2979",
    "cee050319ee4663e6533674b89015e35ea78264ae5412a6587a1469ff6d661d8",
    "e2174462482e97f015c656b5b11a9724fc4ff383c7a5db5e6bee7dbf2268117d",
    "161ce775cb9d1fc6876f41ac2054b4bd4c66077856c7600bcd8cf38c46e19a85",
];
// The reviewed one-field copy. Its scope excludes extraction and validation.
const COPY_HELPER: &str = "9a224ffa59269acfd72dad24e521c8325e46fae20f07405fff1cb877b2efcecf";

fn name(text: &str) -> &str {
    if text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        text
    } else {
        "(inspect name in pack)"
    }
}

fn binding(expr: &Expression, properties: &BTreeMap<&str, &Expression>, public: bool) -> String {
    // An otherwise familiar template can read a locally changed property.
    let public = public && matches!(expr, Expression::Constant(_));
    let expr = match expr {
        Expression::ExchangeProperty(id) => match properties.get(id.as_str()) {
            Some(binding) => binding,
            None => return format!("unresolved property {}", name(id)),
        },
        _ => expr,
    };
    match expr {
        Expression::Constant(Value::String(value)) if public => format!("constant {value}"),
        Expression::Constant(_) => "constant (inspect locally)".to_owned(),
        Expression::JsonPath(path) if path == "$" => "all current inputs".to_owned(),
        Expression::JsonPath(path) if path.starts_with("$.") => {
            format!("input {}", name(&path[2..]))
        }
        Expression::Rhai(_) => "script (inspect outgoing fields)".to_owned(),
        _ => "inspect expression in pack".to_owned(),
    }
}

#[derive(Default)]
struct Review {
    // Never serialize this map. Only its keys may appear in the diff.
    compared: BTreeMap<String, Value>,
    reads: Vec<Value>,
    handoffs: Vec<Value>,
    maximum_data_attempts: Option<u64>,
    endpoints: BTreeSet<String>,
    blockers: Vec<String>,
}

impl Review {
    fn request(
        &mut self,
        send: &ToStep,
        properties: &BTreeMap<&str, &Expression>,
        headers: &BTreeMap<&str, &Expression>,
    ) -> Result<()> {
        let Some(params) = &send.parameters else {
            return Ok(());
        };
        let canonical = registry_platform_crypto::canonicalize_json(&json!(send))?;
        let public = PUBLIC_REQUESTS.contains(&digest(&canonical).as_str());
        let index = self.reads.len() + 1;
        let endpoint = name(&send.uri.id);
        self.endpoints.insert(endpoint.to_owned());
        let mut read = json!({
            "endpoint": endpoint,
            "method": params.http_method,
            "operation": params.operation.as_ref().map(|id| name(id.as_str())),
            "path": if public { params.path.as_deref() } else { Some("(inspect fixed path in pack)") },
            "body": params.body.as_ref().map(|body| binding(body, properties, false)),
            "query": {},
            "pathParameters": {},
            "headers": {},
        });
        for (key, value) in [
            ("endpoint", json!(send.uri)),
            ("method", json!(params.http_method)),
            ("path", json!(params.path)),
            ("operation", json!(params.operation)),
            ("body", json!(params.body)),
            (
                "failure policy",
                json!([
                    params.throw_exception_on_failure,
                    params.ok_status_code_range
                ]),
            ),
        ] {
            self.compared.insert(format!("read {index} {key}"), value);
        }
        let fields = params
            .query
            .iter()
            .map(|(id, v)| ("query", id.as_str(), v))
            .chain(
                params
                    .path_parameters
                    .iter()
                    .map(|(id, v)| ("pathParameters", id.as_str(), v)),
            )
            .chain(headers.iter().map(|(id, v)| ("headers", *id, *v)));
        for (area, key, expr) in fields {
            let id = name(key);
            self.compared
                .insert(format!("read {index} {area}.{id}"), json!(expr));
            read[area][id] = json!(binding(expr, properties, public && area == "query"));
        }
        self.reads.push(read);
        Ok(())
    }

    fn collect(
        source: &Source,
        pack: &AdapterPack,
        asset: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let mut review = Self::default();
        let Some(route) = pack.source_routes.iter().find(|r| r.id == source.route) else {
            return Ok(review);
        };
        // The edited fields below explain changes. Complete typed inputs also
        // catch policy, code map and asset changes even when display names
        // are masked or collide. Never emit the comparison values.
        review.compared.insert(
            "pack configuration".into(),
            json!(digest(&serde_json::to_vec(pack)?)),
        );
        review
            .compared
            .insert("source configuration".into(), json!(source));
        let mut properties = BTreeMap::new();
        let mut headers = BTreeMap::new();
        for step in &route.steps {
            match step {
                Step::SetProperty(p) => {
                    review.compared.insert(
                        format!("read {} property.{}", review.reads.len() + 1, name(&p.name)),
                        json!(p.value),
                    );
                    properties.insert(p.name.as_str(), &p.value);
                }
                Step::SetHeader(h) => {
                    headers.insert(h.name.as_str(), &h.value);
                }
                Step::To(send) => review.request(send, &properties, &headers)?,
                Step::Handoff(h) => {
                    let pin = pack.scripts.iter().find(|s| s.path == h.helper.file);
                    let exact = h.helper.entrypoint == "next_inputs"
                        && pin.is_some_and(|s| s.digest.hex() == COPY_HELPER)
                        && asset(&h.helper.file).as_deref() == Some(COPY_HELPER);
                    let slot = match &h.slot {
                        HandoffSlot::Query(key) => format!("query.{}", name(key)),
                        HandoffSlot::Path(key) => format!("path.{}", name(key)),
                        HandoffSlot::Body(pointer) => format!(
                            "body{}",
                            pointer.split('/').map(name).collect::<Vec<_>>().join("/")
                        ),
                    };
                    review.handoffs.push(json!({
                        "from": name(&h.from), "to":name(&h.to), "slot":slot,
                        "helperReview": if exact {"exact-copy"} else {"manual"},
                        "helperDigest":pin.map(|s|s.digest.as_str()),
                        "meaning": if exact {"The helper copies one declared field. It does not check who the link belongs to."}
                            else {"The helper has no matching review. Inspect the exact code before relying on this transfer."},
                    }));
                    review.compared.insert("handoff".to_owned(), json!(h));
                    properties.clear();
                    headers.clear();
                }
                _ => {}
            }
        }
        if let Err(reason) =
            registry_adapter_core::check_handoff_steps(pack, &route.steps, route.evidence.is_some())
        {
            review.blockers.push(format!(
                "The pack owner must repair this route before use. {reason}."
            ));
        } else if !review.handoffs.is_empty() {
            let budget = registry_adapter_core::evidence_route_worst_case(pack, &route.steps);
            review.maximum_data_attempts = (!budget.uncountable).then_some(budget.data_operations);
        }
        for script in pack.scripts.iter() {
            let file = name(script.path.strip_prefix("scripts/").unwrap_or_default());
            review
                .compared
                .insert(format!("scripts/{file}"), json!(script.digest));
        }
        review.compared.insert(
            "reply checks and extraction".to_owned(),
            json!(route
                .steps
                .iter()
                .filter(|s| matches!(s, Step::SetBody(_) | Step::ValidateSchema(_)))
                .collect::<Vec<_>>()),
        );
        review
            .compared
            .insert("inputs".to_owned(), json!(source.inputs));
        review
            .compared
            .insert("connection".to_owned(), json!(source.connection));
        review
            .compared
            .insert("route".to_owned(), json!(source.route));
        review
            .compared
            .insert("schemas".to_owned(), json!(route.evidence));
        for endpoint in pack
            .endpoints
            .iter()
            .filter(|e| review.endpoints.contains(e.id.as_str()))
        {
            review
                .compared
                .insert(format!("endpoint {}", endpoint.id), json!(endpoint));
        }
        Ok(review)
    }

    fn differences(&self, before: &Self) -> Changes {
        let mut changes = Changes::default();
        let keys = before
            .compared
            .keys()
            .chain(self.compared.keys())
            .collect::<BTreeSet<_>>();
        for field in keys {
            let next = self.compared.get(field);
            let action = match (before.compared.get(field), next) {
                (None, Some(_)) => "Added",
                (Some(_), None) => "Removed",
                (a, b) if a != b => "Changed",
                _ => continue,
            };
            let request = field.starts_with("read ");
            changes.request_changed |= request;
            let risk = if request && field.contains(" query.") {
                if next.is_none_or(|expr| expr.get("constant").is_some()) {
                    ". Check for a wider scope or an unapproved outgoing field."
                } else if field.starts_with("read 2 ") {
                    ". Check whether this discloses the initial identifier to the second recipient."
                } else {
                    ". Check the source of this outgoing field."
                }
            } else if field.starts_with("scripts/") {
                ". Review the code again before relying on the link or status checks."
            } else {
                ""
            };
            changes.descriptions.push(format!("{action} {field}{risk}"));
        }
        changes
    }
}

#[derive(Default)]
struct Changes {
    request_changed: bool,
    descriptions: Vec<String>,
}

fn local_target(path: &Path, project: &EvidenceProject) -> Result<EvidenceTarget> {
    let path = crate::target::target_path(path);
    let bytes = crate::authored::read_authored_file(&path, "Evidence target")?;
    let target = read_target(&path.to_string_lossy(), &bytes)?.value;
    if target.project != project.project.id {
        bail!("lookup comparison requires targets for this Evidence project");
    }
    Ok(target)
}

fn authority(
    path: &Path,
    target: &EvidenceTarget,
    project: &EvidenceProject,
) -> Option<EvidenceTargetAuthority> {
    let path = crate::target::target_path(path);
    let file = crate::normalized::safe_asset(
        crate::normalized::target_directory(&path),
        &target.authority,
    )
    .ok()?;
    let bytes = crate::authored::read_authored_file(&file, "target authority").ok()?;
    let authority = read_authority(&file.to_string_lossy(), &bytes, project)
        .ok()?
        .value;
    (authority.target == target.id && authority.project == project.project.id).then_some(authority)
}

#[derive(Default)]
struct Environment {
    current: Option<EvidenceTarget>,
    previous: Option<EvidenceTarget>,
    authority: Option<EvidenceTargetAuthority>,
}

impl Environment {
    fn selected(
        project: &EvidenceProject,
        target: Option<&Path>,
        previous: Option<&Path>,
    ) -> Result<Self> {
        let current = target.map(|path| local_target(path, project)).transpose()?;
        let previous = previous
            .map(|path| local_target(path, project))
            .transpose()?;
        let authority = target
            .zip(current.as_ref())
            .and_then(|(path, t)| authority(path, t, project));
        Ok(Self {
            current,
            previous,
            authority,
        })
    }

    fn bindings(&self, source: &Source, review: &mut Review, before: Option<&Review>) -> Value {
        let mut bindings = BTreeMap::new();
        for endpoint in &review.endpoints {
            let binding = |target: &EvidenceTarget| {
                target
                    .connections
                    .get(&source.connection)
                    .and_then(|connection| {
                        connection
                            .endpoints
                            .iter()
                            .find(|(id, _)| id.as_str() == endpoint)
                    })
                    .map(|(_, binding)| binding.clone())
            };
            // Both targets may already contain both destinations. Check which
            // one each read actually selects before comparing the addresses.
            let switched = before.is_some_and(|old| {
                old.compared.get("connection") != review.compared.get("connection")
                    || review.reads.iter().enumerate().any(|(index, read)| {
                        read["endpoint"] == endpoint.as_str()
                            && old
                                .reads
                                .get(index)
                                .is_none_or(|prior| prior["endpoint"] != read["endpoint"])
                    })
            });
            let status = match (
                self.current.as_ref().and_then(binding),
                self.previous.as_ref().and_then(binding),
            ) {
                _ if self.current.is_none() => "not-selected",
                (None, _) => "missing",
                (Some(_), _) if switched => "binding-changed",
                (Some(_), _) if self.previous.is_none() => "no-baseline",
                (Some(_), None) => "new-binding",
                (Some(next), Some(old)) if next.origin != old.origin => "address-changed",
                (Some(next), Some(old)) if next != old => "binding-changed",
                _ => "address-unchanged",
            };
            let fix = match status {
                "missing" => Some("supply the missing connection"),
                "new-binding" => Some("verify the new binding"),
                "binding-changed" => Some("confirm the recipient of the changed binding"),
                "address-changed" => Some("verify the changed destination"),
                _ => None,
            };
            if let Some(fix) = fix {
                review.blockers.push(format!(
                    "The operator must {fix} for {} / {endpoint} before use.",
                    source.connection
                ));
            }
            bindings.insert(endpoint, status);
        }
        let limit = self.current.as_ref().map(|target| {
            target.source_acquisition.map_or(
                registry_adapter_core::DEFAULT_MAXIMUM_DATA_OPERATIONS,
                |limits| limits.maximum_data_operations.get(),
            )
        });
        if let Some((required, available)) = review
            .maximum_data_attempts
            .zip(limit)
            .filter(|(required, available)| required > available)
        {
            review.blockers.push(format!("The route can attempt {required} data operations. The target allows {available}. The operator and pack owner must agree a sufficient budget or reduce the route before use."));
        }
        if self.current.is_some() && self.authority.is_none() {
            review.blockers.push("The operator must supply valid target authority before use. Grant coverage is unknown.".to_owned());
        }
        review.blockers.push("Do not use a target until the operator confirms the approved recipient for each request. An address or a passing example cannot establish approval.".to_owned());
        json!({
            "target": self.current.as_ref().map(|t| &t.id),
            "status": if self.current.is_some() { "selected" } else { "no-target" },
            "bindings": bindings,
            "recipient": "unverified",
            "maximumDataOperations": limit,
            "configuredDeadlineMilliseconds": self.current.as_ref()
                .and_then(|t| t.source_acquisition.map(|s| s.deadline_milliseconds))
        })
    }
}

fn uses(project: &EvidenceProject, id: &str, environment: &Environment) -> Vec<Value> {
    project
        .assertion_definitions
        .iter()
        .filter(|(_, definition)| {
            let acquisition = &definition.acquisition;
            acquisition
                .source
                .as_ref()
                .is_some_and(|source| source.as_str() == id)
                || acquisition
                    .holder_presented
                    .as_ref()
                    .is_some_and(|h| h.source.as_str() == id)
        })
        .map(|(key, definition)| {
            let grant_profiles = environment.authority.as_ref().map(|a| {
                a.access_profiles
                    .iter()
                    .filter(|(_, profile)| {
                        profile.grants.iter().any(|grant| grant.definition == *key)
                    })
                    .map(|(id, profile)| {
                        json!({
                            "profile": id,
                            "authority": profile.authority,
                            "actorKind": profile.actor_kind
                        })
                    })
                    .collect::<Vec<_>>()
            });
            let coverage = match &grant_profiles {
                None if environment.current.is_none() => "no-target",
                None => "authority-unavailable",
                Some(profiles) if profiles.is_empty() => "no-matching-grant",
                Some(_) => "declared",
            };
            let ceiling = &definition.grant_ceiling;
            json!({
                "definition": key,
                "checkPurposeAt": format!("evidence.yaml:/assertionDefinitions/{key}/purpose"),
                "grantCoverage": coverage,
                "outputs": definition.outputs.keys().collect::<Vec<_>>(),
                "derivationInputs": definition.derive.selector_inputs,
                "validitySeconds": definition.validity_seconds,
                "hasFixture": definition.fixtures.is_some(),
                "grantCeiling": {
                    "authorities": ceiling.authorities,
                    "actorKinds": ceiling.actor_kinds,
                    "valueOrigins": ceiling.value_origins
                },
                "targetGrantProfiles": grant_profiles
            })
        })
        .collect()
}

fn render(
    id: &str,
    project: &EvidenceProject,
    source: &Source,
    mut review: Review,
    before: Option<Review>,
    environment: &Environment,
) -> Value {
    let differences = before
        .as_ref()
        .map(|old| review.differences(old))
        .unwrap_or_default();
    let comparison = if before.is_none() {
        "initial"
    } else if differences.descriptions.is_empty() {
        "unchanged"
    } else {
        "changed"
    };
    let selected = environment.bindings(source, &mut review, before.as_ref());
    if differences.request_changed {
        review.blockers.push("The pack owner must explain the changed request and remove any unapproved fields. The owner must approve the exact scope before use.".to_owned());
    }
    review.blockers.push("The pack owner must show that both replies are complete and match their requests. Verify exactly one link, the status rules and any scripted request body. Confirm that the second request sends only approved fields and does not reveal the initial identifier without approval.".to_owned());
    let inputs = source
        .inputs
        .iter()
        .map(|(key, v)| (name(key), &v.selector))
        .collect::<BTreeMap<_, _>>();
    let definitions = uses(project, id, environment);
    json!({
        "source": id,
        "comparison": comparison,
        "differences": differences.descriptions,
        "blockers": review.blockers,
        "examples": "not-run",
        "project": {
            "connection": source.connection,
            "route": source.route,
            "inputs": inputs,
            "maximumDataAttempts": review.maximum_data_attempts,
            "accounting": "Data attempts include any retry after credential refresh. Token requests are counted separately.",
            "definitionCoverage": if definitions.is_empty() { "no-definition" } else { "referenced" },
            "uses": definitions,
            "reads": review.reads,
            "handoffs": review.handoffs
        },
        "selectedEnvironment": selected,
        "previous": before.filter(|_| comparison == "changed").map(|old| json!({
            "connection": old.compared.get("connection"),
            "reads": old.reads,
            "handoffs": old.handoffs
        })),
    })
}

fn from_snapshot(snapshot: &BTreeMap<String, Contents>, source: &Source) -> Result<Option<Review>> {
    let root = format!("adapter-packs/{}", source.pack.id);
    let path = format!("{root}/pack.yaml");
    let Some(file) = snapshot.get(&path) else {
        return Ok(None);
    };
    let pack = decode_adapter_pack(&path, &file.text)?;
    Review::collect(source, &pack, |file| {
        snapshot
            .get(&format!("{root}/{file}"))
            .map(|content| digest(content.text.as_bytes()))
    })
    .map(Some)
}

impl Candidate {
    pub(crate) fn lookup_reviews(
        &self,
        target: Option<&Path>,
        previous_target: Option<&Path>,
    ) -> Result<Vec<Value>> {
        let read = |snapshot: &BTreeMap<String, Contents>| -> Result<_> {
            Ok(read_project(
                PROJECT_FILE,
                snapshot
                    .get(PROJECT_FILE)
                    .context("missing evidence.yaml")?
                    .text
                    .as_bytes(),
            )?
            .value)
        };
        let before = read(&self.before)?;
        let project = read(&self.after)?;
        let mut reviews = Vec::new();
        // Never silently ignore an explicitly requested comparison file,
        // even when no linked route has changed. Otherwise leave target
        // loading to the normal validator until a linked review needs it.
        let mut environment = previous_target
            .map(|previous| Environment::selected(&project, target, Some(previous)))
            .transpose()?;
        for (id, source) in &project.sources {
            if !self.report.sources.iter().any(|key| key == id.as_str())
                && self
                    .before
                    .get(&format!("adapter-packs/{}/pack.yaml", source.pack.id))
                    == self
                        .after
                        .get(&format!("adapter-packs/{}/pack.yaml", source.pack.id))
            {
                continue;
            }
            let Some(mut review) = from_snapshot(&self.after, source)? else {
                continue;
            };
            // A reviewed resolution may replace an unreadable local pack.
            // Require the candidate to decode, but never require the broken
            // prior copy to decode in order to repair it.
            let prior = before.sources.get(id);
            let old = prior.and_then(|s| from_snapshot(&self.before, s).ok().flatten());
            if review.handoffs.is_empty() && old.as_ref().is_none_or(|r| r.handoffs.is_empty()) {
                continue;
            }
            let unavailable = prior.is_some() && old.is_none();
            if unavailable {
                review.blockers.push(
                    "The previous pack is missing or unreadable. The pack owner must review both reads in full.".to_owned()
                );
            }
            if environment.is_none() {
                environment = Some(Environment::selected(&project, target, None)?);
            }
            let mut entry = render(
                id.as_str(),
                &project,
                source,
                review,
                old,
                environment.as_ref().expect("selected once above"),
            );
            if unavailable {
                entry["comparison"] = json!("prior-unavailable");
            }
            reviews.push(entry);
        }
        Ok(reviews)
    }
}

pub(crate) fn project_reviews(
    project: &EvidenceProject,
    routes: &[registry_evidence_authoring::compile::CheckedPackRoute],
    selected: Option<(EvidenceTarget, EvidenceTargetAuthority)>,
    mut validation: Option<(&Path, &mut registry_platform_yaml::Report)>,
) -> Result<Vec<Value>> {
    let (current, authority) = selected.unzip();
    let environment = Environment {
        current,
        previous: None,
        authority,
    };
    let mut reviews = Vec::new();
    for (id, source) in &project.sources {
        let Some(route) = routes
            .iter()
            .find(|r| r.pack == source.pack && r.route == source.route)
        else {
            continue;
        };
        let pack = decode_adapter_pack("pack.yaml", std::str::from_utf8(&route.pack_bytes)?)?;
        if !pack
            .source_routes
            .iter()
            .any(|r| r.id == source.route && r.steps.iter().any(|s| matches!(s, Step::Handoff(_))))
        {
            continue;
        }
        let review = Review::collect(source, &pack, |file| {
            route.artifacts.get(file).map(|bytes| digest(bytes))
        })?;
        if let (Some((path, diagnostics)), Some(target)) =
            (validation.as_mut(), environment.current.as_ref())
        {
            let key = &source.connection;
            let connection = target.connections.get(key);
            for endpoint in &review.endpoints {
                if connection.is_some_and(|c| c.endpoints.keys().any(|id| id.as_str() == endpoint))
                {
                    continue;
                }
                let pointer = if connection.is_some() {
                    format!("/connections/{key}/endpoints/{endpoint}")
                } else {
                    format!("/connections/{key}")
                };
                let refusal = crate::authoring::AuthoredDiagnostic {
                    code: "evidence.target.source-connection-missing".to_owned(),
                    path: format!("{}:{pointer}", path.display()),
                    message: format!(
                        "Source `{id}` cannot complete both reads. Connection `{key}` needs the `{endpoint}` endpoint."
                    ),
                };
                let mut diagnostic = crate::authored::compiler_diagnostic(&refusal);
                diagnostic.artifact = Some("deployment-target".to_owned());
                diagnostics.push(diagnostic);
                if connection.is_none() {
                    break;
                }
            }
        }
        let mut entry = render(id.as_str(), project, source, review, None, &environment);
        entry["comparison"] = json!("current");
        reviews.push(entry);
    }
    Ok(reviews)
}

pub(crate) fn write_reviews(report: &Value, out: &mut dyn std::io::Write) -> std::io::Result<()> {
    for review in report["lookupReview"].as_array().into_iter().flatten() {
        let project = &review["project"];
        let environment = &review["selectedEnvironment"];
        let text = |v: &Value| v.as_str().unwrap_or("unknown").to_owned();
        writeln!(out, "Linked lookup {}", text(&review["source"]))?;
        for blocker in review["blockers"].as_array().into_iter().flatten() {
            writeln!(out, "  {}", text(blocker))?;
        }
        writeln!(out, "  Examples  No fixtures run during this inspection.")?;
        writeln!(
            out,
            "  Project  Route {} uses connection {}.",
            text(&project["route"]),
            text(&project["connection"])
        )?;
        if let Some(maximum) = project["maximumDataAttempts"].as_u64() {
            writeln!(
                out,
                "    At most {maximum} data attempts, including retries after credential refresh. Token requests count separately."
            )?;
        }
        if project["definitionCoverage"] == "no-definition" {
            writeln!(out, "    No definition uses this lookup.")?;
        }
        for use_site in project["uses"].as_array().into_iter().flatten() {
            writeln!(
                out,
                "    {} has a validity of {} seconds.",
                text(&use_site["definition"]),
                use_site["validitySeconds"]
            )?;
            writeln!(
                out,
                "      Confirm the approved purpose at {}.",
                text(&use_site["checkPurposeAt"])
            )?;
            match use_site["grantCoverage"].as_str() {
                Some("no-target") => {
                    writeln!(out, "      No target selected. Grants are unknown.")?
                }
                Some("no-matching-grant") => {
                    writeln!(out, "      No matching grant in the selected target.")?
                }
                Some("declared") => {
                    for grant in use_site["targetGrantProfiles"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        writeln!(
                            out,
                            "      Profile {} declares {} authority. Actor kind {}.",
                            text(&grant["profile"]),
                            text(&grant["authority"]),
                            grant["actorKind"].as_str().unwrap_or("unspecified")
                        )?;
                    }
                }
                _ => writeln!(
                    out,
                    "      Target authority unavailable. Grants are unknown."
                )?,
            }
            for input in use_site["derivationInputs"]
                .as_array()
                .into_iter()
                .flatten()
            {
                writeln!(
                    out,
                    "      The derivation also uses the {} role. Check the source inputs separately.",
                    text(&input["role"])
                )?;
            }
        }
        for (i, read) in project["reads"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if let Some(h) = i.checked_sub(1).and_then(|j| project["handoffs"].get(j)) {
                writeln!(
                    out,
                    "    Pass {} to {} in {}. {}",
                    text(&h["from"]),
                    text(&h["to"]),
                    text(&h["slot"]),
                    text(&h["meaning"])
                )?;
            }
            writeln!(
                out,
                "    Read {}  {} {} on {} ({})",
                i + 1,
                text(&read["method"]),
                text(&read["path"]),
                text(&read["endpoint"]),
                text(&read["operation"])
            )?;
            for group in ["query", "pathParameters", "headers"] {
                for (field, value) in read[group].as_object().into_iter().flatten() {
                    writeln!(out, "      {group}.{field} = {}", text(value))?;
                }
            }
            if let Some(body) = read["body"].as_str() {
                writeln!(out, "      body = {body}")?;
            }
        }
        writeln!(
            out,
            "  Selected environment  {}. Recipient unverified.",
            environment["target"].as_str().unwrap_or("None selected")
        )?;
        for (endpoint, status) in environment["bindings"].as_object().into_iter().flatten() {
            writeln!(out, "    {endpoint}  {}", text(status))?;
        }
        if let Some(ceiling) = environment["maximumDataOperations"].as_u64() {
            writeln!(
                out,
                "    At most {ceiling} data operations in the whole lookup."
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_pins_match_only_the_shipped_linked_request_templates_and_helper() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence");
        let mut requests = BTreeSet::new();
        for path in [
            "examples/linked-lookups/adapter-packs/households",
            "examples/linked-lookups/adapter-packs/districts",
            "source-recipes/dhis2-tracker-linked/adapter-packs/dhis2-tracker-linked",
            "source-recipes/opencrvs-event-repeat/adapter-packs/opencrvs-event-repeat",
        ] {
            let dir = root.join(path);
            let text = std::fs::read_to_string(dir.join("pack.yaml")).unwrap();
            let pack = decode_adapter_pack("pack.yaml", &text).unwrap();
            let mut copies = 0;
            for step in &pack.source_routes[0].steps {
                match step {
                    Step::To(send) => {
                        let bytes =
                            registry_platform_crypto::canonicalize_json(&json!(send)).unwrap();
                        requests.insert(digest(&bytes));
                    }
                    Step::Handoff(h) => {
                        copies += 1;
                        let bytes = std::fs::read(dir.join(&h.helper.file)).unwrap();
                        assert_eq!(digest(&bytes), COPY_HELPER, "{path}");
                        assert_eq!(h.helper.entrypoint, "next_inputs");
                    }
                    _ => {}
                }
            }
            assert_eq!(copies, 1, "{path}");
        }
        assert_eq!(
            requests,
            PUBLIC_REQUESTS.iter().map(|s| s.to_string()).collect()
        );
    }

    #[test]
    fn an_uncontracted_handoff_cannot_pass_the_owner_review() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/linked-lookups");
        let (project, _) = crate::normalized::compile(&root).unwrap();
        let source = project
            .sources
            .values()
            .find(|s| s.pack.id.as_str() == "districts")
            .unwrap();
        let text = std::fs::read_to_string(root.join("adapter-packs/districts/pack.yaml")).unwrap();
        let mut invalid = json!(decode_adapter_pack("pack.yaml", &text).unwrap());
        invalid["sourceRoutes"][0]
            .as_object_mut()
            .unwrap()
            .remove("evidence");
        let pack = serde_json::from_value(invalid).unwrap();
        let review = Review::collect(source, &pack, |_| None).unwrap();
        assert!(review
            .blockers
            .iter()
            .any(|m| m.contains("Evidence source entry point")));
    }

    #[test]
    fn switching_to_an_existing_binding_requires_a_new_recipient_review() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/linked-lookups");
        let (project, _) = crate::normalized::compile(&root).unwrap();
        let source = project
            .sources
            .values()
            .find(|s| s.pack.id.as_str() == "districts")
            .unwrap();
        let pack = decode_adapter_pack("pack.yaml", include_str!(
            "../../../../products/evidence/examples/linked-lookups/adapter-packs/districts/pack.yaml"
        )).unwrap();
        let mut target = local_target(&root.join("local-target.yaml"), &project).unwrap();
        let alternate: registry_platform_yaml::LocalId =
            serde_json::from_value(json!("alternate")).unwrap();
        let mut connection = target.connections[&source.connection].clone();
        let mut alternate_endpoint = connection.endpoints.values().next().unwrap().clone();
        alternate_endpoint.origin =
            serde_json::from_value(json!("https://alternate.example.invalid")).unwrap();
        connection
            .endpoints
            .insert(alternate.clone(), alternate_endpoint.clone());
        target
            .connections
            .insert(source.connection.clone(), connection.clone());
        for endpoint in connection.endpoints.values_mut() {
            *endpoint = alternate_endpoint.clone();
        }
        target.connections.insert(alternate.clone(), connection);
        let environment = Environment {
            previous: Some(target.clone()),
            current: Some(target),
            authority: None,
        };
        for changed_connection in [true, false] {
            let before = Review::collect(source, &pack, |_| None).unwrap();
            let mut next_source = source.clone();
            let mut next_pack = json!(pack);
            let key = if changed_connection {
                next_source.connection = alternate.clone();
                "districts"
            } else {
                let steps = next_pack["sourceRoutes"][0]["steps"]
                    .as_array_mut()
                    .unwrap();
                let second = steps
                    .iter_mut()
                    .rev()
                    .find(|s| s.get("to").is_some())
                    .unwrap();
                second["to"]["uri"] = json!("http:alternate");
                "alternate"
            };
            let next: AdapterPack = serde_json::from_value(next_pack).unwrap();
            let after = Review::collect(&next_source, &next, |_| None).unwrap();
            let result = render(
                "person-district",
                &project,
                &next_source,
                after,
                Some(before),
                &environment,
            );
            assert_eq!(
                result["selectedEnvironment"]["bindings"][key],
                "binding-changed"
            );
            assert!(result["blockers"].to_string().contains("changed binding"));
        }
    }

    #[test]
    fn failure_policy_and_hidden_script_changes_cannot_look_unchanged() {
        let pack = decode_adapter_pack("pack.yaml", include_str!(
            "../../../../products/evidence/examples/linked-lookups/adapter-packs/districts/pack.yaml"
        )).unwrap();
        let source: Source = serde_json::from_value(json!({
            "pack": {"id":pack.id,"version":pack.version},
            "route": "district", "connection": "local",
            "acquisitionPosture": "record-transformed"
        }))
        .unwrap();
        let mut original = json!(pack);
        original["scripts"][0]["path"] = json!(format!("scripts/{}.rhai", "a".repeat(128)));
        original["scripts"][1]["path"] = json!(format!("scripts/{}.rhai", "b".repeat(128)));
        let collect = |value| {
            let pack: AdapterPack = serde_json::from_value(value).unwrap();
            Review::collect(&source, &pack, |_| None).unwrap()
        };
        let before = collect(original.clone());
        for (key, value) in [
            ("throwExceptionOnFailure", json!(false)),
            ("okStatusCodeRange", json!("200-399")),
        ] {
            let mut changed = original.clone();
            let send = changed["sourceRoutes"][0]["steps"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s.get("to").is_some())
                .unwrap();
            send["to"]["parameters"][key] = value;
            let summary = collect(changed).differences(&before).descriptions.join(" ");
            assert!(summary.contains("failure policy"), "{summary}");
            assert!(!summary.contains("200-399"));
        }
        original["scripts"][0]["digest"] = json!(format!("sha256:{}", "0".repeat(64)));
        let summary = collect(original)
            .differences(&before)
            .descriptions
            .join(" ");
        assert!(summary.contains("pack"), "{summary}");
        assert!(!summary.contains(&"a".repeat(128)));
    }

    #[test]
    fn native_diff_flags_changed_scope_an_extra_identifier_and_unverified_links() {
        let pack = decode_adapter_pack("pack.yaml",include_str!("../../../../products/evidence/source-recipes/dhis2-tracker-linked/adapter-packs/dhis2-tracker-linked/pack.yaml")).unwrap();
        let source: Source = serde_json::from_value(json!({
            "pack":{"id":pack.id,"version":pack.version},
            "route":pack.source_routes.iter().next().unwrap().id,"connection":"local",
            "acquisitionPosture":"record-transformed"
        }))
        .unwrap();
        let before = Review::collect(&source, &pack, |_| None).unwrap();
        assert_eq!(before.reads[1]["query"]["orgUnitMode"], "constant SELECTED");
        let mut update = json!(pack);
        let query = &mut update["sourceRoutes"][0]["steps"][9]["to"]["parameters"]["query"];
        query["orgUnitMode"] = json!({"constant":"ALL"});
        query["originalId"] = json!({"exchangeProperty":"initialId"});
        let changed: AdapterPack = serde_json::from_value(update).unwrap();
        let after = Review::collect(&source, &changed, |_| None).unwrap();
        let summary = after.differences(&before).descriptions.join(" ");
        assert!(
            summary.contains("query.orgUnitMode") && summary.contains("wider scope"),
            "{summary}"
        );
        assert!(
            summary.contains("query.originalId") && summary.contains("initial identifier"),
            "{summary}"
        );
        assert!(after
            .blockers
            .iter()
            .any(|message| message.contains("pack owner")));
        assert_eq!(after.handoffs[0]["helperReview"], "manual");
    }
}

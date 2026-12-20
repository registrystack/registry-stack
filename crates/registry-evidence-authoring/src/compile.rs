//! Deterministic lowering into the retained bounded runtime bundle model.
//! Bytes are supplied by the caller. No source data or secret is accepted here.
use crate::{
    finding::{FieldPath, Finding},
    project::{self, AcquisitionPosture, EvidenceProject, PackReference},
};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const ADAPTER_PACK_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "AdapterPack",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/adapter/pack/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Debug)]
pub struct CompiledProject {
    pub model: Value,
    pub artifacts: BTreeMap<String, Vec<u8>>,
    pub functions: Vec<Value>,
    /// The checked route result contracts used by derivation/type projection.
    pub source_facts: BTreeMap<String, Value>,
}

/// Exact, already-checked pack closure supplied by tooling or an in-memory
/// editor host. This crate performs no pack loading and no I/O.
#[derive(Clone, Debug)]
pub struct CheckedPackRoute {
    pub pack: PackReference,
    pub route: registry_platform_yaml::LocalId,
    pub digest: String,
    pub inputs_schema: Value,
    pub facts_schema: Value,
    pub acquisition_posture: AcquisitionPosture,
    pub pack_bytes: Vec<u8>,
    pub artifacts: BTreeMap<String, Vec<u8>>,
}

/// Compile one validated project and reviewed function assets. Target bindings
/// are intentionally absent: the package only names connection identifiers.
pub fn compile(
    project: &EvidenceProject,
    scripts: &BTreeMap<String, String>,
) -> Result<CompiledProject, Vec<Finding>> {
    compile_with_pack_routes(project, scripts, &[])
}

/// Compile against explicit checked pack/route closures. A Source without an
/// exact closure is refused instead of being lowered to the retired executor.
pub fn compile_with_pack_routes(
    project: &EvidenceProject,
    scripts: &BTreeMap<String, String>,
    pack_routes: &[CheckedPackRoute],
) -> Result<CompiledProject, Vec<Finding>> {
    let mut findings = project::validate_project(project);
    if !findings.is_empty() {
        return Err(findings);
    }
    let mut artifacts = BTreeMap::new();
    let mut functions = Vec::new();
    for (function_id, function) in &project.functions {
        let at = FieldPath::root()
            .key("derivations")
            .map_key(function_id.to_string());
        let Some(script) = scripts.get(&function.source) else {
            findings.push(Finding::new(
                at.key("source"),
                "derivation-asset-missing",
                "the named Derivation asset was not supplied",
            ));
            continue;
        };
        findings.extend(
            crate::derivation::validate_function(script, function.interface)
                .into_iter()
                .map(|mut finding| {
                    finding.field = finding.field.under(&at);
                    finding
                }),
        );
        let mut sites = Vec::new();
        for (id, definition) in &project.assertion_definitions {
            if &definition.derive.function == function_id {
                sites.push(format!("/assertionDefinitions/{id}/derive"));
            }
        }
        functions.push(json!({"id": function_id, "interface": function.interface, "arity": crate::derivation::function_arity(script,function.interface), "source": function.source, "label":function.label, "description":function.description, "capabilities": function.interface.capabilities(), "callSites": sites}));
    }
    if !findings.is_empty() {
        return Err(findings);
    }
    let function = |id: &registry_platform_yaml::LocalId| {
        project
            .functions
            .get(id)
            .expect("validated Derivation reference")
    };
    let mut sources = Map::new();
    let mut source_facts = BTreeMap::new();
    let mut pack_facts_before_projection = BTreeMap::new();
    for (id, source) in &project.sources {
        let source_at = FieldPath::root().key("sources").map_key(id.to_string());
        let matches = pack_routes
            .iter()
            .filter(|route| route.pack == source.pack && route.route == source.route)
            .collect::<Vec<_>>();
        let Some(route) = matches.first().copied() else {
            findings.push(Finding::new(
                source_at.clone().key("pack"),
                "source-pack-closure-missing",
                "supply the checked closure for this exact pack version and route",
            ));
            continue;
        };
        if matches.len() != 1 {
            findings.push(Finding::new(
                source_at.clone().key("pack"),
                "source-pack-closure-ambiguous",
                "supply exactly one checked closure for this pack version and route",
            ));
            continue;
        }
        findings.extend(verify_pack_closure(route, source_at.clone()));
        let Some(route_inputs) = closed_schema_properties(&route.inputs_schema) else {
            findings.push(Finding::new(
                source_at.clone().key("route"),
                "source-route-input-schema",
                "the checked route input schema must be a closed object",
            ));
            continue;
        };
        let Some(route_facts) = closed_schema_properties(&route.facts_schema) else {
            findings.push(Finding::new(
                source_at.clone().key("route"),
                "source-route-facts",
                "the checked route facts schema must be a closed object",
            ));
            continue;
        };
        if route_facts.is_empty() || route_facts.len() > 64 {
            findings.push(Finding::new(
                source_at.clone().key("route"),
                "source-route-facts",
                "the checked route must declare between one and 64 typed final facts",
            ));
        }
        if posture_rank(source.acquisition_posture) < posture_rank(route.acquisition_posture) {
            findings.push(Finding::new(
                source_at.clone().key("acquisitionPosture"),
                "source-acquisition-posture",
                "the binding cannot claim a stronger posture than the checked route contract",
            ));
        }
        for required in route.inputs_schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !source.inputs.keys().any(|input| input.as_str() == required) {
                findings.push(Finding::new(
                    source_at.clone().key("inputs"),
                    "source-route-input-required",
                    format!("map required route input {required}"),
                ));
            }
        }
        // A root `oneOf` of required sets lists the route's lookup keys. The
        // binding must map every input of at least one of them; each target
        // grant then supplies exactly one (checked at activation).
        let alternatives = route_input_alternatives(&route.inputs_schema);
        if !alternatives.is_empty()
            && !alternatives.iter().any(|alternative| {
                alternative
                    .iter()
                    .all(|input| source.inputs.keys().any(|mapped| mapped.as_str() == *input))
            })
        {
            let listed = alternatives
                .iter()
                .map(|alternative| alternative.join(" and "))
                .collect::<Vec<_>>()
                .join(", or ");
            findings.push(Finding::new(
                source_at.clone().key("inputs"),
                "source-route-input-alternative",
                format!("map every input of one route input alternative: {listed}"),
            ));
        }
        for (input_name, binding) in &source.inputs {
            let input_at = source_at
                .clone()
                .key("inputs")
                .map_key(input_name.to_string());
            let Some(contract) = route_inputs.get(input_name.as_str()) else {
                findings.push(Finding::new(
                    input_at,
                    "source-route-input-unknown",
                    "map only inputs declared by the checked route contract",
                ));
                continue;
            };
            if let Some(field) = project
                .selector_profiles
                .get(&binding.selector.profile)
                .and_then(|profile| profile.fields.get(&binding.selector.field))
            {
                let selector_schema = project::value_schema(&crate::selector::compiled(field));
                if !input_schema_accepts(contract, &selector_schema) {
                    findings.push(Finding::new(
                        input_at.key("selector"),
                        "source-route-input-type",
                        "the authorized selector field does not fit the checked route input schema",
                    ));
                }
            }
        }
        let mut facts_path = format!("schemas/source-facts/{id}.schema.json");
        let mut reviewed_schema = None;
        let (facts_schema, projection) = if let Some(projection) = &source.projection {
            let at = source_at.clone().key("projection");
            let (Some(script), Some(schema)) = (
                scripts.get(&projection.source),
                scripts.get(&projection.schema),
            ) else {
                findings.push(Finding::new(
                    at,
                    "source-projection-asset",
                    "supply the project-owned projection script and JSON Schema",
                ));
                continue;
            };
            if script.len() > crate::layout::MAX_DERIVATION_BYTES as usize
                || schema.len() > 256 * 1024
            {
                findings.push(Finding::new(
                    at,
                    "source-projection-asset",
                    "source projection assets exceed their declared byte bounds",
                ));
                continue;
            }
            if let Err(error) = crate::derivation::validate_projection_function(
                script,
                &projection.entrypoint,
                projection.mapping.is_some(),
            ) {
                let (code, message) = match error {
                    crate::derivation::ProjectionFunctionError::MissingMapping => (
                        "source-projection-mapping",
                        "a generated bound projection requires its reviewed mapping file and digest",
                    ),
                    crate::derivation::ProjectionFunctionError::Compile => (
                        "source-projection-compile",
                        "the source projection script must compile as Rhai",
                    ),
                    crate::derivation::ProjectionFunctionError::Signature => (
                        "source-projection-signature",
                        "the source projection script must expose exactly one named entrypoint with one source argument",
                    ),
                };
                findings.push(Finding::new(at.clone().key("source"), code, message));
                continue;
            }
            let schema_bytes = schema.as_bytes();
            let Ok(schema) = serde_json::from_str::<Value>(schema) else {
                findings.push(Finding::new(
                    at.key("schema"),
                    "source-projection-schema",
                    "the source projection schema must be JSON",
                ));
                continue;
            };
            if closed_schema_properties(&schema).is_none()
                || !crate::source_projection::schema_is_admissible(&schema)
            {
                findings.push(Finding::new(
                    at.key("schema"),
                    "source-projection-schema",
                    "the source projection schema must be a versioned closed bounded object with local references",
                ));
                continue;
            }
            let mut path = format!("derivations/source-projections/{id}.rhai");
            let mut compiled = json!({"entrypoint": projection.entrypoint,
                                      "digest": sha256_uri(script.as_bytes())});
            if let Some(pin) = &projection.mapping {
                // Mapped assets retain their authored names. They must fit
                // both Evidence's package alphabet and the Adapter loader's
                // relative path bound after the source prefix is added.
                let prefix = format!("source-projections/{id}");
                if projection.assets().any(|(asset, _, _)| {
                    prefix.len() + 1 + asset.len() > 256
                        || !asset.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b'/' | b'-')
                        })
                }) {
                    findings.push(Finding::new(
                        at.key("mapping"),
                        "source-projection-asset",
                        format!("use only ASCII letters, digits, dots, underscores, slashes and hyphens in mapped asset paths, up to 256 bytes including {prefix}/"),
                    ));
                    continue;
                }
                let Some(model) = scripts.get(&pin.file).filter(|model| {
                    model.len() <= crate::layout::MAX_DERIVATION_BYTES as usize
                        && sha256_uri(model.as_bytes()) == pin.digest.as_str()
                }) else {
                    findings.push(Finding::new(
                        at.key("mapping"),
                        "source-projection-mapping",
                        "supply the reviewed mapping within the script size limit and verify its SHA-256 digest",
                    ));
                    continue;
                };
                // Keep the authored relative layout under each package inventory.
                // Regeneration compares the model's paths and the exact bytes.
                path = format!("derivations/{prefix}/{}", projection.source);
                facts_path = format!("schemas/{prefix}/{}", projection.schema);
                reviewed_schema = Some(schema_bytes);
                let file = format!("derivations/{prefix}/{}", pin.file);
                insert_artifact(
                    &mut artifacts,
                    &file,
                    model.as_bytes().to_vec(),
                    at.clone().key("mapping"),
                )?;
                compiled["mapping"] = json!({"file":file, "digest":pin.digest});
            }
            compiled["script"] = json!(path);
            insert_artifact(
                &mut artifacts,
                &path,
                script.as_bytes().to_vec(),
                at.clone(),
            )?;
            (schema, Some(compiled))
        } else {
            (route.facts_schema.clone(), None)
        };
        if let Some(bytes) = reviewed_schema {
            insert_artifact(
                &mut artifacts,
                &facts_path,
                bytes.to_vec(),
                source_at.clone().key("projection").key("schema"),
            )?;
        } else {
            insert_json_artifact(
                &mut artifacts,
                &facts_path,
                &facts_schema,
                source_at.clone().key("route"),
            )?;
        }
        let digest_path = route
            .digest
            .strip_prefix("sha256:")
            .unwrap_or(&route.digest);
        let artifact_prefix = format!("adapter-packs/{}/{digest_path}", source.pack.id);
        if !route.pack_bytes.is_empty() {
            insert_artifact(
                &mut artifacts,
                &format!("{artifact_prefix}/pack.yaml"),
                route.pack_bytes.clone(),
                source_at.clone().key("pack"),
            )?;
        }
        for (path, bytes) in &route.artifacts {
            if !valid_pack_artifact_path(path) {
                findings.push(Finding::new(
                    source_at.clone().key("pack"),
                    "source-pack-artifact-path",
                    "checked pack artifact paths must be relative and traversal-free",
                ));
                continue;
            }
            insert_artifact(
                &mut artifacts,
                &format!("{artifact_prefix}/{path}"),
                bytes.clone(),
                source_at.clone().key("pack"),
            )?;
        }
        let mut compiled = json!({
            "pack": {"id":source.pack.id,"version":source.pack.version,"digest":route.digest,"artifactPrefix":artifact_prefix},
            "route": source.route,
            "connection": source.connection,
            "inputs": source.inputs,
            "posture": source.acquisition_posture,
            "factSchema": facts_path
        });
        if let Some(projection) = projection {
            pack_facts_before_projection.insert(id.as_str(), &route.facts_schema);
            compiled["projection"] = projection;
        }
        source_facts.insert(id.to_string(), facts_schema);
        sources.insert(id.to_string(), compiled);
    }
    if !findings.is_empty() {
        return Err(findings);
    }
    findings.extend(holder_presented_link_findings(project, pack_routes));
    if !findings.is_empty() {
        return Err(findings);
    }
    for (id, profile) in &project.selector_profiles {
        for (name, field) in &profile.fields {
            if let Some((path, version)) = field.codelist() {
                let at = FieldPath::root()
                    .key("lookups")
                    .map_key(id.to_string())
                    .key("fields")
                    .map_key(name.to_string())
                    .key("codelist");
                let bytes = scripts.get(path).ok_or_else(|| {
                    vec![Finding::new(
                        at.clone(),
                        "codelist-asset",
                        "the reviewed selector codelist asset was not supplied",
                    )]
                })?;
                let value =
                    crate::output::codelist_value(path, bytes.as_bytes()).ok_or_else(|| {
                        vec![Finding::new(
                            at.clone(),
                            "codelist-asset",
                            "the reviewed selector codelist asset is invalid",
                        )]
                    })?;
                if value["version"] != version {
                    return Err(vec![Finding::new(
                        at,
                        "codelist-identity",
                        "selector codelist version must match the reviewed asset",
                    )]);
                }
                insert_artifact(&mut artifacts, path, bytes.as_bytes().to_vec(), at)?;
            }
        }
    }
    let mut requirements = Vec::new();
    for (id, definition) in &project.assertion_definitions {
        let mut concepts = Vec::new();
        for (name, output) in &definition.outputs {
            let mut constraints = serde_json::to_value(output).expect("Output serializes");
            let map = constraints.as_object_mut().expect("Output is object");
            let label = map.remove("label");
            for field in ["concept", "type", "sdJwtVc", "description"] {
                map.remove(field);
            }
            if output.value_type == "controlled-category" && !output.values.is_empty() {
                map.remove("values");
                let path = inline_codelist_path(id.as_str(), name.as_str());
                insert_json_artifact(
                    &mut artifacts,
                    &path,
                    &json!({
                        "apiVersion": crate::formats::CODELIST_API_VERSION,
                        "kind": crate::formats::CODELIST_KIND,
                        "uri": format!("{}:values", output.concept),
                        "version": "1",
                        "type": "code-list",
                        "codes": output.values,
                    }),
                    FieldPath::root()
                        .key("assertionDefinitions")
                        .map_key(id.to_string())
                        .key("outputs")
                        .map_key(name.to_string())
                        .key("values"),
                )?;
                map.insert("codelist".to_owned(), json!(path));
                map.insert(
                    "categoryScheme".to_owned(),
                    json!(format!("{}:values", output.concept)),
                );
                map.insert("schemeVersion".to_owned(), json!("1"));
                map.insert(
                    "maximumBytes".to_owned(),
                    json!(output.values.iter().map(String::len).max().unwrap_or(1)),
                );
            }
            if let Some(path) = &output.codelist {
                let bytes = scripts.get(path).ok_or_else(|| {
                    vec![Finding::new(
                        FieldPath::root()
                            .key("assertionDefinitions")
                            .map_key(id.to_string())
                            .key("outputs")
                            .map_key(name.to_string())
                            .key("codelist"),
                        "codelist-asset",
                        "the reviewed codelist asset was not supplied",
                    )]
                })?;
                let value =
                    crate::output::codelist_value(path, bytes.as_bytes()).ok_or_else(|| {
                        vec![Finding::new(
                            FieldPath::root()
                                .key("assertionDefinitions")
                                .map_key(id.to_string())
                                .key("outputs")
                                .map_key(name.to_string())
                                .key("codelist"),
                            "codelist-asset",
                            "the reviewed codelist asset must declare a bounded EvidenceCodelist",
                        )]
                    })?;
                let expected_version = output
                    .codelist_version
                    .as_ref()
                    .or(output.scheme_version.as_ref());
                if expected_version.is_some_and(|version| value["version"] != json!(version))
                    || output
                        .category_scheme
                        .as_ref()
                        .or(output.bucket_scheme.as_ref())
                        .is_some_and(|uri| value["uri"] != json!(uri))
                {
                    return Err(vec![Finding::new(
                        FieldPath::root()
                            .key("assertionDefinitions")
                            .map_key(id.to_string())
                            .key("outputs")
                            .map_key(name.to_string())
                            .key("codelist"),
                        "codelist-identity",
                        "codelist URI and version must match this Output",
                    )]);
                }
                insert_artifact(
                    &mut artifacts,
                    path,
                    bytes.as_bytes().to_vec(),
                    FieldPath::root()
                        .key("assertionDefinitions")
                        .map_key(id.to_string())
                        .key("outputs")
                        .map_key(name.to_string())
                        .key("codelist"),
                )?;
                if matches!(output.value_type.as_str(), "date-bucket" | "time-bucket") {
                    map.remove("codelist");
                }
            }
            if let Some(path) = &output.schema {
                let Some(text) = scripts.get(path) else {
                    return Err(vec![Finding::new(
                        FieldPath::root()
                            .key("assertionDefinitions")
                            .map_key(id.to_string())
                            .key("outputs")
                            .map_key(name.to_string())
                            .key("schema"),
                        "output-schema",
                        "the reviewed Output schema asset was not supplied",
                    )]);
                };
                let schema = crate::formats::scan_authored(path, text.as_bytes())
                    .ok()
                    .flatten()
                    .map(|node| node.to_json_value());
                let Some(schema) = schema else {
                    return Err(vec![Finding::new(
                        FieldPath::root(),
                        "output-schema",
                        "the reviewed Output schema is invalid",
                    )]);
                };
                let findings = crate::validate::validate_output_schema_document(&schema);
                if !findings.is_empty() {
                    return Err(findings);
                }
                let Some(uri) = schema
                    .get("$id")
                    .and_then(Value::as_str)
                    .filter(|uri| url::Url::parse(uri).is_ok())
                else {
                    return Err(vec![Finding::new(
                        FieldPath::root(),
                        "output-schema",
                        "the reviewed Output schema requires an absolute $id",
                    )]);
                };
                map.insert("schema".to_owned(), json!(uri));
                insert_json_artifact(
                    &mut artifacts,
                    path,
                    &schema,
                    FieldPath::root()
                        .key("assertionDefinitions")
                        .map_key(id.to_string())
                        .key("outputs")
                        .map_key(name.to_string())
                        .key("schema"),
                )?;
            }
            let mut concept = json!({"handle":name,"uri":output.concept,"type":output.value_type,"required":true,"constraints":constraints});
            if let Some(label) = label {
                concept["label"] = label;
            }
            if let Some(projection) = &output.sd_jwt_vc {
                concept["sdJwtVc"] = json!(projection);
            }
            concepts.push(concept);
        }
        let derive = function(&definition.derive.function);
        let script = &scripts[&derive.source];
        let declared = definition
            .acquisition
            .derivation_source_ids()
            .into_iter()
            .flat_map(|source| {
                source_facts[source.as_str()]["properties"]
                    .as_object()
                    .expect("checked facts schema properties")
                    .keys()
                    .map(ToString::to_string)
            })
            .collect::<BTreeSet<_>>();
        let findings = crate::derivation::validate_derive_fact_reads(script, &declared);
        if !findings.is_empty() {
            return Err(findings
                .into_iter()
                .map(|mut finding| {
                    finding.field = finding.field.under(
                        &FieldPath::root()
                            .key("assertionDefinitions")
                            .map_key(id.to_string())
                            .key("derive"),
                    );
                    finding
                })
                .collect());
        }
        let derive_path = format!("derivations/{id}.rhai");
        let compiled_script = wrap_derivation(
            script,
            &definition
                .outputs
                .iter()
                .map(|(name, output)| (name.to_string(), output.concept.clone()))
                .collect(),
        );
        // This comment is part of the compiled artifact and its digest.
        let compiled_script = format!(
            "// Evidence Function {} interface assertion-derive/v1\n{compiled_script}",
            definition.derive.function
        );
        insert_artifact(
            &mut artifacts,
            &derive_path,
            compiled_script.into_bytes(),
            FieldPath::root()
                .key("assertionDefinitions")
                .map_key(id.to_string())
                .key("derive")
                .key("derivation"),
        )?;
        let mut requirement = json!({"handle":id,"uri":definition.semantics.requirement,"question":definition.question,"kind":definition.semantics.kind,"grantCeiling":definition.grant_ceiling,"representations":definition.representations,"acquisition":definition.acquisition,"purposes":[definition.purpose],"subjectRoles":definition.subjects.iter().map(|subject| json!({"role":subject.role,"cardinality":"one","lookups":subject.selectors})).collect::<Vec<_>>(),"referenceFrameworks":definition.semantics.reference_frameworks,"evidenceType":definition.semantics.evidence_type,"observationTimezone":definition.observation_timezone,"validitySeconds":definition.validity_seconds,"subjectBinding":definition.subject_binding,"derivation":{"script":derive_path,"parameters":definition.derive.parameters},"concepts":concepts,"disclosureGuard":definition.disclosure_guard.clone().unwrap_or_else(|| json!({"families":[definition.semantics.requirement]})),"existenceDisclosure":definition.existence_disclosure});
        if let Some(label) = &definition.label {
            requirement["label"] = json!(label);
        }
        if let Some(display) = &definition.display {
            requirement["display"] = json!(display);
        }
        if !definition.derive.selector_inputs.is_empty() {
            requirement["derivation"]["selectorInputs"] = json!(definition.derive.selector_inputs);
        }
        if let Some(fixtures) = &definition.fixtures {
            requirement["fixtures"] = json!(fixtures);
        }
        if let Some(public_check) = &definition.public_check {
            let at = FieldPath::root()
                .key("assertionDefinitions")
                .map_key(id.to_string())
                .key("publicCheck")
                .key("checkCodeFact");
            let source = definition.acquisition.source.as_ref();
            let facts = source.and_then(|id| source_facts.get(id.as_str()));
            let is_string_fact = facts.is_some_and(|schema| {
                schema["properties"][public_check.check_code_fact.as_str()]["type"] == "string"
            });
            let is_input = source.is_some_and(|id| {
                project.sources[id].inputs.iter().any(|(name, input)| {
                    name.as_str() == public_check.check_code_fact
                        || input.selector.field.as_str() == public_check.check_code_fact
                })
            });
            if !is_string_fact || is_input {
                return Err(vec![Finding::new(
                    at,
                    "public-check-code-fact",
                    "checkCodeFact must name a string fact of the acquiring Source's facts schema, and the Source must not bind it as a request input",
                )]);
            }
            // The pack validates its facts before applying a Source projection.
            let pack_facts = source
                .and_then(|id| pack_facts_before_projection.get(id.as_str()))
                .copied();
            let source_schema_name = if pack_facts.is_some() {
                "projected facts schema"
            } else {
                "pack facts schema"
            };
            let schemas = [
                ("pack facts schema", pack_facts),
                (source_schema_name, facts),
            ];
            let content = schemas.into_iter().find_map(|(name, schema)| {
                schema
                    .and_then(|schema| facts_content_member(schema, ""))
                    .map(|member| (name, member))
            });
            if let Some((schema, member)) = content {
                return Err(vec![Finding::new(
                    FieldPath::root()
                        .key("assertionDefinitions")
                        .map_key(id.to_string())
                        .key("publicCheck"),
                    "public-check-facts-content",
                    format!(
                        "the public check's {schema} must state only types. Move the content check at `{member}` into the derivation, which runs after the check code comparison"
                    ),
                )]);
            }
            requirement["publicCheck"] = json!(public_check);
        }
        if let Some(status) = &definition.credential_status {
            requirement["credentialStatus"] = json!(status);
        }
        requirements.push(requirement);
    }
    let mut model = json!({"project":project.project.id,"maximumHolderBoundBatchSize":project.maximum_holder_bound_batch_size,"lookups":project.selector_profiles.iter().map(|(id,profile)|(id.to_string(),json!({"fields":profile.fields.iter().map(|(name,value)|(name.to_string(),crate::selector::compiled(value))).collect::<Map<_,_>>(),"maximumAggregateBytes":profile.maximum_aggregate_bytes}))).collect::<Map<_,_>>(),"sources":sources,"requirements":requirements});
    if project.maximum_holder_bound_batch_size.is_none() {
        model
            .as_object_mut()
            .expect("model")
            .remove("maximumHolderBoundBatchSize");
    }
    let mut compiled = CompiledProject {
        model,
        artifacts,
        functions,
        source_facts,
    };
    // Inspection and declaration generation share the same typed ABI projection.
    // The authored program returns local Output names; wrappers alone lower URIs.
    let interfaces = project
        .functions
        .iter()
        .map(|(function_id, function)| {
            crate::types::function_shape(project, &compiled, function_id, function)
        })
        .collect::<Vec<_>>();
    for (function, interface) in compiled.functions.iter_mut().zip(interfaces) {
        let calls = interface["properties"]["calls"]["anyOf"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        function["bindings"] = json!(calls
            .iter()
            .map(|call| {
                let properties = &call["properties"];
                json!({
                    "definition": properties["definition"]["enum"][0],
                    "mode": properties["mode"]["enum"][0],
                    "inputs": properties["inputs"]["properties"],
                    "outputs": properties["outputs"]
                })
            })
            .collect::<Vec<_>>());
        function["abi"] = interface;
    }
    Ok(compiled)
}
fn insert_json_artifact(
    artifacts: &mut BTreeMap<String, Vec<u8>>,
    path: &str,
    value: &Value,
    at: FieldPath,
) -> Result<(), Vec<Finding>> {
    insert_artifact(
        artifacts,
        path,
        serde_json::to_vec_pretty(value).expect("JSON value serializes"),
        at,
    )
}

/// The first member of a facts schema that constrains more than a type, as a
/// JSON pointer. Structure, annotations and an empty `required` list constrain
/// nothing a stored value could fail.
fn facts_content_member(schema: &Value, pointer: &str) -> Option<String> {
    if schema.as_bool() == Some(false) {
        return Some(pointer.to_owned());
    }
    let members = schema.as_object()?;
    for (keyword, value) in members {
        let at = format!("{pointer}/{keyword}");
        let found = match keyword.as_str() {
            "type" | "title" | "description" | "$schema" | "$id" | "$comment" => None,
            "required" if value.as_array().is_some_and(Vec::is_empty) => None,
            "properties" => value.as_object().and_then(|properties| {
                properties.iter().find_map(|(name, property)| {
                    facts_content_member(property, &format!("{at}/{name}"))
                })
            }),
            "additionalProperties" if value.is_boolean() => None,
            "items" | "additionalProperties" => facts_content_member(value, &at),
            _ => Some(at),
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn insert_artifact(
    artifacts: &mut BTreeMap<String, Vec<u8>>,
    path: &str,
    bytes: Vec<u8>,
    at: FieldPath,
) -> Result<(), Vec<Finding>> {
    if artifacts
        .get(path)
        .is_some_and(|existing| existing != &bytes)
    {
        return Err(vec![Finding::new(
            at,
            "artifact-path-collision",
            "the compiled artifact path is already used for different content",
        )]);
    }
    artifacts.entry(path.to_owned()).or_insert(bytes);
    Ok(())
}

fn posture_rank(posture: AcquisitionPosture) -> u8 {
    match posture {
        AcquisitionPosture::SourceDerived => 0,
        AcquisitionPosture::FieldProjected => 1,
        AcquisitionPosture::RecordTransformed => 2,
    }
}

fn posture_wire(posture: AcquisitionPosture) -> &'static str {
    match posture {
        AcquisitionPosture::SourceDerived => "source-derived",
        AcquisitionPosture::FieldProjected => "field-projected",
        AcquisitionPosture::RecordTransformed => "record-transformed",
    }
}

fn closed_schema_properties(schema: &Value) -> Option<&Map<String, Value>> {
    (schema.get("type") == Some(&json!("object"))
        && schema.get("additionalProperties") == Some(&json!(false)))
    .then(|| schema.get("properties")?.as_object())?
}

/// The required sets of a root `oneOf` whose members each name a `required`
/// list, in schema order. Any other shape yields none; the runtime presence
/// contract still checks it when the package loads.
fn route_input_alternatives(schema: &Value) -> Vec<Vec<&str>> {
    let Some(members) = schema.get("oneOf").and_then(Value::as_array) else {
        return Vec::new();
    };
    let alternatives = members
        .iter()
        .map(|member| {
            member
                .get("required")
                .and_then(Value::as_array)
                .map(|required| {
                    required
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                })
        })
        .collect::<Option<Vec<_>>>();
    alternatives.unwrap_or_default()
}

fn input_schema_accepts(contract: &Value, selector: &Value) -> bool {
    if contract.get("type") != selector.get("type") {
        return false;
    }
    if let Some(allowed) = contract.get("enum").and_then(Value::as_array) {
        let Some(values) = selector.get("enum").and_then(Value::as_array) else {
            return false;
        };
        if values.iter().any(|value| !allowed.contains(value)) {
            return false;
        }
    }
    for (minimum, maximum) in [("minimum", "maximum"), ("minLength", "maxLength")] {
        if contract
            .get(minimum)
            .and_then(Value::as_i64)
            .is_some_and(|bound| {
                selector
                    .get(minimum)
                    .and_then(Value::as_i64)
                    .is_none_or(|value| value < bound)
            })
        {
            return false;
        }
        if contract
            .get(maximum)
            .and_then(Value::as_i64)
            .is_some_and(|bound| {
                selector
                    .get(maximum)
                    .and_then(Value::as_i64)
                    .is_none_or(|value| value > bound)
            })
        {
            return false;
        }
    }
    true
}

fn valid_pack_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

#[derive(Clone, Debug)]
struct PackArtifactReference {
    path: String,
    digest: String,
}

/// The pack document of a checked closure, read under the current
/// AdapterPack contract.
fn pack_document(bytes: &[u8]) -> Option<Value> {
    Reader::new("pack.yaml")
        .decode::<Value>(bytes, &Expect::one(&ADAPTER_PACK_FORMAT))
        .map(|decoded| decoded.value)
        .ok()
}

/// The host protocol a holder-presented Source's route reaches.
const WALLET_PRESENTATION_PROTOCOL_ID: &str = "wallet-presentation-v1";

/// The subject link and disclosed claims a wallet presentation config states.
struct WalletLink {
    attribute_match: bool,
    disclosed_claims: Vec<String>,
}

fn wallet_link(bytes: &[u8]) -> Option<WalletLink> {
    let config = serde_json::from_slice::<Value>(bytes).ok()?;
    let attribute_match = match config.get("subjectLink")?.as_str()? {
        "attribute-match" => true,
        "possession" => false,
        _ => return None,
    };
    let disclosed_claims = config
        .get("disclosedClaims")?
        .as_array()?
        .iter()
        .map(|claim| claim.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    Some(WalletLink {
        attribute_match,
        disclosed_claims,
    })
}

/// The `hostProtocol.config` paths of every `wallet-presentation-v1` endpoint
/// that `route` can reach, following `direct:` routes the way the engine does
/// when it compiles the route.
fn wallet_protocol_configs<'a>(pack: &'a Value, route: &str) -> Vec<(&'a str, &'a str)> {
    fn sends<'a>(steps: &'a Value, uris: &mut Vec<&'a str>) {
        for step in steps.as_array().into_iter().flatten() {
            for (kind, body) in step.as_object().into_iter().flatten() {
                if kind == "to" || kind == "enrich" {
                    uris.extend(body.get("uri").and_then(Value::as_str));
                }
                // Nested step lists: `steps` itself, and the branches that
                // carry their own (`when`, `otherwise`, `doCatch`, ...).
                for (member, nested) in body.as_object().into_iter().flatten() {
                    if member == "steps" {
                        sends(nested, uris);
                    } else if let Some(branch) = nested.get("steps") {
                        sends(branch, uris);
                    } else if let Some(branches) = nested.as_array() {
                        for branch in branches {
                            if let Some(branch) = branch.get("steps") {
                                sends(branch, uris);
                            }
                        }
                    }
                }
            }
        }
    }
    let named = |collection: &str, id: &str| {
        pack.get(collection)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(id))
            .and_then(|candidate| candidate.get("steps"))
    };
    let direct_routes = pack
        .get("routes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|candidate| {
            let id = candidate
                .get("from")?
                .get("uri")?
                .as_str()?
                .strip_prefix("direct:")?;
            Some((id, candidate.get("steps")?))
        })
        .collect::<BTreeMap<_, _>>();
    let mut pending = named("sourceRoutes", route).into_iter().collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    while let Some(steps) = pending.pop() {
        let mut uris = Vec::new();
        sends(steps, &mut uris);
        for uri in uris {
            if let Some(id) = uri.strip_prefix("direct:") {
                if visited.insert(id) {
                    pending.extend(direct_routes.get(id).copied());
                }
            } else if let Some((_, id)) = uri.split_once(':') {
                endpoints.insert(id);
            }
        }
    }
    pack.get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|endpoint| {
            let id = endpoint.get("id")?.as_str()?;
            let protocol = endpoint.get("hostProtocol")?;
            if !endpoints.contains(id)
                || protocol.get("id").and_then(Value::as_str)
                    != Some(WALLET_PRESENTATION_PROTOCOL_ID)
            {
                return None;
            }
            Some((id, protocol.get("config")?.get("path")?.as_str()?))
        })
        .collect()
}

/// Hold each holder-presented definition's comparison fields to the subject
/// link its wallet presentation config states: `attribute-match` needs a
/// comparison on a disclosed claim, and `possession` takes none. A missing or
/// mismatched pin is already refused by the closure checks, so only a config
/// the closure delivered is read here.
fn holder_presented_link_findings(
    project: &EvidenceProject,
    pack_routes: &[CheckedPackRoute],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (id, definition) in &project.assertion_definitions {
        let Some(block) = &definition.acquisition.holder_presented else {
            continue;
        };
        let Some(source) = project.sources.get(&block.source) else {
            continue;
        };
        let Some(route) = pack_routes
            .iter()
            .find(|route| route.pack == source.pack && route.route == source.route)
        else {
            continue;
        };
        let Some(document) = pack_document(&route.pack_bytes) else {
            continue;
        };
        let block_at = FieldPath::root()
            .key("assertionDefinitions")
            .map_key(id.to_string())
            .key("acquisition")
            .key("holderPresented");
        for (endpoint, path) in wallet_protocol_configs(&document, route.route.as_str()) {
            let Some(bytes) = route.artifacts.get(path) else {
                continue;
            };
            let named = format!(
                "the wallet presentation config {path} of pack `{}` endpoint `{endpoint}`",
                source.pack.id
            );
            let Some(link) = wallet_link(bytes) else {
                findings.push(Finding::new(
                    block_at.clone().key("source"),
                    "comparison-protocol-config",
                    format!(
                        "{named} must be a JSON object whose subjectLink is attribute-match or possession and whose disclosedClaims is a list of claim names; correct the config and update its pinned digest"
                    ),
                ));
                continue;
            };
            match (&block.compared_claim, link.attribute_match) {
                (None, true) => findings.push(Finding::new(
                    block_at.clone().key("comparedClaim"),
                    "comparison-attribute-match-fields",
                    format!(
                        "{named} sets subjectLink: attribute-match, so the definition must declare comparedClaim (one of its disclosedClaims) and comparedSelector (the selector field holding the expected value)"
                    ),
                )),
                (Some(claim), true) if !link.disclosed_claims.contains(claim) => {
                    findings.push(Finding::new(
                        block_at.clone().key("comparedClaim"),
                        "comparison-claim-undisclosed",
                        format!(
                            "comparedClaim `{claim}` is not among the disclosedClaims of {named} ({}); name one of them, or add the claim to the config's disclosedClaims",
                            if link.disclosed_claims.is_empty() {
                                "none".to_owned()
                            } else {
                                link.disclosed_claims.join(", ")
                            }
                        ),
                    ));
                }
                (_, false) => {
                    let declared = [
                        ("comparedClaim", block.compared_claim.is_some()),
                        ("comparedSelector", block.compared_selector.is_some()),
                        ("normalisationProfile", block.normalisation_profile.is_some()),
                    ];
                    if let Some((member, _)) = declared.iter().find(|(_, present)| *present) {
                        findings.push(Finding::new(
                            block_at.clone().key(member),
                            "comparison-possession-fields",
                            format!(
                                "{named} sets subjectLink: possession, which compares nothing; remove comparedClaim, comparedSelector and normalisationProfile, or set the config's subjectLink to attribute-match"
                            ),
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    findings
}

fn verify_pack_closure(route: &CheckedPackRoute, at: FieldPath) -> Vec<Finding> {
    let mut findings = Vec::new();
    if route.pack_bytes.is_empty() {
        findings.push(Finding::new(
            at.key("pack"),
            "source-pack-bytes-missing",
            "the checked closure must include the exact pack document bytes",
        ));
        return findings;
    }

    if !valid_sha256_uri(&route.digest) || sha256_uri(&route.pack_bytes) != route.digest {
        findings.push(Finding::new(
            at.clone().key("pack"),
            "source-pack-digest",
            "the declared pack digest must equal the SHA-256 digest of the supplied pack bytes",
        ));
    }

    let Some(document) = pack_document(&route.pack_bytes) else {
        findings.push(Finding::new(
            at.key("pack"),
            "source-pack-document",
            "the supplied bytes must satisfy the current AdapterPack contract",
        ));
        return findings;
    };

    if document.get("id").and_then(Value::as_str) != Some(route.pack.id.as_str())
        || document.get("version").and_then(Value::as_str) != Some(route.pack.version.as_str())
    {
        findings.push(Finding::new(
            at.clone().key("pack"),
            "source-pack-identity",
            "the supplied pack document id and version must match the Source pack reference",
        ));
    }

    let mut references = BTreeMap::<String, String>::new();
    collect_pack_references(&document, &mut references, &mut findings, &at);

    let mut selected_routes = 0_usize;
    let mut selected_evidence = Vec::new();
    let Some(source_routes) = document.get("sourceRoutes").and_then(Value::as_array) else {
        findings.push(Finding::new(
            at.clone().key("route"),
            "source-pack-route-contract",
            "the supplied pack must declare the selected Evidence source route",
        ));
        return findings;
    };
    for source_route in source_routes {
        if source_route.get("id").and_then(Value::as_str) == Some(route.route.as_str()) {
            selected_routes += 1;
            if let Some(evidence) = source_route.get("evidence") {
                selected_evidence.push(evidence);
            }
        }
    }
    if selected_routes != 1 || selected_evidence.len() != 1 {
        findings.push(Finding::new(
            at.clone().key("route"),
            "source-pack-route-contract",
            "the supplied pack must declare exactly one selected route with an Evidence contract",
        ));
        return findings;
    }

    for (path, digest) in &references {
        if !valid_pack_artifact_path(path) || !valid_sha256_uri(digest) {
            findings.push(invalid_pack_reference(at.clone()));
            continue;
        }
        let Some(bytes) = route.artifacts.get(path) else {
            findings.push(Finding::new(
                at.clone().key("pack"),
                "source-pack-artifact-missing",
                "supply every artifact referenced by the pack document",
            ));
            continue;
        };
        let actual = sha256_uri(bytes);
        if actual != *digest {
            findings.push(Finding::new(
                at.clone().key("pack"),
                "source-pack-artifact-digest",
                format!(
                    "pack artifact {path} does not match its pinned digest: the pack pins {digest} but the file has {actual}; after reviewing the change, update the pin in the pack document to {actual}"
                ),
            ));
        }
    }
    if route
        .artifacts
        .keys()
        .any(|path| !references.contains_key(path))
    {
        findings.push(Finding::new(
            at.clone().key("pack"),
            "source-pack-artifact-unreferenced",
            "the checked closure may contain only artifacts pinned by the supplied pack document",
        ));
    }

    let evidence = selected_evidence[0];
    let pinned_posture = evidence
        .get("acquisitionPosture")
        .map(Value::as_str)
        .unwrap_or(Some("record-transformed"));
    if pinned_posture != Some(posture_wire(route.acquisition_posture)) {
        findings.push(Finding::new(
            at.clone().key("route"),
            "source-pack-posture-mismatch",
            "the supplied checked posture must equal the posture pinned by the selected route",
        ));
    }
    for (name, supplied) in [
        ("inputsSchema", &route.inputs_schema),
        ("factsSchema", &route.facts_schema),
    ] {
        let Some(reference) = evidence.get(name).and_then(pack_reference) else {
            findings.push(invalid_pack_reference(at.clone()));
            continue;
        };
        let artifact = route
            .artifacts
            .get(&reference.path)
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
        if artifact.as_ref() != Some(supplied) {
            findings.push(Finding::new(
                at.clone().key("route"),
                "source-pack-schema-mismatch",
                "the supplied checked schema must equal the schema artifact pinned by the selected route",
            ));
        }
    }

    findings
}

// The authoring library verifies supplied bytes without linking runtime
// capabilities. File-based hosts additionally parse the owning Adapter DTO.
fn collect_pack_references(
    document: &Value,
    references: &mut BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    at: &FieldPath,
) {
    for inventory in ["scripts", "queryFiles"] {
        if let Some(values) = document.get(inventory) {
            if let Some(values) = values.as_array() {
                for reference in values {
                    add_pack_reference(reference, references, findings, at.clone());
                }
            } else {
                findings.push(invalid_pack_reference(at.clone()));
            }
        }
    }
    if let Some(reference) = document.get("openApi") {
        add_pack_reference(reference, references, findings, at.clone());
    }
    if let Some(endpoints) = document.get("endpoints") {
        if let Some(endpoints) = endpoints.as_array() {
            for endpoint in endpoints {
                for (member, artifact) in
                    [("sqliteExtract", "statement"), ("hostProtocol", "config")]
                {
                    if let Some(declaration) = endpoint.get(member) {
                        if let Some(reference) = declaration.get(artifact) {
                            add_pack_reference(reference, references, findings, at.clone());
                        } else {
                            findings.push(invalid_pack_reference(at.clone()));
                        }
                    }
                }
            }
        } else {
            findings.push(invalid_pack_reference(at.clone()));
        }
    }
    for collection in ["sourceRoutes", "routes", "routeTemplates"] {
        if let Some(routes) = document.get(collection).and_then(Value::as_array) {
            for route in routes {
                if let Some(evidence) = route.get("evidence") {
                    for name in ["inputsSchema", "factsSchema"] {
                        if let Some(reference) = evidence.get(name) {
                            add_pack_reference(reference, references, findings, at.clone());
                        } else {
                            findings.push(invalid_pack_reference(at.clone()));
                        }
                    }
                }
                if let Some(steps) = route.get("steps") {
                    collect_step_schema_references(steps, references, findings, at);
                }
            }
        }
    }
}

fn collect_step_schema_references(
    steps: &Value,
    references: &mut BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    at: &FieldPath,
) {
    let Some(steps) = steps.as_array() else {
        findings.push(invalid_pack_reference(at.clone()));
        return;
    };
    for step in steps {
        if let Some(reference) = step.get("validateSchema") {
            add_pack_reference(reference, references, findings, at.clone());
        }
        // These are route control bodies. Literal request bodies, expressions
        // and constants are data and never acquire pin authority by key name.
        for kind in [
            "choice",
            "filter",
            "split",
            "loop",
            "circuitBreaker",
            "throttle",
            "idempotentConsumer",
            "doTry",
            "onException",
        ] {
            if let Some(body) = step.get(kind) {
                collect_control_schema_references(body, references, findings, at);
            }
        }
    }
}

fn collect_control_schema_references(
    body: &Value,
    references: &mut BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    at: &FieldPath,
) {
    if let Some(steps) = body.get("steps") {
        collect_step_schema_references(steps, references, findings, at);
    }
    for member in ["when", "otherwise", "doCatch", "doFinally", "onFallback"] {
        if let Some(clauses) = body.get(member) {
            if let Some(clauses) = clauses.as_array() {
                for clause in clauses {
                    collect_control_schema_references(clause, references, findings, at);
                }
            } else {
                collect_control_schema_references(clauses, references, findings, at);
            }
        }
    }
}

fn add_pack_reference(
    value: &Value,
    references: &mut BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    at: FieldPath,
) {
    let Some(reference) = pack_reference(value) else {
        findings.push(invalid_pack_reference(at));
        return;
    };
    if references
        .insert(reference.path.clone(), reference.digest.clone())
        .is_some_and(|existing| existing != reference.digest)
    {
        findings.push(invalid_pack_reference(at));
    }
}

fn pack_reference(value: &Value) -> Option<PackArtifactReference> {
    let object = value.as_object()?;
    (object.len() == 2).then_some(())?;
    Some(PackArtifactReference {
        path: object.get("path")?.as_str()?.to_owned(),
        digest: object.get("digest")?.as_str()?.to_owned(),
    })
}

fn invalid_pack_reference(at: FieldPath) -> Finding {
    Finding::new(
        at.key("pack"),
        "source-pack-artifact-reference",
        "pack artifact references must contain only a safe relative path and lowercase SHA-256 digest",
    )
}

fn valid_sha256_uri(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn sha256_uri(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    format!("sha256:{hex}")
}

fn inline_codelist_path(definition: &str, output: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(
        u64::try_from(definition.len())
            .expect("local identifier length fits u64")
            .to_be_bytes(),
    );
    digest.update(definition.as_bytes());
    digest.update(
        u64::try_from(output.len())
            .expect("local identifier length fits u64")
            .to_be_bytes(),
    );
    digest.update(output.as_bytes());
    let digest = digest.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    format!("codelists/inline/{hex}.yaml")
}

/// The wrapper translates only declared public Output names. Unknown, duplicate,
/// missing and malformed entries still reach the runtime's exact-set validator.
fn wrap_derivation(source: &str, outputs: &BTreeMap<String, String>) -> String {
    let renamed = rename_entry(source, "derive", "authored_derive");
    let mut result =
        format!("{renamed}\nfn derive(facts, selectors, context) {{\n    let declared = #{{\n");
    for (name, concept) in outputs {
        result.push_str(&format!("        {}: {},\n", json!(name), json!(concept)));
    }
    result.push_str("    };\n    let values = authored_derive(facts, selectors, context);\n    let result = [];\n    for value in values {\n        if type_of(value) != \"map\" || !value.contains(\"output\") || !value.contains(\"value\") || value.len() != 2 || !declared.contains(value.output) { throw(\"undeclared_output\"); }\n        result.push(#{concept_id: declared[value.output], value: value.value});\n    }\n    result\n}\n");
    result
}

// Tokenize only enough to locate a declared function name, ignoring comments
// and quoted text. The Rhai parser has already validated the whole program.
fn rename_entry(source: &str, from: &str, to: &str) -> String {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut previous = "";
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i += 2;
            let mut depth = 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let token = &source[start..i];
            if previous == "fn" && token == from {
                return format!("{}{}{}", &source[..start], to, &source[i..]);
            }
            previous = token;
        } else {
            if !bytes[i].is_ascii_whitespace() {
                previous = "";
            }
            i += 1;
        }
    }
    source.to_owned()
}

/// Source dependencies used for revision and inspection, never source values.
pub fn definition_dependencies(project: &EvidenceProject, id: &str) -> Option<Value> {
    let definition = project
        .assertion_definitions
        .iter()
        .find_map(|(key, value)| (key.as_str() == id).then_some(value))?;
    let source_ids = definition.acquisition.source_ids();
    let function_ids = BTreeSet::from([&definition.derive.function]);
    let mut behavior = serde_json::to_value(definition).ok()?;
    let fields = behavior.as_object_mut()?;
    fields.remove("question");
    fields.remove("display");
    // Keep the existing dependency projection independent of authoring keys.
    let derive = fields.get_mut("derive")?.as_object_mut()?;
    let reference = derive.remove("derivation")?;
    derive.insert("function".to_owned(), reference);
    // Each consumed Function keeps its `id` member, so a dependency revision
    // reads the same as when Functions were a list of declarations with ids.
    let functions = project
        .functions
        .iter()
        .filter(|(id, _)| function_ids.contains(id))
        .map(|(id, function)| {
            let mut value = serde_json::to_value(function).ok()?;
            value.as_object_mut()?.insert("id".to_owned(), json!(id));
            Some(value)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(behavior_value(
        json!({"definition":behavior,"sources":source_ids.into_iter().map(|id| (id.as_str(), &project.sources[id])).collect::<BTreeMap<_, _>>(),"selectors":definition.subjects.iter().flat_map(|subject| subject.selectors.iter()).map(|id| (id.as_str(), &project.selector_profiles[id])).collect::<BTreeMap<_, _>>(),"functions":functions}),
    ))
}

fn behavior_value(mut value: Value) -> Value {
    match &mut value {
        Value::Object(object) => {
            object.remove("label");
            object.remove("description");
            for child in object.values_mut() {
                *child = behavior_value(child.take());
            }
        }
        Value::Array(values) => {
            for child in values {
                *child = behavior_value(child.take());
            }
        }
        _ => {}
    }
    value
}

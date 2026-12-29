// SPDX-License-Identifier: Apache-2.0
//! Projection of the selected service function's owner-checked BReg list grants.
use super::{checker, digest, Error, Input, Inventory, Result, CHECKERS};
use crate::{yaml::YamlPointerResolver, ProductKind, ProjectIndex};
use registry_platform_config::{
    public_function_access::{check_breg_profiles, check_public_browse, BregPublicList},
    service_authoring::{breg_access_evidence, run_review_tool, ReviewToolFailure},
    service_compiler::CompiledFunction,
};
use registry_platform_yaml::{Document, LocalId, Reader};
use serde_json::{json, Value};
use std::{path::Path, sync::atomic::AtomicBool};

pub(super) struct Selection<'a> {
    pub function: &'a CompiledFunction,
    pub profiles: &'a [String],
    pub service_id: &'a LocalId,
    pub document: &'a Document,
    pub path: &'a str,
}

pub(super) struct Projection {
    pub grants: Value,
    pub provider: Value,
    pub project: Value,
    pub locations: Value,
}

const INVALID: Error = Error("unsupported-grant");

pub(super) fn inspect(
    selection: Selection<'_>,
    registry: &Input,
    inventory: &Inventory,
) -> Result<Projection> {
    let bytes = registry.bytes().ok_or(Error("register-unavailable"))?;
    let tool = checker()
        .and_then(|p| p.canonicalize().ok())
        .ok_or(Error("checker-unavailable"))?;
    if matches!(inventory,Inventory::Disk(root) if tool.starts_with(root)) {
        return Err(Error("checker-unavailable"));
    }
    let native = Reader::new("registry.yaml")
        .scan(bytes)
        .ok()
        .flatten()
        .ok_or(Error("register-invalid"))?
        .to_json_value();
    if native["kind"] != "BRegProject"
        || native["apiVersion"] != "id.registrystack.org/formats/breg/project/v1"
        || native
            .get("modules")
            .is_some_and(|v| !v.as_object().is_some_and(|m| m.is_empty()))
    {
        return Err(Error("unsupported-register"));
    }
    let project = id(&native["project"]["id"])?;
    // The checker receives exactly the authorized bytes in an isolated project. It cannot
    // silently reopen another revision of an input or discover a sibling module on disk.
    let temp = tempfile::tempdir().map_err(|_| Error("checker-unavailable"))?;
    let root = temp
        .path()
        .canonicalize()
        .map_err(|_| Error("checker-unavailable"))?;
    let file = root.join("registry.yaml");
    std::fs::write(&file, bytes).map_err(|_| Error("checker-unavailable"))?;
    let evidence = breg_access_evidence(&root, &|_, args| {
        run_review_tool(&tool, args, &AtomicBool::new(false))
    })
    .map_err(|failure| match failure {
        ReviewToolFailure::Refused => Error("register-refused"),
        ReviewToolFailure::Unavailable => Error("checker-unavailable"),
        _ => Error("checker-failed"),
    })?;
    if !CHECKERS.contains(&evidence.version.as_str()) {
        return Err(Error("incompatible-checker"));
    }
    let function = selection.function;
    let role = &function.as_service.as_ref().ok_or(INVALID)?.role;
    let client = format!("{}-functions-{role}", selection.service_id);
    let checked = check_breg_profiles(&evidence.explanation, selection.profiles, &client)
        .map_err(|_| Error("authority-unconfirmed"))?;
    let mut diagnostics = Vec::new();
    check_public_browse(
        selection.document,
        &function.id,
        function.callers.public_browse,
        &checked.lists.iter().collect::<Vec<_>>(),
        &mut diagnostics,
    );
    if !diagnostics.is_empty() {
        return Err(Error("authority-unconfirmed"));
    }
    let filters = checked.lists.iter().flat_map(|list| &list.required_filters);
    if checked.lists.is_empty()
        || checked.lists.len() > 32
        || filters.map(|group| group.fields.len()).sum::<usize>() > 128
    {
        return Err(INVALID);
    }
    let index = ProjectIndex::load_product(&root, ProductKind::Breg)
        .map_err(|_| Error("source-unavailable"))?;
    let syntax =
        YamlPointerResolver::parse(std::str::from_utf8(bytes).map_err(|_| INVALID)?.to_owned())
            .ok_or(INVALID)?;
    let mut grants = Vec::new();
    let mut locations = Vec::new();
    for list in &checked.lists {
        let (grant, pointer) = project_list(list, &evidence.explanation, &native)?;
        locations.push(locate(list, &pointer, &native, &syntax, &index, &file)?);
        grants.push(grant);
    }
    Ok(Projection {
        grants: Value::Array(grants),
        provider: json!({"name":"bregctl","version":evidence.version,"revision":evidence.revision}),
        project: json!({"id":project,"path":selection.path,"sha256":digest(bytes)}),
        locations: Value::Array(locations),
    })
}

fn id(value: &Value) -> Result<LocalId> {
    LocalId::new(value.as_str().ok_or(INVALID)?).map_err(|_| INVALID)
}

fn ids(value: &Value) -> Result<Vec<LocalId>> {
    let values = value.as_array().filter(|v| v.len() <= 128).ok_or(INVALID)?;
    values.iter().map(id).collect()
}

fn matching<'a>(array: &'a Value, key: &str, expected: &LocalId) -> Result<(usize, &'a Value)> {
    let mut candidates = array
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .enumerate()
        .filter(|(_, v)| v[key] == expected.as_str());
    let found = candidates.next().ok_or(INVALID)?;
    if candidates.next().is_some() {
        return Err(INVALID);
    }
    Ok(found)
}

fn project_list(
    list: &BregPublicList,
    explanation: &Value,
    native: &Value,
) -> Result<(Value, String)> {
    let (_, record) = matching(&explanation["recordTypes"], "recordType", &list.record_type)?;
    let (_, profile) = matching(&record["profiles"], "id", &list.profile)?;
    let records = &native["accessProfiles"][list.profile.as_str()]["permissions"]["records"];
    let (position, _) = matching(records, "recordType", &list.record_type)?;
    let pointer = format!(
        "/accessProfiles/{}/permissions/records/{position}",
        list.profile
    );
    // Only boolean literal row conditions are safe to expose in this initial projection.
    // Unknown conditions withhold the whole grant, rather than imply unrestricted rows.
    let rows = match &profile["rowBoundaries"] {
        Value::String(mode) if mode == "unrestricted" => json!("unrestricted"),
        Value::Array(items) if !items.is_empty() && items.len() <= 32 => {
            let mut rows = Vec::new();
            for item in items {
                if item.as_object().is_none_or(|v| v.len() != 3)
                    || item["operator"] != "equals"
                    || !item["value"].is_boolean()
                {
                    return Err(INVALID);
                }
                rows.push(
                    json!({"field":id(&item["field"])?,"operator":"equals","value":item["value"]}),
                );
            }
            Value::Array(rows)
        }
        _ => return Err(INVALID),
    };
    Ok((
        json!({"profile":list.profile,"recordType":list.record_type,"mode":list.mode,
    "operations":ids(&profile["operations"])?,"readableFields":ids(&profile["readableFields"])?,
    "filterableFields":ids(&profile["filterableFields"])?,"requiredFilters":list.required_filters,
    "rowBoundaries":rows}),
        pointer,
    ))
}

fn locate(
    list: &BregPublicList,
    pointer: &str,
    native: &Value,
    syntax: &YamlPointerResolver,
    index: &ProjectIndex,
    file: &Path,
) -> Result<Value> {
    let mut filters = Vec::new();
    for (i, group) in list.required_filters.iter().enumerate() {
        for (j, field) in group.fields.iter().enumerate() {
            let target = format!("{pointer}/requiredFilters/{i}/fields/{j}");
            // Owner output may be normalized. A positional match alone cannot prove
            // the authored filter and resolved definition name the same native field.
            if native.pointer(&target).and_then(Value::as_str) != Some(field.as_str()) {
                return Err(Error("source-unavailable"));
            }
            let (definition, _) = matching(
                &native["recordTypes"][list.record_type.as_str()]["fields"],
                "id",
                field,
            )?;
            let expected = format!("/recordTypes/{}/fields/{definition}/id", list.record_type);
            let range = syntax
                .range_at_pointer(&target)
                .ok_or(Error("source-unavailable"))?;
            let definitions = index.definitions_at(file, range.start);
            let [location] = definitions.as_slice() else {
                return Err(Error("source-unavailable"));
            };
            if location.path != file || Some(location.range) != syntax.range_at_pointer(&expected) {
                return Err(Error("source-unavailable"));
            }
            filters.push(json!({"field":field,"range":range,"definition":location.range}));
        }
    }
    Ok(
        json!({"profile":list.profile,"recordType":list.record_type,"pointer":pointer,"filters":filters}),
    )
}

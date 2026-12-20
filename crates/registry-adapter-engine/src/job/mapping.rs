// SPDX-License-Identifier: Apache-2.0

//! A destination can read only fields that the job projects. Check the
//! physical dataset and child paths, including keys that never reach output.

use registry_adapter_core::{
    parse_selector, parse_target_path, AdapterJob, AdapterMapping, AdapterPack, Assignment,
    CheckCode, DirectBregMode, IngestionMode, JobCode, JobDestination, MappingTarget,
    ADAPTER_JOB_KIND, ADAPTER_PACK_API_VERSION, ADAPTER_PACK_KIND,
};
use registry_adapter_transform::TransformPlan;
use registry_platform_config::AuthoredExpressions;
use registry_platform_yaml::{Expect, Reader};

use super::{job_error, job_finding, ArtifactSource, JobError};
use crate::bound_mapping::{compile_binding, Binding};

pub(super) fn compile<S: ArtifactSource + ?Sized>(
    artifacts: &S,
    job: &AdapterJob,
    pack: &AdapterPack,
    pack_bytes: &[u8],
) -> Result<Option<TransformPlan>, JobError> {
    let JobDestination::DirectBreg { mapping, mode, .. } = &job.destination else {
        return Ok(None);
    };
    // check_job has already refused incomplete pairs and unclean paths.
    let (Some(model), Some(schema)) = (&mapping.model, &mapping.schema) else {
        return Ok(None);
    };
    // A library host supplies the parsed pack and its pinned bytes separately.
    // Decode the captured bytes using the same reader as the file loader.
    let format = crate::load::format_spec(ADAPTER_PACK_KIND, ADAPTER_PACK_API_VERSION);
    let pinned = Reader::new(ADAPTER_PACK_KIND)
        .with_hook(&mut AuthoredExpressions)
        .decode::<AdapterPack>(pack_bytes, &Expect::one(&format))
        .map_err(|refusal| {
            job_error(super::located_in(
                refusal.into_diagnostics(),
                ADAPTER_PACK_KIND,
            ))
        })?
        .value;
    if pinned.code_maps != pack.code_maps {
        return Err(job_error(vec![job_finding(
            CheckCode::ProjectPinDigestMismatch.code(),
            ADAPTER_JOB_KIND,
            "/source/pack/digest",
            "the supplied code tables differ from the pinned pack",
            "Supply the code tables decoded from the reviewed pack bytes.",
        )]));
    }
    let binding = Binding {
        model,
        schema,
        script: &mapping.file,
        digest: &mapping.digest,
        entrypoint: &mapping.entrypoint,
        tables: &pinned.code_maps,
        target: MappingTarget::Ingestion,
        ingestion_mode: Some(match mode {
            DirectBregMode::Immediate => IngestionMode::Immediate,
            DirectBregMode::Proposal => IngestionMode::Proposal,
        }),
    };
    let plan = compile_binding(artifacts, binding).map_err(|_| {
        job_error(vec![job_finding(
            JobCode::DestinationShape.code(),
            ADAPTER_JOB_KIND,
            "/destination/mapping",
            "the reviewed ingestion mapping does not match its pins, target, mode, script, schema or code tables",
            "Check the mapping against the pack, regenerate its script and run adapterctl job lock after review.",
        )])
    })?;
    let projection = Projection {
        model: plan.model(),
        fields: &job.projection.fields,
    };
    if !projection.complete() {
        return Err(job_error(vec![job_finding(
            JobCode::ProjectionShape.code(),
            ADAPTER_JOB_KIND,
            "/projection/fields",
            "the job does not project every field required by the reviewed mapping",
            "Declare each required source field, including join keys and array children such as contacts[].id.",
        )]));
    }
    Ok(Some(plan))
}

struct Projection<'a> {
    model: &'a AdapterMapping,
    fields: &'a [String],
}

impl Projection<'_> {
    fn complete(&self) -> bool {
        for join in &self.model.joins {
            let left = self.dataset(&join.from);
            for pair in &join.on {
                if !self.key(Some(left), &pair.left) || !self.key(Some(&join.with), &pair.right) {
                    return false;
                }
            }
        }
        self.assignments(None, &self.model.assignments)
    }

    fn dataset<'a>(&'a self, name: &'a str) -> &'a str {
        self.model
            .joins
            .iter()
            .find(|join| join.alias == name)
            .map_or(name, |join| &join.with)
    }

    fn assignments(&self, scope: Option<&str>, assignments: &[Assignment]) -> bool {
        assignments.iter().all(|a| {
            if let Some(each) = &a.each {
                let name = self.dataset(&each.from);
                let Ok(parts) = parse_target_path(name) else {
                    return false;
                };
                if parts.iter().any(|part| part.contains(['.', '[', ']'])) {
                    return false;
                }
                let dataset = parts.join(".");
                let row = Some(dataset.as_str());
                self.fields
                    .iter()
                    .any(|field| field.starts_with(&format!("{dataset}[].")))
                    && each
                        .unique_by
                        .as_deref()
                        .is_none_or(|key| self.key(row, key))
                    && each
                        .require_equal
                        .as_ref()
                        .is_none_or(|r| self.key(row, &r.item) && self.key(None, &r.root))
                    && self.assignments(row, &each.assignments)
            } else {
                a.from
                    .as_deref()
                    .is_none_or(|selector| self.read(scope, selector))
            }
        })
    }

    // Key checks run directly against physical rows, before alias traversal.
    fn key(&self, scope: Option<&str>, selector: &str) -> bool {
        self.projected(scope, selector, false)
    }

    fn read(&self, scope: Option<&str>, selector: &str) -> bool {
        self.projected(scope, selector, true)
    }

    fn projected(&self, scope: Option<&str>, selector: &str, aliases: bool) -> bool {
        let Ok(parts) = parse_selector(selector) else {
            return false;
        };
        if scope.is_none() && parts.len() > 1 && parts.iter().all(|part| part.filter.is_none()) {
            return false;
        }
        let mut path = scope.map_or_else(String::new, |dataset| format!("{dataset}[]."));
        let mut alias_prefix = aliases && scope.is_some();
        for (position, part) in parts.iter().enumerate() {
            if alias_prefix {
                if let Some(join) = self.model.joins.iter().find(|j| j.alias == part.name) {
                    path = format!("{}[].", join.with);
                    continue;
                }
                alias_prefix = false;
            }
            // Only a root scalar can use a literal dotted name. Brackets
            // describe projected arrays and never belong to a member name.
            if part.name.contains(['[', ']'])
                || (part.name.contains('.') && (scope.is_some() || parts.len() != 1))
            {
                return false;
            }
            path.push_str(&part.name);
            if let Some(filter) = &part.filter {
                path.push_str("[]");
                if filter.key.contains(['.', '[', ']'])
                    || !self.fields.contains(&format!("{path}.{}", filter.key))
                {
                    return false;
                }
            }
            if position + 1 < parts.len() {
                path.push('.');
            }
        }
        self.fields.contains(&path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn root_scalar_paths_are_literal_and_array_selectors_also_need_the_filter_key() {
        let model=serde_json::from_value(json!({
            "apiVersion":"id.registrystack.org/formats/adapter/mapping/v1alpha1","kind":"AdapterMapping",
            "mapping":{"id":"household","target":"ingestion","ingestionMode":"immediate","targetSchema":"target.json","script":"project.rhai","entrypoint":"project"},
            "assignments":[]
        })).unwrap();
        let fields = [
            "household.size".to_owned(),
            "contacts[].name".to_owned(),
            "contacts[].role".to_owned(),
        ];
        let projected = Projection {
            model: &model,
            fields: &fields,
        };
        assert!(projected.read(None, r#""household.size""#));
        assert!(!projected.read(None, r#""contacts[].name""#));
        assert!(!projected.read(None, r#""contacts[]"[role = "home"].name"#));
        assert!(!projected.key(None, r#""contacts[].name""#));
        assert!(!projected.read(None, r#"contacts["role[]" = "home"].name"#));
        let nested = Projection {
            model: &model,
            fields: &[
                "contacts[].labels[].name".to_owned(),
                "contacts[].labels[].tags[].id".to_owned(),
            ],
        };
        assert!(!nested.key(Some("contacts"), r#""labels[]".name"#));
        let each = serde_json::from_value(json!({
            "target":"tags","each":{"from":"\"contacts[]\".labels","assignments":[]}
        }))
        .unwrap();
        assert!(!nested.assignments(None, &[each]));
        assert!(!projected.read(None, "household.size"));
        assert!(projected.read(None, r#"contacts[role = "home"].name"#));
        let incomplete = Projection {
            model: &model,
            fields: &fields[..2],
        };
        assert!(!incomplete.read(None, r#"contacts[role = "home"].name"#));
    }
}
